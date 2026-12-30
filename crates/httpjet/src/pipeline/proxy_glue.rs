//! Proxy-stage glue: reverse-proxy a request (or surface a 5xx), relay a
//! WebSocket upgrade, and resolve a proxy `<context>` to its [`ProxyTarget`].

use std::sync::Arc;

use async_trait::async_trait;
use hj_core::{Handler, HandlerError, ReqCtx, Request, Response};
use hj_proxy::{Proxy, ProxyTarget};
use http::StatusCode;

use crate::state::ServerState;
use crate::uring::bridge::{UringUpgradeIo, UringUpgradeRequest};

use super::error_page;

/// Configured vhost and canonical path segment prefix. Only the resolved
/// proxy route can opt in, never an incoming request header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FirstByteRoute {
    pub(crate) host: String,
    path: String,
}
impl std::str::FromStr for FirstByteRoute {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        let (host, path) = s.split_once('=').ok_or("expected VHOST=/path")?;
        if host.is_empty()
            || !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b))
            || !path.starts_with('/')
            || path.contains("//")
            || path.split('/').any(|s| matches!(s, "." | ".."))
            || !path
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/-._~".contains(&b))
        {
            return Err("expected an exact vhost and canonical path prefix".into());
        }
        Ok(Self {
            host: host.to_ascii_lowercase(),
            path: path.trim_end_matches('/').into(),
        })
    }
}

impl FirstByteRoute {
    fn matches(&self, host: &str, path: &str) -> bool {
        self.host == host
            && path
                .strip_prefix(&self.path)
                .is_some_and(|s| s.is_empty() || s.starts_with('/'))
    }
}

pub(super) fn early_delivery(state: &ServerState, ctx: &ReqCtx, path: &str, req: &Request) -> bool {
    !state.proxy_first_byte_routes.is_empty()
        && req.method() == http::Method::GET
        && !req.headers().contains_key(http::header::RANGE)
        && state.waf.is_none()
        && state.extensions.is_empty()
        && state
            .proxy_first_byte_routes
            .iter()
            .any(|r| r.matches(&ctx.vhost_name, path))
}

fn mark_sized_stream(resp: &mut Response) {
    let h = resp.headers();
    if resp.status() != StatusCode::OK
        || !matches!(resp.body(), hj_core::Body::Stream(_))
        // All H2 responses can carry trailing HEADERS. The bridge keeps
        // that capability when it switches a sized body to framed output.
        || (resp.version() != http::Version::HTTP_2 && resp
            .extensions()
            .get::<hj_core::trailers::ForwardTrailers>()
            .is_some())
        || h.contains_key("x-accel-buffering")
        || h.contains_key(http::header::CONTENT_RANGE)
        || h.contains_key(http::header::TRAILER)
        || h.get(http::header::CONTENT_TYPE).is_some_and(|ct| {
            ct.as_bytes()
                .split(|b| *b == b';')
                .next()
                .is_some_and(|v| v.trim_ascii().eq_ignore_ascii_case(b"text/event-stream"))
        })
    {
        return;
    }
    if let Some(len) = crate::uring::bridge::declared_stream_len(h)
        && len > 0
    {
        resp.extensions_mut()
            .insert(hj_compress::SizedProxyStream(len));
    }
}

/// Terminal [`Handler`] for a resolved reverse-proxy target. Binds the
/// [`ProxyTarget`] (which `Handler::handle` cannot carry as an argument) so proxy
/// contexts flow through the same `run_handler` path as the static + LSAPI
/// terminals. A proxy fault renders the error page in-place — keeping the
/// upstream-authority correlation log the generic `run_handler` 5xx line lacks —
/// so `handle` never surfaces `Err`.
pub(super) struct ProxyHandler {
    pub early_delivery: bool,
    pub telemetry: Arc<crate::telemetry::Telemetry>,
    pub response_timeout_override: Option<u64>,
    pub proxy: Arc<Proxy>,
    pub target: Arc<ProxyTarget>,
}

#[async_trait]
impl Handler for ProxyHandler {
    async fn handle(&self, ctx: &mut ReqCtx, req: Request) -> Result<Response, HandlerError> {
        #[cfg(feature = "otel")]
        let req = {
            let mut req = req;
            if crate::otel::enabled() && self.target.name.is_some() {
                crate::otel::inject(req.headers_mut());
            }
            req
        };
        // Capture before `forward` consumes `req`, for the 5xx-with-cause log.
        // `Uri::clone` is a `Bytes` refcount bump (zero heap allocation on 200 OK).
        let method = req.method().clone();
        let uri = req.uri().clone();
        // (Tier 1.5) Upstream forward latency: checkout through response head — the
        // reverse-proxy's one observable so backend degradation is visible in metrics.
        self.telemetry.shard().phase_upstream.eligible();
        let upstream_t0 = std::time::Instant::now();
        match hj_core::timing::Trace::upstream(self.proxy.forward(
            ctx,
            req,
            &self.target,
            self.response_timeout_override,
        ))
        .await
        {
            Ok(mut resp) => {
                if method == http::Method::GET
                    && (resp.headers().contains_key(http::header::CACHE_CONTROL)
                        || resp.headers().contains_key(http::header::AGE))
                {
                    resp.extensions_mut()
                        .insert(crate::lscache::ProxyRequestStart(upstream_t0));
                }
                hj_core::timing::Trace::with_current(|t| t.upstream_stream(&mut resp));
                if self.early_delivery {
                    mark_sized_stream(&mut resp);
                }
                self.telemetry
                    .shard()
                    .phase_upstream
                    .record(upstream_t0.elapsed());
                Ok(resp)
            }
            Err(e) => {
                let status = e.status();
                // (item 4) Proxy faults are 502/503/504 — always server errors; correlate.
                tracing::warn!(
                    vhost = %ctx.vhost_name, method = %method, path = %uri.path(),
                    upstream = %self.target.authority, status = status.as_u16(), cause = %e,
                    "proxy 5xx"
                );
                Ok(error_page(status))
            }
        }
    }
}

/// Proxy a WebSocket upgrade: open the upstream, relay the 101, then bridge the
/// two upgraded streams.
// Keep the optional TLS/Unix upgrade dial state out of every ordinary HTTP
// request's async state. Construct and allocate it only for an actual upgrade.
#[inline(never)]
pub(super) fn proxy_websocket<'a>(
    state: &'a ServerState,
    ctx: &'a ReqCtx,
    req: Request,
    target: ProxyTarget,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Response> + Send + 'a>> {
    Box::pin(async move {
        #[cfg(feature = "otel")]
        if crate::otel::enabled() {
            return crate::otel::backend(crate::otel::BackendKind::WebSocket, async {
                let mut req = req;
                if target.name.is_some() {
                    crate::otel::inject(req.headers_mut());
                }
                // Do not carry the nested dial and TLS state inline through
                // every tracing wrapper on the pipeline worker's stack.
                Ok(Box::pin(proxy_websocket_inner(state, ctx, req, target)).await)
            })
            .await
            .unwrap_or_else(|e| error_page(e.status()));
        }
        proxy_websocket_inner(state, ctx, req, target).await
    })
}

async fn proxy_websocket_inner(
    state: &ServerState,
    ctx: &ReqCtx,
    mut req: Request,
    target: ProxyTarget,
) -> Response {
    let uring_upgrade = req.extensions_mut().remove::<UringUpgradeRequest>();
    let client_on_upgrade = uring_upgrade
        .is_none()
        .then(|| hyper::upgrade::on(&mut req));

    let mut upgrade = match state.proxy.proxy_websocket(ctx, req, &target).await {
        Ok(u) => u,
        Err(e) => {
            // Backend down on a WS upgrade → genuine fault (item 3).
            tracing::warn!(error = %e, "websocket upstream error");
            return error_page(e.status());
        }
    };
    if !upgrade.is_switching() {
        // Upstream refused the upgrade; relay its response to the client.
        return upgrade.response;
    }

    let upstream_io = match upgrade.upstream.into_io() {
        Some(io) => io,
        None => return error_page(StatusCode::BAD_GATEWAY),
    };
    let resp = upgrade.response;
    let reservation = upgrade.reservation.take();
    // (#583) Default-target maxConns permit and the relay slot; held for the relay's
    // lifetime.
    let permit = (upgrade.permit.take(), upgrade.relay_slot.take());

    if let Some(handoff) = uring_upgrade {
        let io = start_uring_upgrade_relay(
            hyper_util::rt::TokioIo::new(upstream_io),
            reservation,
            permit,
        );
        if handoff.handoff(io).await.is_err() {
            return error_page(StatusCode::BAD_GATEWAY);
        }
        return resp;
    }

    let Some(client_on_upgrade) = client_on_upgrade else {
        return error_page(StatusCode::BAD_GATEWAY);
    };
    // After we return `resp` (101), hyper upgrades the client connection; the
    // future resolves with the client IO, which we bridge to the upstream.
    tokio::spawn(async move {
        let _reservation = reservation;
        let _permit = permit;
        match client_on_upgrade.await {
            Ok(client_upgraded) => {
                let client_io = hyper_util::rt::TokioIo::new(client_upgraded);
                if let Err(e) = hj_proxy::Proxy::relay_upgraded(client_io, upstream_io).await {
                    tracing::debug!(error = %e, "websocket relay ended");
                }
            }
            Err(e) => tracing::debug!(error = %e, "client upgrade failed"),
        }
    });
    resp
}

/// Cold entry point for a WebSocket carried on a single HTTP/2 stream.
#[inline(never)]
pub(super) fn proxy_extended_websocket<'a>(
    state: &'a ServerState,
    ctx: &'a ReqCtx,
    req: Request,
    target: ProxyTarget,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Response> + Send + 'a>> {
    use http_body_util::BodyExt as _;
    Box::pin(async move {
        let (mut upgrade, mut request_body) = match state
            .proxy
            .proxy_extended_websocket(ctx, req, &target)
            .await
        {
            Ok(result) => result,
            Err(error) => {
                tracing::warn!(%error, "WebSocket CONNECT upstream error");
                return error_page(error.status());
            }
        };
        if !upgrade.is_switching() {
            // A successful CONNECT response opens a tunnel. Only an actual
            // upstream upgrade can be translated into a 2xx response.
            return if upgrade.response.status().is_success() {
                error_page(StatusCode::BAD_GATEWAY)
            } else {
                upgrade.response
            };
        }
        let Some(upstream) = upgrade.upstream.into_io() else {
            return error_page(StatusCode::BAD_GATEWAY);
        };
        let relay = start_uring_upgrade_relay(
            hyper_util::rt::TokioIo::new(upstream),
            upgrade.reservation.take(),
            (upgrade.permit.take(), upgrade.relay_slot.take()),
        );
        let to_upstream = relay.to_upstream;
        let upload = tokio::spawn(async move {
            loop {
                let frame = tokio::select! {
                    _ = to_upstream.closed() => break,
                    frame = request_body.frame() => frame,
                };
                let Some(Ok(frame)) = frame else { break };
                let Ok(data) = frame.into_data() else { break };
                if !data.is_empty() && to_upstream.send(data).await.is_err() {
                    break;
                }
            }
        });
        let mut response = upgrade.response;
        *response.status_mut() = StatusCode::OK;
        for name in [
            "connection",
            "upgrade",
            "sec-websocket-accept",
            "content-length",
            "content-encoding",
            "transfer-encoding",
            "trailer",
            "expires",
            "cdn-cache-control",
            "cloudflare-cdn-cache-control",
        ] {
            response.headers_mut().remove(name);
        }
        response.headers_mut().insert(
            http::header::CACHE_CONTROL,
            http::HeaderValue::from_static("no-store, no-transform"),
        );
        response.extensions_mut().insert(hj_core::ProxiedBody);
        response
            .extensions_mut()
            .insert(hj_core::websocket::TunnelResponse);
        *response.body_mut() = hj_core::Body::Stream(
            ExtendedWebSocketBody {
                data: relay.from_upstream,
                upload: upload.abort_handle(),
                clean_eof: false,
            }
            .boxed(),
        );
        response
    })
}

struct ExtendedWebSocketBody {
    data: tokio::sync::mpsc::Receiver<Result<bytes::Bytes, ()>>,
    upload: tokio::task::AbortHandle,
    clean_eof: bool,
}

impl Drop for ExtendedWebSocketBody {
    fn drop(&mut self) {
        if !self.clean_eof {
            self.upload.abort();
        }
    }
}

impl http_body::Body for ExtendedWebSocketBody {
    type Data = bytes::Bytes;
    type Error = hj_core::BoxError;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<bytes::Bytes>, hj_core::BoxError>>> {
        use std::task::Poll;
        match std::task::ready!(self.data.poll_recv(cx)) {
            Some(Ok(bytes)) => Poll::Ready(Some(Ok(http_body::Frame::data(bytes)))),
            Some(Err(())) => Poll::Ready(Some(Err("WebSocket upstream relay failed".into()))),
            None => {
                self.clean_eof = true;
                Poll::Ready(None)
            }
        }
    }
}

/// After one direction of an upgraded relay reaches a clean EOF, the other direction
/// keeps relaying (a WebSocket Close reply, a half-closed tunnel's tail) for at most
/// this long, so a peer that never closes its half cannot pin the relay — and its
/// maxConns permit — forever.
pub(crate) const UPGRADE_HALF_CLOSE_DRAIN: std::time::Duration = std::time::Duration::from_secs(30);

/// An upgraded relay that moves no byte in either direction for this long ends, so
/// silent upgrades cannot hold a map's relay slots indefinitely. WebSocket
/// applications ping well inside it.
pub(crate) const UPGRADE_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(600);

fn start_uring_upgrade_relay<U>(
    upstream: U,
    reservation: Option<hj_proxy::RequestReservation>,
    permit: impl Send + 'static,
) -> UringUpgradeIo
where
    U: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    start_uring_upgrade_relay_with_drain(upstream, reservation, permit, UPGRADE_HALF_CLOSE_DRAIN)
}

fn start_uring_upgrade_relay_with_drain<U>(
    upstream: U,
    reservation: Option<hj_proxy::RequestReservation>,
    permit: impl Send + 'static,
    drain: std::time::Duration,
) -> UringUpgradeIo
where
    U: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    start_uring_upgrade_relay_with_limits(
        upstream,
        reservation,
        permit,
        drain,
        UPGRADE_IDLE_TIMEOUT,
    )
}

fn start_uring_upgrade_relay_with_limits<U>(
    upstream: U,
    reservation: Option<hj_proxy::RequestReservation>,
    permit: impl Send + 'static,
    drain: std::time::Duration,
    idle: std::time::Duration,
) -> UringUpgradeIo
where
    U: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    use std::sync::atomic::{AtomicU64, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let started = tokio::time::Instant::now();
    let last_moved = std::sync::Arc::new(AtomicU64::new(0));
    let moved = {
        let last_moved = std::sync::Arc::clone(&last_moved);
        move || {
            let ms = started.elapsed().as_millis() as u64;
            last_moved.store(ms, Ordering::Relaxed);
        }
    };
    let moved_down = moved.clone();

    let (to_upstream, mut downstream_rx) = tokio::sync::mpsc::channel::<bytes::Bytes>(8);
    let (upstream_tx, from_upstream) = tokio::sync::mpsc::channel::<Result<bytes::Bytes, ()>>(8);
    tokio::spawn(async move {
        let _reservation = reservation;
        let _permit = permit;
        let (mut reader, mut writer) = tokio::io::split(upstream);
        // Each direction returns true on a clean EOF (half-close), false on an error.
        // Like copy_bidirectional, a clean EOF shuts down the opposite write half and
        // lets the other direction run on; an error ends the whole relay.
        let downstream_to_upstream = async move {
            while let Some(bytes) = downstream_rx.recv().await {
                moved_down();
                if writer.write_all(&bytes).await.is_err() {
                    return false;
                }
            }
            writer.shutdown().await.is_ok()
        };
        let upstream_to_downstream = async move {
            let mut buf = vec![0u8; 16 * 1024];
            let clean = loop {
                // A client side that has gone entirely ends the drain at once.
                let read = tokio::select! {
                    read = reader.read(&mut buf) => read,
                    _ = upstream_tx.closed() => break false,
                };
                match read {
                    Ok(0) => break true,
                    Ok(n) => {
                        moved();
                        if upstream_tx
                            .send(Ok(bytes::Bytes::copy_from_slice(&buf[..n])))
                            .await
                            .is_err()
                        {
                            break false;
                        }
                    }
                    Err(_) => {
                        let _ = upstream_tx.send(Err(())).await;
                        break false;
                    }
                }
            };
            // Dropping the sender is the client-side EOF signal.
            drop(upstream_tx);
            clean
        };
        let mut downstream_to_upstream = std::pin::pin!(downstream_to_upstream);
        let mut upstream_to_downstream = std::pin::pin!(upstream_to_downstream);
        let idle_ended = async {
            loop {
                let since = std::time::Duration::from_millis(last_moved.load(Ordering::Relaxed));
                let quiet = started.elapsed().saturating_sub(since);
                if quiet >= idle {
                    return;
                }
                tokio::time::sleep(idle - quiet).await;
            }
        };
        tokio::select! {
            clean = &mut downstream_to_upstream => {
                if clean {
                    let _ = tokio::time::timeout(drain, upstream_to_downstream).await;
                }
            }
            clean = &mut upstream_to_downstream => {
                if clean {
                    let _ = tokio::time::timeout(drain, downstream_to_upstream).await;
                }
            }
            () = idle_ended => {}
        }
    });
    UringUpgradeIo {
        to_upstream,
        from_upstream,
    }
}

/// The longest-matching enabled proxy context for `path`. The match remains
/// visible when its handler is absent so callers can fail closed instead of
/// confusing an invalid match with no proxy context.
fn matching_proxy_context_in<'a>(
    contexts: &'a [hj_core::config::Context],
    path: &str,
) -> Option<&'a hj_core::config::Context> {
    use hj_core::config::ContextKind;
    let proxy = contexts
        .iter()
        .filter(|c| {
            c.kind == ContextKind::Proxy && c.enabled && super::context_uri_matches(path, &c.uri)
        })
        .max_by_key(|c| c.uri.len())?;
    // OLS resolves ONE most-specific context of any kind: a static context nested under
    // the proxy mount (the "app + local assets dir" layout) serves locally.
    let shadowed = contexts.iter().any(|c| {
        c.kind == ContextKind::Static
            && c.enabled
            && c.uri.len() > proxy.uri.len()
            && super::context_uri_matches(path, &c.uri)
    });
    (!shadowed).then_some(proxy)
}

pub(super) fn matching_proxy_context<'a>(
    ctx: &'a ReqCtx,
    path: &str,
) -> Option<&'a hj_core::config::Context> {
    matching_proxy_context_in(&ctx.vhost.contexts, path)
}

/// Resolve a proxy-context handler name to a pre-materialized [`ProxyTarget`].
/// (#3) Vhost-local `<extProcessorList>` entries win over the global server map
/// so a per-vhost processor (e.g. status.forum.example's `stats_api`) is reachable
/// and cannot be shadowed by a same-named global processor.
pub(super) fn resolve_proxy_target(
    state: &ServerState,
    ctx: &ReqCtx,
    handler: &str,
) -> Option<Arc<ProxyTarget>> {
    if !ctx.vhost.extra_ext_processors.is_empty()
        && let Some(ep) = ctx
            .vhost
            .extra_ext_processors
            .iter()
            .find(|e| e.name == handler)
    {
        if ep.kind != hj_core::config::ExtKind::Proxy {
            return None;
        }
        return state
            .vhost_proxy_targets
            .get(&(ctx.vhost_name.clone(), handler.to_owned()))
            .cloned()
            .or_else(|| {
                Some(Arc::new(
                    ProxyTarget::from_ext_processor(ep)
                        .in_scope(format!("vhost:{}", ctx.vhost_name)),
                ))
            });
    }
    state.proxy_targets.get(handler).cloned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn first_byte_eligibility_preserves_http2_trailer_capability() {
        use hj_core::trailers::ForwardTrailers;
        use http_body_util::BodyExt;
        for (h2, field, value, eligible) in [
            (true, "content-type", "text/plain", true),
            (false, "content-type", "text/plain", false),
            (
                true,
                "content-type",
                "Text/Event-Stream; charset=utf-8",
                false,
            ),
            (true, "trailer", "x-result", false),
            (true, "content-range", "bytes 1-5/8", false),
            (true, "x-accel-buffering", "no", false),
            (true, "x-accel-buffering", "yes", false),
            (true, "content-length", "0", false),
        ] {
            let (_, body) = hj_core::channel::Channel::new(1);
            let mut response = Response::new(hj_core::Body::Stream(body.boxed()));
            if h2 {
                *response.version_mut() = http::Version::HTTP_2;
            }
            response
                .headers_mut()
                .insert(http::header::CONTENT_LENGTH, "5".parse().unwrap());
            response.headers_mut().insert(field, value.parse().unwrap());
            response.extensions_mut().insert(ForwardTrailers);
            mark_sized_stream(&mut response);
            assert_eq!(
                response
                    .extensions()
                    .get::<hj_compress::SizedProxyStream>()
                    .is_some(),
                eligible,
                "{field}={value}"
            );
            assert!(response.extensions().get::<ForwardTrailers>().is_some());
        }
    }

    fn context(uri: &str, handler: Option<&str>, enabled: bool) -> hj_core::config::Context {
        hj_core::config::Context {
            kind: hj_core::config::ContextKind::Proxy,
            uri: uri.into(),
            location: None,
            handler: handler.map(str::to_string),
            enabled,
            allow_browse: true,
            extra_headers: Vec::new(),
            inherit_extra_headers: true,
            add_default_charset: None,
            charset: None,
            cache_policy: None,
            max_body_override: None,
            bandwidth_limit: 0,
            timeout_override: None,
            sub_filter: None,
        }
    }

    #[test]
    fn longest_proxy_match_is_preserved_when_its_handler_is_missing() {
        let contexts = vec![
            context("/", Some("fallback"), true),
            context("/api", None, true),
            context("/api/private", Some("disabled"), false),
        ];
        let matched = matching_proxy_context_in(&contexts, "/api/private/report")
            .expect("the enabled /api context must remain the effective match");
        assert_eq!(matched.uri, "/api");
        assert!(matched.handler.is_none());
    }

    #[tokio::test]
    async fn uring_upgrade_relay_moves_bytes_both_directions() {
        let (client, mut upstream_peer) = tokio::io::duplex(1024);
        let mut io = start_uring_upgrade_relay(client, None, ());

        io.to_upstream
            .send(bytes::Bytes::from_static(b"client-frame"))
            .await
            .unwrap();
        let mut received = [0u8; 12];
        upstream_peer.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"client-frame");

        upstream_peer.write_all(b"upstream-frame").await.unwrap();
        let received = io.from_upstream.recv().await.unwrap().unwrap();
        assert_eq!(&received[..], b"upstream-frame");
    }

    /// Regression (#805): a client half-close (FIN) must shut down the upstream write
    /// half and keep relaying upstream->client until upstream EOF, so a WebSocket
    /// server's Close reply sent after the client's FIN still reaches the client.
    #[tokio::test]
    async fn uring_upgrade_relay_drains_upstream_after_client_half_close() {
        let (client, mut upstream_peer) = tokio::io::duplex(1024);
        let UringUpgradeIo {
            to_upstream,
            mut from_upstream,
        } = start_uring_upgrade_relay(client, None, ());

        to_upstream
            .send(bytes::Bytes::from_static(b"close-frame"))
            .await
            .unwrap();
        drop(to_upstream);
        let mut received = Vec::new();
        upstream_peer.read_to_end(&mut received).await.unwrap();
        assert_eq!(
            &received, b"close-frame",
            "client EOF reaches upstream as EOF"
        );

        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        upstream_peer.write_all(b"close-reply").await.unwrap();
        upstream_peer.shutdown().await.unwrap();
        let reply = tokio::time::timeout(std::time::Duration::from_secs(2), from_upstream.recv())
            .await
            .expect("upstream reply after client half-close")
            .expect("relay still open")
            .unwrap();
        assert_eq!(&reply[..], b"close-reply");
        let end = tokio::time::timeout(std::time::Duration::from_secs(2), from_upstream.recv())
            .await
            .expect("upstream EOF ends the relay");
        assert!(end.is_none(), "upstream EOF closes the client direction");
    }

    /// A relay that moves nothing in either direction ends after its idle bound and
    /// releases its permit; traffic in either direction keeps it open.
    #[tokio::test]
    async fn uring_upgrade_relay_ends_when_idle() {
        let (client, mut upstream_peer) = tokio::io::duplex(1024);
        let semaphore = Arc::new(tokio::sync::Semaphore::new(1));
        let permit = semaphore.clone().try_acquire_owned().unwrap();
        let idle = std::time::Duration::from_millis(200);
        let UringUpgradeIo {
            to_upstream,
            mut from_upstream,
        } = start_uring_upgrade_relay_with_limits(
            client,
            None,
            permit,
            UPGRADE_HALF_CLOSE_DRAIN,
            idle,
        );
        // Activity every 100 ms for 600 ms keeps it alive.
        for _ in 0..6 {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            to_upstream
                .send(bytes::Bytes::from_static(b"p"))
                .await
                .unwrap();
            let mut b = [0u8; 1];
            upstream_peer.read_exact(&mut b).await.unwrap();
        }
        assert_eq!(
            semaphore.available_permits(),
            0,
            "active relay keeps its permit"
        );
        let end = tokio::time::timeout(std::time::Duration::from_secs(3), from_upstream.recv())
            .await
            .expect("an idle relay ends");
        assert!(end.is_none());
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert_eq!(semaphore.available_permits(), 1, "the permit is released");
        drop(to_upstream);
    }

    /// The drain after a half-close is bounded: an upstream that never closes its half
    /// cannot hold the relay (and its maxConns permit) past the drain deadline.
    #[tokio::test]
    async fn uring_upgrade_relay_half_close_drain_is_bounded() {
        let (client, upstream_peer) = tokio::io::duplex(1024);
        let semaphore = Arc::new(tokio::sync::Semaphore::new(1));
        let permit = semaphore.clone().try_acquire_owned().unwrap();
        let UringUpgradeIo {
            to_upstream,
            mut from_upstream,
        } = start_uring_upgrade_relay_with_drain(
            client,
            None,
            Some(permit),
            std::time::Duration::from_millis(50),
        );
        drop(to_upstream);
        let end = tokio::time::timeout(std::time::Duration::from_secs(2), from_upstream.recv())
            .await
            .expect("drain deadline ends the relay");
        assert!(end.is_none());
        for _ in 0..100 {
            if semaphore.available_permits() == 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        assert_eq!(semaphore.available_permits(), 1, "maxConns permit released");
        drop(upstream_peer);
    }
}

#[cfg(test)]
#[test]
fn early_proxy_route_uses_exact_vhost_and_path_boundaries() {
    let rule: FirstByteRoute = "EXAMPLE.ORG=/feed/".parse().unwrap();
    assert!(rule.matches("example.org", "/feed"));
    assert!(rule.matches("example.org", "/feed/sub"));
    assert!(!rule.matches("example.org", "/feedback"));
    assert!(!rule.matches("other.org", "/feed"));
    for bad in [
        "x",
        "=/path",
        "x=feed",
        "x=//feed",
        "x=/../feed",
        "x=/feed%2F",
        "x=/feed?x",
    ] {
        assert!(bad.parse::<FirstByteRoute>().is_err());
    }
}
