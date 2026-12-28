//! H3 application dispatch with a generation-pinned on-core cache path.
//!
//! QUIC remains the single transport owner. This engine runs only after the
//! existing H3 framing, QPACK, request-body and trust checks have succeeded.
//! The same finalized-response policy used by H1/H2 decides on-core eligibility;
//! all declines retain the original request snapshot through the bridge.

use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};

use crate::uring::bridge::{Bridge, BridgeCtx, BridgeResp};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
#[repr(u8)]
pub(crate) enum H3EngineMode {
    Legacy = 0,
    Accelerated = 1,
    #[default]
    Auto = 2,
}

static ENGINE_MODE: AtomicU8 = AtomicU8::new(H3EngineMode::Auto as u8);
/// `HJ_H3_ONCORE_PHP=0` sends every PHP request through the pipeline.
static ONCORE_PHP: std::sync::LazyLock<bool> =
    std::sync::LazyLock::new(|| std::env::var_os("HJ_H3_ONCORE_PHP").is_none_or(|v| v != "0"));

#[repr(align(64))]
struct PaddedCounter(AtomicU64);

const ENGINE_COUNTER_SHARDS: usize = 64;
static ON_CORE_RESPONSES: [PaddedCounter; ENGINE_COUNTER_SHARDS] =
    [const { PaddedCounter(AtomicU64::new(0)) }; ENGINE_COUNTER_SHARDS];
static BRIDGED_REQUESTS: [PaddedCounter; ENGINE_COUNTER_SHARDS] =
    [const { PaddedCounter(AtomicU64::new(0)) }; ENGINE_COUNTER_SHARDS];
static TELEMETRY_FALLBACKS: AtomicU64 = AtomicU64::new(0);

/// Startup configuration is snapshotted by each listener generation. Existing
/// connections keep the engine admitted with their listener and trust policy.
pub(crate) fn configure_engine_mode(mode: H3EngineMode) {
    ENGINE_MODE.store(mode as u8, Ordering::Relaxed);
}

pub(crate) struct H3EngineCounts {
    pub on_core_responses: u64,
    pub bridged_requests: u64,
    pub telemetry_fallbacks: u64,
}

pub(crate) fn engine_counts() -> H3EngineCounts {
    let on_core_responses = ON_CORE_RESPONSES
        .iter()
        .map(|c| c.0.load(Ordering::Relaxed))
        .sum();
    let bridged_requests = BRIDGED_REQUESTS
        .iter()
        .map(|c| c.0.load(Ordering::Relaxed))
        .sum();
    H3EngineCounts {
        on_core_responses,
        bridged_requests,
        telemetry_fallbacks: TELEMETRY_FALLBACKS.load(Ordering::Relaxed),
    }
}

#[inline]
pub(super) fn record_on_core_response() {
    let idx = crate::telemetry::shard_index() & (ENGINE_COUNTER_SHARDS - 1);
    if let Some(counter) = ON_CORE_RESPONSES.get(idx) {
        counter.0.fetch_add(1, Ordering::Relaxed);
    }
}

#[inline]
fn record_bridged_request() {
    let idx = crate::telemetry::shard_index() & (ENGINE_COUNTER_SHARDS - 1);
    if let Some(counter) = BRIDGED_REQUESTS.get(idx) {
        counter.0.fetch_add(1, Ordering::Relaxed);
    }
}

#[derive(Clone)]
pub(crate) struct H3RequestEngine {
    mode: H3EngineMode,
    listener_name: Arc<str>,
}

impl H3RequestEngine {
    pub(super) fn allows_inline(&self) -> bool {
        self.mode != H3EngineMode::Legacy
    }

    pub(super) fn listener_name_arc(&self) -> Arc<str> {
        Arc::clone(&self.listener_name)
    }

    pub(crate) fn configured(listener_name: Arc<str>) -> Self {
        let mode = match ENGINE_MODE.load(Ordering::Relaxed) {
            1 => H3EngineMode::Accelerated,
            2 => H3EngineMode::Auto,
            _ => H3EngineMode::Legacy,
        };
        Self {
            mode,
            listener_name,
        }
    }

    #[cfg(test)]
    pub(crate) async fn dispatch(
        &self,
        bridge: &Bridge,
        request: hj_core::Request,
        context: BridgeCtx,
    ) -> Option<BridgeResp> {
        self.dispatch_with_raw_qpack(bridge, request, context, None, Default::default())
            .await
    }

    pub(super) async fn dispatch_with_raw_qpack(
        &self,
        bridge: &Bridge,
        mut request: hj_core::Request,
        mut context: BridgeCtx,
        raw_qpack: Option<&[u8]>,
        stream_load: hj_h2::server::StreamLoad,
    ) -> Option<BridgeResp> {
        let trace = context
            .request_generation
            .as_ref()
            .and_then(|s| s.0.telemetry.start_path(hj_core::Proto::Http3));
        hj_core::timing::Trace::scope(trace.clone(), async move {
            let mut _open = None;
            if self.mode != H3EngineMode::Legacy {
                // The existing H3 bridge owns tracing roots. Preserve those roots
                // until an on-core H3 tracing boundary is qualified independently.
                #[cfg(feature = "otel")]
                let telemetry_active = crate::otel::enabled();
                #[cfg(not(feature = "otel"))]
                let telemetry_active = false;
                if telemetry_active {
                    TELEMETRY_FALLBACKS.fetch_add(1, Ordering::Relaxed);
                } else if let Some(snapshot) = context.request_generation.as_ref() {
                    if *ONCORE_PHP
                        || !crate::pipeline::h3_should_early_bridge_script(
                            &snapshot.0,
                            &self.listener_name,
                            &request,
                        )
                    {
                        let skip_memo_probe = if http_body::Body::is_end_stream(request.body()) {
                            let (memo_hit, probed_miss) = crate::pipeline::probe_borrowed_h3_memo(
                                &snapshot.0,
                                &self.listener_name,
                                context.peer.ip(),
                                context.is_tls,
                                context.client_auth_requested,
                                context.peer_unix,
                                context.tls.as_ref(),
                                request.method(),
                                request.uri(),
                                request.headers(),
                                raw_qpack,
                            );
                            if let Some((shared_headers, body)) = memo_hit {
                                record_on_core_response();
                                let completion = trace.as_ref().map(|t| {
                                    t.ready(Some(body.len() as u64), false, true);
                                    t.completion()
                                });
                                return Some(BridgeResp {
                                    suppress_h2_hints: false,
                                    completion,
                                    status: http::StatusCode::OK,
                                    headers: http::HeaderMap::new(),
                                    shared_headers: Some(shared_headers),
                                    body: crate::uring::bridge::BridgeBody::Full(body),
                                    bw_rate: None,
                                });
                            }
                            probed_miss
                        } else {
                            false
                        };
                        if *ONCORE_PHP {
                            let mut prefix = None;
                            match super::super::CoreHandler::fast_local_for_listener(
                                &self.listener_name,
                                &snapshot.0,
                                &context,
                                &mut request,
                                skip_memo_probe,
                                stream_load,
                                &mut prefix,
                            )
                            .await
                            {
                                Some(super::super::FastLocal::Response(mut response)) => {
                                    record_on_core_response();
                                    if let Some(t) = &trace {
                                        t.probed();
                                        t.attach(&mut response);
                                    }
                                    return bridge
                                        .forward_fast_response(response, context.response_budget)
                                        .await;
                                }
                                Some(super::super::FastLocal::Executed(resume, open)) => {
                                    _open = Some(open);
                                    context.prepared_prefix = prefix;
                                    context.lsapi_resume = Some(resume);
                                }
                                None => {
                                    context.prepared_prefix = prefix;
                                }
                            }
                        } else
                        // Only synchronous work runs here then: static files, page-cache and
                        // fast-memo hits. Scripts go to the bridged Tokio pool.
                        if let Some(mut response) =
                            super::super::CoreHandler::fast_for_listener(
                                &self.listener_name,
                                &snapshot.0,
                                &context,
                                &request,
                                skip_memo_probe,
                            )
                            .await
                        {
                            record_on_core_response();
                            if let Some(t) = &trace {
                                t.probed();
                                t.attach(&mut response);
                            }
                            return bridge
                                .forward_fast_response(response, context.response_budget)
                                .await;
                        }
                    }
                }
                // A fast-path decline leaves the driver's inline poll before acquiring
                // bridge admission or waking Tokio. The same pinned request resumes in
                // its Monoio task with its generation, trust context and guards intact.
                super::scheduling::defer_bridge_from_inline().await;
            }
            record_bridged_request();
            if let Some(t) = trace {
                t.probed();
                context.trace = Some(t);
            }
            bridge.dispatch(request, context).await
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::serving_generation::RequestGeneration;
    use crate::uring::bridge::BridgeBody;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Fixture {
        root: std::path::PathBuf,
        state: Arc<crate::state::ServerState>,
    }

    impl Fixture {
        fn new(body: &[u8]) -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let root = std::env::temp_dir().join(format!(
                "hj-h3-request-engine-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir(&root).unwrap();
            std::fs::write(root.join("asset.txt"), body).unwrap();
            let state = crate::pipeline::e2e::build_state(root.clone());
            Self { root, state }
        }

        fn context(&self) -> BridgeCtx {
            let mut context = BridgeCtx::plain(
                "127.0.0.1:30100".parse().unwrap(),
                "127.0.0.1:8443".parse().unwrap(),
                hj_core::Proto::Http3,
            );
            context.is_tls = true;
            context.sni = Some(Arc::from("canon.test"));
            context.request_generation = Some(RequestGeneration(self.state.clone()));
            context
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
            let _ = std::fs::remove_dir_all(&self.state.server.server_root);
        }
    }

    fn request() -> hj_core::Request {
        http::Request::builder()
            .version(http::Version::HTTP_3)
            .uri("/asset.txt")
            .header(http::header::HOST, "canon.test")
            .header(http::header::ACCEPT_ENCODING, "identity")
            .body(hj_core::empty_incoming())
            .unwrap()
    }

    fn engine(mode: H3EngineMode) -> H3RequestEngine {
        H3RequestEngine {
            mode,
            listener_name: Arc::from("http"),
        }
    }

    #[tokio::test]
    async fn accelerated_static_response_bypasses_bridge_and_keeps_date() {
        let fixture = Fixture::new(b"cached H3 representation");
        let bridged = Arc::new(AtomicUsize::new(0));
        let copy = bridged.clone();
        let bridge = crate::uring::bridge::spawn_on_current(1, move |_, _| {
            copy.fetch_add(1, Ordering::Relaxed);
            async { http::Response::new(hj_core::Body::Empty) }
        });
        let response = engine(H3EngineMode::Accelerated)
            .dispatch(&bridge, request(), fixture.context())
            .await
            .unwrap();
        assert_eq!(response.status, http::StatusCode::OK);
        assert!(response.headers.contains_key(http::header::DATE));
        let BridgeBody::Full(body) = response.body else {
            panic!("cached response must remain buffered");
        };
        assert_eq!(body, b"cached H3 representation"[..]);
        assert_eq!(bridged.load(Ordering::Relaxed), 0);

        // Second request hits the synchronous borrowed H3 memo fast path directly,
        // returning shared_headers with Date already stamped and zero bridge hops.
        let warm = engine(H3EngineMode::Accelerated)
            .dispatch(&bridge, request(), fixture.context())
            .await
            .unwrap();
        assert_eq!(warm.status, http::StatusCode::OK);
        let shared = warm
            .shared_headers
            .as_ref()
            .expect("warm H3 memo hit should return shared_headers");
        assert!(shared.contains_key(http::header::DATE));
        let BridgeBody::Full(warm_body) = warm.body else {
            panic!("warm H3 memo hit must remain buffered");
        };
        assert_eq!(warm_body, b"cached H3 representation"[..]);
        assert_eq!(bridged.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn declined_request_reaches_bridge_with_same_generation_and_trust_context() {
        let fixture = Fixture::new(b"asset");
        let expected = fixture.state.clone();
        let bridge = crate::uring::bridge::spawn_on_current(1, move |req, context| {
            assert!(Arc::ptr_eq(
                &context.request_generation.as_ref().unwrap().0,
                &expected
            ));
            assert_eq!(context.sni.as_deref(), Some("canon.test"));
            assert!(context.is_tls);
            assert_eq!(context.proto, hj_core::Proto::Http3);
            assert_eq!(req.headers()[http::header::RANGE], "bytes=1-3");
            async {
                http::Response::builder()
                    .status(http::StatusCode::PARTIAL_CONTENT)
                    .body(hj_core::Body::Full(bytes::Bytes::from_static(b"sse")))
                    .unwrap()
            }
        });
        let mut req = request();
        req.headers_mut().insert(
            http::header::RANGE,
            http::HeaderValue::from_static("bytes=1-3"),
        );
        let response = engine(H3EngineMode::Auto)
            .dispatch(&bridge, req, fixture.context())
            .await
            .unwrap();
        assert_eq!(response.status, http::StatusCode::PARTIAL_CONTENT);
        let BridgeBody::Full(body) = response.body else {
            panic!("small fallback remains buffered");
        };
        assert_eq!(body, b"sse"[..]);
    }

    #[tokio::test]
    async fn legacy_mode_and_missing_snapshot_preserve_bridge_contract() {
        let fixture = Fixture::new(b"asset");
        let bridged = Arc::new(AtomicUsize::new(0));
        let copy = bridged.clone();
        let bridge = crate::uring::bridge::spawn_on_current(1, move |_, _| {
            copy.fetch_add(1, Ordering::Relaxed);
            async {
                http::Response::builder()
                    .status(http::StatusCode::ACCEPTED)
                    .body(hj_core::Body::Empty)
                    .unwrap()
            }
        });
        let response = engine(H3EngineMode::Legacy)
            .dispatch(&bridge, request(), fixture.context())
            .await
            .unwrap();
        assert_eq!(response.status, http::StatusCode::ACCEPTED);
        let mut context = fixture.context();
        context.request_generation = None;
        let response = engine(H3EngineMode::Accelerated)
            .dispatch(&bridge, request(), context)
            .await
            .unwrap();
        assert_eq!(response.status, http::StatusCode::ACCEPTED);
        assert_eq!(bridged.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn exceptional_fast_response_keeps_streaming_and_completion() {
        use http_body_util::BodyExt;
        let bridge = crate::uring::bridge::spawn_on_current(1, |_, _| async {
            panic!("already selected responses must not redispatch")
        });
        let body = http_body_util::Full::new(bytes::Bytes::from_static(b"live event\n"))
            .map_err(|never| match never {})
            .boxed();
        let mut response = http::Response::builder()
            .header(http::header::CONTENT_TYPE, "text/event-stream")
            .body(hj_core::Body::Stream(body))
            .unwrap();
        let completed = Arc::new(AtomicUsize::new(0));
        let copy = completed.clone();
        response
            .extensions_mut()
            .insert(hj_core::ResponseCompletion::new(move |end| {
                assert_eq!(end, hj_core::ResponseEnd::Complete);
                copy.fetch_add(1, Ordering::Relaxed);
            }));
        let mut response = bridge
            .forward_fast_response(response, crate::uring::bridge::connection_response_budget())
            .await
            .unwrap();
        let BridgeBody::Stream { mut rx, .. } = response.body else {
            panic!("event stream must not be buffered to completion");
        };
        assert_eq!(rx.recv().await.unwrap().unwrap(), b"live event\n"[..]);
        assert!(rx.recv().await.is_none());
        response
            .completion
            .take()
            .unwrap()
            .finish(hj_core::ResponseEnd::Complete);
        assert_eq!(completed.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn raw_qpack_memo_hint_hits_exact_bytes_and_enforces_guards() {
        let fixture = Fixture::new(b"raw qpack fast path");
        let bridge = crate::uring::bridge::spawn_on_current(1, |_, _| async {
            panic!("memo hit must bypass bridge")
        });
        let raw_qpack = b"\x00\x00\xd1\xd7\x50\x0a\x63\x61\x6e\x6f\x6e\x2e\x74\x65\x73\x74\x51\x0a\x2f\x61\x73\x73\x65\x74\x2e\x74\x78\x74";
        // 1. Cold serve populates fast_memo.
        let _ = engine(H3EngineMode::Accelerated)
            .dispatch_with_raw_qpack(
                &bridge,
                request(),
                fixture.context(),
                Some(raw_qpack),
                Default::default(),
            )
            .await
            .unwrap();
        // 2. Warm memo hit populates H3_RAW_MEMO_HINTS for `raw_qpack`.
        let _ = engine(H3EngineMode::Accelerated)
            .dispatch_with_raw_qpack(
                &bridge,
                request(),
                fixture.context(),
                Some(raw_qpack),
                Default::default(),
            )
            .await
            .unwrap();
        let peer_ip = fixture.context().peer.ip();
        let now = std::time::Instant::now();
        // 3. Direct raw-QPACK probe hits with zero Request/HeaderMap allocation.
        let mut seen = None;
        let hit = crate::pipeline::probe_borrowed_h3_raw_memo(
            &fixture.state,
            "http",
            peer_ip,
            false,
            false,
            raw_qpack,
            now,
            &mut |headers, body, _date_override| {
                assert!(headers.contains_key(http::header::DATE));
                seen = Some(body.clone());
                true
            },
        );
        assert!(hit, "exact raw QPACK bytes must hit H3_RAW_MEMO_HINTS");
        assert_eq!(seen.as_deref(), Some(&b"raw qpack fast path"[..]));

        // 4. Guard checks: different bytes, different listener, different client-cert,
        // or declined visitor must never hit.
        assert!(!crate::pipeline::probe_borrowed_h3_raw_memo(
            &fixture.state,
            "http",
            peer_ip,
            false,
            false,
            b"\x00\x00\xd1\xd7\xc1",
            now,
            &mut |_, _, _| true,
        ));
        assert!(!crate::pipeline::probe_borrowed_h3_raw_memo(
            &fixture.state,
            "other-listener",
            peer_ip,
            false,
            false,
            raw_qpack,
            now,
            &mut |_, _, _| true,
        ));
        assert!(!crate::pipeline::probe_borrowed_h3_raw_memo(
            &fixture.state,
            "http",
            peer_ip,
            false,
            true,
            raw_qpack,
            now,
            &mut |_, _, _| true,
        ));
        assert!(!crate::pipeline::probe_borrowed_h3_raw_memo(
            &fixture.state,
            "http",
            peer_ip,
            false,
            false,
            raw_qpack,
            now,
            &mut |_, _, _| false,
        ));
    }

    #[test]
    fn h3_early_bridge_script_skips_uncached_php_and_keeps_static_on_core() {
        let fixture = Fixture::new(b"static-body");
        fixture
            .state
            .early_bridge
            .set_mode(crate::pipeline::early_bridge::Mode::Scripts);
        let php_req = http::Request::builder()
            .version(http::Version::HTTP_3)
            .uri("/bench.php?n=50")
            .header(http::header::HOST, "canon.test")
            .body(hj_core::empty_incoming())
            .unwrap();
        assert!(
            crate::pipeline::h3_should_early_bridge_script(&fixture.state, "http", &php_req),
            "uncached H3 .php request must early-bridge before on-core rewrite"
        );
        assert!(
            !crate::pipeline::h3_should_early_bridge_script(&fixture.state, "http", &request()),
            "static asset request must stay on the on-core H3 fast path"
        );
    }
}
