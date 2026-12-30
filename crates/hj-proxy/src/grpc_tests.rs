//! Real HTTP/2 backends exercise RPC forwarding and connection cancellation.

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http_body::{Body as HttpBody, Frame};
use http_body_util::BodyExt;
use tokio::sync::mpsc;

use crate::{Body, BoxError, Proxy, ProxyTarget, Request, Response, StreamBody};

struct Frames {
    receiver: mpsc::Receiver<Result<Frame<Bytes>, BoxError>>,
    dropped: Option<Arc<AtomicBool>>,
}

impl Drop for Frames {
    fn drop(&mut self) {
        if let Some(dropped) = &self.dropped {
            dropped.store(true, Ordering::Release);
        }
    }
}

impl HttpBody for Frames {
    type Data = Bytes;
    type Error = BoxError;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        self.receiver.poll_recv(cx)
    }
}

fn channel(
    dropped: Option<Arc<AtomicBool>>,
) -> (mpsc::Sender<Result<Frame<Bytes>, BoxError>>, StreamBody) {
    let (sender, receiver) = mpsc::channel(8);
    (sender, Frames { receiver, dropped }.boxed())
}

fn status(value: &str) -> Frame<Bytes> {
    let mut headers = http::HeaderMap::new();
    headers.insert("grpc-status", value.parse().unwrap());
    headers.insert("x-rpc-result", "retained".parse().unwrap());
    Frame::trailers(headers)
}

fn rpc(path: &str, body: StreamBody) -> Request {
    http::Request::builder()
        .method("POST")
        .version(http::Version::HTTP_2)
        .uri(path)
        .header("host", "rpc.test")
        .header("content-type", "application/grpc+json")
        .header("te", "trailers")
        .body(body)
        .unwrap()
}

async fn backend() -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    backend_with_window(65535).await
}

async fn backend_with_window(window: u32) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut server =
                    hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new());
                server.initial_stream_window_size(window);
                let service = hyper::service::service_fn(
                    |mut request: hyper::Request<hyper::body::Incoming>| async move {
                        let path = request.uri().path().to_string();
                        if path == "/trailers-only" {
                            return Ok::<_, std::convert::Infallible>(
                                hyper::Response::builder()
                                    .header("content-type", "application/grpc+json")
                                    .header("grpc-status", "7")
                                    .body(crate::empty_stream_body())
                                    .unwrap(),
                            );
                        }
                        let (sender, response) = channel(None);
                        if path == "/stalled" {
                            tokio::spawn(async move {
                                // Hold both halves open, independently of body consumption.
                                let _request = request;
                                let _response = sender;
                                std::future::pending::<()>().await;
                            });
                        } else if path == "/bidi" {
                            tokio::spawn(async move {
                                while let Some(frame) = request.body_mut().frame().await {
                                    let frame = frame.unwrap();
                                    if frame.is_data() && sender.send(Ok(frame)).await.is_err() {
                                        return;
                                    }
                                }
                                let _ = sender.send(Ok(status("0"))).await;
                            });
                        } else {
                            let mut bytes = request.into_body().collect().await.unwrap().to_bytes();
                            if path == "/missing-status" {
                                bytes = Bytes::from_static(b"\0\0\0\0\x02{}");
                            }
                            tokio::spawn(async move {
                                let chunks = if path == "/server-stream" { 3 } else { 1 };
                                for _ in 0..chunks {
                                    if sender.send(Ok(Frame::data(bytes.clone()))).await.is_err() {
                                        return;
                                    }
                                }
                                if path != "/missing-status" {
                                    let _ = sender
                                        .send(Ok(status(if path == "/bad-status" {
                                            "invalid"
                                        } else {
                                            "0"
                                        })))
                                        .await;
                                }
                            });
                        }
                        Ok::<_, std::convert::Infallible>(
                            hyper::Response::builder()
                                .header("content-type", "application/grpc+json")
                                .body(response)
                                .unwrap(),
                        )
                    },
                );
                let _ = server
                    .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    (address, task)
}

async fn forward(proxy: Arc<Proxy>, target: ProxyTarget, request: Request) -> Response {
    let mut context = crate::tests::ctx("192.0.2.1", false);
    context.protocol = hj_core::Proto::Http2;
    proxy
        .forward(&context, request, &target, None)
        .await
        .unwrap()
}

#[tokio::test]
async fn unary_server_and_client_streaming_preserve_messages_and_final_status() {
    let (address, server) = backend().await;
    let target = ProxyTarget::parse_url(&format!("h2://{address}")).unwrap();
    let proxy = Arc::new(Proxy::new());
    let first = Bytes::from_static(b"\0\0\0\0\x02{}");
    for path in ["/unary", "/server-stream", "/client-stream"] {
        let (sender, request) = channel(None);
        sender.send(Ok(Frame::data(first.clone()))).await.unwrap();
        if path == "/client-stream" {
            sender.send(Ok(Frame::data(first.clone()))).await.unwrap();
        }
        drop(sender);
        let response = forward(proxy.clone(), target.clone(), rpc(path, request)).await;
        assert!(
            response.headers()[http::header::CACHE_CONTROL]
                .to_str()
                .unwrap()
                .contains("no-transform")
        );
        let Body::Stream(body) = response.into_body() else {
            panic!("RPC body must stream");
        };
        let collected = body.collect().await.unwrap();
        assert_eq!(collected.trailers().unwrap()["grpc-status"], "0");
        assert_eq!(collected.trailers().unwrap()["x-rpc-result"], "retained");
        let copies = match path {
            "/server-stream" => 3,
            "/client-stream" => 2,
            _ => 1,
        };
        assert_eq!(collected.to_bytes(), first.repeat(copies));
    }
    server.abort();
}

#[tokio::test]
async fn bidi_response_arrives_before_request_eof_and_status_finishes_the_call() {
    let (address, server) = backend().await;
    let target = ProxyTarget::parse_url(&format!("h2://{address}")).unwrap();
    let (sender, request) = channel(None);
    let response = tokio::time::timeout(
        Duration::from_secs(2),
        forward(Arc::new(Proxy::new()), target, rpc("/bidi", request)),
    )
    .await
    .unwrap();
    let Body::Stream(mut body) = response.into_body() else {
        panic!("RPC body must stream");
    };
    let message = Bytes::from_static(b"\0\0\0\0\x02{}");
    sender.send(Ok(Frame::data(message.clone()))).await.unwrap();
    let echoed = tokio::time::timeout(Duration::from_secs(2), body.frame())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(echoed.into_data().unwrap(), message);
    drop(sender);
    let remaining = body.collect().await.unwrap();
    assert_eq!(remaining.trailers().unwrap()["grpc-status"], "0");
    server.abort();
}

/// #1497: the upload's inactivity limit ended a call that only listens.
#[tokio::test]
async fn a_quiet_upload_does_not_end_a_call_that_has_answered() {
    let (address, server) = backend().await;
    let target = ProxyTarget::parse_url(&format!("h2://{address}")).unwrap();
    let message = Bytes::from_static(b"\0\0\0\0\x02{}");
    for shared in [false, true] {
        let mut proxy = Proxy::new();
        proxy.set_shared_grpc(shared);
        let (sender, request) = channel(None);
        let response = forward(Arc::new(proxy), target.clone(), rpc("/bidi", request)).await;
        let Body::Stream(mut body) = response.into_body() else {
            panic!("RPC body must stream");
        };
        tokio::time::pause();
        tokio::time::advance(crate::BODY_INACTIVITY_TIMEOUT * 3).await;
        tokio::time::resume();
        sender.send(Ok(Frame::data(message.clone()))).await.unwrap();
        let echoed = tokio::time::timeout(Duration::from_secs(2), body.frame())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(echoed.into_data().unwrap(), message, "shared {shared}");
        drop(sender);
        assert!(body.collect().await.unwrap().trailers().is_some());
    }
    server.abort();
}

#[tokio::test]
async fn trailers_only_errors_are_preserved_and_missing_or_invalid_status_is_an_error() {
    let (address, server) = backend().await;
    let target = ProxyTarget::parse_url(&format!("h2://{address}")).unwrap();
    let proxy = Arc::new(Proxy::new());
    for path in ["/trailers-only", "/missing-status", "/bad-status"] {
        let (sender, request) = channel(None);
        drop(sender);
        let response = forward(proxy.clone(), target.clone(), rpc(path, request)).await;
        if path == "/trailers-only" {
            assert_eq!(response.headers()["grpc-status"], "7");
            assert!(matches!(response.into_body(), Body::Empty));
        } else {
            let Body::Stream(body) = response.into_body() else {
                panic!("RPC body must stream");
            };
            assert!(body.collect().await.is_err());
        }
    }
    server.abort();
}

#[tokio::test]
async fn response_drop_cancels_upload_and_releases_its_backend_permit() {
    let (address, server) = backend_with_window(0).await;
    let mut target = ProxyTarget::parse_url(&format!("h2://{address}")).unwrap();
    target.max_conns = Some(1);
    let proxy = Arc::new(Proxy::new());
    let dropped = Arc::new(AtomicBool::new(false));
    let (sender, request) = channel(Some(dropped.clone()));
    sender
        .send(Ok(Frame::data(Bytes::from_static(b"\0\0\0\0\x02{}"))))
        .await
        .unwrap();
    let _sender = sender;
    let response = forward(proxy.clone(), target.clone(), rpc("/stalled", request)).await;
    drop(response);
    tokio::time::timeout(Duration::from_secs(2), async {
        while !dropped.load(Ordering::Acquire) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let (sender, request) = channel(None);
    drop(sender);
    let response = forward(proxy, target, rpc("/trailers-only", request)).await;
    assert_eq!(response.headers()["grpc-status"], "7");
    server.abort();
}

#[tokio::test]
async fn multiplexed_cancellation_resets_one_flow_blocked_stream() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (reset_tx, reset_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut conn = h2::server::Builder::new()
                .initial_window_size(0)
                .handshake::<_, Bytes>(socket)
                .await
                .unwrap();
            let mut reset_tx = Some(reset_tx);
            while let Some(Ok((request, mut reply))) = conn.accept().await {
                let head = http::Response::builder()
                    .header("content-type", "application/grpc")
                    .body(())
                    .unwrap();
                let mut stream = reply.send_response(head, false).unwrap();
                if request.uri().path() == "/blocked" {
                    let tx = reset_tx.take().unwrap();
                    tokio::spawn(async move {
                        let _request = request;
                        tx.send(
                            std::future::poll_fn(|cx| stream.poll_reset(cx))
                                .await
                                .unwrap(),
                        )
                        .unwrap();
                    });
                } else {
                    let mut trailers = http::HeaderMap::new();
                    trailers.insert("grpc-status", "0".parse().unwrap());
                    stream.send_trailers(trailers).unwrap();
                }
            }
        });
        let mut target = ProxyTarget::parse_url(&format!("h2://{address}")).unwrap();
        target.max_conns = Some(2);
        let mut proxy = Proxy::new();
        proxy.set_shared_grpc(true);
        let proxy = Arc::new(proxy);
        let dropped = Arc::new(AtomicBool::new(false));
        let (blocked_sender, request) = channel(Some(dropped.clone()));
        blocked_sender
            .send(Ok(Frame::data(Bytes::from_static(b"\0\0\0\0\x02{}"))))
            .await
            .unwrap();
        let held = forward(proxy.clone(), target.clone(), rpc("/blocked", request)).await;
        let (other_sender, request) = channel(None);
        drop(other_sender);
        let other = forward(proxy.clone(), target.clone(), rpc("/other", request)).await;
        drop(held);
        assert_eq!(reset_rx.await.unwrap(), h2::Reason::CANCEL);
        let Body::Stream(other) = other.into_body() else {
            panic!("missing surviving response")
        };
        assert_eq!(
            other.collect().await.unwrap().trailers().unwrap()["grpc-status"],
            "0"
        );
        while !dropped.load(Ordering::Acquire) {
            tokio::task::yield_now().await;
        }
        drop(blocked_sender);
        let (sender, request) = channel(None);
        drop(sender);
        let response = forward(proxy, target, rpc("/next", request)).await;
        let Body::Stream(body) = response.into_body() else {
            panic!("missing subsequent response")
        };
        assert_eq!(
            body.collect().await.unwrap().trailers().unwrap()["grpc-status"],
            "0"
        );
        server.abort();
    })
    .await
    .expect("one socket must carry all three calls and observe one reset");
}

#[tokio::test]
async fn shared_rpc_deadline_leaves_a_healthy_sibling_on_the_same_connection() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (started, ready) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            // Only a single TCP connection is accepted for all three calls.
            let (socket, _) = listener.accept().await.unwrap();
            let mut conn = h2::server::handshake(socket).await.unwrap();
            let mut started = Some(started);
            let mut held = None;
            while let Some(Ok((request, mut reply))) = conn.accept().await {
                if request.uri().path() == "/slow" {
                    held = Some((request, reply));
                    started.take().unwrap().send(()).unwrap();
                } else {
                    let response = http::Response::builder()
                        .header("content-type", "application/grpc")
                        .header("grpc-status", "0")
                        .body(())
                        .unwrap();
                    reply.send_response(response, true).unwrap();
                }
            }
            drop(held);
        });
        let mut proxy = Proxy::new();
        proxy.set_shared_grpc(true);
        let proxy = Arc::new(proxy);
        let mut target = ProxyTarget::parse_url(&format!("h2://{address}")).unwrap();
        target.max_conns = Some(2);
        let slow = tokio::spawn({
            let proxy = proxy.clone();
            let target = target.clone();
            async move {
                let mut context = crate::tests::ctx("192.0.2.1", false);
                context.protocol = hj_core::Proto::Http2;
                let mut request = rpc("/slow", crate::empty_stream_body());
                request
                    .headers_mut()
                    .insert("grpc-timeout", "350m".parse().unwrap());
                proxy.forward(&context, request, &target, None).await
            }
        });
        ready.await.unwrap();
        let fast = || {
            forward(
                proxy.clone(),
                target.clone(),
                rpc("/fast", crate::empty_stream_body()),
            )
        };
        assert_eq!(fast().await.headers()["grpc-status"], "0");
        assert!(matches!(
            slow.await.unwrap(),
            Err(crate::HandlerError::GatewayTimeout)
        ));
        assert_eq!(fast().await.headers()["grpc-status"], "0");
        server.abort();
        let _ = server.await;
    })
    .await
    .expect("a timed out RPC must not replace a healthy shared session");
}
