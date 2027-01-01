//! Real HTTP/2 backends exercise RPC forwarding and connection cancellation.

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http_body::{Body as HttpBody, Frame};
use http_body_util::BodyExt;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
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

/// Named, as a configured backend is: those without a name share a few dials among all tests.
fn target(address: std::net::SocketAddr) -> ProxyTarget {
    let mut target = ProxyTarget::parse_url(&format!("h2://{address}")).unwrap();
    target.name = Some("rpc".into());
    target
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
    let target = target(address);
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
    let target = target(address);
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
    let target = target(address);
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
    let target = target(address);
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
    let mut target = target(address);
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
        let mut target = target(address);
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
        let mut target = target(address);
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
        let slow = slow.await.unwrap().unwrap();
        assert_eq!(slow.headers()["grpc-status"], "4");
        assert_eq!(fast().await.headers()["grpc-status"], "0");
        server.abort();
        let _ = server.await;
    })
    .await
    .expect("a timed out RPC must not replace a healthy shared session");
}

async fn until(condition: impl Fn() -> bool) {
    while !condition() {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

/// What passes between HTTPJet and the connections of a [`numbered_backend`].
#[derive(Default)]
struct Wire {
    /// Per connection: `P` for a PING to the backend, `R` for HEADERS and `D` for DATA from it.
    frames: parking_lot::Mutex<Vec<String>>,
    /// Nothing more comes back on the connections below this number. They stay open.
    dead: AtomicUsize,
    /// Keeps the answers to PINGs, and what follows them, on their way.
    hold_pongs: AtomicBool,
    /// Calls that reached the backend's side.
    calls: AtomicUsize,
}

impl Wire {
    fn frames(&self, connection: usize) -> String {
        self.frames.lock()[connection].clone()
    }

    async fn pass(
        &self,
        connection: usize,
        mut from: impl AsyncRead + Unpin,
        mut to: impl AsyncWrite + Unpin,
        to_backend: bool,
    ) -> std::io::Result<()> {
        if to_backend {
            let mut preface = [0; 24];
            from.read_exact(&mut preface).await?;
            to.write_all(&preface).await?;
        }
        loop {
            let mut frame = vec![0; 9];
            from.read_exact(&mut frame).await?;
            let length = u32::from_be_bytes([0, frame[0], frame[1], frame[2]]) as usize;
            frame.resize(9 + length, 0);
            from.read_exact(&mut frame[9..]).await?;
            match (to_backend, frame[3], frame[4] & 1) {
                (true, 6, 0) => self.frames.lock()[connection].push('P'),
                (false, 0, _) => self.frames.lock()[connection].push('D'),
                (false, 1, _) => self.frames.lock()[connection].push('R'),
                (true, 1, _) => drop(self.calls.fetch_add(1, Ordering::Relaxed)),
                (false, 6, 1) => until(|| !self.hold_pongs.load(Ordering::Relaxed)).await,
                _ => {}
            }
            if to_backend || connection >= self.dead.load(Ordering::Relaxed) {
                to.write_all(&frame).await?;
            }
        }
    }
}

/// A backend that names the connection a call came in on. It never answers `/slow` and resets
/// `/reset`. `/stream` ends when `finish` is notified, and `/pieces` stays open after three DATA
/// frames.
async fn numbered_backend(
    finish: Arc<tokio::sync::Notify>,
) -> (ProxyTarget, Arc<Wire>, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut target = target(listener.local_addr().unwrap());
    target.max_conns = Some(64);
    let wire = Arc::new(Wire::default());
    let seen = wire.clone();
    let server = tokio::spawn(async move {
        let mut number = 0;
        while let Ok((socket, _)) = listener.accept().await {
            seen.frames.lock().push(String::new());
            let (near, far) = tokio::io::duplex(64 * 1024);
            let (from_proxy, to_proxy) = socket.into_split();
            let (from_backend, to_backend) = tokio::io::split(far);
            let wire = seen.clone();
            tokio::spawn(async move { wire.pass(number, from_proxy, to_backend, true).await });
            let wire = seen.clone();
            tokio::spawn(async move { wire.pass(number, from_backend, to_proxy, false).await });
            let connection = number;
            number += 1;
            let finish = finish.clone();
            tokio::spawn(async move {
                let mut conn = h2::server::handshake(near).await.unwrap();
                let (mut held, mut unanswered) = (Vec::new(), Vec::new());
                while let Some(Ok((request, mut reply))) = conn.accept().await {
                    let path = request.uri().path().to_string();
                    let response = http::Response::builder()
                        .header("content-type", "application/grpc")
                        .header("x-connection", connection);
                    // A request dropped before its end arrived would be reset after its answer.
                    held.push(request);
                    if path == "/slow" {
                        unanswered.push(reply);
                    } else if path == "/reset" {
                        reply.send_reset(h2::Reason::CANCEL);
                    } else if path == "/stream" || path == "/pieces" {
                        let mut stream = reply
                            .send_response(response.body(()).unwrap(), false)
                            .unwrap();
                        if path == "/pieces" {
                            for _ in 0..3 {
                                stream.send_data(Bytes::from_static(b"x"), false).unwrap();
                            }
                        }
                        let finish = finish.clone();
                        tokio::spawn(async move {
                            finish.notified().await;
                            let trailers = status("0").into_trailers().unwrap();
                            stream.send_trailers(trailers).unwrap();
                        });
                    } else {
                        let response = response.header("grpc-status", "0").body(()).unwrap();
                        reply.send_response(response, true).unwrap();
                    }
                }
            });
        }
    });
    (target, wire, server)
}

fn shared_proxy() -> Arc<Proxy> {
    let mut proxy = Proxy::new();
    proxy.set_shared_grpc(true);
    Arc::new(proxy)
}

async fn call(
    proxy: Arc<Proxy>,
    target: ProxyTarget,
    path: &'static str,
    timeout: &str,
) -> Result<Response, crate::HandlerError> {
    let mut context = crate::tests::ctx("192.0.2.1", false);
    context.protocol = hj_core::Proto::Http2;
    let mut request = rpc(path, crate::empty_stream_body());
    let timeout = timeout.parse().unwrap();
    request.headers_mut().insert("grpc-timeout", timeout);
    proxy.forward(&context, request, &target, None).await
}

/// A call whose client leaves as soon as `reached`.
async fn leaves_when(
    proxy: &Arc<Proxy>,
    target: &ProxyTarget,
    path: &'static str,
    reached: impl Fn() -> bool,
) {
    let call = tokio::spawn(call(proxy.clone(), target.clone(), path, "20S"));
    until(reached).await;
    call.abort();
    assert!(call.await.is_err(), "nobody answers it");
}

/// A call that was sent and ends without an answer.
async fn unanswered(proxy: &Arc<Proxy>, target: &ProxyTarget, wire: &Wire) {
    let calls = wire.calls.load(Ordering::Relaxed);
    let sent = || wire.calls.load(Ordering::Relaxed) > calls;
    leaves_when(proxy, target, "/slow", sent).await;
}

/// A call that is answered, and the connection it used.
async fn answered(proxy: &Arc<Proxy>, target: &ProxyTarget, path: &str) -> (Response, usize) {
    let request = rpc(path, crate::empty_stream_body());
    let response = forward(proxy.clone(), target.clone(), request).await;
    let connection = response.headers()["x-connection"].to_str().unwrap();
    let connection = connection.parse().unwrap();
    (response, connection)
}

async fn trailing_status(response: Response) -> String {
    let Body::Stream(body) = response.into_body() else {
        panic!("missing running response")
    };
    let trailers = body.collect().await.unwrap().trailers().cloned().unwrap();
    trailers["grpc-status"].to_str().unwrap().to_owned()
}

#[tokio::test]
async fn new_shared_calls_leave_a_peer_that_stopped_answering() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let (target, wire, server) = numbered_backend(Arc::default()).await;
        let proxy = shared_proxy();
        assert_eq!(answered(&proxy, &target, "/fast").await.1, 0);
        wire.dead.store(1, Ordering::Relaxed);
        unanswered(&proxy, &target, &wire).await;
        // Its deadline ends while the session is being checked. The next call goes on waiting.
        let second = call(proxy.clone(), target.clone(), "/fast", "50m").await;
        assert_eq!(second.unwrap().headers()["grpc-status"], "4");
        assert_eq!(answered(&proxy, &target, "/fast").await.1, 1);
        assert_eq!(wire.frames(0), "PRP");
        server.abort();
    })
    .await
    .expect("a silent peer must not hold the calls that follow");
}

#[tokio::test]
async fn slow_calls_between_answered_ones_keep_the_shared_session() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let (target, wire, server) = numbered_backend(Arc::default()).await;
        let proxy = shared_proxy();
        assert_eq!(answered(&proxy, &target, "/fast").await.1, 0);
        for _ in 0..4 {
            unanswered(&proxy, &target, &wire).await;
            assert_eq!(answered(&proxy, &target, "/fast").await.1, 0);
        }
        assert_eq!(wire.frames(0), "PRPRPRPRPR");
        server.abort();
    })
    .await
    .expect("a slow call must not stall the session");
}

/// gRPC servers close a connection for its third PING without a HEADERS or DATA frame of theirs
/// in between, not counting its first. A call that they reset changes nothing about that.
#[tokio::test]
async fn a_peer_gets_one_ping_until_it_responds() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let (target, wire, server) = numbered_backend(Arc::default()).await;
        let proxy = shared_proxy();
        for frames in ["PRP", "PRPRP"] {
            assert_eq!(answered(&proxy, &target, "/fast").await.1, 0);
            for _ in 0..4 {
                unanswered(&proxy, &target, &wire).await;
                let reset = call(proxy.clone(), target.clone(), "/reset", "20S").await;
                assert!(matches!(reset, Err(crate::HandlerError::BadGateway(_))));
            }
            assert_eq!(wire.frames(0), frames);
        }
        assert_eq!(wire.frames.lock().len(), 1, "the peer is alive");
        server.abort();
    })
    .await
    .expect("calls that are reset must not stall the session");
}

/// A peer that answered its PING and no call since is trusted for a second. Without that, short
/// deadlines would open one connection after the other.
#[tokio::test]
async fn a_peer_that_answers_only_pings_is_left_after_a_second_of_silence() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let finish = Arc::new(tokio::sync::Notify::new());
        let (target, wire, server) = numbered_backend(finish.clone()).await;
        let proxy = shared_proxy();
        let (running, connection) = answered(&proxy, &target, "/stream").await;
        assert_eq!(connection, 0);
        for _ in 0..4 {
            unanswered(&proxy, &target, &wire).await;
        }
        assert_eq!(wire.frames(0), "PRP");
        assert_eq!(wire.frames.lock().len(), 1);
        tokio::time::sleep(Duration::from_millis(1100)).await;
        assert_eq!(answered(&proxy, &target, "/fast").await.1, 1);
        finish.notify_one();
        assert_eq!(trailing_status(running).await, "0");
        assert_eq!(wire.frames(0), "PRPR");
        server.abort();
    })
    .await
    .expect("the first session must live until its last call ends");
}

#[tokio::test]
async fn calls_that_meet_a_session_in_doubt_together_share_one_ping() {
    for dead in [false, true] {
        tokio::time::timeout(Duration::from_secs(20), async {
            let (target, wire, server) = numbered_backend(Arc::default()).await;
            let proxy = shared_proxy();
            assert_eq!(answered(&proxy, &target, "/fast").await.1, 0);
            wire.dead.store(usize::from(dead), Ordering::Relaxed);
            unanswered(&proxy, &target, &wire).await;
            let mut calls = tokio::task::JoinSet::new();
            for _ in 0..50 {
                let (proxy, target) = (proxy.clone(), target.clone());
                calls.spawn(async move { answered(&proxy, &target, "/fast").await.1 });
            }
            let connections = calls.join_all().await;
            assert_eq!(connections, [usize::from(dead); 50]);
            let responses = "R".repeat(50);
            if dead {
                assert_eq!(wire.frames(0), "PRP");
                assert_eq!(wire.frames(1), format!("P{responses}"));
            } else {
                assert_eq!(wire.frames(0), format!("PRP{responses}"));
            }
            assert_eq!(wire.frames.lock().len(), 1 + usize::from(dead));
            server.abort();
        })
        .await
        .expect("one check must do for all of them");
    }
}

/// A call can leave before its PING is answered, so that nobody takes the answer. The next check
/// must wait for an answer of its own.
#[tokio::test]
async fn an_old_ping_answer_says_nothing_about_the_peer() {
    for dead in [false, true] {
        tokio::time::timeout(Duration::from_secs(20), async {
            let finish = Arc::new(tokio::sync::Notify::new());
            let (target, wire, server) = numbered_backend(finish.clone()).await;
            let proxy = shared_proxy();
            let (running, _) = answered(&proxy, &target, "/stream").await;
            unanswered(&proxy, &target, &wire).await;
            wire.hold_pongs.store(true, Ordering::Relaxed);
            leaves_when(&proxy, &target, "/fast", || wire.frames(0) == "PRP").await;
            wire.hold_pongs.store(false, Ordering::Relaxed);
            finish.notify_one();
            assert_eq!(trailing_status(running).await, "0");
            wire.dead.store(usize::from(dead), Ordering::Relaxed);
            unanswered(&proxy, &target, &wire).await;
            let (_, connection) = answered(&proxy, &target, "/fast").await;
            assert_eq!(connection, usize::from(dead));
            assert_eq!(wire.frames(0), if dead { "PRPRP" } else { "PRPRPR" });
            server.abort();
        })
        .await
        .expect("only the first call may be lost to the dead peer");
    }
}

#[tokio::test]
async fn frames_that_are_read_late_are_no_sign_of_life() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let (target, wire, server) = numbered_backend(Arc::default()).await;
        let proxy = shared_proxy();
        let (pieces, _) = answered(&proxy, &target, "/pieces").await;
        let Body::Stream(mut pieces) = pieces.into_body() else {
            panic!("missing running response")
        };
        until(|| wire.frames(0) == "PRDDD").await;
        // Its answer comes after them.
        assert_eq!(answered(&proxy, &target, "/fast").await.1, 0);
        wire.dead.store(1, Ordering::Relaxed);
        unanswered(&proxy, &target, &wire).await;
        assert!(pieces.frame().await.unwrap().unwrap().is_data());
        assert_eq!(answered(&proxy, &target, "/fast").await.1, 1);
        server.abort();
    })
    .await
    .expect("the calls after the first must leave the dead peer");
}

/// A backend that ends calls without a status, as their path says, or never. Those below `/head`
/// get a response head first.
async fn ending_backend() -> (ProxyTarget, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut target = target(listener.local_addr().unwrap());
    target.max_conns = Some(64);
    let server = tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            // Or a reset waits for the acknowledgment of the head.
            socket.set_nodelay(true).unwrap();
            tokio::spawn(async move {
                let mut conn = h2::server::handshake(socket).await.unwrap();
                while let Some(Ok((request, mut reply))) = conn.accept().await {
                    let path = request.uri().path().to_string();
                    let head = http::Response::builder()
                        .header("content-type", "application/grpc")
                        .body(())
                        .unwrap();
                    tokio::spawn(async move {
                        let _request = request;
                        match path.as_str() {
                            "/end" => drop(reply.send_response(head, true).unwrap()),
                            "/cancel" => reply.send_reset(h2::Reason::CANCEL),
                            "/fail" => reply.send_reset(h2::Reason::INTERNAL_ERROR),
                            "/never" => std::future::pending().await,
                            _ => {
                                let mut stream = reply.send_response(head, false).unwrap();
                                // A reset overtakes a head that was not written yet.
                                tokio::time::sleep(Duration::from_millis(1)).await;
                                match path.as_str() {
                                    "/head/end" => stream.send_data(Bytes::new(), true).unwrap(),
                                    "/head/cancel" => stream.send_reset(h2::Reason::CANCEL),
                                    "/head/fail" => stream.send_reset(h2::Reason::INTERNAL_ERROR),
                                    _ => std::future::pending().await,
                                }
                            }
                        }
                    });
                }
            });
        }
    });
    (target, server)
}

/// The status of a call that has `left` until its deadline, unless it ends with an error.
async fn status_of(
    proxy: &Proxy,
    target: &ProxyTarget,
    path: &str,
    upload: StreamBody,
    left: Duration,
) -> Option<String> {
    let mut context = crate::tests::ctx("192.0.2.1", false);
    context.protocol = hj_core::Proto::Http2;
    let mut request = rpc(path, upload);
    let deadline = hj_core::grpc::Deadline(std::time::Instant::now() + left);
    request.extensions_mut().insert(deadline);
    let response = proxy.forward(&context, request, target, None).await.ok()?;
    let (head, body) = response.into_parts();
    let trailers = match body {
        Body::Stream(body) => body.collect().await.ok()?.trailers().cloned().unwrap(),
        _ => head.headers,
    };
    Some(trailers["grpc-status"].to_str().unwrap().to_owned())
}

/// gRPC servers keep the deadline as well, and our timer may be later than theirs. grpc-go then
/// resets the call with CANCEL, which hyper reports as the end of the response.
#[tokio::test]
async fn a_call_that_its_backend_ends_at_the_deadline_has_missed_it() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let (target, server) = ending_backend().await;
        for shared in [false, true] {
            let mut proxy = Proxy::new();
            proxy.set_shared_grpc(shared);
            for path in ["/end", "/cancel", "/fail"] {
                for path in [path.to_owned(), format!("/head{path}")] {
                    let call = |left| {
                        let upload = crate::empty_stream_body();
                        status_of(&proxy, &target, &path, upload, Duration::from_millis(left))
                    };
                    assert_eq!(call(20_000).await, None, "{path} long before the deadline");
                    if path.ends_with("/fail") {
                        // It stays a failure. An answer after the deadline says nothing.
                        while call(4).await.is_some() {}
                    } else {
                        assert_eq!(call(4).await.as_deref(), Some("4"), "{path}");
                    }
                }
            }
        }
        server.abort();
    })
    .await
    .expect("every call must end at once");
}

/// The upload ends at the deadline too, and with several threads it can be the first to do so.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_call_that_misses_its_deadline_while_it_uploads_gets_that_status() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let (target, server) = ending_backend().await;
        for shared in [false, true] {
            let mut proxy = Proxy::new();
            proxy.set_shared_grpc(shared);
            let proxy = Arc::new(proxy);
            for path in ["/never", "/head/never"].repeat(5) {
                let mut calls = tokio::task::JoinSet::new();
                for _ in 0..10 {
                    let (proxy, target) = (proxy.clone(), target.clone());
                    calls.spawn(async move {
                        let (_sender, upload) = channel(None);
                        status_of(&proxy, &target, path, upload, Duration::from_millis(50)).await
                    });
                }
                for status in calls.join_all().await {
                    assert_eq!(status.as_deref(), Some("4"), "shared: {shared}, {path}");
                }
            }
        }
        server.abort();
    })
    .await
    .expect("every call must end at its deadline");
}
