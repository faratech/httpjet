//! Public wire entry points must dispatch and echo RPCs before request EOF.

use std::collections::HashMap;
use std::future::Future;
use std::io::{Read, Write};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use hj_core::{Body, Request, Response};
use hj_h2::{frame, hpack, server};
use http_body::Body as HttpBody;
use http_body_util::BodyExt;

struct Echo {
    input: hj_core::IncomingBody,
    finished: bool,
}

impl HttpBody for Echo {
    type Data = Bytes;
    type Error = hj_core::BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
        if self.finished {
            return Poll::Ready(None);
        }
        match Pin::new(&mut self.input).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) if frame.is_data() => Poll::Ready(Some(Ok(frame))),
            Poll::Ready(Some(Ok(frame))) => {
                let mut fields = frame.into_trailers().unwrap();
                fields.insert("grpc-status", "0".parse().unwrap());
                self.finished = true;
                Poll::Ready(Some(Ok(http_body::Frame::trailers(fields))))
            }
            Poll::Ready(None) => {
                self.finished = true;
                let mut fields = http::HeaderMap::new();
                fields.insert("grpc-status", "0".parse().unwrap());
                Poll::Ready(Some(Ok(http_body::Frame::trailers(fields))))
            }
            other => other,
        }
    }
}

/// `/late` and `/late-trailers` end a call as the proxy does, with a status a moment after its
/// deadline. `/big` is a download that fills the socket.
fn service(request: Request) -> Pin<Box<dyn Future<Output = Response> + Send>> {
    let path = request.uri().path().to_owned();
    if path == "/big" {
        let body = Body::Full(vec![0; 32 << 20].into());
        return Box::pin(std::future::ready(Response::new(body)));
    }
    if path == "/big-2m" {
        let body = Body::Full(vec![0; 2 << 20].into());
        return Box::pin(std::future::ready(Response::new(body)));
    }
    if !path.starts_with("/late") {
        return Box::pin(respond(request));
    }
    let deadline = request.extensions().get::<hj_core::grpc::Deadline>();
    let end = deadline.unwrap().0 + Duration::from_millis(5);
    let (over, ended) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        std::thread::sleep(end.saturating_duration_since(Instant::now()));
        let _ = over.send(());
    });
    let mut status = http::HeaderMap::new();
    status.insert("grpc-status", "4".parse().unwrap());
    Box::pin(async move {
        let _request = request;
        let mut response = Response::new(Body::Empty);
        if path == "/late" {
            let _ = ended.await;
            *response.headers_mut() = status;
        } else {
            let trailers = futures_util::stream::once(async move {
                let _ = ended.await;
                Ok(http_body::Frame::trailers(status))
            });
            *response.body_mut() = Body::Stream(http_body_util::StreamBody::new(trailers).boxed());
        }
        response
    })
}

fn respond(request: Request) -> std::future::Ready<Response> {
    if request.method() == http::Method::GET {
        let mut response = hj_core::text_response(http::StatusCode::OK, "next");
        response
            .headers_mut()
            .insert("x-after-rpc", "correct-table".parse().unwrap());
        return std::future::ready(response);
    }
    assert!(
        request
            .extensions()
            .get::<hj_core::body::StreamingRequest>()
            .is_some()
    );
    std::future::ready(
        http::Response::builder()
            .header("content-type", "application/grpc+json")
            .body(Body::Stream(
                Echo {
                    input: request.into_body(),
                    finished: false,
                }
                .boxed(),
            ))
            .unwrap(),
    )
}

fn start() -> (
    Client,
    std::thread::JoinHandle<()>,
    Arc<hj_core::budget::BodyBufferBudget>,
) {
    start_with(None)
}

/// `body_limit`: idle timeout and ceiling of a request body.
fn start_with(
    body_limit: Option<Duration>,
) -> (
    Client,
    std::thread::JoinHandle<()>,
    Arc<hj_core::budget::BodyBufferBudget>,
) {
    start_with_streams(body_limit, 2)
}

fn start_with_streams(
    body_limit: Option<Duration>,
    max_concurrent_streams: u32,
) -> (
    Client,
    std::thread::JoinHandle<()>,
    Arc<hj_core::budget::BodyBufferBudget>,
) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let budget = Arc::new(hj_core::budget::BodyBufferBudget::new(128 * 1024));
    let config = server::Config {
        rpc_streaming: true,
        initial_window_size: 16 * 1024,
        max_concurrent_streams,
        body_budget: Some(budget.clone()),
        max_request_body: 1024 * 1024,
        request_body_timeout: body_limit,
        request_body_ceiling: body_limit.unwrap_or(Duration::from_secs(900)),
        conn_idle_timeout: None,
        ..Default::default()
    };
    let task = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        stream.set_nonblocking(true).unwrap();
        monoio::RuntimeBuilder::<monoio::IoUringDriver>::new()
            .enable_timer()
            .build()
            .unwrap()
            .block_on(async {
                server::serve_local(
                    monoio::net::TcpStream::from_std(stream).unwrap(),
                    service,
                    config,
                )
                .await
            })
            .unwrap()
    });
    let stream = std::net::TcpStream::connect(address).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut client = Client {
        stream,
        encoder: hpack::Encoder::new(),
        decoder: hpack::Decoder::new(4096, 65536),
        credits: HashMap::new(),
        sections: Vec::new(),
        path: "/echo",
    };
    client.stream.write_all(hj_h2::conn::PREFACE).unwrap();
    client.send(|wire| frame::write_settings(wire, &[]));
    (client, task, budget)
}

struct Client {
    stream: std::net::TcpStream,
    encoder: hpack::Encoder,
    decoder: hpack::Decoder,
    credits: HashMap<u32, i64>,
    sections: Vec<(u32, bool, Vec<(String, String)>)>,
    path: &'static str,
}

impl Client {
    fn send(&mut self, write: impl FnOnce(&mut Vec<u8>)) {
        let mut wire = Vec::new();
        write(&mut wire);
        self.stream.write_all(&wire).unwrap();
    }

    fn head(&mut self, id: u32, rpc: bool, timeout: &str) {
        let mut block = Vec::new();
        for (name, value) in [
            (":method", if rpc { "POST" } else { "GET" }),
            (":path", self.path),
            (":scheme", "http"),
            (":authority", "rpc.test"),
        ] {
            self.encoder.encode_header(&mut block, name, value);
        }
        if rpc {
            for (name, value) in [
                ("content-type", "application/grpc+json"),
                ("te", "trailers"),
                ("grpc-timeout", timeout),
            ] {
                self.encoder.encode_header(&mut block, name, value);
            }
        }
        self.credits.insert(id, 16 * 1024);
        self.send(|wire| {
            frame::write_frame(
                wire,
                frame::kind::HEADERS,
                frame::flags::END_HEADERS | if rpc { 0 } else { frame::flags::END_STREAM },
                id,
                &block,
            )
        });
    }

    fn read(&mut self) -> (frame::FrameHeader, Vec<u8>) {
        let mut head = [0; frame::FrameHeader::LEN];
        self.stream.read_exact(&mut head).unwrap();
        let head = frame::FrameHeader::parse(&head).unwrap();
        let mut payload = vec![0; head.length as usize];
        self.stream.read_exact(&mut payload).unwrap();
        match head.kind {
            frame::kind::SETTINGS if head.flags & frame::flags::ACK == 0 => {
                self.send(frame::write_settings_ack)
            }
            frame::kind::WINDOW_UPDATE if head.stream_id != 0 => {
                let credit = u32::from_be_bytes(payload[..4].try_into().unwrap()) & 0x7fff_ffff;
                *self.credits.entry(head.stream_id).or_default() += i64::from(credit);
            }
            frame::kind::HEADERS => {
                assert_ne!(head.flags & frame::flags::END_HEADERS, 0);
                let mut fields = Vec::new();
                self.decoder
                    .decode_octets(&payload, |name, value| {
                        fields.push((
                            String::from_utf8_lossy(name).into_owned(),
                            String::from_utf8_lossy(value).into_owned(),
                        ))
                    })
                    .unwrap();
                self.sections.push((
                    head.stream_id,
                    head.flags & frame::flags::END_STREAM != 0,
                    fields,
                ));
            }
            frame::kind::DATA if !payload.is_empty() => self.send(|wire| {
                frame::write_window_update(wire, 0, payload.len() as u32);
                frame::write_window_update(wire, head.stream_id, payload.len() as u32);
            }),
            _ => {}
        }
        if head.kind == frame::kind::DATA && head.flags & frame::flags::END_STREAM != 0 {
            self.sections.push((head.stream_id, true, Vec::new()));
        }
        (head, payload)
    }

    fn headers(&mut self, id: u32, terminal: bool) -> Vec<(String, String)> {
        while !self
            .sections
            .iter()
            .any(|(stream, end, _)| *stream == id && *end == terminal)
        {
            let (head, _) = self.read();
            assert_ne!(head.kind, frame::kind::RST_STREAM);
        }
        self.sections
            .iter()
            .find(|(stream, end, _)| *stream == id && *end == terminal)
            .unwrap()
            .2
            .clone()
    }

    fn echo(&mut self, id: u32, payload: &[u8]) {
        while self.credits[&id] < payload.len() as i64 {
            let (head, _) = self.read();
            assert_ne!(head.kind, frame::kind::RST_STREAM);
        }
        *self.credits.get_mut(&id).unwrap() -= payload.len() as i64;
        self.send(|wire| frame::write_frame(wire, frame::kind::DATA, 0, id, payload));
        let mut echoed = Vec::new();
        while echoed.len() < payload.len() {
            let (head, bytes) = self.read();
            assert_ne!(head.kind, frame::kind::RST_STREAM);
            if head.kind == frame::kind::DATA && head.stream_id == id {
                echoed.extend_from_slice(&bytes);
            }
        }
        assert_eq!(echoed, payload);
    }

    fn finish(mut self, task: std::thread::JoinHandle<()>) {
        self.stream.shutdown(std::net::Shutdown::Write).unwrap();
        let _ = self.stream.read_to_end(&mut Vec::new());
        task.join().unwrap();
    }
}

#[test]
fn uring_rpc_is_bidirectional_and_keeps_hpack_synchronized() {
    let (mut client, server, budget) = start();
    client.head(1, true, "5S");
    client.head(3, true, "5S");
    assert!(
        client
            .headers(1, false)
            .iter()
            .any(|(name, value)| name == ":status" && value == "200")
    );
    client.headers(3, false); // Two receiving RPCs fit the advertised two-stream cap.
    let mut message = vec![0];
    let json = format!("\"{}\"", "x".repeat(16 * 1024 - 7));
    message.extend_from_slice(&(json.len() as u32).to_be_bytes());
    message.extend_from_slice(json.as_bytes());
    assert_eq!(message.len(), 16 * 1024);
    for _ in 0..8 {
        client.echo(1, &message);
    }
    client.echo(3, &[0, 0, 0, 0, 2, b'{', b'}']);
    for id in [1, 3] {
        let mut block = Vec::new();
        client
            .encoder
            .encode_header(&mut block, "x-request-check", "retained");
        client.send(|wire| {
            frame::write_frame(
                wire,
                frame::kind::HEADERS,
                frame::flags::END_HEADERS | frame::flags::END_STREAM,
                id,
                &block,
            )
        });
        let trailers = client.headers(id, true);
        assert!(
            trailers
                .iter()
                .any(|(name, value)| name == "grpc-status" && value == "0")
        );
        assert!(
            trailers
                .iter()
                .any(|(name, value)| name == "x-request-check" && value == "retained")
        );
    }
    client.head(5, false, "");
    let next = client.headers(5, false);
    assert!(
        next.iter()
            .any(|(name, value)| name == "x-after-rpc" && value == "correct-table")
    );
    client.finish(server);
    assert_eq!(budget.in_flight(), 0);
}

/// #1497: a call that mostly listens was reset when its request body idled.
#[test]
fn uring_quiet_rpc_outlives_the_body_limits() {
    let limit = Duration::from_millis(150);
    let (mut client, server, budget) = start_with(Some(limit));
    client.head(1, true, "5S");
    client.headers(1, false);
    let message = [0, 0, 0, 0, 2, b'{', b'}'];
    for _ in 0..2 {
        std::thread::sleep(limit * 2);
        client.echo(1, &message);
    }
    client
        .send(|wire| frame::write_frame(wire, frame::kind::DATA, frame::flags::END_STREAM, 1, b""));
    client.headers(1, true);
    client.finish(server);
    assert_eq!(budget.in_flight(), 0);
}

/// #1505: the call's own handler has answered; a refusal of its trailers is not a second
/// response head.
#[test]
fn uring_rpc_with_oversized_trailers_is_reset() {
    for split in [false, true] {
        let (mut client, server, budget) = start();
        client.head(1, true, "5S");
        client.headers(1, false);
        client.echo(1, &[0, 0, 0, 0, 2, b'{', b'}']);
        // Small on the wire, above the 128 KiB header list limit once decoded: one entry
        // of 3,000 bytes for the dynamic table, and 49 references to it.
        let mut block = b"\x40\x07x-large\x7f\xb9\x16".to_vec();
        block.resize(block.len() + 3000, b'v');
        block.resize(block.len() + 49, 0xbe);
        client.encoder = hpack::Encoder::new();
        let (first, rest) = block.split_at(if split { 100 } else { block.len() });
        client.send(|wire| {
            let end = if split { 0 } else { frame::flags::END_HEADERS };
            let flags = end | frame::flags::END_STREAM;
            frame::write_frame(wire, frame::kind::HEADERS, flags, 1, first);
            if split {
                let flags = frame::flags::END_HEADERS;
                frame::write_frame(wire, frame::kind::CONTINUATION, flags, 1, rest);
            }
        });
        let (head, payload) = loop {
            let (head, payload) = client.read();
            if head.stream_id == 1 && head.kind != frame::kind::WINDOW_UPDATE {
                break (head, payload);
            }
        };
        assert_eq!(head.kind, frame::kind::RST_STREAM, "{:?}", client.sections);
        assert_eq!(payload, frame::error_code::ENHANCE_YOUR_CALM.to_be_bytes());
        client.head(3, false, "");
        client.headers(3, false);
        client.finish(server);
        assert_eq!(budget.in_flight(), 0);
    }
}

/// The reset at a deadline is for a client that takes no data. It must not overtake the answer
/// of a handler that keeps the deadline itself.
#[test]
fn uring_rpc_answer_at_the_deadline_comes_first() {
    for path in ["/late", "/late-trailers"] {
        for busy in [false, true] {
            let (mut client, server, budget) = start();
            let window = (frame::settings::INITIAL_WINDOW_SIZE, i32::MAX as u32);
            client.send(|wire| {
                frame::write_settings(wire, &[window]);
                frame::write_window_update(wire, 0, i32::MAX as u32 - 65_535);
            });
            client.path = path;
            client.head(1, true, "50m");
            let end = frame::flags::END_STREAM;
            client.send(|wire| frame::write_frame(wire, frame::kind::DATA, end, 1, b""));
            if busy {
                // The download blocks the connection until long after the deadline.
                client.path = "/big";
                client.head(3, false, "");
                std::thread::sleep(Duration::from_millis(400));
            }
            let status = client.headers(1, true);
            let missed = ("grpc-status".to_owned(), "4".to_owned());
            assert!(status.contains(&missed), "{path}, busy: {busy}, {status:?}");
            if busy {
                client.headers(3, true); // The end of the download.
            }
            client.finish(server);
            assert_eq!(budget.in_flight(), 0);
        }
    }
}

#[test]
fn uring_rpc_deadline_cancels_a_window_blocked_response() {
    let (mut client, server, budget) = start();
    client.send(|wire| frame::write_settings(wire, &[(frame::settings::INITIAL_WINDOW_SIZE, 0)]));
    client.head(1, true, "100m");
    client.send(|wire| {
        frame::write_frame(
            wire,
            frame::kind::DATA,
            frame::flags::END_STREAM,
            1,
            b"\0\0\0\0\0",
        )
    });
    client.headers(1, false);
    loop {
        let (head, bytes) = client.read();
        if head.kind == frame::kind::RST_STREAM && head.stream_id == 1 {
            assert_eq!(
                u32::from_be_bytes(bytes[..4].try_into().unwrap()),
                frame::error_code::CANCEL
            );
            break;
        }
    }
    client.finish(server);
    assert_eq!(budget.in_flight(), 0);
}
/// Trailers already queued with `END_STREAM` (`st.done == true`) must not be followed by a
/// spurious `RST_STREAM(CANCEL)` if sibling streams saturate the write batch before `pump_streams`
/// removes the finished stream from `outstreams`.
#[test]
fn uring_rpc_finished_trailers_behind_busy_siblings_emit_no_spurious_reset() {
    let n_big = 18u32;
    let rpc_sid = n_big * 2 + 1;
    for _ in 0..4 {
        let (mut client, server, budget) = start_with_streams(None, 32);
        let window = (frame::settings::INITIAL_WINDOW_SIZE, i32::MAX as u32);
        client.send(|wire| {
            frame::write_settings(wire, &[window]);
            frame::write_window_update(wire, 0, i32::MAX as u32 - 65_535);
        });
        client.path = "/big-2m";
        for i in 0..n_big {
            client.head(i * 2 + 1, false, "");
        }
        client.path = "/late-trailers";
        client.head(rpc_sid, true, "50m");
        let end = frame::flags::END_STREAM;
        client.send(|wire| frame::write_frame(wire, frame::kind::DATA, end, rpc_sid, b""));
        std::thread::sleep(Duration::from_millis(250));

        let mut ended_big = 0u32;
        let mut saw_trailers = false;
        while ended_big < n_big || !saw_trailers {
            let (head, _) = client.read();
            if head.stream_id == rpc_sid {
                assert_ne!(
                    head.kind,
                    frame::kind::RST_STREAM,
                    "spurious RST_STREAM on completed RPC stream {rpc_sid}"
                );
                if head.kind == frame::kind::HEADERS && head.flags & frame::flags::END_STREAM != 0 {
                    saw_trailers = true;
                }
            } else if head.flags & frame::flags::END_STREAM != 0 && head.stream_id < rpc_sid {
                ended_big += 1;
            }
        }
        let status = client.headers(rpc_sid, true);
        assert!(
            status.contains(&("grpc-status".to_owned(), "4".to_owned())),
            "{status:?}"
        );
        client.finish(server);
        assert_eq!(budget.in_flight(), 0);
    }
}
