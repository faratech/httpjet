use super::*;

/// Run a test with its own descriptor table and process-global state. A stale
/// exact filter exits successfully with zero tests, so check the count as well.
pub(crate) fn ran_in_child(name: &str) -> bool {
    const CHILD: &str = "HTTPJET_ISOLATED_URING_TEST";
    if std::env::var(CHILD).as_deref() == Ok(name) {
        return false;
    }
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", name, "--nocapture"])
        .env(CHILD, name)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&child.stdout);
    assert!(
        child.status.success() && stdout.contains("test result: ok. 1 passed; 0 failed;"),
        "isolated test {name} exited with {}\n{stdout}\n{}",
        child.status,
        String::from_utf8_lossy(&child.stderr)
    );
    true
}

/// Hold every descriptor this process may still open, except `free`. Only for a test
/// that [`ran_in_child`].
pub(crate) fn leave_descriptors(free: usize) -> Vec<std::fs::File> {
    use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
    let limit = Rlimit {
        current: Some(128),
        maximum: getrlimit(Resource::Nofile).maximum,
    };
    setrlimit(Resource::Nofile, limit).unwrap();
    let open = || std::fs::File::open("/dev/null").ok();
    let mut held: Vec<_> = std::iter::from_fn(open).collect();
    held.truncate(held.len() - free);
    held
}

#[cfg(test)]
mod chunked_tests {
    use super::codec::*;
    use super::*;

    #[test]
    fn an_idle_worker_sleeps_for_30_seconds_unless_something_is_due() {
        use std::time::{Duration, Instant};

        let away = true;
        assert_eq!(housekeeping_wait(None, !away), Duration::from_secs(30));
        assert_eq!(housekeeping_wait(None, away), Duration::from_secs(2));
        let now = Instant::now();
        let soon = Duration::from_millis(50);
        assert_eq!(housekeeping_wait(Some(now), !away), soon);
        let later = housekeeping_wait(Some(now + Duration::from_secs(10)), !away);
        assert!(later <= Duration::from_secs(10) && later > Duration::from_secs(5));
        let hour = Some(now + Duration::from_secs(3600));
        assert_eq!(housekeeping_wait(hour, !away), Duration::from_secs(30));
        assert_eq!(housekeeping_wait(hour, away), Duration::from_secs(2));
    }

    /// Each read gets what is left until the deadline, not a limit of its own: the bytes that
    /// arrive in time do not move it.
    #[test]
    fn h1_request_body_reads_share_one_absolute_deadline() {
        use std::io::Write;
        use std::time::{Duration, Instant};

        const LIMIT: Duration = Duration::from_secs(2);
        const LEFT: Duration = Duration::from_millis(300);
        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = std::net::TcpStream::connect(std_listener.local_addr().unwrap()).unwrap();
        std_listener.set_nonblocking(true).unwrap();
        let mut runtime = build_core_runtime().unwrap();
        runtime.block_on(async move {
            let listener = TcpListener::from_std(std_listener).unwrap();
            let (mut stream, _) = listener.accept().await.unwrap();
            let deadline = Instant::now() + LIMIT;
            let mut scratch = Vec::with_capacity(8);
            let mut slot = write_watch::Slot::default();
            for _ in 0..2 {
                client.write_all(b"x").unwrap();
                let read =
                    read_before_deadline(&mut stream, Some(deadline), &mut scratch, &mut slot);
                assert_eq!(read.await.unwrap(), 1);
            }

            let pause = (deadline - LEFT).saturating_duration_since(Instant::now());
            monoio::time::sleep(pause).await;
            let read = read_before_deadline(&mut stream, Some(deadline), &mut scratch, &mut slot);
            let error = read.await.expect_err("nothing more arrives");
            let late = Instant::now().checked_duration_since(deadline);
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            assert!(
                late.is_some_and(|late| late < LIMIT - LEFT),
                "the read ended {late:?} after the deadline"
            );

            client.write_all(b"x").unwrap();
            let read = read_before_deadline(&mut stream, Some(deadline), &mut scratch, &mut slot);
            let error = read.await.expect_err("the deadline has passed");
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        });
    }

    /// Limits of a second and more are left to the core's sweeper, not to a timer. The clock
    /// it goes by is put back here, so that the limit is nearly over when the read starts.
    #[test]
    fn a_read_limit_of_a_second_or_more_ends_a_silent_read() {
        use std::io::Write;
        use std::time::{Duration, Instant};

        const LIMIT: Duration = Duration::from_secs(30);
        const LEFT: Duration = Duration::from_millis(150);
        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = std::net::TcpStream::connect(std_listener.local_addr().unwrap()).unwrap();
        std_listener.set_nonblocking(true).unwrap();
        build_core_runtime().unwrap().block_on(async move {
            let listener = TcpListener::from_std(std_listener).unwrap();
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut scratch = Vec::with_capacity(8);
            let mut slot = write_watch::Slot::default();
            client.write_all(b"x").unwrap();
            let read = read_timeout(&mut stream, Some(LIMIT), &mut scratch, &mut slot);
            assert_eq!(read.await.unwrap(), 1);

            let started = Instant::now();
            write_watch::set_coarse_now(started + LEFT - LIMIT);
            let read = read_timeout(&mut stream, Some(LIMIT), &mut scratch, &mut slot);
            let error = monoio::time::timeout(LIMIT / 2, read)
                .await
                .expect("the limit never fired")
                .expect_err("nothing more arrives");
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            assert!(started.elapsed() >= LEFT);
        });
    }

    #[test]
    fn multishot_cancel_observes_terminal_and_cannot_touch_reused_slot() {
        let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = socket.local_addr().unwrap();
        socket.set_nonblocking(true).unwrap();
        let inherited = socket.try_clone().unwrap();
        let mut runtime = build_core_runtime().unwrap();
        runtime.block_on(async move {
            let listener = TcpListener::from_std(socket).unwrap();
            let mut old = listener.accept_multi().unwrap();
            let client = std::thread::spawn(move || std::net::TcpStream::connect(address).unwrap());
            let accepted = old.next().await.unwrap().unwrap();
            old.cancel();
            monoio::time::timeout(std::time::Duration::from_secs(2), async {
                while let Some(completion) = old.next().await {
                    match completion {
                        Ok(connection) => drop(connection),
                        Err(error) => assert_eq!(error.raw_os_error(), Some(libc::ECANCELED)),
                    }
                }
            })
            .await
            .expect("kernel must acknowledge multishot cancellation");
            // A fresh op can reuse the terminal operation's slab slot. All old
            // stream methods must remain inert rather than detach/cancel it.
            let successor = TcpListener::from_std(inherited).unwrap();
            let mut replacement = successor.accept_multi().unwrap();
            assert!(old.next().await.is_none());
            old.cancel();
            drop(old);
            drop(listener);
            let next = std::thread::spawn(move || std::net::TcpStream::connect(address).unwrap());
            let connection =
                monoio::time::timeout(std::time::Duration::from_secs(2), replacement.next())
                    .await
                    .expect("old stream must not cancel replacement")
                    .unwrap()
                    .unwrap();
            drop(connection);
            drop(accepted);
            drop(client.join().unwrap());
            drop(next.join().unwrap());
        });
    }

    /// (#334) The monoio-fork multishot accept: one armed SQE yields every
    /// inbound connection; peer addrs come from getpeername (multishot CQEs
    /// carry no sockaddr); dropping the stream cancels the armed SQE without
    /// disturbing the listener or panicking the runtime teardown.
    #[test]
    fn multishot_accept_stream_accepts_many() {
        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = std_listener.local_addr().unwrap();
        std_listener.set_nonblocking(true).unwrap();
        let mut rt = build_core_runtime().unwrap();
        rt.block_on(async move {
            let listener = TcpListener::from_std(std_listener).unwrap();
            let mut accepts = listener.accept_multi().unwrap();
            let clients = std::thread::spawn(move || {
                (0..5)
                    .map(|_| std::net::TcpStream::connect(addr).unwrap())
                    .collect::<Vec<_>>()
            });
            for _ in 0..5 {
                let conn = accepts
                    .next()
                    .await
                    .expect("multishot terminated early")
                    .expect("accept failed");
                use std::os::fd::AsRawFd;
                let flags = unsafe { libc::fcntl(conn.as_raw_fd(), libc::F_GETFD) };
                assert!(flags >= 0, "F_GETFD failed: {}", io::Error::last_os_error());
                assert_ne!(
                    flags & libc::FD_CLOEXEC,
                    0,
                    "multishot accepted fd must be close-on-exec"
                );
                let peer = conn.peer_addr().expect("getpeername");
                assert!(peer.ip().is_loopback());
            }
            // As in accept_drain_loop, wait for terminal cancellation before
            // connecting again. A mere drop can race the new single-shot accept.
            accepts.cancel();
            monoio::time::timeout(std::time::Duration::from_secs(5), async {
                while let Some(result) = accepts.next().await {
                    match result {
                        Err(e) if e.raw_os_error() == Some(libc::ECANCELED) => {}
                        Err(e) => panic!("unexpected cancellation error: {e}"),
                        Ok(_) => panic!("unexpected connection during cancellation"),
                    }
                }
            })
            .await
            .expect("multishot cancellation timed out");
            drop(accepts);
            // The listener still works single-shot after the stream detaches.
            let extra = std::thread::spawn(move || std::net::TcpStream::connect(addr).unwrap());
            let (conn, peer) =
                monoio::time::timeout(std::time::Duration::from_secs(5), listener.accept())
                    .await
                    .expect("single-shot accept timed out")
                    .expect("single-shot after detach");
            use std::os::fd::AsRawFd;
            let flags = unsafe { libc::fcntl(conn.as_raw_fd(), libc::F_GETFD) };
            assert!(flags >= 0, "F_GETFD failed: {}", io::Error::last_os_error());
            assert_ne!(
                flags & libc::FD_CLOEXEC,
                0,
                "single-shot accepted fd must be close-on-exec"
            );
            assert!(peer.ip().is_loopback());
            drop(conn);
            let _ = extra.join().unwrap();
            let _ = clients.join().unwrap();
        });
    }

    #[test]
    fn listener_readiness_requires_every_worker_acknowledgement() {
        let (tx, rx) = std::sync::mpsc::channel();
        tx.send(Ok(())).unwrap();
        tx.send(Ok(())).unwrap();
        drop(tx);
        assert!(
            wait_for_worker_readiness_with_timeout(
                "test",
                2,
                rx,
                std::time::Duration::from_millis(10)
            )
            .is_ok()
        );
    }

    #[test]
    fn listener_readiness_fails_on_worker_error_or_early_exit() {
        let (tx, rx) = std::sync::mpsc::channel();
        tx.send(Err("adopt failed".to_owned())).unwrap();
        drop(tx);
        assert!(
            wait_for_worker_readiness_with_timeout(
                "test",
                1,
                rx,
                std::time::Duration::from_millis(10)
            )
            .is_err()
        );

        let (tx, rx) = std::sync::mpsc::channel();
        tx.send(Ok(())).unwrap();
        drop(tx);
        assert!(
            wait_for_worker_readiness_with_timeout(
                "test",
                2,
                rx,
                std::time::Duration::from_millis(10)
            )
            .is_err()
        );
    }

    const WS_REQUEST: &[u8] = b"GET /echo HTTP/1.1\r\n\
Host: localhost\r\n\
Connection: Upgrade\r\n\
Upgrade: websocket\r\n\
Sec-WebSocket-Version: 13\r\n\
Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
\r\n";

    fn websocket_test_core() -> (tokio::runtime::Runtime, CoreHandler) {
        websocket_test_core_with(1)
    }

    /// One event, then nothing ever again: an SSE stream between events.
    struct EndlessBody(Option<bytes::Bytes>);

    impl http_body::Body for EndlessBody {
        type Data = bytes::Bytes;
        type Error = hj_core::BoxError;

        fn poll_frame(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<http_body::Frame<bytes::Bytes>, Self::Error>>> {
            match self.0.take() {
                Some(event) => std::task::Poll::Ready(Some(Ok(http_body::Frame::data(event)))),
                None => std::task::Poll::Pending,
            }
        }
    }

    /// One event, then the backend breaks off.
    struct CutBody(Option<bytes::Bytes>);

    impl http_body::Body for CutBody {
        type Data = bytes::Bytes;
        type Error = hj_core::BoxError;

        fn poll_frame(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<http_body::Frame<bytes::Bytes>, Self::Error>>> {
            let event = self.0.take().map(http_body::Frame::data);
            std::task::Poll::Ready(Some(event.ok_or_else(|| "cut".into())))
        }
    }

    struct ChannelBody(tokio::sync::mpsc::Receiver<bytes::Bytes>);

    impl http_body::Body for ChannelBody {
        type Data = bytes::Bytes;
        type Error = hj_core::BoxError;

        fn poll_frame(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<http_body::Frame<bytes::Bytes>, Self::Error>>> {
            self.0
                .poll_recv(cx)
                .map(|event| event.map(|data| Ok(http_body::Frame::data(data))))
        }
    }

    /// `/trickle`: each gap is well under [`SHUTDOWN_IDLE_GRACE`], the whole stream well
    /// over it, so a drain must let it finish.
    const TRICKLE_EVENTS: [&[u8]; 4] = [
        b"data: a\n\n",
        b"data: b\n\n",
        b"data: c\n\n",
        b"data: d\n\n",
    ];
    const TRICKLE_GAP: std::time::Duration = std::time::Duration::from_millis(700);

    fn event_stream(
        body: impl http_body::Body<Data = bytes::Bytes, Error = hj_core::BoxError>
        + Send
        + Sync
        + 'static,
    ) -> hj_core::Response {
        http::Response::builder()
            .status(http::StatusCode::OK)
            .header(http::header::CONTENT_TYPE, "text/event-stream")
            .body(hj_core::Body::Stream(http_body_util::BodyExt::boxed(body)))
            .unwrap()
    }

    fn websocket_test_core_with(max_keep_alive_req: u32) -> (tokio::runtime::Runtime, CoreHandler) {
        websocket_test_core_config(|config| config.tuning.max_keep_alive_req = max_keep_alive_req)
    }

    fn websocket_test_core_config(
        tweak: impl FnOnce(&mut hj_core::config::ServerConfig) + Send,
    ) -> (tokio::runtime::Runtime, CoreHandler) {
        websocket_test_core_serve(tweak, |_| {})
    }

    fn websocket_test_core_serve(
        tweak: impl FnOnce(&mut hj_core::config::ServerConfig) + Send,
        serve: impl FnOnce(&mut hj_http::ServeConfig),
    ) -> (tokio::runtime::Runtime, CoreHandler) {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let state = runtime.block_on(async {
            let mut root = std::env::temp_dir();
            root.push(format!(
                "httpjet-uring-ws-test-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            std::fs::create_dir_all(root.join("logs")).unwrap();
            let mut config = hj_core::config::ServerConfig::default();
            config.server_root = root;
            tweak(&mut config);
            crate::state::ServerState::new(
                Arc::new(config),
                None,
                None,
                None,
                Arc::new(hj_compress::PageDictRegistry::empty()),
                1,
                crate::state::XfCapsuleConfig::disabled(),
                None,
                false,
                None,
                false,
                crate::state::RewriteTuning::default(),
            )
            .unwrap()
        });
        let mut state = state;
        serve(&mut Arc::get_mut(&mut state).unwrap().serve_config);
        let bridge = bridge::spawn_bridge(1, |mut req: hj_core::Request, _ctx| async move {
            if req.uri().path() == "/upload-len" {
                use http_body_util::BodyExt;

                let body = req.into_body().collect().await.unwrap().to_bytes();
                return hj_core::text_response(http::StatusCode::OK, body.len().to_string());
            }

            if req.uri().path() == "/body" {
                use http_body_util::BodyExt;

                let body = req
                    .into_body()
                    .collect()
                    .await
                    .expect("collect test request body")
                    .to_bytes();
                let valid = body.len() == 64 * 1024 && body.iter().all(|byte| *byte == b'x');
                return hj_core::text_response(
                    if valid {
                        http::StatusCode::OK
                    } else {
                        http::StatusCode::BAD_REQUEST
                    },
                    body.len().to_string(),
                );
            }

            if req.uri().path() == "/sse" {
                // An event stream is relayed with no length, whatever its source.
                let events =
                    http_body_util::Full::new(bytes::Bytes::from_static(b"data: 1\n\ndata: 2\n\n"));
                return http::Response::builder()
                    .status(http::StatusCode::OK)
                    .header(http::header::CONTENT_TYPE, "text/event-stream")
                    .body(hj_core::Body::Stream(http_body_util::BodyExt::boxed(
                        http_body_util::BodyExt::map_err(events, |never| match never {}),
                    )))
                    .unwrap();
            }

            if req.uri().path() == "/sees-upgrade" {
                let seen = req.headers().contains_key(http::header::UPGRADE)
                    || req
                        .extensions()
                        .get::<bridge::UringUpgradeRequest>()
                        .is_some();
                return hj_core::text_response(
                    http::StatusCode::OK,
                    if seen { "upgrade=yes" } else { "upgrade=no" },
                );
            }

            if req.uri().path() == "/hint" {
                return http::Response::builder()
                    .status(http::StatusCode::OK)
                    .header(http::header::LINK, "</a.css>; rel=preload; as=style")
                    .body(hj_core::Body::Full(bytes::Bytes::from_static(b"hinted")))
                    .unwrap();
            }

            if req.uri().path() == "/slow" {
                tokio::time::sleep(std::time::Duration::from_millis(400)).await;
                return hj_core::text_response(http::StatusCode::OK, "slow-done");
            }

            if req.uri().path() == "/cut" {
                return event_stream(CutBody(Some(bytes::Bytes::from_static(b"data: 1\n\n"))));
            }

            if req.uri().path() == "/cut-large" {
                return event_stream(CutBody(Some(bytes::Bytes::from(vec![b'a'; 512 * 1024]))));
            }

            if req.uri().path() == "/big" {
                return http::Response::builder()
                    .status(http::StatusCode::OK)
                    .body(hj_core::Body::Full(bytes::Bytes::from(vec![
                        b'b';
                        512 * 1024
                    ])))
                    .unwrap();
            }

            if req.uri().path() == "/endless" {
                return event_stream(EndlessBody(Some(bytes::Bytes::from_static(b"data: 1\n\n"))));
            }

            if req.uri().path() == "/never" {
                return std::future::pending().await;
            }

            if req.uri().path() == "/flood" {
                let (tx, rx) = tokio::sync::mpsc::channel(1);
                tokio::spawn(async move {
                    while tx
                        .send(bytes::Bytes::from(vec![b'x'; 65_536]))
                        .await
                        .is_ok()
                    {}
                });
                return event_stream(ChannelBody(rx));
            }

            if req.uri().path() == "/trickle" {
                let (tx, rx) = tokio::sync::mpsc::channel(1);
                tokio::spawn(async move {
                    for event in TRICKLE_EVENTS {
                        tokio::time::sleep(TRICKLE_GAP).await;
                        if tx.send(bytes::Bytes::from_static(event)).await.is_err() {
                            return;
                        }
                    }
                });
                return event_stream(ChannelBody(rx));
            }

            if req.uri().path() == "/reject" {
                return http::Response::builder()
                    .status(http::StatusCode::FORBIDDEN)
                    .body(hj_core::Body::Full(bytes::Bytes::from_static(b"rejected")))
                    .unwrap();
            }

            let handoff = req
                .extensions_mut()
                .remove::<bridge::UringUpgradeRequest>()
                .expect("io_uring upgrade extension");
            let (to_upstream, mut inbound) = tokio::sync::mpsc::channel::<bytes::Bytes>(8);
            let (outbound, from_upstream) = tokio::sync::mpsc::channel(8);
            let half_close = req.uri().path() == "/halfclose";
            tokio::spawn(async move {
                if half_close {
                    // Answer only after the client's half-close, like a WebSocket
                    // server's Close reply.
                    let mut seen = Vec::new();
                    while let Some(bytes) = inbound.recv().await {
                        seen.extend_from_slice(&bytes);
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    let mut reply = b"reply:".to_vec();
                    reply.extend_from_slice(&seen);
                    let _ = outbound.send(Ok(bytes::Bytes::from(reply))).await;
                    return;
                }
                while let Some(bytes) = inbound.recv().await {
                    if outbound.send(Ok(bytes)).await.is_err() {
                        break;
                    }
                }
            });
            assert!(
                handoff
                    .handoff(bridge::UringUpgradeIo {
                        to_upstream,
                        from_upstream,
                    })
                    .await
                    .is_ok(),
                "upgrade handoff"
            );
            http::Response::builder()
                .status(http::StatusCode::SWITCHING_PROTOCOLS)
                .header(http::header::CONNECTION, "Upgrade")
                .header(http::header::UPGRADE, "websocket")
                .header("sec-websocket-accept", "answer")
                .body(hj_core::Body::Empty)
                .unwrap()
        })
        .unwrap();
        let holder = Arc::new(arc_swap::ArcSwap::from(state));
        (
            runtime,
            CoreHandler {
                bridge,
                holder: ServingView::new(holder),
                listener_name: Arc::from("test"),
            },
        )
    }

    #[cfg(feature = "ktls")]
    fn ktls_file_test_core(
        root: &std::path::Path,
        source: std::path::PathBuf,
        source_len: u64,
        completion: Option<std::sync::mpsc::Sender<hj_core::ResponseEnd>>,
    ) -> (
        tokio::runtime::Runtime,
        CoreHandler,
        Arc<std::sync::atomic::AtomicBool>,
    ) {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let state = runtime.block_on(async {
            std::fs::create_dir_all(root.join("logs")).unwrap();
            let mut config = hj_core::config::ServerConfig::default();
            config.server_root = root.to_path_buf();
            config.tuning.max_keep_alive_req = 4;
            crate::state::ServerState::new(
                Arc::new(config),
                None,
                None,
                None,
                Arc::new(hj_compress::PageDictRegistry::empty()),
                1,
                crate::state::XfCapsuleConfig::disabled(),
                None,
                false,
                None,
                false,
                crate::state::RewriteTuning::default(),
            )
            .unwrap()
        });
        let observed_direct = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let observed_in_handler = observed_direct.clone();
        let bridge = bridge::spawn_bridge(1, move |req: hj_core::Request, ctx| {
            let source = source.clone();
            let completion = completion.clone();
            observed_in_handler.store(ctx.direct_file_egress, std::sync::atomic::Ordering::Relaxed);
            async move {
                if req.uri().path() == "/short" {
                    return http::Response::new(hj_core::Body::Full(bytes::Bytes::from_static(
                        b"short-after-key-update",
                    )));
                }
                let is_range = req.uri().path() == "/range";
                let mut response = http::Response::builder()
                    .status(if is_range {
                        http::StatusCode::PARTIAL_CONTENT
                    } else {
                        http::StatusCode::OK
                    })
                    .body(hj_core::Body::File(hj_core::FileBody {
                        path: source.clone(),
                        file: Some(std::fs::File::open(&source).unwrap()),
                        len: source_len,
                        range: is_range.then_some((117, source_len - 219)),
                        cached: None,
                    }))
                    .unwrap();
                // Keep the transfer live long enough for the client to inject a
                // KeyUpdate while sendfile owns the response write side.
                response
                    .extensions_mut()
                    .insert(crate::pipeline::PerConnBandwidth(2 * 1024 * 1024));
                if let Some(completion) = completion {
                    response
                        .extensions_mut()
                        .insert(hj_core::ResponseCompletion::new(move |end| {
                            let _ = completion.send(end);
                        }));
                }
                response
            }
        })
        .unwrap();
        let holder = Arc::new(arc_swap::ArcSwap::from(state));
        (
            runtime,
            CoreHandler {
                bridge,
                holder: ServingView::new(holder),
                listener_name: Arc::from("test"),
            },
            observed_direct,
        )
    }

    #[cfg(feature = "ktls")]
    fn ktls_test_configs(
        root: &std::path::Path,
    ) -> (
        rustls::pki_types::CertificateDer<'static>,
        monoio_rustls::TlsAcceptor,
        Arc<hj_tls::TlsConfigTemplate>,
    ) {
        hj_tls::install_crypto_provider().unwrap();
        let signed = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let certificate = signed.cert.der().clone();
        let cert_file = root.join("cert.pem");
        let key_file = root.join("key.pem");
        std::fs::write(&cert_file, signed.cert.pem()).unwrap();
        std::fs::write(&key_file, signed.signing_key.serialize_pem()).unwrap();
        let listener = hj_core::config::Listener {
            name: "test-tls".into(),
            address: "127.0.0.1:0".into(),
            secure: true,
            vhost_map: Vec::new(),
            tls: Some(hj_core::config::ListenerTls {
                key_file,
                cert_file,
                cert_chain: false,
                ca_cert_file: None,
                client_verify: 0,
                verify_depth: 1,
                enable_stapling: false,
                crl_file: None,
            }),
            uds_path: None,
            proxy_protocol: false,
            proxy_protocol_peers: vec![],
        };
        let mut server = hj_core::config::ServerConfig::default();
        server.server_root = root.to_path_buf();
        let bundle =
            hj_tls::PreparedListenerTls::prepare(&server, &listener, false, false, true).unwrap();
        (
            certificate,
            monoio_rustls::TlsAcceptor::from(bundle.tcp),
            Arc::new(bundle.ktls.unwrap()),
        )
    }

    #[cfg(feature = "ktls")]
    fn ktls_test_client(
        address: SocketAddr,
        certificate: rustls::pki_types::CertificateDer<'static>,
    ) -> rustls::StreamOwned<rustls::ClientConnection, std::net::TcpStream> {
        ktls_test_client_version(address, certificate, true)
    }

    #[cfg(feature = "ktls")]
    fn ktls_test_client_version(
        address: SocketAddr,
        certificate: rustls::pki_types::CertificateDer<'static>,
        tls13: bool,
    ) -> rustls::StreamOwned<rustls::ClientConnection, std::net::TcpStream> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(certificate).unwrap();
        let versions = if tls13 {
            &[&rustls::version::TLS13][..]
        } else {
            &[&rustls::version::TLS12][..]
        };
        let mut config = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(versions)
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let socket = std::net::TcpStream::connect(address).unwrap();
        socket
            .set_read_timeout(Some(std::time::Duration::from_secs(15)))
            .unwrap();
        socket
            .set_write_timeout(Some(std::time::Duration::from_secs(15)))
            .unwrap();
        let name = rustls::pki_types::ServerName::try_from("localhost")
            .unwrap()
            .to_owned();
        let connection = rustls::ClientConnection::new(Arc::new(config), name).unwrap();
        rustls::StreamOwned::new(connection, socket)
    }

    fn h1_content_length(head: &[u8]) -> usize {
        String::from_utf8_lossy(head)
            .lines()
            .find_map(|line| {
                line.split_once(':').and_then(|(name, value)| {
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse().unwrap())
                })
            })
            .expect("response content-length")
    }

    fn read_h1_head(reader: &mut impl std::io::Read) -> Vec<u8> {
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            reader.read_exact(&mut byte).unwrap();
            head.push(byte[0]);
            assert!(head.len() < 16 * 1024, "response head did not terminate");
        }
        head
    }

    fn websocket_client(mut stream: impl std::io::Read + std::io::Write, prefix: &[u8]) {
        let mut initial = WS_REQUEST.to_vec();
        initial.extend_from_slice(prefix);
        stream.write_all(&initial).unwrap();
        stream.flush().unwrap();

        let head = read_h1_head(&mut stream);
        let text = String::from_utf8(head).unwrap().to_ascii_lowercase();
        assert!(text.starts_with("http/1.1 101 switching protocols\r\n"));
        assert!(text.contains("connection: upgrade\r\n"));
        assert!(text.contains("upgrade: websocket\r\n"));

        let mut echoed = vec![0u8; prefix.len()];
        stream.read_exact(&mut echoed).unwrap();
        assert_eq!(echoed, prefix);
        stream.write_all(b"second-frame").unwrap();
        stream.flush().unwrap();
        let mut echoed = [0u8; 12];
        stream.read_exact(&mut echoed).unwrap();
        assert_eq!(&echoed, b"second-frame");
    }

    /// Decode `buf[start..]` in one shot (whole body already present).
    fn decode_all(buf: &[u8], start: usize) -> Option<(Vec<u8>, usize)> {
        let mut dec = ChunkedDecoder::new(start);
        match dec.advance(buf) {
            ChunkStep::Done(end) => Some((std::mem::take(&mut dec.body), end)),
            _ => None,
        }
    }

    #[test]
    fn keepalive_cap_closes_after_n_requests() {
        // 0 and 1 disable keep-alive, as in LiteSpeed (#902).
        assert!(keepalive_exhausted(1, 0));
        assert!(keepalive_exhausted(1, 1));
        // max=N: serve exactly N (close on the Nth response), not before.
        assert!(!keepalive_exhausted(1, 3));
        assert!(!keepalive_exhausted(2, 3));
        assert!(
            keepalive_exhausted(3, 3),
            "Nth request must close (off-by-one guard)"
        );
        assert!(keepalive_exhausted(4, 3));
        // max=1: close immediately after the first request.
        assert!(keepalive_exhausted(1, 1));
    }

    #[test]
    fn shared_connection_permit_is_atomic_and_released_on_drop() {
        use std::sync::atomic::Ordering;

        let active = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let barrier = Arc::new(std::sync::Barrier::new(16));
        let attempts: Vec<_> = (0..16)
            .map(|_| {
                let active = active.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    ConnectionPermit::try_acquire(active, 1)
                })
            })
            .collect();
        let mut permits: Vec<_> = attempts
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .collect();
        assert_eq!(permits.iter().filter(|permit| permit.is_some()).count(), 1);
        assert_eq!(active.load(Ordering::Relaxed), 1);
        permits.clear();
        assert_eq!(active.load(Ordering::Relaxed), 0);
        let permit = ConnectionPermit::try_acquire(active.clone(), 1).unwrap();
        assert_eq!(active.load(Ordering::Relaxed), 1);
        drop(permit);
        assert_eq!(active.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn expect_100_continue_detection() {
        assert!(expect_is_100_continue(b"100-continue"));
        assert!(expect_is_100_continue(b"100-Continue"));
        assert!(expect_is_100_continue(b"  100-continue  ")); // OWS-trimmed
        assert!(!expect_is_100_continue(b"100-continue-extra"));
        assert!(!expect_is_100_continue(b"")); // no expectation
        assert!(!expect_is_100_continue(b"continue"));
    }

    fn padded_request_head(len: usize) -> Vec<u8> {
        let prefix = b"GET / HTTP/1.1\r\nHost: x\r\nX-Pad: ";
        let suffix = b"\r\n\r\n";
        assert!(len >= prefix.len() + suffix.len());
        let mut head = Vec::with_capacity(len);
        head.extend_from_slice(prefix);
        head.resize(len - suffix.len(), b'a');
        head.extend_from_slice(suffix);
        head
    }

    fn segmented_head_progress(wire: &[u8], max_head: usize, chunk: usize) -> RequestHeadProgress {
        let mut buffered = Vec::new();
        for part in wire.chunks(chunk.max(1)) {
            buffered.extend_from_slice(part);
            let mut headers = [httparse::EMPTY_HEADER; MAX_REQUEST_HEADERS];
            let mut request = httparse::Request::new(&mut headers);
            let progress =
                request_head_progress(request.parse(&buffered), buffered.len(), max_head);
            if progress != RequestHeadProgress::Partial {
                return progress;
            }
        }
        RequestHeadProgress::Partial
    }

    #[test]
    fn request_head_limit_is_exact_and_segmentation_independent() {
        const LIVE_MAX: usize = 16_380;
        let exact = padded_request_head(LIVE_MAX);
        let over = padded_request_head(LIVE_MAX + 1);
        for chunk in [1, 7, 8192, LIVE_MAX, LIVE_MAX + 1] {
            assert_eq!(
                segmented_head_progress(&exact, LIVE_MAX, chunk),
                RequestHeadProgress::Complete(LIVE_MAX),
                "exact boundary, chunk={chunk}"
            );
            assert_eq!(
                segmented_head_progress(&over, LIVE_MAX, chunk),
                RequestHeadProgress::TooLarge,
                "limit + 1, chunk={chunk}"
            );
        }
    }

    #[test]
    fn te_is_chunked_only_for_lone_chunked() {
        assert!(te_is_chunked(b"chunked"));
        assert!(te_is_chunked(b"  Chunked "));
        assert!(!te_is_chunked(b"gzip, chunked")); // compound -> rejected, not framed
        assert!(!te_is_chunked(b"gzip"));
        assert!(!te_is_chunked(b""));
        assert!(te_is_chunked(b"\tchunked\t"));
        // Unicode whitespace is not OWS: hyper/LiteSpeed do not frame these as chunked.
        assert!(!te_is_chunked(b"\xc2\xa0chunked"));
        assert!(!te_is_chunked(b"chunked\xe2\x80\x83"));
        assert!(!te_is_chunked(b"\xc2\x85chunked"));
        assert!(!te_is_chunked(b"   "));
    }

    #[test]
    fn parse_chunk_size_handles_hex_and_extensions() {
        assert_eq!(parse_chunk_size(b"1a"), Some(26));
        assert_eq!(parse_chunk_size(b"0"), Some(0));
        assert_eq!(parse_chunk_size(b"FF;name=value"), Some(255));
        assert_eq!(parse_chunk_size(b""), None);
        assert_eq!(parse_chunk_size(b"zz"), None);
        // (#232 class) 1*HEXDIG only: from_str_radix would accept a leading '+'.
        assert_eq!(parse_chunk_size(b"+2"), None);
        // (#1316) RFC 9112 §7.1: leading OWS and trailing OWS without `;` are rejected;
        // BWS immediately before `;` chunk-ext is allowed; Unicode whitespace is rejected.
        assert_eq!(parse_chunk_size(b" 2 "), None);
        assert_eq!(parse_chunk_size(b"2 "), None);
        assert_eq!(parse_chunk_size(b"2 ;ext=1"), Some(2));
        assert_eq!(parse_chunk_size(b"\xc2\xa02"), None);
    }

    #[test]
    fn resolve_content_length_rejects_signed_padded_forms() {
        // (#232 + residual) digit-only after an ASCII-OWS trim: no '+', no obs-text.
        assert_eq!(
            resolve_content_length([b"5".as_slice()].into_iter()),
            Ok(Some(5))
        );
        assert_eq!(
            resolve_content_length([b" 7 ".as_slice()].into_iter()),
            Ok(Some(7))
        );
        assert_eq!(
            resolve_content_length([b"+5".as_slice()].into_iter()),
            Err(())
        );
        // U+00A0 (0xC2 0xA0) padding survives httparse header values but must not
        // be stripped by a Unicode-aware trim into a "valid" length.
        assert_eq!(
            resolve_content_length([b"\xc2\xa05".as_slice()].into_iter()),
            Err(())
        );
        assert_eq!(resolve_content_length([].into_iter()), Ok(None));
        assert_eq!(
            resolve_content_length([b"5".as_slice(), b"6".as_slice()].into_iter()),
            Err(()),
            "conflicting duplicates are unframable"
        );
    }

    #[test]
    fn single_chunk_round_trip() {
        let raw = b"5\r\nHELLO\r\n0\r\n\r\n";
        let (body, end) = decode_all(raw, 0).expect("decodes");
        assert_eq!(body, b"HELLO");
        assert_eq!(end, raw.len());
    }

    #[test]
    fn multiple_chunks_concatenate_in_order() {
        let raw = b"3\r\nabc\r\n4\r\ndefg\r\n0\r\n\r\n";
        let (body, end) = decode_all(raw, 0).expect("decodes");
        assert_eq!(body, b"abcdefg");
        assert_eq!(end, raw.len());
    }

    #[test]
    fn empty_chunked_body_is_zero_length() {
        let raw = b"0\r\n\r\n";
        let (body, end) = decode_all(raw, 0).expect("decodes");
        assert!(body.is_empty());
        assert_eq!(end, raw.len());
    }

    #[test]
    fn trailers_after_last_chunk_are_consumed() {
        let raw = b"5\r\nHELLO\r\n0\r\nX-Trailer: v\r\n\r\n";
        let (body, end) = decode_all(raw, 0).expect("decodes");
        assert_eq!(body, b"HELLO");
        assert_eq!(end, raw.len());
    }

    #[test]
    fn consumed_end_leaves_pipelined_bytes() {
        // A chunked request followed by the start of a pipelined GET.
        let raw = b"5\r\nHELLO\r\n0\r\n\r\nGET /next HTTP/1.1\r\n";
        let (body, end) = decode_all(raw, 0).expect("decodes");
        assert_eq!(body, b"HELLO");
        assert_eq!(&raw[end..], b"GET /next HTTP/1.1\r\n");
    }

    #[test]
    fn decode_respects_a_nonzero_start_offset() {
        // Simulate the head sitting in front of the chunked body.
        let raw = b"POST / HTTP/1.1\r\n\r\n3\r\nabc\r\n0\r\n\r\n";
        let start = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        let (body, end) = decode_all(raw, start).expect("decodes");
        assert_eq!(body, b"abc");
        assert_eq!(end, raw.len());
    }

    #[test]
    fn incremental_feeding_resumes_without_reparsing_data() {
        // Feed the buffer one byte at a time; the decoder must converge exactly once.
        let raw: &[u8] = b"3\r\nabc\r\n4\r\ndefg\r\n0\r\n\r\n";
        let mut dec = ChunkedDecoder::new(0);
        let mut buf = Vec::new();
        let mut result = None;
        for &b in raw {
            buf.push(b);
            match dec.advance(&buf) {
                ChunkStep::Done(end) => {
                    result = Some((std::mem::take(&mut dec.body), end));
                    break;
                }
                ChunkStep::NeedMore => {}
                ChunkStep::Bad => panic!("unexpected Bad"),
            }
        }
        let (body, end) = result.expect("eventually completes");
        assert_eq!(body, b"abcdefg");
        assert_eq!(end, raw.len());
    }

    #[test]
    fn partial_buffer_returns_need_more_not_bad() {
        let mut dec = ChunkedDecoder::new(0);
        // Only the size line + part of the data is present.
        assert!(matches!(dec.advance(b"5\r\nHEL"), ChunkStep::NeedMore));
    }

    #[test]
    fn bad_hex_size_is_rejected() {
        let mut dec = ChunkedDecoder::new(0);
        assert!(matches!(dec.advance(b"zz\r\nabc\r\n"), ChunkStep::Bad));
    }

    #[test]
    fn missing_crlf_after_chunk_data_is_rejected() {
        let mut dec = ChunkedDecoder::new(0);
        // 3-byte chunk "abc" must be followed by CRLF; here it's "XX".
        assert!(matches!(
            dec.advance(b"3\r\nabcXX0\r\n\r\n"),
            ChunkStep::Bad
        ));
    }

    #[test]
    fn oversized_chunk_size_line_is_rejected() {
        let mut dec = ChunkedDecoder::new(0);
        let mut buf = vec![b'a'; MAX_CHUNK_LINE + 16]; // no CRLF, over the line cap
        buf.truncate(MAX_CHUNK_LINE + 16);
        assert!(matches!(dec.advance(&buf), ChunkStep::Bad));
    }

    #[test]
    fn chunked_body_over_max_body_is_too_large_not_bad() {
        let mut dec = ChunkedDecoder::new(0);
        dec.max_body = 4;
        assert!(matches!(
            dec.advance(b"5\r\nhello\r\n0\r\n\r\n"),
            ChunkStep::Bad
        ));
        assert!(dec.too_large);
        let mut dec = ChunkedDecoder::new(0);
        assert!(matches!(dec.advance(b"zz\r\n"), ChunkStep::Bad));
        assert!(!dec.too_large, "malformed framing stays 400");
        let mut dec = ChunkedDecoder::new(0);
        dec.max_body = 5;
        assert!(matches!(
            dec.advance(b"5\r\nhello\r\n0\r\n\r\n"),
            ChunkStep::Done(_)
        ));
    }

    #[test]
    fn chunked_decoder_rejects_when_raw_exceeds_cap() {
        // (U2) Endless-trailer / tiny-chunk-amplification guard: a body whose RAW bytes
        // exceed the budget is rejected even though every line is small and well-framed.
        let mut dec = ChunkedDecoder::new(0);
        dec.max_raw = 64;
        let mut buf = b"0\r\n".to_vec(); // last-chunk, then a long well-formed trailer run
        for _ in 0..40 {
            buf.extend_from_slice(b"X: y\r\n");
        }
        assert!(matches!(dec.advance(&buf), ChunkStep::Bad));
    }

    #[test]
    fn validated_head_cache_moves_exact_request_and_preserves_pipeline_boundary() {
        let raw = b"GET /tiny HTTP/1.1\r\nHost: origin.test\r\n\r\n";
        let mut cache = H1RequestHeadCache::default();
        assert!(!cache.prepare(raw).0);
        assert!(cache.prepare(raw).0);
        cache.store(
            http::Request::builder()
                .method(http::Method::GET)
                .uri("/tiny")
                .header(http::header::HOST, "origin.test")
                .body(hj_core::empty_incoming())
                .unwrap(),
        );

        assert!(cache.take(&raw[..raw.len() - 1], 8192).is_none());
        assert!(cache.take(raw, raw.len() - 1).is_none());
        assert!(
            cache
                .take(b"GET /other HTTP/1.1\r\nHost: origin.test\r\n\r\n", 8192)
                .is_none()
        );
        let mut pipelined = raw.to_vec();
        pipelined.extend_from_slice(b"GET /other HTTP/1.1\r\nHost: origin.test\r\n\r\n");
        let Some(ParsedReq::Done {
            method,
            uri,
            headers,
            head_len,
            framing,
            ..
        }) = cache.take(&pipelined, 8192)
        else {
            panic!("the validated head should be reusable");
        };
        assert_eq!(head_len, raw.len());
        assert_eq!(method, http::Method::GET);
        assert_eq!(uri.path(), "/tiny");
        assert_eq!(headers[http::header::HOST], "origin.test");
        assert!(matches!(framing, BodyFraming::Length(0)));
        assert!(cache.take(raw, 8192).is_none());
    }

    /// Two static vhosts behind the real pipeline, so repeated GETs hit the response memo.
    fn memo_test_core(
        max_keep_alive_req: u32,
    ) -> (tokio::runtime::Runtime, CoreHandler, std::path::PathBuf) {
        let (runtime, core, root, _) = reloadable_test_core(max_keep_alive_req);
        (runtime, core, root)
    }

    fn reloadable_test_core(
        max_keep_alive_req: u32,
    ) -> (
        tokio::runtime::Runtime,
        CoreHandler,
        std::path::PathBuf,
        Arc<arc_swap::ArcSwap<ServerState>>,
    ) {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let mut root = std::env::temp_dir();
        root.push(format!(
            "httpjet-h1-memo-iso-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let doc_a = root.join("vhosts/a");
        let doc_b = root.join("vhosts/b");
        std::fs::create_dir_all(root.join("logs")).unwrap();
        std::fs::create_dir_all(&doc_a).unwrap();
        std::fs::create_dir_all(&doc_b).unwrap();
        std::fs::write(doc_a.join("a.txt"), b"BODY-A-VHOST1").unwrap();
        std::fs::write(doc_a.join("x.txt"), b"BODY-X-VHOST1-LONGER").unwrap();
        std::fs::write(doc_b.join("x.txt"), b"BODY-X-VHOST2-DIFFERENT").unwrap();

        let state = runtime.block_on(async {
            let mut config = hj_core::config::ServerConfig::default();
            config.server_root = root.clone();
            config.tuning.max_keep_alive_req = max_keep_alive_req;
            let mut vh_a = hj_core::config::VHostConfig::default();
            vh_a.doc_root = doc_a.clone();
            let mut vh_b = hj_core::config::VHostConfig::default();
            vh_b.doc_root = doc_b.clone();
            config.vhosts.insert(
                "a.test".into(),
                hj_core::config::VHostDecl {
                    name: "a.test".into(),
                    vh_root: doc_a.clone(),
                    config_file: root.join("conf/vhosts/a.test.xml"),
                    allow_symbol_link: None,
                    restrained: false,
                    enable_script: false,
                    config: Some(Arc::new(vh_a)),
                },
            );
            config.vhosts.insert(
                "b.test".into(),
                hj_core::config::VHostDecl {
                    name: "b.test".into(),
                    vh_root: doc_b.clone(),
                    config_file: root.join("conf/vhosts/b.test.xml"),
                    allow_symbol_link: None,
                    restrained: false,
                    enable_script: false,
                    config: Some(Arc::new(vh_b)),
                },
            );
            config.listeners.push(hj_core::config::Listener {
                name: "Default".into(),
                address: "*:80".into(),
                secure: false,
                tls: None,
                vhost_map: vec![
                    hj_core::config::VhostMap {
                        vhost: "a.test".into(),
                        domains: vec!["a.test".into()],
                    },
                    hj_core::config::VhostMap {
                        vhost: "b.test".into(),
                        domains: vec!["b.test".into()],
                    },
                ],
                uds_path: None,
                proxy_protocol: false,
                proxy_protocol_peers: Vec::new(),
            });
            crate::state::ServerState::new(
                Arc::new(config),
                None,
                None,
                None,
                Arc::new(hj_compress::PageDictRegistry::empty()),
                1,
                crate::state::XfCapsuleConfig::disabled(),
                None,
                false,
                None,
                false,
                crate::state::RewriteTuning::default(),
            )
            .unwrap()
        });
        let live = Arc::new(arc_swap::ArcSwap::new(state));
        let holder = crate::serving_generation::ServingView::new(live.clone());
        let state_for_bridge = holder.clone();
        let bridge = bridge::spawn_bridge(1, move |req: hj_core::Request, ctx: BridgeCtx| {
            let st = state_for_bridge.load_full();
            async move {
                crate::pipeline::handle(
                    st,
                    "Default",
                    ctx.peer.ip(),
                    ctx.local,
                    ctx.peer.port(),
                    ctx.is_tls,
                    ctx.client_auth_requested,
                    ctx.peer_unix,
                    ctx.tls,
                    ctx.proto,
                    None,
                    req,
                )
                .await
            }
        })
        .unwrap();
        let core = CoreHandler {
            holder,
            bridge,
            listener_name: Arc::from("Default"),
        };
        (runtime, core, root, live)
    }

    #[test]
    fn h1_keep_alive_head_reuse_isolates_memo_hint_same_and_cross_vhost() {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::sync::atomic::Ordering;

        let (_runtime, core, root) = memo_test_core(100);
        let state = core.holder.load_full();

        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let local = std_listener.local_addr().unwrap();
        std_listener.set_nonblocking(true).unwrap();

        let client = std::thread::spawn(move || {
            let stream = std::net::TcpStream::connect(local).unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            let mut writer = stream.try_clone().unwrap();
            let mut reader = BufReader::new(stream);

            let mut send_and_read = |req: &str| -> String {
                writer.write_all(req.as_bytes()).unwrap();
                writer.flush().unwrap();
                let mut status_line = String::new();
                reader.read_line(&mut status_line).unwrap();
                assert!(
                    status_line.starts_with("HTTP/1.1 200"),
                    "unexpected status: {status_line:?}"
                );
                let mut content_len = 0usize;
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line == "\r\n" || line.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':')
                        && k.trim().eq_ignore_ascii_case("content-length")
                    {
                        content_len = v.trim().parse().unwrap();
                    }
                }
                let mut body = vec![0u8; content_len];
                reader.read_exact(&mut body).unwrap();
                String::from_utf8(body).unwrap()
            };

            let req_a = "GET /a.txt HTTP/1.1\r\nHost: a.test\r\n\r\n";
            let req_x1 = "GET /x.txt HTTP/1.1\r\nHost: a.test\r\n\r\n";
            let req_x2 = "GET /x.txt HTTP/1.1\r\nHost: b.test\r\n\r\n";

            // Warm memo for all 3 targets, then run X, A, A, X, A (same vhost)
            // and X2, A, A, X2, A (cross-vhost) on the same keep-alive connection.
            assert_eq!(send_and_read(req_x1), "BODY-X-VHOST1-LONGER");
            assert_eq!(send_and_read(req_a), "BODY-A-VHOST1");
            assert_eq!(send_and_read(req_a), "BODY-A-VHOST1");
            assert_eq!(send_and_read(req_x1), "BODY-X-VHOST1-LONGER");
            assert_eq!(send_and_read(req_a), "BODY-A-VHOST1");

            assert_eq!(send_and_read(req_x2), "BODY-X-VHOST2-DIFFERENT");
            assert_eq!(send_and_read(req_a), "BODY-A-VHOST1");
            assert_eq!(send_and_read(req_a), "BODY-A-VHOST1");
            assert_eq!(send_and_read(req_x2), "BODY-X-VHOST2-DIFFERENT");
            assert_eq!(send_and_read(req_a), "BODY-A-VHOST1");
        });

        let mut monoio_rt = build_core_runtime().unwrap();
        monoio_rt.block_on(async move {
            let listener = TcpListener::from_std(std_listener).unwrap();
            let (stream, peer) = listener.accept().await.unwrap();
            handle_h1_bridged(
                stream,
                Vec::new(),
                BridgeCtx::plain(peer, local, Proto::Http1),
                core,
                CancellationToken::new(),
                None,
            )
            .await;
        });
        client.join().unwrap();
        assert!(
            state.metrics.fast_memo_hits.load(Ordering::Relaxed) > 0,
            "fast memo must have served hits during keep-alive test"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Read `count` responses with a Content-Length off `stream`.
    fn read_h1_bodies(stream: &mut std::net::TcpStream, count: usize) -> Vec<Vec<u8>> {
        use std::io::Read;
        (0..count)
            .map(|_| {
                let head = read_h1_head(stream);
                assert!(head.starts_with(b"HTTP/1.1 200"));
                let mut body = vec![0u8; h1_content_length(&head)];
                stream.read_exact(&mut body).unwrap();
                body
            })
            .collect()
    }

    /// Data segments `stream` has received (`tcpi_data_segs_in`).
    fn data_segments_received(stream: &std::net::TcpStream) -> u32 {
        const DATA_SEGS_IN: usize = 152;
        let mut info = [0u8; 256];
        let mut len = info.len() as libc::socklen_t;
        // SAFETY: `stream` is an open socket and `info`/`len` describe a writable buffer.
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_INFO,
                info.as_mut_ptr().cast(),
                &mut len,
            )
        };
        assert_eq!(rc, 0);
        assert!(len as usize >= DATA_SEGS_IN + 4);
        u32::from_ne_bytes(info[DATA_SEGS_IN..DATA_SEGS_IN + 4].try_into().unwrap())
    }

    /// Pipelined memo hits on a plaintext connection leave in one write. The buffer they
    /// were collected in used to be the one holding the response they are copied from, so
    /// every request got a write of its own.
    #[test]
    fn plaintext_h1_pipeline_of_memo_hits_is_one_write() {
        use std::io::Write;

        let (_runtime, core, root) = memo_test_core(1000);
        let (address, _finished) = serve_h1_once(core, CancellationToken::new());
        let mut stream = connect(address);
        let request = "GET /a.txt HTTP/1.1\r\nHost: a.test\r\n\r\n";
        for _ in 0..4 {
            stream.write_all(request.as_bytes()).unwrap();
            assert_eq!(read_h1_bodies(&mut stream, 1), [b"BODY-A-VHOST1"]);
        }
        for _ in 0..3 {
            let before = data_segments_received(&stream);
            stream.write_all(request.repeat(12).as_bytes()).unwrap();
            assert_eq!(read_h1_bodies(&mut stream, 12), [b"BODY-A-VHOST1"; 12]);
            assert_eq!(data_segments_received(&stream) - before, 1);
        }
        // A batch ends where the next response differs, and the order is kept.
        let other = "GET /x.txt HTTP/1.1\r\nHost: b.test\r\n\r\n";
        stream
            .write_all(format!("{request}{request}{other}{request}{other}{other}").as_bytes())
            .unwrap();
        let a = b"BODY-A-VHOST1".to_vec();
        let b = b"BODY-X-VHOST2-DIFFERENT".to_vec();
        assert_eq!(
            read_h1_bodies(&mut stream, 6),
            [a.clone(), a.clone(), b.clone(), a, b.clone(), b]
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The last response of a connection may be a memo hit too. With more requests already
    /// in flight a plain close resets the connection and can take the response with it.
    #[test]
    fn a_memo_hit_that_ends_the_connection_lingers_for_pipelined_requests() {
        use std::io::{Read, Write};

        let (_runtime, core, root) = memo_test_core(4);
        let ends = core.holder.load().metrics.h1_conn_ends.clone();
        let hits = core.holder.load_full();
        let (address, finished) = serve_h1_once(core, CancellationToken::new());
        let mut stream = connect(address);
        let request = b"GET /a.txt HTTP/1.1\r\nHost: a.test\r\n\r\n";
        for _ in 0..3 {
            stream.write_all(request).unwrap();
            assert_eq!(read_h1_bodies(&mut stream, 1), [b"BODY-A-VHOST1"]);
        }
        // The fourth request reaches the keep-alive cap; the client does not know that yet.
        stream.write_all(&request.repeat(2)).unwrap();
        for _ in 0..5 {
            std::thread::sleep(std::time::Duration::from_millis(30));
            stream
                .write_all(request)
                .expect("the server still takes what was in flight");
        }
        let mut wire = Vec::new();
        stream
            .read_to_end(&mut wire)
            .expect("EOF after the last response, not a reset");
        let wire = String::from_utf8(wire).unwrap().to_ascii_lowercase();
        assert_eq!(wire.matches("http/1.1 200").count(), 1, "{wire}");
        assert!(wire.contains("connection: close\r\n"), "{wire}");
        assert!(wire.ends_with("body-a-vhost1"), "{wire}");
        drop(stream);
        finished
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("the lingering close ends at the client's EOF");
        assert_eq!(
            hits.metrics
                .fast_memo_hits
                .load(std::sync::atomic::Ordering::Relaxed),
            3,
            "every response but the first came from the memo"
        );
        assert_eq!(
            ends.snapshot().filter(|(_, n)| *n > 0).collect::<Vec<_>>(),
            [("keepalive_cap", 1)]
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    // ---- (U1) response-writer serialization ----
    #[test]
    fn serialize_head_omits_body_but_keeps_representation_length() {
        let mut h = http::HeaderMap::new();
        h.insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("text/html"),
        );
        let out = serialize_h1_response_head(http::StatusCode::OK, &h, 17, true, true);
        let s = String::from_utf8_lossy(&out);
        assert!(
            s.contains("content-length: 17\r\n"),
            "advertises the GET length: {s}"
        );
        assert!(out.ends_with(b"\r\n\r\n"), "ends at the header terminator");
    }

    #[test]
    fn serialize_empty_head_advertises_handler_content_length_not_zero() {
        // (audit-2026-07-01) hj-static's HEAD contract returns `Body::Empty` + a real
        // `Content-Length`. The writer must advertise that representation length, not recompute
        // `content-length: 0` from the (deliberately empty) body — a HEAD of a 6-byte file must
        // still say `content-length: 6` (RFC 9110 §9.3.2).
        let mut h = http::HeaderMap::new();
        h.insert(
            http::header::CONTENT_LENGTH,
            http::HeaderValue::from_static("6"),
        );
        let out = serialize_h1_response_head(http::StatusCode::OK, &h, 0, true, true);
        let s = String::from_utf8_lossy(&out);
        assert!(
            s.contains("content-length: 6\r\n"),
            "empty HEAD must advertise the handler's length, got: {s}"
        );
        assert!(
            !s.contains("content-length: 0\r\n"),
            "must not advertise 0 for a non-empty resource: {s}"
        );
        assert!(out.ends_with(b"\r\n\r\n"), "no body on the wire");
    }

    #[test]
    fn serialize_strips_hop_by_hop_and_overrides_backend_content_length() {
        let mut h = http::HeaderMap::new();
        h.insert(
            http::header::CONNECTION,
            http::HeaderValue::from_static("keep-alive"),
        );
        h.insert(
            http::header::TRANSFER_ENCODING,
            http::HeaderValue::from_static("chunked"),
        );
        h.insert(
            http::header::CONTENT_LENGTH,
            http::HeaderValue::from_static("999"),
        ); // wrong
        h.insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("text/plain"),
        );
        let out = serialize_h1_response_head(http::StatusCode::OK, &h, 5, false, true);
        let s = String::from_utf8_lossy(&out).to_ascii_lowercase();
        assert!(!s.contains("transfer-encoding"), "TE stripped: {s}");
        assert_eq!(
            s.matches("content-length:").count(),
            1,
            "one authoritative CL"
        );
        assert!(
            s.contains("content-length: 5\r\n"),
            "body.len() overrides backend 999: {s}"
        );
        assert_eq!(
            s.matches("connection:").count(),
            1,
            "only our connection header"
        );
        assert!(out.ends_with(b"\r\n\r\n"));
    }

    #[test]
    fn buffered_response_head_allocation_is_independent_of_body_size() {
        let head = serialize_h1_response_head(
            http::StatusCode::OK,
            &http::HeaderMap::new(),
            64 * 1024 * 1024,
            false,
            true,
        );
        assert!(
            head.capacity() < 1024,
            "body bytes must not be copied into the head"
        );
        assert!(String::from_utf8_lossy(&head).contains("content-length: 67108864\r\n"));
    }

    #[test]
    fn body_forbidden_statuses_have_headers_only_status_specific_framing() {
        let mut headers = http::HeaderMap::new();
        headers.insert(http::header::CONTENT_LENGTH, "123".parse().unwrap());
        for (status, expected_length) in [
            (http::StatusCode::CONTINUE, None),
            (http::StatusCode::NO_CONTENT, None),
            (http::StatusCode::RESET_CONTENT, Some(0)),
            (http::StatusCode::NOT_MODIFIED, Some(123)),
        ] {
            let full = serialize_h1_response_head(status, &headers, 7, false, true);
            let streamed = serialize_h1_stream_head(status, &headers, Some(7), false, true);
            for wire in [&full, &streamed] {
                let text = String::from_utf8_lossy(wire).to_ascii_lowercase();
                assert!(!text.contains("transfer-encoding"), "{status}: {text}");
                match expected_length {
                    Some(n) => assert!(
                        text.contains(&format!("content-length: {n}\r\n")),
                        "{status}: {text}"
                    ),
                    None => assert!(!text.contains("content-length:"), "{status}: {text}"),
                }
                assert!(wire.ends_with(b"\r\n\r\n"), "{status}: headers only");
            }
        }
    }

    #[test]
    fn undeclared_304_and_empty_head_never_advertise_zero_length() {
        let empty = http::HeaderMap::new();
        for wire in [
            serialize_h1_response_head(http::StatusCode::NOT_MODIFIED, &empty, 0, false, true),
            serialize_h1_response_head(http::StatusCode::NOT_MODIFIED, &empty, 0, true, true),
            serialize_h1_response_head(http::StatusCode::OK, &empty, 0, true, true),
            serialize_h1_stream_head(http::StatusCode::NOT_MODIFIED, &empty, Some(9), false, true),
        ] {
            let text = String::from_utf8_lossy(&wire).to_ascii_lowercase();
            assert!(!text.contains("content-length"), "{text}");
            assert!(!text.contains("transfer-encoding"), "{text}");
            assert!(wire.ends_with(b"\r\n\r\n"));
        }
        let get = serialize_h1_response_head(http::StatusCode::OK, &empty, 0, false, true);
        assert!(String::from_utf8_lossy(&get).contains("content-length: 0\r\n"));
    }

    fn capture_h1_response(response: bridge::BridgeResp) -> Vec<u8> {
        capture_h1_response_throttled(response, &mut None)
    }

    fn capture_h1_response_throttled(
        response: bridge::BridgeResp,
        throttle: &mut Option<hj_http::BandwidthThrottle>,
    ) -> Vec<u8> {
        let (wire, failed) = capture_h1_response_options(response, throttle, false, false, false);
        assert!(!failed);
        wire
    }

    fn capture_h1_response_options(
        response: bridge::BridgeResp,
        throttle: &mut Option<hj_http::BandwidthThrottle>,
        is_head: bool,
        use_sendfile: bool,
        http10: bool,
    ) -> (Vec<u8>, bool) {
        use std::io::Read;

        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = std_listener.local_addr().unwrap();
        std_listener.set_nonblocking(true).unwrap();
        // Here, so that a client that cannot connect fails the test and does not leave it
        // waiting in accept.
        let mut stream = std::net::TcpStream::connect(address).unwrap();
        let client = std::thread::spawn(move || {
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            let mut wire = Vec::new();
            stream.read_to_end(&mut wire).unwrap();
            wire
        });
        let mut runtime = build_core_runtime().unwrap();
        let failed = runtime.block_on(async move {
            let listener = TcpListener::from_std(std_listener).unwrap();
            let (mut stream, _) = listener.accept().await.unwrap();
            let sendfile_fd = use_sendfile.then(|| stream.as_raw_fd());
            let result = write_h1_response(
                &mut stream,
                response,
                is_head,
                false,
                http10,
                throttle,
                sendfile_fd,
                None,
                &CancellationToken::new(),
            )
            .await;
            assert!(result.close);
            let _ = stream.shutdown().await;
            result.failed
        });
        (client.join().unwrap(), failed)
    }

    #[test]
    fn plaintext_h1_sendfile_preserves_large_range_and_content_length() {
        use std::sync::atomic::Ordering;

        let sendfile_before = H1_SENDFILE_BYTES.load(Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "httpjet-sendfile-range-{}-{}.bin",
            std::process::id(),
            std::thread::current().name().unwrap_or("test")
        ));
        let bytes: Vec<u8> = (0..(2 * 1024 * 1024 + 333))
            .map(|index| (index % 251) as u8)
            .collect();
        std::fs::write(&path, &bytes).unwrap();
        let start = 117u64;
        let end = bytes.len() as u64 - 219;
        let response = bridge::BridgeResp {
            suppress_h2_hints: false,
            completion: None,
            status: http::StatusCode::PARTIAL_CONTENT,
            headers: http::HeaderMap::new(),
            shared_headers: None,
            body: bridge::BridgeBody::File(hj_core::FileBody {
                path: path.clone(),
                file: Some(std::fs::File::open(&path).unwrap()),
                len: bytes.len() as u64,
                range: Some((start, end)),
                cached: None,
            }),
            bw_rate: None,
        };
        let (wire, failed) = capture_h1_response_options(response, &mut None, false, true, false);
        assert!(!failed);
        let split = wire.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        let head = String::from_utf8_lossy(&wire[..split]).to_ascii_lowercase();
        let expected = (end - start + 1) as usize;
        assert!(head.contains(&format!("content-length: {expected}\r\n")));
        assert_eq!(&wire[split..], &bytes[start as usize..=end as usize]);
        assert!(
            H1_SENDFILE_BYTES
                .load(Ordering::Relaxed)
                .saturating_sub(sendfile_before)
                >= expected as u64,
            "the selected range must traverse sendfile"
        );
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn rate_limited_file_paces_the_last_byte_before_socket_close() {
        for direct in [true, false] {
            check_paced_range(direct);
        }
    }

    fn check_paced_range(direct: bool) {
        use std::sync::atomic::Ordering;
        let before = H1_SENDFILE_BYTES.load(Ordering::Relaxed);
        use std::io::Read;
        use std::time::{Duration, Instant};
        let path = std::env::temp_dir().join(format!("paced-file-{}", std::process::id()));
        const SIZE: usize = 64 * 1024;
        const RATE: u64 = 32 * 1024;
        std::fs::write(&path, vec![17u8; SIZE + 128]).unwrap();
        let response = bridge::BridgeResp {
            status: http::StatusCode::PARTIAL_CONTENT,
            headers: http::HeaderMap::new(),
            shared_headers: None,
            completion: None,
            suppress_h2_hints: false,
            bw_rate: Some(RATE),
            body: bridge::BridgeBody::File(hj_core::FileBody {
                path: path.clone(),
                file: Some(std::fs::File::open(&path).unwrap()),
                len: (SIZE + 128) as u64,
                range: Some((32, (SIZE + 31) as u64)),
                cached: None,
            }),
        };
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let reader = std::thread::spawn(move || {
            let mut socket = std::net::TcpStream::connect(addr).unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(4)))
                .unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                let mut b = [0];
                socket.read_exact(&mut b).unwrap();
                head.push(b[0]);
            }
            let started = Instant::now();
            let mut body = vec![0; SIZE];
            socket.read_exact(&mut body[..RATE as usize]).unwrap();
            let first = started.elapsed();
            socket.read_exact(&mut body[RATE as usize..]).unwrap();
            let received = started.elapsed();
            assert!(body.iter().all(|b| *b == 17));
            (first, received)
        });
        let mut rt = build_core_runtime().unwrap();
        rt.block_on(async {
            let listener = TcpListener::from_std(listener).unwrap();
            let (mut socket, _) = listener.accept().await.unwrap();
            let fd = socket.as_raw_fd();
            let result = write_h1_response(
                &mut socket,
                response,
                false,
                true,
                false,
                &mut hj_http::BandwidthThrottle::new(RATE),
                direct.then_some(fd),
                None,
                &CancellationToken::new(),
            )
            .await;
            assert!(!result.failed);
        });
        let (first, elapsed) = reader.join().unwrap();
        std::fs::remove_file(path).unwrap();
        assert!(
            elapsed.saturating_sub(first) >= Duration::from_millis(650),
            "direct={direct}, first={first:?}, last={elapsed:?}"
        );
        if direct {
            assert!(
                H1_SENDFILE_BYTES
                    .load(Ordering::Relaxed)
                    .saturating_sub(before)
                    >= SIZE as u64
            );
        }
    }

    #[test]
    fn plaintext_h1_file_short_read_fails_closed_after_partial_body() {
        let path =
            std::env::temp_dir().join(format!("httpjet-sendfile-short-{}.bin", std::process::id()));
        std::fs::write(&path, b"short").unwrap();
        let response = bridge::BridgeResp {
            suppress_h2_hints: false,
            completion: None,
            status: http::StatusCode::OK,
            headers: http::HeaderMap::new(),
            shared_headers: None,
            body: bridge::BridgeBody::File(hj_core::FileBody {
                path: path.clone(),
                file: Some(std::fs::File::open(&path).unwrap()),
                len: 100,
                range: None,
                cached: None,
            }),
            bw_rate: None,
        };
        let (wire, failed) = capture_h1_response_options(response, &mut None, false, true, false);
        assert!(failed, "short source must close the connection as an error");
        assert!(wire.ends_with(b"short"));
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn plaintext_h1_sendfile_client_abort_is_an_error() {
        use std::io::Read;

        let path =
            std::env::temp_dir().join(format!("httpjet-sendfile-abort-{}.bin", std::process::id()));
        let source = std::fs::File::create(&path).unwrap();
        source.set_len(32 * 1024 * 1024).unwrap();
        drop(source);
        let response = bridge::BridgeResp {
            suppress_h2_hints: false,
            completion: None,
            status: http::StatusCode::OK,
            headers: http::HeaderMap::new(),
            shared_headers: None,
            body: bridge::BridgeBody::File(hj_core::FileBody {
                path: path.clone(),
                file: Some(std::fs::File::open(&path).unwrap()),
                len: 32 * 1024 * 1024,
                range: None,
                cached: None,
            }),
            bw_rate: None,
        };
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let client = std::thread::spawn(move || {
            let mut socket = std::net::TcpStream::connect(address).unwrap();
            socket
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                socket.read_exact(&mut byte).unwrap();
                head.push(byte[0]);
            }
            drop(socket);
        });
        let mut runtime = build_core_runtime().unwrap();
        let failed = runtime.block_on(async move {
            let listener = TcpListener::from_std(listener).unwrap();
            let (mut socket, _) = listener.accept().await.unwrap();
            let fd = socket.as_raw_fd();
            let outcome = write_h1_response(
                &mut socket,
                response,
                false,
                false,
                false,
                &mut None,
                Some(fd),
                None,
                &CancellationToken::new(),
            )
            .await;
            outcome.failed
        });
        client.join().unwrap();
        assert!(
            failed,
            "a peer abort must not complete a partial file response"
        );
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn plaintext_h1_head_never_sends_file_bytes() {
        let path =
            std::env::temp_dir().join(format!("httpjet-sendfile-head-{}.bin", std::process::id()));
        std::fs::write(&path, b"body-must-not-appear").unwrap();
        let response = bridge::BridgeResp {
            suppress_h2_hints: false,
            completion: None,
            status: http::StatusCode::OK,
            headers: http::HeaderMap::new(),
            shared_headers: None,
            body: bridge::BridgeBody::File(hj_core::FileBody {
                path: path.clone(),
                file: Some(std::fs::File::open(&path).unwrap()),
                len: 20,
                range: None,
                cached: None,
            }),
            bw_rate: None,
        };
        let (wire, failed) = capture_h1_response_options(response, &mut None, true, true, false);
        assert!(!failed);
        assert!(wire.ends_with(b"\r\n\r\n"));
        assert!(!wire.windows(4).any(|w| w == b"body"));
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn throttled_full_body_write_is_paced() {
        // 512 KiB at 300 KiB/s: the initial bucket (1× rate) covers the first burst and
        // the rest drains at the configured rate (~0.7 s). The floor is deliberately
        // generous; the point is "measurably paced", not a precise-duration assertion.
        let body = bytes::Bytes::from(vec![b'x'; 512 * 1024]);
        let tail = body.slice(body.len() - 16..);
        let response = bridge::BridgeResp {
            suppress_h2_hints: false,
            completion: None,
            status: http::StatusCode::OK,
            headers: http::HeaderMap::new(),
            shared_headers: None,
            body: bridge::BridgeBody::Full(body),
            bw_rate: Some(300_000),
        };
        let started = std::time::Instant::now();
        // The connection loop reconciles resp.bw_rate into the per-connection bucket
        // before calling the writer; mirror that here.
        let mut throttle = hj_http::BandwidthThrottle::new(300_000);
        let wire = capture_h1_response_throttled(response, &mut throttle);
        let elapsed = started.elapsed();
        assert!(
            elapsed >= std::time::Duration::from_millis(400),
            "a 512 KiB body at 300 KiB/s must take ≳0.4 s, took {elapsed:?}"
        );
        assert!(
            elapsed < std::time::Duration::from_secs(5),
            "pacing ran away: {elapsed:?}"
        );
        assert!(wire.ends_with(&tail[..]), "whole body must be written");
    }

    #[test]
    fn unthrottled_full_body_write_is_not_delayed() {
        let body = bytes::Bytes::from(vec![b'y'; 512 * 1024]);
        let tail = body.slice(body.len() - 16..);
        let response = bridge::BridgeResp {
            suppress_h2_hints: false,
            completion: None,
            status: http::StatusCode::OK,
            headers: http::HeaderMap::new(),
            shared_headers: None,
            body: bridge::BridgeBody::Full(body),
            bw_rate: None,
        };
        let started = std::time::Instant::now();
        let wire = capture_h1_response(response);
        assert!(
            started.elapsed() < std::time::Duration::from_millis(400),
            "no rate configured ⇒ no pacing"
        );
        assert!(wire.ends_with(&tail[..]));
    }

    #[test]
    fn full_and_stream_writers_discard_forbidden_response_bodies() {
        let full = capture_h1_response(bridge::BridgeResp {
            suppress_h2_hints: false,
            completion: None,
            status: http::StatusCode::NO_CONTENT,
            headers: http::HeaderMap::new(),
            shared_headers: None,
            body: bridge::BridgeBody::Full(bytes::Bytes::from_static(b"full-sentinel")),
            bw_rate: None,
        });

        let (tx, rx) = tokio::sync::mpsc::channel(1);
        tx.try_send(bridge::StreamItem::Data(bytes::Bytes::from_static(
            b"stream-sentinel",
        )))
        .unwrap();
        let streamed = capture_h1_response(bridge::BridgeResp {
            suppress_h2_hints: false,
            completion: None,
            status: http::StatusCode::NO_CONTENT,
            headers: http::HeaderMap::new(),
            shared_headers: None,
            body: bridge::BridgeBody::Stream {
                rx,
                len: Some(15),
                trailers: false,
            },
            bw_rate: None,
        });

        for wire in [&full, &streamed] {
            let text = String::from_utf8_lossy(wire).to_ascii_lowercase();
            assert!(text.starts_with("http/1.1 204 no content\r\n"));
            assert!(!text.contains("content-length"));
            assert!(!text.contains("transfer-encoding"));
            assert!(!text.contains("sentinel"));
            assert!(wire.ends_with(b"\r\n\r\n"));
        }
        assert!(tx.is_closed(), "the forbidden stream producer is cancelled");
    }

    #[test]
    fn chunked_stream_writer_preserves_wire_framing() {
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        tx.try_send(bridge::StreamItem::Data(bytes::Bytes::from_static(
            b"chunk-data",
        )))
        .unwrap();
        drop(tx);
        let wire = capture_h1_response(bridge::BridgeResp {
            suppress_h2_hints: false,
            completion: None,
            status: http::StatusCode::OK,
            headers: http::HeaderMap::new(),
            shared_headers: None,
            body: bridge::BridgeBody::Stream {
                rx,
                len: None,
                trailers: false,
            },
            bw_rate: None,
        });
        let split = wire
            .windows(4)
            .position(|part| part == b"\r\n\r\n")
            .unwrap()
            + 4;
        let head = String::from_utf8_lossy(&wire[..split]).to_ascii_lowercase();
        assert!(head.contains("transfer-encoding: chunked\r\n"));
        assert_eq!(&wire[split..], b"a\r\nchunk-data\r\n0\r\n\r\n");
    }

    /// Regression (#609): an HTTP/1.0 client cannot decode chunked framing, so an
    /// unknown-length stream is close-delimited: raw bytes, no Transfer-Encoding.
    #[test]
    fn http10_unknown_length_stream_is_close_delimited() {
        let (tx, rx) = tokio::sync::mpsc::channel(2);
        tx.try_send(bridge::StreamItem::Data(bytes::Bytes::from_static(
            b"chunk-data",
        )))
        .unwrap();
        tx.try_send(bridge::StreamItem::Data(bytes::Bytes::from_static(b"more")))
            .unwrap();
        drop(tx);
        let (wire, failed) = capture_h1_response_options(
            bridge::BridgeResp {
                suppress_h2_hints: false,
                completion: None,
                status: http::StatusCode::OK,
                headers: http::HeaderMap::new(),
                shared_headers: None,
                body: bridge::BridgeBody::Stream {
                    rx,
                    len: None,
                    trailers: false,
                },
                bw_rate: None,
            },
            &mut None,
            false,
            false,
            true,
        );
        assert!(!failed);
        let split = wire
            .windows(4)
            .position(|part| part == b"\r\n\r\n")
            .unwrap()
            + 4;
        let head = String::from_utf8_lossy(&wire[..split]).to_ascii_lowercase();
        assert!(!head.contains("transfer-encoding"), "{head}");
        assert!(!head.contains("content-length"), "{head}");
        assert!(head.contains("connection: close\r\n"), "{head}");
        assert_eq!(&wire[split..], b"chunk-datamore");
    }

    #[test]
    fn http10_known_length_stream_keeps_content_length() {
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        tx.try_send(bridge::StreamItem::Data(bytes::Bytes::from_static(b"abc")))
            .unwrap();
        drop(tx);
        let (wire, failed) = capture_h1_response_options(
            bridge::BridgeResp {
                suppress_h2_hints: false,
                completion: None,
                status: http::StatusCode::OK,
                headers: http::HeaderMap::new(),
                shared_headers: None,
                body: bridge::BridgeBody::Stream {
                    rx,
                    len: Some(3),
                    trailers: false,
                },
                bw_rate: None,
            },
            &mut None,
            false,
            false,
            true,
        );
        assert!(!failed);
        let text = String::from_utf8_lossy(&wire).to_ascii_lowercase();
        assert!(text.contains("content-length: 3\r\n"), "{text}");
        assert!(!text.contains("transfer-encoding"), "{text}");
        assert!(text.ends_with("\r\n\r\nabc"), "{text}");
    }

    /// A body that can end in trailers is chunked even if its length is known. HTTP/1.0
    /// cannot carry trailers: raw bytes delimited by the close.
    #[test]
    fn stream_writer_frames_trailers_for_each_http1_version() {
        let response = |len| {
            let (tx, rx) = tokio::sync::mpsc::channel(4);
            for data in ["chunk-data", "", "more"] {
                tx.try_send(bridge::StreamItem::Data(data.into())).unwrap();
            }
            let mut fields = http::HeaderMap::new();
            fields.insert("x-checksum", "ok".parse().unwrap());
            tx.try_send(bridge::StreamItem::trailers(fields)).unwrap();
            bridge::BridgeResp {
                suppress_h2_hints: false,
                completion: None,
                status: http::StatusCode::OK,
                headers: http::HeaderMap::new(),
                shared_headers: None,
                body: bridge::BridgeBody::Stream {
                    rx,
                    len,
                    trailers: true,
                },
                bw_rate: None,
            }
        };
        for len in [None, Some(14)] {
            for (is_head, http10) in [(false, false), (false, true), (true, false), (true, true)] {
                let (wire, failed) =
                    capture_h1_response_options(response(len), &mut None, is_head, false, http10);
                assert!(!failed);
                let wire = String::from_utf8(wire).unwrap();
                let (head, body) = wire.split_once("\r\n\r\n").unwrap();
                let head = head.to_ascii_lowercase();
                assert_eq!(
                    head.contains("transfer-encoding: chunked"),
                    !is_head && !http10,
                    "{head}"
                );
                assert_eq!(
                    head.contains("content-length: 14"),
                    is_head && !http10 && len.is_some(),
                    "{head}"
                );
                assert_eq!(
                    body,
                    match (is_head, http10) {
                        (true, _) => "",
                        (false, true) => "chunk-datamore",
                        (false, false) =>
                            "a\r\nchunk-data\r\n4\r\nmore\r\n0\r\nx-checksum: ok\r\n\r\n",
                    }
                );
            }
        }
    }

    /// A backend that fails after the head leaves the body unterminated, and the
    /// connection is closed.
    #[test]
    fn an_aborted_stream_is_never_terminated() {
        for trailers in [false, true] {
            for data in [&[][..], &["part"], &["part", "two"]] {
                let (tx, rx) = tokio::sync::mpsc::channel(4);
                for data in data {
                    tx.try_send(bridge::StreamItem::Data((*data).into()))
                        .unwrap();
                }
                tx.try_send(bridge::StreamItem::Abort).unwrap();
                let (wire, failed) = capture_h1_response_options(
                    bridge::BridgeResp {
                        suppress_h2_hints: false,
                        completion: None,
                        status: http::StatusCode::OK,
                        headers: http::HeaderMap::new(),
                        shared_headers: None,
                        body: bridge::BridgeBody::Stream {
                            rx,
                            len: None,
                            trailers,
                        },
                        bw_rate: None,
                    },
                    &mut None,
                    false,
                    false,
                    false,
                );
                assert!(failed);
                let wire = String::from_utf8(wire).unwrap();
                let (_, body) = wire.split_once("\r\n\r\n").unwrap();
                let sent: String = data
                    .iter()
                    .map(|data| format!("{:x}\r\n{data}\r\n", data.len()))
                    .collect();
                assert_eq!(body, sent);
            }
        }
    }

    #[test]
    fn unknown_length_head_never_advertises_chunked_framing() {
        let headers = http::HeaderMap::new();
        let wire = serialize_h1_stream_head(http::StatusCode::OK, &headers, None, true, true);
        let text = String::from_utf8(wire).unwrap().to_ascii_lowercase();
        assert!(!text.contains("transfer-encoding"));
        assert!(!text.contains("content-length"));
    }

    #[test]
    fn serialize_websocket_upgrade_preserves_switch_headers_without_framing() {
        let mut headers = http::HeaderMap::new();
        headers.insert(http::header::CONNECTION, "upgrade".parse().unwrap());
        headers.insert(http::header::UPGRADE, "websocket".parse().unwrap());
        headers.insert("sec-websocket-accept", "answer".parse().unwrap());
        headers.insert(http::header::CONTENT_LENGTH, "0".parse().unwrap());
        let wire = serialize_h1_upgrade_response(http::StatusCode::SWITCHING_PROTOCOLS, &headers);
        let text = String::from_utf8(wire).unwrap().to_ascii_lowercase();
        assert!(text.starts_with("http/1.1 101 switching protocols\r\n"));
        assert!(text.contains("connection: upgrade\r\n"));
        assert!(text.contains("upgrade: websocket\r\n"));
        assert!(text.contains("sec-websocket-accept: answer\r\n"));
        assert!(!text.contains("content-length"));
        assert!(text.ends_with("\r\n\r\n"));
    }

    #[test]
    fn h1_websocket_echo_preserves_buffered_prefix_over_plaintext() {
        use monoio::io::AsyncReadRent;

        let (_tokio_runtime, core) = websocket_test_core();
        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let local = std_listener.local_addr().unwrap();
        std_listener.set_nonblocking(true).unwrap();
        let prefix = b"buffered-first-frame";
        let client = std::thread::spawn(move || {
            let stream = std::net::TcpStream::connect(local).unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            websocket_client(stream, prefix);
        });

        let mut runtime = build_core_runtime().unwrap();
        runtime.block_on(async move {
            let listener = TcpListener::from_std(std_listener).unwrap();
            let (mut stream, peer) = listener.accept().await.unwrap();
            let expected = WS_REQUEST.len() + prefix.len();
            let mut buffered = Vec::with_capacity(expected);
            while buffered.len() < expected {
                let (result, chunk) = stream.read(vec![0u8; expected - buffered.len()]).await;
                let read = result.unwrap();
                assert!(read > 0);
                buffered.extend_from_slice(&chunk[..read]);
            }
            handle_h1_bridged(
                stream,
                buffered,
                BridgeCtx::plain(peer, local, Proto::Http1),
                core,
                CancellationToken::new(),
                None,
            )
            .await;
        });
        client.join().unwrap();
    }

    /// Regression (#805): after the client half-closes an upgraded connection, the
    /// relay keeps writing upstream data to it until upstream EOF instead of ending at
    /// the first direction to finish.
    #[test]
    fn h1_websocket_relays_upstream_reply_after_client_half_close() {
        use std::io::{Read, Write};

        let (_tokio_runtime, core) = websocket_test_core();
        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let local = std_listener.local_addr().unwrap();
        std_listener.set_nonblocking(true).unwrap();
        let request =
            String::from_utf8(WS_REQUEST.to_vec())
                .unwrap()
                .replacen("/echo", "/halfclose", 1);
        let client = std::thread::spawn(move || {
            let mut stream = std::net::TcpStream::connect(local).unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            stream.write_all(request.as_bytes()).unwrap();
            let head = read_h1_head(&mut stream);
            assert!(
                String::from_utf8_lossy(&head)
                    .to_ascii_lowercase()
                    .starts_with("http/1.1 101 switching protocols\r\n")
            );
            stream.write_all(b"bye").unwrap();
            stream.shutdown(std::net::Shutdown::Write).unwrap();
            let mut rest = Vec::new();
            stream.read_to_end(&mut rest).unwrap();
            assert_eq!(rest, b"reply:bye", "upstream reply after the client's FIN");
        });

        let mut runtime = build_core_runtime().unwrap();
        runtime.block_on(async move {
            let listener = TcpListener::from_std(std_listener).unwrap();
            let (stream, peer) = listener.accept().await.unwrap();
            handle_h1_bridged(
                stream,
                Vec::new(),
                BridgeCtx::plain(peer, local, Proto::Http1),
                core,
                CancellationToken::new(),
                None,
            )
            .await;
        });
        client.join().unwrap();
    }

    #[test]
    fn extracted_body_capacity_is_released_with_pipelined_bytes_kept() {
        let mut acc = vec![b'x'; 1 << 20];
        acc.push(b'G');
        acc.drain(..1 << 20);
        assert!(acc.capacity() >= 1 << 20, "drain keeps the peak capacity");
        release_intake_capacity(&mut acc);
        assert_eq!(acc, b"G");
        assert!(acc.capacity() <= INTAKE_RETAIN_CAP);
        let mut small = Vec::with_capacity(8192);
        small.extend_from_slice(b"abc");
        let ptr = small.as_ptr();
        release_intake_capacity(&mut small);
        assert_eq!(small.as_ptr(), ptr, "a small buffer is kept as is");
    }

    #[test]
    fn large_incomplete_body_keeps_the_prefix_and_following_request() {
        let head = b"POST /upload HTTP/1.1\r\ncontent-length: 65536\r\n\r\n";
        let next = b"GET /next HTTP/1.1\r\nhost: example.test\r\n\r\n";
        let body: Vec<_> = (0..65536).map(|v| v as u8).collect();
        for split in [0, 3, 8192, 65535, 65536] {
            let mut acc = head.to_vec();
            acc.extend_from_slice(&body[..split]);
            let offset = start_fixed_body(&mut acc, head.len(), body.len());
            assert_eq!(offset, if split < body.len() { 0 } else { head.len() });
            for chunk in body[split..].chunks(7001) {
                hj_core::upload::append(&mut acc, chunk);
            }
            hj_core::upload::append(&mut acc, next);
            assert_eq!(take_fixed_body(&mut acc, offset, body.len()), body);
            assert_eq!(acc, next);
        }
    }

    #[test]
    fn fixed_body_reuses_intake_allocation_and_preserves_pipeline() {
        let head = b"POST /upload HTTP/1.1\r\ncontent-length: 1048576\r\n\r\n";
        let body = vec![b'x'; 1 << 20];
        let pipelined = b"GET /next HTTP/1.1\r\nhost: example.test\r\n\r\n";
        let mut acc = Vec::with_capacity(head.len() + body.len() + pipelined.len());
        acc.extend_from_slice(head);
        acc.extend_from_slice(&body);
        acc.extend_from_slice(pipelined);
        let intake_allocation = acc.as_ptr();

        let extracted = take_fixed_body(&mut acc, head.len(), body.len());

        assert_eq!(extracted, body);
        assert_eq!(acc, pipelined);
        assert_eq!(
            extracted.as_ptr(),
            intake_allocation,
            "the body keeps the intake allocation instead of allocating a second body copy"
        );
    }

    #[test]
    fn empty_fixed_body_keeps_pipeline_without_pinning_intake_allocation() {
        let head = b"GET /first HTTP/1.1\r\nhost: example.test\r\n\r\n";
        let pipelined = b"GET /next HTTP/1.1\r\nhost: example.test\r\n\r\n";
        let mut acc = Vec::with_capacity(1 << 20);
        acc.extend_from_slice(head);
        acc.extend_from_slice(pipelined);
        let oversized_intake = acc.as_ptr();

        let extracted = take_fixed_body(&mut acc, head.len(), 0);

        assert!(extracted.is_empty());
        assert_eq!(extracted.capacity(), 0);
        assert_eq!(acc, pipelined);
        assert!(acc.capacity() <= INTAKE_RETAIN_CAP);
        assert_ne!(
            acc.as_ptr(),
            oversized_intake,
            "the pipeline must not retain the oversized intake allocation"
        );
    }

    #[test]
    fn wildcard_listener_reports_the_accepted_interface_as_local() {
        let std_listener = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
        std_listener.set_nonblocking(true).unwrap();
        let bound = std_listener.local_addr().unwrap();
        let port = bound.port();
        let client = std::thread::spawn(move || {
            let _s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(200));
        });
        let mut runtime = build_core_runtime().unwrap();
        runtime.block_on(async move {
            let listener = TcpListener::from_std(std_listener).unwrap();
            let (stream, _peer) = listener.accept().await.unwrap();
            let local = connection_local_addr(&stream, bound);
            assert_eq!(local, SocketAddr::from(([127, 0, 0, 1], port)));
            let fixed: SocketAddr = "192.0.2.1:80".parse().unwrap();
            assert_eq!(connection_local_addr(&stream, fixed), fixed);
        });
        client.join().unwrap();
    }

    /// Server half of [`tls_drain_received_accounts_for_pipelined_records`]: the client
    /// pipelines `sent` plaintext bytes with its Finished; returns (drained, prefix,
    /// plaintext the userspace or raw-socket continuation still yields).
    fn pipelined_after_finished(sent: usize) -> (bool, Vec<u8>, usize) {
        use monoio::io::AsyncReadRent;
        use std::io::Write;

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert = rustls::pki_types::CertificateDer::from(certified.cert.der().to_vec());
        let key = rustls::pki_types::PrivateKeyDer::try_from(certified.signing_key.serialize_der())
            .unwrap();
        let mut server_config = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key)
        .unwrap();
        server_config.send_tls13_tickets = 0;
        let acceptor = monoio_rustls::TlsAcceptor::from(Arc::new(server_config));
        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = std_listener.local_addr().unwrap();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let client = std::thread::spawn(move || {
            let mut roots = rustls::RootCertStore::empty();
            roots.add(cert).unwrap();
            let config = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
            let mut conn =
                rustls::ClientConnection::new(Arc::new(config), "localhost".try_into().unwrap())
                    .unwrap();
            let mut socket = std::net::TcpStream::connect(address).unwrap();
            loop {
                while conn.wants_write() && conn.is_handshaking() {
                    conn.write_tls(&mut socket).unwrap();
                }
                if !conn.is_handshaking() {
                    break;
                }
                conn.read_tls(&mut socket).unwrap();
                conn.process_new_packets().unwrap();
            }
            conn.writer().write_all(&vec![b'A'; sent]).unwrap();
            let mut burst = Vec::new();
            while conn.wants_write() {
                conn.write_tls(&mut burst).unwrap();
            }
            socket.write_all(&burst).unwrap();
            let _ = done_rx.recv_timeout(std::time::Duration::from_secs(10));
        });
        std_listener.set_nonblocking(true).unwrap();
        let mut runtime = build_core_runtime().unwrap();
        let result = runtime.block_on(async move {
            let listener = TcpListener::from_std(std_listener).unwrap();
            let (stream, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(stream).await.unwrap();
            monoio::time::sleep(std::time::Duration::from_millis(200)).await;
            let mut prefix = Vec::new();
            let drained = tls.drain_received(&mut prefix).unwrap();
            let mut rest = 0usize;
            if drained {
                // What a kernel-TLS socket would see next: whole records only.
                let (mut io, _session) = tls.into_parts();
                let mut raw = Vec::new();
                while prefix.len() + rest < sent {
                    let (n, buf) = io.read(vec![0u8; 65536]).await;
                    let n = n.unwrap();
                    assert!(n > 0, "socket closed before every record arrived");
                    raw.extend_from_slice(&buf[..n]);
                    let mut at = 0;
                    rest = 0;
                    while at + 5 <= raw.len() {
                        let len = u16::from_be_bytes([raw[at + 3], raw[at + 4]]) as usize;
                        if at + 5 + len > raw.len() {
                            break;
                        }
                        assert_eq!(raw[at], 0x17, "application-data record at offset {at}");
                        rest += len - 17;
                        at += 5 + len;
                    }
                }
            } else {
                while prefix.len() + rest < sent {
                    let (n, _) = tls.read(vec![0u8; 65536]).await;
                    let n = n.unwrap();
                    assert!(n > 0);
                    rest += n;
                }
            }
            (drained, prefix, rest)
        });
        let _ = done_tx.send(());
        client.join().unwrap();
        result
    }

    #[test]
    fn tls_drain_received_accounts_for_pipelined_records() {
        // 5000 bytes sit wholly in the adapter's 16 KiB read-ahead: draining only the
        // decrypted plaintext saw 0 of them, so a kTLS handoff lost all 5000.
        let (drained, prefix, rest) = pipelined_after_finished(5000);
        assert!(drained);
        assert_eq!((prefix.len(), rest), (5000, 0));
        assert!(prefix.iter().all(|&b| b == b'A'));
        // 40000 bytes span the read-ahead: either the remainder is whole records on
        // the socket, or a partial record forces the userspace path; nothing is lost.
        let (_, prefix, rest) = pipelined_after_finished(40000);
        assert_eq!(prefix.len() + rest, 40000);
    }

    #[test]
    fn h1_websocket_echo_over_tls() {
        let (_tokio_runtime, core) = websocket_test_core();
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert = rustls::pki_types::CertificateDer::from(certified.cert.der().to_vec());
        let key = rustls::pki_types::PrivateKeyDer::try_from(certified.signing_key.serialize_der())
            .unwrap();
        let mut server_config = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key)
        .unwrap();
        server_config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = monoio_rustls::TlsAcceptor::from(Arc::new(server_config));

        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert).unwrap();
        let mut client_config = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        client_config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let client_config = Arc::new(client_config);

        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let local = std_listener.local_addr().unwrap();
        std_listener.set_nonblocking(true).unwrap();
        let prefix = b"tls-first-frame";
        let client = std::thread::spawn(move || {
            let socket = std::net::TcpStream::connect(local).unwrap();
            socket
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            let name = rustls::pki_types::ServerName::try_from("localhost")
                .unwrap()
                .to_owned();
            let connection = rustls::ClientConnection::new(client_config, name).unwrap();
            websocket_client(rustls::StreamOwned::new(connection, socket), prefix);
        });

        let mut runtime = build_core_runtime().unwrap();
        runtime.block_on(async move {
            let listener = TcpListener::from_std(std_listener).unwrap();
            let (stream, peer) = listener.accept().await.unwrap();
            handle_tls_bridged(
                stream,
                peer,
                local,
                core,
                acceptor,
                ClientAuth::None,
                None,
                CancellationToken::new(),
                ListenerBinding::default(),
            )
            .await;
        });
        client.join().unwrap();
    }

    /// clientVerify=1/3 listeners request a client certificate without refusing a
    /// peer that has none: forwarded client identity must then need a presented
    /// one, through the real transport, bridge and pipeline.
    #[test]
    fn optional_client_auth_trusts_forwarded_identity_only_with_a_presented_cert() {
        use std::io::{Read, Write};

        hj_tls::install_crypto_provider().unwrap();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let (doc_root, state) = runtime
            .block_on(async { crate::pipeline::e2e::forwarded_deny_state("uring-optional-cert") });
        let holder = Arc::new(arc_swap::ArcSwap::from(state));
        let core = runtime.block_on(async {
            CoreHandler {
                bridge: build_pipeline_bridge(
                    ServingView::new(holder.clone()),
                    Arc::from("http"),
                    pipeline_admission(holder.clone()),
                ),
                holder: ServingView::new(holder.clone()),
                listener_name: Arc::from("http"),
            }
        });

        let server = rcgen::generate_simple_self_signed(vec!["canon.test".into()]).unwrap();
        let server_cert = server.cert.der().clone();
        let client = rcgen::generate_simple_self_signed(vec!["client.test".into()]).unwrap();
        let client_cert = client.cert.der().clone();
        let client_key = client.signing_key.serialize_der();
        let mut client_roots = rustls::RootCertStore::empty();
        client_roots.add(client_cert.clone()).unwrap();
        let mut server_config = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_client_cert_verifier(
            rustls::server::WebPkiClientVerifier::builder_with_provider(
                Arc::new(client_roots),
                std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
            )
            .allow_unauthenticated()
            .build()
            .unwrap(),
        )
        .with_single_cert(
            vec![server_cert.clone()],
            rustls::pki_types::PrivateKeyDer::try_from(server.signing_key.serialize_der()).unwrap(),
        )
        .unwrap();
        server_config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = monoio_rustls::TlsAcceptor::from(Arc::new(server_config));

        // 203.0.113.0/24 is denied; the loopback peer itself is allowed.
        for (present_cert, expected) in [(false, "200"), (true, "403")] {
            let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let local = std_listener.local_addr().unwrap();
            std_listener.set_nonblocking(true).unwrap();
            let mut roots = rustls::RootCertStore::empty();
            roots.add(server_cert.clone()).unwrap();
            let builder = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots);
            let mut client_config = if present_cert {
                builder
                    .with_client_auth_cert(
                        vec![client_cert.clone()],
                        rustls::pki_types::PrivateKeyDer::try_from(client_key.clone()).unwrap(),
                    )
                    .unwrap()
            } else {
                builder.with_no_client_auth()
            };
            client_config.alpn_protocols = vec![b"http/1.1".to_vec()];
            let client = std::thread::spawn(move || {
                let socket = std::net::TcpStream::connect(local).unwrap();
                socket
                    .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                    .unwrap();
                let connection = rustls::ClientConnection::new(
                    Arc::new(client_config),
                    "canon.test".try_into().unwrap(),
                )
                .unwrap();
                let mut stream = rustls::StreamOwned::new(connection, socket);
                stream
                    .write_all(
                        b"GET /page.html HTTP/1.1\r\nHost: canon.test\r\n\
                          CF-Connecting-IP: 203.0.113.9\r\nConnection: close\r\n\r\n",
                    )
                    .unwrap();
                let mut response = Vec::new();
                let _ = stream.read_to_end(&mut response);
                String::from_utf8_lossy(&response).into_owned()
            });
            let core = core.clone();
            let acceptor = acceptor.clone();
            let mut uring = build_core_runtime().unwrap();
            uring.block_on(async move {
                let listener = TcpListener::from_std(std_listener).unwrap();
                let (stream, peer) = listener.accept().await.unwrap();
                handle_tls_bridged(
                    stream,
                    peer,
                    local,
                    core,
                    acceptor,
                    ClientAuth::Optional,
                    None,
                    CancellationToken::new(),
                    ListenerBinding::default(),
                )
                .await;
            });
            let response = client.join().unwrap();
            assert!(
                response.starts_with(&format!("HTTP/1.1 {expected}")),
                "client cert presented={present_cert}: {response}"
            );
        }
        drop(runtime);
        std::fs::remove_dir_all(doc_root).ok();
    }

    #[test]
    fn client_verify_maps_to_requested_and_required_client_auth() {
        for (client_verify, requested, required) in [
            (0, false, false),
            (1, true, false),
            (2, true, true),
            (3, true, false),
        ] {
            let auth = ClientAuth::from_client_verify(client_verify);
            assert_eq!(
                (auth.requested(), auth.required()),
                (requested, required),
                "clientVerify={client_verify}"
            );
        }
    }

    #[test]
    fn h1_tls_preserves_read_ahead_after_coalesced_finished_and_large_post() {
        use std::io::{Read, Write};

        let (_tokio_runtime, core) = websocket_test_core();
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert = rustls::pki_types::CertificateDer::from(certified.cert.der().to_vec());
        let key = rustls::pki_types::PrivateKeyDer::try_from(certified.signing_key.serialize_der())
            .unwrap();
        let mut server_config = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key)
        .unwrap();
        server_config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = monoio_rustls::TlsAcceptor::from(Arc::new(server_config));

        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert).unwrap();
        let mut client_config = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        client_config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let client_config = Arc::new(client_config);

        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let local = std_listener.local_addr().unwrap();
        std_listener.set_nonblocking(true).unwrap();
        let client = std::thread::spawn(move || {
            let mut socket = std::net::TcpStream::connect(local).unwrap();
            socket
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            socket
                .set_write_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            let name = rustls::pki_types::ServerName::try_from("localhost")
                .unwrap()
                .to_owned();
            let mut connection = rustls::ClientConnection::new(client_config, name).unwrap();
            connection.set_buffer_limit(Some(128 * 1024));

            let mut request = format!(
                "POST /body HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                64 * 1024
            )
            .into_bytes();
            request.resize(request.len() + 64 * 1024, b'x');
            // rustls buffers pre-handshake plaintext. Once the server flight is
            // processed, the next write contains the client Finished followed by
            // application records, reproducing a client that pipelines its POST.
            connection.writer().write_all(&request).unwrap();

            let mut initial_flight = Vec::new();
            while connection.wants_write() {
                assert!(connection.write_tls(&mut initial_flight).unwrap() > 0);
            }
            socket.write_all(&initial_flight).unwrap();
            socket.flush().unwrap();

            let mut sent_coalesced_large_flight = false;
            while connection.is_handshaking() {
                let read = connection.read_tls(&mut socket).unwrap();
                assert!(read > 0, "server closed during TLS handshake");
                connection.process_new_packets().unwrap();

                if connection.wants_write() {
                    let mut flight = Vec::new();
                    while connection.wants_write() {
                        assert!(connection.write_tls(&mut flight).unwrap() > 0);
                    }
                    sent_coalesced_large_flight |= flight.len() > 16 * 1024;
                    socket.write_all(&flight).unwrap();
                    socket.flush().unwrap();
                }
            }
            assert!(
                sent_coalesced_large_flight,
                "fixture must coalesce Finished with more than one adapter read of POST data"
            );

            let mut stream = rustls::StreamOwned::new(connection, socket);
            let head = read_h1_head(&mut stream);
            assert!(head.starts_with(b"HTTP/1.1 200 OK\r\n"));
            let mut body = [0u8; 5];
            stream.read_exact(&mut body).unwrap();
            assert_eq!(&body, b"65536");
        });

        let mut runtime = build_core_runtime().unwrap();
        runtime.block_on(async move {
            let listener = TcpListener::from_std(std_listener).unwrap();
            let (stream, peer) = listener.accept().await.unwrap();
            handle_tls_bridged(
                stream,
                peer,
                local,
                core,
                acceptor,
                ClientAuth::None,
                None,
                CancellationToken::new(),
                ListenerBinding::default(),
            )
            .await;
        });
        client.join().unwrap();
    }

    #[cfg(feature = "ktls")]
    #[test]
    fn ktls_h1_sendfile_preserves_range_across_mid_transfer_key_update() {
        use std::io::{Read, Write};
        use std::sync::atomic::Ordering;

        let sendfile_before = H1_SENDFILE_BYTES.load(Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "httpjet-ktls-sendfile-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let source = root.join("large.bin");
        let bytes: Vec<u8> = (0..(4 * 1024 * 1024 + 333))
            .map(|index| (index % 251) as u8)
            .collect();
        std::fs::write(&source, &bytes).unwrap();
        let source_len = bytes.len() as u64;
        let start = 117usize;
        let end = source_len as usize - 219;
        let expected = bytes[start..=end].to_vec();
        let expected_len = expected.len();
        let (tokio_runtime, core, observed_direct) =
            ktls_file_test_core(&root, source, source_len, None);
        let (certificate, acceptor, template) = ktls_test_configs(&root);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let local = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let client = std::thread::spawn(move || {
            let mut stream = ktls_test_client(local, certificate);
            stream
                .write_all(
                    b"GET /range HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n",
                )
                .unwrap();
            stream.flush().unwrap();
            let head = read_h1_head(&mut stream);
            let head_text = String::from_utf8_lossy(&head).to_ascii_lowercase();
            assert!(head_text.starts_with("http/1.1 206 partial content\r\n"));
            assert_eq!(h1_content_length(&head), expected.len());
            assert_eq!(
                stream.conn.protocol_version(),
                Some(rustls::ProtocolVersion::TLSv1_3)
            );

            let split = 128 * 1024;
            let mut received = vec![0u8; expected.len()];
            stream.read_exact(&mut received[..split]).unwrap();
            assert_eq!(&received[..split], &expected[..split]);

            // Queue UpdateRequested plus the next pipelined request while the
            // throttled response still owns the server's sendfile loop. H1's
            // single-task ordering fences the TX transfer: the server consumes
            // and applies the KeyUpdate before writing the following response.
            stream.conn.refresh_traffic_keys().unwrap();
            stream
                .write_all(b"GET /short HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .unwrap();
            stream.flush().unwrap();
            stream.read_exact(&mut received[split..]).unwrap();
            assert_eq!(received, expected);

            let second_head = read_h1_head(&mut stream);
            let second_len = h1_content_length(&second_head);
            let mut second = vec![0u8; second_len];
            stream.read_exact(&mut second).unwrap();
            assert_eq!(&second, b"short-after-key-update");
        });

        let mut runtime = build_core_runtime().unwrap();
        runtime.block_on(async move {
            let listener = TcpListener::from_std(listener).unwrap();
            let (stream, peer) = listener.accept().await.unwrap();
            handle_tls_bridged(
                stream,
                peer,
                local,
                core,
                acceptor,
                crate::uring::ClientAuth::None,
                Some(template),
                CancellationToken::new(),
                ListenerBinding::default(),
            )
            .await;
        });
        client.join().unwrap();
        assert!(
            H1_SENDFILE_BYTES
                .load(Ordering::Relaxed)
                .saturating_sub(sendfile_before)
                >= expected_len as u64,
            "the TLS 1.3 kTLS range must traverse sendfile"
        );
        assert!(observed_direct.load(Ordering::Relaxed));
        drop(runtime);
        drop(tokio_runtime);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(feature = "ktls")]
    #[test]
    fn ktls_h1_sendfile_client_abort_reports_transport_error() {
        use std::io::{Read, Write};
        use std::os::fd::AsRawFd;

        let root = std::env::temp_dir().join(format!(
            "httpjet-ktls-abort-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let source = root.join("abort.bin");
        let file = std::fs::File::create(&source).unwrap();
        file.set_len(32 * 1024 * 1024).unwrap();
        drop(file);
        let (completion_tx, completion_rx) = std::sync::mpsc::channel();
        let (tokio_runtime, core, observed_direct) =
            ktls_file_test_core(&root, source, 32 * 1024 * 1024, Some(completion_tx));
        let (certificate, acceptor, template) = ktls_test_configs(&root);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let local = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let client = std::thread::spawn(move || {
            let mut stream = ktls_test_client(local, certificate);
            stream
                .write_all(b"GET /abort HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .unwrap();
            stream.flush().unwrap();
            let _ = read_h1_head(&mut stream);
            let mut first = [0u8; 1];
            stream.read_exact(&mut first).unwrap();
            let reset = libc::linger {
                l_onoff: 1,
                l_linger: 0,
            };
            // SAFETY: the option buffer is valid for this synchronous call and
            // the client owns the socket until the StreamOwned is dropped.
            let result = unsafe {
                libc::setsockopt(
                    stream.sock.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_LINGER,
                    (&reset as *const libc::linger).cast(),
                    std::mem::size_of_val(&reset) as libc::socklen_t,
                )
            };
            assert_eq!(result, 0);
            drop(stream);
        });

        let mut runtime = build_core_runtime().unwrap();
        runtime.block_on(async move {
            let listener = TcpListener::from_std(listener).unwrap();
            let (stream, peer) = listener.accept().await.unwrap();
            handle_tls_bridged(
                stream,
                peer,
                local,
                core,
                acceptor,
                crate::uring::ClientAuth::None,
                Some(template),
                CancellationToken::new(),
                ListenerBinding::default(),
            )
            .await;
        });
        client.join().unwrap();
        assert_eq!(
            completion_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap(),
            hj_core::ResponseEnd::Error
        );
        assert!(observed_direct.load(std::sync::atomic::Ordering::Relaxed));
        drop(runtime);
        drop(tokio_runtime);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(feature = "ktls")]
    #[test]
    fn ktls_policy_tls12_connection_keeps_userspace_file_streaming() {
        use std::io::{Read, Write};
        use std::sync::atomic::Ordering;

        let root = std::env::temp_dir().join(format!(
            "httpjet-ktls-tls12-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let source = root.join("tls12.bin");
        let bytes: Vec<u8> = (0..(512 * 1024 + 17))
            .map(|index| (index % 239) as u8)
            .collect();
        std::fs::write(&source, &bytes).unwrap();
        let source_len = bytes.len() as u64;
        let expected = bytes[117..=source_len as usize - 219].to_vec();
        let (tokio_runtime, core, observed_direct) =
            ktls_file_test_core(&root, source, source_len, None);
        let (certificate, acceptor, template) = ktls_test_configs(&root);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let local = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let client = std::thread::spawn(move || {
            let mut stream = ktls_test_client_version(local, certificate, false);
            stream
                .write_all(b"GET /range HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .unwrap();
            stream.flush().unwrap();
            let head = read_h1_head(&mut stream);
            assert_eq!(h1_content_length(&head), expected.len());
            assert_eq!(
                stream.conn.protocol_version(),
                Some(rustls::ProtocolVersion::TLSv1_2)
            );
            let mut body = vec![0u8; expected.len()];
            stream.read_exact(&mut body).unwrap();
            assert_eq!(body, expected);
        });

        let mut runtime = build_core_runtime().unwrap();
        runtime.block_on(async move {
            let listener = TcpListener::from_std(listener).unwrap();
            let (stream, peer) = listener.accept().await.unwrap();
            handle_tls_bridged(
                stream,
                peer,
                local,
                core,
                acceptor,
                crate::uring::ClientAuth::None,
                Some(template),
                CancellationToken::new(),
                ListenerBinding::default(),
            )
            .await;
        });
        client.join().unwrap();
        assert!(
            !observed_direct.load(Ordering::Relaxed),
            "TLS 1.2 must retain the userspace streaming path"
        );
        drop(runtime);
        drop(tokio_runtime);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(feature = "ktls")]
    fn ktls_client_config(
        certificate: rustls::pki_types::CertificateDer<'static>,
        alpn: &[&[u8]],
    ) -> Arc<rustls::ClientConfig> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(certificate).unwrap();
        let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        Arc::new(config)
    }

    /// Connect a TLS 1.3 client and coalesce Client `Finished` together with
    /// `pipelined` application data (and an optional TLS `close_notify`) into
    /// one TCP write so the server's `read_io` sees plaintext immediately after
    /// `Finished` and leaves `NewSessionTicket` records queued before kTLS handoff.
    #[cfg(feature = "ktls")]
    fn ktls_pipelined_connect(
        address: SocketAddr,
        config: Arc<rustls::ClientConfig>,
        pipelined: &[u8],
        send_close_notify: bool,
        tcp_half_close: bool,
        recv_buf_size: Option<usize>,
    ) -> rustls::StreamOwned<rustls::ClientConnection, std::net::TcpStream> {
        use std::io::Write;

        let mut socket = if let Some(size) = recv_buf_size {
            let domain = match address {
                SocketAddr::V4(_) => socket2::Domain::IPV4,
                SocketAddr::V6(_) => socket2::Domain::IPV6,
            };
            let sock = socket2::Socket::new(domain, socket2::Type::STREAM, None).unwrap();
            sock.set_recv_buffer_size(size).unwrap();
            sock.connect(&address.into()).unwrap();
            let s: std::net::TcpStream = sock.into();
            s
        } else {
            std::net::TcpStream::connect(address).unwrap()
        };
        socket.set_nodelay(true).unwrap();
        socket
            .set_read_timeout(Some(std::time::Duration::from_secs(15)))
            .unwrap();
        socket
            .set_write_timeout(Some(std::time::Duration::from_secs(15)))
            .unwrap();
        let name = rustls::pki_types::ServerName::try_from("localhost")
            .unwrap()
            .to_owned();
        let mut conn = rustls::ClientConnection::new(config, name).unwrap();
        loop {
            while conn.wants_write() && conn.is_handshaking() {
                conn.write_tls(&mut socket).unwrap();
            }
            if !conn.is_handshaking() {
                break;
            }
            let n = conn.read_tls(&mut socket).unwrap();
            assert!(n > 0, "unexpected EOF during TLS 1.3 handshake");
            conn.process_new_packets().unwrap();
        }
        if !pipelined.is_empty() {
            conn.writer().write_all(pipelined).unwrap();
        }
        if send_close_notify {
            conn.send_close_notify();
        }
        let mut burst = Vec::new();
        while conn.wants_write() {
            conn.write_tls(&mut burst).unwrap();
        }
        if !burst.is_empty() {
            socket.write_all(&burst).unwrap();
            socket.flush().unwrap();
        }
        if tcp_half_close {
            socket.shutdown(std::net::Shutdown::Write).unwrap();
        }
        rustls::StreamOwned::new(conn, socket)
    }

    #[cfg(feature = "ktls")]
    #[test]
    fn ktls_pipelined_finished_h1_close_keepalive_and_resumption() {
        use std::io::{Read, Write};
        use std::sync::atomic::Ordering;

        let root = std::env::temp_dir().join(format!(
            "httpjet-ktls-pipelined-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let source = root.join("dummy.bin");
        std::fs::write(&source, b"dummy").unwrap();
        let (tokio_runtime, core, observed_direct) = ktls_file_test_core(&root, source, 5, None);
        let (certificate, acceptor, template) = ktls_test_configs(&root);
        let client_cfg = ktls_client_config(certificate, &[b"http/1.1"]);

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let local = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();

        let upgraded_before = KTLS_UPGRADED_CONNS.load(Ordering::Relaxed);
        let stop_server = CancellationToken::new();
        let stop_on_client_exit = stop_server.clone();
        let client = std::thread::spawn(move || {
            struct CancelOnDrop(CancellationToken);
            impl Drop for CancelOnDrop {
                fn drop(&mut self) {
                    self.0.cancel();
                }
            }
            let _cancel = CancelOnDrop(stop_on_client_exit);
            // Connection 1: pipelined ClientFinished + HTTP/1.1 GET (Connection: close).
            // Must flush deferred NewSessionTickets before kTLS upgrade, serve the
            // pipelined GET, and finish with a clean TLS close_notify (no UnexpectedEof).
            let mut s1 = ktls_pipelined_connect(
                local,
                client_cfg.clone(),
                b"GET /short HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                false,
                false,
                None,
            );
            let mut wire1 = Vec::new();
            s1.read_to_end(&mut wire1)
                .expect("kTLS Connection: close reply must end with TLS close_notify");
            assert_eq!(
                s1.conn.protocol_version(),
                Some(rustls::ProtocolVersion::TLSv1_3)
            );
            assert_eq!(
                s1.conn.handshake_kind(),
                Some(rustls::HandshakeKind::Full),
                "first connection must be a full TLS 1.3 handshake"
            );
            let body1 = &wire1[wire1
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .expect("response 1 head")
                + 4..];
            assert_eq!(body1, b"short-after-key-update");

            // Connection 2: reuse the same ClientConfig so rustls resumes using the
            // NewSessionTicket flushed before kTLS upgrade on Connection 1, then run
            // keep-alive + final Connection: close.
            let mut s2 = ktls_pipelined_connect(
                local,
                client_cfg.clone(),
                b"GET /short HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n",
                false,
                false,
                None,
            );
            let head2a = read_h1_head(&mut s2);
            let len2a = h1_content_length(&head2a);
            let mut body2a = vec![0u8; len2a];
            s2.read_exact(&mut body2a).unwrap();
            assert_eq!(body2a, b"short-after-key-update");
            assert_eq!(
                s2.conn.handshake_kind(),
                Some(rustls::HandshakeKind::Resumed),
                "flushed NewSessionTicket from kTLS connection 1 must enable TLS 1.3 resumption"
            );

            s2.write_all(b"GET /short HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .unwrap();
            s2.flush().unwrap();
            let mut wire2b = Vec::new();
            s2.read_to_end(&mut wire2b)
                .expect("kTLS keep-alive final close must end with TLS close_notify");
            let body2b = &wire2b[wire2b
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .expect("response 2b head")
                + 4..];
            assert_eq!(body2b, b"short-after-key-update");

            // Burst of 10 pipelined Connection: close requests: zero dropped handshakes.
            for idx in 0..10 {
                let mut s = ktls_pipelined_connect(
                    local,
                    client_cfg.clone(),
                    b"GET /short HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                    false,
                    false,
                    None,
                );
                let mut wire = Vec::new();
                s.read_to_end(&mut wire)
                    .unwrap_or_else(|e| panic!("pipelined kTLS burst request {idx} failed: {e:?}"));
                let body = &wire[wire
                    .windows(4)
                    .position(|w| w == b"\r\n\r\n")
                    .expect("burst response head")
                    + 4..];
                assert_eq!(body, b"short-after-key-update");
            }
        });

        let mut runtime = build_core_runtime().unwrap();
        runtime.block_on(async move {
            let listener = TcpListener::from_std(listener).unwrap();
            for _ in 0..12 {
                let Some((stream, peer)) = (monoio::select! {
                    biased;
                    res = listener.accept() => res.ok(),
                    _ = stop_server.cancelled() => None,
                }) else {
                    break;
                };
                handle_tls_bridged(
                    stream,
                    peer,
                    local,
                    core.clone(),
                    acceptor.clone(),
                    crate::uring::ClientAuth::None,
                    Some(template.clone()),
                    CancellationToken::new(),
                    ListenerBinding::default(),
                )
                .await;
            }
        });
        drop(runtime);
        client.join().unwrap();
        assert!(observed_direct.load(Ordering::Relaxed));
        assert!(
            KTLS_UPGRADED_CONNS
                .load(Ordering::Relaxed)
                .saturating_sub(upgraded_before)
                >= 12,
            "all 12 pipelined TLS 1.3 connections must upgrade to kTLS"
        );
        drop(tokio_runtime);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(feature = "ktls")]
    #[test]
    fn ktls_pipelined_finished_with_client_close_notify_half_close() {
        use std::io::Read;
        use std::sync::atomic::Ordering;

        let root = std::env::temp_dir().join(format!(
            "httpjet-ktls-halfclose-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let source = root.join("dummy.bin");
        std::fs::write(&source, b"dummy").unwrap();
        let (tokio_runtime, core, observed_direct) = ktls_file_test_core(&root, source, 5, None);
        let (certificate, acceptor, template) = ktls_test_configs(&root);
        let client_cfg = ktls_client_config(certificate, &[b"http/1.1"]);

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let local = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();

        let upgraded_before = KTLS_UPGRADED_CONNS.load(Ordering::Relaxed);
        let stop_server = CancellationToken::new();
        let stop_on_client_exit = stop_server.clone();
        let client = std::thread::spawn(move || {
            struct CancelOnDrop(CancellationToken);
            impl Drop for CancelOnDrop {
                fn drop(&mut self) {
                    self.0.cancel();
                }
            }
            let _cancel = CancelOnDrop(stop_on_client_exit);
            // Case A: Connection: close + client close_notify + TCP SHUT_WR pipelined with Finished.
            // Linux rejects TCP_ULP on TCP_CLOSE_WAIT with ENOTCONN; server must fall back
            // losslessly to userspace TLS and still deliver the full body + close_notify.
            let mut s1 = ktls_pipelined_connect(
                local,
                client_cfg.clone(),
                b"GET /short HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                true,
                true,
                None,
            );
            let mut wire1 = Vec::new();
            s1.read_to_end(&mut wire1)
                .expect("TCP+TLS half-closed Connection: close must deliver body + close_notify");
            let body1 = &wire1[wire1
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .expect("case A head")
                + 4..];
            assert_eq!(body1, b"short-after-key-update");

            // Case B: Connection: close + client close_notify (WITHOUT TCP SHUT_WR) pipelined with Finished.
            // Socket stays TCP_ESTABLISHED so it upgrades to kTLS, serves the pipelined GET,
            // and closes cleanly with kTLS close_notify.
            let mut s2 = ktls_pipelined_connect(
                local,
                client_cfg.clone(),
                b"GET /short HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                true,
                false,
                None,
            );
            let mut wire2 = Vec::new();
            s2.read_to_end(&mut wire2)
                .expect("TLS half-closed kTLS Connection: close must deliver body + close_notify");
            let body2 = &wire2[wire2
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .expect("case B head")
                + 4..];
            assert_eq!(body2, b"short-after-key-update");

            // Case C: keep-alive GET + client close_notify (WITHOUT TCP SHUT_WR) pipelined with Finished.
            // Server must upgrade to kTLS, serve the request, observe the already-received
            // close_notify immediately without waiting for keepAliveTimeout, and close cleanly
            // with server close_notify.
            let started = std::time::Instant::now();
            let mut s3 = ktls_pipelined_connect(
                local,
                client_cfg,
                b"GET /short HTTP/1.1\r\nHost: localhost\r\n\r\n",
                true,
                false,
                None,
            );
            let mut wire3 = Vec::new();
            s3.read_to_end(&mut wire3)
                .expect("TLS half-closed keep-alive kTLS request must deliver body + close_notify");
            let body3 = &wire3[wire3
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .expect("case C head")
                + 4..];
            assert_eq!(body3, b"short-after-key-update");
            assert!(
                started.elapsed() < std::time::Duration::from_secs(2),
                "server waited for idle timeout instead of honoring pipelined client close_notify ({:?})",
                started.elapsed()
            );
        });

        let mut runtime = build_core_runtime().unwrap();
        runtime.block_on(async move {
            let listener = TcpListener::from_std(listener).unwrap();
            for _ in 0..3 {
                let Some((stream, peer)) = (monoio::select! {
                    biased;
                    res = listener.accept() => res.ok(),
                    _ = stop_server.cancelled() => None,
                }) else {
                    break;
                };
                handle_tls_bridged(
                    stream,
                    peer,
                    local,
                    core.clone(),
                    acceptor.clone(),
                    crate::uring::ClientAuth::None,
                    Some(template.clone()),
                    CancellationToken::new(),
                    ListenerBinding::default(),
                )
                .await;
            }
        });
        drop(runtime);
        client.join().unwrap();
        assert!(observed_direct.load(Ordering::Relaxed));
        assert!(
            KTLS_UPGRADED_CONNS
                .load(Ordering::Relaxed)
                .saturating_sub(upgraded_before)
                >= 2,
            "both TCP_ESTABLISHED TLS half-closed connections must upgrade to kTLS"
        );
        drop(tokio_runtime);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(feature = "ktls")]
    #[test]
    fn ktls_large_response_to_slow_reader_delivers_full_body_and_close_notify() {
        use std::io::Read;
        use std::sync::atomic::Ordering;

        let root = std::env::temp_dir().join(format!(
            "httpjet-ktls-slowreader-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(root.join("logs")).unwrap();
        let body_len = 4 * 1024 * 1024;
        let expected: Vec<u8> = (0..body_len).map(|i| ((i * 31) % 251) as u8).collect();
        let expected_in_handler = bytes::Bytes::from(expected.clone());
        let tokio_runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let state = tokio_runtime.block_on(async {
            let mut config = hj_core::config::ServerConfig::default();
            config.server_root = root.clone();
            crate::state::ServerState::new(
                Arc::new(config),
                None,
                None,
                None,
                Arc::new(hj_compress::PageDictRegistry::empty()),
                1,
                crate::state::XfCapsuleConfig::disabled(),
                None,
                false,
                None,
                false,
                crate::state::RewriteTuning::default(),
            )
            .unwrap()
        });
        let bridge = bridge::spawn_bridge(1, move |_req: hj_core::Request, _ctx| {
            let payload = expected_in_handler.clone();
            async move { http::Response::new(hj_core::Body::Full(payload)) }
        })
        .unwrap();
        let core = CoreHandler {
            bridge,
            holder: ServingView::new(Arc::new(arc_swap::ArcSwap::from(state))),
            listener_name: Arc::from("test"),
        };
        let (certificate, acceptor, template) = ktls_test_configs(&root);
        let client_cfg = ktls_client_config(certificate, &[b"http/1.1"]);

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let local = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();

        let upgraded_before = KTLS_UPGRADED_CONNS.load(Ordering::Relaxed);
        let client = std::thread::spawn(move || {
            let mut stream = ktls_pipelined_connect(
                local,
                client_cfg,
                b"GET /large HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                false,
                false,
                Some(32 * 1024),
            );
            // Let the server saturate the kernel TCP send buffer before reading.
            std::thread::sleep(std::time::Duration::from_millis(150));
            let mut wire = Vec::with_capacity(body_len + 512);
            let mut chunk = [0u8; 16 * 1024];
            let mut since_pause = 0usize;
            loop {
                match stream.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        wire.extend_from_slice(&chunk[..n]);
                        since_pause += n;
                        if since_pause >= 64 * 1024 {
                            since_pause = 0;
                            std::thread::sleep(std::time::Duration::from_millis(2));
                        }
                    }
                    Err(e) => panic!(
                        "slow reader over kTLS must receive clean close_notify after full body (got {} bytes, err {e:?})",
                        wire.len()
                    ),
                }
            }
            let head_end = wire
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .expect("large response head")
                + 4;
            assert_eq!(wire.len() - head_end, expected.len());
            assert_eq!(&wire[head_end..], expected.as_slice());
        });

        let mut runtime = build_core_runtime().unwrap();
        runtime.block_on(async move {
            let listener = TcpListener::from_std(listener).unwrap();
            let (stream, peer) = listener.accept().await.unwrap();
            handle_tls_bridged(
                stream,
                peer,
                local,
                core,
                acceptor,
                crate::uring::ClientAuth::None,
                Some(template),
                CancellationToken::new(),
                ListenerBinding::default(),
            )
            .await;
        });
        drop(runtime);
        client.join().unwrap();
        assert!(
            KTLS_UPGRADED_CONNS
                .load(Ordering::Relaxed)
                .saturating_sub(upgraded_before)
                >= 1,
            "slow-reader connection must upgrade to kTLS"
        );
        drop(tokio_runtime);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(feature = "ktls")]
    #[test]
    fn ktls_h2_multiple_requests_key_update_and_clean_close_notify() {
        use std::io::{Read, Write};
        use std::sync::atomic::Ordering;

        let root = std::env::temp_dir().join(format!(
            "httpjet-ktls-h2-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let (tokio_runtime, core) = websocket_test_core_with(16);
        let (certificate, acceptor, template) = ktls_test_configs(&root);
        let client_cfg = ktls_client_config(certificate, &[b"h2"]);

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let local = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();

        let encode_get = |stream_id: u32, path: &str| -> Vec<u8> {
            let mut encoder = hj_h2::hpack::Encoder::new();
            let mut block = Vec::new();
            for (name, value) in [
                (":method", "GET"),
                (":path", path),
                (":scheme", "https"),
                (":authority", "localhost"),
            ] {
                encoder.encode_header(&mut block, name, value);
            }
            let mut wire = Vec::new();
            hj_h2::frame::write_frame(
                &mut wire,
                hj_h2::frame::kind::HEADERS,
                hj_h2::frame::flags::END_HEADERS | hj_h2::frame::flags::END_STREAM,
                stream_id,
                &block,
            );
            wire
        };

        let read_h2_frame = |io: &mut dyn Read| -> (u8, u8, u32, Vec<u8>) {
            let mut hdr = [0u8; hj_h2::frame::FrameHeader::LEN];
            io.read_exact(&mut hdr).unwrap();
            let parsed = hj_h2::frame::FrameHeader::parse(&hdr).unwrap();
            let mut payload = vec![0u8; parsed.length as usize];
            io.read_exact(&mut payload).unwrap();
            (parsed.kind, parsed.flags, parsed.stream_id, payload)
        };

        let upgraded_before = KTLS_UPGRADED_CONNS.load(Ordering::Relaxed);
        let client = std::thread::spawn(move || {
            let mut initial = H2_PREFACE.to_vec();
            hj_h2::frame::write_settings(&mut initial, &[]);
            initial.extend_from_slice(&encode_get(1, "/hint"));
            let mut stream =
                ktls_pipelined_connect(local, client_cfg, &initial, false, false, None);
            assert_eq!(stream.conn.alpn_protocol(), Some(&b"h2"[..]));

            let mut bodies: std::collections::HashMap<u32, Vec<u8>> =
                std::collections::HashMap::new();
            let mut ended: std::collections::HashSet<u32> = std::collections::HashSet::new();
            while !ended.contains(&1) {
                let (kind, flags, sid, payload) = read_h2_frame(&mut stream);
                if kind == hj_h2::frame::kind::SETTINGS && (flags & hj_h2::frame::flags::ACK) == 0 {
                    let mut ack = Vec::new();
                    hj_h2::frame::write_settings_ack(&mut ack);
                    stream.write_all(&ack).unwrap();
                    stream.flush().unwrap();
                } else if kind == hj_h2::frame::kind::DATA {
                    bodies.entry(sid).or_default().extend_from_slice(&payload);
                    if (flags & hj_h2::frame::flags::END_STREAM) != 0 {
                        ended.insert(sid);
                    }
                } else if kind == hj_h2::frame::kind::HEADERS
                    && (flags & hj_h2::frame::flags::END_STREAM) != 0
                {
                    ended.insert(sid);
                }
            }
            assert_eq!(bodies.get(&1).map(Vec::as_slice), Some(&b"hinted"[..]));

            // Trigger a TLS 1.3 KeyUpdate mid-connection over split kTLS, then issue
            // two more H2 requests under the rotated traffic keys.
            stream.conn.refresh_traffic_keys().unwrap();
            let mut next = encode_get(3, "/reject");
            next.extend_from_slice(&encode_get(5, "/hint"));
            stream.write_all(&next).unwrap();
            stream.flush().unwrap();

            while !(ended.contains(&3) && ended.contains(&5)) {
                let (kind, flags, sid, payload) = read_h2_frame(&mut stream);
                if kind == hj_h2::frame::kind::DATA {
                    bodies.entry(sid).or_default().extend_from_slice(&payload);
                    if (flags & hj_h2::frame::flags::END_STREAM) != 0 {
                        ended.insert(sid);
                    }
                } else if kind == hj_h2::frame::kind::HEADERS
                    && (flags & hj_h2::frame::flags::END_STREAM) != 0
                {
                    ended.insert(sid);
                }
            }
            assert_eq!(bodies.get(&3).map(Vec::as_slice), Some(&b"rejected"[..]));
            assert_eq!(bodies.get(&5).map(Vec::as_slice), Some(&b"hinted"[..]));

            // Close H2 cleanly: send GOAWAY + client close_notify and expect server's
            // KtlsWriteHalf::shutdown to emit TLS close_notify (no UnexpectedEof).
            let mut goaway = Vec::new();
            hj_h2::frame::write_frame(&mut goaway, hj_h2::frame::kind::GOAWAY, 0, 0, &[0u8; 8]);
            stream.write_all(&goaway).unwrap();
            stream.conn.send_close_notify();
            stream.flush().unwrap();

            let mut tail = Vec::new();
            stream
                .read_to_end(&mut tail)
                .expect("H2 over kTLS must close cleanly with TLS close_notify");
        });

        let mut runtime = build_core_runtime().unwrap();
        runtime.block_on(async move {
            let listener = TcpListener::from_std(listener).unwrap();
            let (stream, peer) = listener.accept().await.unwrap();
            handle_tls_bridged(
                stream,
                peer,
                local,
                core,
                acceptor,
                crate::uring::ClientAuth::None,
                Some(template),
                CancellationToken::new(),
                ListenerBinding::default(),
            )
            .await;
        });
        drop(runtime);
        client.join().unwrap();
        assert!(
            KTLS_UPGRADED_CONNS
                .load(Ordering::Relaxed)
                .saturating_sub(upgraded_before)
                >= 1,
            "H2 TLS 1.3 connection must upgrade to kTLS"
        );
        drop(tokio_runtime);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(feature = "ktls")]
    #[test]
    fn ktls_cut_http10_reply_resets_without_close_notify() {
        use std::io::Read;
        use std::sync::atomic::Ordering;

        let root = std::env::temp_dir().join(format!(
            "httpjet-ktls-cut10-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let (certificate, acceptor, template) = ktls_test_configs(&root);
        let client_cfg = ktls_client_config(certificate, &[b"http/1.1"]);

        for (path, reset, abandon) in [
            ("/cut", true, false),
            ("/sse", false, false),
            ("/endless", true, true),
        ] {
            let (_tokio_runtime, core) = websocket_test_core();
            let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let local = std_listener.local_addr().unwrap();
            std_listener.set_nonblocking(true).unwrap();
            let abandon_now = CancellationToken::new();
            let trigger = abandon_now.clone();
            let acceptor_c = acceptor.clone();
            let template_c = template.clone();
            let upgraded_before = KTLS_UPGRADED_CONNS.load(Ordering::Relaxed);
            let server = std::thread::spawn(move || {
                let mut runtime = build_core_runtime().unwrap();
                runtime.block_on(async move {
                    let listener = TcpListener::from_std(std_listener).unwrap();
                    let (stream, peer) = listener.accept().await.unwrap();
                    let (done_tx, done_rx) = tokio::sync::oneshot::channel();
                    connection_task::spawn(async move {
                        handle_tls_bridged(
                            stream,
                            peer,
                            local,
                            core,
                            acceptor_c,
                            crate::uring::ClientAuth::None,
                            Some(template_c),
                            CancellationToken::new(),
                            ListenerBinding::default(),
                        )
                        .await;
                        let _ = done_tx.send(());
                    });
                    if abandon {
                        monoio::select! {
                            _ = trigger.cancelled() => connection_task::abandon_tasks().await,
                            _ = done_rx => {}
                        }
                    } else {
                        let _ = done_rx.await;
                    }
                });
            });

            let request = format!("GET {path} HTTP/1.0\r\nHost: x\r\n\r\n");
            let mut stream = ktls_pipelined_connect(
                local,
                client_cfg.clone(),
                request.as_bytes(),
                false,
                false,
                None,
            );
            let mut wire = Vec::new();
            let end = if abandon {
                let mut buf = [0u8; 512];
                while !wire.windows(9).any(|w| w == b"data: 1\n\n") {
                    let n = stream.read(&mut buf).unwrap();
                    assert!(n > 0, "unexpected EOF before first chunk");
                    wire.extend_from_slice(&buf[..n]);
                }
                abandon_now.cancel();
                stream.read_to_end(&mut wire)
            } else {
                stream.read_to_end(&mut wire)
            };
            server.join().unwrap();

            assert!(
                KTLS_UPGRADED_CONNS
                    .load(Ordering::Relaxed)
                    .saturating_sub(upgraded_before)
                    >= 1,
                "case {path}: must upgrade to kTLS"
            );
            let text = String::from_utf8(wire).unwrap();
            let case = format!("kTLS {path} abandon={abandon}: {end:?} {text:?}");
            assert!(text.contains("data: 1\n\n"), "{case}");
            if reset {
                let err = end.expect_err(&format!("{case}: cut HTTP/1.0 reply ended cleanly"));
                assert_eq!(err.kind(), io::ErrorKind::ConnectionReset, "{case}");
            } else {
                end.unwrap_or_else(|e| panic!("{case}: complete HTTP/1.0 reply failed: {e:?}"));
                assert!(text.contains("data: 2\n\n"), "{case}");
            }
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(feature = "ktls")]
    #[test]
    fn ktls_h1_sendfile_close_delivers_full_file_and_clean_close_notify() {
        use std::io::Read;
        use std::sync::atomic::Ordering;

        let sendfile_before = H1_SENDFILE_BYTES.load(Ordering::Relaxed);
        let upgraded_before = KTLS_UPGRADED_CONNS.load(Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "httpjet-ktls-sendfile-close-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let source = root.join("static.bin");
        let expected: Vec<u8> = (0..(2 * 1024 * 1024 + 123))
            .map(|i| ((i * 17) % 251) as u8)
            .collect();
        std::fs::write(&source, &expected).unwrap();
        let source_len = expected.len() as u64;
        let (tokio_runtime, core, observed_direct) =
            ktls_file_test_core(&root, source, source_len, None);
        let (certificate, acceptor, template) = ktls_test_configs(&root);
        let client_cfg = ktls_client_config(certificate, &[b"http/1.1"]);

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let local = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();

        let expected_c = expected.clone();
        let client = std::thread::spawn(move || {
            let mut stream = ktls_pipelined_connect(
                local,
                client_cfg,
                b"GET /static HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                false,
                false,
                None,
            );
            let mut wire = Vec::with_capacity(expected_c.len() + 512);
            stream
                .read_to_end(&mut wire)
                .expect("kTLS sendfile Connection: close must end with clean TLS close_notify");
            let head_end = wire
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .expect("file response head")
                + 4;
            assert_eq!(wire.len() - head_end, expected_c.len());
            assert_eq!(&wire[head_end..], expected_c.as_slice());
        });

        let mut runtime = build_core_runtime().unwrap();
        runtime.block_on(async move {
            let listener = TcpListener::from_std(listener).unwrap();
            let (stream, peer) = listener.accept().await.unwrap();
            handle_tls_bridged(
                stream,
                peer,
                local,
                core,
                acceptor,
                crate::uring::ClientAuth::None,
                Some(template),
                CancellationToken::new(),
                ListenerBinding::default(),
            )
            .await;
        });
        drop(runtime);
        client.join().unwrap();
        assert!(observed_direct.load(Ordering::Relaxed));
        assert!(
            H1_SENDFILE_BYTES
                .load(Ordering::Relaxed)
                .saturating_sub(sendfile_before)
                >= source_len,
            "static file over kTLS must traverse sendfile"
        );
        assert!(
            KTLS_UPGRADED_CONNS
                .load(Ordering::Relaxed)
                .saturating_sub(upgraded_before)
                >= 1,
            "static file connection must upgrade to kTLS"
        );
        drop(tokio_runtime);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn h1_websocket_non_switching_response_uses_normal_framing() {
        let (_tokio_runtime, core) = websocket_test_core();
        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let local = std_listener.local_addr().unwrap();
        std_listener.set_nonblocking(true).unwrap();
        let client = std::thread::spawn(move || {
            let mut stream = std::net::TcpStream::connect(local).unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            let request = String::from_utf8_lossy(WS_REQUEST).replace("/echo", "/reject");
            use std::io::{Read, Write};
            stream.write_all(request.as_bytes()).unwrap();
            stream.flush().unwrap();
            let head = read_h1_head(&mut stream);
            let text = String::from_utf8(head).unwrap().to_ascii_lowercase();
            assert!(text.starts_with("http/1.1 403 forbidden\r\n"));
            assert!(text.contains("content-length: 8\r\n"));
            assert!(!text.contains("upgrade: websocket\r\n"));
            let mut body = [0u8; 8];
            stream.read_exact(&mut body).unwrap();
            assert_eq!(&body, b"rejected");
        });

        let mut runtime = build_core_runtime().unwrap();
        runtime.block_on(async move {
            let listener = TcpListener::from_std(std_listener).unwrap();
            let (stream, peer) = listener.accept().await.unwrap();
            handle_h1_bridged(
                stream,
                Vec::new(),
                BridgeCtx::plain(peer, local, Proto::Http1),
                core,
                CancellationToken::new(),
                None,
            )
            .await;
        });
        client.join().unwrap();
    }

    fn h1_exchange(request: &'static [u8]) -> String {
        h1_exchange_on(websocket_test_core(), request)
    }

    fn h1_exchange_on(
        (_tokio_runtime, core): (tokio::runtime::Runtime, CoreHandler),
        request: &'static [u8],
    ) -> String {
        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let local = std_listener.local_addr().unwrap();
        std_listener.set_nonblocking(true).unwrap();
        let client = std::thread::spawn(move || {
            use std::io::{Read, Write};
            let mut stream = std::net::TcpStream::connect(local).unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            stream.write_all(request).unwrap();
            stream.flush().unwrap();
            let mut wire = Vec::new();
            let _ = stream.read_to_end(&mut wire);
            String::from_utf8_lossy(&wire).into_owned()
        });
        let mut runtime = build_core_runtime().unwrap();
        runtime.block_on(async move {
            let listener = TcpListener::from_std(std_listener).unwrap();
            let (stream, peer) = listener.accept().await.unwrap();
            handle_h1_bridged(
                stream,
                Vec::new(),
                BridgeCtx::plain(peer, local, Proto::Http1),
                core,
                CancellationToken::new(),
                None,
            )
            .await;
        });
        client.join().unwrap()
    }

    /// Serve one plaintext H1 connection driven by `client` and return the cause the
    /// connection end was recorded under.
    fn h1_end_cause(
        max_keep_alive_req: u32,
        client: impl FnOnce(std::net::TcpStream) + Send + 'static,
    ) -> Vec<&'static str> {
        let (_tokio_runtime, core) = websocket_test_core_with(max_keep_alive_req);
        let ends = core.holder.load().metrics.h1_conn_ends.clone();
        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let local = std_listener.local_addr().unwrap();
        std_listener.set_nonblocking(true).unwrap();
        let client = std::thread::spawn(move || {
            let stream = std::net::TcpStream::connect(local).unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            client(stream);
        });
        let mut runtime = build_core_runtime().unwrap();
        runtime.block_on(async move {
            let listener = TcpListener::from_std(std_listener).unwrap();
            let (stream, peer) = listener.accept().await.unwrap();
            handle_h1_bridged(
                stream,
                Vec::new(),
                BridgeCtx::plain(peer, local, Proto::Http1),
                core,
                CancellationToken::new(),
                None,
            )
            .await;
        });
        client.join().unwrap();
        ends.snapshot()
            .filter(|(_, count)| *count > 0)
            .flat_map(|(cause, count)| std::iter::repeat_n(cause, count as usize))
            .collect()
    }

    /// (#1237) Every H1 connection end is recorded under exactly one cause.
    #[test]
    fn h1_connection_ends_are_counted_by_cause() {
        use std::io::{Read, Write};
        let read_response = |stream: &mut std::net::TcpStream| {
            let mut wire = Vec::new();
            let mut chunk = [0u8; 1024];
            while !wire.ends_with(b"hinted") {
                match stream.read(&mut chunk) {
                    Ok(n) if n > 0 => wire.extend_from_slice(&chunk[..n]),
                    _ => break,
                }
            }
        };

        // The peer connects and leaves without a request.
        assert_eq!(h1_end_cause(100, drop), ["no_request"]);

        // The peer closes cleanly part of the way through a head, then through a body.
        assert_eq!(
            h1_end_cause(100, move |mut stream| {
                stream.write_all(b"GET /hint HTTP/1.1\r\nHost:").unwrap();
            }),
            ["truncated"]
        );
        assert_eq!(
            h1_end_cause(100, move |mut stream| {
                stream
                    .write_all(b"POST /hint HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\nabc")
                    .unwrap();
            }),
            ["truncated"]
        );

        // A keep-alive request, then the peer closes between requests.
        assert_eq!(
            h1_end_cause(100, move |mut stream| {
                stream
                    .write_all(b"GET /hint HTTP/1.1\r\nHost: x\r\n\r\n")
                    .unwrap();
                read_response(&mut stream);
            }),
            ["peer_eof"]
        );

        // The same request on a connection that has reached its request cap.
        assert_eq!(
            h1_end_cause(1, move |mut stream| {
                stream
                    .write_all(b"GET /hint HTTP/1.1\r\nHost: x\r\n\r\n")
                    .unwrap();
                let _ = stream.read_to_end(&mut Vec::new());
            }),
            ["keepalive_cap"]
        );

        // The request asks for the close.
        assert_eq!(
            h1_end_cause(100, move |mut stream| {
                stream
                    .write_all(b"GET /hint HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
                    .unwrap();
                let _ = stream.read_to_end(&mut Vec::new());
            }),
            ["client_close"]
        );

        // A request we refuse and close on.
        assert_eq!(
            h1_end_cause(100, move |mut stream| {
                stream
                    .write_all(b"GET /hint HTTP/1.1\nHost: x\n\n")
                    .unwrap();
                let _ = stream.read_to_end(&mut Vec::new());
            }),
            ["refused"]
        );
    }

    /// Regression (#608): 103 Early Hints go to HTTP/1.1 clients only; an HTTP/1.0
    /// client would read the interim head as the final response (RFC 9110 §15.2).
    #[test]
    fn h1_early_hints_are_never_sent_to_http10_clients() {
        let old = h1_exchange(b"GET /hint HTTP/1.0\r\nHost: x\r\n\r\n");
        assert!(old.starts_with("HTTP/1.1 200 OK\r\n"), "{old}");
        assert!(!old.contains(" 103 "), "{old}");
        assert!(old.ends_with("hinted"), "{old}");

        let new = h1_exchange(b"GET /hint HTTP/1.1\r\nHost: x\r\n\r\n");
        assert!(new.starts_with("HTTP/1.1 103 Early Hints\r\n"), "{new}");
        assert!(new.contains("\r\n\r\nHTTP/1.1 200 OK\r\n"), "{new}");
    }

    /// Regression (branch review of #599): accepted sockets carry TCP_USER_TIMEOUT so a
    /// peer that stops reading (zero-window probes forever) cannot park a write — and
    /// the responses it pins — with no timer able to fire.
    #[test]
    fn accepted_sockets_get_a_tcp_user_timeout() {
        use std::os::fd::AsRawFd;
        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = std_listener.local_addr().unwrap();
        std_listener.set_nonblocking(true).unwrap();
        let client = std::thread::spawn(move || std::net::TcpStream::connect(address).unwrap());
        let mut runtime = build_core_runtime().unwrap();
        let timeout = runtime.block_on(async move {
            let listener = TcpListener::from_std(std_listener).unwrap();
            let (stream, _) = listener.accept().await.unwrap();
            stream
                .set_tcp_user_timeout(Some(std::time::Duration::from_secs(7)))
                .unwrap();
            // SAFETY: `stream` owns this fd and outlives the borrow, which ends with
            // the getsockopt below.
            let fd = unsafe { std::os::fd::BorrowedFd::borrow_raw(stream.as_raw_fd()) };
            socket2::SockRef::from(&fd).tcp_user_timeout().unwrap()
        });
        drop(client.join().unwrap());
        assert_eq!(timeout, Some(std::time::Duration::from_secs(7)));
    }

    #[test]
    fn connection_close_wins_over_keep_alive() {
        fn keep_alive(wire: &[u8]) -> bool {
            let mut headers = [httparse::EMPTY_HEADER; MAX_REQUEST_HEADERS];
            let mut req = httparse::Request::new(&mut headers);
            let Ok(httparse::Status::Complete(head_len)) = req.parse(wire) else {
                panic!("fixture must parse");
            };
            match materialize_head(&req, head_len) {
                ParsedReq::Done { keep_alive, .. } => keep_alive,
                _ => panic!("expected Done"),
            }
        }
        assert!(!keep_alive(
            b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close, keep-alive\r\n\r\n"
        ));
        assert!(!keep_alive(
            b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\nConnection: keep-alive\r\n\r\n"
        ));
        assert!(keep_alive(
            b"GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n"
        ));
        assert!(keep_alive(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"));
    }

    /// Regression (branch review of #608): an HTTP/1.0 request asking for a WebSocket
    /// upgrade is served normally; the Upgrade is ignored and no 101 is ever sent.
    #[test]
    fn http10_upgrade_request_is_served_without_switching() {
        let wire = h1_exchange(
            b"GET /sees-upgrade HTTP/1.0\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
        );
        assert!(wire.starts_with("HTTP/1.1 200 OK\r\n"), "{wire}");
        assert!(!wire.contains(" 101 "), "{wire}");
        assert!(wire.ends_with("upgrade=no"), "{wire}");
    }

    /// Regression (branch review of #609): an HTTP/1.0 client that asked for keep-alive
    /// still gets the connection closed after a close-delimited body, or it could never
    /// tell where the body ends.
    #[test]
    fn http10_keep_alive_close_delimited_body_closes_the_connection() {
        let started = std::time::Instant::now();
        let wire = h1_exchange_on(
            websocket_test_core_with(100),
            b"GET /sse HTTP/1.0\r\nHost: x\r\nConnection: keep-alive\r\n\r\n",
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "the server must close after the body, not wait for another request"
        );
        let head = wire.to_ascii_lowercase();
        assert!(!head.contains("transfer-encoding"), "{wire}");
        assert!(head.contains("connection: close\r\n"), "{wire}");
        assert!(wire.ends_with("\r\n\r\ndata: 1\n\ndata: 2\n\n"), "{wire}");
    }

    #[test]
    fn materialize_head_records_http10() {
        fn parse(wire: &[u8]) -> ParsedReq {
            let mut headers = [httparse::EMPTY_HEADER; MAX_REQUEST_HEADERS];
            let mut req = httparse::Request::new(&mut headers);
            match req.parse(wire) {
                Ok(httparse::Status::Complete(head_len)) => materialize_head(&req, head_len),
                other => panic!("fixture must parse-complete, got {other:?}"),
            }
        }
        let http10 = |p: &ParsedReq| match p {
            ParsedReq::Done { http10, .. } => Some(*http10),
            _ => None,
        };
        assert_eq!(http10(&parse(b"GET / HTTP/1.0\r\n\r\n")), Some(true));
        assert_eq!(
            http10(&parse(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")),
            Some(false)
        );
    }

    #[test]
    fn serialize_preserves_non_visible_ascii_header_value() {
        let mut h = http::HeaderMap::new();
        // A byte > 0x7f is valid in an HeaderValue but fails to_str(); write it raw.
        h.insert(
            http::HeaderName::from_static("x-blob"),
            http::HeaderValue::from_bytes(b"caf\xc3\xa9").unwrap(),
        );
        let out = serialize_h1_response_head(http::StatusCode::OK, &h, 0, false, false);
        assert!(
            out.windows(5).any(|w| w == b"caf\xc3\xa9"),
            "raw header bytes preserved"
        );
    }

    #[test]
    fn resolve_content_length_strict_rejects_malformed_and_conflicting() {
        // (N1) malformed / overflow / conflicting-duplicate CL must be rejected, not coerced
        // to a short length (which would smuggle the trailing body bytes).
        fn r(xs: &[&[u8]]) -> Result<Option<usize>, ()> {
            resolve_content_length(xs.iter().copied())
        }
        assert_eq!(r(&[]), Ok(None)); // absent
        assert_eq!(r(&[b"4" as &[u8]]), Ok(Some(4)));
        assert_eq!(r(&[b" 0 " as &[u8]]), Ok(Some(0)));
        assert_eq!(r(&[b"4" as &[u8], b"4"]), Ok(Some(4))); // identical duplicates collapse
        assert_eq!(r(&[b"nope" as &[u8]]), Err(())); // non-numeric
        assert_eq!(r(&[b"99999999999999999999999999" as &[u8]]), Err(())); // overflow
        assert_eq!(r(&[b"4" as &[u8], b"0"]), Err(())); // conflicting duplicates
    }

    /// (#277) Differential coverage for the single-materialization intake: the
    /// same wire bytes that the old builder-based path classified must classify
    /// identically now that Method/Uri/HeaderMap are built once. Drives
    /// `materialize_head` directly (the pure core of the intake).
    #[test]
    fn persistent_accept_errors_back_off() {
        assert!(!accept_error_is_transient(&io::Error::from_raw_os_error(
            libc::EMFILE
        )));
        assert!(!accept_error_is_transient(&io::Error::from_raw_os_error(
            libc::ENOBUFS
        )));
        assert!(accept_error_is_transient(&io::Error::from_raw_os_error(
            libc::ECONNABORTED
        )));
    }

    #[test]
    fn materialize_head_preserves_framing_and_uri_rejection() {
        fn parse(wire: &[u8]) -> ParsedReq {
            let mut headers = [httparse::EMPTY_HEADER; MAX_REQUEST_HEADERS];
            let mut req = httparse::Request::new(&mut headers);
            match req.parse(wire) {
                Ok(httparse::Status::Complete(head_len)) => materialize_head(&req, head_len),
                other => panic!("fixture must parse-complete, got {other:?}"),
            }
        }
        let done = |p: &ParsedReq| matches!(p, ParsedReq::Done { .. });
        let framing = |p: &ParsedReq| match p {
            ParsedReq::Done { framing, .. } => Some(*framing),
            _ => None,
        };

        // Plain GET: accepted, empty framing, keep-alive, Method/Uri/headers materialized.
        let p = parse(b"GET /a?b=c HTTP/1.1\r\nHost: x\r\nAccept: */*\r\n\r\n");
        match &p {
            ParsedReq::Done {
                method,
                uri,
                headers,
                framing,
                keep_alive,
                ..
            } => {
                assert_eq!(method, http::Method::GET);
                assert_eq!(uri.path(), "/a");
                assert_eq!(uri.query(), Some("b=c"));
                assert_eq!(headers.get("host").unwrap(), "x");
                assert_eq!(headers.get("accept").unwrap(), "*/*");
                assert_eq!(*framing, BodyFraming::Length(0));
                assert!(*keep_alive);
            }
            ParsedReq::Bad => panic!("expected Done, got Bad"),
            _ => panic!("expected Done"),
        }

        // #671: repeated Cookie lines reach the pipeline as one `; `-joined value.
        match parse(b"GET / HTTP/1.1\r\nHost: x\r\nCookie: a=1\r\nCookie: xf_style_id=7\r\n\r\n") {
            ParsedReq::Done { headers, .. } => {
                let cookies: Vec<_> = headers.get_all("cookie").iter().collect();
                assert_eq!(cookies, ["a=1; xf_style_id=7"]);
            }
            _ => panic!("expected Done"),
        }

        // #669: Transfer-Encoding on HTTP/1.0 is faulty framing.
        assert_eq!(
            framing(&parse(
                b"POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n"
            )),
            Some(BodyFraming::Reject)
        );
        assert_eq!(
            framing(&parse(
                b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n"
            )),
            Some(BodyFraming::Chunked)
        );

        // RFC 9112 §3.2 target forms and Host.
        let target = |wire: &[u8]| match parse(wire) {
            ParsedReq::Done { uri, headers, .. } => Some((
                uri.to_string(),
                headers
                    .get(http::header::HOST)
                    .map(|h| h.to_str().unwrap().to_owned()),
            )),
            _ => None,
        };
        assert_eq!(
            target(b"GET http://a.test/x?y=1 HTTP/1.1\r\nHost: b.test\r\n\r\n"),
            Some(("/x?y=1".into(), Some("a.test".into()))),
            "absolute-form: origin-form URI, authority replaces Host"
        );
        assert_eq!(
            target(b"GET http://a.test HTTP/1.1\r\n\r\n"),
            Some(("/".into(), Some("a.test".into()))),
            "absolute-form supplies the missing Host"
        );
        assert_eq!(
            target(b"OPTIONS * HTTP/1.1\r\nHost: a.test\r\n\r\n"),
            Some(("*".into(), Some("a.test".into())))
        );
        assert_eq!(
            target(b"GET / HTTP/1.0\r\n\r\n"),
            Some(("/".into(), None)),
            "HTTP/1.0 may omit Host"
        );
        for bad in [
            &b"GET * HTTP/1.1\r\nHost: a.test\r\n\r\n"[..],
            b"GET a.test:443 HTTP/1.1\r\nHost: a.test\r\n\r\n",
            b"GET ftp://a.test/x HTTP/1.1\r\nHost: a.test\r\n\r\n",
            b"GET http://u@a.test/x HTTP/1.1\r\nHost: a.test\r\n\r\n",
            b"GET /x#frag HTTP/1.1\r\nHost: a.test\r\n\r\n",
            b"GET / HTTP/1.1\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: \r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: u@a.test\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: [::1\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a\xffb\r\n\r\n",
        ] {
            assert!(
                matches!(parse(bad), ParsedReq::Bad),
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }
        assert!(matches!(
            parse(b"CONNECT a.test:443 HTTP/1.1\r\nHost: a.test:443\r\n\r\n"),
            ParsedReq::MethodNotAllowed
        ));

        // #233 class: an httparse-accepted target that http::Uri rejects → Bad (400+close),
        // NOT a Done that would panic downstream.
        assert!(matches!(
            parse(b"GET /a<b HTTP/1.1\r\nHost: x\r\n\r\n"),
            ParsedReq::Bad
        ));
        assert!(matches!(
            parse(b"GET /a`b HTTP/1.1\r\nHost: x\r\n\r\n"),
            ParsedReq::Bad
        ));

        // Duplicate Host → Reject (smuggling / routing ambiguity).
        assert_eq!(
            framing(&parse(b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n")),
            Some(BodyFraming::Reject)
        );

        // TE + CL together → Reject.
        assert_eq!(
            framing(&parse(
                b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n"
            )),
            Some(BodyFraming::Reject)
        );
        // Lone chunked → Chunked.
        assert_eq!(
            framing(&parse(
                b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n"
            )),
            Some(BodyFraming::Chunked)
        );
        // Conflicting duplicate CL → Reject.
        assert_eq!(
            framing(&parse(
                b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\nContent-Length: 5\r\n\r\n"
            )),
            Some(BodyFraming::Reject)
        );
        // Well-formed CL → Length(n).
        assert_eq!(
            framing(&parse(
                b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\n"
            )),
            Some(BodyFraming::Length(5))
        );

        // Connection: close in a multi-token list flips keep_alive off.
        match parse(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: keep-alive, close\r\n\r\n") {
            ParsedReq::Done { keep_alive, .. } => assert!(!keep_alive),
            ParsedReq::Bad => panic!("expected Done, got Bad"),
            _ => panic!("expected Done"),
        }
        // Duplicate header names are preserved as multiple values (append, not insert).
        match parse(b"GET / HTTP/1.1\r\nHost: x\r\nX-H: 1\r\nX-H: 2\r\n\r\n") {
            ParsedReq::Done { headers, .. } => {
                let vals: Vec<_> = headers.get_all("x-h").iter().collect();
                assert_eq!(vals.len(), 2, "both X-H values retained");
            }
            ParsedReq::Bad => panic!("expected Done, got Bad"),
            _ => panic!("expected Done"),
        }
        assert!(done(&parse(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")));
    }

    // ---- (#1034) shutdown drain ----

    const GRACE_SLACK: std::time::Duration = std::time::Duration::from_millis(1500);

    /// Serve one connection with `handle_h1_bridged` under `shutdown`; returns the
    /// address and a receiver for the instant the handler returned.
    fn serve_h1_once(
        core: CoreHandler,
        shutdown: CancellationToken,
    ) -> (SocketAddr, std::sync::mpsc::Receiver<std::time::Instant>) {
        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let local = std_listener.local_addr().unwrap();
        std_listener.set_nonblocking(true).unwrap();
        let (done, finished) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut runtime = build_core_runtime().unwrap();
            runtime.block_on(async move {
                let listener = TcpListener::from_std(std_listener).unwrap();
                let (stream, peer) = listener.accept().await.unwrap();
                handle_h1_bridged(
                    stream,
                    Vec::new(),
                    BridgeCtx::plain(peer, local, Proto::Http1),
                    core,
                    shutdown,
                    None,
                )
                .await;
                let _ = done.send(std::time::Instant::now());
            });
        });
        (local, finished)
    }

    fn connect(address: SocketAddr) -> std::net::TcpStream {
        let stream = std::net::TcpStream::connect(address).unwrap();
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(20)))
            .unwrap();
        stream
    }

    #[test]
    fn shutdown_ends_a_backend_idle_h1_stream_without_its_terminator() {
        use std::io::{Read, Write};

        let (_tokio_runtime, core) = websocket_test_core();
        let shutdown = CancellationToken::new();
        let (address, finished) = serve_h1_once(core, shutdown.clone());
        let mut stream = connect(address);
        stream
            .write_all(b"GET /endless HTTP/1.1\r\nHost: x\r\n\r\n")
            .unwrap();
        let head = String::from_utf8(read_h1_head(&mut stream)).unwrap();
        assert!(
            head.to_ascii_lowercase()
                .contains("transfer-encoding: chunked\r\n"),
            "{head}"
        );
        let first = b"9\r\ndata: 1\n\n\r\n";
        let mut chunk = vec![0u8; first.len()];
        stream.read_exact(&mut chunk).unwrap();
        assert_eq!(chunk, first);

        let signalled = std::time::Instant::now();
        shutdown.cancel();
        let mut rest = Vec::new();
        stream
            .read_to_end(&mut rest)
            .expect("a truncation is a clean close, not a reset");
        let waited = signalled.elapsed();
        assert!(
            rest.is_empty(),
            "a truncated stream must not end with the terminator: {:?}",
            String::from_utf8_lossy(&rest)
        );
        assert!(
            waited + std::time::Duration::from_millis(50) >= SHUTDOWN_IDLE_GRACE,
            "ended before the idle grace: {waited:?}"
        );
        assert!(waited < SHUTDOWN_IDLE_GRACE + GRACE_SLACK, "{waited:?}");
        let returned = finished
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("the connection must end with the stream");
        assert!(returned - signalled < SHUTDOWN_IDLE_GRACE + GRACE_SLACK);
    }

    #[test]
    fn shutdown_lets_a_producing_h1_stream_finish() {
        use std::io::{Read, Write};

        let (_tokio_runtime, core) = websocket_test_core();
        let shutdown = CancellationToken::new();
        let (address, finished) = serve_h1_once(core, shutdown.clone());
        let mut stream = connect(address);
        stream
            .write_all(b"GET /trickle HTTP/1.1\r\nHost: x\r\n\r\n")
            .unwrap();
        let _head = read_h1_head(&mut stream);
        let first = b"9\r\ndata: a\n\n\r\n";
        let mut chunk = vec![0u8; first.len()];
        stream.read_exact(&mut chunk).unwrap();
        assert_eq!(chunk, first);
        shutdown.cancel();
        let mut rest = Vec::new();
        stream.read_to_end(&mut rest).unwrap();
        assert_eq!(
            String::from_utf8_lossy(&rest),
            "9\r\ndata: b\n\n\r\n9\r\ndata: c\n\n\r\n9\r\ndata: d\n\n\r\n0\r\n\r\n",
            "a stream still producing must complete during the drain"
        );
        finished
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("the connection closes once the response is done");
    }

    #[test]
    fn shutdown_completes_an_in_flight_h1_request_with_connection_close() {
        use std::io::{Read, Write};

        let (_tokio_runtime, core) = websocket_test_core_with(100);
        let shutdown = CancellationToken::new();
        let (address, finished) = serve_h1_once(core, shutdown.clone());
        let mut stream = connect(address);
        stream
            .write_all(b"GET /slow HTTP/1.1\r\nHost: x\r\n\r\n")
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(100));
        shutdown.cancel();
        let mut wire = Vec::new();
        stream.read_to_end(&mut wire).unwrap();
        let wire = String::from_utf8_lossy(&wire).to_ascii_lowercase();
        assert!(wire.starts_with("http/1.1 200 ok\r\n"), "{wire}");
        assert!(wire.contains("connection: close\r\n"), "{wire}");
        assert!(wire.ends_with("slow-done"), "{wire}");
        finished
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
    }

    #[test]
    fn a_draining_worker_answers_its_in_flight_h1_request_with_connection_close() {
        use std::io::{Read, Write};

        let (_tokio_runtime, core) = websocket_test_core_with(100);
        let (group, address) = spawn_test_http_group(core);
        let mut stream = connect(address);
        let mut wire = Vec::new();
        let mut buf = [0u8; 4096];
        stream
            .write_all(b"GET /slow HTTP/1.1\r\nHost: x\r\n\r\n")
            .unwrap();
        while !wire.ends_with(b"slow-done") {
            let n = stream.read(&mut buf).unwrap();
            assert!(n > 0, "closed before the first response");
            wire.extend_from_slice(&buf[..n]);
        }
        let first = String::from_utf8_lossy(&wire).to_ascii_lowercase();
        assert!(!first.contains("connection: close"), "{first}");

        stream
            .write_all(b"GET /slow HTTP/1.1\r\nHost: x\r\n\r\n")
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(100));
        let stopper = std::thread::spawn(move || drop(group));
        wire.clear();
        stream.read_to_end(&mut wire).unwrap();
        stopper.join().unwrap();
        let second = String::from_utf8_lossy(&wire).to_ascii_lowercase();
        assert!(second.starts_with("http/1.1 200 ok\r\n"), "{second}");
        assert!(second.contains("connection: close\r\n"), "{second}");
        assert!(second.ends_with("slow-done"), "{second}");
    }

    /// One production per-core plaintext worker (`per_core_bridged`) around `core`.
    fn spawn_test_http_group(core: CoreHandler) -> (WorkerGroup, SocketAddr) {
        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let local = std_listener.local_addr().unwrap();
        let group = prepare_test_http_group(core, std_listener);
        group.activate();
        (group, local)
    }

    fn prepare_test_http_group(
        core: CoreHandler,
        std_listener: std::net::TcpListener,
    ) -> WorkerGroup {
        std_listener.set_nonblocking(true).unwrap();
        let local = std_listener.local_addr().unwrap();
        let mut group = WorkerGroup::new(&CancellationToken::new());
        let activation = group.activation_gate();
        let accept_stopped = group.register_acceptor(&std_listener).unwrap();
        let active = core.holder.load().metrics.active_conns.clone();
        let (ready, ready_rx) = std::sync::mpsc::channel();
        group
            .spawn(
                std::thread::Builder::new().name("hj-uring-drain-test".into()),
                move |shutdown| {
                    per_core_bridged(
                        0,
                        std_listener,
                        local,
                        core,
                        shutdown,
                        active,
                        ready,
                        activation,
                        ListenerBinding::default(),
                        accept_stopped,
                        None,
                    )
                },
            )
            .unwrap();
        wait_for_worker_readiness("test", 1, ready_rx).unwrap();
        group
    }

    /// One production per-core TLS worker (`per_core_https`) around `core`.
    fn spawn_test_https_group(
        core: CoreHandler,
    ) -> (
        WorkerGroup,
        SocketAddr,
        rustls::pki_types::CertificateDer<'static>,
    ) {
        hj_tls::install_crypto_provider().unwrap();
        let signed = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let key =
            rustls::pki_types::PrivateKeyDer::try_from(signed.signing_key.serialize_der()).unwrap();
        let tls = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![signed.cert.der().clone()], key)
        .unwrap();
        let acceptor: monoio_rustls::TlsAcceptor = Arc::new(tls).into();
        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        std_listener.set_nonblocking(true).unwrap();
        let local = std_listener.local_addr().unwrap();
        let mut group = WorkerGroup::new(&CancellationToken::new());
        let activation = group.activation_gate();
        let accept_stopped = group.register_acceptor(&std_listener).unwrap();
        let active = core.holder.load().metrics.active_conns.clone();
        let (ready, ready_rx) = std::sync::mpsc::channel();
        group
            .spawn(
                std::thread::Builder::new().name("hj-uring-tls-drain-test".into()),
                move |shutdown| {
                    per_core_https(
                        0,
                        std_listener,
                        local,
                        core,
                        acceptor,
                        ClientAuth::None,
                        None,
                        shutdown,
                        active,
                        ready,
                        activation,
                        ListenerBinding::default(),
                        accept_stopped,
                        None,
                    )
                },
            )
            .unwrap();
        wait_for_worker_readiness("test", 1, ready_rx).unwrap();
        group.activate();
        (group, local, signed.cert.der().clone())
    }

    fn wait_for_connections(core: &CoreHandler, count: u64) {
        let active = core.holder.load().metrics.active_conns.clone();
        let started = std::time::Instant::now();
        while active.load(std::sync::atomic::Ordering::Relaxed) < count {
            assert!(
                started.elapsed() < std::time::Duration::from_secs(5),
                "connections were never accepted"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    /// Stops the group (cancel + join, as `finish_shutdown` does) and times the drain.
    fn timed_drain(group: WorkerGroup) -> std::time::Duration {
        let started = std::time::Instant::now();
        drop(group);
        started.elapsed()
    }

    #[test]
    fn silent_pre_request_connections_do_not_hold_the_drain() {
        use std::io::Write;

        let (_tokio_runtime, core) = websocket_test_core();
        let (group, address) = spawn_test_http_group(core.clone());
        // Waiting in the H1/h2c sniff, inside a partial H1 head, and mid h2c preface.
        let _silent = connect(address);
        let mut partial = connect(address);
        partial.write_all(b"GET / HTTP/1.1\r\nHo").unwrap();
        let mut preface = connect(address);
        preface.write_all(&H2_PREFACE[..10]).unwrap();
        wait_for_connections(&core, 3);
        std::thread::sleep(std::time::Duration::from_millis(50));
        let drained = timed_drain(group);
        assert!(
            drained < std::time::Duration::from_secs(1),
            "pre-request connections held the drain for {drained:?}"
        );

        let (_tokio_runtime, core) = websocket_test_core();
        let (group, address, _) = spawn_test_https_group(core.clone());
        // Connected, never sends a ClientHello.
        let _silent = connect(address);
        wait_for_connections(&core, 1);
        std::thread::sleep(std::time::Duration::from_millis(50));
        let drained = timed_drain(group);
        assert!(
            drained < std::time::Duration::from_secs(1),
            "a pre-ClientHello connection held the drain for {drained:?}"
        );
    }

    const SLOW_GET: &[u8] = b"GET /slow HTTP/1.1\r\nHost: x\r\n\r\n";

    /// The whole answer to one [`SLOW_GET`] or `h2c_get("/slow")`, which also ends the connection.
    fn is_last_slow_answer(wire: &[u8], h2: bool) -> bool {
        if !h2 {
            let text = String::from_utf8_lossy(wire).to_ascii_lowercase();
            return text.starts_with("http/1.1 200 ok\r\n")
                && text.contains("connection: close\r\n")
                && text.ends_with("slow-done");
        }
        let frames = h2_frames(wire);
        let whole = frames.iter().any(|(kind, flags, sid, data)| {
            (*kind, *sid) == (hj_h2::frame::kind::DATA, 1)
                && flags & hj_h2::frame::flags::END_STREAM != 0
                && data.ends_with(b"slow-done")
        });
        whole
            && frames.iter().any(|(kind, _, _, data)| {
                *kind == hj_h2::frame::kind::GOAWAY && data.starts_with(&1u32.to_be_bytes())
            })
    }

    fn test_tls_client(
        stream: std::net::TcpStream,
        certificate: rustls::pki_types::CertificateDer<'static>,
    ) -> rustls::StreamOwned<rustls::ClientConnection, std::net::TcpStream> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(certificate).unwrap();
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        let name = "localhost".try_into().unwrap();
        let tls = rustls::ClientConnection::new(Arc::new(config), name).unwrap();
        rustls::StreamOwned::new(tls, stream)
    }

    /// Only the end of the connection tells an HTTP/1.0 client where a reply of unknown length
    /// ends, so a reply that was cut short must not end like a whole one.
    #[test]
    fn a_cut_http10_reply_does_not_end_like_a_whole_one() {
        use std::io::{Read, Write};

        for tls in [false, true] {
            let (_tokio_runtime, core) = websocket_test_core();
            let (_group, address, certificate) = if tls {
                let (group, address, certificate) = spawn_test_https_group(core);
                (group, address, Some(certificate))
            } else {
                let (group, address) = spawn_test_http_group(core);
                (group, address, None)
            };
            for (path, version, reset) in [
                ("/cut", "1.0", true),
                ("/sse", "1.0", false),
                // The missing last chunk says it.
                ("/cut", "1.1", false),
            ] {
                let mut stream = connect(address);
                let request = format!("GET {path} HTTP/{version}\r\nHost: x\r\n\r\n");
                let mut wire = Vec::new();
                let end = if let Some(certificate) = certificate.clone() {
                    let mut stream = test_tls_client(stream, certificate);
                    stream.write_all(request.as_bytes()).unwrap();
                    stream.read_to_end(&mut wire)
                } else {
                    stream.write_all(request.as_bytes()).unwrap();
                    stream.read_to_end(&mut wire)
                };
                let wire = String::from_utf8(wire).unwrap();
                let case = format!("tls {tls} {path} {version}: {end:?} {wire:?}");
                assert!(wire.contains("data: 1\n\n"), "{case}");
                assert_eq!(wire.contains("data: 2\n\n"), path == "/sse", "{case}");
                assert!(!wire.contains("\r\n0\r\n"), "{case}");
                match end {
                    Ok(_) => assert!(!reset, "{case}"),
                    Err(error) => {
                        assert!(
                            reset && error.kind() == io::ErrorKind::ConnectionReset,
                            "{case}"
                        )
                    }
                }
            }
        }
    }

    fn connect_with_small_recv_buf(address: SocketAddr) -> std::net::TcpStream {
        let domain = match address {
            SocketAddr::V4(_) => socket2::Domain::IPV4,
            SocketAddr::V6(_) => socket2::Domain::IPV6,
        };
        let sock = socket2::Socket::new(domain, socket2::Type::STREAM, None).unwrap();
        sock.set_recv_buffer_size(64 * 1024).unwrap();
        sock.connect(&address.into()).unwrap();
        let stream: std::net::TcpStream = sock.into();
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(20)))
            .unwrap();
        stream
    }

    /// Setting SO_LINGER 0 immediately after a cut HTTP/1.0 reply discards bytes still sitting
    /// in the server's kernel send queue, truncating what a slow reader actually receives.
    #[test]
    fn a_cut_http10_reply_delivers_written_bytes_to_a_slow_client_before_reset() {
        use std::io::{Read, Write};

        for tls in [false, true] {
            let (_tokio_runtime, core) = websocket_test_core();
            let (_group, address, certificate) = if tls {
                let (group, address, certificate) = spawn_test_https_group(core);
                (group, address, Some(certificate))
            } else {
                let (group, address) = spawn_test_http_group(core);
                (group, address, None)
            };
            let stream = connect_with_small_recv_buf(address);
            let request = b"GET /cut-large HTTP/1.0\r\nHost: x\r\n\r\n";
            let mut wire = Vec::new();
            let end = if let Some(certificate) = certificate {
                let mut stream = test_tls_client(stream, certificate);
                stream.write_all(request).unwrap();
                std::thread::sleep(std::time::Duration::from_millis(200));
                stream.read_to_end(&mut wire)
            } else {
                let mut stream = stream;
                stream.write_all(request).unwrap();
                std::thread::sleep(std::time::Duration::from_millis(200));
                stream.read_to_end(&mut wire)
            };
            let head_end = wire
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .map(|p| p + 4)
                .expect("response head");
            let body = &wire[head_end..];
            assert_eq!(
                body.len(),
                512 * 1024,
                "tls {tls}: reset discarded queued bytes ({end:?})"
            );
            assert!(body.iter().all(|&b| b == b'a'));
            let err = end.expect_err("cut HTTP/1.0 reply must still end with a reset");
            assert_eq!(err.kind(), io::ErrorKind::ConnectionReset, "tls {tls}");
        }
    }

    /// A pipelined HTTP/1.0 keep-alive client that sent a second request before reading the
    /// first must not lose bytes of the complete first reply when the second reply is cut.
    #[test]
    fn a_cut_http10_reply_preserves_an_earlier_pipelined_complete_reply() {
        use std::io::{Read, Write};

        for tls in [false, true] {
            let (_tokio_runtime, core) = websocket_test_core_with(4);
            let (_group, address, certificate) = if tls {
                let (group, address, certificate) = spawn_test_https_group(core);
                (group, address, Some(certificate))
            } else {
                let (group, address) = spawn_test_http_group(core);
                (group, address, None)
            };
            let stream = connect_with_small_recv_buf(address);
            let pipelined = concat!(
                "GET /big HTTP/1.0\r\nHost: x\r\nConnection: keep-alive\r\n\r\n",
                "GET /cut HTTP/1.0\r\nHost: x\r\n\r\n",
            );
            let mut wire = Vec::new();
            let end = if let Some(certificate) = certificate {
                let mut stream = test_tls_client(stream, certificate);
                stream.write_all(pipelined.as_bytes()).unwrap();
                std::thread::sleep(std::time::Duration::from_millis(200));
                stream.read_to_end(&mut wire)
            } else {
                let mut stream = stream;
                stream.write_all(pipelined.as_bytes()).unwrap();
                std::thread::sleep(std::time::Duration::from_millis(200));
                stream.read_to_end(&mut wire)
            };
            let first_head_end = wire
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .map(|p| p + 4)
                .expect("first response head");
            let after_first_head = &wire[first_head_end..];
            assert!(
                after_first_head.len() >= 512 * 1024,
                "tls {tls}: complete first reply truncated to {} bytes ({end:?})",
                after_first_head.len()
            );
            assert!(
                after_first_head[..512 * 1024].iter().all(|&b| b == b'b'),
                "tls {tls}: first reply body corrupted"
            );
            let second = String::from_utf8_lossy(&after_first_head[512 * 1024..]);
            assert!(
                second.contains("data: 1\n\n"),
                "tls {tls}: second cut reply partial body missing: {second:?}"
            );
            let err = end.expect_err("cut second HTTP/1.0 reply must still end with a reset");
            assert_eq!(err.kind(), io::ErrorKind::ConnectionReset, "tls {tls}");
        }
    }

    /// An HTTP/1.0 reply of unknown length that is still streaming when the core abandons
    /// tasks at the drain limit must reset the TCP connection instead of closing cleanly
    /// like a complete reply, while a reply that finishes normally still closes cleanly.
    #[test]
    fn an_abandoned_http10_reply_of_unknown_length_resets_the_connection() {
        use std::io::{Read, Write};

        for tls in [false, true] {
            for (path, abandon) in [("/endless", true), ("/sse", false)] {
                let (_tokio_runtime, core) = websocket_test_core();
                let (acceptor, certificate) = if tls {
                    hj_tls::install_crypto_provider().unwrap();
                    let signed =
                        rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
                    let key = rustls::pki_types::PrivateKeyDer::try_from(
                        signed.signing_key.serialize_der(),
                    )
                    .unwrap();
                    let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
                        rustls::crypto::aws_lc_rs::default_provider(),
                    ))
                    .with_safe_default_protocol_versions()
                    .unwrap()
                    .with_no_client_auth()
                    .with_single_cert(vec![signed.cert.der().clone()], key)
                    .unwrap();
                    (
                        Some(monoio_rustls::TlsAcceptor::from(Arc::new(cfg))),
                        Some(signed.cert.der().clone()),
                    )
                } else {
                    (None, None)
                };

                let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                let address = std_listener.local_addr().unwrap();
                std_listener.set_nonblocking(true).unwrap();
                let abandon_now = CancellationToken::new();
                let trigger = abandon_now.clone();
                let server = std::thread::spawn(move || {
                    let mut runtime = build_core_runtime().unwrap();
                    runtime.block_on(async move {
                        let listener = TcpListener::from_std(std_listener).unwrap();
                        let (stream, peer) = listener.accept().await.unwrap();
                        let conn_shutdown = CancellationToken::new();
                        let binding = ListenerBinding::default();
                        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
                        if let Some(acceptor) = acceptor {
                            connection_task::spawn(async move {
                                handle_tls_bridged(
                                    stream,
                                    peer,
                                    address,
                                    core,
                                    acceptor,
                                    ClientAuth::None,
                                    None,
                                    conn_shutdown,
                                    binding,
                                )
                                .await;
                                let _ = done_tx.send(());
                            });
                        } else {
                            connection_task::spawn(async move {
                                handle_conn_bridged(
                                    stream,
                                    peer,
                                    address,
                                    core,
                                    conn_shutdown,
                                    binding,
                                    false,
                                )
                                .await;
                                let _ = done_tx.send(());
                            });
                        }
                        if abandon {
                            trigger.cancelled().await;
                            connection_task::abandon_tasks().await;
                        } else {
                            let _ = done_rx.await;
                        }
                    });
                });

                let stream = connect(address);
                let request = format!("GET {path} HTTP/1.0\r\nHost: x\r\n\r\n");
                let mut wire = Vec::new();
                fn exchange(
                    io: &mut (impl Read + Write),
                    request: &[u8],
                    abandon: bool,
                    abandon_now: &CancellationToken,
                    wire: &mut Vec<u8>,
                ) -> io::Result<usize> {
                    io.write_all(request)?;
                    if abandon {
                        let mut buf = [0u8; 512];
                        while !wire.windows(9).any(|w| w == b"data: 1\n\n") {
                            let n = io.read(&mut buf)?;
                            assert!(n > 0, "unexpected EOF before first chunk");
                            wire.extend_from_slice(&buf[..n]);
                        }
                        abandon_now.cancel();
                    }
                    io.read_to_end(wire)
                }
                let end = if let Some(certificate) = certificate {
                    let mut tls_stream = test_tls_client(stream, certificate);
                    exchange(
                        &mut tls_stream,
                        request.as_bytes(),
                        abandon,
                        &abandon_now,
                        &mut wire,
                    )
                } else {
                    let mut stream = stream;
                    exchange(
                        &mut stream,
                        request.as_bytes(),
                        abandon,
                        &abandon_now,
                        &mut wire,
                    )
                };
                server.join().unwrap();

                let text = String::from_utf8(wire).unwrap();
                assert!(text.contains("data: 1\n\n"), "tls {tls} {path}: {text:?}");
                if abandon {
                    let err = end.expect_err(&format!(
                        "tls {tls} {path}: abandoned HTTP/1.0 reply ended cleanly"
                    ));
                    assert_eq!(
                        err.kind(),
                        io::ErrorKind::ConnectionReset,
                        "tls {tls} {path}: {err:?}"
                    );
                } else {
                    end.unwrap_or_else(|e| {
                        panic!("tls {tls} {path}: complete reply failed: {e:?}")
                    });
                    assert!(text.contains("data: 2\n\n"), "tls {tls} {path}: {text:?}");
                }
            }
        }
    }

    /// A client cannot know that the listener it has just reached is retiring.
    #[test]
    fn a_first_request_already_sent_is_answered_when_the_listener_retires() {
        use std::io::{Read, Write};

        for (h2, request) in [(false, SLOW_GET.to_vec()), (true, h2c_get("/slow"))] {
            let (_tokio_runtime, core) = websocket_test_core();
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let local = listener.local_addr().unwrap();
            let mut stream = connect(local);
            stream.write_all(&request).unwrap();
            listener.set_nonblocking(true).unwrap();
            let shutdown = CancellationToken::new();
            shutdown.cancel();
            std::thread::spawn(move || {
                let mut runtime = build_core_runtime().unwrap();
                runtime.block_on(async move {
                    let listener = TcpListener::from_std(listener).unwrap();
                    let (stream, peer) = listener.accept().await.unwrap();
                    let binding = ListenerBinding::default();
                    handle_conn_bridged(stream, peer, local, core, shutdown, binding, false).await;
                });
            });
            let mut wire = Vec::new();
            stream.read_to_end(&mut wire).unwrap();
            assert!(is_last_slow_answer(&wire, h2), "h2 {h2}: {wire:?}");
        }
    }

    #[test]
    fn a_first_request_sent_just_after_the_listener_retires_is_answered() {
        use std::io::{Read, Write};

        // A loaded machine can take longer than the grace between two steps of a client, so
        // one answer in five tries is enough. Without the grace there is none.
        let answered = |kind: &str| {
            let (_tokio_runtime, core) = websocket_test_core();
            let (group, address, certificate) = if kind == "tls" {
                let (group, address, certificate) = spawn_test_https_group(core.clone());
                (group, address, Some(certificate))
            } else {
                let (group, address) = spawn_test_http_group(core.clone());
                (group, address, None)
            };
            let mut stream = connect(address);
            let mut request = SLOW_GET.to_vec();
            if kind == "h2c" {
                request = h2c_get("/slow").split_off(H2_PREFACE.len());
                stream.write_all(H2_PREFACE).unwrap();
            }
            wait_for_connections(&core, 1);
            std::thread::sleep(std::time::Duration::from_millis(50));
            let stopper = std::thread::spawn(move || drop(group));
            std::thread::sleep(std::time::Duration::from_millis(20));
            let mut wire = Vec::new();
            if let Some(certificate) = certificate {
                let mut stream = test_tls_client(stream, certificate);
                let _ = stream.write_all(&request);
                let _ = stream.read_to_end(&mut wire);
            } else {
                let _ = stream.write_all(&request);
                let _ = stream.read_to_end(&mut wire);
            }
            stopper.join().unwrap();
            is_last_slow_answer(&wire, kind == "h2c")
        };
        for kind in ["h1", "h2c", "tls"] {
            assert!((0..5).any(|_| answered(kind)), "{kind}");
        }
    }

    /// Only a connection that is still owed its first answer gets the grace.
    #[test]
    fn an_answered_connection_closes_first_when_its_listener_retires() {
        use std::io::{Read, Write};

        // How much longer the silent connection stayed open. A loaded machine can notice a
        // close late, so one clear gap in five tries is enough.
        let gap = || {
            let (_tokio_runtime, core) = websocket_test_core_with(100);
            let (group, address) = spawn_test_http_group(core.clone());
            let mut answered = connect(address);
            answered.write_all(SLOW_GET).unwrap();
            let head = read_h1_head(&mut answered);
            let mut body = vec![0; h1_content_length(&head)];
            answered.read_exact(&mut body).unwrap();
            let mut h2 = connect(address);
            h2.write_all(&h2c_get("/slow")).unwrap();
            let mut wire = Vec::new();
            while !wire.ends_with(b"slow-done") {
                let mut byte = [0];
                h2.read_exact(&mut byte).unwrap();
                wire.push(byte[0]);
            }
            let silent = connect(address);
            wait_for_connections(&core, 3);
            std::thread::sleep(std::time::Duration::from_millis(50));
            let stopper = std::thread::spawn(move || drop(group));
            let closed = [answered, h2, silent].map(|mut stream| {
                std::thread::spawn(move || {
                    stream.read_to_end(&mut Vec::new()).unwrap();
                    std::time::Instant::now()
                })
            });
            let [answered, h2, silent] = closed.map(|thread| thread.join().unwrap());
            stopper.join().unwrap();
            silent.saturating_duration_since(answered.max(h2))
        };
        assert!((0..5).any(|_| gap() > FIRST_REQUEST_GRACE / 2));
    }

    #[test]
    fn a_unix_stream_accepted_while_its_listener_retires_goes_to_the_successor() {
        use std::io::{Read, Write};

        // The accept loop can also see the new configuration before the signal.
        for (has_successor, published) in [(true, false), (true, true), (false, false)] {
            let (tokio_runtime, mut core) = websocket_test_core();
            let state = core.holder.load_full();
            let live = Arc::new(arc_swap::ArcSwap::from(state.clone()));
            core.holder = ServingView::new(live.clone());
            let path = std::env::temp_dir().join(format!(
                "hj-uds-raced-{}-{has_successor}-{published}.sock",
                std::process::id()
            ));
            let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
            listener.set_nonblocking(true).unwrap();
            let adopt =
                || monoio::net::UnixListener::from_std(listener.try_clone().unwrap()).unwrap();
            let parent = CancellationToken::new();
            let group = || WorkerGroup::for_uds_epoch(&parent, Arc::new(()), path.clone());
            let mut old = group();
            let owned = Arc::new(listener.try_clone().unwrap());
            let mut retirement = old.register_uds_acceptor(owned, None).unwrap();
            old.activate();
            let successor = has_successor.then(|| {
                let source = old.uds_handoff_source().unwrap();
                let (listener, predecessor, _) = source.prepare(&path).unwrap().into_parts();
                let mut next = group();
                let stopped = next.register_uds_acceptor(Arc::new(listener), None);
                next.follow_uds_acceptor(predecessor).unwrap();
                next.activate();
                (next, stopped.unwrap())
            });

            let mut client = std::os::unix::net::UnixStream::connect(&path).unwrap();
            client.set_nonblocking(true).unwrap();
            let mut wire = Vec::new();
            build_core_runtime().unwrap().block_on(async {
                let tick = || monoio::time::sleep(std::time::Duration::from_millis(20));
                let shutdown = CoreShutdown::from_parent(CancellationToken::new());
                let mut accepting = std::pin::pin!(accept_drain_loop_unix(
                    adopt(),
                    shutdown.clone(),
                    core.clone(),
                    &mut retirement,
                    std::iter::empty(),
                ));
                // The kernel completes the accept, and the loop sees the signal first.
                std::future::poll_fn(|cx| {
                    assert!(accepting.as_mut().poll(cx).is_pending());
                    std::task::Poll::Ready(())
                })
                .await;
                tick().await;
                client.write_all(SLOW_GET).unwrap();
                if published {
                    let _runtime = tokio_runtime.enter();
                    let mut next = ServerState::reload(&state, state.server.clone()).unwrap();
                    Arc::get_mut(&mut next).unwrap().trust_epoch = Arc::new(());
                    live.store(next);
                } else {
                    shutdown.0.cancel_local();
                }
                let limit = std::time::Duration::from_secs(10);
                let stopped_in_time = monoio::time::timeout(limit, accepting).await.is_ok();
                assert!(stopped_in_time, "{has_successor} {published}");
                if let Some((next, mut stopped)) = successor {
                    let error = client.read(&mut [0]).unwrap_err();
                    assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
                    let gate = next.activation_gate();
                    core.holder = ServingView::new(live);
                    shutdown.0.cancel_local();
                    accept_drain_loop_unix(
                        adopt(),
                        shutdown,
                        core,
                        &mut stopped,
                        gate.raced_unix_connections(),
                    )
                    .await;
                }
            });
            client.read_to_end(&mut wire).unwrap();
            assert!(
                is_last_slow_answer(&wire, false),
                "{has_successor} {published}: {wire:?}"
            );
            std::fs::remove_file(&path).unwrap();
        }
    }

    #[test]
    fn a_tcp_stream_accepted_while_its_listener_retires_is_not_dropped() {
        use std::io::{Read, Write};

        for has_successor in [false, true] {
            let (_tokio_runtime, core) = websocket_test_core();
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let local = listener.local_addr().unwrap();
            let mut group = WorkerGroup::new(&CancellationToken::new());
            let retirement = group.register_acceptor(&listener).unwrap();
            let gate = has_successor.then(|| {
                let mut successor = WorkerGroup::new(&CancellationToken::new());
                successor.register_acceptor(&listener).unwrap();
                let handoff = group.accept_handoff().unwrap();
                successor.follow_acceptors(handoff).unwrap();
                successor.activate();
                successor.activation_gate()
            });
            let mut client = connect(local);
            build_core_runtime().unwrap().block_on(async {
                let shutdown = CoreShutdown::from_parent(CancellationToken::new());
                let stop = shutdown.clone();
                let mut accepting = std::pin::pin!(accept_drain_loop(
                    0,
                    TcpListener::from_std(listener).unwrap(),
                    shutdown.token(),
                    false,
                    core.clone(),
                    retirement,
                    None,
                    None,
                    move |stream, peer| {
                        let binding = ListenerBinding::default();
                        let core = core.pin_connection();
                        handle_tcp_conn_bridged(stream, peer, local, core, stop.clone(), binding)
                    },
                ));
                // The kernel completes the accept, and the loop sees the signal first.
                std::future::poll_fn(|cx| {
                    assert!(accepting.as_mut().poll(cx).is_pending());
                    std::task::Poll::Ready(())
                })
                .await;
                client.write_all(SLOW_GET).unwrap();
                monoio::time::sleep(std::time::Duration::from_millis(20)).await;
                shutdown.0.cancel_local();
                let limit = std::time::Duration::from_secs(10);
                let stopped = monoio::time::timeout(limit, accepting).await;
                assert!(stopped.is_ok(), "{has_successor}");
            });
            if let Some(gate) = gate {
                let stream = gate.raced_connections().unwrap().try_recv().unwrap();
                assert_eq!(stream.peer_addr().unwrap(), client.local_addr().unwrap());
                continue;
            }
            let mut wire = Vec::new();
            client.read_to_end(&mut wire).unwrap();
            assert!(is_last_slow_answer(&wire, false), "{wire:?}");
        }
    }

    /// Without a successor the client is answered, otherwise the successor has its connection.
    fn assert_not_dropped(
        case: &str,
        gate: Option<worker_group::ActivationGate>,
        received: impl FnOnce(worker_group::ActivationGate) -> bool,
        client: &mut impl std::io::Read,
    ) {
        let Some(gate) = gate else {
            let mut wire = Vec::new();
            client.read_to_end(&mut wire).unwrap();
            assert!(is_last_slow_answer(&wire, false), "{case}: {wire:?}");
            return;
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let opened = runtime.block_on(async {
            tokio::time::timeout(std::time::Duration::from_secs(5), gate.wait()).await
        });
        assert!(opened.is_ok_and(|opened| opened), "{case}");
        assert!(received(gate), "{case}");
    }

    /// A generation that is stopped while it still waits for its predecessor is the one the
    /// predecessor leaves its last connections to. It passes them on, or answers them itself
    /// when nobody comes after it.
    #[test]
    fn a_tcp_generation_stopped_before_it_serves_drops_no_connection() {
        use std::io::Write;

        for has_successor in [false, true] {
            let parent = CancellationToken::new();
            let (_tokio_runtime, core) = websocket_test_core();
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let local = listener.local_addr().unwrap();
            let mut old = WorkerGroup::new(&parent);
            let mut old_retirement = old.register_acceptor(&listener).unwrap();
            old.activate();
            let source = old.tcp_handoff_source().unwrap().prepare(local).unwrap();
            let middle = prepare_test_http_group(core, listener.try_clone().unwrap());
            middle.follow_acceptors(source.predecessor).unwrap();
            middle.activate();
            let next = has_successor.then(|| {
                let source = middle.tcp_handoff_source().unwrap().prepare(local).unwrap();
                let mut next = WorkerGroup::new(&parent);
                let retirement = next.register_acceptor(&source.listeners[0]).unwrap();
                next.follow_acceptors(source.predecessor).unwrap();
                next.activate();
                (next, retirement)
            });
            middle.stop();
            std::thread::sleep(std::time::Duration::from_millis(50));
            let mut client = connect(local);
            client.write_all(SLOW_GET).unwrap();
            listener.set_nonblocking(false).unwrap();
            let (left, _) = listener.accept().unwrap();
            left.set_nonblocking(true).unwrap();
            assert!(old_retirement.transfer(left).is_none());
            old_retirement.cancel();
            assert_not_dropped(
                &format!("tcp {has_successor}"),
                next.as_ref().map(|(next, _)| next.activation_gate()),
                |gate| gate.raced_connections().unwrap().try_recv().is_ok(),
                &mut client,
            );
        }
    }

    /// As [`a_tcp_generation_stopped_before_it_serves_drops_no_connection`].
    #[test]
    fn a_unix_generation_stopped_before_it_serves_drops_no_connection() {
        use std::io::Write;

        for has_successor in [false, true] {
            let parent = CancellationToken::new();
            let (_tokio_runtime, core) = websocket_test_core();
            let path = std::env::temp_dir().join(format!(
                "hj-uds-unstarted-{}-{has_successor}.sock",
                std::process::id()
            ));
            let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
            let share = || Arc::new(listener.try_clone().unwrap());
            let group = || WorkerGroup::for_uds_epoch(&parent, Arc::new(()), path.clone());
            let mut old = group();
            let old_listener = share();
            let mut old_retirement = old.register_uds_acceptor(old_listener, None).unwrap();
            old.activate();
            let source = old.uds_handoff_source().unwrap().prepare(&path).unwrap();
            let mut middle = group();
            let retirement = middle.register_uds_acceptor(share(), None).unwrap();
            middle.follow_uds_acceptor(source.into_parts().1).unwrap();
            let activation = middle.activation_gate();
            let (ready, ready_rx) = std::sync::mpsc::channel();
            let worker = (path.clone(), listener.try_clone().unwrap());
            middle
                .spawn(std::thread::Builder::new(), move |shutdown| {
                    let (path, listener) = worker;
                    listener.set_nonblocking(true).unwrap();
                    per_core_uds(
                        core, path, listener, shutdown, ready, activation, retirement,
                    );
                })
                .unwrap();
            wait_for_worker_readiness("test", 1, ready_rx).unwrap();
            middle.activate();
            let next = has_successor.then(|| {
                let source = middle.uds_handoff_source().unwrap().prepare(&path).unwrap();
                let mut next = group();
                let retirement = next.register_uds_acceptor(share(), None).unwrap();
                next.follow_uds_acceptor(source.into_parts().1).unwrap();
                next.activate();
                (next, retirement)
            });
            middle.stop();
            std::thread::sleep(std::time::Duration::from_millis(50));
            let mut client = std::os::unix::net::UnixStream::connect(&path).unwrap();
            client
                .set_read_timeout(Some(std::time::Duration::from_secs(20)))
                .unwrap();
            client.write_all(SLOW_GET).unwrap();
            listener.set_nonblocking(false).unwrap();
            let (left, _) = listener.accept().unwrap();
            left.set_nonblocking(true).unwrap();
            assert!(old_retirement.transfer(left).is_none());
            old_retirement.cancel();
            std::fs::remove_file(&path).unwrap();
            assert_not_dropped(
                &format!("unix {has_successor}"),
                next.as_ref().map(|(next, _)| next.activation_gate()),
                |gate| gate.raced_unix_connections().next().is_some(),
                &mut client,
            );
        }
    }

    /// A stop (SIGTERM) arriving while a candidate generation is prepared (holding handoff
    /// receivers, e.g. during an admin-API validate or pre-publish step) but not yet activated
    /// must not hand the retiring listener's last connections to the unactivated candidate,
    /// whose workers will exit without reading that queue.
    #[test]
    fn a_stop_while_a_candidate_is_prepared_but_unactivated_drops_no_connection() {
        use std::io::{Read, Write};

        // 1. TCP
        {
            let (_tokio_runtime, core) = websocket_test_core();
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let local = listener.local_addr().unwrap();
            let parent = CancellationToken::new();
            let mut old = WorkerGroup::new(&parent);
            let retirement = old.register_acceptor(&listener).unwrap();
            old.activate();
            let source = old.tcp_handoff_source().unwrap().prepare(local).unwrap();
            let mut candidate = WorkerGroup::new(&parent);
            let _cand_ret = candidate.register_acceptor(&source.listeners[0]).unwrap();
            candidate.follow_acceptors(source.predecessor).unwrap();
            // Intentionally NOT activating `candidate` — simulates SIGTERM before publish.
            let mut client = connect(local);
            build_core_runtime().unwrap().block_on(async {
                let shutdown = CoreShutdown::from_parent(CancellationToken::new());
                let stop = shutdown.clone();
                let mut accepting = std::pin::pin!(accept_drain_loop(
                    0,
                    TcpListener::from_std(listener).unwrap(),
                    shutdown.token(),
                    false,
                    core.clone(),
                    retirement,
                    None,
                    None,
                    move |stream, peer| {
                        let binding = ListenerBinding::default();
                        let core = core.pin_connection();
                        handle_tcp_conn_bridged(stream, peer, local, core, stop.clone(), binding)
                    },
                ));
                std::future::poll_fn(|cx| {
                    assert!(accepting.as_mut().poll(cx).is_pending());
                    std::task::Poll::Ready(())
                })
                .await;
                client.write_all(SLOW_GET).unwrap();
                monoio::time::sleep(std::time::Duration::from_millis(20)).await;
                shutdown.0.cancel_local();
                let stopped =
                    monoio::time::timeout(std::time::Duration::from_secs(10), accepting).await;
                assert!(stopped.is_ok(), "tcp old loop did not finish");
            });
            drop(candidate);
            drop(old);
            let mut wire = Vec::new();
            client.read_to_end(&mut wire).unwrap();
            assert!(
                is_last_slow_answer(&wire, false),
                "tcp connection dropped to unactivated candidate: {wire:?}"
            );
        }

        // 2. Unix domain socket
        {
            let (_tokio_runtime, core) = websocket_test_core();
            let path = std::env::temp_dir().join(format!(
                "hj-uds-unactivated-cand-{}.sock",
                std::process::id()
            ));
            let _ = std::fs::remove_file(&path);
            let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
            listener.set_nonblocking(true).unwrap();
            let parent = CancellationToken::new();
            let group = || WorkerGroup::for_uds_epoch(&parent, Arc::new(()), path.clone());
            let mut old = group();
            let mut retirement = old
                .register_uds_acceptor(Arc::new(listener.try_clone().unwrap()), None)
                .unwrap();
            old.activate();
            let source = old.uds_handoff_source().unwrap();
            let (cand_listener, predecessor, _) = source.prepare(&path).unwrap().into_parts();
            let mut candidate = group();
            let _cand_ret = candidate
                .register_uds_acceptor(Arc::new(cand_listener), None)
                .unwrap();
            candidate.follow_uds_acceptor(predecessor).unwrap();
            // Intentionally NOT activating `candidate`.
            let mut client = std::os::unix::net::UnixStream::connect(&path).unwrap();
            client
                .set_read_timeout(Some(std::time::Duration::from_secs(10)))
                .unwrap();
            build_core_runtime().unwrap().block_on(async {
                let shutdown = CoreShutdown::from_parent(CancellationToken::new());
                let mut accepting = std::pin::pin!(accept_drain_loop_unix(
                    monoio::net::UnixListener::from_std(listener.try_clone().unwrap()).unwrap(),
                    shutdown.clone(),
                    core.clone(),
                    &mut retirement,
                    std::iter::empty(),
                ));
                std::future::poll_fn(|cx| {
                    assert!(accepting.as_mut().poll(cx).is_pending());
                    std::task::Poll::Ready(())
                })
                .await;
                monoio::time::sleep(std::time::Duration::from_millis(20)).await;
                client.write_all(SLOW_GET).unwrap();
                shutdown.0.cancel_local();
                let stopped =
                    monoio::time::timeout(std::time::Duration::from_secs(10), accepting).await;
                assert!(stopped.is_ok(), "uds old loop did not finish");
            });
            drop(candidate);
            drop(old);
            let mut wire = Vec::new();
            client.read_to_end(&mut wire).unwrap();
            let _ = std::fs::remove_file(&path);
            assert!(
                is_last_slow_answer(&wire, false),
                "uds connection dropped to unactivated candidate: {wire:?}"
            );
        }
    }

    #[test]
    fn an_endless_h1_stream_holds_the_drain_only_for_the_idle_grace() {
        use std::io::{Read, Write};

        let (_tokio_runtime, core) = websocket_test_core();
        let (group, address) = spawn_test_http_group(core);
        let mut stream = connect(address);
        stream
            .write_all(b"GET /endless HTTP/1.1\r\nHost: x\r\n\r\n")
            .unwrap();
        let _head = read_h1_head(&mut stream);
        let mut chunk = [0u8; 14];
        stream.read_exact(&mut chunk).unwrap();
        let drained = timed_drain(group);
        assert!(
            drained + std::time::Duration::from_millis(50) >= SHUTDOWN_IDLE_GRACE,
            "{drained:?}"
        );
        assert!(
            drained < SHUTDOWN_IDLE_GRACE + GRACE_SLACK,
            "an endless stream held the drain for {drained:?}"
        );
    }

    /// #1501: a worker that stops at the end of its drain must close what it still serves.
    /// Its runtime does not run suspended tasks again, so the client of a slow download
    /// waited on a socket nobody owned.
    #[test]
    fn connections_left_at_the_end_of_the_drain_are_closed() {
        use std::io::{Read, Write};

        let (_tokio_runtime, core) = websocket_test_core();
        let active = core.holder.load().metrics.active_conns.clone();
        let (group, address) = spawn_test_http_group(core.clone());
        let clients: Vec<_> = ["/flood", "/never"]
            .into_iter()
            .flat_map(|path| {
                let h1 = format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n").into_bytes();
                [(path, "h1", h1), (path, "h2c", h2c_get(path))]
            })
            .map(|(path, protocol, request)| {
                let mut stream = connect(address);
                stream.write_all(&request).unwrap();
                (path, protocol, stream)
            })
            .collect();
        wait_for_connections(&core, clients.len() as u64);
        std::thread::sleep(std::time::Duration::from_millis(200));
        let drained = timed_drain(group);
        let mut open = Vec::new();
        for (path, protocol, mut stream) in clients {
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(1)))
                .unwrap();
            let mut sink = vec![0u8; 1 << 20];
            loop {
                match stream.read(&mut sink) {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(error) if error.kind() == io::ErrorKind::ConnectionReset => break,
                    Err(error) => {
                        open.push((path, protocol, error.kind()));
                        break;
                    }
                }
            }
        }
        let left = active.load(std::sync::atomic::Ordering::Relaxed);
        assert!(
            open.is_empty() && left == 0,
            "{open:?}, {left} counted, {drained:?}"
        );
    }

    /// Minimal h2c client frames: preface, SETTINGS and one GET for `path` on stream 1.
    fn h2c_get(path: &str) -> Vec<u8> {
        let mut wire = H2_PREFACE.to_vec();
        hj_h2::frame::write_settings(&mut wire, &[]);
        let mut encoder = hj_h2::hpack::Encoder::new();
        let mut block = Vec::new();
        for (name, value) in [
            (":method", "GET"),
            (":path", path),
            (":scheme", "http"),
            (":authority", "x"),
        ] {
            encoder.encode_header(&mut block, name, value);
        }
        hj_h2::frame::write_frame(
            &mut wire,
            hj_h2::frame::kind::HEADERS,
            hj_h2::frame::flags::END_HEADERS | hj_h2::frame::flags::END_STREAM,
            1,
            &block,
        );
        wire
    }

    /// Server frames (kind, flags, stream, payload) parsed from `raw`.
    fn h2_frames(raw: &[u8]) -> Vec<(u8, u8, u32, Vec<u8>)> {
        let mut frames = Vec::new();
        let mut at = 0;
        while let Some(header) = raw.get(at..at + hj_h2::frame::FrameHeader::LEN) {
            let header = hj_h2::frame::FrameHeader::parse(header).unwrap();
            let start = at + hj_h2::frame::FrameHeader::LEN;
            let Some(payload) = raw.get(start..start + header.length as usize) else {
                break;
            };
            frames.push((
                header.kind,
                header.flags,
                header.stream_id,
                payload.to_vec(),
            ));
            at = start + header.length as usize;
        }
        frames
    }

    #[test]
    fn an_endless_h2c_stream_is_reset_after_the_idle_grace() {
        use std::io::{Read, Write};

        let (_tokio_runtime, core) = websocket_test_core();
        let (group, address) = spawn_test_http_group(core);
        let mut stream = connect(address);
        stream.write_all(&h2c_get("/endless")).unwrap();
        // The first event's DATA arrives before shutdown is signalled.
        let mut raw = Vec::new();
        let mut buf = [0u8; 4096];
        while !raw.windows(9).any(|w| w == b"data: 1\n\n") {
            let n = stream.read(&mut buf).unwrap();
            assert!(n > 0, "connection closed before the first event");
            raw.extend_from_slice(&buf[..n]);
        }
        let mut reader = stream.try_clone().unwrap();
        let rest = std::thread::spawn(move || {
            let mut rest = Vec::new();
            let _ = reader.read_to_end(&mut rest);
            rest
        });
        let drained = timed_drain(group);
        assert!(
            drained + std::time::Duration::from_millis(50) >= SHUTDOWN_IDLE_GRACE,
            "{drained:?}"
        );
        assert!(
            drained < SHUTDOWN_IDLE_GRACE + GRACE_SLACK,
            "an endless h2 stream held the drain for {drained:?}"
        );
        raw.extend_from_slice(&rest.join().unwrap());
        let frames = h2_frames(&raw);
        assert!(
            frames
                .iter()
                .any(|(kind, ..)| *kind == hj_h2::frame::kind::GOAWAY),
            "{frames:?}"
        );
        let reset = frames
            .iter()
            .find(|(kind, _, sid, _)| *kind == hj_h2::frame::kind::RST_STREAM && *sid == 1)
            .expect("the idle stream is reset");
        assert_eq!(
            u32::from_be_bytes(reset.3[..4].try_into().unwrap()),
            hj_h2::frame::error_code::CANCEL
        );
        assert!(
            !frames
                .iter()
                .any(|(kind, flags, sid, _)| *kind == hj_h2::frame::kind::DATA
                    && *sid == 1
                    && flags & hj_h2::frame::flags::END_STREAM != 0),
            "a truncated stream must not end cleanly: {frames:?}"
        );
    }

    #[test]
    fn next_stream_chunk_abandons_only_an_idle_body_after_shutdown() {
        let mut runtime = build_core_runtime().unwrap();
        runtime.block_on(async {
            let shutdown = CancellationToken::new();
            let (tx, mut rx) = tokio::sync::mpsc::channel::<u8>(4);
            let mut stopping = false;
            tx.try_send(1).unwrap();
            assert_eq!(
                next_stream_chunk(&mut rx, &shutdown, &mut stopping).await,
                Ok(Some(1))
            );
            shutdown.cancel();
            tx.try_send(2).unwrap();
            // A chunk already waiting is delivered after the signal.
            assert_eq!(
                next_stream_chunk(&mut rx, &shutdown, &mut stopping).await,
                Ok(Some(2))
            );
            let started = std::time::Instant::now();
            assert_eq!(
                next_stream_chunk(&mut rx, &shutdown, &mut stopping).await,
                Err(())
            );
            assert!(
                started.elapsed() + std::time::Duration::from_millis(50) >= SHUTDOWN_IDLE_GRACE
            );
            assert!(stopping);
            drop(tx);
            assert_eq!(
                next_stream_chunk(&mut rx, &shutdown, &mut stopping).await,
                Ok(None)
            );
        });
    }

    // ---- (#1035) request-body progress deadline ----

    const BODY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);

    fn body_deadline_core(ceiling: std::time::Duration) -> (tokio::runtime::Runtime, CoreHandler) {
        websocket_test_core_serve(
            |config| config.tuning.conn_timeout = BODY_TIMEOUT,
            |serve| serve.request_body_ceiling = ceiling,
        )
    }

    /// POSTs `chunks` x `chunk` body bytes to `/upload-len`, one chunk every `gap`, and
    /// returns the reply with how long after the head the handler returned.
    fn paced_h1_upload(
        ceiling: std::time::Duration,
        chunk: usize,
        chunks: usize,
        gap: std::time::Duration,
        chunked: bool,
    ) -> (String, std::time::Duration) {
        use std::io::{Read, Write};

        let (_tokio_runtime, core) = body_deadline_core(ceiling);
        let (address, finished) = serve_h1_once(core, CancellationToken::new());
        let mut stream = connect(address);
        let framing = if chunked {
            "Transfer-Encoding: chunked".to_owned()
        } else {
            format!("Content-Length: {}", chunk * chunks)
        };
        let head = format!(
            "POST /upload-len HTTP/1.1\r\nHost: x\r\nConnection: close\r\n{framing}\r\n\r\n"
        );
        stream.write_all(head.as_bytes()).unwrap();
        let sent_head = std::time::Instant::now();
        let block = vec![b'x'; chunk];
        for index in 0..chunks {
            let mut wire = Vec::new();
            if chunked {
                wire.extend_from_slice(format!("{chunk:x}\r\n").as_bytes());
            }
            wire.extend_from_slice(&block);
            if chunked {
                wire.extend_from_slice(b"\r\n");
                if index + 1 == chunks {
                    wire.extend_from_slice(b"0\r\n\r\n");
                }
            }
            if stream.write_all(&wire).is_err() {
                break;
            }
            if index + 1 < chunks {
                std::thread::sleep(gap);
            }
        }
        let mut reply = Vec::new();
        let _ = stream.read_to_end(&mut reply);
        let returned = finished
            .recv_timeout(std::time::Duration::from_secs(20))
            .expect("the connection handler returns");
        (String::from_utf8(reply).unwrap(), returned - sent_head)
    }

    #[test]
    fn h1_steady_upload_outlasting_the_timeout_is_answered() {
        for chunked in [false, true] {
            // 16 KiB every 400 ms for 2.4 s: past twice the 1 s connTimeout.
            let (reply, took) = paced_h1_upload(
                hj_core::body_deadline::BODY_DEADLINE_CEILING,
                16 * 1024,
                7,
                std::time::Duration::from_millis(400),
                chunked,
            );
            assert!(
                reply.starts_with("HTTP/1.1 200 OK\r\n"),
                "chunked={chunked}: {reply:?}"
            );
            assert!(
                reply.ends_with("\r\n\r\n114688"),
                "chunked={chunked}: {reply:?}"
            );
            assert!(took > 2 * BODY_TIMEOUT, "chunked={chunked}: {took:?}");
        }
    }

    #[test]
    fn h1_trickled_upload_is_closed_at_the_timeout() {
        let (reply, took) = paced_h1_upload(
            hj_core::body_deadline::BODY_DEADLINE_CEILING,
            1,
            100,
            std::time::Duration::from_millis(100),
            false,
        );
        assert_eq!(reply, "", "a stalled body is closed without a response");
        assert!(
            took >= BODY_TIMEOUT - std::time::Duration::from_millis(50)
                && took < BODY_TIMEOUT + std::time::Duration::from_millis(700),
            "{took:?}"
        );
    }

    #[test]
    fn h1_steady_upload_is_closed_at_the_ceiling() {
        let ceiling = std::time::Duration::from_millis(1500);
        let (reply, took) = paced_h1_upload(
            ceiling,
            16 * 1024,
            10,
            std::time::Duration::from_millis(300),
            false,
        );
        assert_eq!(reply, "", "the ceiling closes without a response");
        assert!(
            took >= ceiling - std::time::Duration::from_millis(50)
                && took < ceiling + std::time::Duration::from_millis(700),
            "{took:?}"
        );
    }

    // ---- (#1036) lingering close ----

    fn small_body_core() -> (tokio::runtime::Runtime, CoreHandler) {
        websocket_test_core_config(|config| config.tuning.max_req_body_size = 1024 * 1024)
    }

    /// Streams a 10 MiB body against the 1 MiB cap without reading, then reads the reply.
    fn upload_then_read(address: SocketAddr, chunked: bool) -> String {
        use std::io::{Read, Write};

        const BODY: usize = 10 * 1024 * 1024;
        let mut stream = connect(address);
        stream
            .set_write_timeout(Some(std::time::Duration::from_secs(20)))
            .unwrap();
        let head = if chunked {
            "POST /body HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n".to_owned()
        } else {
            format!("POST /body HTTP/1.1\r\nHost: x\r\nContent-Length: {BODY}\r\n\r\n")
        };
        stream.write_all(head.as_bytes()).unwrap();
        let block = vec![b'x'; 64 * 1024];
        for _ in 0..BODY / block.len() {
            if chunked {
                stream.write_all(b"10000\r\n").unwrap();
            }
            stream
                .write_all(&block)
                .expect("the server must keep reading the refused body");
            if chunked {
                stream.write_all(b"\r\n").unwrap();
            }
        }
        if chunked {
            stream.write_all(b"0\r\n\r\n").unwrap();
        }
        let mut reply = Vec::new();
        stream
            .read_to_end(&mut reply)
            .expect("the refusal must arrive intact and end in EOF, not a reset");
        String::from_utf8(reply).unwrap()
    }

    #[test]
    fn refused_body_returns_its_budget_before_the_linger() {
        let budget = Arc::new(hj_core::budget::BodyBufferBudget::new(8 * 1024 * 1024));
        let mut lease = Some(hj_core::budget::BodyBufferLease::new(budget.clone()));
        assert!(lease.as_mut().unwrap().reserve(2 * 1024 * 1024));
        let mut acc = vec![b'x'; 2 * 1024 * 1024];
        assert_eq!(budget.in_flight(), 2 * 1024 * 1024);
        release_refused_body(&mut lease, &mut acc);
        assert_eq!(budget.in_flight(), 0, "the reservation is returned at once");
        assert!(
            lease.is_none() && acc.capacity() == 0,
            "the buffer is freed"
        );
    }

    #[test]
    fn early_h1_refusal_lingers_until_the_client_has_sent_its_body() {
        for chunked in [false, true] {
            let (_tokio_runtime, core) = small_body_core();
            let (address, finished) = serve_h1_once(core, CancellationToken::new());
            let reply = upload_then_read(address, chunked);
            assert_eq!(
                reply,
                "HTTP/1.1 413 Payload Too Large\r\nconnection: close\r\ncontent-length: 0\r\n\r\n",
                "chunked={chunked}"
            );
            finished
                .recv_timeout(std::time::Duration::from_secs(5))
                .expect("the lingering close ends at the client's EOF");
        }
    }

    #[test]
    fn lingering_close_yields_to_the_shutdown_grace() {
        use std::io::{Read, Write};

        let (_tokio_runtime, core) = small_body_core();
        let shutdown = CancellationToken::new();
        let (address, finished) = serve_h1_once(core, shutdown.clone());
        let mut stream = connect(address);
        // Over the cap; the client then neither sends the body nor closes.
        stream
            .write_all(b"POST /body HTTP/1.1\r\nHost: x\r\nContent-Length: 2097152\r\n\r\n")
            .unwrap();
        let head = read_h1_head(&mut stream);
        assert!(head.starts_with(b"HTTP/1.1 413 "));
        let mut eof = [0u8; 1];
        assert_eq!(stream.read(&mut eof).unwrap(), 0, "the server half-closes");
        let signalled = std::time::Instant::now();
        shutdown.cancel();
        let returned = finished
            .recv_timeout(std::time::Duration::from_secs(10))
            .unwrap();
        let waited = returned - signalled;
        assert!(waited < LINGER_TIME, "{waited:?}");
        assert!(waited < SHUTDOWN_IDLE_GRACE + GRACE_SLACK, "{waited:?}");
    }

    // ---- plaintext mTLS gate at the request head ----

    /// Both H1 head serializers write into one exactly sized allocation.
    #[test]
    fn h1_response_heads_are_allocated_once() {
        let mut headers = http::HeaderMap::new();
        for i in 0..40 {
            headers.append(
                http::HeaderName::from_bytes(format!("x-forum-header-{i}").as_bytes()).unwrap(),
                http::HeaderValue::from_static("value-padding-value-padding-value-padding"),
            );
        }
        let needed = h1_head_capacity(&headers);
        for (status, body_len, is_head, keep_alive) in [
            (http::StatusCode::OK, 12_345_678_901usize, false, true),
            (http::StatusCode::NOT_FOUND, 0, true, false),
            (http::StatusCode::from_u16(599).unwrap(), 1, false, false),
        ] {
            let head = serialize_h1_response_head(status, &headers, body_len, is_head, keep_alive);
            assert_eq!(head.capacity(), needed, "{status}: the head regrew");
        }
        for framing in [
            H1ResponseFraming::ContentLength(u64::MAX),
            H1ResponseFraming::Chunked,
            H1ResponseFraming::None,
        ] {
            let head = serialize_h1_head_framed(http::StatusCode::OK, &headers, framing, false);
            assert_eq!(head.capacity(), needed, "framed head regrew");
        }
    }

    /// The h2c head-time refusal sends a bodiless 301, so the shared gate must build (and
    /// access-log) it without the HTML body the H1 path writes.
    #[test]
    fn bodiless_plaintext_redirect_carries_no_body() {
        let (_tokio_runtime, core) = mtls_gated_core();
        let state = core.holder.load_full();
        let peer: std::net::IpAddr = "198.51.100.7".parse().unwrap();
        let probe = |bodiless| {
            let mut req = http::Request::builder()
                .method("POST")
                .uri("/upload")
                .header(http::header::HOST, "gated.test")
                .body(hj_core::empty_incoming())
                .unwrap();
            crate::pipeline::plaintext_mtls_redirect(
                &state,
                &core.listener_name,
                peer,
                Proto::Http2,
                &mut req,
                bodiless,
            )
            .expect("a gated vhost redirects a non-exempt plaintext peer")
        };
        let h1 = probe(false);
        assert_eq!(h1.status(), http::StatusCode::MOVED_PERMANENTLY);
        assert!(h1.body().content_length().is_some_and(|len| len > 0));
        let h2c = probe(true);
        assert_eq!(h2c.status(), http::StatusCode::MOVED_PERMANENTLY);
        assert_eq!(h2c.body().content_length(), Some(0));
        assert_eq!(h2c.headers()[http::header::CONTENT_LENGTH], "0");
        assert!(h2c.headers().get(http::header::CONTENT_TYPE).is_none());
        assert_eq!(
            h2c.headers()[http::header::LOCATION],
            h1.headers()[http::header::LOCATION]
        );
    }

    /// `gated.test` requires a client certificate on the secure listener; `open.test`
    /// does not. Both are mapped on the plaintext `test` listener.
    fn mtls_gated_core() -> (tokio::runtime::Runtime, CoreHandler) {
        use hj_core::config::{Listener, ListenerTls, VHostConfig, VHostDecl, VhostMap};

        websocket_test_core_config(|config| {
            let root = config.server_root.clone();
            for name in ["gated", "open"] {
                config.vhosts.insert(
                    name.into(),
                    VHostDecl {
                        name: name.into(),
                        vh_root: root.clone(),
                        config_file: std::path::PathBuf::new(),
                        allow_symbol_link: Some(true),
                        restrained: false,
                        enable_script: true,
                        config: Some(Arc::new(VHostConfig {
                            doc_root: root.clone(),
                            ..VHostConfig::default()
                        })),
                    },
                );
                config.vhost_order.push(name.into());
            }
            let map = |vhost: &str| VhostMap {
                vhost: vhost.into(),
                domains: vec![format!("{vhost}.test")],
            };
            config.listeners = vec![
                Listener {
                    name: "test".into(),
                    address: "127.0.0.1:0".into(),
                    secure: false,
                    vhost_map: vec![map("gated"), map("open")],
                    tls: None,
                    uds_path: None,
                    proxy_protocol: false,
                    proxy_protocol_peers: vec![],
                },
                Listener {
                    name: "mtls".into(),
                    address: "127.0.0.1:0".into(),
                    secure: true,
                    vhost_map: vec![map("gated")],
                    tls: Some(ListenerTls {
                        key_file: std::path::PathBuf::new(),
                        cert_file: std::path::PathBuf::new(),
                        cert_chain: false,
                        ca_cert_file: None,
                        client_verify: 2,
                        verify_depth: 1,
                        enable_stapling: false,
                        crl_file: None,
                    }),
                    uds_path: None,
                    proxy_protocol: false,
                    proxy_protocol_peers: vec![],
                },
            ];
        })
    }

    const DIRECT_PEER: ([u8; 4], u16) = ([198, 51, 100, 20], 40000);

    /// [`serve_h1_once`] with the connection attributed to `peer` (the test socket
    /// itself is loopback, which the gate exempts).
    fn serve_h1_once_from(
        core: CoreHandler,
        peer: Option<SocketAddr>,
    ) -> (SocketAddr, std::sync::mpsc::Receiver<std::time::Instant>) {
        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let local = std_listener.local_addr().unwrap();
        std_listener.set_nonblocking(true).unwrap();
        let (done, finished) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut runtime = build_core_runtime().unwrap();
            runtime.block_on(async move {
                let listener = TcpListener::from_std(std_listener).unwrap();
                let (stream, real_peer) = listener.accept().await.unwrap();
                handle_h1_bridged(
                    stream,
                    Vec::new(),
                    BridgeCtx::plain(peer.unwrap_or(real_peer), local, Proto::Http1),
                    core,
                    CancellationToken::new(),
                    None,
                )
                .await;
                let _ = done.send(std::time::Instant::now());
            });
        });
        (local, finished)
    }

    fn upload_head(host: &str, chunked: bool) -> String {
        let framing = if chunked {
            "Transfer-Encoding: chunked".to_owned()
        } else {
            "Content-Length: 1048576".to_owned()
        };
        format!(
            "POST /upload-len?x=1 HTTP/1.1\r\nHost: {host}\r\nExpect: 100-continue\r\n{framing}\r\n\r\n"
        )
    }

    fn without_date(wire: &[u8]) -> String {
        String::from_utf8_lossy(wire)
            .split("\r\n")
            .filter(|line| !line.to_ascii_lowercase().starts_with("date:"))
            .collect::<Vec<_>>()
            .join("\r\n")
    }

    #[test]
    fn gated_plaintext_upload_is_redirected_before_100_continue_or_its_body() {
        use std::io::{Read, Write};

        for chunked in [false, true] {
            let (tokio_runtime, core) = mtls_gated_core();
            let state = core.holder.load_full();
            assert!(state.mtls_required_vhosts.contains("gated"));
            let (address, finished) = serve_h1_once_from(core, Some(SocketAddr::from(DIRECT_PEER)));
            let mut stream = connect(address);
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(3)))
                .unwrap();
            // The head only: a client honoring Expect waits for 100 before its body.
            stream
                .write_all(upload_head("gated.test", chunked).as_bytes())
                .unwrap();
            let mut wire = Vec::new();
            stream
                .read_to_end(&mut wire)
                .expect("the redirect arrives without waiting for a body");
            let text = String::from_utf8_lossy(&wire).to_ascii_lowercase();
            assert!(
                text.starts_with("http/1.1 301 moved permanently\r\n"),
                "chunked={chunked}: no 100 Continue precedes the redirect: {text:?}"
            );
            assert!(
                text.contains("\r\nlocation: https://gated.test/upload-len?x=1\r\n"),
                "{text:?}"
            );
            assert!(text.contains("\r\nconnection: close\r\n"), "{text:?}");
            drop(stream);
            finished
                .recv_timeout(std::time::Duration::from_secs(5))
                .expect("the connection closes after the redirect");

            // Byte-identical to the full pipeline's own gate response, framed for close.
            let mut req = http::Request::new(hj_core::empty_incoming());
            *req.method_mut() = http::Method::POST;
            *req.uri_mut() = "/upload-len?x=1".parse().unwrap();
            req.headers_mut().insert(
                http::header::HOST,
                http::HeaderValue::from_static("gated.test"),
            );
            let expected = tokio_runtime.block_on(async {
                let response = crate::pipeline::handle(
                    state.clone(),
                    "test",
                    SocketAddr::from(DIRECT_PEER).ip(),
                    address,
                    DIRECT_PEER.1,
                    false,
                    false,
                    false,
                    None,
                    Proto::Http1,
                    None,
                    req,
                )
                .await;
                let response = bridge::fast_response(hj_core::stamp_date(response), false).await;
                let bridge::BridgeBody::Full(body) = response.body else {
                    panic!("the redirect is a full body");
                };
                let mut expected = serialize_h1_response_head(
                    response.status,
                    &response.headers,
                    body.len(),
                    false,
                    false,
                );
                expected.extend_from_slice(&body);
                expected
            });
            assert_eq!(without_date(&wire), without_date(&expected));
        }
    }

    #[test]
    fn exempt_or_ungated_plaintext_uploads_still_get_100_continue_and_dispatch() {
        use std::io::{Read, Write};

        for (host, peer) in [
            ("gated.test", None),
            ("open.test", Some(SocketAddr::from(DIRECT_PEER))),
        ] {
            let (_tokio_runtime, core) = mtls_gated_core();
            let (address, _finished) = serve_h1_once_from(core, peer);
            let mut stream = connect(address);
            stream
                .write_all(
                    format!(
                        "POST /upload-len HTTP/1.1\r\nHost: {host}\r\nExpect: 100-continue\r\n\
                         Connection: close\r\nContent-Length: 5\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .unwrap();
            let interim = read_h1_head(&mut stream);
            assert_eq!(interim, b"HTTP/1.1 100 Continue\r\n\r\n", "{host}");
            stream.write_all(b"hello").unwrap();
            let mut reply = Vec::new();
            stream.read_to_end(&mut reply).unwrap();
            let reply = String::from_utf8(reply).unwrap();
            assert!(reply.starts_with("HTTP/1.1 200 OK\r\n"), "{host}: {reply}");
            assert!(reply.ends_with("\r\n\r\n5"), "{host}: {reply}");
        }
    }

    /// An h2c connection served by [`serve_h2_bridged`], attributed to `peer`.
    fn serve_h2c_once_from(core: CoreHandler, peer: Option<SocketAddr>) -> SocketAddr {
        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let local = std_listener.local_addr().unwrap();
        std_listener.set_nonblocking(true).unwrap();
        std::thread::spawn(move || {
            let mut runtime = build_core_runtime().unwrap();
            runtime.block_on(async move {
                let listener = TcpListener::from_std(std_listener).unwrap();
                let (stream, real_peer) = listener.accept().await.unwrap();
                serve_h2_bridged(
                    stream,
                    Vec::new(),
                    BridgeCtx::plain(peer.unwrap_or(real_peer), local, Proto::Http2),
                    core,
                    CancellationToken::new().into(),
                    None,
                )
                .await;
            });
        });
        local
    }

    /// A whole `200` text reply on the LSAPI wire.
    fn php_reply(text: &[u8]) -> Vec<u8> {
        fn packet(kind: hj_lsapi::PacketType, body: &[u8]) -> Vec<u8> {
            let mut out = vec![b'L', b'S', kind as u8, hj_lsapi::proto::HOST_LSAPI_ENDIAN];
            out.extend_from_slice(&((8 + body.len()) as u32).to_le_bytes());
            out.extend_from_slice(body);
            out
        }

        let line = b"Content-Type: text/plain\0";
        let mut header = Vec::new();
        header.extend_from_slice(&1i32.to_le_bytes());
        header.extend_from_slice(&200i32.to_le_bytes());
        header.extend_from_slice(&(line.len() as u16).to_le_bytes());
        header.extend_from_slice(line);
        let mut reply = packet(hj_lsapi::PacketType::RespHeader, &header);
        reply.extend(packet(hj_lsapi::PacketType::RespStream, text));
        reply.extend(packet(hj_lsapi::PacketType::RespEnd, b""));
        reply
    }

    /// A serving core with the whole pipeline behind it, whose PHP listens on `socket`.
    async fn php_core(
        config: Arc<hj_core::config::ServerConfig>,
        socket: &std::path::Path,
    ) -> CoreHandler {
        let mut template = hj_lsapi::SupervisorConfig::from_php_config(
            &hj_core::config::PhpConfig::default(),
            socket,
            "",
            "",
        );
        template.children = 32;
        let wait = std::time::Duration::from_secs(5);
        let lsapi = hj_lsapi::LsapiRegistry::new_external(template, wait, None, 1 << 20);
        // As at serve startup: without the pool the first requests go to dispatch.
        lsapi.start_default().await.unwrap();
        let state = ServerState::new(
            config,
            Some(lsapi),
            None,
            None,
            Arc::new(hj_compress::PageDictRegistry::empty()),
            1,
            crate::state::XfCapsuleConfig::disabled(),
            None,
            false,
            None,
            false,
            crate::state::RewriteTuning::default(),
        )
        .unwrap();
        let holder = Arc::new(arc_swap::ArcSwap::from(state));
        let listener_name: Arc<str> = "http".into();
        CoreHandler {
            bridge: build_pipeline_bridge(
                holder.clone(),
                listener_name.clone(),
                bridge::BridgeAdmission::dynamic(|| 64),
            ),
            holder: ServingView::new(holder),
            listener_name,
        }
    }

    /// Answers with the `n` of `/run.php?n=<n>`, once `open` requests are here at a time.
    async fn held_php(
        listener: tokio::net::UnixListener,
        open: usize,
        ran: Arc<std::sync::Mutex<Vec<usize>>>,
    ) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let all_here = Arc::new(tokio::sync::Barrier::new(open));
        while let Ok((mut stream, _)) = listener.accept().await {
            let (all_here, ran) = (all_here.clone(), ran.clone());
            tokio::spawn(async move {
                let mut head = [0u8; 8];
                while stream.read_exact(&mut head).await.is_ok() {
                    let size = u32::from_le_bytes(head[4..8].try_into().unwrap()) as usize;
                    let mut body = vec![0; size - 8];
                    stream.read_exact(&mut body).await.unwrap();
                    if head[2] != hj_lsapi::PacketType::BeginRequest as u8 {
                        continue;
                    }
                    let uri = b"/run.php?n=";
                    let at = body.windows(uri.len()).position(|w| w == uri).unwrap();
                    let n: String = body[at + uri.len()..]
                        .iter()
                        .take_while(|b| b.is_ascii_digit())
                        .map(|&b| char::from(b))
                        .collect();
                    ran.lock().unwrap().push(n.parse().unwrap());
                    all_here.wait().await;
                    stream.write_all(&php_reply(n.as_bytes())).await.unwrap();
                }
            });
        }
    }

    /// PHP answers nobody until it has every request, so all the streams of the one
    /// connection run their script from the serving core at the same time.
    #[test]
    fn a_busy_h2_connection_runs_every_script_once_from_the_core() {
        if ran_in_child(
            "uring::tests::chunked_tests::a_busy_h2_connection_runs_every_script_once_from_the_core",
        ) {
            return;
        }
        use http_body_util::BodyExt;
        use hyper_util::rt::{TokioExecutor, TokioIo};
        use std::time::Duration;

        const STREAMS: usize = 12;
        let root = std::env::temp_dir().join(format!("hj-e2e-busy-h2-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("run.php"), b"<?php").unwrap();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let ran = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (bridged, server_root) = runtime.block_on(async {
            let socket = root.join("php.sock");
            let listener = tokio::net::UnixListener::bind(&socket).unwrap();
            let peer = tokio::spawn(held_php(listener, STREAMS, ran.clone()));
            let config = crate::pipeline::e2e::build_state(root.clone())
                .server
                .clone();
            let server_root = config.server_root.clone();
            let core = php_core(config, &socket).await;
            let causes = core.holder.load_full().metrics.fast_bridge.clone();
            let socket = tokio::net::TcpStream::connect(serve_h2c_once_from(core, None))
                .await
                .unwrap();
            let (client, conn) =
                hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(socket))
                    .await
                    .unwrap();
            tokio::spawn(conn);
            let mut requests = tokio::task::JoinSet::new();
            for n in 0..STREAMS {
                let mut client = client.clone();
                requests.spawn(async move {
                    let request = http::Request::builder()
                        .uri(format!("http://canon.test/run.php?n={n}"))
                        .body(http_body_util::Empty::<bytes::Bytes>::new())
                        .unwrap();
                    let reply = client.send_request(request).await.unwrap();
                    assert_eq!(reply.status(), 200);
                    let body = reply.into_body().collect().await.unwrap().to_bytes();
                    assert_eq!(body, n.to_string());
                });
            }
            tokio::time::timeout(Duration::from_secs(10), async {
                while let Some(done) = requests.join_next().await {
                    done.unwrap();
                }
            })
            .await
            .expect("every request reaches PHP");
            peer.abort();
            let bridged = causes
                .snapshot()
                .filter(|(why, n)| *why == "script" && *n > 0)
                .count();
            (bridged, server_root)
        });
        assert_eq!(bridged, 0, "a script left the serving core");
        let mut ran = std::mem::take(&mut *ran.lock().unwrap());
        ran.sort_unstable();
        assert_eq!(ran, (0..STREAMS).collect::<Vec<_>>());
        drop(runtime);
        std::fs::remove_dir_all(root).unwrap();
        crate::pipeline::e2e::remove_root(server_root);
    }

    /// Answers with the content length and coding PHP was told, then the body it was sent.
    async fn echo_php(listener: tokio::net::UnixListener) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut head = [0u8; 8];
                while stream.read_exact(&mut head).await.is_ok() {
                    let size = u32::from_le_bytes(head[4..8].try_into().unwrap()) as usize;
                    let mut begin = vec![0; size - 8];
                    stream.read_exact(&mut begin).await.unwrap();
                    if head[2] != hj_lsapi::PacketType::BeginRequest as u8 {
                        continue;
                    }
                    let len = i32::from_le_bytes(begin[4..8].try_into().unwrap());
                    let mut body = vec![0; len as usize];
                    stream.read_exact(&mut body).await.unwrap();
                    let coded = begin.windows(4).any(|w| w == b"gzip");
                    let mut text = format!("{len} coded={coded} ").into_bytes();
                    text.extend(body);
                    stream.write_all(&php_reply(&text)).await.unwrap();
                }
            });
        }
    }

    /// PHP gets a gzip upload decoded. One that decodes past the body limit is refused like
    /// any other request, and one that does not decode reaches PHP as it was sent; both leave
    /// the connection open.
    #[test]
    fn h1_gzip_uploads_are_decoded_refused_or_forwarded_on_one_connection() {
        use std::io::{Read, Write};

        const LIMIT: usize = 64 * 1024;
        let gzip = |input: &[u8]| {
            hj_compress::encode_bytes(hj_compress::Encoding::Gzip, input, &Default::default())
                .unwrap()
        };
        let root = std::env::temp_dir().join(format!("hj-e2e-h1-coded-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("run.php"), b"<?php").unwrap();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let core = runtime.block_on(async {
            let socket = root.join("php.sock");
            let listener = tokio::net::UnixListener::bind(&socket).unwrap();
            tokio::spawn(echo_php(listener));
            let mut config = hj_core::config::ServerConfig::clone(
                &crate::pipeline::e2e::build_state(root.clone()).server,
            );
            config.tuning.max_req_body_size = LIMIT as u64;
            php_core(Arc::new(config), &socket).await
        });
        let state = core.holder.load_full();
        let budget = state.body_budget.clone();
        let server_root = state.server.server_root.clone();
        drop(state);
        let (address, _) = serve_h1_once(core, CancellationToken::new());
        let mut stream = connect(address);
        let mut post = |body: &[u8]| {
            let head = format!(
                "POST /run.php HTTP/1.1\r\nHost: canon.test\r\nContent-Encoding: gzip\r\n\
                 Content-Type: text/plain\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            stream.write_all(&[head.as_bytes(), body].concat()).unwrap();
            let head = String::from_utf8(read_h1_head(&mut stream)).unwrap();
            let head = head.to_ascii_lowercase();
            let len = head
                .lines()
                .find_map(|line| line.strip_prefix("content-length: "))
                .expect("a framed reply")
                .parse()
                .unwrap();
            let mut body = vec![0; len];
            stream.read_exact(&mut body).unwrap();
            assert!(head.contains("\r\ndate: "), "{head}");
            assert!(!head.contains("connection: close"), "{head}");
            (head[..12].to_owned(), body)
        };

        let (status, body) = post(&gzip(b"hello=world"));
        assert_eq!(status, "http/1.1 200");
        assert_eq!(body, b"11 coded=false hello=world");

        let (status, body) = post(&gzip(&vec![b'x'; LIMIT + 1]));
        assert_eq!(status, "http/1.1 413");
        assert!(!body.starts_with(b"65537"), "PHP must not run");

        let mut broken = gzip(b"hello=world");
        let footer = broken.len() - 8;
        broken[footer] ^= 1;
        let (status, body) = post(&broken);
        assert_eq!(status, "http/1.1 200");
        let expected = [format!("{} coded=true ", broken.len()).as_bytes(), &broken].concat();
        assert_eq!(body, expected);

        drop(stream);
        let started = std::time::Instant::now();
        while budget.in_flight() != 0 {
            assert!(
                started.elapsed() < std::time::Duration::from_secs(5),
                "an upload kept its budget"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        drop(runtime);
        std::fs::remove_dir_all(root).unwrap();
        crate::pipeline::e2e::remove_root(server_root);
    }

    #[test]
    fn h2_grpc_dispatch_tracks_rewrite_only_and_reloaded_routes() {
        use bytes::Bytes;
        use http_body_util::BodyExt;
        use hyper_util::rt::{TokioExecutor, TokioIo};
        use std::time::Duration;

        type Client = hyper::client::conn::http2::SendRequest<hj_core::StreamBody>;
        async fn connect(core: CoreHandler) -> Client {
            let socket = tokio::net::TcpStream::connect(serve_h2c_once_from(core, None))
                .await
                .unwrap();
            let (client, conn) =
                hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(socket))
                    .await
                    .unwrap();
            tokio::spawn(async move {
                let _ = conn.await;
            });
            client
        }
        fn post(path: &str, ty: &str) -> (hj_core::channel::Sender, hj_core::Request) {
            let (send, body) = hj_core::channel::Channel::new(4);
            let request = http::Request::builder()
                .method("POST")
                .version(http::Version::HTTP_2)
                .uri(format!("http://a.test{path}"))
                .header("content-type", ty)
                .header("te", "trailers")
                .body(body.boxed())
                .unwrap();
            (send, request)
        }
        async fn exchange(client: &mut Client, path: &str) {
            let (mut send, request) = post(path, "application/grpc+proto");
            let message = Bytes::from_static(b"\0\0\0\0\x02{}");
            send.send_data(message.clone()).await.unwrap();
            let response =
                tokio::time::timeout(Duration::from_secs(3), client.send_request(request))
                    .await
                    .expect("head before upload EOF")
                    .unwrap();
            assert_eq!(response.status(), 200, "{path}");
            let mut body = response.into_body();
            let echoed = tokio::time::timeout(Duration::from_secs(3), body.frame())
                .await
                .expect("response DATA before upload EOF")
                .unwrap()
                .unwrap();
            assert_eq!(echoed.into_data().unwrap(), message);
            drop(send);
            assert_eq!(
                body.collect().await.unwrap().trailers().unwrap()["grpc-status"],
                "0"
            );
        }

        let (runtime, core, root, live) = reloadable_test_core(100);
        let exercise = async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let echo = tokio::spawn(async move {
                while let Ok((socket, _)) = listener.accept().await {
                    tokio::spawn(async move {
                        let service = hyper::service::service_fn(
                            |request: hyper::Request<hyper::body::Incoming>| async move {
                                let body = request.into_body().with_trailers(async {
                                    let mut h = http::HeaderMap::new();
                                    h.insert("grpc-status", "0".parse().unwrap());
                                    Some(Ok(h))
                                });
                                Ok::<_, std::convert::Infallible>(
                                    http::Response::builder()
                                        .header("content-type", "application/grpc+proto")
                                        .body(body)
                                        .unwrap(),
                                )
                            },
                        );
                        let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                            .serve_connection(TokioIo::new(socket), service)
                            .await;
                    });
                }
            });
            let mut old = connect(core.clone()).await;
            // Force connection setup before the first application reload. Ordinary
            // POSTs still wait for END_STREAM.
            let (mut send, request) = post("/a.txt", "text/plain");
            send.send_data(Bytes::from_static(b"ordinary"))
                .await
                .unwrap();
            let mut response = Box::pin(old.send_request(request));
            assert!(
                tokio::time::timeout(Duration::from_millis(80), &mut response)
                    .await
                    .is_err()
            );
            drop(send);
            let _ = response.await.unwrap().into_body().collect().await.unwrap();

            let doc = root.join("vhosts/a");
            std::fs::write(
                doc.join(".htaccess"),
                format!(
                    "RewriteEngine On\n\
            RewriteRule ^rpc$ h2://{addr}/echo [P,L]\n\
            RewriteRule ^legacy$ http://{addr}/ [P,L]\n"
                ),
            )
            .unwrap();
            let mut config = (*live.load().server).clone();
            // Declare the local test address as a plain TCP processor.
            // Only the rewrite supplies the HTTP/2 scheme.
            crate::pipeline::e2e::register_upstream(&mut config, addr);
            Arc::make_mut(
                config
                    .vhosts
                    .get_mut("a.test")
                    .unwrap()
                    .config
                    .as_mut()
                    .unwrap(),
            )
            .allow_override = 1;
            let rewrite = ServerState::reload(&live.load_full(), Arc::new(config.clone())).unwrap();
            assert!(rewrite.proxy_targets.values().all(|target| !target.http2));
            live.store(rewrite);
            exchange(&mut old, "/rpc").await;
            let mut rewrite_only = connect(core.clone()).await;
            exchange(&mut rewrite_only, "/rpc").await;
            for (path, status) in [("/legacy", 502), ("/a.txt", 415)] {
                let (_open, request) = post(path, "application/grpc");
                let response = tokio::time::timeout(
                    Duration::from_secs(3),
                    rewrite_only.send_request(request),
                )
                .await
                .unwrap()
                .unwrap();
                assert_eq!(response.status().as_u16(), status);
            }

            let file = root.join("route.toml");
            std::fs::write(
                &file,
                format!(
                    r#"
[[listeners]]
name = "Default"
address = "127.0.0.1:0"
[[vhosts]]
name = "a.test"
root = "{}"
[[vhosts.routes]]
path = "/named/"
proxy = "h2://{addr}"
"#,
                    doc.display()
                ),
            )
            .unwrap();
            let mut parsed = hj_config::load_toml(&file).unwrap();
            config.ext_processors = parsed.ext_processors;
            config.vhosts.get_mut("a.test").unwrap().config =
                parsed.vhosts.remove("a.test").unwrap().config;
            let named = ServerState::reload(&live.load_full(), Arc::new(config)).unwrap();
            live.store(named);
            exchange(&mut old, "/named/echo").await;
            exchange(&mut connect(core).await, "/named/echo").await;
            echo.abort();
            let _ = echo.await;
        };
        runtime
            .block_on(async { tokio::time::timeout(Duration::from_secs(20), exercise).await })
            .expect("bounded local RPC test");
        drop(live);
        drop(runtime);
        std::fs::remove_dir_all(root).unwrap();
    }

    /// Request HEADERS (without END_STREAM) for a 5-byte POST to `host`/upload-len.
    fn h2c_upload_head(
        encoder: &mut hj_h2::hpack::Encoder,
        wire: &mut Vec<u8>,
        sid: u32,
        host: &str,
    ) {
        let mut block = Vec::new();
        for (name, value) in [
            (":method", "POST"),
            (":path", "/upload-len"),
            (":scheme", "http"),
            (":authority", host),
            ("expect", "100-continue"),
            ("content-length", "5"),
        ] {
            encoder.encode_header(&mut block, name, value);
        }
        hj_h2::frame::write_frame(
            wire,
            hj_h2::frame::kind::HEADERS,
            hj_h2::frame::flags::END_HEADERS,
            sid,
            &block,
        );
    }

    /// Reads server frames until a PING ACK, returning every `sid` frame as (kind, flags,
    /// decoded header fields, payload). Decodes every HEADERS block to keep `decoder` in sync.
    fn h2c_frames_until_ping_ack(
        stream: &mut std::net::TcpStream,
        decoder: &mut hj_h2::hpack::Decoder,
        sid: u32,
    ) -> Vec<(u8, u8, Vec<(String, String)>, Vec<u8>)> {
        use std::io::Read;

        let mut frames = Vec::new();
        loop {
            let mut head = [0u8; hj_h2::frame::FrameHeader::LEN];
            stream.read_exact(&mut head).unwrap();
            let header = hj_h2::frame::FrameHeader::parse(&head).unwrap();
            let mut payload = vec![0u8; header.length as usize];
            stream.read_exact(&mut payload).unwrap();
            let mut fields = Vec::new();
            if header.kind == hj_h2::frame::kind::HEADERS {
                decoder
                    .decode(&payload, |n, v| fields.push((n.to_owned(), v.to_owned())))
                    .unwrap();
            }
            assert_ne!(header.kind, hj_h2::frame::kind::GOAWAY, "{frames:?}");
            if header.kind == hj_h2::frame::kind::PING
                && header.flags & hj_h2::frame::flags::ACK != 0
            {
                return frames;
            }
            if header.stream_id == sid {
                frames.push((header.kind, header.flags, fields, payload));
            }
        }
    }

    fn h2c_client(address: SocketAddr) -> std::net::TcpStream {
        use std::io::Write;

        let mut stream = connect(address);
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(3)))
            .unwrap();
        let mut wire = H2_PREFACE.to_vec();
        hj_h2::frame::write_settings(&mut wire, &[]);
        stream.write_all(&wire).unwrap();
        stream
    }

    #[test]
    fn gated_h2c_upload_is_redirected_from_its_head_before_any_data() {
        use std::io::Write;

        let (_tokio_runtime, core) = mtls_gated_core();
        let address = serve_h2c_once_from(core, Some(SocketAddr::from(DIRECT_PEER)));
        let mut stream = h2c_client(address);
        let mut encoder = hj_h2::hpack::Encoder::new();
        let mut decoder = hj_h2::hpack::Decoder::new(4096, 1 << 20);
        let mut wire = Vec::new();
        h2c_upload_head(&mut encoder, &mut wire, 1, "gated.test");
        hj_h2::frame::write_frame(&mut wire, hj_h2::frame::kind::PING, 0, 0, &[1; 8]);
        stream.write_all(&wire).unwrap();
        let frames = h2c_frames_until_ping_ack(&mut stream, &mut decoder, 1);
        let kinds: Vec<u8> = frames.iter().map(|f| f.0).collect();
        assert_eq!(
            kinds,
            [hj_h2::frame::kind::HEADERS, hj_h2::frame::kind::RST_STREAM],
            "one final HEADERS (no 100 Continue, no DATA), then the reset: {frames:?}"
        );
        let (_, flags, fields, _) = &frames[0];
        assert_ne!(flags & hj_h2::frame::flags::END_STREAM, 0);
        let field = |name: &str| {
            fields
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, v)| v.as_str())
        };
        assert_eq!(field(":status"), Some("301"));
        assert_eq!(field("location"), Some("https://gated.test/upload-len"));
        assert_eq!(field("content-length"), Some("0"));
        assert_eq!(field("cache-control"), Some("private, no-store"));
        assert_eq!(field("content-type"), None, "the redirect is bodiless");
        assert_eq!(
            u32::from_be_bytes(frames[1].3[..4].try_into().unwrap()),
            hj_h2::frame::error_code::NO_ERROR
        );

        // The withheld body is ignored and the connection still serves an ungated upload.
        let mut wire = Vec::new();
        hj_h2::frame::write_frame(
            &mut wire,
            hj_h2::frame::kind::DATA,
            hj_h2::frame::flags::END_STREAM,
            1,
            b"hello",
        );
        h2c_upload_head(&mut encoder, &mut wire, 3, "open.test");
        hj_h2::frame::write_frame(
            &mut wire,
            hj_h2::frame::kind::DATA,
            hj_h2::frame::flags::END_STREAM,
            3,
            b"hello",
        );
        stream.write_all(&wire).unwrap();
        let mut body = Vec::new();
        let mut status = None;
        while body != b"5" {
            let mut wire = Vec::new();
            hj_h2::frame::write_frame(&mut wire, hj_h2::frame::kind::PING, 0, 0, &[2; 8]);
            stream.write_all(&wire).unwrap();
            for (kind, _, fields, payload) in
                h2c_frames_until_ping_ack(&mut stream, &mut decoder, 3)
            {
                if let Some((_, v)) = fields.iter().find(|(n, _)| n == ":status")
                    && v != "100"
                {
                    status = Some(v.clone());
                }
                if kind == hj_h2::frame::kind::DATA {
                    body.extend_from_slice(&payload);
                }
            }
        }
        assert_eq!(status.as_deref(), Some("200"));
    }

    #[test]
    fn exempt_or_ungated_h2c_uploads_still_get_100_continue_and_dispatch() {
        use std::io::Write;

        for (host, peer) in [
            ("gated.test", None),
            ("open.test", Some(SocketAddr::from(DIRECT_PEER))),
        ] {
            let (_tokio_runtime, core) = mtls_gated_core();
            let address = serve_h2c_once_from(core, peer);
            let mut stream = h2c_client(address);
            let mut encoder = hj_h2::hpack::Encoder::new();
            let mut decoder = hj_h2::hpack::Decoder::new(4096, 1 << 20);
            let mut wire = Vec::new();
            h2c_upload_head(&mut encoder, &mut wire, 1, host);
            hj_h2::frame::write_frame(&mut wire, hj_h2::frame::kind::PING, 0, 0, &[1; 8]);
            stream.write_all(&wire).unwrap();
            let frames = h2c_frames_until_ping_ack(&mut stream, &mut decoder, 1);
            assert_eq!(frames.len(), 1, "{host}: {frames:?}");
            assert_eq!(
                frames[0]
                    .2
                    .iter()
                    .find(|(n, _)| n == ":status")
                    .map(|f| f.1.as_str()),
                Some("100"),
                "{host}"
            );
            let mut wire = Vec::new();
            hj_h2::frame::write_frame(
                &mut wire,
                hj_h2::frame::kind::DATA,
                hj_h2::frame::flags::END_STREAM,
                1,
                b"hello",
            );
            stream.write_all(&wire).unwrap();
            let mut body = Vec::new();
            let mut status = None;
            while body != b"5" {
                let mut wire = Vec::new();
                hj_h2::frame::write_frame(&mut wire, hj_h2::frame::kind::PING, 0, 0, &[2; 8]);
                stream.write_all(&wire).unwrap();
                for (kind, _, fields, payload) in
                    h2c_frames_until_ping_ack(&mut stream, &mut decoder, 1)
                {
                    if let Some((_, v)) = fields.iter().find(|(n, _)| n == ":status") {
                        status = Some(v.clone());
                    }
                    if kind == hj_h2::frame::kind::DATA {
                        body.extend_from_slice(&payload);
                    }
                }
            }
            assert_eq!(status.as_deref(), Some("200"), "{host}");
        }
    }
}

#[cfg(test)]
mod uds_tests {
    use super::*;

    /// Full stack over a REAL unix socket: spawn_uring_uds against a temp
    /// docroot, then dial it with a std client over H1 and h2c prior
    /// knowledge. The access log must render the fabricated peer as `unix:`.
    #[test]
    fn uds_listener_serves_h1_and_h2c_with_unix_peer() {
        uds_listener_lifecycle(false, true);
    }

    #[test]
    fn inherited_uds_listener_retirement_preserves_manager_path() {
        uds_listener_lifecycle(true, true);
    }

    #[test]
    fn prepared_uds_rollback_never_serves_and_removes_owned_path() {
        uds_listener_lifecycle(false, false);
    }

    #[test]
    fn prepared_inherited_uds_rollback_preserves_manager_path() {
        uds_listener_lifecycle(true, false);
    }

    fn uds_listener_lifecycle(inherit: bool, activate: bool) {
        use std::io::{Read, Write};
        use std::sync::atomic::{AtomicU64, Ordering};

        let dir = std::env::temp_dir().join(format!(
            "hj-uds-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let doc_root = dir.join("html");
        std::fs::create_dir_all(&doc_root).unwrap();
        std::fs::write(doc_root.join("index.html"), b"<html>uds ok</html>").unwrap();
        let sock_path = dir.join("http.sock");
        let inherited =
            inherit.then(|| std::os::unix::net::UnixListener::bind(&sock_path).unwrap());

        // Minimal real ServerState (mirror of the e2e/smoke constructions).
        let mut by_suffix = std::collections::BTreeMap::new();
        by_suffix.insert("html".to_string(), "text/html".to_string());
        let server = hj_core::config::ServerConfig {
            server_root: dir.clone(),
            server_name: "uds-test".into(),
            user: "nobody".into(),
            group: "nobody".into(),
            index_files: vec!["index.html".into()],
            tuning: Default::default(),
            quic_enable: false,
            use_ip_in_proxy_header: 0,
            expires: Default::default(),
            cache: Default::default(),
            security: Default::default(),
            suexec: Default::default(),
            ext_processors: vec![],
            php_config: None,
            listeners: vec![hj_core::config::Listener {
                name: "uds-test".into(),
                address: "127.0.0.1:0".into(),
                secure: false,
                vhost_map: vec![hj_core::config::VhostMap {
                    vhost: "testvh".into(),
                    domains: vec!["*".into()],
                }],
                uds_path: None,
                proxy_protocol: false,
                proxy_protocol_peers: vec![],
                tls: None,
            }],
            vhosts: {
                let mut m = std::collections::BTreeMap::new();
                m.insert(
                    "testvh".to_string(),
                    hj_core::config::VHostDecl {
                        name: "testvh".into(),
                        vh_root: doc_root.clone(),
                        config_file: std::path::PathBuf::new(),
                        allow_symbol_link: Some(true),
                        restrained: false,
                        enable_script: true,
                        config: Some(Arc::new(hj_core::config::VHostConfig {
                            doc_root: doc_root.clone(),
                            index_files: vec!["index.html".into()],
                            ..Default::default()
                        })),
                    },
                );
                m
            },
            vhost_order: vec!["testvh".into()],
            mime: hj_core::config::MimeMap {
                by_suffix,
                default_type: None,
            },
            health_path: None,
            access_log_json: None,
        };
        // The logger + bridge spawn on the CURRENT tokio runtime; keep the
        // runtime alive for the whole test (client I/O below is sync).
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let workers = rt.block_on(async {
            let state = crate::state::ServerState::new(
                Arc::new(server),
                None,
                None,
                None,
                Arc::new(hj_compress::PageDictRegistry::empty()),
                1,
                crate::state::XfCapsuleConfig::disabled(),
                None,
                false,
                None,
                false,
                crate::state::RewriteTuning::default(),
            )
            .expect("test state builds");
            let holder = Arc::new(arc_swap::ArcSwap::from(state));
            let admission = pipeline_admission(holder.clone());
            spawn_uring_uds(
                holder.clone(),
                Arc::from("uds-test"),
                sock_path.clone(),
                inherited.map(UdsListenerInput::Inherited),
                admission,
            )
            .expect("UDS listener spawns")
        });

        // Wait for the socket file, then serve an H1 request.
        for _ in 0..100 {
            if sock_path.exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let mut client = std::os::unix::net::UnixStream::connect(&sock_path).unwrap();
        client
            .write_all(b"GET /index.html HTTP/1.1\r\nHost: uds.test\r\nConnection: close\r\n\r\n")
            .unwrap();
        client
            .set_read_timeout(Some(std::time::Duration::from_millis(100)))
            .unwrap();
        let mut probe = [0u8; 1];
        let error = client
            .read(&mut probe)
            .expect_err("prepared listener must not respond");
        assert!(matches!(
            error.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ));
        if !activate {
            drop(workers);
            match client.read(&mut probe) {
                Ok(0) => {}
                Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {}
                other => panic!("rolled-back listener retained queued connection: {other:?}"),
            }
            assert_eq!(sock_path.exists(), inherit);
            drop(client);
            crate::pipeline::e2e::remove_root(&dir);
            return;
        }
        workers.activate();
        let mut buf = String::new();
        let _ = client.set_read_timeout(Some(std::time::Duration::from_secs(5)));
        let _ = client.read_to_string(&mut buf);
        assert!(buf.starts_with("HTTP/1.1 200 OK"), "got {buf:.80}");
        assert!(buf.contains("uds ok"), "body served over UDS: {buf:.120}");

        let h1 = |raw: &[u8]| {
            let mut client = std::os::unix::net::UnixStream::connect(&sock_path).unwrap();
            client.write_all(raw).unwrap();
            let _ = client.set_read_timeout(Some(std::time::Duration::from_secs(5)));
            let mut buf = String::new();
            let _ = client.read_to_string(&mut buf);
            buf
        };
        let bare_lf = h1(b"GET /index.html HTTP/1.1\nHost: uds.test\nConnection: close\n\n");
        assert!(
            bare_lf.starts_with("HTTP/1.1 400"),
            "bare LF: {bare_lf:.80}"
        );
        let connect = h1(b"CONNECT uds.test:443 HTTP/1.1\r\nHost: uds.test:443\r\n\r\n");
        assert!(
            connect.starts_with("HTTP/1.1 405"),
            "CONNECT: {connect:.80}"
        );
        let hostless = h1(b"GET /index.html HTTP/1.1\r\nConnection: close\r\n\r\n");
        assert!(
            hostless.starts_with("HTTP/1.1 400"),
            "no Host: {hostless:.80}"
        );
        let absolute = h1(
            b"GET http://uds.test/index.html HTTP/1.1\r\nHost: other.test\r\nConnection: close\r\n\r\n",
        );
        assert!(
            absolute.starts_with("HTTP/1.1 200 OK"),
            "absolute-form: {absolute:.80}"
        );

        // h2c prior knowledge must reach the same pipeline (a SETTINGS-only
        // preface gets an h2 SETTINGS reply, not an H1 error).
        let mut client = std::os::unix::net::UnixStream::connect(&sock_path).unwrap();
        client
            .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
            .unwrap();
        let mut buf = [0u8; 9];
        let _ = client.set_read_timeout(Some(std::time::Duration::from_secs(5)));
        // The h2 server replies with a SETTINGS frame: len/type/flags = 0/4/0.
        match client.read_exact(&mut buf) {
            Ok(_) => {}
            Err(e) => panic!("h2c prior knowledge over UDS got no SETTINGS reply: {e}"),
        }
        let _ = AtomicU64::new(0).load(Ordering::Relaxed);

        drop(client);
        drop(workers);
        assert!(std::os::unix::net::UnixStream::connect(&sock_path).is_err());
        assert_eq!(
            sock_path.exists(),
            inherit,
            "only self-owned paths are removed"
        );
        std::fs::remove_dir_all(&dir).ok();
    }
}

#[test]
fn a_shorter_slice_keeps_policy_and_nice() {
    let read = || {
        // SAFETY: as in `set_thread_slice`: plain integers, the calling thread, the real size.
        unsafe {
            let mut attr: libc::sched_attr = std::mem::zeroed();
            let size = std::mem::size_of::<libc::sched_attr>() as libc::c_uint;
            assert_eq!(
                libc::syscall(libc::SYS_sched_getattr, 0, &raw mut attr, size, 0),
                0
            );
            attr
        }
    };
    // A thread of its own: the setting stays with the thread.
    std::thread::spawn(move || {
        // SAFETY: `setpriority` on the calling thread; a higher nice value needs no privilege.
        assert_eq!(unsafe { libc::setpriority(libc::PRIO_PROCESS, 0, 3) }, 0);
        let before = read();
        set_thread_slice(ServingSlice::Fixed(std::time::Duration::from_micros(500))).unwrap();
        let after = read();
        assert_eq!(after.sched_policy, before.sched_policy);
        assert_eq!((before.sched_nice, after.sched_nice), (3, 3));
        // Kernels before 6.12 accept the call and have no per-thread slice to report.
        assert!(matches!(after.sched_runtime, 500_000 | 0));
    })
    .join()
    .unwrap();
}

#[test]
fn the_default_slice_is_just_below_the_kernels() {
    let slice = || {
        // SAFETY: as in `set_thread_slice`: plain integers, the calling thread, the real size.
        unsafe {
            let mut attr: libc::sched_attr = std::mem::zeroed();
            let size = std::mem::size_of::<libc::sched_attr>() as libc::c_uint;
            assert_eq!(
                libc::syscall(libc::SYS_sched_getattr, 0, &raw mut attr, size, 0),
                0
            );
            attr.sched_runtime
        }
    };
    std::thread::spawn(move || {
        let kernel = slice();
        assert_eq!(set_thread_slice(ServingSlice::Kernel).unwrap(), None);
        assert_eq!(slice(), kernel);
        let set = set_thread_slice(ServingSlice::BelowKernel).unwrap();
        // Kernels before 6.12 report no slice, and the thread is left alone.
        assert_eq!(set.is_some(), kernel != 0);
        assert_eq!(slice(), kernel / 8 * 7);
    })
    .join()
    .unwrap();
}

/// A pipeline worker waits out no PHP worker's slice, yields to a serving thread, and does not
/// pass its slice on to a blocking thread.
#[test]
fn a_pipeline_workers_slice_is_between_the_serving_threads_and_phps() {
    assert_eq!(pipeline_slice(2_800_000), 2_625_000);

    let slice = || thread_slice_attr().unwrap().unwrap().sched_runtime;
    let kernel = slice();
    let (runtime, _logs) = crate::pipeline_runtime(1).unwrap();
    let (worker, blocking) = runtime.block_on(async {
        // The first task can run before the worker has parked.
        tokio::spawn(async {}).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        tokio::spawn(async move {
            let worker = slice();
            (worker, tokio::task::spawn_blocking(slice).await.unwrap())
        })
        .await
        .unwrap()
    });
    assert_eq!(worker, kernel / 16 * 15);
    assert_eq!(blocking, kernel);
}

/// #1486: a blocking thread started from a pinned serving thread stayed on that thread's
/// CPU, with its short slice.
#[test]
fn a_blocking_thread_does_not_inherit_the_serving_threads_placement() {
    let placement = || {
        (
            rustix::thread::sched_getaffinity(None).unwrap(),
            thread_slice_attr().unwrap().unwrap().sched_runtime,
        )
    };
    let (runtime, _logs) = crate::pipeline_runtime(1).unwrap();
    let handle = runtime.handle().clone();
    let default = placement();
    let serving = std::thread::spawn(move || {
        let mut one = rustix::thread::CpuSet::new();
        one.set(allowed_cpus()[0]);
        rustix::thread::sched_setaffinity(None, &one).unwrap();
        set_thread_slice(ServingSlice::Fixed(std::time::Duration::from_micros(500))).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        handle.spawn_blocking(move || tx.send((std::thread::current().id(), placement())));
        assert_eq!(placement().0, one);
        rx.recv().unwrap()
    });
    let (thread, placed) = serving.join().unwrap();
    assert_ne!(thread, std::thread::current().id());
    assert_eq!(placed, default);
}

#[test]
fn serving_slice_setting() {
    let us = |us| ServingSlice::Fixed(std::time::Duration::from_micros(us));
    for (value, expected) in [
        (None, ServingSlice::BelowKernel),
        (Some(""), ServingSlice::BelowKernel),
        (Some("2.5ms"), ServingSlice::BelowKernel),
        (Some("0"), ServingSlice::Kernel),
        (Some(" 2500 "), us(2500)),
    ] {
        assert_eq!(ServingSlice::parse(value), expected, "{value:?}");
    }
}

#[test]
fn loopback_skips_cpu_steering() {
    assert!(should_skip_steering_for_addr(
        "127.0.0.1:18443".parse().unwrap()
    ));
    assert!(should_skip_steering_for_addr(
        "[::1]:18443".parse().unwrap()
    ));
    assert!(!should_skip_steering_for_addr(
        "0.0.0.0:443".parse().unwrap()
    ));
    assert!(!should_skip_steering_for_addr("[::]:443".parse().unwrap()));
    assert!(!should_skip_steering_for_addr(
        "10.10.0.3:443".parse().unwrap()
    ));
}

#[test]
fn core_shutdown_propagates_parent_cancel_and_recycles_dropped_waiters() {
    let mut rt = build_core_runtime().unwrap();
    rt.block_on(async {
        let parent = CancellationToken::new();
        let local = CoreShutdown::from_parent(parent.clone());
        assert!(!local.is_cancelled());
        assert!(!local.token().is_cancelled());

        // Drop a waiter before cancellation so its slot recycles cleanly.
        {
            let mut dropped = std::pin::pin!(local.cancelled());
            let polled = std::future::poll_fn(|cx| {
                assert!(dropped.as_mut().poll(cx).is_pending());
                // Poll a second time with the same waker (fast path).
                assert!(dropped.as_mut().poll(cx).is_pending());
                std::task::Poll::Ready(())
            });
            polled.await;
        }

        let w1 = monoio::spawn({
            let l = local.clone();
            async move { l.cancelled().await }
        });
        let w2 = monoio::spawn({
            let tok = local.token();
            async move { tok.cancelled().await }
        });
        monoio::time::sleep(std::time::Duration::from_millis(5)).await;
        parent.cancel();
        w1.await;
        w2.await;
        assert!(local.is_cancelled());
        assert!(local.token().is_cancelled());

        // Pre-cancelled parent resolves immediately.
        let precancelled = CoreShutdown::from_parent(parent);
        assert!(precancelled.is_cancelled());
        precancelled.cancelled().await;
    });
}
