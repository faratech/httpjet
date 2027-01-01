use super::*;

#[test]
fn bulk_framing_headroom_preserves_small_batches_and_is_reserved_once() {
    let mut out = OutQueue {
        data_remaining: 64 * 1024,
        reserve_headroom_on_bulk: true,
        ..OutQueue::default()
    };
    out.reserve_bulk_headroom(1024);
    out.body(Bytes::from_static(&[0; 1024]));
    assert_eq!(out.remaining_data_for(1024), 63 * 1024);
    assert_eq!(out.remaining_data_for(16 * 1024), 62 * 1024);
    out.reserve_bulk_headroom(16 * 1024);
    assert_eq!(out.remaining_data(), 62 * 1024);
    out.reserve_bulk_headroom(16 * 1024);
    assert_eq!(out.remaining_data(), 62 * 1024);
}

use hj_core::{Body, ResponseCompletion, ResponseEnd};
use std::sync::{Arc, Mutex};

type Events = Arc<Mutex<Vec<ResponseEnd>>>;

/// Flushes with the production writer.
async fn flush<W: tokio::io::AsyncWrite + Unpin>(
    w: &mut W,
    q: &mut OutQueue,
) -> std::io::Result<()> {
    monoio_flush(&mut transport::Transport(w), q).await
}

#[test]
fn a_stream_keeps_only_a_matching_shared_content_length() {
    use http_body_util::BodyExt;
    for declared in ["4", "5"] {
        let mut headers = http::HeaderMap::new();
        headers.insert(http::header::CONTENT_LENGTH, declared.parse().unwrap());
        let body = http_body_util::Full::new(Bytes::from_static(b"body"))
            .map_err(|never| match never {})
            .boxed();
        let mut response = Response::new(Body::Stream(body));
        response
            .extensions_mut()
            .insert(hj_core::SharedHeaders(Arc::new(headers)));
        let mut out = OutQueue::default();
        send::begin_response(
            1,
            false,
            response,
            &mut Encoder::new(),
            &mut out,
            &mut FxHashMap::default(),
            &mut SendSchedule::default(),
            &mut FxHashMap::default(),
            &mut 65535,
            &PeerSettings::default(),
            &mut Vec::new(),
        );
        let mut length = None;
        Decoder::new(4096, 65536)
            .decode(&out.inline[FrameHeader::LEN..], |name, value| {
                if name == "content-length" {
                    length = Some(value.to_owned());
                }
            })
            .unwrap();
        assert_eq!(length.as_deref(), (declared == "4").then_some("4"));
    }
}

#[test]
fn suppressed_early_hints_keep_final_link_headers() {
    let mut response = Response::new(Body::Empty);
    let link = "</critical.css>; rel=preload; as=style";
    response
        .headers_mut()
        .insert(http::header::LINK, http::HeaderValue::from_static(link));
    response
        .extensions_mut()
        .insert(hj_core::SuppressH2EarlyHints);
    let mut out = OutQueue::default();
    send::begin_response(
        1,
        false,
        response,
        &mut Encoder::new(),
        &mut out,
        &mut FxHashMap::default(),
        &mut SendSchedule::default(),
        &mut FxHashMap::default(),
        &mut 65535,
        &PeerSettings::default(),
        &mut Vec::new(),
    );
    let frame = FrameHeader::parse(&out.inline).unwrap();
    assert_eq!(frame.kind, frame::kind::HEADERS);
    assert_eq!(
        frame.flags & frame::flags::END_STREAM,
        frame::flags::END_STREAM
    );
    assert_eq!(out.inline.len(), FrameHeader::LEN + frame.length as usize);
    let mut fields = Vec::new();
    Decoder::new(4096, 65536)
        .decode(&out.inline[FrameHeader::LEN..], |name, value| {
            fields.push((name.to_owned(), value.to_owned()));
        })
        .unwrap();
    assert!(fields.contains(&(":status".to_owned(), "200".to_owned())));
    assert!(fields.contains(&("link".to_owned(), link.to_owned())));
}

#[test]
fn borrowed_h2_sender_matches_ordinary_settings_hints_and_window_pressure() {
    let mut headers = http::HeaderMap::new();
    headers.insert(
        http::header::CONTENT_LENGTH,
        http::HeaderValue::from_static("2"),
    );
    headers.insert(
        http::header::LINK,
        http::HeaderValue::from_static("<https://static.test>; rel=preconnect"),
    );
    let headers = Arc::new(headers);
    let mut ordinary_encoder = Encoder::new();
    let mut borrowed_encoder = Encoder::new();
    let mut decoder = Decoder::new(4096, 65536);
    for (sid, table_limit, credit) in [(1, 4096, 65535), (3, 0, 0), (5, 4096, 65535)] {
        ordinary_encoder.set_peer_max_size(table_limit);
        borrowed_encoder.set_peer_max_size(table_limit);
        let mut ordinary = Response::new(Body::Full(Bytes::from_static(b"ok")));
        ordinary
            .extensions_mut()
            .insert(hj_core::SharedHeaders(headers.clone()));
        let mut ordinary_out = OutQueue::default();
        let mut borrowed_out = OutQueue::default();
        let mut ordinary_streams = FxHashMap::default();
        let mut borrowed_streams = FxHashMap::default();
        let (mut a_window, mut b_window) = (credit, credit);
        send::begin_response(
            sid,
            false,
            ordinary,
            &mut ordinary_encoder,
            &mut ordinary_out,
            &mut ordinary_streams,
            &mut SendSchedule::default(),
            &mut FxHashMap::default(),
            &mut a_window,
            &PeerSettings::default(),
            &mut Vec::new(),
        );
        send::begin_ready_response(
            sid,
            false,
            ReadyResponse::SharedFull(
                SharedFullResponse {
                    headers: headers.clone(),
                    body: Bytes::from_static(b"ok"),
                    date_override: None,
                },
                None,
            ),
            &mut borrowed_encoder,
            &mut borrowed_out,
            &mut borrowed_streams,
            &mut SendSchedule::default(),
            &mut FxHashMap::default(),
            &mut b_window,
            &PeerSettings::default(),
            &mut Vec::new(),
        );
        assert_eq!(ordinary_out.inline, borrowed_out.inline);
        assert_eq!(a_window, b_window);
        assert_eq!(ordinary_streams.len(), borrowed_streams.len());
        if credit == 0 {
            assert_eq!(&borrowed_streams[&sid].pending[..], b"ok");
            cancel_outstream(&mut borrowed_streams, sid);
            cancel_outstream(&mut ordinary_streams, sid);
            assert!(
                borrowed_streams.is_empty() && ordinary_streams.is_empty(),
                "RST drops either queued full body"
            );
        } else {
            assert!(borrowed_streams.is_empty());
        }
        let mut wire = borrowed_out.inline.as_slice();
        let mut statuses = Vec::new();
        let mut data = Vec::new();
        while !wire.is_empty() {
            let header = FrameHeader::parse(wire).unwrap();
            assert_eq!(header.stream_id, sid);
            let end = FrameHeader::LEN + header.length as usize;
            match header.kind {
                frame::kind::HEADERS => decoder
                    .decode(&wire[FrameHeader::LEN..end], |name, value| {
                        if name == ":status" {
                            statuses.push(value.to_owned());
                        }
                    })
                    .unwrap(),
                frame::kind::DATA => data.extend_from_slice(&wire[FrameHeader::LEN..end]),
                _ => panic!("unexpected frame"),
            }
            wire = &wire[end..];
        }
        assert_eq!(statuses, ["103", "200"]);
        assert_eq!(
            data,
            if credit == 0 {
                b"".as_slice()
            } else {
                b"ok".as_slice()
            }
        );
    }
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[test]
fn canonical_link_replays_and_preconnect_keeps_its_interim_block() {
    let mut encoder = Encoder::new();
    let mut decoder = Decoder::new(4096, 65536);
    let canonical = "</style.css>; rel=\"canonical\"";
    let preconnect = "<https://static.example>; rel=preconnect";
    let mut stream_id = 1;
    for with_hint in [false, true] {
        let mut headers = http::HeaderMap::new();
        headers.append(
            http::header::LINK,
            http::HeaderValue::from_static(canonical),
        );
        if with_hint {
            headers.append(
                http::header::LINK,
                http::HeaderValue::from_static(preconnect),
            );
        }
        let shared = Arc::new(headers);
        for _ in 0..3 {
            let mut response = http::Response::new(Body::Empty);
            response
                .extensions_mut()
                .insert(hj_core::SharedHeaders(shared.clone()));
            let mut out = OutQueue::default();
            let mut window = 65535;
            send::begin_response(
                stream_id,
                false,
                response,
                &mut encoder,
                &mut out,
                &mut FxHashMap::default(),
                &mut SendSchedule::default(),
                &mut FxHashMap::default(),
                &mut window,
                &PeerSettings::default(),
                &mut Vec::new(),
            );
            let mut wire = out.inline.as_slice();
            let mut statuses = Vec::new();
            while !wire.is_empty() {
                let frame = FrameHeader::parse(wire).unwrap();
                assert_eq!(frame.kind, frame::kind::HEADERS);
                assert_eq!(frame.stream_id, stream_id);
                assert_ne!(frame.flags & frame::flags::END_HEADERS, 0);
                let end = FrameHeader::LEN + frame.length as usize;
                let mut status = String::new();
                let mut links = Vec::new();
                decoder
                    .decode(&wire[FrameHeader::LEN..end], |n, v| match n {
                        ":status" => status = v.to_owned(),
                        "link" => links.push(v.to_owned()),
                        _ => {}
                    })
                    .unwrap();
                if status == "103" {
                    assert_eq!(links, [preconnect]);
                    assert_eq!(frame.flags & frame::flags::END_STREAM, 0);
                } else {
                    assert_eq!(status, "200");
                    let expected = if with_hint {
                        vec![canonical, preconnect]
                    } else {
                        vec![canonical]
                    };
                    assert_eq!(links, expected);
                    assert_ne!(frame.flags & frame::flags::END_STREAM, 0);
                }
                statuses.push(status);
                wire = &wire[end..];
            }
            let expected = if with_hint {
                vec!["103", "200"]
            } else {
                vec!["200"]
            };
            assert_eq!(statuses, expected);
            stream_id += 2;
        }
        assert_eq!(
            encoder.replay_shared_response(&shared).is_some(),
            !with_hint
        );
    }
}

fn prepare(body: Body) -> (OutQueue, FxHashMap<u32, OutStream>, SendSchedule, Events) {
    let events = Events::default();
    let copy = events.clone();
    let mut response = http::Response::new(body);
    response
        .extensions_mut()
        .insert(ResponseCompletion::new(move |end| {
            copy.lock().unwrap().push(end)
        }));
    let mut out = OutQueue::default();
    let mut streams = FxHashMap::default();
    let mut schedule = SendSchedule::default();
    let mut send_conn = 0i64;
    send::begin_response(
        1,
        false,
        response,
        &mut Encoder::new(),
        &mut out,
        &mut streams,
        &mut schedule,
        &mut FxHashMap::default(),
        &mut send_conn,
        &PeerSettings::default(),
        &mut Vec::new(),
    );
    (out, streams, schedule, events)
}

#[tokio::test]
async fn flow_control_retains_completion_until_final_flush() {
    let (mut out, mut streams, mut schedule, events) =
        prepare(Body::Full(Bytes::from_static(b"body")));
    streams.get_mut(&1).unwrap().window = 0;
    let mut credit = 4;
    send::pump_streams(
        &mut streams,
        &mut schedule,
        &mut out,
        &mut credit,
        &mut send::new_pulls(),
        &PeerSettings::default(),
    );
    flush(&mut tokio::io::sink(), &mut out).await.unwrap();
    assert!(
        events.lock().unwrap().is_empty(),
        "headers are not full-response completion"
    );
    let stream = streams.get_mut(&1).unwrap();
    stream.window = 4;
    schedule.wake(1, stream);
    send::pump_streams(
        &mut streams,
        &mut schedule,
        &mut out,
        &mut credit,
        &mut send::new_pulls(),
        &PeerSettings::default(),
    );
    assert!(streams.is_empty());
    assert!(
        events.lock().unwrap().is_empty(),
        "queued END_STREAM is not write completion"
    );
    flush(&mut tokio::io::sink(), &mut out).await.unwrap();
    assert_eq!(*events.lock().unwrap(), vec![ResponseEnd::Complete]);
}

#[tokio::test]
async fn headers_only_flush_failure_reports_error() {
    let (mut out, _, _, events) = prepare(Body::Empty);
    assert!(events.lock().unwrap().is_empty());
    let (mut writer, reader) = tokio::io::duplex(64);
    drop(reader);
    assert!(flush(&mut writer, &mut out).await.is_err());
    drop(out);
    assert_eq!(*events.lock().unwrap(), vec![ResponseEnd::Error]);
}

#[test]
fn reset_and_connection_drop_report_cancellation() {
    let (_, mut streams, _, events) = prepare(Body::Full(Bytes::from_static(b"body")));
    send::cancel_outstream(&mut streams, 1);
    assert_eq!(*events.lock().unwrap(), vec![ResponseEnd::Cancelled]);
    let (out, _, _, events) = prepare(Body::Empty);
    drop(out);
    assert_eq!(*events.lock().unwrap(), vec![ResponseEnd::Cancelled]);
}

#[tokio::test]
async fn uncached_file_retains_completion_until_eof_and_flush() {
    let path = std::env::temp_dir().join(format!(
        "hj-h2-completion-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::write(&path, b"file data").unwrap();
    let body = Body::File(hj_core::FileBody {
        path: path.clone(),
        file: None,
        len: 9,
        range: None,
        cached: None,
    });
    let (mut out, mut streams, mut schedule, events) = prepare(body);
    let mut credit = 100;
    let mut pulls = send::new_pulls();
    while !streams.is_empty() {
        send::pump_streams(
            &mut streams,
            &mut schedule,
            &mut out,
            &mut credit,
            &mut pulls,
            &PeerSettings::default(),
        );
        assert!(events.lock().unwrap().is_empty());
        if !pulls.is_empty() {
            let (sid, body, chunk) =
                tokio::time::timeout(std::time::Duration::from_secs(2), pulls.next())
                    .await
                    .unwrap()
                    .unwrap();
            send::apply_pull(
                sid,
                body,
                chunk,
                &mut streams,
                &mut out,
                &mut schedule,
                &mut crate::hpack::Encoder::new(),
                &PeerSettings::default(),
            );
        }
    }
    flush(&mut tokio::io::sink(), &mut out).await.unwrap();
    assert_eq!(*events.lock().unwrap(), vec![ResponseEnd::Complete]);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn body_error_reports_error_once() {
    use http_body_util::BodyExt;
    let (mut out, mut streams, mut schedule, events) =
        prepare(Body::Full(Bytes::from_static(b"body")));
    let body = http_body_util::Empty::<Bytes>::new()
        .map_err(|e| -> hj_core::BoxError { match e {} })
        .boxed();
    send::apply_pull(
        1,
        body,
        Some(Err(std::io::Error::other("synthetic failure").into())),
        &mut streams,
        &mut out,
        &mut schedule,
        &mut crate::hpack::Encoder::new(),
        &PeerSettings::default(),
    );
    drop(streams);
    drop(out);
    assert_eq!(*events.lock().unwrap(), vec![ResponseEnd::Error]);
}

#[test]
fn blocked_flush_cannot_spend_unwritten_bytes_as_progress() {
    use monoio::buf::{IoBuf, IoVecBuf};
    use std::time::Duration;

    struct Stalled;
    impl monoio::io::AsyncWriteRent for Stalled {
        async fn write<T: IoBuf>(&mut self, _buf: T) -> monoio::BufResult<usize, T> {
            std::future::pending().await
        }
        async fn writev<T: IoVecBuf>(&mut self, _buf: T) -> monoio::BufResult<usize, T> {
            std::future::pending().await
        }
        async fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
        async fn shutdown(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut runtime = monoio::RuntimeBuilder::<monoio::IoUringDriver>::new()
        .enable_timer()
        .build()
        .unwrap();
    runtime.block_on(async {
        let mut q = OutQueue::default();
        q.frames(|buf| buf.resize(512 * 1024, 1));
        let mut timer = FlushTimer::default();
        let result = monoio::time::timeout(
            Duration::from_secs(1),
            bounded_paced_flush(
                &mut Stalled,
                &mut q,
                &mut None,
                Some(Duration::from_millis(80)),
                &mut timer,
                None,
                None,
            ),
        )
        .await
        .expect("the whole batch must not buy 32 timeout windows");
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
        assert!(timer.armed.is_none());
    });
}

#[test]
fn flush_renews_only_for_new_transport_progress() {
    use std::cell::Cell;
    use std::time::Duration;
    let mut runtime = monoio::RuntimeBuilder::<monoio::IoUringDriver>::new()
        .enable_timer()
        .build()
        .unwrap();
    runtime.block_on(async {
        let window = Duration::from_millis(10);
        let mut timer = FlushTimer::default();
        let sampled = Cell::new(false);
        watch_flush(
            std::pin::pin!(async { Ok(()) }),
            window,
            &mut timer,
            || {
                sampled.set(true);
                0
            },
            || {
                sampled.set(true);
                None
            },
        )
        .await
        .unwrap();
        assert!(
            !sampled.get(),
            "an immediate flush needs no progress sample"
        );
        assert!(timer.armed.is_none());
        let progress = WireProgress::default();
        let writer = progress.clone();
        let polls = Cell::new(0usize);
        let result = watch_flush(
            std::pin::pin!(std::future::pending()),
            window,
            &mut timer,
            || {
                let count = polls.get();
                polls.set(count + 1);
                match count {
                    0 => writer.wrote(1024 * 1024),
                    1 => writer.wrote(send::SEND_STALL_MIN_PROGRESS as usize),
                    _ => writer.wrote(1),
                }
                progress.read()
            },
            || None,
        )
        .await;
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
        assert_eq!(polls.get(), 3, "exactly one window renewal");
        assert!(timer.armed.is_none());
    });
}

/// A receiver that opens its window in large steps acknowledges in bursts, which can all
/// fall early in a window.
#[test]
fn acknowledgements_count_wherever_in_the_window_they_arrive() {
    use std::time::Duration;
    let mut runtime = monoio::RuntimeBuilder::<monoio::IoUringDriver>::new()
        .enable_timer()
        .build()
        .unwrap();
    runtime.block_on(async {
        let window = Duration::from_millis(200);
        let started = std::time::Instant::now();
        let bursts = [0.25f32, 1.25, 2.25].map(|at| window.mul_f32(at));
        let result = watch_flush(
            std::pin::pin!(std::future::pending()),
            window,
            &mut FlushTimer::default(),
            || 0,
            || {
                let seen = bursts.iter().filter(|at| started.elapsed() >= **at).count();
                Some(seen as u64 * send::SEND_STALL_MIN_PROGRESS)
            },
        )
        .await;
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
        let took = started.elapsed();
        assert!(took >= window * 3 && took < window * 6, "{took:?}");
    });
}

/// A write into a large send buffer completes only once about a third of it has drained.
/// A peer that reads all along, only not that fast, is not stalled; one that reads nothing is.
#[test]
fn a_reader_draining_a_large_send_buffer_is_not_cut_off() {
    use std::io::Read;
    use std::os::fd::AsRawFd;
    use std::time::{Duration, Instant};
    let window = Duration::from_millis(400);
    let set = |fd, name, bytes: libc::c_int| {
        // SAFETY: the option value is a live c_int of the length passed.
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                name,
                std::ptr::from_ref(&bytes).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        assert_eq!(rc, 0);
    };
    let run = |reads: bool| {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        set(listener.as_raw_fd(), libc::SO_SNDBUF, 3 << 20);
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let (done, stop) = std::sync::mpsc::channel::<()>();
        let client = std::thread::spawn(move || {
            let mut stream = std::net::TcpStream::connect(addr).unwrap();
            let mut chunk = vec![0; 32 * 1024];
            while stop.recv_timeout(Duration::from_millis(40))
                == Err(std::sync::mpsc::RecvTimeoutError::Timeout)
            {
                if reads && stream.read_exact(&mut chunk).is_err() {
                    break;
                }
            }
        });
        let mut runtime = monoio::RuntimeBuilder::<monoio::IoUringDriver>::new()
            .enable_timer()
            .build()
            .unwrap();
        let (result, took) = runtime.block_on(async {
            let listener = monoio::net::TcpListener::from_std(listener).unwrap();
            let (mut stream, _) = listener.accept().await.unwrap();
            let fd = stream.as_raw_fd();
            let mut q = OutQueue::default();
            for _ in 0..64 {
                q.body(Bytes::from(vec![b'x'; 1 << 20]));
            }
            let started = Instant::now();
            let result = monoio::time::timeout(
                window * 5,
                bounded_paced_flush(
                    &mut stream,
                    &mut q,
                    &mut None,
                    Some(window),
                    &mut FlushTimer::default(),
                    None,
                    Some(fd),
                ),
            )
            .await;
            (result, started.elapsed())
        });
        drop(done);
        client.join().unwrap();
        (result, took)
    };
    let (reading, _) = run(true);
    assert!(
        reading.is_err(),
        "still sending when the test ends: {reading:?}"
    );
    let (silent, took) = run(false);
    let silent = silent.expect("cut off before the test ends");
    assert_eq!(silent.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
    assert!(took < window * 3, "{took:?}");
}

#[test]
fn monoio_flush_completes_only_after_writing_final_batch() {
    use std::io::Read;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let client = std::thread::spawn(move || {
        let mut stream = std::net::TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        // Read the final HTTP/2 frame, not TCP EOF: monoio may defer socket
        // destruction until the runtime next polls its completion queue.
        let mut head = [0; crate::frame::FrameHeader::LEN];
        stream.read_exact(&mut head).unwrap();
        let frame = crate::frame::FrameHeader::parse(&head).unwrap();
        assert_ne!(frame.flags & crate::frame::flags::END_STREAM, 0);
        let mut payload = vec![0; frame.length as usize];
        stream.read_exact(&mut payload).unwrap();
    });
    let mut runtime = monoio::RuntimeBuilder::<monoio::IoUringDriver>::new()
        .enable_timer()
        .build()
        .unwrap();
    runtime.block_on(async {
        let listener = monoio::net::TcpListener::from_std(listener).unwrap();
        let (mut stream, _) = listener.accept().await.unwrap();
        let (mut out, _, _, events) = prepare(Body::Empty);
        assert!(events.lock().unwrap().is_empty());
        monoio_flush(&mut stream, &mut out).await.unwrap();
        assert_eq!(*events.lock().unwrap(), vec![ResponseEnd::Complete]);
    });
    client.join().unwrap();
}

#[test]
fn adjacent_inline_frames_share_one_segment() {
    let mut out = OutQueue::default();
    out.frames(|b| b.extend_from_slice(b"ab"));
    out.frames(|b| b.extend_from_slice(b"cd"));
    // Small bodies (<= SMALL_BODY_INLINE_MAX) coalesce into the trailing inline segment.
    out.body(Bytes::from_static(b"tiny"));
    assert_eq!(out.segs.len(), 1);
    assert!(matches!(out.segs[0], Seg::Inline(0, 8)));
    // Bodies larger than the inline threshold remain zero-copy Seg::Body entries.
    let big_len = SMALL_BODY_INLINE_MAX + 1;
    let big = Bytes::from(vec![b'x'; big_len]);
    out.body(big);
    out.frames(|b| b.extend_from_slice(b"ef"));
    out.frames(|_| {});
    assert_eq!(out.segs.len(), 3);
    assert!(matches!(out.segs[0], Seg::Inline(0, 8)));
    assert!(matches!(out.segs[1], Seg::Body(_)));
    assert!(matches!(out.segs[2], Seg::Inline(8, 2)));
    assert_eq!(out.total_bytes(), 10 + big_len);
}

#[test]
fn monoio_flush_reuses_bounded_metadata_and_releases_bodies() {
    use std::io::Read;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct TrackedBody(Arc<AtomicUsize>);
    impl AsRef<[u8]> for TrackedBody {
        fn as_ref(&self) -> &[u8] {
            b"one"
        }
    }
    impl Drop for TrackedBody {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    let over = RETAINED_FLUSH_METADATA + 1;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let client = std::thread::spawn(move || {
        let mut stream = std::net::TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        let mut expected = b"HoneTHoneT".to_vec();
        expected.extend(std::iter::repeat_n(b'x', over));
        expected.extend(std::iter::repeat_n(b'y', 1025));
        let mut received = vec![0; expected.len()];
        stream.read_exact(&mut received).unwrap();
        assert_eq!(received, expected);
    });
    let mut runtime = monoio::RuntimeBuilder::<monoio::IoUringDriver>::new()
        .enable_timer()
        .build()
        .unwrap();
    runtime.block_on(async {
        let listener = monoio::net::TcpListener::from_std(listener).unwrap();
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut out = OutQueue::default();
        let dropped = Arc::new(AtomicUsize::new(0));
        let mut previous = None;
        for iteration in 1..=2 {
            out.frames(|b| b.extend_from_slice(b"H"));
            out.body(Bytes::from_owner(TrackedBody(dropped.clone())));
            out.frames(|b| b.extend_from_slice(b"T"));
            monoio_flush(&mut stream, &mut out).await.unwrap();
            assert_eq!(dropped.load(Ordering::Relaxed), iteration);
            assert!(out.is_empty() && out.write_backings.is_empty() && out.write_spans.is_empty());
            assert!(out.segs.capacity() > 0 && out.segs.capacity() <= RETAINED_FLUSH_METADATA);
            for capacity in [out.write_backings.capacity(), out.write_spans.capacity()] {
                assert!(capacity <= RETAINED_FLUSH_METADATA);
            }
            let storage = (
                out.segs.as_ptr(),
                out.write_backings.as_ptr(),
                out.write_spans.as_ptr(),
            );
            if let Some(previous) = previous {
                assert_eq!(
                    storage, previous,
                    "small flushes must reuse metadata storage"
                );
            }
            previous = Some(storage);
        }

        // Below IOV_MAX but above the retained allowance: delivered intact, and no
        // oversized metadata is kept afterwards.
        for _ in 0..over {
            out.segs.push(Seg::Body(Bytes::from_static(b"x")));
        }
        monoio_flush(&mut stream, &mut out).await.unwrap();
        assert_eq!(out.segs.capacity(), 0);
        assert_eq!(out.write_backings.capacity(), 0);
        assert_eq!(out.write_spans.capacity(), 0);

        // More segments than one vectored write takes: the rest follows in a second write.
        for _ in 0..1025 {
            out.segs.push(Seg::Body(Bytes::from_static(b"y")));
        }
        monoio_flush(&mut stream, &mut out).await.unwrap();
        assert_eq!(out.segs.capacity(), 0);
        assert_eq!(out.write_backings.capacity(), 0);
        assert_eq!(out.write_spans.capacity(), 0);
    });
    client.join().unwrap();
}

// Additional borrowed-response wire regressions; deliberately use the existing sender
// and actual monoio connection loop instead of simulating frame-outcome handling.
mod borrowed_h2_wire_regressions {
    use super::*;

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[tokio::test]
    async fn borrowed_h2_no_hint_replay_tracks_date_and_peer_table_changes() {
        let mut encoder = Encoder::new();
        let mut decoder = Decoder::new(4096, 65536);
        let mut headers = http::HeaderMap::new();
        headers.insert(
            http::header::CONTENT_LENGTH,
            http::HeaderValue::from_static("0"),
        );
        headers.insert(
            http::header::DATE,
            http::HeaderValue::from_static("Wed, 25 Nov 2026 00:00:00 GMT"),
        );
        headers.insert(
            "x-borrowed-fixture",
            http::HeaderValue::from_static("retained"),
        );
        let mut shared = Arc::new(headers);
        for (index, table_size) in [4096, 4096, 4096, 4096, 0, 0, 4096, 4096, 4096]
            .into_iter()
            .enumerate()
        {
            if index == 3 {
                // The encoder's Weak must make mutation invalidate the old replay
                // identity even when this is the only strong Arc reference.
                Arc::make_mut(&mut shared).insert(
                    http::header::DATE,
                    http::HeaderValue::from_static("Wed, 25 Nov 2026 00:00:01 GMT"),
                );
                assert!(encoder.replay_shared_response(&shared).is_none());
            }
            encoder.set_peer_max_size(table_size);
            let sid = 1 + 2 * index as u32;
            let mut out = OutQueue::default();
            let mut streams = FxHashMap::default();
            let mut window = 65535;
            let events = Events::default();
            let copy = events.clone();
            let sampled = index == 5;
            let done =
                sampled.then(|| ResponseCompletion::new(move |end| copy.lock().unwrap().push(end)));
            send::begin_ready_response(
                sid,
                false,
                ReadyResponse::SharedFull(
                    SharedFullResponse {
                        headers: shared.clone(),
                        body: Bytes::new(),
                        date_override: matches!(index, 4 | 5)
                            .then_some(*b"Wed, 25 Nov 2026 00:00:02 GMT"),
                    },
                    done,
                ),
                &mut encoder,
                &mut out,
                &mut streams,
                &mut SendSchedule::default(),
                &mut FxHashMap::default(),
                &mut window,
                &PeerSettings::default(),
                &mut Vec::new(),
            );
            assert!(streams.is_empty());
            assert_eq!(window, 65535, "an empty response consumes no DATA credit");
            let header = FrameHeader::parse(&out.inline).unwrap();
            assert_eq!(header.kind, frame::kind::HEADERS);
            assert_eq!(header.stream_id, sid);
            assert_eq!(
                header.flags,
                frame::flags::END_HEADERS | frame::flags::END_STREAM
            );
            assert_eq!(
                out.inline.len(),
                FrameHeader::LEN + header.length as usize,
                "there is one final block, without an interim 103 or DATA"
            );
            let mut fields = Vec::new();
            decoder
                .decode(&out.inline[FrameHeader::LEN..], |name, value| {
                    fields.push((name.to_owned(), value.to_owned()));
                })
                .unwrap();
            assert_eq!(
                fields
                    .iter()
                    .filter(|(n, _)| n == ":status")
                    .map(|(_, v)| v.as_str())
                    .collect::<Vec<_>>(),
                ["200"]
            );
            assert_eq!(
                fields
                    .iter()
                    .find(|(n, _)| n == "content-length")
                    .unwrap()
                    .1,
                "0"
            );
            assert_eq!(
                fields
                    .iter()
                    .find(|(n, _)| n == "x-borrowed-fixture")
                    .unwrap()
                    .1,
                "retained"
            );
            assert_eq!(
                fields.iter().find(|(n, _)| n == "date").unwrap().1,
                if matches!(index, 4 | 5) {
                    "Wed, 25 Nov 2026 00:00:02 GMT"
                } else if index < 3 {
                    "Wed, 25 Nov 2026 00:00:00 GMT"
                } else {
                    "Wed, 25 Nov 2026 00:00:01 GMT"
                }
            );
            assert!(!fields.iter().any(|(n, _)| n == "link"));
            assert!(events.lock().unwrap().is_empty());
            flush(&mut tokio::io::sink(), &mut out).await.unwrap();
            if sampled {
                assert_eq!(*events.lock().unwrap(), vec![ResponseEnd::Complete]);
            } else {
                assert!(events.lock().unwrap().is_empty());
            }
            if index == 2 || index == 8 {
                assert!(
                    encoder.replay_shared_response(&shared).is_some(),
                    "the no-hint stable borrowed response must reach header replay"
                );
            }
        }
    }

    fn visible_frame(stream: &mut std::net::TcpStream) -> (FrameHeader, Vec<u8>) {
        use std::io::{Read, Write};
        loop {
            let mut bytes = [0; FrameHeader::LEN];
            stream.read_exact(&mut bytes).unwrap();
            let header = FrameHeader::parse(&bytes).unwrap();
            let mut payload = vec![0; header.length as usize];
            stream.read_exact(&mut payload).unwrap();
            if header.kind == frame::kind::SETTINGS {
                if header.flags & frame::flags::ACK == 0 {
                    let mut ack = Vec::new();
                    frame::write_settings_ack(&mut ack);
                    stream.write_all(&ack).unwrap();
                }
                continue;
            }
            if header.kind == frame::kind::WINDOW_UPDATE && header.stream_id == 0 {
                continue; // Server grants request-side credit; no body is uploaded.
            }
            assert_ne!(
                header.kind,
                frame::kind::GOAWAY,
                "unexpected GOAWAY: {payload:?}"
            );
            assert_ne!(
                header.kind,
                frame::kind::RST_STREAM,
                "unexpected RST: {payload:?}"
            );
            return (header, payload);
        }
    }

    fn final_head(stream: &mut std::net::TcpStream, decoder: &mut Decoder, sid: u32, ended: bool) {
        let (header, payload) = visible_frame(stream);
        assert_eq!((header.kind, header.stream_id), (frame::kind::HEADERS, sid));
        assert_ne!(header.flags & frame::flags::END_HEADERS, 0);
        assert_eq!(header.flags & frame::flags::END_STREAM != 0, ended);
        let mut statuses = Vec::new();
        decoder
            .decode(&payload, |name, value| {
                if name == ":status" {
                    statuses.push(value.to_owned());
                }
            })
            .unwrap();
        assert_eq!(statuses, ["200"]);
    }

    fn ping_without_data(stream: &mut std::net::TcpStream, value: u8) {
        use std::io::Write;
        let mut bytes = Vec::new();
        frame::write_frame(&mut bytes, frame::kind::PING, 0, 0, &[value; 8]);
        stream.write_all(&bytes).unwrap();
        let (header, payload) = visible_frame(stream);
        assert_eq!(
            (header.kind, header.stream_id, header.flags),
            (frame::kind::PING, 0, frame::flags::ACK),
            "no DATA may pass the flow-control/reset barrier"
        );
        assert_eq!(payload, [value; 8]);
    }

    #[test]
    fn borrowed_h2_native_windows_resume_and_received_reset_cancel_bulk() {
        use std::io::Write;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;
        let calls = Arc::new(AtomicUsize::new(0));
        let hits = Arc::new(AtomicUsize::new(0));
        let body: Vec<u8> = (0..98304).map(|i| (i % 251) as u8).collect();
        let expected = body.clone();
        let body = Bytes::from(body);
        let mut headers = http::HeaderMap::new();
        headers.insert(
            http::header::CONTENT_LENGTH,
            http::HeaderValue::from_static("98304"),
        );
        let headers = Arc::new(headers);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let client = std::thread::spawn(move || {
            let mut stream = std::net::TcpStream::connect(address).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut wire = crate::conn::PREFACE.to_vec();
            frame::write_settings(&mut wire, &[(frame::settings::INITIAL_WINDOW_SIZE, 0)]);
            stream.write_all(&wire).unwrap();
            let mut decoder = Decoder::new(4096, 65536);
            // Literal-without-indexing fields keep the HPACK table unchanged; the
            // exact same complete GET head is used for both warmups and both hits.
            let block = b"\x82\x87\x04\x05/bulk\x01\x0bfirst.local";
            for sid in [1, 3, 5] {
                let mut bytes = Vec::new();
                frame::write_frame(
                    &mut bytes,
                    frame::kind::HEADERS,
                    frame::flags::END_HEADERS | frame::flags::END_STREAM,
                    sid,
                    block,
                );
                stream.write_all(&bytes).unwrap();
                final_head(&mut stream, &mut decoder, sid, sid != 5);
            }
            ping_without_data(&mut stream, 1); // Stream 5 has zero stream credit.
            let mut grant = Vec::new();
            frame::write_window_update(&mut grant, 5, 65535);
            stream.write_all(&grant).unwrap();
            let mut received = Vec::new();
            while received.len() < 65535 {
                let (header, payload) = visible_frame(&mut stream);
                assert_eq!((header.kind, header.stream_id), (frame::kind::DATA, 5));
                assert!(header.length > 0 && header.length <= 16384);
                assert_eq!(header.flags & frame::flags::END_STREAM, 0);
                received.extend_from_slice(&payload);
            }
            assert_eq!(received.len(), 65535);
            assert_eq!(received, expected[..65535]);
            // Stream credit alone cannot release more DATA after consuming the
            // connection's original 65535 bytes of credit.
            grant.clear();
            frame::write_window_update(&mut grant, 5, 32769);
            stream.write_all(&grant).unwrap();
            ping_without_data(&mut stream, 2);
            grant.clear();
            frame::write_window_update(&mut grant, 0, 32769);
            stream.write_all(&grant).unwrap();
            while received.len() < expected.len() {
                let (header, payload) = visible_frame(&mut stream);
                assert_eq!((header.kind, header.stream_id), (frame::kind::DATA, 5));
                assert!(header.length > 0 && header.length <= 16384);
                received.extend_from_slice(&payload);
                assert_eq!(
                    header.flags & frame::flags::END_STREAM != 0,
                    received.len() == expected.len(),
                    "END_STREAM belongs to the exact final byte"
                );
            }
            assert_eq!(received, expected);
            // A second actual borrowed response is reset after one full DATA
            // frame, while both windows are exhausted and a large tail remains.
            wire.clear();
            frame::write_frame(
                &mut wire,
                frame::kind::HEADERS,
                frame::flags::END_HEADERS | frame::flags::END_STREAM,
                7,
                block,
            );
            stream.write_all(&wire).unwrap();
            final_head(&mut stream, &mut decoder, 7, false);
            ping_without_data(&mut stream, 3);
            grant.clear();
            frame::write_window_update(&mut grant, 0, 16384);
            frame::write_window_update(&mut grant, 7, 16384);
            stream.write_all(&grant).unwrap();
            let (header, payload) = visible_frame(&mut stream);
            assert_eq!(
                (header.kind, header.stream_id, header.length),
                (frame::kind::DATA, 7, 16384)
            );
            assert_eq!(header.flags & frame::flags::END_STREAM, 0);
            assert_eq!(payload, expected[..16384]);
            grant.clear();
            frame::write_rst_stream(&mut grant, 7, frame::error_code::CANCEL);
            frame::write_window_update(&mut grant, 0, 98304);
            frame::write_window_update(&mut grant, 7, 98304);
            stream.write_all(&grant).unwrap();
            ping_without_data(&mut stream, 4); // New credit cannot revive the reset tail.
            wire.clear();
            frame::write_frame(
                &mut wire,
                frame::kind::HEADERS,
                frame::flags::END_HEADERS | frame::flags::END_STREAM,
                9,
                b"\x82\x87\x04\x06/after\x01\x0bfirst.local",
            );
            stream.write_all(&wire).unwrap();
            final_head(&mut stream, &mut decoder, 9, true);
            stream.shutdown(std::net::Shutdown::Both).unwrap();
        });
        let probe_hits = hits.clone();
        let service_calls = calls.clone();
        let mut runtime = monoio::RuntimeBuilder::<monoio::IoUringDriver>::new()
            .enable_timer()
            .build()
            .unwrap();
        let result = runtime.block_on(async move {
            let listener = monoio::net::TcpListener::from_std(listener).unwrap();
            let (stream, _) = listener.accept().await.unwrap();
            let config = Config {
                conn_idle_timeout: Some(Duration::from_secs(2)),
                borrowed_memo_probe: Some(BorrowedMemoProbe(Arc::new(move |head, visit| {
                    if head.uri.path() != "/bulk" {
                        return false;
                    }
                    assert_eq!(head.headers[http::header::HOST], "first.local");
                    probe_hits.fetch_add(1, Ordering::Relaxed);
                    let _ = visit(&headers, &body, None, false);
                    true
                }))),
                ..Config::default()
            };
            serve_local_with_prefix(
                stream,
                Vec::new(),
                move |_request: Request| {
                    service_calls.fetch_add(1, Ordering::Relaxed);
                    std::future::ready(Response::new(Body::Empty))
                },
                config,
                None,
            )
            .await
        });
        client.join().unwrap();
        assert!(
            result.is_ok(),
            "native H2 connection must close cleanly: {result:?}"
        );
        assert_eq!(
            hits.load(Ordering::Relaxed),
            2,
            "both bulk responses must use the borrowed hook"
        );
        assert_eq!(
            calls.load(Ordering::Relaxed),
            3,
            "only the two warmups and /after use the handler"
        );
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn borrowed_memo_batch_replays_103_early_hints_across_streams() {
        use std::io::Write;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;
        let hits = Arc::new(AtomicUsize::new(0));
        let committed = Arc::new(AtomicUsize::new(0));
        let body = Bytes::from_static(b"early-hints-body");
        let mut headers = http::HeaderMap::new();
        headers.insert(
            http::header::CONTENT_LENGTH,
            http::HeaderValue::from_static("16"),
        );
        headers.insert(
            http::header::LINK,
            http::HeaderValue::from_static("</app.css>; rel=preload; as=style"),
        );
        let headers = Arc::new(headers);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();

        let client = std::thread::spawn(move || {
            let mut stream = std::net::TcpStream::connect(address).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut wire = crate::conn::PREFACE.to_vec();
            frame::write_settings(&mut wire, &[]);
            stream.write_all(&wire).unwrap();
            let mut decoder = Decoder::new(4096, 65536);
            let block = b"\x82\x87\x04\x06/hints\x01\x0bfirst.local";
            // Warm up the template on streams 1 and 3.
            for sid in [1, 3] {
                let mut bytes = Vec::new();
                frame::write_frame(
                    &mut bytes,
                    frame::kind::HEADERS,
                    frame::flags::END_HEADERS | frame::flags::END_STREAM,
                    sid,
                    block,
                );
                stream.write_all(&bytes).unwrap();
                final_head(&mut stream, &mut decoder, sid, true);
            }
            // Send 4 identical streams (5, 7, 9, 11) in ONE TCP write so the
            // server triggers ActiveMemoBatch intra-batch replay for 103+200+DATA.
            let mut batch = Vec::new();
            for sid in [5u32, 7, 9, 11] {
                frame::write_frame(
                    &mut batch,
                    frame::kind::HEADERS,
                    frame::flags::END_HEADERS | frame::flags::END_STREAM,
                    sid,
                    block,
                );
            }
            stream.write_all(&batch).unwrap();
            for sid in [5u32, 7, 9, 11] {
                // 1) 103 Early Hints HEADERS frame on this exact stream_id
                let (h103, p103) = visible_frame(&mut stream);
                assert_eq!((h103.kind, h103.stream_id), (frame::kind::HEADERS, sid));
                assert_eq!(h103.flags & frame::flags::END_STREAM, 0);
                let mut f103 = Vec::new();
                decoder
                    .decode(&p103, |n, v| f103.push((n.to_owned(), v.to_owned())))
                    .unwrap();
                assert!(
                    f103.iter().any(|(n, v)| n == ":status" && v == "103"),
                    "stream {sid} expected 103 status, got {f103:?}"
                );
                // 2) 200 OK HEADERS frame on this exact stream_id
                let (h200, p200) = visible_frame(&mut stream);
                assert_eq!((h200.kind, h200.stream_id), (frame::kind::HEADERS, sid));
                assert_eq!(h200.flags & frame::flags::END_STREAM, 0);
                let mut f200 = Vec::new();
                decoder
                    .decode(&p200, |n, v| f200.push((n.to_owned(), v.to_owned())))
                    .unwrap();
                assert!(
                    f200.iter().any(|(n, v)| n == ":status" && v == "200"),
                    "stream {sid} expected 200 status, got {f200:?}"
                );
                // 3) DATA frame with END_STREAM on this exact stream_id
                let (hd, pd) = visible_frame(&mut stream);
                assert_eq!((hd.kind, hd.stream_id), (frame::kind::DATA, sid));
                assert_ne!(hd.flags & frame::flags::END_STREAM, 0);
                assert_eq!(&pd[..], b"early-hints-body");
            }
            stream.shutdown(std::net::Shutdown::Both).unwrap();
        });

        let probe_hits = hits.clone();
        let batch_committed = committed.clone();
        let mut runtime = monoio::RuntimeBuilder::<monoio::IoUringDriver>::new()
            .enable_timer()
            .build()
            .unwrap();
        let result = runtime.block_on(async move {
            let listener = monoio::net::TcpListener::from_std(listener).unwrap();
            let (stream, _) = listener.accept().await.unwrap();
            let config = Config {
                conn_idle_timeout: Some(Duration::from_secs(2)),
                borrowed_memo_probe: Some(BorrowedMemoProbe(Arc::new(move |head, visit| {
                    if head.uri.path() != "/hints" {
                        return false;
                    }
                    probe_hits.fetch_add(1, Ordering::Relaxed);
                    let _ = visit(&headers, &body, None, true);
                    true
                }))),
                borrowed_memo_batch_commit: Some(BorrowedMemoBatchCommit(Arc::new(
                    move |_tid, _now, count| {
                        batch_committed.fetch_add(count as usize, Ordering::Relaxed);
                        true
                    },
                ))),
                ..Config::default()
            };
            serve_local_with_prefix(
                stream,
                Vec::new(),
                move |_request: Request| std::future::ready(Response::new(Body::Empty)),
                config,
                None,
            )
            .await
        });
        client.join().unwrap();
        assert!(
            result.is_ok(),
            "H2 connection must close cleanly: {result:?}"
        );
        assert!(
            hits.load(Ordering::Relaxed) >= 1,
            "at least stream 5 must hit borrowed_memo_probe"
        );
        assert!(
            hits.load(Ordering::Relaxed) < 4 || committed.load(Ordering::Relaxed) > 0,
            "pipelined 103 Early Hints batch should replay via ActiveMemoBatch (hits={}, committed={})",
            hits.load(Ordering::Relaxed),
            committed.load(Ordering::Relaxed),
        );
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn active_memo_batch_replays_multi_frame_direct_emit_and_overflow_to_outstream() {
        use std::io::Write;
        use std::sync::atomic::AtomicUsize;
        use std::time::Duration;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let mut hmap = http::HeaderMap::new();
        hmap.insert(
            http::header::CONTENT_LENGTH,
            http::HeaderValue::from_static("41472"),
        );
        hmap.insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("text/html; charset=utf-8"),
        );
        hmap.insert(
            http::header::LINK,
            http::HeaderValue::from_static("</app.css>; rel=preload; as=style"),
        );
        let headers = Arc::new(hmap);
        // 40.5 KiB (3 frames at 16 KiB max_frame_size); 10 pipelined streams = 405 KiB > 256 KiB DATA_BATCH_LIMIT.
        let expected_body: Vec<u8> = (0..41_472).map(|i| (i % 251) as u8).collect();
        let body = Bytes::from(expected_body.clone());
        let hits = Arc::new(AtomicUsize::new(0));
        let committed = Arc::new(AtomicUsize::new(0));

        let client = std::thread::spawn(move || {
            let mut stream = std::net::TcpStream::connect(addr).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            stream.write_all(crate::conn::PREFACE).unwrap();
            // Grant large connection & stream windows so all 10 x 40.5 KiB streams flow freely.
            let mut init = Vec::new();
            let mut settings_payload = Vec::new();
            settings_payload
                .extend_from_slice(&crate::frame::settings::INITIAL_WINDOW_SIZE.to_be_bytes());
            settings_payload.extend_from_slice(&(1u32 << 20).to_be_bytes());
            frame::write_frame(&mut init, frame::kind::SETTINGS, 0, 0, &settings_payload);
            frame::write_window_update(&mut init, 0, 2 << 20);
            stream.write_all(&init).unwrap();

            // Static / without-indexing HPACK block (`:method GET`, `:scheme https`,
            // `:path /cached-40k`, `:authority example.test`) so `stable_request`
            // admits the template without dynamic-table mutations.
            let block = b"\x82\x87\x04\x0b/cached-40k\x01\x0cexample.test";
            let mut decoder = Decoder::new(4096, 65536);
            // Warm up the template on streams 1 and 3 sequentially.
            for sid in [1u32, 3u32] {
                let mut warm = Vec::new();
                frame::write_frame(
                    &mut warm,
                    frame::kind::HEADERS,
                    frame::flags::END_HEADERS | frame::flags::END_STREAM,
                    sid,
                    block,
                );
                stream.write_all(&warm).unwrap();
                final_head(&mut stream, &mut decoder, sid, true);
            }
            let mut received: std::collections::HashMap<u32, (bool, bool, Vec<u8>, bool)> =
                std::collections::HashMap::new();
            let drain_until =
                |stream: &mut std::net::TcpStream,
                 decoder: &mut Decoder,
                 received: &mut std::collections::HashMap<u32, (bool, bool, Vec<u8>, bool)>,
                 expected_sids: &[u32]| {
                    while !expected_sids
                        .iter()
                        .all(|sid| received.get(sid).is_some_and(|e| e.3))
                    {
                        let (fh, fp) = visible_frame(stream);
                        let entry = received.entry(fh.stream_id).or_default();
                        if fh.kind == frame::kind::HEADERS {
                            let mut fields = Vec::new();
                            decoder
                                .decode(&fp, |n, v| fields.push((n.to_owned(), v.to_owned())))
                                .unwrap();
                            if fields.iter().any(|(n, v)| n == ":status" && v == "103") {
                                entry.0 = true;
                            } else if fields.iter().any(|(n, v)| n == ":status" && v == "200") {
                                entry.1 = true;
                                if fh.flags & frame::flags::END_STREAM != 0 {
                                    entry.3 = true;
                                }
                            }
                        } else if fh.kind == frame::kind::DATA {
                            assert!(fh.length <= 16_384, "DATA frame exceeded max_frame_size");
                            entry.2.extend_from_slice(&fp);
                            if fh.flags & frame::flags::END_STREAM != 0 {
                                entry.3 = true;
                            }
                        }
                    }
                };

            // Warm up enc's shared-response cache on stream 5, then pipeline 10 streams
            // (7..=25) in ONE TCP write so streams 7..15 direct-emit multi-frame and
            // streams 17..25 overflow seamlessly to OutStream inside ActiveMemoBatch.
            let mut seed_frame = Vec::new();
            frame::write_frame(
                &mut seed_frame,
                frame::kind::HEADERS,
                frame::flags::END_HEADERS | frame::flags::END_STREAM,
                5,
                block,
            );
            stream.write_all(&seed_frame).unwrap();
            drain_until(&mut stream, &mut decoder, &mut received, &[5]);

            let batch_sids: Vec<u32> = (0..10u32).map(|i| 7 + i * 2).collect();
            let mut batch = Vec::new();
            for &sid in &batch_sids {
                frame::write_frame(
                    &mut batch,
                    frame::kind::HEADERS,
                    frame::flags::END_HEADERS | frame::flags::END_STREAM,
                    sid,
                    block,
                );
            }
            stream.write_all(&batch).unwrap();
            drain_until(&mut stream, &mut decoder, &mut received, &batch_sids);

            for &sid in std::iter::once(&5u32).chain(batch_sids.iter()) {
                let (got_103, got_200, got_body, done) = &received[&sid];
                assert!(*got_103, "stream {sid} missing 103 Early Hints");
                assert!(*got_200, "stream {sid} missing 200 OK");
                assert!(*done, "stream {sid} missing END_STREAM");
                assert_eq!(
                    got_body.len(),
                    expected_body.len(),
                    "stream {sid} length mismatch"
                );
                assert_eq!(got_body, &expected_body, "stream {sid} body mismatch");
            }
            stream.shutdown(std::net::Shutdown::Both).unwrap();
        });

        let probe_hits = hits.clone();
        let batch_committed = committed.clone();
        let mut runtime = monoio::RuntimeBuilder::<monoio::IoUringDriver>::new()
            .enable_timer()
            .build()
            .unwrap();
        let result = runtime.block_on(async move {
            let listener = monoio::net::TcpListener::from_std(listener).unwrap();
            let (stream, _) = listener.accept().await.unwrap();
            let config = Config {
                conn_idle_timeout: Some(Duration::from_secs(2)),
                borrowed_memo_probe: Some(BorrowedMemoProbe(Arc::new(move |head, visit| {
                    if head.uri.path() != "/cached-40k" {
                        return false;
                    }
                    probe_hits.fetch_add(1, Ordering::Relaxed);
                    let _ = visit(&headers, &body, None, true);
                    true
                }))),
                borrowed_memo_batch_commit: Some(BorrowedMemoBatchCommit(Arc::new(
                    move |_tid, _now, count| {
                        batch_committed.fetch_add(count as usize, Ordering::Relaxed);
                        true
                    },
                ))),
                ..Config::default()
            };
            serve_local_with_prefix(
                stream,
                Vec::new(),
                move |_request: Request| std::future::ready(Response::new(Body::Empty)),
                config,
                None,
            )
            .await
        });
        client.join().unwrap();
        assert!(
            result.is_ok(),
            "H2 connection must close cleanly: {result:?}"
        );
        assert!(
            hits.load(Ordering::Relaxed) <= 4 && committed.load(Ordering::Relaxed) >= 8,
            "pipelined 40.5 KiB streams should replay via ActiveMemoBatch (hits={}, committed={})",
            hits.load(Ordering::Relaxed),
            committed.load(Ordering::Relaxed),
        );
    }
}

/// WINDOW_UPDATE may precede the response. An empty replayed response sends no DATA, but
/// the credit is its stream's: kept, it would stay for the connection's life and hold
/// later requests off the batched replay path, which requires an empty map.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[test]
fn an_empty_replayed_response_takes_its_early_window_credit() {
    let mut headers = http::HeaderMap::new();
    headers.insert(
        http::header::CONTENT_LENGTH,
        http::HeaderValue::from_static("0"),
    );
    let headers = Arc::new(headers);
    for shared_full in [true, false] {
        let mut encoder = Encoder::new();
        for index in 0..4u32 {
            let sid = 1 + 2 * index;
            let response = if shared_full {
                ReadyResponse::SharedFull(
                    SharedFullResponse {
                        headers: headers.clone(),
                        body: Bytes::new(),
                        date_override: None,
                    },
                    None,
                )
            } else {
                let mut response = Response::new(Body::Empty);
                response
                    .extensions_mut()
                    .insert(hj_core::SharedHeaders(headers.clone()));
                ReadyResponse::Ordinary(response)
            };
            let mut pending_window = FxHashMap::default();
            pending_window.insert(sid, 100);
            send::begin_ready_response(
                sid,
                false,
                response,
                &mut encoder,
                &mut OutQueue::default(),
                &mut FxHashMap::default(),
                &mut SendSchedule::default(),
                &mut pending_window,
                &mut 65535,
                &PeerSettings::default(),
                &mut Vec::new(),
            );
            assert!(
                pending_window.is_empty(),
                "shared_full={shared_full} response {index} left {pending_window:?}"
            );
        }
        assert!(encoder.replay_shared_response(&headers).is_some());
    }
}

fn h2_client_request_wire(path: &[u8]) -> Vec<u8> {
    let mut wire = crate::conn::PREFACE.to_vec();
    let big = i32::MAX as u32;
    crate::frame::write_settings(
        &mut wire,
        &[(crate::frame::settings::INITIAL_WINDOW_SIZE, big)],
    );
    crate::frame::write_window_update(&mut wire, 0, big - 65535);
    crate::frame::write_settings_ack(&mut wire);
    let mut enc = Encoder::new();
    let mut block = Vec::new();
    enc.begin_block(&mut block);
    enc.encode_header(&mut block, ":method", b"GET");
    enc.encode_header(&mut block, ":scheme", b"http");
    enc.encode_header(&mut block, ":authority", b"example.test");
    enc.encode_header(&mut block, ":path", path);
    crate::frame::write_frame(
        &mut wire,
        crate::frame::kind::HEADERS,
        crate::frame::flags::END_HEADERS | crate::frame::flags::END_STREAM,
        1,
        &block,
    );
    wire
}

/// Regression for Bug 58: a client that half-closes (`shutdown(SHUT_WR)`) while a large
/// HTTP/2 download is blocked on the TCP send buffer must still receive the complete
/// response with `END_STREAM`, both for buffered (static) and streamed (proxied) bodies.
#[test]
fn half_closed_large_buffered_and_streamed_h2_downloads_complete() {
    use http_body_util::BodyExt;
    use std::io::{Read, Write};
    use std::net::Shutdown;
    use std::time::Duration;

    const BODY_LEN: usize = 8 << 20;
    const CHUNK_LEN: usize = 64 * 1024;

    for streamed in [false, true] {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();

        let client = std::thread::spawn(move || {
            let mut stream = std::net::TcpStream::connect(addr).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            stream.write_all(&h2_client_request_wire(b"/big")).unwrap();
            // Let the server fill the loopback TCP send+recv buffers (~2.7 MiB) so its
            // io_uring writev parks waiting for room, then half-close our sending side.
            std::thread::sleep(Duration::from_millis(200));
            stream.shutdown(Shutdown::Write).unwrap();
            std::thread::sleep(Duration::from_millis(200));

            let mut raw = Vec::with_capacity(BODY_LEN + 64 * 1024);
            let mut buf = vec![0u8; 256 * 1024];
            loop {
                let n = stream.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n]);
            }

            let mut pos = 0usize;
            let mut body_bytes = 0usize;
            let mut end_stream = false;
            while pos + crate::frame::FrameHeader::LEN <= raw.len() {
                let hdr = crate::frame::FrameHeader::parse(&raw[pos..]).unwrap();
                let payload_start = pos + crate::frame::FrameHeader::LEN;
                let payload_end = payload_start + hdr.length as usize;
                assert!(
                    payload_end <= raw.len(),
                    "truncated frame (streamed={streamed}, body_bytes={body_bytes})"
                );
                if hdr.kind == crate::frame::kind::DATA && hdr.stream_id == 1 {
                    body_bytes += hdr.length as usize;
                    end_stream |= (hdr.flags & crate::frame::flags::END_STREAM) != 0;
                }
                pos = payload_end;
            }
            (body_bytes, end_stream)
        });

        let mut runtime = monoio::RuntimeBuilder::<monoio::IoUringDriver>::new()
            .enable_timer()
            .build()
            .unwrap();
        let server_res = runtime.block_on(async {
            let listener = monoio::net::TcpListener::from_std(listener).unwrap();
            let (stream, _) = listener.accept().await.unwrap();
            let cfg = Config {
                send_stall_timeout: Some(Duration::from_secs(10)),
                conn_idle_timeout: Some(Duration::from_secs(10)),
                ..Config::default()
            };
            serve_local_with_prefix(
                stream,
                Vec::new(),
                move |_req: Request| async move {
                    let body = if streamed {
                        let chunks = (0..BODY_LEN / CHUNK_LEN).map(|i| {
                            Ok::<_, hj_core::BoxError>(http_body::Frame::data(Bytes::from(vec![
                                (i as u8).wrapping_add(1);
                                CHUNK_LEN
                            ])))
                        });
                        Body::Stream(
                            http_body_util::StreamBody::new(futures_util::stream::iter(chunks))
                                .boxed(),
                        )
                    } else {
                        Body::Full(Bytes::from(vec![b'x'; BODY_LEN]))
                    };
                    let mut resp = Response::new(body);
                    resp.headers_mut().insert(
                        http::header::CONTENT_LENGTH,
                        BODY_LEN.to_string().parse().unwrap(),
                    );
                    resp
                },
                cfg,
                None,
            )
            .await
        });
        let (body_bytes, end_stream) = client.join().unwrap();
        assert!(
            server_res.is_ok(),
            "server must complete half-closed download cleanly (streamed={streamed}): {server_res:?}"
        );
        assert_eq!(
            body_bytes, BODY_LEN,
            "client must receive full body (streamed={streamed})"
        );
        assert!(
            end_stream,
            "client must receive END_STREAM (streamed={streamed})"
        );
    }
}

/// A half-closed peer that stops reading must still be terminated by `send_stall_timeout`
/// without spinning, and a half-closed peer that resets the connection must terminate
/// immediately with an I/O error.
#[test]
fn half_closed_stalled_and_reset_h2_peers_terminate_promptly() {
    use std::io::Write;
    use std::net::Shutdown;
    use std::os::fd::AsRawFd;
    use std::time::{Duration, Instant};

    const BODY_LEN: usize = 8 << 20;

    fn thread_cpu_ms() -> u64 {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `ts` is a valid writable `libc::timespec`.
        let rc = unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts) };
        assert_eq!(rc, 0);
        (ts.tv_sec as u64) * 1000 + (ts.tv_nsec as u64) / 1_000_000
    }

    // 1) Stalled half-closed peer: never reads -> must time out without busy-spinning.
    {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();

        let client = std::thread::spawn(move || {
            let mut stream = std::net::TcpStream::connect(addr).unwrap();
            stream
                .write_all(&h2_client_request_wire(b"/stall"))
                .unwrap();
            std::thread::sleep(Duration::from_millis(120));
            stream.shutdown(Shutdown::Write).unwrap();
            let _ = stop_rx.recv_timeout(Duration::from_secs(5));
        });

        let mut runtime = monoio::RuntimeBuilder::<monoio::IoUringDriver>::new()
            .enable_timer()
            .build()
            .unwrap();
        let window = Duration::from_millis(300);
        let wall_start = Instant::now();
        let cpu_before = thread_cpu_ms();
        let res = runtime.block_on(async {
            let listener = monoio::net::TcpListener::from_std(listener).unwrap();
            let (stream, _) = listener.accept().await.unwrap();
            let cfg = Config {
                send_stall_timeout: Some(window),
                conn_idle_timeout: Some(Duration::from_secs(10)),
                tcp_fd: Some(stream.as_raw_fd()),
                ..Config::default()
            };
            serve_local_with_prefix(
                stream,
                Vec::new(),
                |_req: Request| {
                    std::future::ready(Response::new(Body::Full(Bytes::from(vec![b'z'; BODY_LEN]))))
                },
                cfg,
                None,
            )
            .await
        });
        let cpu_used = thread_cpu_ms().saturating_sub(cpu_before);
        let wall = wall_start.elapsed();
        let _ = stop_tx.send(());
        client.join().unwrap();

        let err = res.expect_err("stalled half-closed peer must time out");
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut, "got {err:?}");
        assert!(wall < Duration::from_secs(3), "took too long: {wall:?}");
        assert!(
            cpu_used < 150,
            "stalled half-closed peer must not busy-spin (cpu={cpu_used}ms, wall={wall:?})"
        );
    }

    // 2) Half-closed peer that sends TCP RST -> must fail promptly, well before stall timeout.
    {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();

        let client = std::thread::spawn(move || {
            let mut stream = std::net::TcpStream::connect(addr).unwrap();
            stream.write_all(&h2_client_request_wire(b"/rst")).unwrap();
            std::thread::sleep(Duration::from_millis(120));
            stream.shutdown(Shutdown::Write).unwrap();
            std::thread::sleep(Duration::from_millis(100));
            let linger = libc::linger {
                l_onoff: 1,
                l_linger: 0,
            };
            // SAFETY: `linger` is a live `libc::linger` passed with its exact byte size.
            unsafe {
                libc::setsockopt(
                    stream.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_LINGER,
                    std::ptr::from_ref(&linger).cast(),
                    std::mem::size_of::<libc::linger>() as libc::socklen_t,
                );
            }
            drop(stream);
        });

        let mut runtime = monoio::RuntimeBuilder::<monoio::IoUringDriver>::new()
            .enable_timer()
            .build()
            .unwrap();
        let wall_start = Instant::now();
        let res = runtime.block_on(async {
            let listener = monoio::net::TcpListener::from_std(listener).unwrap();
            let (stream, _) = listener.accept().await.unwrap();
            let cfg = Config {
                send_stall_timeout: Some(Duration::from_secs(10)),
                conn_idle_timeout: Some(Duration::from_secs(10)),
                tcp_fd: Some(stream.as_raw_fd()),
                ..Config::default()
            };
            serve_local_with_prefix(
                stream,
                Vec::new(),
                |_req: Request| {
                    std::future::ready(Response::new(Body::Full(Bytes::from(vec![b'r'; BODY_LEN]))))
                },
                cfg,
                None,
            )
            .await
        });
        let wall = wall_start.elapsed();
        client.join().unwrap();

        let err = res.expect_err("peer RST must fail the connection");
        assert_ne!(
            err.kind(),
            std::io::ErrorKind::WouldBlock,
            "must not fail with spurious EAGAIN: {err:?}"
        );
        assert!(
            matches!(
                err.kind(),
                std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
            ),
            "expected BrokenPipe/ConnectionReset after RST, got {err:?}"
        );
        assert!(
            wall < Duration::from_secs(3),
            "RST detection stalled: {wall:?}"
        );
    }
}
