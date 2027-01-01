use super::*;

mod local_completions {
    use super::*;
    use std::future::Future;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Wake, Waker};

    #[derive(Default)]
    struct Count(AtomicUsize);
    impl Wake for Count {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn watcher() -> (Arc<Count>, Waker) {
        let count = Arc::new(Count::default());
        (count.clone(), Waker::from(count))
    }

    fn item(epoch: u64) -> Completion {
        Completion {
            conn: ConnectionHandle(1),
            stream: StreamId::new(quinn_proto::Side::Client, Dir::Bi, 0),
            epoch,
            kind: CompletionKind::Full(Bytes::new(), None, None),
        }
    }

    #[test]
    fn cancelled_sender_passes_the_next_slot_to_a_live_request() {
        for after_wake in [false, true] {
            let (tx, rx) = local_comp_channel(1);
            let (first, w1) = watcher();
            let (second, w2) = watcher();
            let mut cx1 = Context::from_waker(&w1);
            let mut cx2 = Context::from_waker(&w2);
            assert!(
                std::pin::pin!(tx.send_async(item(0)))
                    .poll(&mut cx1)
                    .is_ready()
            );
            let mut a = Box::pin(tx.send_async(item(1)));
            let mut b = std::pin::pin!(tx.send_async(item(2)));
            assert!(a.as_mut().poll(&mut cx1).is_pending());
            assert!(b.as_mut().poll(&mut cx2).is_pending());
            if after_wake {
                assert_eq!(rx.try_recv().unwrap().epoch, 0);
                assert_eq!(first.0.load(Ordering::Relaxed), 1);
                drop(a);
            } else {
                drop(a);
                assert_eq!(rx.try_recv().unwrap().epoch, 0);
            }
            assert_eq!(
                second.0.load(Ordering::Relaxed),
                1,
                "after_wake={after_wake}"
            );
            assert!(b.as_mut().poll(&mut cx2).is_ready());
            assert_eq!(rx.try_recv().unwrap().epoch, 2);
            assert!(rx.is_empty());
        }
    }

    #[test]
    fn simultaneous_sends_share_a_task_but_keep_independent_slots() {
        let (tx, rx) = local_comp_channel(1);
        let (task, waker) = watcher();
        let mut cx = Context::from_waker(&waker);
        let mut first = Box::pin(tx.send_async(item(1)));
        let mut second = std::pin::pin!(tx.send_async(item(2)));
        assert!(
            std::pin::pin!(tx.send_async(item(0)))
                .poll(&mut cx)
                .is_ready()
        );
        assert!(first.as_mut().poll(&mut cx).is_pending());
        assert!(second.as_mut().poll(&mut cx).is_pending());
        assert_eq!(rx.try_recv().unwrap().epoch, 0);
        // Another completion arrived before the selected task ran.
        assert!(
            std::pin::pin!(tx.send_async(item(3)))
                .poll(&mut cx)
                .is_ready()
        );
        assert!(first.as_mut().poll(&mut cx).is_pending());
        drop(first);
        assert_eq!(rx.try_recv().unwrap().epoch, 3);
        assert_eq!(task.0.load(Ordering::Relaxed), 2);
        assert!(second.as_mut().poll(&mut cx).is_ready());
        assert_eq!(rx.try_recv().unwrap().epoch, 2);
        assert!(tx.0.borrow().tx_wakers.is_empty());
    }

    #[test]
    fn receiver_replacement_wakes_only_the_active_task() {
        let (tx, rx) = local_comp_channel(1);
        let (old, w1) = watcher();
        let (current, w2) = watcher();
        let mut cx1 = Context::from_waker(&w1);
        let mut cx2 = Context::from_waker(&w2);
        let mut recv = std::pin::pin!(rx.recv_async());
        assert!(recv.as_mut().poll(&mut cx1).is_pending());
        assert!(recv.as_mut().poll(&mut cx2).is_pending());
        assert!(
            std::pin::pin!(tx.send_async(item(5)))
                .poll(&mut cx1)
                .is_ready()
        );
        assert_eq!(old.0.load(Ordering::Relaxed), 0);
        assert_eq!(current.0.load(Ordering::Relaxed), 1);
        assert!(matches!(
            recv.poll(&mut cx2),
            std::task::Poll::Ready(Ok(Completion { epoch: 5, .. }))
        ));
    }

    #[test]
    fn a_queued_send_tracks_its_current_waker_and_observes_receiver_close() {
        let (tx, rx) = local_comp_channel(1);
        let (old, w1) = watcher();
        let (new, w2) = watcher();
        let mut cx1 = Context::from_waker(&w1);
        let mut cx2 = Context::from_waker(&w2);
        assert!(
            std::pin::pin!(tx.send_async(item(0)))
                .poll(&mut cx1)
                .is_ready()
        );
        let mut a = std::pin::pin!(tx.send_async(item(1)));
        assert!(a.as_mut().poll(&mut cx1).is_pending());
        assert!(a.as_mut().poll(&mut cx2).is_pending());
        assert!(std::pin::pin!(rx.recv_async()).poll(&mut cx2).is_ready());
        assert_eq!(new.0.load(Ordering::Relaxed), 1);
        assert_eq!(old.0.load(Ordering::Relaxed), 0);
        assert!(a.as_mut().poll(&mut cx2).is_ready());
        let mut b = std::pin::pin!(tx.send_async(item(2)));
        let mut c = std::pin::pin!(tx.send_async(item(3)));
        assert!(b.as_mut().poll(&mut cx1).is_pending());
        assert!(c.as_mut().poll(&mut cx2).is_pending());
        drop(rx);
        assert_eq!(old.0.load(Ordering::Relaxed), 1);
        assert_eq!(new.0.load(Ordering::Relaxed), 2);
        assert!(matches!(b.poll(&mut cx1), std::task::Poll::Ready(Err(()))));
        assert!(matches!(c.poll(&mut cx2), std::task::Poll::Ready(Err(()))));
    }
}

#[test]
fn page_scheduling_tracks_overlapping_handlers_on_this_connection() {
    let mut first = H3State::default();
    let mut other = H3State::default();
    let (a, load) = first.enter_handler();
    assert_eq!(load.live(), 1);
    let (b, next) = first.enter_handler();
    let (_c, unrelated) = other.enter_handler();
    assert_eq!(load.peak, 1);
    assert_eq!(load.live(), 2);
    assert_eq!(next.live(), 2);
    assert_eq!(unrelated.live(), 1);
    drop(b);
    assert_eq!(load.live(), 1);
    drop(first);
    drop(a);
    assert_eq!(load.live(), 0);
}

#[test]
fn run_queue_reactivation_is_bounded_even_above_the_slab() {
    for id in [0, CONN_SLAB_CAP - 1, CONN_SLAB_CAP, usize::MAX] {
        let mut q = ConnRunQueue::default();
        let first = ConnectionHandle(id);
        let last = ConnectionHandle(3);
        assert!(q.insert(first));
        assert!(q.insert(last));
        for _ in 0..64 {
            assert!(q.remove(&first));
            assert!(!q.remove(&first));
            assert!(!q.contains(&first));
            assert_eq!(q.len(), 1);
            assert!(q.insert(first));
            assert!(!q.insert(first));
        }
        assert_eq!(q.queue.len(), 2);
        assert_eq!(q.len(), 2);
        assert!(q.iter().copied().eq([first, last]));
        assert_eq!(q.pop_front(), Some(first));
        assert_eq!(q.pop_front(), Some(last));
        assert_eq!(q.pop_front(), None);
        assert!(q.insert(first));
        assert!(q.remove(&first));
        assert_eq!(q.pop_front(), None);
        assert!(q.is_empty());
        assert!(q.insert(first));
        q.clear();
        assert!(!q.contains(&first));
        assert_eq!(q.pop_front(), None);
    }
}

#[test]
fn cancelled_request_never_polls_a_ready_handler_and_keeps_one_copy() {
    use std::future::Future;
    use std::task::{Context, Waker};
    for reset in [false, true] {
        let cancel = CancellationToken::new();
        let witness = std::rc::Rc::new(std::cell::Cell::new(false));
        let ran = witness.clone();
        let payload = [0x2a; 4096];
        let work = async move {
            ran.set(true);
            std::hint::black_box(payload);
        };
        let limit = std::mem::size_of_val(&work) + 256;
        let task = run_cancelable_request(cancel.clone(), work);
        assert!(std::mem::size_of_val(&task) < limit);
        let mut task = std::pin::pin!(task);
        if reset {
            cancel.cancel();
        }
        let mut cx = Context::from_waker(Waker::noop());
        assert!(task.as_mut().poll(&mut cx).is_ready());
        assert_eq!(witness.get(), !reset);
        assert_eq!(std::rc::Rc::strong_count(&witness), 1);
    }
}

#[test]
fn quic_ring_can_reuse_the_entire_slot_after_touching_only_a_prefix() {
    use monoio::buf_ring::{ProvidedBufRing, RecvMsgMultiStream};
    use std::os::fd::AsRawFd;
    let mut runtime = crate::uring::build_core_runtime().unwrap();
    runtime.block_on(async {
        let receiver = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = receiver.local_addr().unwrap();
        let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let ring = ProvidedBufRing::register_prefault(8, MAX_DATAGRAM, 1, 4096).unwrap();
        assert_eq!(ring.buf_size(), MAX_DATAGRAM);
        let mut messages = RecvMsgMultiStream::new(
            receiver.as_raw_fd(),
            ring,
            std::mem::size_of::<libc::sockaddr_storage>() as u32,
            128,
        )
        .unwrap();
        // Wrap the ring repeatedly. Short datagrams must not expose a
        // tail left behind by a previous full-size receive.
        for (n, len) in [1200, 64_000, 32, 8193, 4096]
            .into_iter()
            .cycle()
            .take(32)
            .enumerate()
        {
            let expected = vec![n as u8; len];
            assert_eq!(sender.send_to(&expected, address).unwrap(), len);
            let lease = monoio::time::timeout(Duration::from_secs(2), messages.next_msg())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            let parsed = io_uring::types::RecvMsgOut::parse(&lease, messages.msghdr()).unwrap();
            assert_eq!(parsed.payload_data().len(), expected.len());
            assert!(parsed.payload_data() == expected);
        }
    });
}

#[test]
fn sparse_connection_tables_release_empty_blocks_and_preserve_live_handles() {
    const LAST: usize = CONN_SLAB_CAP - 1;
    let mut map = ConnMap::<[u8; 512]>::default();
    for i in [
        0,
        1,
        CONN_BLOCK - 1,
        CONN_BLOCK,
        CONN_BLOCK * 5,
        LAST,
        CONN_SLAB_CAP,
        usize::MAX,
    ] {
        assert!(map.insert(ConnectionHandle(i), [i as u8; 512]).is_none());
    }
    assert_eq!(map.len(), 8);
    let high = ConnectionHandle(LAST);
    assert_eq!(map.insert(high, [42; 512]), Some([255; 512]));
    assert_eq!(map.len(), 8);
    for id in [
        0,
        1,
        CONN_BLOCK - 1,
        CONN_BLOCK,
        CONN_BLOCK * 5,
        CONN_SLAB_CAP,
        usize::MAX,
    ] {
        assert_eq!(map.remove(&ConnectionHandle(id)), Some([id as u8; 512]));
        assert!(map.remove(&ConnectionHandle(id)).is_none());
    }
    assert!(map.overflow.is_none());
    let reserved: usize = map.blocks.iter().map(|b| b.slots.capacity()).sum();
    assert!(
        reserved <= CONN_BLOCK,
        "{reserved} slots for one sparse handle"
    );
    assert_eq!(map.get(&high), Some(&[42; 512]));
    assert_eq!(map.keys().copied().collect::<Vec<_>>(), [high]);
    assert_eq!(map.remove(&high), Some([42; 512]));
    assert!(map.is_empty());
    assert!(
        map.blocks
            .iter()
            .all(|b| b.used == 0 && b.slots.capacity() == 0)
    );
}

#[test]
fn connection_table_reuse_and_rollover_match_a_reference_map() {
    let mut map = ConnMap::default();
    let mut expected = std::collections::HashMap::new();
    for i in 0..8192usize {
        let key = ConnectionHandle(match i % 5 {
            0 => CONN_SLAB_CAP + i % 113,
            1 => CONN_SLAB_CAP - 1 - i % 77,
            _ => (i * 373) % (CONN_BLOCK * 5),
        });
        match i % 7 {
            0 | 3 => assert_eq!(map.remove(&key), expected.remove(&key)),
            4 => {
                if let Some(value) = map.get_mut(&key) {
                    *value += 1;
                }
                if let Some(value) = expected.get_mut(&key) {
                    *value += 1;
                }
            }
            _ => assert_eq!(map.insert(key, i), expected.insert(key, i)),
        }
        assert_eq!(map.len(), expected.len());
        assert_eq!(map.get(&key), expected.get(&key));
        if i == 3900 {
            map.clear();
            expected.clear();
            assert!(map.is_empty() && map.keys().next().is_none());
        }
    }
    assert_eq!(
        map.values().sum::<usize>(),
        expected.values().sum::<usize>()
    );
    assert_eq!(
        map.into_iter().collect::<std::collections::HashMap<_, _>>(),
        expected
    );
}

#[cfg(test)]
mod h3_codec_tests {
    use super::*;

    #[test]
    fn wildcard_bind_reports_the_datagram_destination_as_local() {
        let bound: SocketAddr = "0.0.0.0:443".parse().unwrap();
        let dst = Some("203.0.113.5".parse().unwrap());
        assert_eq!(
            request_local_addr(bound, dst),
            "203.0.113.5:443".parse().unwrap()
        );
        assert_eq!(request_local_addr(bound, None), bound);
        let dual: SocketAddr = "[::]:443".parse().unwrap();
        let mapped = Some("::ffff:203.0.113.5".parse().unwrap());
        assert_eq!(
            request_local_addr(dual, mapped),
            "203.0.113.5:443".parse().unwrap()
        );
        let specific: SocketAddr = "127.0.0.1:443".parse().unwrap();
        assert_eq!(request_local_addr(specific, dst), specific);
    }

    #[derive(Default)]
    struct FlowLimitedLocalUni {
        next_index: u64,
        opened: Vec<StreamId>,
        credit: HashMap<StreamId, usize>,
        written: HashMap<StreamId, Vec<u8>>,
    }

    impl FlowLimitedLocalUni {
        fn grant(&mut self, id: StreamId, bytes: usize) {
            *self.credit.entry(id).or_default() += bytes;
        }
    }

    impl LocalUniIo for FlowLimitedLocalUni {
        fn open_uni(&mut self) -> Option<StreamId> {
            let id = StreamId::new(quinn_proto::Side::Server, Dir::Uni, self.next_index);
            self.next_index += 1;
            self.opened.push(id);
            Some(id)
        }

        fn write_uni(&mut self, id: StreamId, bytes: &[u8]) -> Result<usize, WriteError> {
            let credit = self.credit.entry(id).or_default();
            if *credit == 0 {
                return Err(WriteError::Blocked);
            }
            let written = bytes.len().min(*credit);
            *credit -= written;
            self.written
                .entry(id)
                .or_default()
                .extend_from_slice(&bytes[..written]);
            Ok(written)
        }
    }

    #[test]
    fn local_control_setup_retries_blocked_and_partial_prefixes() {
        let mut io = FlowLimitedLocalUni::default();
        let mut state = H3State::default();

        pump_local_h3_setup(&mut io, &mut state).unwrap();
        let control = state
            .control_stream
            .expect("control stream must open first");
        assert!(!state.control_setup);
        assert_eq!(state.control_stream_off, 0);
        assert_eq!(io.opened, vec![control]);

        io.grant(control, 1);
        pump_local_h3_setup(&mut io, &mut state).unwrap();
        assert_eq!(state.control_stream_off, 1);
        assert!(!state.control_setup);
        assert_eq!(
            io.opened,
            vec![control],
            "a partial write must not open a replacement stream"
        );

        io.grant(control, LOCAL_CONTROL_PREFIX.len() - 1);
        pump_local_h3_setup(&mut io, &mut state).unwrap();
        let encoder = state
            .qpack_encoder_stream
            .expect("encoder stream opens after SETTINGS is complete");
        assert_eq!(state.control_stream_off, LOCAL_CONTROL_PREFIX.len());
        assert_eq!(state.qpack_encoder_stream_off, 0);
        assert!(!state.control_setup);

        io.grant(encoder, LOCAL_QPACK_ENCODER_PREFIX.len());
        pump_local_h3_setup(&mut io, &mut state).unwrap();
        let decoder = state
            .qpack_decoder_stream
            .expect("decoder stream opens after the encoder prefix is complete");
        assert_eq!(
            state.qpack_encoder_stream_off,
            LOCAL_QPACK_ENCODER_PREFIX.len()
        );
        assert!(!state.control_setup);

        io.grant(decoder, LOCAL_QPACK_DECODER_PREFIX.len());
        pump_local_h3_setup(&mut io, &mut state).unwrap();
        assert!(state.control_setup);
        assert_eq!(io.written[&control], LOCAL_CONTROL_PREFIX);
        assert_eq!(io.written[&encoder], LOCAL_QPACK_ENCODER_PREFIX);
        assert_eq!(io.written[&decoder], LOCAL_QPACK_DECODER_PREFIX);

        let opened = io.opened.clone();
        pump_local_h3_setup(&mut io, &mut state).unwrap();
        assert_eq!(io.opened, opened, "completed setup must remain latched");
    }

    // Decode a request block exercising: indexed static field lines, literal-with-name-ref
    // (static), and literal-with-literal-name. Byte layouts per RFC 9204 §4.5.
    #[tokio::test]
    async fn bridge_sni_is_the_handshake_server_name_not_authority() {
        let seen = Arc::new(std::sync::Mutex::new(None::<Option<Arc<str>>>));
        let observed = seen.clone();
        let bridge = crate::uring::bridge::spawn_on_current(1, move |_req, ctx| {
            *observed.lock().unwrap() = Some(ctx.sni.clone());
            async { http::Response::new(hj_core::Body::Empty) }
        });
        let request = |authority: Option<&'static [u8]>| {
            let mut fields: Vec<(&[u8], &[u8])> = vec![
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":path", b"/"),
            ];
            if let Some(authority) = authority {
                fields.push((b":authority", authority));
            }
            let fields = literal_qpack_fields(&fields);
            let mut wire = Vec::new();
            write_varint(&mut wire, 1);
            write_varint(&mut wire, fields.len() as u64);
            wire.extend(fields);
            wire
        };
        let run = |wire: Vec<u8>| {
            let (frames, body) = received_request(&wire);
            handle_h3_request(
                frames,
                body,
                None,
                false,
                None,
                Some(Arc::from("a.test")),
                "127.0.0.1:32000".parse().unwrap(),
                "127.0.0.1:8443".parse().unwrap(),
                &bridge,
                crate::uring::ClientAuth::None,
                H3RequestLimits::new(4096, 4096),
                None,
                None,
                None,
                Default::default(),
            )
        };
        let _ = run(request(Some(b"b.test:443"))).await;
        assert_eq!(
            seen.lock().unwrap().take(),
            Some(Some(Arc::from("a.test"))),
            "BridgeCtx.sni must be the QUIC SNI, like H2"
        );
        let response = run(request(None)).await;
        assert!(
            seen.lock().unwrap().is_none(),
            "host-less request never dispatches"
        );
        let H3Body::Full { data, .. } = response.body else {
            panic!("full error response")
        };
        assert_eq!(data, h3_error(http::StatusCode::BAD_REQUEST));
    }

    #[tokio::test]
    async fn peer_settings_received_during_dispatch_limit_the_response() {
        let started = std::sync::Arc::new(tokio::sync::Notify::new());
        let release = std::sync::Arc::new(tokio::sync::Notify::new());
        let bridge = crate::uring::bridge::spawn_on_current(1, {
            let started = started.clone();
            let release = release.clone();
            move |_req, _ctx| {
                let started = started.clone();
                let release = release.clone();
                async move {
                    started.notify_one();
                    release.notified().await;
                    http::Response::builder()
                        .header("x-large", "x".repeat(128))
                        .body(hj_core::Body::Empty)
                        .unwrap()
                }
            }
        });
        let fields = literal_qpack_fields(&[
            (b":method", b"GET"),
            (b":scheme", b"https"),
            (b":authority", b"canon.test"),
            (b":path", b"/"),
        ]);
        let mut wire = Vec::new();
        write_varint(&mut wire, 1);
        write_varint(&mut wire, fields.len() as u64);
        wire.extend(fields);
        let mut state = H3State::default();
        let limit = state.peer_max_field_section_size.clone();
        let (frames, body) = received_request(&wire);
        let request = handle_h3_request(
            frames,
            body,
            None,
            false,
            None,
            None,
            "127.0.0.1:32000".parse().unwrap(),
            "127.0.0.1:8443".parse().unwrap(),
            &bridge,
            crate::uring::ClientAuth::None,
            H3RequestLimits::new(4096, 4096),
            None,
            None,
            None,
            limit,
        );
        let update = async {
            started.notified().await;
            let mut payload = Vec::new();
            write_varint(&mut payload, 6);
            write_varint(&mut payload, 80);
            let mut control = vec![0, 4]; // uni control stream, SETTINGS
            write_varint(&mut control, payload.len() as u64);
            control.extend(payload);
            let mut stream = PeerUniStream::default();
            consume_peer_uni(
                &mut state,
                StreamId::new(quinn_proto::Side::Client, Dir::Uni, 0),
                &mut stream,
                &control,
            )
            .unwrap();
            assert_eq!(state.peer_max_field_section_size.get(), Some(80));
            release.notify_one();
        };
        let (response, ()) = tokio::join!(request, update);
        let H3Body::Full { data, .. } = response.body else {
            panic!("full error response")
        };
        assert_eq!(data, h3_error(http::StatusCode::INTERNAL_SERVER_ERROR));
    }

    #[test]
    fn qpack_decode_static_and_literals() {
        let mut buf = vec![0x00, 0x00]; // field section prefix: RIC=0, Base=0
        buf.push(0xC0 | 17); // Indexed (T=static) :method GET  (static idx 17)
        buf.push(0xC0 | 1); // Indexed :path /                  (static idx 1)
        buf.push(0xC0 | 23); // Indexed :scheme https           (static idx 23)
        buf.push(0x50); // Literal w/ Name Ref (T=static, idx 0 = :authority)
        buf.push(6); // value: H=0, len 6
        buf.extend_from_slice(b"h.test");
        buf.push(0x20 | 5); // Literal w/ Literal Name: 001 N=0 H=0, name len 5
        buf.extend_from_slice(b"x-foo");
        buf.push(3); // value: H=0, len 3
        buf.extend_from_slice(b"bar");
        let hdrs = qpack_decode(&buf).expect("decode");
        assert_eq!(
            hdrs,
            vec![
                (b":method".to_vec(), b"GET".to_vec()),
                (b":path".to_vec(), b"/".to_vec()),
                (b":scheme".to_vec(), b"https".to_vec()),
                (b":authority".to_vec(), b"h.test".to_vec()),
                (b"x-foo".to_vec(), b"bar".to_vec()),
            ]
        );
    }

    // Huffman-coded value + a multi-byte QPACK integer (static name index 31 needs a
    // continuation byte past the 4-bit prefix).
    #[test]
    fn qpack_decode_huffman_and_long_index() {
        let mut val = Vec::new();
        hj_h2::hpack::huffman::encode(&mut val, b"gzip, deflate, br");
        let mut buf = vec![0x00, 0x00];
        buf.push(0x50 | 0x0f); // Literal w/ Name Ref, static, index prefix maxed (15)
        buf.push(31 - 15); // continuation: index 31 (accept-encoding)
        buf.push(0x80 | val.len() as u8); // value: H=1, len
        buf.extend_from_slice(&val);
        let hdrs = qpack_decode(&buf).expect("decode");
        assert_eq!(
            hdrs,
            vec![(b"accept-encoding".to_vec(), b"gzip, deflate, br".to_vec())]
        );
    }

    #[test]
    fn qpack_huffman_expansion_is_bounded_during_decode() {
        let value = vec![b'a'; 1024];
        let mut encoded = Vec::new();
        hj_h2::hpack::huffman::encode(&mut encoded, &value);
        assert!(encoded.len() < value.len());

        let mut field = vec![0x00, 0x00];
        field.push(0x50 | 0x0f);
        field.push(31 - 15); // static name index 31 = accept-encoding
        qpack_int(&mut field, 0x80, 7, encoded.len() as u64);
        field.extend_from_slice(&encoded);
        let decoded_size = b"accept-encoding".len() + value.len() + 32;
        assert!(qpack_decode_limited(&field, decoded_size).is_some());
        assert!(qpack_decode_limited(&field, decoded_size - 1).is_none());
    }

    /// (#287) The response encoder's static-table forms (indexed field line,
    /// literal with name reference) must decode back to exactly the input head
    /// — checked against the in-tree decoder, which already decodes every real
    /// client's use of those forms — and must actually shrink the wire bytes
    /// vs the old literal-only encoding.
    #[test]
    fn qpack_response_static_references_roundtrip_and_shrink() {
        fn read_vi(buf: &[u8], pos: &mut usize) -> u64 {
            let b0 = buf[*pos];
            let len = 1usize << (b0 >> 6);
            let mut v = (b0 & 0x3f) as u64;
            for i in 1..len {
                v = (v << 8) | buf[*pos + i] as u64;
            }
            *pos += len;
            v
        }

        let mut headers = http::HeaderMap::new();
        // Exact (name, value) static hits -> indexed field lines.
        headers.insert("content-encoding", "gzip".parse().unwrap());
        headers.insert("accept-ranges", "bytes".parse().unwrap());
        headers.insert("content-type", "text/html; charset=utf-8".parse().unwrap());
        // Known name, novel value -> literal with name reference.
        headers.insert("etag", "\"abc123\"".parse().unwrap());
        headers.insert("content-length", "152034".parse().unwrap());
        // Unknown name -> literal with literal name (unchanged form).
        headers.insert("x-litespeed-cache", "hit".parse().unwrap());

        // #626: field-section size accounting (name+value+32 per field).
        assert_eq!(
            h3_field_section_size(http::StatusCode::OK, &http::HeaderMap::new()),
            32 + 7 + 3
        );
        assert!(
            h3_field_section_size(http::StatusCode::OK, &headers)
                > h3_field_section_size(http::StatusCode::OK, &http::HeaderMap::new())
        );

        let frame = encode_h3_headers_frame(http::StatusCode::OK, &headers);
        let mut pos = 0usize;
        assert_eq!(read_vi(&frame, &mut pos), 0x01, "HEADERS frame type");
        let flen = read_vi(&frame, &mut pos) as usize;
        let field = &frame[pos..pos + flen];
        assert_eq!(pos + flen, frame.len());

        let decoded = qpack_decode(field).expect("decoder accepts our static references");
        let mut expect = vec![(b":status".to_vec(), b"200".to_vec())];
        for (n, v) in &headers {
            expect.push((n.as_str().as_bytes().to_vec(), v.as_bytes().to_vec()));
        }
        assert_eq!(decoded, expect, "byte-exact head after roundtrip");

        let mut literal_only = vec![0x00, 0x00];
        qpack_literal(&mut literal_only, b":status", b"200");
        for (n, v) in &headers {
            qpack_literal(&mut literal_only, n.as_str().as_bytes(), v.as_bytes());
        }
        assert!(
            field.len() < literal_only.len(),
            "static references shrink the field section ({} vs {})",
            field.len(),
            literal_only.len()
        );
    }

    // A dynamic-table reference (we advertise capacity 0) must be rejected, not misdecoded.
    #[test]
    fn qpack_decode_rejects_dynamic() {
        let buf = vec![0x00, 0x00, 0x80 | 5]; // Indexed, T=dynamic (bit6=0)
        assert!(qpack_decode(&buf).is_none());
    }

    /// Regression (#588): a nonzero Required Insert Count (or Delta Base)
    /// names dynamic state we do not have; it must not decode as static lines.
    #[test]
    fn qpack_decode_rejects_nonzero_insert_count() {
        // RIC=1, Delta=0, then a valid static indexed line (:method: GET = 17|0xc0).
        let buf = vec![0x01, 0x00, 0xc0 | 17];
        assert!(qpack_decode(&buf).is_none());
        // RIC=0 but Delta Base magnitude 1.
        let buf = vec![0x00, 0x01, 0xc0 | 17];
        assert!(qpack_decode(&buf).is_none());
        // The zero-prefix form still decodes.
        let buf = vec![0x00, 0x00, 0xc0 | 17];
        assert!(qpack_decode(&buf).is_some());
    }

    #[test]
    fn qpack_decoded_field_section_obeys_configured_limit() {
        let mut buf = vec![0x00, 0x00];
        qpack_literal(&mut buf, b"x-name", b"expanded-value");
        let decoded_size = 6 + 14 + 32;
        assert!(qpack_decode_limited(&buf, decoded_size).is_some());
        assert!(qpack_decode_limited(&buf, decoded_size - 1).is_none());
    }

    #[test]
    fn live_header_limit_counts_decoded_fields_not_compressed_bytes() {
        const LIVE_HEADER_LIMIT: usize = 16_380;

        let mut exact = vec![0x00, 0x00];
        qpack_literal(&mut exact, b"x", &vec![b'a'; LIVE_HEADER_LIMIT - 1 - 32]);
        assert_eq!(
            qpack_decode_limited(&exact, LIVE_HEADER_LIMIT)
                .expect("exact decoded boundary")
                .1,
            LIVE_HEADER_LIMIT
        );

        let mut over = vec![0x00, 0x00];
        qpack_literal(&mut over, b"x", &vec![b'a'; LIVE_HEADER_LIMIT - 1 - 31]);
        assert!(qpack_decode_limited(&over, LIVE_HEADER_LIMIT).is_none());

        let mut compressed = vec![0x00, 0x00];
        let decoded_per_field = b":method".len() + b"GET".len() + 32;
        for _ in 0..=(LIVE_HEADER_LIMIT / decoded_per_field) {
            compressed.push(0xc0 | 17); // static-indexed :method=GET
        }
        assert!(compressed.len() < 512, "wire block remains small");
        assert!(
            qpack_decode_limited(&compressed, LIVE_HEADER_LIMIT).is_none(),
            "a compact field block whose decoded list is oversized must be rejected"
        );
    }

    // Epoch guard: a spawned request's response is written back only when its connection
    // still exists AND its epoch matches. quinn-proto reuses ConnectionHandle indices after a
    // connection drains, so a stale completion (handle reused by a newer connection, or the
    // connection gone) must be dropped — never cross-written to the wrong connection.
    #[test]
    fn completion_epoch_guard_drops_stale() {
        let mut h3: FxConnMap<H3State> = FxConnMap::default();
        let hd = ConnectionHandle(7);
        h3.insert(
            hd,
            H3State {
                epoch: 42,
                ..Default::default()
            },
        );
        // Same handle + same epoch → live (write back).
        assert!(completion_is_live(&h3, hd, 42));
        // Same handle, OLD epoch → handle was reused by a newer connection → drop.
        assert!(!completion_is_live(&h3, hd, 41));
        // Unknown handle (connection drained/removed) → drop.
        assert!(!completion_is_live(&h3, ConnectionHandle(99), 42));
        h3.get_mut(&hd).unwrap().rejected = true;
        assert!(
            !completion_is_live(&h3, hd, 42),
            "a protocol-closed connection must drop late backend completions"
        );
    }

    #[test]
    fn stop_sending_on_each_local_critical_stream_closes_and_cancels_requests() {
        let control = StreamId::new(quinn_proto::Side::Server, Dir::Uni, 0);
        let encoder = StreamId::new(quinn_proto::Side::Server, Dir::Uni, 1);
        let decoder = StreamId::new(quinn_proto::Side::Server, Dir::Uni, 2);

        for stopped in [control, encoder, decoder] {
            let request = StreamId::new(quinn_proto::Side::Client, Dir::Bi, 0);
            let token = CancellationToken::new();
            let mut state = H3State {
                control_setup: true,
                control_stream: Some(control),
                qpack_encoder_stream: Some(encoder),
                qpack_decoder_stream: Some(decoder),
                ..Default::default()
            };
            state
                .request_cancellations
                .insert(request, Some(token.clone()));

            let error = reject_stopped_local_critical_stream(&mut state, stopped)
                .expect("every local control/QPACK stream is critical");

            assert_eq!(error.code, H3_CLOSED_CRITICAL_STREAM);
            assert!(state.rejected);
            assert!(state.request_cancellations.is_empty());
            assert!(token.is_cancelled());
        }
    }

    #[test]
    fn h3_config_accessor_observes_reload_changes() {
        use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};

        let cap = Arc::new(AtomicU32::new(2));
        let header = Arc::new(AtomicUsize::new(16_380));
        let body = Arc::new(AtomicUsize::new(100 * 1024 * 1024));
        let timeout_secs = Arc::new(AtomicU64::new(30));
        let cap_read = cap.clone();
        let header_read = header.clone();
        let body_read = body.clone();
        let timeout_read = timeout_secs.clone();
        let runtime = H3RuntimeConfig::new(
            move || {
                (
                    H3RequestConfig::new(
                        H3RequestLimits::new(
                            header_read.load(Ordering::Relaxed),
                            body_read.load(Ordering::Relaxed),
                        ),
                        Some(Duration::from_secs(timeout_read.load(Ordering::Relaxed))),
                    ),
                    cap_read.load(Ordering::Relaxed),
                )
            },
            Arc::new(AtomicU64::new(0)),
            Arc::new(hj_core::budget::BodyBufferBudget::new(
                hj_core::budget::DEFAULT_BODY_BUFFER_MEM,
            )),
        );
        assert_eq!(runtime.max_connections(), 2);
        assert_eq!(runtime.request_limits().max_header_bytes, 16_380);
        assert_eq!(
            runtime.request_config().timeout,
            Some(Duration::from_secs(30))
        );
        cap.store(7, Ordering::Relaxed);
        header.store(8_192, Ordering::Relaxed);
        body.store(32 * 1024 * 1024, Ordering::Relaxed);
        timeout_secs.store(45, Ordering::Relaxed);
        assert_eq!(runtime.max_connections(), 7);
        assert_eq!(runtime.request_limits().max_header_bytes, 8_192);
        assert_eq!(runtime.request_limits().max_body_bytes, 32 * 1024 * 1024);
        assert_eq!(
            runtime.request_config().timeout,
            Some(Duration::from_secs(45))
        );
    }

    #[tokio::test]
    async fn accepted_quic_view_pins_limits_and_dispatch_generation() {
        use crate::serving_generation::ServingView;
        use std::sync::atomic::Ordering;
        let root = std::env::temp_dir().join(format!(
            "hj-quic-generation-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&root).unwrap();
        let initial = crate::pipeline::e2e::build_state(root.clone());
        let server_root = initial.server.server_root.clone();
        let holder = Arc::new(arc_swap::ArcSwap::from(initial.clone()));
        let runtime = H3RuntimeConfig::new(
            || {
                (
                    H3RequestConfig::new(H3RequestLimits::new(1, 1), Some(Duration::from_secs(1))),
                    8,
                )
            },
            Arc::new(AtomicU64::new(0)),
            initial.body_budget.clone(),
        )
        .with_serving_view(ServingView::new(holder.clone()));
        let permit = || {
            crate::uring::ConnectionPermit::try_acquire(runtime.active_conns.clone(), 8).unwrap()
        };
        let mut early = runtime.accepted_state(permit(), 1);
        let accepted_at = Instant::now();
        let first_stream = StreamId::new(quinn_proto::Side::Client, Dir::Bi, 0);
        let first_snapshot = early.request_snapshot(runtime.request_config());
        assert!(Arc::ptr_eq(
            &first_snapshot.generation.as_ref().unwrap().0,
            &initial
        ));
        early.track_request_stream(first_stream, accepted_at, first_snapshot);
        let mut application =
            crate::state::ServerState::reload(&initial, initial.server.clone()).unwrap();
        Arc::get_mut(&mut application)
            .unwrap()
            .serve_config
            .max_req_body_size = 512;
        Arc::get_mut(&mut application)
            .unwrap()
            .serve_config
            .header_read_timeout = Some(Duration::from_secs(11));
        holder.store(application.clone());
        let request_snapshot = early.request_snapshot(runtime.request_config());
        assert_eq!(request_snapshot.config.limits.max_body_bytes, 512);
        assert_eq!(
            request_snapshot.config.timeout,
            application.serve_config.header_read_timeout
        );
        assert!(Arc::ptr_eq(
            &request_snapshot.generation.as_ref().unwrap().0,
            &application
        ));
        let second_stream = StreamId::new(quinn_proto::Side::Client, Dir::Bi, 1);
        early.track_request_stream(second_stream, accepted_at, request_snapshot.clone());
        let retained = early
            .inflight_requests
            .get(&first_stream)
            .and_then(|r| r.snapshot.as_ref())
            .unwrap();
        assert_eq!(
            retained.config.limits.max_body_bytes,
            initial.serve_config.max_req_body_size
        );
        assert_eq!(
            retained.config.timeout,
            initial.serve_config.header_read_timeout
        );
        assert!(Arc::ptr_eq(
            &retained.generation.as_ref().unwrap().0,
            &initial
        ));
        assert!(Arc::ptr_eq(
            &early
                .inflight_requests
                .get(&second_stream)
                .and_then(|r| r.snapshot.as_ref())
                .unwrap()
                .generation
                .as_ref()
                .unwrap()
                .0,
            &application
        ));
        let dispatched_snapshot = take_request_for_dispatch(&mut early, first_stream)
            .snapshot
            .expect("accepted stream keeps its snapshot");
        assert_eq!(
            dispatched_snapshot.config.limits.max_body_bytes,
            initial.serve_config.max_req_body_size
        );
        assert!(Arc::ptr_eq(
            &dispatched_snapshot.generation.unwrap().0,
            &initial
        ));
        assert!(!early.inflight_requests.contains_key(&first_stream));
        let later = runtime.accepted_state(permit(), 2);
        let mut replacement =
            crate::state::ServerState::reload(&application, application.server.clone()).unwrap();
        Arc::get_mut(&mut replacement).unwrap().trust_epoch = Arc::new(());
        Arc::get_mut(&mut replacement)
            .unwrap()
            .serve_config
            .max_req_body_size = 4096;
        Arc::get_mut(&mut replacement)
            .unwrap()
            .serve_config
            .header_read_timeout = Some(Duration::from_secs(22));
        holder.store(replacement);
        let old_snapshot = early.request_snapshot(runtime.request_config());
        assert_eq!(
            old_snapshot.config.limits.max_body_bytes,
            initial.serve_config.max_req_body_size
        );
        assert_eq!(
            old_snapshot.config.timeout,
            initial.serve_config.header_read_timeout
        );
        assert!(Arc::ptr_eq(&old_snapshot.generation.unwrap().0, &initial));
        let later_snapshot = later.request_snapshot(runtime.request_config());
        assert_eq!(later_snapshot.config.limits.max_body_bytes, 512);
        assert_eq!(
            later_snapshot.config.timeout,
            application.serve_config.header_read_timeout
        );
        assert!(Arc::ptr_eq(
            &later_snapshot.generation.unwrap().0,
            &application
        ));

        // Decode a real H3 HEADERS frame and prove the generation selected before
        // publication travels through dispatch, rather than reloading live state.
        let seen = Arc::new(AtomicU64::new(0));
        let observed = seen.clone();
        let bridge = crate::uring::bridge::spawn_on_current(2, move |_req, ctx| {
            observed.store(
                ctx.request_generation.as_ref().unwrap().0.generation,
                Ordering::SeqCst,
            );
            async { http::Response::new(hj_core::Body::Empty) }
        });
        let fields = literal_qpack_fields(&[
            (b":method", b"GET"),
            (b":scheme", b"https"),
            (b":authority", b"canon.test"),
            (b":path", b"/"),
        ]);
        let mut wire = Vec::new();
        write_varint(&mut wire, 1);
        write_varint(&mut wire, fields.len() as u64);
        wire.extend(fields);
        let (frames, body) = received_request(&wire);
        let _response = handle_h3_request(
            frames,
            body,
            None,
            false,
            None,
            None,
            "127.0.0.1:32000".parse().unwrap(),
            "127.0.0.1:8443".parse().unwrap(),
            &bridge,
            crate::uring::ClientAuth::None,
            request_snapshot.config.limits,
            request_snapshot.generation,
            None,
            None,
            Default::default(),
        )
        .await;
        assert_eq!(seen.load(Ordering::SeqCst), application.generation);
        reclaim_buffered_requests(&mut early);
        assert!(early.inflight_requests.is_empty());
        assert!(early.request_deadlines.is_empty());
        drop(early);
        drop(later);
        assert_eq!(runtime.active_conns.load(Ordering::SeqCst), 0);
        std::fs::remove_dir_all(root).unwrap();
        crate::pipeline::e2e::remove_root(server_root);
    }

    #[tokio::test]
    async fn quic_policy_publication_is_coherent_and_preserves_old_views() {
        use crate::serving_generation::ServingView;

        let root = std::env::temp_dir().join(format!(
            "hj-quic-policy-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&root).unwrap();
        let initial = crate::pipeline::e2e::build_state(root.clone());
        let server_root = initial.server.server_root.clone();
        let holder = Arc::new(arc_swap::ArcSwap::from(initial.clone()));
        let old = PreparedQuicPolicy::prepare(
            ServingView::new(holder.clone()),
            self_signed_config().unwrap(),
            crate::uring::ClientAuth::None,
        )
        .unwrap();
        let old_policy = old.0.clone();
        let handle = QuicReloadHandle::new(old);

        let mut candidate =
            crate::state::ServerState::reload(&initial, initial.server.clone()).unwrap();
        Arc::get_mut(&mut candidate).unwrap().trust_epoch = Arc::new(());
        let replacement = PreparedQuicPolicy::prepare(
            ServingView::candidate(holder.clone(), candidate.clone()),
            self_signed_config().unwrap(),
            crate::uring::ClientAuth::Required,
        )
        .unwrap();
        let replacement_policy = replacement.0.clone();

        assert!(
            old_policy
                .serving_view
                .as_ref()
                .unwrap()
                .is_current_trust_epoch()
        );
        assert!(
            !replacement_policy
                .serving_view
                .as_ref()
                .unwrap()
                .is_current_trust_epoch()
        );
        holder.store(candidate.clone());
        assert!(
            !old_policy
                .serving_view
                .as_ref()
                .unwrap()
                .is_current_trust_epoch()
        );
        assert!(
            replacement_policy
                .serving_view
                .as_ref()
                .unwrap()
                .is_current_trust_epoch()
        );

        handle.publish(replacement);
        let published = handle.load_full();
        assert!(Arc::ptr_eq(&published, &replacement_policy));
        assert!(published.client_auth.required());
        assert!(Arc::ptr_eq(
            &published.serving_view.as_ref().unwrap().load_full(),
            &candidate
        ));
        assert!(Arc::ptr_eq(
            &old_policy.serving_view.as_ref().unwrap().load_full(),
            &initial
        ));

        std::fs::remove_dir_all(root).unwrap();
        crate::pipeline::e2e::remove_root(server_root);
    }

    #[test]
    fn reuseport_server_disables_connection_migration() {
        // Socket initialization in another test can update the same process-wide flag.
        if crate::uring::tests::ran_in_child(
            "uring::h3::tests::h3_codec_tests::reuseport_server_disables_connection_migration",
        ) {
            return;
        }
        let prev = H3_DCID_CBPF_ACTIVE.swap(false, std::sync::atomic::Ordering::SeqCst);
        let config_off = server_config(self_signed_config().unwrap()).unwrap();
        assert!(
            format!("{config_off:?}").contains("migration: false"),
            "per-core reuseport endpoints without DCID cBPF must disable migration"
        );
        H3_DCID_CBPF_ACTIVE.store(true, std::sync::atomic::Ordering::SeqCst);
        let config_on = server_config(self_signed_config().unwrap()).unwrap();
        H3_DCID_CBPF_ACTIVE.store(prev, std::sync::atomic::Ordering::SeqCst);
        assert!(
            format!("{config_on:?}").contains("migration: true"),
            "DCID cBPF steering enables safe QUIC connection migration"
        );
    }

    #[test]
    fn split_control_stream_delivery_parses_peer_settings() {
        let id = StreamId::new(quinn_proto::Side::Client, Dir::Uni, 0);
        let mut payload = Vec::new();
        write_varint(&mut payload, 0x01);
        write_varint(&mut payload, 0);
        write_varint(&mut payload, 0x06);
        write_varint(&mut payload, 16_380);
        write_varint(&mut payload, 0x08);
        write_varint(&mut payload, 1);

        let mut wire = Vec::new();
        write_varint(&mut wire, 0x00);
        write_varint(&mut wire, 0x04);
        write_varint(&mut wire, payload.len() as u64);
        wire.extend_from_slice(&payload);

        let mut state = H3State::default();
        let mut stream = PeerUniStream::default();
        for byte in wire.chunks(1) {
            consume_peer_uni(&mut state, id, &mut stream, byte).unwrap();
        }
        assert_eq!(state.peer_control, Some(id));
        assert_eq!(
            state.peer_settings,
            Some(PeerSettings {
                qpack_max_table_capacity: Some(0),
                max_field_section_size: Some(16_380),
                enable_connect_protocol: Some(1),
                ..Default::default()
            })
        );
    }

    #[test]
    fn duplicate_and_closed_critical_streams_are_connection_errors() {
        let control = StreamId::new(quinn_proto::Side::Client, Dir::Uni, 0);
        let duplicate = StreamId::new(quinn_proto::Side::Client, Dir::Uni, 1);
        let encoder = StreamId::new(quinn_proto::Side::Client, Dir::Uni, 2);
        let mut state = H3State::default();
        let mut first = PeerUniStream::default();
        consume_peer_uni(&mut state, control, &mut first, &[0x00, 0x04, 0x00]).unwrap();

        let mut second = PeerUniStream::default();
        let error = consume_peer_uni(&mut state, duplicate, &mut second, &[0x00]).unwrap_err();
        assert_eq!(error.code, H3_STREAM_CREATION_ERROR);
        assert_eq!(
            finish_peer_uni(&first).unwrap_err().code,
            H3_CLOSED_CRITICAL_STREAM
        );

        let mut qpack = PeerUniStream::default();
        consume_peer_uni(&mut state, encoder, &mut qpack, &[0x02]).unwrap();
        assert_eq!(
            finish_peer_uni(&qpack).unwrap_err().code,
            H3_CLOSED_CRITICAL_STREAM
        );

        let unknown = StreamId::new(quinn_proto::Side::Client, Dir::Uni, 3);
        let mut extension = PeerUniStream::default();
        consume_peer_uni(&mut state, unknown, &mut extension, &[0x21, 1, 2, 3]).unwrap();
        assert!(finish_peer_uni(&extension).is_ok());

        // RFC 9114 §6.2: closed or reset before its type arrived is not an error.
        assert!(finish_peer_uni(&PeerUniStream::default()).is_ok());
    }

    #[test]
    fn duplicate_settings_frames_and_identifiers_are_rejected() {
        let id = StreamId::new(quinn_proto::Side::Client, Dir::Uni, 0);
        let mut state = H3State::default();
        let mut stream = PeerUniStream::default();
        consume_peer_uni(&mut state, id, &mut stream, &[0x00, 0x04, 0x00]).unwrap();
        assert_eq!(
            consume_peer_uni(&mut state, id, &mut stream, &[0x04, 0x00])
                .unwrap_err()
                .code,
            H3_FRAME_UNEXPECTED
        );

        let mut state = H3State::default();
        let mut stream = PeerUniStream::default();
        let duplicate_identifier = [0x00, 0x04, 0x04, 0x06, 0x01, 0x06, 0x02];
        assert_eq!(
            consume_peer_uni(&mut state, id, &mut stream, &duplicate_identifier)
                .unwrap_err()
                .code,
            H3_SETTINGS_ERROR
        );

        let mut state = H3State::default();
        let mut stream = PeerUniStream::default();
        let mut excessive = vec![0x00, 0x04];
        write_varint(&mut excessive, (MAX_SETTINGS_PAYLOAD + 1) as u64);
        assert_eq!(
            consume_peer_uni(&mut state, id, &mut stream, &excessive)
                .unwrap_err()
                .code,
            H3_EXCESSIVE_LOAD
        );
    }

    /// #1500: a browser sends PRIORITY_UPDATE for as long as its connection lives. Only a
    /// run of 10,000 frames without a request is a flood.
    #[test]
    fn the_control_frame_limit_counts_since_the_last_request() {
        const PRIORITY_UPDATE: [u8; 6] = [0x80, 0x0f, 0x07, 0x00, 0x01, 0x00];
        let id = StreamId::new(quinn_proto::Side::Client, Dir::Uni, 0);
        for requests in [true, false] {
            let mut state = H3State::default();
            let mut stream = PeerUniStream::default();
            consume_peer_uni(&mut state, id, &mut stream, &[0x00, 0x04, 0x00]).unwrap();
            let sent = (0..10_100)
                .take_while(|sent| {
                    if requests && sent % 100 == 0 {
                        state.next_request_stream_index += 1;
                    }
                    consume_peer_uni(&mut state, id, &mut stream, &PRIORITY_UPDATE).is_ok()
                })
                .count();
            assert_eq!(sent, if requests { 10_100 } else { 10_000 });
        }
    }

    #[test]
    fn h3_connection_permit_lives_through_bounded_drain() {
        use std::sync::atomic::Ordering;

        let active = Arc::new(AtomicU64::new(0));
        let permit = crate::uring::ConnectionPermit::try_acquire(active.clone(), 1).unwrap();
        let handle = ConnectionHandle(1);
        let request = StreamId::new(quinn_proto::Side::Client, Dir::Bi, 0);
        let mut state = H3State {
            _connection_permit: Some(permit),
            ..Default::default()
        };
        state.inflight_requests.entry(request).or_default();
        let mut states = FxConnMap::default();
        states.insert(handle, state);

        assert!(!h3_drain_complete(&states, 1, true));
        assert_eq!(active.load(Ordering::Relaxed), 1);
        states.get_mut(&handle).unwrap().inflight_requests.clear();
        assert!(h3_drain_complete(&states, 0, true));
        assert_eq!(
            active.load(Ordering::Relaxed),
            1,
            "the shared gauge remains held until the drained connection state is dropped"
        );
        drop(states);
        assert_eq!(active.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn required_client_certificate_eligibility_matches_tcp_rules() {
        let public: SocketAddr = "203.0.113.10:443".parse().unwrap();
        let loopback: SocketAddr = "127.0.0.1:443".parse().unwrap();
        assert!(h3_client_eligible(false, false, public));
        assert!(h3_client_eligible(true, true, public));
        assert!(!h3_client_eligible(true, false, public));
        assert!(h3_client_eligible(true, false, loopback));

        let empty: Vec<rustls::pki_types::CertificateDer<'static>> = Vec::new();
        assert!(!certificate_chain_present(&empty));
        let present = vec![rustls::pki_types::CertificateDer::from(vec![1u8])];
        assert!(certificate_chain_present(&present));
    }

    /// Feed `stream` to `counter` in `chunk`-byte reads, as the receive path does.
    fn consume_in_chunks(
        counter: &mut H3FrameCounter,
        stream: &[u8],
        chunk: usize,
        limits: H3RequestLimits,
    ) -> Result<(), RequestFrameError> {
        let mut body = Vec::new();
        for piece in stream.chunks(chunk) {
            counter.consume(piece, &mut body, limits)?;
        }
        Ok(())
    }

    /// The receive path's state for a whole request stream delivered at once.
    fn received_request(wire: &[u8]) -> (H3FrameCounter, Vec<u8>) {
        let mut frames = H3FrameCounter::default();
        let mut body = Vec::new();
        frames
            .consume(wire, &mut body, H3RequestLimits::new(64 * 1024, 64 * 1024))
            .expect("a well-framed request stream");
        (frames, body)
    }

    #[test]
    fn incremental_frame_counter_enforces_independent_limits() {
        let limits = H3RequestLimits {
            max_header_bytes: 4,
            max_body_bytes: 5,
            max_request_wire_bytes: 32,
            max_connection_bytes: 64,
        };
        let mut valid = Vec::new();
        write_varint(&mut valid, 0x01);
        write_varint(&mut valid, 4);
        valid.extend_from_slice(b"head");
        write_varint(&mut valid, 0x00);
        write_varint(&mut valid, 5);
        valid.extend_from_slice(b"12345");
        let mut counter = H3FrameCounter::default();
        assert!(consume_in_chunks(&mut counter, &valid, 1, limits).is_ok());
        assert_eq!(counter.header_bytes, 4);
        assert_eq!(counter.body_bytes, 5);

        let mut header_too_large = H3FrameCounter::default();
        assert_eq!(
            header_too_large.consume(&[0x01, 5], &mut Vec::new(), limits),
            Err(RequestFrameError::HeadersTooLarge)
        );
        let mut body_too_large = H3FrameCounter::default();
        assert_eq!(
            body_too_large.consume(&[0x00, 6], &mut Vec::new(), limits),
            Err(RequestFrameError::Limit)
        );
    }

    #[test]
    fn forbidden_request_frames_are_rejected_even_when_split() {
        let limits = H3RequestLimits::new(64, 64);
        for frame_type in [0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0d] {
            let mut stream = Vec::new();
            write_varint(&mut stream, 0x01);
            write_varint(&mut stream, 2);
            stream.extend_from_slice(&[0x00, 0x00]);
            write_varint(&mut stream, frame_type);
            write_varint(&mut stream, 0);
            assert!(
                matches!(
                    parse_h3_request(stream),
                    Err(H3RequestParseError::UnexpectedFrame)
                ),
                "frame type {frame_type:#x} must be forbidden on requests"
            );

            let mut encoded = Vec::new();
            write_varint(&mut encoded, frame_type);
            write_varint(&mut encoded, 0);
            let mut counter = H3FrameCounter::default();
            let split = encoded.len() - 1;
            assert!(consume_in_chunks(&mut counter, &encoded[..split], 1, limits).is_ok());
            assert_eq!(
                counter.consume(&encoded[split..], &mut Vec::new(), limits),
                Err(RequestFrameError::Unexpected)
            );
        }

        let extension = vec![0x01, 0x02, 0x00, 0x00, 0x21, 0x00];
        assert!(parse_h3_request(extension).is_ok());
    }

    #[test]
    fn frames_without_progress_are_bounded_per_request() {
        let limits = H3RequestLimits::new(1024, 1 << 20);
        let head = request_stream(&UPLOAD_HEAD, &[]);
        let flood = |frame: &[u8], count: usize| {
            let mut stream = head.clone();
            for _ in 0..count {
                stream.extend_from_slice(frame);
            }
            let mut counter = H3FrameCounter::default();
            consume_in_chunks(&mut counter, &stream, 7, limits)
        };
        let budget = H3_NO_PROGRESS_FRAMES as usize;
        // Empty DATA, empty HEADERS (after the head and trailers) and grease frames.
        for frame in [&[0x00, 0x00][..], &[0x21, 0x01, b'x'], &[0x40, 0x21, 0x00]] {
            assert_eq!(flood(frame, budget), Ok(()), "{frame:?}");
            assert_eq!(
                flood(frame, budget + 1),
                Err(RequestFrameError::ExcessiveLoad),
                "{frame:?}"
            );
        }
        let mut headers = head.clone();
        headers.extend_from_slice(&[0x01, 0x00]);
        for _ in 0..budget {
            headers.extend_from_slice(&[0x01, 0x00]);
        }
        assert_eq!(
            H3FrameCounter::default().consume(&headers, &mut Vec::new(), limits),
            Err(RequestFrameError::ExcessiveLoad)
        );
        // DATA payload is progress: many small frames are only bounded by the body cap.
        let mut body = Vec::new();
        let mut counter = H3FrameCounter::default();
        let mut stream = request_stream(&upload_fields(None), &[]);
        for _ in 0..3 * budget {
            stream.extend_from_slice(&[0x00, 0x01, b'b']);
        }
        assert_eq!(counter.consume(&stream, &mut body, limits), Ok(()));
        assert_eq!(body.len(), 3 * budget);
    }

    #[test]
    fn live_request_limits_accept_exact_large_body_and_reject_plus_one() {
        const LIVE_HEADER_LIMIT: usize = 16_380;
        const LIVE_BODY_LIMIT: usize = 100 * 1024 * 1024;
        let limits = H3RequestLimits::new(LIVE_HEADER_LIMIT, LIVE_BODY_LIMIT);
        assert_eq!(limits.max_header_bytes, LIVE_HEADER_LIMIT);
        assert_eq!(limits.max_body_bytes, LIVE_BODY_LIMIT);
        assert_eq!(limits.max_connection_bytes, 4 * LIVE_BODY_LIMIT);

        let mut exact = Vec::new();
        write_varint(&mut exact, 0x01);
        write_varint(&mut exact, 2);
        exact.extend_from_slice(&[0x00, 0x00]);
        write_varint(&mut exact, 0x00);
        write_varint(&mut exact, LIVE_BODY_LIMIT as u64);
        let mut counter = H3FrameCounter::default();
        assert!(counter.consume(&exact, &mut Vec::new(), limits).is_ok());
        assert_eq!(counter.header_bytes, 2);
        assert_eq!(counter.body_bytes, LIVE_BODY_LIMIT);

        let mut body_over = Vec::new();
        write_varint(&mut body_over, 0x00);
        write_varint(&mut body_over, (LIVE_BODY_LIMIT + 1) as u64);
        assert_eq!(
            H3FrameCounter::default().consume(&body_over, &mut Vec::new(), limits),
            Err(RequestFrameError::Limit)
        );

        let mut header_exact = Vec::new();
        write_varint(&mut header_exact, 0x01);
        write_varint(&mut header_exact, LIVE_HEADER_LIMIT as u64);
        assert!(
            H3FrameCounter::default()
                .consume(&header_exact, &mut Vec::new(), limits)
                .is_ok()
        );
        let mut header_over = Vec::new();
        write_varint(&mut header_over, 0x01);
        write_varint(&mut header_over, (LIVE_HEADER_LIMIT + 1) as u64);
        assert_eq!(
            H3FrameCounter::default().consume(&header_over, &mut Vec::new(), limits),
            Err(RequestFrameError::HeadersTooLarge)
        );
    }

    /// A request stream: HEADERS with `fields`, then one DATA frame per `bodies` length.
    pub(super) fn request_stream(fields: &[(&[u8], &[u8])], bodies: &[usize]) -> Vec<u8> {
        let field = literal_qpack_fields(fields);
        let mut wire = Vec::new();
        write_varint(&mut wire, 0x01);
        write_varint(&mut wire, field.len() as u64);
        wire.extend(field);
        for (index, len) in bodies.iter().enumerate() {
            write_varint(&mut wire, 0x00);
            write_varint(&mut wire, *len as u64);
            wire.extend(std::iter::repeat_n(b'a' + index as u8, *len));
        }
        wire
    }

    pub(super) const UPLOAD_HEAD: [(&[u8], &[u8]); 4] = [
        (b":method", b"POST"),
        (b":scheme", b"https"),
        (b":authority", b"upload.test"),
        (b":path", b"/upload"),
    ];

    fn upload_fields(content_length: Option<&'static [u8]>) -> Vec<(&'static [u8], &'static [u8])> {
        let mut fields = UPLOAD_HEAD.to_vec();
        if let Some(length) = content_length {
            fields.push((b"content-length", length));
        }
        fields
    }

    #[test]
    fn declared_content_length_bounds_the_body_as_it_arrives() {
        let limits = H3RequestLimits::new(1024, 1024);
        let fields = upload_fields(Some(b"10"));
        for chunk in [1, 3, 7, usize::MAX] {
            // The second DATA frame header already overruns: refused before its payload.
            let overrun = request_stream(&fields, &[6, 5]);
            let mut counter = H3FrameCounter::default();
            assert_eq!(
                consume_in_chunks(&mut counter, &overrun, chunk, limits),
                Err(RequestFrameError::Malformed),
                "chunk={chunk}"
            );
            assert_eq!(counter.body_bytes, 6, "chunk={chunk}");

            let mut single = H3FrameCounter::default();
            assert_eq!(
                consume_in_chunks(&mut single, &request_stream(&fields, &[11]), chunk, limits),
                Err(RequestFrameError::Malformed),
                "chunk={chunk}"
            );

            let exact = request_stream(&fields, &[4, 6]);
            let mut counter = H3FrameCounter::default();
            assert!(consume_in_chunks(&mut counter, &exact, chunk, limits).is_ok());
            assert_eq!(counter.body_bytes, 10);
            assert_eq!(
                counter.inspected_content_length(),
                Some(Some(10)),
                "receive path validates QPACK + Content-Length without allocating decoded vecs (chunk={chunk})"
            );
            let parsed = parse_h3_request(exact).unwrap();
            assert!(qpack_decode_limited(&parsed.field, limits.max_header_bytes).is_some());
        }
        // A request without a body is never decoded on the receive path.
        let mut bodiless = H3FrameCounter::default();
        assert!(
            bodiless
                .consume(&request_stream(&fields, &[]), &mut Vec::new(), limits)
                .is_ok()
        );
        assert!(bodiless.inspected_content_length().is_none());
    }

    #[test]
    fn over_cap_body_is_too_large_only_once_its_head_decodes() {
        let limits = H3RequestLimits::new(1024, 16);
        let refused = |stream: Vec<u8>| {
            let mut counter = H3FrameCounter::default();
            consume_in_chunks(&mut counter, &stream, 5, limits)
        };
        assert_eq!(
            refused(request_stream(&upload_fields(Some(b"17")), &[1])),
            Err(RequestFrameError::TooLarge),
            "a declared length over the cap is refused at the first DATA frame"
        );
        assert_eq!(
            refused(request_stream(&upload_fields(None), &[10, 7])),
            Err(RequestFrameError::TooLarge),
            "an undeclared body is refused when it crosses the cap"
        );
        assert_eq!(
            refused(request_stream(&upload_fields(Some(b"16")), &[16])),
            Ok(())
        );
        let mut undecodable = Vec::new();
        write_varint(&mut undecodable, 0x01);
        write_varint(&mut undecodable, 2);
        undecodable.extend_from_slice(&[0x01, 0x00]); // nonzero Required Insert Count
        write_varint(&mut undecodable, 0x00);
        write_varint(&mut undecodable, 17);
        assert_eq!(refused(undecodable), Err(RequestFrameError::Limit));
        let mut headless = Vec::new();
        write_varint(&mut headless, 0x00);
        write_varint(&mut headless, 17);
        assert_eq!(refused(headless), Err(RequestFrameError::Limit));
    }

    fn numbered(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    #[test]
    fn retained_datagram_never_pins_or_moves_a_recv_slot() {
        let mut slots = recv_slots();
        let bases: Vec<*const u8> = recv_iovecs(&mut slots)
            .iter()
            .map(|iov| {
                assert_eq!(iov.len(), MAX_DATAGRAM);
                iov.as_ptr()
            })
            .collect();
        let first = numbered(2900);
        slots[0][..first.len()].copy_from_slice(&first);
        let mut segments: Vec<BytesMut> =
            received_segments(&slots[0][..first.len()], 1200).collect();
        let retained = segments.remove(1);
        drop(segments);

        // Pass 2 receives into the same slot memory while pass 1's segment is held.
        let again: Vec<*const u8> = recv_iovecs(&mut slots)
            .iter()
            .map(|iov| iov.as_ptr())
            .collect();
        assert_eq!(bases, again);
        slots[0].fill(0xee);
        assert_eq!(&retained[..], &first[1200..2400]);
        assert!(!slots[0].as_ptr_range().contains(&retained.as_ptr()));
    }

    #[test]
    fn retained_segment_owns_an_allocation_no_larger_than_its_message() {
        let message = numbered(2900);
        for (stride, kept, len) in [(1200, 1, 1200), (1200, 2, 500), (0, 0, 2900)] {
            let mut segments: Vec<BytesMut> = received_segments(&message, stride).collect();
            let retained = segments.remove(kept);
            drop(segments);
            let owned = retained
                .freeze()
                .try_into_mut()
                .expect("the retained segment is the sole owner of its allocation");
            assert_eq!(owned.len(), len);
            assert!(owned.capacity() <= message.len(), "stride={stride}");
            assert_eq!(owned.capacity(), len, "stride={stride}");
        }
    }

    #[test]
    fn gro_stride_split_yields_the_original_segment_bytes() {
        let message = numbered(2900);
        let split = |stride| -> Vec<Vec<u8>> {
            received_segments(&message, stride)
                .map(|segment| segment.to_vec())
                .collect()
        };
        assert_eq!(
            split(1200),
            vec![
                message[..1200].to_vec(),
                message[1200..2400].to_vec(),
                message[2400..].to_vec(),
            ]
        );
        for whole in [0, 2900, 4096] {
            assert_eq!(split(whole), vec![message.clone()], "stride={whole}");
        }
        assert_eq!(received_segments(&[], 1200).count(), 0);
    }

    #[test]
    fn rx_packet_arena_reclaims_dropped_packets_and_isolates_retained_slices() {
        let mut arena = RxPacketArena::default();
        let ack = [0x40u8; 64];
        let first = arena.stage(&ack);
        let first_ptr = first.as_ptr();
        drop(first);
        arena.reclaim_dirty();

        // 1,000 consecutive dropped ACK packets reuse the exact same backing address.
        for _ in 0..1000 {
            let pkt = arena.stage(&ack);
            assert_eq!(pkt.as_ptr(), first_ptr);
            assert_eq!(&pkt[..], &ack[..]);
            drop(pkt);
            arena.reclaim_dirty();
        }

        // Zero-gap mid-size buckets (`257..=512` -> b512, `513..=1024` -> b1024)
        // cover H3 request packets carrying User-Agent/Cookie/coalesced streams.
        for (len, cap_bound) in [(300usize, 512usize), (420, 512), (600, 1024)] {
            let mid = numbered(len);
            let p1 = arena.stage(&mid);
            let ptr1 = p1.as_ptr();
            drop(p1);
            arena.reclaim_dirty();

            let p2 = arena.stage(&mid);
            assert_eq!(p2.as_ptr(), ptr1);
            let retained_mid = p2.freeze();
            arena.reclaim_dirty();

            let p3 = arena.stage(&mid);
            assert_ne!(p3.as_ptr(), retained_mid.as_ptr());
            drop(p3);
            arena.reclaim_dirty();

            let owned_mid = retained_mid
                .try_into_mut()
                .expect("retained mid-size packet must be sole owner after arena reclaim");
            assert_eq!(&owned_mid[..], &mid[..]);
            assert!(owned_mid.capacity() <= cap_bound);
        }

        // Retaining a frozen slice forces reclaim_dirty() to release sole ownership
        // (<= 1536 B, never shared with the next packet).
        let payload = numbered(1200);
        let pkt = arena.stage(&payload);
        let retained = pkt.freeze();
        arena.reclaim_dirty();

        let next = arena.stage(&payload);
        assert_ne!(next.as_ptr(), retained.as_ptr());
        drop(next);
        arena.reclaim_dirty();

        let owned = retained
            .try_into_mut()
            .expect("retained packet must be sole owner after arena reclaim");
        assert_eq!(&owned[..], &payload[..]);
        assert!(owned.capacity() <= 1536);
    }

    #[test]
    fn aggregate_request_buffer_is_charged_and_reclaimed() {
        let limits = H3RequestLimits {
            max_header_bytes: 16,
            max_body_bytes: 16,
            max_request_wire_bytes: 32,
            max_connection_bytes: 10,
        };
        let first = StreamId::new(quinn_proto::Side::Client, Dir::Bi, 0);
        let second = StreamId::new(quinn_proto::Side::Client, Dir::Bi, 1);
        let mut st = H3State::default();
        for id in [first, second] {
            st.inflight_requests.entry(id).or_default();
        }
        assert!(append_request_bytes(&mut st, first, &[0x00, 4, 1, 2, 3, 4], limits).is_ok());
        assert_eq!(st.total_req_bytes.get(), 6);
        assert!(append_request_bytes(&mut st, second, &[0x00, 4, 5, 6, 7, 8], limits).is_err());
        assert_eq!(st.total_req_bytes.get(), 6);
        reclaim_request(&mut st, second);
        reclaim_request(&mut st, first);
        assert_eq!(st.total_req_bytes.get(), 0);
    }

    /// HEADERS with `refs` one-byte static references (`age: 0`), then `body` in one DATA frame.
    fn static_ref_request(refs: usize, body: &[u8]) -> Vec<u8> {
        let mut field = vec![0x00, 0x00];
        field.extend(std::iter::repeat_n(0xC0 | 2, refs));
        let mut wire = Vec::new();
        write_varint(&mut wire, 0x01);
        write_varint(&mut wire, field.len() as u64);
        wire.extend(field);
        write_varint(&mut wire, 0x00);
        write_varint(&mut wire, body.len() as u64);
        wire.extend_from_slice(body);
        wire
    }

    #[test]
    fn buffered_requests_are_charged_to_every_request_budget() {
        const REFS: usize = 455;
        let limits = H3RequestLimits::new(16_380, 1 << 20);
        let wire = static_ref_request(REFS, b"");
        let budget = Arc::new(hj_core::budget::BodyBufferBudget::new(1 << 20));
        let mut connections: Vec<H3State> = Vec::new();
        let mut accepted = 0usize;
        // 20 connections of 256 streams: zero-alloc receive inspection retains no
        // decoded `(Vec<u8>, Vec<u8>)` heap, so only wire bytes consume budget.
        'probe: for _ in 0..20 {
            let mut st = H3State {
                body_budget: Some(budget.clone()),
                ..Default::default()
            };
            for index in 0..256 {
                let id = StreamId::new(quinn_proto::Side::Client, Dir::Bi, index);
                st.inflight_requests.entry(id).or_default();
                if append_request_bytes(&mut st, id, &wire, limits).is_err() {
                    connections.push(st);
                    break 'probe;
                }
                let frames = &st.inflight_requests[&id].frames;
                assert_eq!(frames.inspected_content_length(), Some(None));
                assert_eq!(frames.charged, wire.len());
                accepted += 1;
            }
            connections.push(st);
        }
        assert!(accepted > 0);
        assert_eq!(budget.in_flight(), (accepted * wire.len()) as u64);
        let charged: usize = connections.iter().map(|st| st.total_req_bytes.get()).sum();
        assert_eq!(charged as u64, budget.in_flight());
        for st in &mut connections {
            reclaim_buffered_requests(st);
            assert_eq!(st.total_req_bytes.get(), 0);
        }
        assert_eq!(budget.in_flight(), 0);
    }

    #[test]
    fn a_request_charge_lasts_until_its_body_is_dropped() {
        let id = StreamId::new(quinn_proto::Side::Client, Dir::Bi, 0);
        let budget = Arc::new(hj_core::budget::BodyBufferBudget::new(1 << 20));
        let mut st = H3State {
            body_budget: Some(budget.clone()),
            ..Default::default()
        };
        st.inflight_requests.entry(id).or_default();
        let wire = static_ref_request(100, b"body");
        append_request_bytes(&mut st, id, &wire, H3RequestLimits::new(16_380, 1024)).unwrap();
        assert_eq!(
            st.inflight_requests[&id].frames.inspected_content_length(),
            Some(None)
        );
        assert_eq!(budget.in_flight(), wire.len() as u64);
        let taken = take_request_for_dispatch(&mut st, id);
        let charge = RequestChargeGuard {
            total: st.total_req_bytes.clone(),
            bytes: taken.frames.charged,
        };
        assert_eq!(st.total_req_bytes.get(), wire.len());
        let parsed = taken.frames.finish(taken.body, taken.lease).unwrap();
        assert_eq!(
            budget.in_flight(),
            wire.len() as u64,
            "the body keeps only its wire reservation"
        );
        drop(parsed);
        assert_eq!(budget.in_flight(), 0);
        drop(charge);
        assert_eq!(st.total_req_bytes.get(), 0);
    }

    #[test]
    fn finished_request_stays_charged_until_pipeline_task_releases_it() {
        let limits = H3RequestLimits {
            max_header_bytes: 16,
            max_body_bytes: 16,
            max_request_wire_bytes: 32,
            max_connection_bytes: 10,
        };
        let first = StreamId::new(quinn_proto::Side::Client, Dir::Bi, 0);
        let second = StreamId::new(quinn_proto::Side::Client, Dir::Bi, 1);
        let mut st = H3State::default();
        for id in [first, second] {
            st.inflight_requests.entry(id).or_default();
        }
        assert!(append_request_bytes(&mut st, first, &[0x00, 4, 1, 2, 3, 4], limits).is_ok());
        let dispatched = take_request_for_dispatch(&mut st, first);
        assert_eq!(dispatched.frames.charged, 6);
        assert_eq!(
            st.total_req_bytes.get(),
            6,
            "spawned ownership remains charged"
        );
        assert!(append_request_bytes(&mut st, second, &[0x00, 4, 5, 6, 7, 8], limits).is_err());
        reclaim_request(&mut st, second);
        let charge = RequestChargeGuard {
            total: st.total_req_bytes.clone(),
            bytes: dispatched.frames.charged,
        };
        drop(charge);
        assert_eq!(st.total_req_bytes.get(), 0);
        assert!(append_request_bytes(&mut st, second, &[0x00, 4, 5, 6, 7, 8], limits).is_ok());
    }

    #[test]
    fn global_request_budget_is_released_on_connection_loss_and_state_drop() {
        let limits = H3RequestLimits::new(16, 16);
        let id = StreamId::new(quinn_proto::Side::Client, Dir::Bi, 0);
        let budget = Arc::new(hj_core::budget::BodyBufferBudget::new(16));
        for explicit_loss in [false, true] {
            let mut st = H3State {
                body_budget: Some(budget.clone()),
                ..Default::default()
            };
            st.inflight_requests.entry(id).or_default();
            append_request_bytes(&mut st, id, &[0x00, 4, 1, 2, 3, 4], limits).unwrap();
            assert_eq!(budget.in_flight(), 6);
            if explicit_loss {
                // The same helper is called when quinn reports ConnectionLost.
                reclaim_buffered_requests(&mut st);
                assert_eq!(budget.in_flight(), 0);
                assert_eq!(st.total_req_bytes.get(), 0);
                assert!(st.inflight_requests.is_empty());
            }
            // Covers direct cancellation/error/drop as well as the drained map's
            // removal; explicit-loss followed by drop must not double-release.
            let mut states = FxConnMap::default();
            states.insert(ConnectionHandle(1), st);
            states.remove(&ConnectionHandle(1));
            assert_eq!(budget.in_flight(), 0);
            assert!(budget.try_acquire(16), "an unrelated upload must still fit");
            budget.release(16);
        }
    }

    #[test]
    fn reclaim_return_keeps_global_request_budget_until_bytes_drop() {
        let id = StreamId::new(quinn_proto::Side::Client, Dir::Bi, 0);
        let budget = Arc::new(hj_core::budget::BodyBufferBudget::new(16));
        let mut st = H3State {
            body_budget: Some(budget.clone()),
            ..Default::default()
        };
        st.inflight_requests.entry(id).or_default();
        append_request_bytes(
            &mut st,
            id,
            &[0x00, 4, 1, 2, 3, 4],
            H3RequestLimits::new(16, 16),
        )
        .unwrap();
        let bytes = reclaim_request(&mut st, id);
        assert_eq!(st.total_req_bytes.get(), 0);
        assert_eq!(
            budget.in_flight(),
            6,
            "smoke/reclaim callers still own these bytes"
        );
        drop(st);
        assert_eq!(budget.in_flight(), 6);
        drop(bytes);
        assert_eq!(budget.in_flight(), 0);
    }

    #[test]
    fn dispatched_body_retains_global_budget_through_compaction_and_cloning() {
        let id = StreamId::new(quinn_proto::Side::Client, Dir::Bi, 0);
        let budget = Arc::new(hj_core::budget::BodyBufferBudget::new(16));
        let mut st = H3State {
            body_budget: Some(budget.clone()),
            ..Default::default()
        };
        st.inflight_requests.entry(id).or_default();
        let wire = [0x01, 2, 0, 0, 0x00, 4, 1, 2, 3, 4];
        append_request_bytes(&mut st, id, &wire, H3RequestLimits::new(16, 16)).unwrap();
        let allocation = st.inflight_requests[&id].buf.as_ptr();
        let taken = take_request_for_dispatch(&mut st, id);
        assert_eq!(
            budget.in_flight(),
            10,
            "dispatch must transfer, never release/reacquire"
        );
        drop(st);
        let parsed = taken.frames.finish(taken.body, taken.lease).unwrap();
        assert_eq!(parsed.body.as_ref(), &[1, 2, 3, 4]);
        assert_eq!(
            parsed.body.as_ptr(),
            allocation,
            "dispatch must hand over the body the receive path compacted"
        );
        assert_eq!(
            budget.in_flight(),
            10,
            "the received wire bytes remain charged while the body lives"
        );
        assert!(!budget.try_acquire(7));
        let slice = parsed.body.slice(1..);
        drop(parsed);
        assert_eq!(budget.in_flight(), 10);
        drop(slice);
        assert_eq!(budget.in_flight(), 0);
    }

    #[test]
    fn malformed_dispatched_request_returns_global_budget() {
        let budget = Arc::new(hj_core::budget::BodyBufferBudget::new(16));
        let mut lease = hj_core::budget::BodyBufferLease::new(budget.clone());
        assert!(lease.reserve(3));
        // Truncated field section fails before any body is dispatched.
        let mut frames = H3FrameCounter::default();
        let mut body = Vec::new();
        frames
            .consume(&[0x01, 4, 0], &mut body, H3RequestLimits::new(16, 16))
            .unwrap();
        assert!(frames.finish(body, Some(lease)).is_none());
        assert_eq!(budget.in_flight(), 0);
    }

    #[test]
    fn response_egress_budget_is_global_per_connection_and_raii_released() {
        const MIB: usize = 1024 * 1024;
        let global = Arc::new(hj_core::budget::BodyBufferBudget::new(200 * MIB as u64));
        let first_connection = H3EgressBudget::new(global.clone());
        let second_connection = H3EgressBudget::new(global.clone());

        let first = first_connection
            .reserve(100 * MIB)
            .expect("one maximum cache response must fit");
        assert_eq!(global.in_flight(), 100 * MIB as u64);
        let extra = first_connection
            .reserve(28 * MIB)
            .expect("framing and a parallel response must fit at the connection cap");
        assert!(
            first_connection.reserve(1).is_none(),
            "one peer cannot exceed its 128 MiB retained-response cap"
        );
        assert!(
            second_connection.reserve(73 * MIB).is_none(),
            "independent peers still share the process-wide cap"
        );

        drop(first);
        assert!(second_connection.reserve(72 * MIB).is_some());
        drop(extra);
    }

    /// (#1229) A cached body is referenced, not copied: it counts against the connection that
    /// retains it, never against the budget every transport's fresh bodies draw from.
    #[test]
    fn a_shared_body_is_charged_to_its_connection_only() {
        const MIB: usize = 1024 * 1024;
        let global = Arc::new(hj_core::budget::BodyBufferBudget::new(MIB as u64));
        let connection = H3EgressBudget::new(global.clone());

        let lease = connection
            .reserve_with_shared(100, 100 * MIB)
            .expect("a shared body larger than the server-wide budget still fits");
        assert_eq!(global.in_flight(), 100);
        assert!(
            connection.reserve_with_shared(0, 29 * MIB).is_none(),
            "the connection cap still bounds what one peer can retain"
        );
        drop(lease);
        assert_eq!(global.in_flight(), 0);

        let owned = connection
            .reserve_with_shared(MIB, 0)
            .expect("fits exactly");
        assert_eq!(global.in_flight(), MIB as u64);
        assert!(connection.reserve_with_shared(1, 0).is_none());
        drop(owned);
    }

    /// End to end: a response whose body another owner keeps alive leaves the
    /// server-wide budget untouched; a body of its own is charged there.
    #[tokio::test]
    async fn h3_full_responses_charge_the_server_budget_only_for_owned_bodies() {
        let cached = Bytes::from(vec![b'c'; 8 * 1024]);
        let served = cached.clone();
        let shared_bridge =
            crate::uring::bridge::spawn_on_current(2, move |_req, _ctx: BridgeCtx| {
                let body = served.clone();
                async move { http::Response::new(hj_core::Body::Full(body)) }
            });
        let owned_bridge =
            crate::uring::bridge::spawn_on_current(2, |_req, _ctx: BridgeCtx| async {
                http::Response::new(hj_core::Body::Full(Bytes::from(vec![b'o'; 8 * 1024])))
            });
        let mut in_flight = Vec::new();
        for bridge in [&shared_bridge, &owned_bridge] {
            let global = Arc::new(hj_core::budget::BodyBufferBudget::new(1 << 20));
            let egress = H3EgressBudget::new(global.clone());
            let fields = literal_qpack_fields(&[
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"a.test"),
                (b":path", b"/"),
            ]);
            let mut wire = Vec::new();
            write_varint(&mut wire, 1);
            write_varint(&mut wire, fields.len() as u64);
            wire.extend(fields);
            let (frames, body) = received_request(&wire);
            let outcome = handle_h3_request(
                frames,
                body,
                None,
                false,
                None,
                None,
                "127.0.0.1:32000".parse().unwrap(),
                "127.0.0.1:8443".parse().unwrap(),
                bridge,
                crate::uring::ClientAuth::None,
                H3RequestLimits::new(4096, 4096),
                None,
                None,
                Some(egress.clone()),
                Default::default(),
            )
            .await;
            in_flight.push((global.in_flight(), egress.connection.in_flight()));
            drop(outcome);
            assert_eq!(
                global.in_flight(),
                0,
                "the lease is released with the response"
            );
        }
        let (shared_global, shared_connection) = in_flight[0];
        let (owned_global, owned_connection) = in_flight[1];
        assert!(shared_global < 1024, "only the head: {shared_global}");
        assert!(shared_connection >= 8 * 1024, "{shared_connection}");
        assert!(owned_global >= 8 * 1024, "{owned_global}");
        assert_eq!(owned_global, owned_connection);
        drop(cached);
    }

    #[tokio::test]
    async fn bridged_h3_requests_share_their_connections_response_budget() {
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let observed = seen.clone();
        let bridge = crate::uring::bridge::spawn_on_current(2, move |_req, ctx: BridgeCtx| {
            observed.lock().unwrap().push(ctx.response_budget.clone());
            async { http::Response::new(hj_core::Body::Empty) }
        });
        let global = Arc::new(hj_core::budget::BodyBufferBudget::new(1 << 20));
        let connection = H3EgressBudget::new(global.clone());
        let other = H3EgressBudget::new(global);
        for egress in [&connection, &connection, &other] {
            let fields = literal_qpack_fields(&[
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"a.test"),
                (b":path", b"/"),
            ]);
            let mut wire = Vec::new();
            write_varint(&mut wire, 1);
            write_varint(&mut wire, fields.len() as u64);
            wire.extend(fields);
            let (frames, body) = received_request(&wire);
            let _ = handle_h3_request(
                frames,
                body,
                None,
                false,
                None,
                None,
                "127.0.0.1:32000".parse().unwrap(),
                "127.0.0.1:8443".parse().unwrap(),
                &bridge,
                crate::uring::ClientAuth::None,
                H3RequestLimits::new(4096, 4096),
                None,
                None,
                Some(egress.clone()),
                Default::default(),
            )
            .await;
        }
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 3);
        assert!(Arc::ptr_eq(&seen[0], &connection.bridge));
        assert!(Arc::ptr_eq(&seen[1], &connection.bridge));
        assert!(Arc::ptr_eq(&seen[2], &other.bridge));
        assert!(!Arc::ptr_eq(&connection.bridge, &other.bridge));
        assert_eq!(
            connection.bridge.capacity(),
            crate::uring::bridge::CONNECTION_RESPONSE_MEM
        );
    }

    /// A proxied reply that forwards trailers lost the length its upstream declared.
    #[tokio::test]
    async fn a_forwarded_trailer_response_keeps_its_known_content_length() {
        use http_body_util::BodyExt;
        for declared in [Some("5"), None] {
            let bridge = crate::uring::bridge::spawn_on_current(1, move |_req, _ctx: BridgeCtx| {
                let body = http_body_util::Full::new(Bytes::from_static(b"hello"))
                    .with_trailers(async {
                        let mut fields = http::HeaderMap::new();
                        fields.insert("grpc-status", "0".parse().unwrap());
                        Some(Ok(fields))
                    })
                    .map_err(|never: std::convert::Infallible| match never {})
                    .boxed();
                let mut response = http::Response::builder()
                    .header("content-type", "application/grpc")
                    .extension(hj_core::trailers::ForwardTrailers)
                    .body(hj_core::Body::Stream(body))
                    .unwrap();
                if let Some(length) = declared {
                    response
                        .headers_mut()
                        .insert("content-length", length.parse().unwrap());
                }
                async move { response }
            });
            let fields = literal_qpack_fields(&BASE_HEAD);
            let mut wire = Vec::new();
            write_varint(&mut wire, 1);
            write_varint(&mut wire, fields.len() as u64);
            wire.extend(fields);
            let (frames, body) = received_request(&wire);
            let outcome = handle_h3_request(
                frames,
                body,
                None,
                false,
                None,
                None,
                "127.0.0.1:32000".parse().unwrap(),
                "127.0.0.1:8443".parse().unwrap(),
                &bridge,
                crate::uring::ClientAuth::None,
                H3RequestLimits::new(4096, 4096),
                None,
                None,
                None,
                Default::default(),
            )
            .await;
            let H3Body::Stream { head, .. } = outcome.body else {
                panic!("a response with trailers is streamed");
            };
            let head = parse_h3_request(head).unwrap().field;
            let lengths: Vec<_> = qpack_decode(&head)
                .unwrap()
                .into_iter()
                .filter(|(name, _)| name == b"content-length")
                .map(|(_, value)| value)
                .collect();
            let expected: Vec<Vec<u8>> = declared.iter().map(|n| n.as_bytes().to_vec()).collect();
            assert_eq!(lengths, expected);
        }
    }

    #[test]
    fn pending_response_releases_egress_budget_on_reset() {
        let global = Arc::new(hj_core::budget::BodyBufferBudget::new(16));
        let budget = H3EgressBudget::new(global.clone());
        let lease = budget.reserve(8).expect("test reservation");
        let pending = PendingSend {
            completion: None,
            parts: std::iter::once(PendingPart::contiguous(vec![1, 2, 3], Some(lease))).collect(),
            fin: true,
            headers_on_wire: false,
            stall: None,
        };
        assert_eq!(global.in_flight(), 8);
        drop(pending);
        assert_eq!(global.in_flight(), 0);
    }

    #[test]
    fn buffered_response_retains_shared_body_and_identical_wire_frames() {
        let mut headers = http::HeaderMap::new();
        headers.insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("text/plain"),
        );
        let body = Bytes::from(vec![b'x'; 32 * 1024]);
        let expected = encode_h3_response(http::StatusCode::OK, &headers, &body);
        let body_ptr = body.as_ptr();
        let pending = PendingSend::buffered(
            encode_h3_headers_frame(http::StatusCode::OK, &headers),
            body,
            None,
            None,
        );
        assert_eq!(pending.parts.len(), 2);
        let mut wire = Vec::new();
        for part in &pending.parts {
            match part {
                PendingPart::Contiguous { data, .. } => wire.extend_from_slice(data),
                PendingPart::DataFrame {
                    header,
                    header_len,
                    data,
                    ..
                } => {
                    assert_eq!(data.as_ptr(), body_ptr, "cached body must not be copied");
                    wire.extend_from_slice(&header[..*header_len]);
                    wire.extend_from_slice(data);
                }
            }
        }
        assert_eq!(wire, expected);
    }

    #[test]
    fn buffered_combined_lease_survives_either_transport_allocation() {
        for retain_body in [false, true] {
            let global = Arc::new(hj_core::budget::BodyBufferBudget::new(64));
            let budget = H3EgressBudget::new(global.clone());
            let pending = PendingSend::buffered(
                vec![1, 2, 3],
                Bytes::from_static(b"retained body"),
                None,
                Some(budget.reserve(32).unwrap()),
            );
            let retained = match &pending.parts[usize::from(retain_body)] {
                PendingPart::Contiguous { data, .. } | PendingPart::DataFrame { data, .. } => {
                    data.clone()
                }
            };
            drop(pending);
            assert_eq!(
                global.in_flight(),
                32,
                "either lost packet can retain the reservation"
            );
            drop(retained);
            assert_eq!(global.in_flight(), 0);
        }
    }

    #[test]
    fn partial_buffered_body_releases_large_backing_while_range_remains_queued() {
        struct Backing {
            bytes: Vec<u8>,
            dropped: Arc<std::sync::atomic::AtomicBool>,
        }
        impl AsRef<[u8]> for Backing {
            fn as_ref(&self) -> &[u8] {
                &self.bytes
            }
        }
        impl Drop for Backing {
            fn drop(&mut self) {
                self.dropped
                    .store(true, std::sync::atomic::Ordering::Relaxed);
            }
        }
        let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let large = Bytes::from_owner(Backing {
            bytes: vec![b'x'; 4 * 1024 * 1024],
            dropped: dropped.clone(),
        });
        let range = large.slice(1024..1037);
        let compact = buffered_h3_body(http::StatusCode::PARTIAL_CONTENT, false, range);
        assert_eq!(compact, b"xxxxxxxxxxxxx"[..]);
        drop(large);
        assert!(
            dropped.load(std::sync::atomic::Ordering::Relaxed),
            "queued range must not retain the 4 MiB backing allocation"
        );
        let global = Arc::new(hj_core::budget::BodyBufferBudget::new(64));
        let budget = H3EgressBudget::new(global.clone());
        let pending = PendingSend::buffered(
            vec![1, 2, 3],
            compact,
            None,
            Some(budget.reserve(32).unwrap()),
        );
        assert_eq!(global.in_flight(), 32);
        drop(pending);
        assert_eq!(global.in_flight(), 0);
    }

    #[test]
    fn full_buffered_body_stays_shared_and_forbidden_body_is_empty() {
        let body = Bytes::from(vec![b'y'; 4096]);
        let pointer = body.as_ptr();
        let selected = buffered_h3_body(http::StatusCode::OK, false, body);
        assert_eq!(selected.as_ptr(), pointer, "whole body must remain shared");
        let forbidden = buffered_h3_body(http::StatusCode::OK, true, selected);
        assert!(forbidden.is_empty());
    }

    #[test]
    fn buffered_response_cancellation_releases_lease_after_headers_drain() {
        let global = Arc::new(hj_core::budget::BodyBufferBudget::new(64));
        let budget = H3EgressBudget::new(global.clone());
        let events = Arc::new(std::sync::Mutex::new(Vec::new()));
        let copy = events.clone();
        let completion = hj_core::ResponseCompletion::new(move |end| {
            copy.lock().unwrap().push(end);
        });
        let mut pending = PendingSend::buffered(
            vec![1, 2, 3],
            Bytes::from_static(b"retained body"),
            Some(completion),
            Some(budget.reserve(32).unwrap()),
        );
        assert_eq!(global.in_flight(), 32);
        assert!(acknowledge_front_part(&mut pending));
        assert_eq!(global.in_flight(), 32, "body retains the combined lease");
        assert!(!pending.finish_if_drained(|| panic!("DATA is still queued")));
        drop(pending);
        assert_eq!(global.in_flight(), 0);
        assert_eq!(
            *events.lock().unwrap(),
            vec![hj_core::ResponseEnd::Cancelled]
        );
    }

    #[test]
    fn buffered_response_completes_only_after_both_parts_and_fin() {
        let global = Arc::new(hj_core::budget::BodyBufferBudget::new(64));
        let budget = H3EgressBudget::new(global.clone());
        let events = Arc::new(std::sync::Mutex::new(Vec::new()));
        let copy = events.clone();
        let completion = hj_core::ResponseCompletion::new(move |end| {
            copy.lock().unwrap().push(end);
        });
        let mut pending = PendingSend::buffered(
            vec![1, 2, 3],
            Bytes::from_static(b"body"),
            Some(completion),
            Some(budget.reserve(23).unwrap()),
        );
        assert!(!pending.finish_if_drained(|| panic!("HEADERS are still queued")));
        assert!(acknowledge_front_part(&mut pending));
        assert!(!pending.finish_if_drained(|| panic!("DATA is still queued")));
        assert!(events.lock().unwrap().is_empty());
        assert!(acknowledge_front_part(&mut pending));
        assert_eq!(global.in_flight(), 0);
        assert!(pending.finish_if_drained(|| true));
        drop(pending);
        assert_eq!(
            *events.lock().unwrap(),
            vec![hj_core::ResponseEnd::Complete]
        );
    }

    #[test]
    fn streamed_chunk_ack_waits_until_driver_buffer_is_drained() {
        let ack = LocalChunkAck::new();
        let part = PendingPart::data_frame(Bytes::from_static(b"abc"), Some(ack.tx()), None);
        let mut pending = PendingSend {
            completion: None,
            parts: std::iter::once(part).collect(),
            fin: false,
            headers_on_wire: false,
            stall: None,
        };
        assert_eq!(ack.state.get(), 0);
        assert!(acknowledge_front_part(&mut pending));
        assert_eq!(ack.state.get(), 1);
    }

    #[test]
    fn completion_waits_for_drained_parts_and_accepted_fin() {
        for accepted in [false, true] {
            let events = Arc::new(std::sync::Mutex::new(Vec::new()));
            let copy = events.clone();
            let mut pending = PendingSend {
                completion: Some(hj_core::ResponseCompletion::new(move |end| {
                    copy.lock().unwrap().push(end)
                })),
                parts: std::iter::once(PendingPart::contiguous(vec![1, 2, 3], None)).collect(),
                fin: false,
                headers_on_wire: false,
                stall: None,
            };
            assert!(!pending.finish_if_drained(|| panic!("body not drained")));
            assert!(acknowledge_front_part(&mut pending));
            assert!(!pending.finish_if_drained(|| panic!("FIN not available")));
            assert!(events.lock().unwrap().is_empty());
            pending.fin = true;
            assert!(pending.finish_if_drained(|| accepted));
            drop(pending);
            assert_eq!(
                *events.lock().unwrap(),
                vec![if accepted {
                    hj_core::ResponseEnd::Complete
                } else {
                    hj_core::ResponseEnd::Cancelled
                }]
            );
        }
    }

    type Forwarded = monoio::task::JoinHandle<Result<(), ()>>;

    /// The body channel of a streamed response, its forwarder and what the driver receives.
    fn forwarding(
        shutdown: Option<CancellationToken>,
    ) -> (
        tokio::sync::mpsc::Sender<StreamItem>,
        LocalCompRx,
        Arc<hj_core::budget::BodyBufferBudget>,
        Forwarded,
    ) {
        let (body, rx) = tokio::sync::mpsc::channel(4);
        let (tx, completions) = local_comp_channel(4);
        let global = Arc::new(hj_core::budget::BodyBufferBudget::new(1 << 20));
        let egress = H3EgressBudget::new(global.clone());
        let task = monoio::spawn(async move {
            forward_h3_stream(rx, 4096, Some(&egress), shutdown.as_ref(), |kind| {
                tx.send_async(Completion {
                    conn: ConnectionHandle(0),
                    stream: StreamId::new(quinn_proto::Side::Client, Dir::Bi, 0),
                    epoch: 0,
                    kind,
                })
            })
            .await
        });
        (body, completions, global, task)
    }

    #[test]
    fn a_slow_client_holds_a_stream_at_one_item_through_its_trailers() {
        crate::uring::build_core_runtime().unwrap().block_on(async {
            let (body, completions, global, task) = forwarding(None);
            let mut fields = http::HeaderMap::new();
            fields.insert("grpc-status", "0".parse().unwrap());
            for item in [
                StreamItem::Data(Bytes::from_static(b"first")),
                StreamItem::Data(Bytes::new()),
                StreamItem::Data(Bytes::from_static(b"second")),
                StreamItem::trailers(fields),
            ] {
                body.try_send(item).ok().unwrap();
            }
            for expected in [&b"first"[..], b"second"] {
                let CompletionKind::Chunk {
                    data,
                    fin: false,
                    ack: Some(ack),
                    lease,
                } = completions.recv_async().await.unwrap().kind
                else {
                    panic!("expected a chunk");
                };
                assert_eq!(data, expected);
                for _ in 0..8 {
                    monoio::time::sleep(Duration::from_millis(1)).await;
                }
                assert!(completions.is_empty(), "nothing follows an undrained item");
                assert_eq!(global.in_flight(), expected.len() as u64 + 16);
                drop(lease);
                ack.acknowledge();
            }
            let CompletionKind::Trailers { data, ack, .. } =
                completions.recv_async().await.unwrap().kind
            else {
                panic!("expected the trailers");
            };
            assert_eq!(
                qpack_decode(&parse_h3_request(data.to_vec()).unwrap().field).unwrap(),
                [(b"grpc-status".to_vec(), b"0".to_vec())]
            );
            ack.acknowledge();
            assert_eq!(task.await, Ok(()));
            assert!(completions.is_empty(), "trailers end the stream themselves");
            assert_eq!(global.in_flight(), 0);
        });
    }

    #[test]
    fn a_reset_stream_releases_the_backend_of_its_body() {
        crate::uring::build_core_runtime().unwrap().block_on(async {
            let (body, completions, global, task) = forwarding(None);
            body.try_send(StreamItem::Data(Bytes::from_static(b"data")))
                .ok()
                .unwrap();
            // The driver drops what it had queued when the client resets the stream.
            drop(completions.recv_async().await.unwrap());
            assert_eq!(task.await, Err(()));
            assert!(body.is_closed(), "the producer sees the client is gone");
            assert!(completions.is_empty());
            assert_eq!(global.in_flight(), 0);
        });
    }

    #[test]
    fn a_stream_that_cannot_finish_is_reset_with_the_code_for_its_cause() {
        crate::uring::build_core_runtime().unwrap().block_on(async {
            let code = async |completions: &LocalCompRx| match completions
                .recv_async()
                .await
                .unwrap()
                .kind
            {
                CompletionKind::Abort(code) => code,
                _ => panic!("expected a reset"),
            };
            let (body, completions, _, task) = forwarding(None);
            body.try_send(StreamItem::Abort).ok().unwrap();
            assert_eq!(code(&completions).await, H3_INTERNAL_ERROR);
            assert_eq!(task.await, Ok(()));

            let mut large = http::HeaderMap::new();
            large.insert("x-large", "v".repeat(4096).parse().unwrap());
            let (body, completions, _, _task) = forwarding(None);
            body.try_send(StreamItem::trailers(large)).ok().unwrap();
            assert_eq!(code(&completions).await, H3_INTERNAL_ERROR);

            let shutdown = CancellationToken::new();
            let (_body, completions, _, _task) = forwarding(Some(shutdown.clone()));
            shutdown.cancel();
            assert_eq!(code(&completions).await, H3_REQUEST_CANCELLED);
        });
    }

    #[test]
    fn streamed_data_frame_retains_the_bridge_chunk_allocation() {
        let chunk = Bytes::from(vec![0x5a; 4096]);
        let pointer = chunk.as_ptr();
        let part = PendingPart::data_frame(chunk, None, None);
        let PendingPart::DataFrame {
            header,
            header_len,
            data,
            ..
        } = part
        else {
            panic!("DATA chunk must remain a split header/payload part");
        };
        assert_eq!(
            data.as_ptr(),
            pointer,
            "payload must not be copied while framing"
        );
        let mut pos = 0;
        assert_eq!(read_varint(&header[..header_len], &mut pos), Some(0));
        assert_eq!(
            read_varint(&header[..header_len], &mut pos),
            Some(data.len() as u64)
        );
        assert_eq!(pos, header_len);
    }

    #[test]
    fn dropping_reset_stream_disconnects_chunk_acknowledgement() {
        let ack = LocalChunkAck::new();
        let part = PendingPart::data_frame(Bytes::from_static(b"abc"), Some(ack.tx()), None);
        let pending = PendingSend {
            completion: None,
            parts: std::iter::once(part).collect(),
            fin: false,
            headers_on_wire: false,
            stall: None,
        };
        drop(pending);
        assert_eq!(ack.state.get(), 2);
    }

    #[test]
    fn send_stall_clock_needs_real_progress_to_restart() {
        let t0 = Instant::now();
        let later = t0 + Duration::from_secs(5);
        let started = advance_send_stall(None, 0, true, t0).unwrap();
        assert_eq!(started.since, t0);
        // A trickle below the progress floor keeps the original clock.
        let trickled = advance_send_stall(Some(started), 100, true, later).unwrap();
        assert_eq!((trickled.since, trickled.progressed), (t0, 100));
        let restarted =
            advance_send_stall(Some(trickled), SEND_STALL_MIN_PROGRESS, true, later).unwrap();
        assert_eq!((restarted.since, restarted.progressed), (later, 0));
        // Nothing queued (backend slow, or all bytes accepted): no clock.
        assert!(advance_send_stall(Some(started), 0, false, later).is_none());
    }

    #[test]
    fn credit_starved_response_is_reset_at_the_stall_deadline() {
        let id = StreamId::new(quinn_proto::Side::Client, Dir::Bi, 0);
        let other = StreamId::new(quinn_proto::Side::Client, Dir::Bi, 1);
        let t0 = Instant::now();
        let timeout = Duration::from_millis(300);
        let token = CancellationToken::new();
        let mut st = H3State::default();
        st.send_stall_timeout = Some(timeout);
        st.request_cancellations.insert(id, Some(token.clone()));
        for (stream, stall) in [
            (
                id,
                Some(SendStall {
                    since: t0,
                    progressed: 0,
                }),
            ),
            (other, None),
        ] {
            st.pending.insert(
                stream,
                PendingSend {
                    completion: None,
                    parts: std::iter::once(PendingPart::contiguous(vec![0; 64], None)).collect(),
                    fin: false,
                    headers_on_wire: false,
                    stall,
                },
            );
        }
        assert_eq!(st.next_deadline(), Some(t0 + timeout));
        let probes = std::cell::Cell::new(0);
        let probe = |_| {
            probes.set(probes.get() + 1);
            None
        };
        assert!(
            reclaim_stalled_sends(&mut st, t0 + timeout - Duration::from_nanos(1), probe)
                .is_empty()
        );
        let resets = admission_counts().send_stall_resets;
        assert_eq!(
            reclaim_stalled_sends(&mut st, t0 + timeout, probe),
            vec![id]
        );
        assert!(
            admission_counts().send_stall_resets > resets,
            "the reset is exported through the admission counters"
        );
        assert!(
            token.is_cancelled(),
            "the bridge request and its slot are released"
        );
        assert!(!st.pending.contains_key(&id));
        assert!(
            st.pending.contains_key(&other),
            "a response not waiting on credit stays"
        );
        assert_eq!(st.next_deadline(), None);
        st.send_stall_timeout = None;
        st.pending.get_mut(&other).unwrap().stall = Some(SendStall {
            since: t0,
            progressed: 0,
        });
        assert!(reclaim_stalled_sends(&mut st, t0 + timeout * 10, probe).is_empty());
        assert_eq!(probes.get(), 0, "only pending FINs require ACK probes");
    }

    #[test]
    fn cancelling_response_stream_cancels_dispatch_and_drops_pending_chunks() {
        let events = Arc::new(std::sync::Mutex::new(Vec::new()));
        let copy = events.clone();
        let id = StreamId::new(quinn_proto::Side::Client, Dir::Bi, 0);
        let token = CancellationToken::new();
        let ack = LocalChunkAck::new();
        let mut state = H3State::default();
        state.request_cancellations.insert(id, Some(token.clone()));
        state.pending.insert(
            id,
            PendingSend {
                completion: Some(hj_core::ResponseCompletion::new(move |end| {
                    copy.lock().unwrap().push(end)
                })),
                parts: std::iter::once(PendingPart::data_frame(
                    Bytes::from_static(b"backend chunk"),
                    Some(ack.tx()),
                    None,
                ))
                .collect(),
                fin: false,
                headers_on_wire: false,
                stall: None,
            },
        );

        cancel_dispatched_request(&mut state, id);

        assert!(token.is_cancelled());
        assert!(!state.request_cancellations.contains_key(&id));
        assert!(!state.pending.contains_key(&id));
        assert_eq!(
            *events.lock().unwrap(),
            vec![hj_core::ResponseEnd::Cancelled]
        );
        assert_eq!(ack.state.get(), 2);
    }

    #[test]
    fn queued_inline_requests_are_tracked_until_completion_or_cancellation() {
        let id = StreamId::new(quinn_proto::Side::Client, Dir::Bi, 4);
        let task = StreamId::new(quinn_proto::Side::Client, Dir::Bi, 5);
        let token = CancellationToken::new();
        let mut st = H3State::default();
        st.request_cancellations.insert(id, None);
        st.request_cancellations.insert(task, Some(token.clone()));
        assert!(st.request_cancellations.contains_key(&id));
        cancel_dispatched_request(&mut st, id);
        assert!(!st.request_cancellations.contains_key(&id));
        assert!(!token.is_cancelled());
        st.request_cancellations.insert(id, None);
        drop(st);
        assert!(token.is_cancelled());
    }

    #[tokio::test]
    async fn cancellation_drops_the_running_request_future() {
        struct DropSignal(std::sync::Arc<std::sync::atomic::AtomicBool>);
        impl Drop for DropSignal {
            fn drop(&mut self) {
                self.0.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }

        let cancelled = CancellationToken::new();
        let dropped = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let signal = DropSignal(dropped.clone());
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let work = async move {
            let _signal = signal;
            let _ = started_tx.send(());
            std::future::pending::<()>().await;
        };
        let task = tokio::spawn(run_cancelable_request(cancelled.clone(), work));
        started_rx.await.unwrap();

        cancelled.cancel();
        tokio::time::timeout(std::time::Duration::from_secs(1), task)
            .await
            .expect("cancelled request task must finish")
            .unwrap();
        assert!(dropped.load(std::sync::atomic::Ordering::SeqCst));
    }

    // Reclaiming a request stream must clear BOTH the `requests` slot and the `req_buf`
    // bytes (a reset-without-FIN stream otherwise strands per-connection memory until the
    // whole connection drains). Mirrors the drive-loop `ReadEnd::Gone` / oversize / FIN
    // branches, which all route removals through `reclaim_request`.
    #[test]
    fn reclaim_request_clears_slot_and_buffer() {
        let mut st = H3State::default();
        let id = StreamId::new(quinn_proto::Side::Client, Dir::Bi, 0); // first client bidi stream
        st.inflight_requests.insert(
            id,
            InflightRequest {
                buf: b"partial body".to_vec(),
                frames: H3FrameCounter {
                    charged: b"partial body".len(),
                    ..Default::default()
                },
                snapshot: Some(H3RequestSnapshot::unscoped(H3RequestConfig::new(
                    H3RequestLimits::new(16, 16),
                    None,
                ))),
                lease: None,
                fin_seen: false,
                raw_memo_probed: false,
            },
        );
        // A second, still-open stream must be untouched.
        let other = StreamId::new(quinn_proto::Side::Client, Dir::Bi, 1);
        st.inflight_requests.insert(
            other,
            InflightRequest {
                buf: b"keep".to_vec(),
                frames: H3FrameCounter {
                    charged: b"keep".len(),
                    ..Default::default()
                },
                snapshot: Some(H3RequestSnapshot::unscoped(H3RequestConfig::new(
                    H3RequestLimits::new(16, 16),
                    None,
                ))),
                lease: None,
                fin_seen: false,
                raw_memo_probed: false,
            },
        );
        st.total_req_bytes
            .set(b"partial body".len() + b"keep".len());

        let drained = reclaim_request(&mut st, id);
        assert_eq!(drained.as_ref(), b"partial body");
        assert!(
            !st.inflight_requests.contains_key(&id),
            "slot must be removed"
        );
        assert!(
            !st.inflight_requests.contains_key(&id),
            "buffer must be removed"
        );
        assert!(!st.inflight_requests.contains_key(&id));
        // The unrelated open stream is retained.
        assert!(st.inflight_requests.contains_key(&other));
        assert_eq!(
            st.inflight_requests
                .get(&other)
                .map(|r| &r.buf)
                .map(|b| b.as_slice()),
            Some(&b"keep"[..])
        );
        assert!(st.inflight_requests.contains_key(&other));
        assert_eq!(st.total_req_bytes.get(), b"keep".len());

        // Reclaiming an unknown stream is a harmless no-op returning empty.
        assert!(
            reclaim_request(
                &mut st,
                StreamId::new(quinn_proto::Side::Client, Dir::Bi, 99)
            )
            .is_empty()
        );
    }

    #[test]
    fn unfinished_request_deadline_is_absolute_and_reclaims_all_state() {
        let accepted = Instant::now();
        let id = StreamId::new(quinn_proto::Side::Client, Dir::Bi, 0);
        let mut st = H3State::default();
        st.track_request_stream(
            id,
            accepted,
            H3RequestSnapshot::unscoped(H3RequestConfig::new(
                H3RequestLimits::new(16, 16),
                Some(Duration::from_secs(10)),
            )),
        );
        let deadline = accepted + Duration::from_secs(10);
        assert_eq!(st.next_request_deadline(), Some(deadline));
        assert_eq!(
            st.inflight_requests[&id]
                .snapshot
                .as_ref()
                .unwrap()
                .deadline
                .map(|key| key.when),
            Some(deadline)
        );

        append_request_bytes(
            &mut st,
            id,
            &[0x00, 4, 1, 2, 3, 4],
            H3RequestLimits::new(16, 16),
        )
        .unwrap();
        // Receiving progress does not slide the acceptance-time deadline.
        assert_eq!(
            st.inflight_requests[&id]
                .snapshot
                .as_ref()
                .unwrap()
                .deadline
                .map(|key| key.when),
            Some(deadline)
        );
        assert!(reclaim_expired_requests(&mut st, deadline - Duration::from_nanos(1)).is_empty());

        assert_eq!(reclaim_expired_requests(&mut st, deadline), vec![id]);
        assert!(!st.inflight_requests.contains_key(&id));
        assert!(!st.inflight_requests.contains_key(&id));
        assert!(!st.inflight_requests.contains_key(&id));
        assert!(!st.inflight_requests.contains_key(&id));
        assert!(!st.inflight_requests.contains_key(&id));
        assert!(st.request_deadlines.is_empty());
        assert_eq!(st.next_request_deadline(), None);
        assert_eq!(st.total_req_bytes.get(), 0);
    }

    /// (#1035) Each `BODY_MIN_PROGRESS` of request bytes re-keys the stream's deadline
    /// to `now + timeout`, never past `accepted + ceiling`; less progress never moves it.
    #[test]
    fn progressing_request_deadline_is_rekeyed_and_capped_at_the_ceiling() {
        use hj_core::body_deadline::BODY_MIN_PROGRESS;
        let accepted = Instant::now();
        let timeout = Duration::from_secs(10);
        let ceiling = Duration::from_secs(25);
        let id = StreamId::new(quinn_proto::Side::Client, Dir::Bi, 0);
        let other = StreamId::new(quinn_proto::Side::Client, Dir::Bi, 1);
        let mut st = H3State::default();
        let config = H3RequestConfig::new(H3RequestLimits::new(16, 1 << 20), Some(timeout))
            .with_body_ceiling(ceiling);
        st.track_request_stream(id, accepted, H3RequestSnapshot::unscoped(config));
        st.track_request_stream(other, accepted, H3RequestSnapshot::unscoped(config));
        let floor = BODY_MIN_PROGRESS as usize;

        st.extend_request_deadline(id, floor - 1, accepted + Duration::from_secs(5));
        assert_eq!(
            st.inflight_requests[&id]
                .snapshot
                .as_ref()
                .unwrap()
                .deadline
                .map(|key| key.when),
            Some(accepted + timeout)
        );
        let at = accepted + Duration::from_secs(8);
        st.extend_request_deadline(id, floor, at);
        assert_eq!(
            st.inflight_requests[&id]
                .snapshot
                .as_ref()
                .unwrap()
                .deadline
                .map(|key| key.when),
            Some(at + timeout)
        );
        assert_eq!(st.request_deadlines.len(), 2, "the old node is replaced");
        assert_eq!(st.next_request_deadline(), Some(accepted + timeout));
        assert_eq!(
            reclaim_expired_requests(&mut st, accepted + timeout),
            vec![other]
        );
        assert!(
            reclaim_expired_requests(&mut st, at + timeout - Duration::from_nanos(1)).is_empty()
        );

        let late = accepted + Duration::from_secs(17);
        st.extend_request_deadline(id, 2 * floor, late);
        assert_eq!(st.next_request_deadline(), Some(accepted + ceiling));
        st.extend_request_deadline(id, 3 * floor, accepted + Duration::from_secs(20));
        assert_eq!(st.next_request_deadline(), Some(accepted + ceiling));
        assert_eq!(
            reclaim_expired_requests(&mut st, accepted + ceiling),
            vec![id]
        );
        assert!(st.request_deadlines.is_empty());
    }

    #[test]
    fn request_deadline_minimum_advances_and_disabled_timeout_stays_unarmed() {
        let now = Instant::now();
        let first = StreamId::new(quinn_proto::Side::Client, Dir::Bi, 0);
        let second = StreamId::new(quinn_proto::Side::Client, Dir::Bi, 1);
        let disabled = StreamId::new(quinn_proto::Side::Client, Dir::Bi, 2);
        let mut st = H3State::default();
        let snapshot = |timeout| {
            H3RequestSnapshot::unscoped(H3RequestConfig::new(H3RequestLimits::new(16, 16), timeout))
        };
        st.track_request_stream(first, now, snapshot(Some(Duration::from_secs(5))));
        st.track_request_stream(second, now, snapshot(Some(Duration::from_secs(9))));
        st.track_request_stream(disabled, now, snapshot(None));
        assert_eq!(
            st.next_request_deadline(),
            Some(now + Duration::from_secs(5))
        );
        assert_eq!(
            st.inflight_requests[&disabled]
                .snapshot
                .as_ref()
                .unwrap()
                .deadline,
            None
        );

        let _ = take_request_for_dispatch(&mut st, first);
        assert_eq!(
            st.next_request_deadline(),
            Some(now + Duration::from_secs(9))
        );
        let _ = take_request_for_dispatch(&mut st, second);
        assert_eq!(st.next_request_deadline(), None);
        assert!(st.inflight_requests.contains_key(&disabled));
        assert!(st.inflight_requests.contains_key(&disabled));

        reclaim_buffered_requests(&mut st);
        assert!(st.inflight_requests.is_empty());
        assert!(st.request_deadlines.is_empty());
        assert!(st.inflight_requests.is_empty());
        assert_eq!(st.next_request_deadline(), None);
    }

    #[test]
    fn equal_request_deadlines_retire_from_the_ordered_set_incrementally() {
        let now = Instant::now();
        let deadline = now + Duration::from_secs(5);
        let mut st = H3State::default();
        let mut ids = Vec::with_capacity(256);
        for index in 0..256 {
            let id = StreamId::new(quinn_proto::Side::Client, Dir::Bi, index);
            ids.push(id);
            st.track_request_stream(
                id,
                now,
                H3RequestSnapshot::unscoped(H3RequestConfig::new(
                    H3RequestLimits::new(16, 16),
                    Some(Duration::from_secs(5)),
                )),
            );
        }
        assert_eq!(st.request_deadlines.len(), ids.len());

        for (position, id) in ids.into_iter().enumerate() {
            let _ = take_request_for_dispatch(&mut st, id);
            let expected = (position != 255).then_some(deadline);
            assert_eq!(st.next_request_deadline(), expected);
        }
        assert!(st.request_deadlines.is_empty());
        assert!(st.inflight_requests.is_empty());
    }

    #[test]
    fn cooperative_drains_are_bounded_and_deadline_index_is_incremental() {
        assert!(
            MAX_RECV_DRAIN_BATCHES > 1,
            "a drain must retain syscall batching"
        );
        assert!(
            (2..=MAX_INFLIGHT_PER_CORE).contains(&MAX_COMPLETION_DRAIN_BATCH),
            "completion batching must retain throughput without monopolizing the endpoint loop"
        );
        assert!(recv_drain_should_continue(1, GRO_BATCH));
        assert!(recv_drain_should_continue(
            MAX_RECV_DRAIN_BATCHES - 1,
            GRO_BATCH
        ));
        assert!(!recv_drain_should_continue(
            MAX_RECV_DRAIN_BATCHES,
            GRO_BATCH
        ));
        assert!(!recv_drain_should_continue(1, GRO_BATCH - 1));

        let now = Instant::now();
        let packet_affected = ConnectionHandle(10);
        let deadline_due = ConnectionHandle(11);
        let deadline_future = ConnectionHandle(12);
        let mut deadlines = ConnectionDeadlineIndex::default();
        deadlines.sync(deadline_due, Some(now));
        deadlines.sync(deadline_future, Some(now + Duration::from_secs(1)));
        deadlines.sync(deadline_due, Some(now));
        assert_eq!(deadlines.ordered.len(), 2, "same deadline is a no-op");
        assert_eq!(deadlines.next(), Some(now));

        let mut affected = FxConnSet::from_iter([packet_affected]);
        deadlines.extend_due(&mut affected, now);

        assert!(affected.contains(&packet_affected));
        assert!(affected.contains(&deadline_due));
        assert!(!affected.contains(&deadline_future));
        assert_eq!(deadlines.next(), Some(now + Duration::from_secs(1)));
        assert!(!deadlines.by_connection.contains_key(&deadline_due));

        // A deadline popped by the receive drain at the pump round cap is
        // reinserted from the connection's unchanged cached minimum before
        // pump returns; the outer loop can therefore select it again.
        deadlines.sync(deadline_due, Some(now));
        assert_eq!(deadlines.next(), Some(now));
        let mut requeued = FxConnSet::default();
        deadlines.extend_due(&mut requeued, now);
        assert_eq!(requeued, FxConnSet::from_iter([deadline_due]));

        deadlines.sync(deadline_future, Some(now + Duration::from_secs(2)));
        assert_eq!(deadlines.ordered.len(), 1, "reschedule replaces its node");
        assert_eq!(deadlines.next(), Some(now + Duration::from_secs(2)));
        deadlines.remove(deadline_future);
        assert!(deadlines.ordered.is_empty());
        assert!(deadlines.by_connection.is_empty());
    }

    #[test]
    fn empty_pending_work_does_not_self_wake() {
        use std::future::Future;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::task::{Context, Poll, Wake, Waker};
        struct WakeCount(AtomicUsize);
        impl Wake for WakeCount {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }
        let wakes = Arc::new(WakeCount(AtomicUsize::new(0)));
        let waker = Waker::from(wakes.clone());
        let mut context = Context::from_waker(&waker);
        let mut empty = Box::pin(pending_work_wait(false, true));
        assert_eq!(empty.as_mut().poll(&mut context), Poll::Pending);
        assert_eq!(empty.as_mut().poll(&mut context), Poll::Pending);
        assert_eq!(wakes.0.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn pending_work_runs_a_deferred_request_before_resuming() {
        let resumed = std::rc::Rc::new(std::cell::Cell::new(0));
        let mut runtime = crate::uring::build_core_runtime().unwrap();
        runtime.block_on(async {
            for turn in 0..4 {
                let child = resumed.clone();
                scheduling::inline_or_spawn(async move {
                    scheduling::defer_bridge_from_inline().await;
                    child.set(child.get() + 1);
                })
                .await;
                assert_eq!(resumed.get(), turn);
                pending_work_wait(true, true).await;
                assert_eq!(resumed.get(), turn + 1);
            }
        });
    }

    // Full H3 request stream: HEADERS frame + DATA frame -> (field section, body).
    #[test]
    fn parse_h3_request_frames() {
        let mut field = vec![0x00, 0x00];
        field.push(0xC0 | 17); // :method GET
        field.push(0xC0 | 1); // :path /
        let mut stream = Vec::new();
        write_varint(&mut stream, 0x01); // HEADERS
        write_varint(&mut stream, field.len() as u64);
        stream.extend_from_slice(&field);
        write_varint(&mut stream, 0x00); // DATA
        write_varint(&mut stream, 5);
        stream.extend_from_slice(b"hello");
        let parsed = parse_h3_request(stream).expect("parse");
        assert_eq!(parsed.body.as_ref(), b"hello");
        assert_eq!(
            qpack_decode(&parsed.field).unwrap(),
            vec![
                (b":method".to_vec(), b"GET".to_vec()),
                (b":path".to_vec(), b"/".to_vec())
            ]
        );
    }

    #[test]
    fn request_body_is_compacted_as_received_and_dispatched_without_a_copy() {
        let field = [0x00, 0x00];
        let mut stream = Vec::new();
        write_varint(&mut stream, 0x01);
        write_varint(&mut stream, field.len() as u64);
        stream.extend_from_slice(&field);
        for chunk in [b"first".as_slice(), b"-second".as_slice()] {
            write_varint(&mut stream, 0x00);
            write_varint(&mut stream, chunk.len() as u64);
            stream.extend_from_slice(chunk);
        }
        // An extension frame between DATA frames is validated and dropped, never kept.
        write_varint(&mut stream, 0x21);
        write_varint(&mut stream, 3);
        stream.extend_from_slice(b"ext");
        let id = StreamId::new(quinn_proto::Side::Client, Dir::Bi, 0);
        for chunk in [1, 4, usize::MAX] {
            let mut st = H3State::default();
            st.inflight_requests.entry(id).or_default();
            for piece in stream.chunks(chunk) {
                append_request_bytes(&mut st, id, piece, H3RequestLimits::new(64, 64)).unwrap();
            }
            assert_eq!(
                st.inflight_requests[&id].buf, b"first-second",
                "chunk={chunk}"
            );
            let allocation = st.inflight_requests[&id].buf.as_ptr();
            let taken = take_request_for_dispatch(&mut st, id);
            assert_eq!(taken.frames.charged, stream.len(), "chunk={chunk}");
            let parsed = taken.frames.finish(taken.body, None).unwrap();
            assert_eq!(parsed.field, field);
            assert_eq!(parsed.body.as_ref(), b"first-second");
            assert_eq!(
                parsed.body.as_ptr(),
                allocation,
                "dispatch must reuse the receive-time body allocation (chunk={chunk})"
            );
        }
    }

    #[test]
    fn parse_h3_rejects_data_after_trailers() {
        let field = [0x00, 0x00];
        let mut stream = Vec::new();
        write_varint(&mut stream, 0x01);
        write_varint(&mut stream, field.len() as u64);
        stream.extend_from_slice(&field);
        write_varint(&mut stream, 0x00);
        write_varint(&mut stream, 1);
        stream.push(b'a');
        write_varint(&mut stream, 0x01);
        write_varint(&mut stream, field.len() as u64);
        stream.extend_from_slice(&field);

        let parsed = parse_h3_request(stream.clone()).expect("valid trailer section");
        assert_eq!(parsed.body.as_ref(), b"a");
        assert_eq!(parsed.trailers.as_deref(), Some(&field[..]));

        write_varint(&mut stream, 0x00);
        write_varint(&mut stream, 1);
        stream.push(b'b');
        assert!(
            parse_h3_request(stream).is_err(),
            "DATA after trailing HEADERS is malformed"
        );
    }

    type Fields = [(&'static [u8], &'static [u8])];

    const BASE_HEAD: [(&[u8], &[u8]); 4] = [
        (b":method", b"GET"),
        (b":scheme", b"https"),
        (b":path", b"/"),
        (b":authority", b"a.test"),
    ];

    /// `BASE_HEAD` with one pseudo-header's value replaced.
    fn base_head_with(
        name: &'static [u8],
        value: &'static [u8],
    ) -> Vec<(&'static [u8], &'static [u8])> {
        let mut fields = BASE_HEAD.to_vec();
        let field = fields.iter_mut().find(|(n, _)| *n == name).unwrap();
        field.1 = value;
        fields
    }

    /// `BASE_HEAD` followed by `extra`.
    fn base_head_and(extra: &Fields) -> Vec<(&'static [u8], &'static [u8])> {
        [&BASE_HEAD[..], extra].concat()
    }

    #[test]
    fn request_pseudo_headers_require_one_scheme() {
        assert!(request_from_raw_qpack(&BASE_HEAD).is_some());
        let mut missing = BASE_HEAD.to_vec();
        missing.remove(1);
        assert!(request_from_raw_qpack(&missing).is_none());
        assert!(
            request_from_raw_qpack(&base_head_with(b":scheme", b"http")).is_none(),
            "QUIC requests must use :scheme=https"
        );
        assert!(
            request_from_raw_qpack(&base_head_with(b":method", b"CONNECT")).is_none(),
            "CONNECT is rejected until its distinct pseudo-header rules are implemented"
        );
        assert!(
            request_from_raw_qpack(&base_head_and(&[(b":scheme", b"https")])).is_none(),
            "duplicate :scheme must be rejected"
        );
    }

    #[test]
    fn request_pseudo_headers_are_known_unique_complete_and_first() {
        assert!(request_from_raw_qpack(&BASE_HEAD).is_some());
        for (index, (name, value)) in BASE_HEAD.into_iter().enumerate() {
            let mut duplicated = BASE_HEAD.to_vec();
            duplicated.push((name, value));
            assert!(
                request_from_raw_qpack(&duplicated).is_none(),
                "a second {} must be rejected",
                String::from_utf8_lossy(name)
            );
            let mut missing = BASE_HEAD.to_vec();
            missing.remove(index);
            assert!(
                request_from_raw_qpack(&missing).is_none(),
                "{} is required",
                String::from_utf8_lossy(name)
            );
            missing.extend([(b"accept".as_slice(), b"*/*".as_slice()), (name, value)]);
            assert!(
                request_from_raw_qpack(&missing).is_none(),
                "{} after a regular field must be rejected",
                String::from_utf8_lossy(name)
            );
        }
        for unknown in [b":protocol".as_slice(), b":status", b":", b":Method"] {
            assert!(
                request_from_raw_qpack(&base_head_and(&[(unknown, b"websocket")])).is_none(),
                "{} is not a request pseudo-header here",
                String::from_utf8_lossy(unknown)
            );
        }
        for method in [b"".as_slice(), b"GE T", b"GET\r\nx"] {
            assert!(request_from_raw_qpack(&base_head_with(b":method", method)).is_none());
        }
        for path in [
            b"".as_slice(),
            b"relative",
            b"https://a.test/",
            b"/a b",
            b"/\xff\xfe",
        ] {
            assert!(request_from_raw_qpack(&base_head_with(b":path", path)).is_none());
        }
    }

    #[test]
    fn regular_request_fields_are_valid_lowercase_and_not_connection_specific() {
        let req = request_from_raw_qpack(&base_head_and(&[
            (b"accept", b"*/*"),
            (b"te", b"trailers"),
            (b"x-empty", b""),
        ]))
        .expect("valid regular fields");
        assert_eq!(req.headers()["accept"], "*/*");
        assert_eq!(req.headers()["te"], "trailers");
        assert_eq!(req.headers()["x-empty"], "");
        let refused: &Fields = &[
            (b"X-Upper", b"v"),
            (b"Host", b"a.test"),
            (b"", b"v"),
            (b"bad name", b"v"),
            (b"x-ctl", b"a\r\nb"),
            (b"x-nul", b"a\0b"),
            (b"x-lead", b" v"),
            (b"x-trail", b"v\t"),
            (b"te", b"gzip"),
            (b"te", b"trailers, gzip"),
            (b"connection", b"close"),
            (b"keep-alive", b"timeout=5"),
            (b"proxy-connection", b"keep-alive"),
            (b"transfer-encoding", b"chunked"),
            (b"upgrade", b"websocket"),
        ];
        for &(name, value) in refused {
            assert!(
                request_from_raw_qpack(&base_head_and(&[(name, value)])).is_none(),
                "{}: {} must be rejected",
                String::from_utf8_lossy(name),
                String::from_utf8_lossy(value)
            );
        }
    }

    #[test]
    fn request_content_length_must_be_valid_and_match_the_body() {
        let decode = |extra: &Fields, body_len| {
            decode_h3_request_direct(
                &literal_qpack_fields(&base_head_and(extra)),
                16_380,
                body_len,
                hj_core::empty_incoming(),
            )
        };
        assert!(decode(&[], 5).is_some(), "content-length is optional");
        assert!(decode(&[(b"content-length", b"5")], 5).is_some());
        assert!(
            decode(&[(b"content-length", b"5"), (b"content-length", b"5")], 5).is_some(),
            "equal repeats agree"
        );
        let refused: [(&Fields, usize); 9] = [
            (&[(b"content-length", b"5")], 4),
            (&[(b"content-length", b"5")], 0),
            (&[(b"content-length", b"+5")], 5),
            (&[(b"content-length", b"5x")], 5),
            (&[(b"content-length", b"")], 0),
            (&[(b"content-length", b"5, 6")], 5),
            (&[(b"content-length", b"5"), (b"content-length", b"6")], 5),
            (&[(b"content-length", b"5"), (b"content-length", b"6")], 6),
            (&[(b"content-length", b"6"), (b"content-length", b"5")], 5),
        ];
        for (extra, body_len) in refused {
            assert!(decode(extra, body_len).is_none(), "{extra:?} {body_len}");
        }
    }

    #[test]
    fn request_head_enforces_the_decoded_field_section_limit() {
        let field = literal_qpack_fields(&BASE_HEAD);
        let size: usize = BASE_HEAD.iter().map(|(n, v)| n.len() + v.len() + 32).sum();
        let decode = |limit| decode_h3_request_direct(&field, limit, 0, hj_core::empty_incoming());
        assert_eq!(decode(size).expect("exactly at the limit").1, size);
        assert!(decode(size - 1).is_none());
    }

    #[test]
    fn request_cookie_fields_are_joined_into_one() {
        let req = request_from_raw_qpack(&base_head_and(&[
            (b"cookie", b"xf_session=abc"),
            (b"accept", b"*/*"),
            (b"cookie", b"xf_user=42"),
        ]))
        .expect("valid split cookie");
        let cookies: Vec<_> = req.headers().get_all(http::header::COOKIE).iter().collect();
        assert_eq!(cookies, ["xf_session=abc; xf_user=42"]);
    }

    pub(super) fn literal_qpack_fields(fields: &[(&[u8], &[u8])]) -> Vec<u8> {
        let mut block = vec![0x00, 0x00]; // RIC=0, Base=0
        for (name, value) in fields {
            // Literal Field Line With Literal Name, both strings non-Huffman.
            qpack_int(&mut block, 0x20, 3, name.len() as u64);
            block.extend_from_slice(name);
            qpack_int(&mut block, 0, 7, value.len() as u64);
            block.extend_from_slice(value);
        }
        block
    }

    fn request_from_raw_qpack(fields: &[(&[u8], &[u8])]) -> Option<hj_core::Request> {
        decode_h3_request_direct(
            &literal_qpack_fields(fields),
            16_380,
            0,
            hj_core::empty_incoming(),
        )
        .map(|(request, _)| request)
    }

    #[test]
    fn raw_qpack_request_head_requires_authority_or_host() {
        let pseudo = [
            (b":method".as_slice(), b"GET".as_slice()),
            (b":scheme".as_slice(), b"https".as_slice()),
            (b":path".as_slice(), b"/".as_slice()),
        ];
        assert!(
            request_from_raw_qpack(&pseudo).is_none(),
            "RFC 9114 4.3.1: neither :authority nor Host is malformed"
        );
        let mut with_host = pseudo.to_vec();
        with_host.push((b"host".as_slice(), b"a.test".as_slice()));
        let req = request_from_raw_qpack(&with_host).expect("Host alone suffices");
        assert_eq!(req.headers()[http::header::HOST], "a.test");
        let mut with_authority = pseudo.to_vec();
        with_authority.push((b":authority".as_slice(), b"a.test".as_slice()));
        let req = request_from_raw_qpack(&with_authority).expect(":authority alone suffices");
        assert_eq!(req.headers()[http::header::HOST], "a.test");
    }

    #[test]
    fn raw_qpack_request_head_rejects_malformed_path_authority_and_host() {
        let request = |method: &'static [u8], path: &'static [u8], authority: &'static [u8]| {
            [
                (b":method".as_slice(), method),
                (b":scheme".as_slice(), b"https".as_slice()),
                (b":path".as_slice(), path),
                (b":authority".as_slice(), authority),
            ]
        };
        assert!(
            request_from_raw_qpack(&request(b"GET", b"/safe#ignored", b"example.com")).is_none()
        );
        // (#587) Network-path :path must not smuggle its own authority.
        assert!(
            request_from_raw_qpack(&request(b"GET", b"//evil.example/x", b"example.com")).is_none()
                && request_from_raw_qpack(&request(b"GET", b"/\\evil.example/x", b"example.com"))
                    .is_none()
        );
        assert!(request_from_raw_qpack(&request(b"GET", b"*", b"example.com")).is_none());
        for authority in [
            b"bad host".as_slice(),
            b"host/path".as_slice(),
            b"[::1".as_slice(),
            b"example.com:abc".as_slice(),
            b"user@example.com".as_slice(),
            b":443".as_slice(),
        ] {
            assert!(request_from_raw_qpack(&request(b"GET", b"/", authority)).is_none());
        }

        let duplicate_host = [
            (b":method".as_slice(), b"GET".as_slice()),
            (b":scheme".as_slice(), b"https".as_slice()),
            (b":path".as_slice(), b"/".as_slice()),
            (b"host".as_slice(), b"example.com".as_slice()),
            (b"host".as_slice(), b"example.com".as_slice()),
        ];
        assert!(request_from_raw_qpack(&duplicate_host).is_none());
        let conflicting_host = [
            (b":method".as_slice(), b"GET".as_slice()),
            (b":scheme".as_slice(), b"https".as_slice()),
            (b":path".as_slice(), b"/".as_slice()),
            (b":authority".as_slice(), b"good.example".as_slice()),
            (b"host".as_slice(), b"evil.example".as_slice()),
        ];
        assert!(request_from_raw_qpack(&conflicting_host).is_none());

        for host in [
            b"bad host".as_slice(),
            b"user@example.com".as_slice(),
            b"example.com:abc".as_slice(),
            b":443".as_slice(),
        ] {
            let host_only = [
                (b":method".as_slice(), b"GET".as_slice()),
                (b":scheme".as_slice(), b"https".as_slice()),
                (b":path".as_slice(), b"/".as_slice()),
                (b"host".as_slice(), host),
            ];
            assert!(request_from_raw_qpack(&host_only).is_none(), "{host:?}");
        }
    }

    #[test]
    fn raw_qpack_request_head_keeps_valid_asterisk_ipv6_and_matching_host() {
        let options = [
            (b":method".as_slice(), b"OPTIONS".as_slice()),
            (b":scheme".as_slice(), b"https".as_slice()),
            (b":path".as_slice(), b"*".as_slice()),
            (b":authority".as_slice(), b"[2001:db8::1]:8443".as_slice()),
            (b"host".as_slice(), b"[2001:db8::1]:8443".as_slice()),
        ];
        let req = request_from_raw_qpack(&options).expect("valid OPTIONS asterisk request");
        assert_eq!(req.method(), http::Method::OPTIONS);
        assert_eq!(req.uri(), "*");
        assert_eq!(req.headers()[http::header::HOST], "[2001:db8::1]:8443");
    }

    #[test]
    fn raw_qpack_trailers_validate_generic_field_syntax_before_discard() {
        let valid = literal_qpack_fields(&[(b"x-trailer", b"ok")]);
        assert!(valid_h3_trailers(&valid, 4096));
        for invalid in [
            literal_qpack_fields(&[(b"bad name", b"value")]),
            literal_qpack_fields(&[(b"X-Bad", b"value")]),
            literal_qpack_fields(&[(b"x-bad", b"nul\0value")]),
            literal_qpack_fields(&[(b"te", b"gzip")]),
        ] {
            assert!(!valid_h3_trailers(&invalid, 4096));
        }
    }

    // Response encode round-trips through the request parser/decoder (responses are also
    // HEADERS+DATA with a QPACK field section), proving the encoder's framing + literals.
    #[test]
    fn encode_response_roundtrip() {
        let mut headers = http::HeaderMap::new();
        headers.insert(http::header::CONTENT_TYPE, "text/plain".parse().unwrap());
        headers.insert(http::header::CONNECTION, "keep-alive".parse().unwrap()); // must be stripped
        prepare_h3_response_headers(&mut headers, false, http::StatusCode::OK, false);
        let enc = encode_h3_response(http::StatusCode::OK, &headers, b"hi");
        let parsed = parse_h3_request(enc).expect("parse response");
        assert_eq!(parsed.body.as_ref(), b"hi");
        let hdrs = qpack_decode(&parsed.field).expect("decode response");
        assert!(hdrs.contains(&(b":status".to_vec(), b"200".to_vec())));
        assert!(hdrs.contains(&(b"content-type".to_vec(), b"text/plain".to_vec())));
        assert!(!hdrs.iter().any(|(n, _)| n == b"connection")); // hop-by-hop stripped
    }

    #[test]
    fn response_sanitizer_removes_connection_nominated_fields_and_te() {
        let mut headers = http::HeaderMap::new();
        headers.insert(http::header::CONNECTION, "x-remove".parse().unwrap());
        headers.insert(http::header::TE, "trailers".parse().unwrap());
        headers.insert("x-remove", "secret".parse().unwrap());
        headers.insert("x-keep", "ok".parse().unwrap());
        prepare_h3_response_headers(&mut headers, false, http::StatusCode::OK, false);
        assert!(!headers.contains_key(http::header::CONNECTION));
        assert!(!headers.contains_key(http::header::TE));
        assert!(!headers.contains_key("x-remove"));
        assert_eq!(headers.get("x-keep").unwrap(), "ok");
    }

    #[test]
    fn body_forbidden_statuses_and_head_encode_no_data() {
        for (is_head, status) in [
            (true, http::StatusCode::OK),
            (false, http::StatusCode::NO_CONTENT),
            (false, http::StatusCode::RESET_CONTENT),
            (false, http::StatusCode::NOT_MODIFIED),
        ] {
            let mut headers = http::HeaderMap::new();
            headers.insert(http::header::CONTENT_LENGTH, "7".parse().unwrap());
            let forbidden = prepare_h3_response_headers(&mut headers, is_head, status, false);
            assert!(forbidden);
            let wire =
                encode_h3_response(status, &headers, if forbidden { b"" } else { b"payload" });
            assert!(parse_h3_request(wire).unwrap().body.is_empty());
            if !is_head {
                assert!(!headers.contains_key(http::header::CONTENT_LENGTH));
            }
        }
    }

    #[test]
    fn streamed_multi_data_frames_are_wire_equal_to_buffered() {
        // The streaming path emits a HEADERS frame then one DATA frame per chunk; the
        // buffered path emits HEADERS + one DATA frame for the whole body. Reassembled,
        // they must be byte-identical — that is what makes streaming safe.
        let mut headers = http::HeaderMap::new();
        headers.insert(
            http::header::CONTENT_TYPE,
            "application/octet-stream".parse().unwrap(),
        );
        let chunks: [&[u8]; 3] = [b"chunk-one ", b"chunk-two ", b"chunk-three"];

        // Streaming wire bytes: head + per-chunk DATA frames.
        let mut streamed = encode_h3_headers_frame(http::StatusCode::OK, &headers);
        for c in &chunks {
            encode_h3_data_frame(&mut streamed, c);
        }

        // Buffered wire bytes: one DATA frame for the concatenated body.
        let full: Vec<u8> = chunks.concat();
        let buffered = encode_h3_response(http::StatusCode::OK, &headers, &full);

        // Both reassemble (via the frame parser) to the same headers + body.
        let streamed = parse_h3_request(streamed).expect("parse streamed");
        let buffered = parse_h3_request(buffered).expect("parse buffered");
        assert_eq!(
            streamed.body.as_ref(),
            full.as_slice(),
            "streamed body must reassemble to the whole body"
        );
        assert_eq!(
            streamed.body, buffered.body,
            "streamed vs buffered body mismatch"
        );
        assert_eq!(
            qpack_decode(&streamed.field),
            qpack_decode(&buffered.field),
            "header sections must match"
        );
    }
}

#[cfg(test)]
mod admission_tests {
    use super::*;
    use std::sync::atomic::Ordering::Relaxed;

    const SERVER: SocketAddr =
        SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 4433);

    fn spoofed(i: u16) -> SocketAddr {
        SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, (i % 250) as u8 + 1)),
            10_000 + i,
        )
    }

    struct Harness {
        server: Endpoint,
        server_config: Arc<ServerConfig>,
        client: Endpoint,
        client_config: quinn_proto::ClientConfig,
        runtime: H3RuntimeConfig,
        active: Arc<AtomicU64>,
        handshakes: Arc<AtomicU64>,
        scratch: Vec<u8>,
    }

    impl Harness {
        fn new(max_connections: u32) -> Self {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
            let certified =
                rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
            let cert = rustls::pki_types::CertificateDer::from(certified.cert.der().to_vec());
            let key =
                rustls::pki_types::PrivateKeyDer::try_from(certified.signing_key.serialize_der())
                    .unwrap();
            let mut server_tls = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], key)
            .unwrap();
            server_tls.alpn_protocols = vec![b"h3".to_vec()];
            server_tls.max_early_data_size = 0;
            let server_config = Arc::new(server_config(Arc::new(server_tls)).unwrap());
            let server = Endpoint::new(
                Arc::new(EndpointConfig::default()),
                Some(server_config.clone()),
                true,
                None,
            );
            let mut roots = rustls::RootCertStore::empty();
            roots.add(cert).unwrap();
            let mut client_tls = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
            client_tls.alpn_protocols = vec![b"h3".to_vec()];
            let client_config = quinn_proto::ClientConfig::new(Arc::new(
                quinn_proto::crypto::rustls::QuicClientConfig::try_from(Arc::new(client_tls))
                    .unwrap(),
            ));
            let client = Endpoint::new(Arc::new(EndpointConfig::default()), None, true, None);
            let active = Arc::new(AtomicU64::new(0));
            let runtime = H3RuntimeConfig::new(
                move || {
                    (
                        H3RequestConfig::new(H3RequestLimits::new(1024, 1024), None),
                        max_connections,
                    )
                },
                active.clone(),
                Arc::new(hj_core::budget::BodyBufferBudget::new(1 << 20)),
            );
            Self {
                server,
                server_config,
                client,
                client_config,
                runtime,
                active,
                handshakes: Arc::new(AtomicU64::new(0)),
                scratch: Vec::new(),
            }
        }

        fn policy(&self) -> QuicServerPolicy {
            QuicServerPolicy {
                config: self.server_config.clone(),
                serving_view: None,
                client_auth: crate::uring::ClientAuth::None,
            }
        }

        fn connect(&mut self, now: Instant) -> (ConnectionHandle, quinn_proto::Connection) {
            self.client
                .connect(now, self.client_config.clone(), SERVER, "localhost")
                .unwrap()
        }

        fn first_datagram(conn: &mut quinn_proto::Connection, now: Instant) -> Vec<u8> {
            let mut buf = Vec::new();
            let transmit = conn
                .poll_transmit(now, 1, &mut buf)
                .expect("client Initial");
            buf.truncate(transmit.size);
            buf
        }

        fn incoming(
            &mut self,
            from: SocketAddr,
            datagram: &[u8],
            now: Instant,
        ) -> quinn_proto::Incoming {
            self.scratch.clear();
            match self.server.handle(
                now,
                from,
                None,
                None,
                BytesMut::from(datagram),
                &mut self.scratch,
            ) {
                Some(DatagramEvent::NewConnection(incoming)) => incoming,
                _ => panic!("expected a new connection"),
            }
        }

        fn admit(&mut self, incoming: quinn_proto::Incoming, now: Instant) -> Admission {
            self.scratch.clear();
            admit_incoming(
                &mut self.server,
                incoming,
                now,
                &mut self.scratch,
                true,
                &self.runtime,
                &self.handshakes,
                None,
            )
        }

        fn accepted(
            &mut self,
            from: SocketAddr,
            datagram: &[u8],
            now: Instant,
        ) -> (ConnectionHandle, quinn_proto::Connection, H3State) {
            let incoming = self.incoming(from, datagram, now);
            let Admission::Accepted(hd, conn, slot, _source) = self.admit(incoming, now) else {
                panic!("the Initial must be accepted");
            };
            let state = self
                .runtime
                .accepted_state_with_policy(slot, now, 1, &self.policy());
            (hd, conn, state)
        }

        /// Exchange datagrams until the server reports the handshake outcome.
        fn drive_handshake(
            &mut self,
            conns: &mut FxConnMap<quinn_proto::Connection>,
            h3: &mut FxConnMap<H3State>,
            hd: ConnectionHandle,
            client_handle: ConnectionHandle,
            client: &mut quinn_proto::Connection,
            client_addr: SocketAddr,
            now: Instant,
        ) {
            let config = H3RequestConfig::new(H3RequestLimits::new(1024, 1024), None);
            for _ in 0..64 {
                service_conn(
                    &mut self.server,
                    conns.get_mut(&hd).unwrap(),
                    h3.entry(hd).or_default(),
                    hd,
                    now,
                    true,
                    config,
                );
                if h3[&hd].connected || h3[&hd].rejected {
                    return;
                }
                self.to_client(conns.get_mut(&hd).unwrap(), client_handle, client, now);
                while client.poll().is_some() {}
                self.to_server(conns, client, client_addr, now);
            }
            panic!("handshake did not finish");
        }

        /// Deliver every datagram the server connection has queued to the client.
        fn to_client(
            &mut self,
            server: &mut quinn_proto::Connection,
            client_handle: ConnectionHandle,
            client: &mut quinn_proto::Connection,
            now: Instant,
        ) {
            let mut buf = Vec::new();
            let mut scratch = Vec::new();
            loop {
                buf.clear();
                let Some(transmit) = server.poll_transmit(now, 1, &mut buf) else {
                    break;
                };
                scratch.clear();
                if let Some(DatagramEvent::ConnectionEvent(_, event)) = self.client.handle(
                    now,
                    SERVER,
                    None,
                    None,
                    BytesMut::from(&buf[..transmit.size]),
                    &mut scratch,
                ) {
                    client.handle_event(event);
                }
            }
            while let Some(event) = client.poll_endpoint_events() {
                if let Some(event) = self.client.handle_event(client_handle, event) {
                    client.handle_event(event);
                }
            }
        }

        /// Deliver every datagram the client has queued to the server.
        fn to_server(
            &mut self,
            conns: &mut FxConnMap<quinn_proto::Connection>,
            client: &mut quinn_proto::Connection,
            client_addr: SocketAddr,
            now: Instant,
        ) {
            let mut buf = Vec::new();
            let mut scratch = Vec::new();
            loop {
                buf.clear();
                let Some(transmit) = client.poll_transmit(now, 1, &mut buf) else {
                    break;
                };
                scratch.clear();
                if let Some(DatagramEvent::ConnectionEvent(handle, event)) = self.server.handle(
                    now,
                    client_addr,
                    None,
                    None,
                    BytesMut::from(&buf[..transmit.size]),
                    &mut scratch,
                ) {
                    conns.get_mut(&handle).unwrap().handle_event(event);
                }
            }
        }

        /// Accept one client from `client_addr` and complete its handshake.
        fn establish(&mut self, client_addr: SocketAddr, now: Instant) -> Established {
            let policy = self.policy();
            let (client_handle, mut client) = self.connect(now);
            let initial = Self::first_datagram(&mut client, now);
            let incoming = self.incoming(client_addr, &initial, now);
            let Admission::Accepted(hd, conn, slot, _source) = self.admit(incoming, now) else {
                panic!("an idle server accepts the connection");
            };
            let mut conns: FxConnMap<_> = [(hd, conn)].into_iter().collect();
            let mut h3: FxConnMap<_> = FxConnMap::from_iter([(
                hd,
                self.runtime
                    .accepted_state_with_policy(slot, now, 1, &policy),
            )]);
            self.drive_handshake(
                &mut conns,
                &mut h3,
                hd,
                client_handle,
                &mut client,
                client_addr,
                now,
            );
            assert!(h3[&hd].connected);
            Established {
                conns,
                h3,
                hd,
                client_handle,
                client,
            }
        }
    }

    struct Established {
        conns: FxConnMap<quinn_proto::Connection>,
        h3: FxConnMap<H3State>,
        hd: ConnectionHandle,
        client_handle: ConnectionHandle,
        client: quinn_proto::Connection,
    }

    /// (#1228) A first Initial that carries CONNECTION_CLOSE leaves quinn's connection in its
    /// draining state with no close timer: only the 60 s idle timeout would remove it,
    /// while its handshake slot used to be freed at once. A flood of such spoofable
    /// datagrams then grew memory without ever reaching the Retry threshold.
    #[test]
    fn a_handshake_closed_in_its_first_packet_is_dropped_and_still_counts() {
        let mut h = Harness::new(0);
        let now = Instant::now();
        let config = H3RequestConfig::new(H3RequestLimits::new(1024, 1024), None);
        let (_, mut client) = h.connect(now);
        client.close(now, 0u32.into(), Bytes::new());
        let datagram = Harness::first_datagram(&mut client, now);

        let (hd, conn, state) = h.accepted(spoofed(1), &datagram, now);
        let mut conns: FxConnMap<_> = [(hd, conn)].into_iter().collect();
        let mut h3: FxConnMap<_> = [(hd, state)].into_iter().collect();
        service_conn(
            &mut h.server,
            conns.get_mut(&hd).unwrap(),
            h3.entry(hd).or_default(),
            hd,
            now,
            true,
            config,
        );
        assert!(
            !conns[&hd].is_drained(),
            "precondition: quinn would keep this connection until its idle timeout"
        );
        assert!(h3[&hd].discard);
        assert_eq!(
            h.handshakes.load(Relaxed),
            1,
            "the slot is not freed with the event"
        );

        let mut deadlines = ConnectionDeadlineIndex::default();
        let mut to_drive: FxConnSet = [hd].into_iter().collect();
        reap_connections(
            &mut h.server,
            &mut conns,
            &mut h3,
            &mut deadlines,
            &mut to_drive,
            vec![hd, hd],
        );
        assert!(conns.is_empty() && h3.is_empty() && to_drive.is_empty());
        assert_eq!(h.server.open_connections(), 0, "the endpoint forgot it too");

        // The aborted handshake keeps pressing on admission, then lets go.
        assert_eq!(h.handshakes.load(Relaxed), 1);
        release_aborted_handshake_slots(now + H3_ABORTED_HANDSHAKE_HOLD - Duration::from_millis(1));
        assert_eq!(h.handshakes.load(Relaxed), 1);
        release_aborted_handshake_slots(Instant::now() + H3_ABORTED_HANDSHAKE_HOLD);
        assert_eq!(h.handshakes.load(Relaxed), 0);
    }

    /// A second datagram for a connection that was lost before its handshake (a repeat of
    /// the same Initial is enough) gets it serviced again before the reap. That pass used
    /// to free the handshake slot, so a flood of such pairs never reached the Retry
    /// threshold.
    #[test]
    fn a_dropped_handshake_serviced_again_before_the_reap_still_counts() {
        let mut h = Harness::new(0);
        let now = Instant::now();
        let config = H3RequestConfig::new(H3RequestLimits::new(1024, 1024), None);
        let (_, mut client) = h.connect(now);
        client.close(now, 0u32.into(), Bytes::new());
        let datagram = Harness::first_datagram(&mut client, now);

        let (hd, conn, state) = h.accepted(spoofed(1), &datagram, now);
        let mut conns: FxConnMap<_> = [(hd, conn)].into_iter().collect();
        let mut h3: FxConnMap<_> = [(hd, state)].into_iter().collect();
        service_conn(
            &mut h.server,
            conns.get_mut(&hd).unwrap(),
            h3.entry(hd).or_default(),
            hd,
            now,
            true,
            config,
        );
        assert!(h3[&hd].discard);
        service_conn(
            &mut h.server,
            conns.get_mut(&hd).unwrap(),
            h3.entry(hd).or_default(),
            hd,
            now,
            true,
            config,
        );
        assert_eq!(
            h.handshakes.load(Relaxed),
            1,
            "the second pass kept the slot"
        );

        let mut deadlines = ConnectionDeadlineIndex::default();
        let mut to_drive: FxConnSet = [hd].into_iter().collect();
        reap_connections(
            &mut h.server,
            &mut conns,
            &mut h3,
            &mut deadlines,
            &mut to_drive,
            vec![hd],
        );
        assert!(conns.is_empty() && h3.is_empty());
        assert_eq!(h.handshakes.load(Relaxed), 1, "held after the reap");
        release_aborted_handshake_slots(Instant::now() + H3_ABORTED_HANDSHAKE_HOLD);
        assert_eq!(h.handshakes.load(Relaxed), 0);
    }

    #[test]
    fn quic_migration_pins_handshake_peer_and_closes_on_denied_migrated_ip() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let mut h = Harness::new(8);
        let mut sc = (*h.server_config).clone();
        sc.migration(true);
        h.server_config = Arc::new(sc);
        h.server.set_server_config(Some(h.server_config.clone()));

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let mut root = std::env::temp_dir();
        root.push(format!(
            "httpjet-h3-mig-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(root.join("logs")).unwrap();
        let state = rt.block_on(async {
            let mut cfg = hj_core::config::ServerConfig::default();
            cfg.server_root = root.clone();
            cfg.security.access_control = vec![
                hj_core::config::AccessRule {
                    spec: "ALL".into(),
                    trusted: false,
                    allow: true,
                },
                hj_core::config::AccessRule {
                    spec: "198.51.100.0/24".into(),
                    trusted: false,
                    allow: false,
                },
            ];
            crate::state::ServerState::new(
                Arc::new(cfg),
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
        let serving_view =
            crate::serving_generation::ServingView::new(Arc::new(arc_swap::ArcSwap::new(state)));

        let now = Instant::now();
        let initial_peer: SocketAddr = "203.0.113.10:50000".parse().unwrap();
        let spoofed_loopback: SocketAddr = "127.0.0.1:50001".parse().unwrap();
        let denied_peer: SocketAddr = "198.51.100.99:50002".parse().unwrap();

        let (client_hd, mut client) = h
            .client
            .connect(now, h.client_config.clone(), SERVER, "localhost")
            .unwrap();
        let mut conns = FxConnMap::default();
        let mut h3 = FxConnMap::default();
        let mut policy = h.policy();
        policy.serving_view = Some(serving_view);

        let mut buf = Vec::new();
        let transmit = client.poll_transmit(now, 1, &mut buf).unwrap();
        let incoming = match h.server.handle(
            now,
            initial_peer,
            None,
            None,
            BytesMut::from(&buf[..transmit.size]),
            &mut h.scratch,
        ) {
            Some(DatagramEvent::NewConnection(inc)) => inc,
            _ => panic!("expected NewConnection"),
        };
        let (hd, conn, slot) = match admit_incoming(
            &mut h.server,
            incoming,
            now,
            &mut h.scratch,
            true,
            &h.runtime,
            &h.handshakes,
            None,
        ) {
            Admission::Accepted(hd, conn, slot, _source) => (hd, conn, slot),
            _ => panic!("expected Accepted"),
        };
        let mut st = h.runtime.accepted_state_with_policy(slot, now, 1, &policy);
        st.handshake_peer = Some(conn.remote_address());
        st.last_checked_peer_ip = Some(conn.remote_address().ip());
        conns.insert(hd, conn);
        h3.insert(hd, st);

        h.drive_handshake(
            &mut conns,
            &mut h3,
            hd,
            client_hd,
            &mut client,
            initial_peer,
            now,
        );
        assert!(h3[&hd].connected);
        assert!(!h3[&hd].rejected);
        assert_eq!(h3[&hd].handshake_peer, Some(initial_peer));

        // Client migrates to spoofed loopback address 127.0.0.1:50001.
        client.ping();
        h.to_server(&mut conns, &mut client, spoofed_loopback, now);
        let req_cfg = H3RequestConfig::new(H3RequestLimits::new(1024, 1024), None);
        service_conn(
            &mut h.server,
            conns.get_mut(&hd).unwrap(),
            h3.get_mut(&hd).unwrap(),
            hd,
            now,
            true,
            req_cfg,
        );
        assert_eq!(conns[&hd].remote_address(), spoofed_loopback);
        assert_eq!(h3[&hd].handshake_peer, Some(initial_peer));
        assert!(!h3[&hd].rejected);

        // Client migrates to ACL-denied IP 198.51.100.99:50002 -> connection rejected.
        client.ping();
        h.to_server(&mut conns, &mut client, denied_peer, now);
        service_conn(
            &mut h.server,
            conns.get_mut(&hd).unwrap(),
            h3.get_mut(&hd).unwrap(),
            hd,
            now,
            true,
            req_cfg,
        );
        assert_eq!(conns[&hd].remote_address(), denied_peer);
        assert!(
            h3[&hd].rejected,
            "migrating to an ACL-denied peer IP must reject and close the connection"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// (#1230) A connection that drains outside a service pass still has its `Drained`
    /// event queued; the reap must forward it, or the endpoint keeps the connection's
    /// routing state for good.
    #[test]
    fn a_connection_drained_after_its_last_service_pass_is_released_by_the_endpoint() {
        let mut h = Harness::new(0);
        let now = Instant::now();
        let config = H3RequestConfig::new(H3RequestLimits::new(1024, 1024), None);
        let (_, mut client) = h.connect(now);
        let datagram = Harness::first_datagram(&mut client, now);
        let (hd, conn, state) = h.accepted(spoofed(2), &datagram, now);
        let mut conns: FxConnMap<_> = [(hd, conn)].into_iter().collect();
        let mut h3: FxConnMap<_> = [(hd, state)].into_iter().collect();
        service_conn(
            &mut h.server,
            conns.get_mut(&hd).unwrap(),
            h3.entry(hd).or_default(),
            hd,
            now,
            true,
            config,
        );
        assert_eq!(h.server.open_connections(), 1);

        // The idle timer fires with no service pass afterwards.
        let later = now + Duration::from_secs(120);
        conns.get_mut(&hd).unwrap().handle_timeout(later);
        assert!(conns[&hd].is_drained());
        assert!(!h3[&hd].endpoint_drained);

        reap_connections(
            &mut h.server,
            &mut conns,
            &mut h3,
            &mut ConnectionDeadlineIndex::default(),
            &mut FxConnSet::default(),
            vec![hd],
        );
        assert!(conns.is_empty());
        assert_eq!(h.server.open_connections(), 0);
    }

    /// A flood of self-closing Initials from spoofed sources reaches the Retry
    /// threshold instead of being accepted without limit, and leaves nothing behind.
    #[test]
    fn a_flood_of_self_closing_initials_draws_retries_and_holds_no_connections() {
        let mut h = Harness::new(0);
        let now = Instant::now();
        let config = H3RequestConfig::new(H3RequestLimits::new(1024, 1024), None);
        let mut conns = FxConnMap::default();
        let mut h3 = FxConnMap::default();
        let mut deadlines = ConnectionDeadlineIndex::default();
        let mut to_drive = FxConnSet::default();
        let (mut accepted, mut retried) = (0u64, 0u64);
        for i in 0..200u16 {
            let (_, mut client) = h.connect(now);
            client.close(now, 0u32.into(), Bytes::new());
            let datagram = Harness::first_datagram(&mut client, now);
            let incoming = h.incoming(spoofed(i), &datagram, now);
            match h.admit(incoming, now) {
                Admission::Accepted(hd, conn, slot, _source) => {
                    accepted += 1;
                    let state = h
                        .runtime
                        .accepted_state_with_policy(slot, now, 1, &h.policy());
                    conns.insert(hd, conn);
                    h3.insert(hd, state);
                    service_conn(
                        &mut h.server,
                        conns.get_mut(&hd).unwrap(),
                        h3.entry(hd).or_default(),
                        hd,
                        now,
                        true,
                        config,
                    );
                    reap_connections(
                        &mut h.server,
                        &mut conns,
                        &mut h3,
                        &mut deadlines,
                        &mut to_drive,
                        vec![hd],
                    );
                }
                Admission::Transmit(_) => retried += 1,
                Admission::Dropped => panic!("an Initial is answered or accepted"),
            }
        }
        assert_eq!(accepted, H3_RETRY_THRESHOLD_PER_CORE);
        assert_eq!(retried, 200 - H3_RETRY_THRESHOLD_PER_CORE);
        assert!(conns.is_empty() && h3.is_empty());
        assert_eq!(h.server.open_connections(), 0);
        release_aborted_handshake_slots(Instant::now() + H3_ABORTED_HANDSHAKE_HOLD);
        assert_eq!(h.handshakes.load(Relaxed), 0);
    }

    #[test]
    fn server_does_not_advertise_quic_datagrams() {
        let mut h = Harness::new(65_000);
        let mut e = h.establish(spoofed(5), Instant::now());
        assert_eq!(
            e.client.datagrams().max_size(),
            None,
            "max_datagram_frame_size must not be advertised without RFC 9297 support"
        );
        assert!(matches!(
            e.client.datagrams().send(Bytes::from_static(b"x"), true),
            Err(quinn_proto::SendDatagramError::UnsupportedByPeer)
        ));
    }

    #[test]
    fn transferred_body_keeps_its_full_lease_until_quic_releases_it() {
        let mut h = Harness::new(65_000);
        let mut e = h.establish(spoofed(88), Instant::now());
        let conn = e.conns.get_mut(&e.hd).unwrap();
        let id = conn.streams().open(Dir::Uni).unwrap();
        let global = Arc::new(hj_core::budget::BodyBufferBudget::new(64 * 1024));
        let budget = H3EgressBudget::new(global.clone());
        let body = Bytes::from(vec![0x5a; 32 * 1024]);
        let pointer = body.as_ptr();
        let mut part =
            PendingPart::data_frame(body, None, Some(budget.reserve(40 * 1024).unwrap()));
        assert!(matches!(&part, PendingPart::DataFrame { data, .. } if data.as_ptr() == pointer));
        let mut sent = 0;
        assert_eq!(
            part.write_capped(&mut conn.send_stream(id), &mut sent, None),
            Ok(true)
        );
        assert!(sent > 32 * 1024);
        drop(part);
        assert_eq!(
            global.in_flight(),
            40 * 1024,
            "QUIC retains the shared body and its lease"
        );
        e.conns.clear();
        assert_eq!(
            global.in_flight(),
            0,
            "connection disposal releases all retained slices"
        );
    }

    #[test]
    fn shared_body_partial_writes_register_credit_and_resume_without_duplicates() {
        let mut h = Harness::new(65_000);
        let mut transport = quinn_proto::TransportConfig::default();
        transport.receive_window(1024u32.into());
        transport.stream_receive_window(1024u32.into());
        h.client_config.transport_config(Arc::new(transport));
        let start = Instant::now();
        let peer = spoofed(89);
        let mut e = h.establish(peer, start);
        let id = e
            .conns
            .get_mut(&e.hd)
            .unwrap()
            .streams()
            .open(Dir::Uni)
            .unwrap();
        let body = Bytes::from(vec![0x3c; 4096]);
        let mut expected = Vec::new();
        encode_h3_data_frame(&mut expected, &body);
        let mut part = PendingPart::data_frame(body, None, None);
        let mut sent = 0;
        assert_eq!(
            part.write_capped(
                &mut e.conns.get_mut(&e.hd).unwrap().send_stream(id),
                &mut sent,
                None
            ),
            Err(WriteError::Blocked)
        );
        assert!(sent > 0 && sent < expected.len() as u64);
        let mut received = Vec::new();
        let mut saw_writable = false;
        let mut finished = false;
        let mut peer_fin = false;
        for tick in 1..=500 {
            let now = start + Duration::from_millis(tick);
            for connection in [&mut e.client, e.conns.get_mut(&e.hd).unwrap()] {
                if connection
                    .poll_timeout()
                    .is_some_and(|deadline| deadline <= now)
                {
                    connection.handle_timeout(now);
                }
            }
            h.to_client(
                e.conns.get_mut(&e.hd).unwrap(),
                e.client_handle,
                &mut e.client,
                now,
            );
            if let Ok(mut chunks) = e.client.recv_stream(id).read(true) {
                loop {
                    match chunks.next(usize::MAX) {
                        Ok(Some(chunk)) => received.extend_from_slice(&chunk.bytes),
                        Ok(None) => {
                            peer_fin = true;
                            break;
                        }
                        Err(quinn_proto::ReadError::Blocked) => break,
                        Err(error) => panic!("unexpected receive error: {error:?}"),
                    }
                }
                let _ = chunks.finalize();
            }
            h.to_server(&mut e.conns, &mut e.client, peer, now);
            let conn = e.conns.get_mut(&e.hd).unwrap();
            while let Some(event) = conn.poll() {
                if matches!(event, Event::Stream(StreamEvent::Writable { id: stream }) if stream == id)
                {
                    saw_writable = true;
                }
            }
            if !finished {
                match part.write_capped(&mut conn.send_stream(id), &mut sent, None) {
                    Ok(true) => {
                        conn.send_stream(id).finish().unwrap();
                        finished = true;
                    }
                    Err(WriteError::Blocked) => {}
                    result => panic!("unexpected send result: {result:?}"),
                }
            }
            if peer_fin {
                break;
            }
        }
        assert!(
            saw_writable,
            "the exhausted connection window must register for credit"
        );
        assert!(
            finished && peer_fin,
            "flow-control updates must let the response finish"
        );
        assert_eq!(received, expected);
        assert_eq!(sent, expected.len() as u64);
    }

    #[tokio::test]
    async fn overdue_pump_yields_to_a_deferred_request_before_the_next_turn() {
        let mut h = Harness::new(65_000);
        let bridge = crate::uring::bridge::spawn_on_current(1, |_, _| async {
            panic!("this regression expires handshakes, not application requests")
        });
        let bridge = std::rc::Rc::new(bridge);
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        let local = socket.local_addr().unwrap();
        let peer_socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let peer = peer_socket.local_addr().unwrap();
        let policy = h.policy();
        let mut slots = Some(Box::new(recv_slots()));
        let mut metas = [quinn_udp::RecvMeta::default(); GRO_BATCH];
        let mut scratch = Vec::new();
        let mut tx_scratch = Vec::new();
        let mut conns = FxConnMap::default();
        let mut states = FxConnMap::default();
        let mut deadlines = ConnectionDeadlineIndex::default();
        let mut epoch = 1;
        let inflight = std::rc::Rc::new(std::cell::Cell::new(1));
        let resumed = std::rc::Rc::new(std::cell::Cell::new(false));
        let (tx, rx) = local_comp_channel(1);
        let mut work = FxConnSet::default();
        let mut runtime = crate::uring::build_core_runtime().unwrap();
        runtime.block_on(async {
            let udp = IoUringDatagram::new(UdpSocket::from_std(socket).unwrap(), None).unwrap();
            let child_resumed = resumed.clone();
            let child_inflight = inflight.clone();
            scheduling::inline_or_spawn(async move {
                let _guard = InflightGuard(child_inflight);
                // The same handoff as a cache-expiry decline: the first poll
                // returns Pending and the spawned task must receive a fresh poll.
                scheduling::defer_bridge_from_inline().await;
                child_resumed.set(true);
            })
            .await;
            assert!(!resumed.get());

            for turn in 0..3 {
                // Each turn contains a genuine expired handshake in the real
                // deadline index. Its QUIC work is synchronous: no socket wait
                // happens to provide the missing scheduler boundary for us.
                let accepted_at = Instant::now() - H3_HANDSHAKE_TIMEOUT - Duration::from_secs(1);
                let (_, mut client) = h.connect(accepted_at);
                let initial = Harness::first_datagram(&mut client, accepted_at);
                let incoming = h.incoming(peer, &initial, accepted_at);
                let Admission::Accepted(hd, conn, slot, _source) = h.admit(incoming, accepted_at)
                else {
                    panic!("fixture must admit the unfinished handshake");
                };
                conns.insert(hd, conn);
                states.insert(
                    hd,
                    h.runtime
                        .accepted_state_with_policy(slot, accepted_at, epoch, &policy),
                );
                epoch += 1;
                deadlines.sync(hd, connection_deadline(&mut conns, &states, hd));
                let now = Instant::now();
                assert!(deadlines.next().is_some_and(|deadline| deadline <= now));
                deadlines.extend_due(&mut work, now);
                assert!(work.contains(&hd));
                let mut no_recv_multi = None;
                let pump = pump::<MAX_PUMP_ROUNDS>(
                    &udp,
                    None,
                    &mut no_recv_multi,
                    &mut slots,
                    &mut metas,
                    &mut scratch,
                    &mut tx_scratch,
                    &mut h.server,
                    &mut conns,
                    &mut states,
                    &mut deadlines,
                    &mut epoch,
                    &h.handshakes,
                    &inflight,
                    &bridge,
                    local,
                    &tx,
                    &rx,
                    &h.runtime,
                    &policy,
                    true,
                    &mut work,
                );
                if turn < 2 {
                    // The old continuation can keep handling new due work in
                    // this same parent poll while the child remains queued.
                    pump.await;
                    assert!(!resumed.get(), "old control unexpectedly yielded");
                    assert_eq!(inflight.get(), 1);
                } else {
                    complete_overdue_pump(pump, true).await;
                    assert!(
                        resumed.get(),
                        "deferred request missed the scheduler boundary"
                    );
                    assert_eq!(inflight.get(), 0);
                }
                assert!(states.get(&hd).is_none_or(|state| state.rejected));
            }
        });
    }

    #[tokio::test]
    async fn capped_pump_retains_writable_work_without_a_near_timer() {
        let mut h = Harness::new(65_000);
        let mut transport = quinn_proto::TransportConfig::default();
        transport.receive_window(1024u32.into());
        transport.stream_receive_window(1024u32.into());
        h.client_config.transport_config(Arc::new(transport));
        let peer_socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let peer = peer_socket.local_addr().unwrap();
        // Exchange the modeled datagrams under a fixed clock, with no network
        // delivery or scheduling race deciding whether the Writable event exists.
        let start = Instant::now() - Duration::from_secs(2);
        let mut e = h.establish(peer, start);
        let conn = e.conns.get_mut(&e.hd).unwrap();
        let id = conn.streams().open(Dir::Uni).unwrap();
        e.h3.get_mut(&e.hd).unwrap().pending.insert(
            id,
            PendingSend {
                completion: None,
                parts: std::iter::once(PendingPart::contiguous(vec![0x3c; 4096], None)).collect(),
                fin: true,
                headers_on_wire: false,
                stall: None,
            },
        );
        pump_stream(conn, e.h3.get_mut(&e.hd).unwrap(), id);
        let remaining = |state: &H3State| match state.pending[&id].parts.front().unwrap() {
            PendingPart::Contiguous { data, .. } => data.len(),
            _ => unreachable!(),
        };
        let before = remaining(&e.h3[&e.hd]);
        assert!(before > 0 && before < 4096);
        let mut received = 0;
        for tick in 1..=16 {
            let now = start + Duration::from_millis(tick * 100);
            for connection in [&mut e.client, e.conns.get_mut(&e.hd).unwrap()] {
                if connection
                    .poll_timeout()
                    .is_some_and(|deadline| deadline <= now)
                {
                    connection.handle_timeout(now);
                }
            }
            h.to_client(
                e.conns.get_mut(&e.hd).unwrap(),
                e.client_handle,
                &mut e.client,
                now,
            );
            if let Ok(mut chunks) = e.client.recv_stream(id).read(true) {
                while let Ok(Some(chunk)) = chunks.next(usize::MAX) {
                    received += chunk.bytes.len();
                }
                let _ = chunks.finalize();
            }
            h.to_server(&mut e.conns, &mut e.client, peer, now);
        }
        assert!(received > 0);
        assert_eq!(remaining(&e.h3[&e.hd]), before);
        let near = Instant::now() + Duration::from_secs(1);
        assert!(
            connection_deadline(&mut e.conns, &e.h3, e.hd).is_none_or(|deadline| deadline > near)
        );

        let bridge = crate::uring::bridge::spawn_on_current(1, |_, _| async {
            panic!("this regression has no application requests")
        });
        let bridge = std::rc::Rc::new(bridge);
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        let local = socket.local_addr().unwrap();
        let policy = h.policy();
        let mut slots = Some(Box::new(recv_slots()));
        let mut metas = [quinn_udp::RecvMeta::default(); GRO_BATCH];
        let mut scratch = Vec::new();
        let mut tx_scratch = Vec::new();
        let mut deadlines = ConnectionDeadlineIndex::default();
        let mut epoch = 1;
        let inflight = std::rc::Rc::new(std::cell::Cell::new(0));
        let (tx, rx) = local_comp_channel(1);
        let mut work = FxConnSet::from_iter([e.hd]);
        let mut runtime = crate::uring::build_core_runtime().unwrap();
        runtime.block_on(async {
            let udp = IoUringDatagram::new(UdpSocket::from_std(socket).unwrap(), None).unwrap();
            // The final drain of a capped pump already consumed the credit
            // datagram. No rounds remain, but its queued Writable must survive.
            let mut no_recv_multi = None;
            pump::<0>(
                &udp,
                None,
                &mut no_recv_multi,
                &mut slots,
                &mut metas,
                &mut scratch,
                &mut tx_scratch,
                &mut h.server,
                &mut e.conns,
                &mut e.h3,
                &mut deadlines,
                &mut epoch,
                &h.handshakes,
                &inflight,
                &bridge,
                local,
                &tx,
                &rx,
                &h.runtime,
                &policy,
                true,
                &mut work,
            )
            .await;
            assert_eq!(work, FxConnSet::from_iter([e.hd]));
            assert!(deadlines.next().is_none_or(|deadline| deadline > near));
            pending_work_wait(!work.is_empty(), true).await;
            // A loaded machine can stop this thread until quinn's own timer is due,
            // which queues the connection again. Each such timer doubles.
            for _ in 0..16 {
                if work.is_empty() {
                    break;
                }
                pump::<1>(
                    &udp,
                    None,
                    &mut no_recv_multi,
                    &mut slots,
                    &mut metas,
                    &mut scratch,
                    &mut tx_scratch,
                    &mut h.server,
                    &mut e.conns,
                    &mut e.h3,
                    &mut deadlines,
                    &mut epoch,
                    &h.handshakes,
                    &inflight,
                    &bridge,
                    local,
                    &tx,
                    &rx,
                    &h.runtime,
                    &policy,
                    true,
                    &mut work,
                )
                .await;
            }
            assert!(remaining(&e.h3[&e.hd]) < before, "queued Writable was lost");
            assert!(work.is_empty(), "a genuinely blocked stream was requeued");
        });
    }

    #[test]
    fn recv_drain_hands_quinn_owned_copies_of_each_datagram() {
        let mut h = Harness::new(65_000);
        let now = Instant::now();
        let policy = h.policy();
        let server_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        server_sock.set_nonblocking(true).unwrap();
        let server_addr = server_sock.local_addr().unwrap();
        let client_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let (_, mut client) = h
            .client
            .connect(now, h.client_config.clone(), server_addr, "localhost")
            .unwrap();
        let mut buf = Vec::new();
        loop {
            buf.clear();
            let Some(transmit) = client.poll_transmit(now, 1, &mut buf) else {
                break;
            };
            client_sock
                .send_to(&buf[..transmit.size], server_addr)
                .unwrap();
        }
        let mut slots = Some(Box::new(recv_slots()));
        let bases: Vec<*const u8> = slots
            .as_deref()
            .unwrap()
            .iter()
            .map(|slot| slot.as_ptr())
            .collect();
        let mut metas = [quinn_udp::RecvMeta::default(); GRO_BATCH];
        let mut scratch = Vec::new();
        let mut conns = FxConnMap::default();
        let mut h3 = FxConnMap::default();
        let mut deadlines = ConnectionDeadlineIndex::default();
        let mut epoch = 0;
        let mut affected = FxConnSet::default();
        let pending_send = ConnectionHandle(usize::MAX);
        affected.insert(pending_send);
        let mut rt = crate::uring::build_core_runtime().unwrap();
        rt.block_on(async {
            let udp =
                IoUringDatagram::new(UdpSocket::from_std(server_sock).unwrap(), None).unwrap();
            monoio::time::timeout(Duration::from_secs(1), udp.readable())
                .await
                .unwrap()
                .unwrap();
            recv_drain(
                &udp,
                &mut slots,
                &mut metas,
                &mut scratch,
                &mut h.server,
                &mut conns,
                &mut h3,
                &mut deadlines,
                &mut epoch,
                &h.handshakes,
                &h.runtime,
                &policy,
                true,
                now,
                &mut affected,
            )
            .await;
        });
        assert_eq!(
            affected.len(),
            2,
            "the client's Initial is merged with already pending send work"
        );
        assert!(affected.contains(&pending_send));
        assert_eq!(conns.len(), 1);
        let slots = slots.as_deref().unwrap();
        let after: Vec<*const u8> = slots.iter().map(|slot| slot.as_ptr()).collect();
        assert_eq!(bases, after, "recv slots are reused in place");
        assert!(slots.iter().all(|slot| slot.len() == MAX_DATAGRAM));
    }

    #[test]
    fn first_response_flush_requires_a_new_isolated_request() {
        let mut h = Harness::new(65_000);
        let now = Instant::now();
        let peer = spoofed(91);
        let mut e = h.establish(peer, now);
        let mut coalesce = 0;
        for expected in [FlushMode::FirstResponse, FlushMode::Coalesce] {
            let id = e.client.streams().open(Dir::Bi).unwrap();
            let mut stream = e.client.send_stream(id);
            stream.write(b"request").unwrap();
            stream.finish().unwrap();
            h.to_server(&mut e.conns, &mut e.client, peer, now);
            let conn = e.conns.get_mut(&e.hd).unwrap();
            assert_eq!(conn.streams().accept(Dir::Bi), Some(id));
            assert_eq!(FlushMode::for_requests(true, conn, &mut coalesce), expected);
            assert_eq!(
                FlushMode::for_requests(false, conn, &mut coalesce),
                FlushMode::Coalesce
            );
            if expected == FlushMode::FirstResponse {
                // Use the isolated connection to simulate the tail of a burst.
                coalesce = 8;
                for remaining in (0..8).rev() {
                    assert_eq!(
                        FlushMode::for_requests(false, conn, &mut coalesce),
                        FlushMode::Coalesce
                    );
                    assert_eq!(
                        FlushMode::for_requests(true, conn, &mut coalesce),
                        FlushMode::Coalesce
                    );
                    assert_eq!(coalesce, remaining);
                }
                assert_eq!(
                    FlushMode::for_requests(true, conn, &mut coalesce),
                    FlushMode::FirstResponse
                );
            }
        }
        assert_eq!(coalesce, 8);
    }

    #[test]
    fn a_turn_leaves_a_short_last_message_to_the_next_one() {
        // 1,452-byte MTU: 45 to a message, so 48 would be 45 + 3.
        assert_eq!(whole_messages(48, 45), 45);
        assert_eq!(whole_messages(48, 48), 48);
        assert_eq!(whole_messages(MAX_TX_DATAGRAMS, 45), 90);
        assert_eq!(whole_messages(MAX_TX_DATAGRAMS, 32), 96);
        assert_eq!(whole_messages(48, 20), 40);
        // Half a message is worth sending (aarch64 takes 32 segments), and so is all of a turn
        // that fits in one.
        assert_eq!(whole_messages(48, 32), 48);
        assert_eq!(whole_messages(16, 45), 16);
        assert_eq!(whole_messages(48, 1), 48);
        assert_eq!(whole_messages(48, 0), 48);
    }

    #[test]
    fn first_response_keeps_the_unsent_batch_on_backpressure() {
        let sink = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        let state = UdpSocketState::new(UdpSockRef::from(&socket)).unwrap();
        let mut h = Harness::new(65_000);
        let now = Instant::now();
        let mut e = h.establish(sink.local_addr().unwrap(), now);
        let conn = e.conns.get_mut(&e.hd).unwrap();
        let id = conn.streams().open(Dir::Uni).unwrap();
        let body = vec![0x5a; 256 * 1024];
        assert_eq!(conn.send_stream(id).write(&body).unwrap(), body.len());
        let before = conn.stats().udp_tx.datagrams;
        let mut rt = crate::uring::build_core_runtime().unwrap();
        rt.block_on(async {
            let udp = IoUringDatagram::from_parts_with_limit(
                UdpSocket::from_std(socket).unwrap(),
                state,
                GsoSegments::ThirtyTwo,
                SendBatch::Four,
            );
            assert_eq!(FlushMode::Coalesce.first_batch(&udp), MAX_TX_DATAGRAMS);
            assert_eq!(FlushMode::Standalone.first_batch(&udp), MAX_TX_DATAGRAMS);
            if udp.transmit_segment_cap(MAX_TX_DATAGRAMS) <= FIRST_RESPONSE_DATAGRAMS {
                assert_eq!(FlushMode::FirstResponse.first_batch(&udp), MAX_TX_DATAGRAMS);
                return;
            }
            let limit = FlushMode::FirstResponse.first_batch(&udp);
            assert_eq!(limit, FIRST_RESPONSE_DATAGRAMS);
            udp.defer_next_batch_for_test();
            let mut scratch = Vec::with_capacity(MAX_DATAGRAM);
            assert!(flush_conn_batched(
                &udp,
                &mut e.conns,
                e.hd,
                now,
                &mut scratch,
                FlushMode::FirstResponse,
            ));
            assert!(udp.send_blocked());
            assert!(udp.pending_send_count() > 0);
            assert_eq!(FlushMode::FirstResponse.first_batch(&udp), MAX_TX_DATAGRAMS);
            let produced = e.conns[&e.hd].stats().udp_tx.datagrams - before;
            assert_eq!(produced, limit as u64);
            monoio::time::timeout(Duration::from_secs(1), udp.writable())
                .await
                .unwrap()
                .unwrap();
            assert!(udp.flush_pending());
            assert_eq!(udp.pending_send_count(), 0);
            // Test the whole turn with fresh congestion credit. The first
            // connection has no peer ACKing the previous 24 datagrams.
            let mut e = h.establish(sink.local_addr().unwrap(), now);
            let conn = e.conns.get_mut(&e.hd).unwrap();
            let id = conn.streams().open(Dir::Uni).unwrap();
            assert_eq!(conn.send_stream(id).write(&body).unwrap(), body.len());
            let before = e.conns[&e.hd].stats().udp_tx.datagrams;
            let more = flush_conn_batched(
                &udp,
                &mut e.conns,
                e.hd,
                now,
                &mut scratch,
                FlushMode::FirstResponse,
            );
            // A new connection's congestion window can end before the turn does.
            let produced = e.conns[&e.hd].stats().udp_tx.datagrams - before;
            assert!(produced > FIRST_RESPONSE_DATAGRAMS as u64);
            assert!(produced <= MAX_TX_DATAGRAMS as u64);
            assert_eq!(more, produced == MAX_TX_DATAGRAMS as u64);
            assert!(udp.has_pending_sends());
            assert!(udp.flush_pending());
        });
    }

    #[test]
    fn flush_conn_follows_quinn_udp_disabling_segmentation_offload() {
        for (requested, batch) in [GsoSegments::Ten, GsoSegments::Twenty]
            .into_iter()
            .flat_map(|requested| {
                [SendBatch::One, SendBatch::Four, SendBatch::Sixteen]
                    .map(|batch| (requested, batch))
            })
        {
            let sink = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            sink.set_nonblocking(true).unwrap();
            let sink_addr = sink.local_addr().unwrap();
            let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            sock.set_nonblocking(true).unwrap();
            // The kernel refuses UDP GSO on a socket that sends without checksums
            // (EINVAL), the failure shape of a route or NIC without segmentation offload.
            let one: libc::c_int = 1;
            // SAFETY: `sock` owns a live fd; the option value is a c_int of the stated size.
            let rc = unsafe {
                libc::setsockopt(
                    sock.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_NO_CHECK,
                    (&one as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            assert_eq!(rc, 0);
            let udp_state = UdpSocketState::new(UdpSockRef::from(&sock)).unwrap();
            let at_startup = udp_state.max_gso_segments();
            if at_startup < 2 {
                eprintln!("skipped: this kernel has no UDP GSO");
                return;
            }
            assert_eq!(
                datagram::segment_cap(udp_state.max_gso_segments(), requested, MAX_TX_DATAGRAMS),
                at_startup.min(requested as usize)
            );
            let probe = [0u8; 2400];
            let segmented = UdpTransmit {
                destination: sink_addr,
                ecn: None,
                contents: &probe,
                segment_size: Some(1200),
                src_ip: None,
            };
            assert!(
                udp_state
                    .try_send(UdpSockRef::from(&sock), &segmented)
                    .is_err()
            );
            assert_eq!(udp_state.max_gso_segments(), 1, "quinn-udp halted GSO");
            assert_eq!(
                datagram::segment_cap(udp_state.max_gso_segments(), requested, MAX_TX_DATAGRAMS),
                1
            );

            // A connection with many datagrams queued must still reach its peer.
            let mut h = Harness::new(65_000);
            let now = Instant::now();
            let mut e = h.establish(sink_addr, now);
            let conn = e.conns.get_mut(&e.hd).unwrap();
            let id = conn.streams().open(Dir::Uni).unwrap();
            let written = conn.send_stream(id).write(&[0x5a; 16 * 1024]).unwrap();
            assert!(written > 4 * 1200);
            let mut tbuf = Vec::new();
            let mut rt = crate::uring::build_core_runtime().unwrap();
            rt.block_on(async {
                let udp = IoUringDatagram::from_parts_with_limit(
                    UdpSocket::from_std(sock).unwrap(),
                    udp_state,
                    requested,
                    batch,
                );
                assert_eq!(udp.transmit_segment_cap(MAX_TX_DATAGRAMS), 1);
                assert_eq!(FlushMode::FirstResponse.first_batch(&udp), MAX_TX_DATAGRAMS);
                flush_conn(&udp, &mut e.conns, e.hd, now, &mut tbuf).await;
            });
            // A successful send need not be immediately visible to a nonblocking
            // loopback receiver on a virtualized host.
            sink.set_nonblocking(false).unwrap();
            sink.set_read_timeout(Some(Duration::from_millis(100)))
                .unwrap();
            let mut received = 0;
            let mut datagram = [0u8; MAX_DATAGRAM];
            while let Ok(n) = sink.recv(&mut datagram) {
                assert!(n <= 1500, "a {n}-byte receive was not a single datagram");
                received += 1;
            }
            assert!(
                received >= 2,
                "only {received} datagrams arrived: transmits kept requesting GSO"
            );
        }
    }

    #[test]
    fn blocked_batch_yields_to_timer_preserves_other_connection_and_drains_on_writable() {
        blocked_send_yields_and_drains(SendBatch::Four);
    }

    #[test]
    fn a_blocked_send_of_one_message_yields_and_drains_like_a_batch() {
        blocked_send_yields_and_drains(SendBatch::One);
    }

    fn blocked_send_yields_and_drains(batch: SendBatch) {
        let first_sink = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let second_sink = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        let state = UdpSocketState::new((&socket).into()).unwrap();
        let mut h = Harness::new(65_000);
        let now = Instant::now();
        let mut first = h.establish(first_sink.local_addr().unwrap(), now);
        let mut second = h.establish(second_sink.local_addr().unwrap(), now);
        let second_hd = second.hd;
        let first_stream = first
            .conns
            .get_mut(&first.hd)
            .unwrap()
            .streams()
            .open(Dir::Uni)
            .unwrap();
        let second_stream = second
            .conns
            .get_mut(&second.hd)
            .unwrap()
            .streams()
            .open(Dir::Uni)
            .unwrap();
        let body = [0x5a; 1024];
        for (connections, handle, stream) in [
            (&mut first.conns, first.hd, first_stream),
            (&mut second.conns, second.hd, second_stream),
        ] {
            let mut send = connections.get_mut(&handle).unwrap().send_stream(stream);
            assert_eq!(send.write(&body).unwrap(), body.len());
            send.finish().unwrap();
        }
        first.conns.extend(second.conns);
        let before_second = first.conns[&second_hd].stats().udp_tx.datagrams;
        let mut scratch = Vec::with_capacity(MAX_DATAGRAM);
        let mut runtime = crate::uring::build_core_runtime().unwrap();
        runtime.block_on(async {
            let udp = IoUringDatagram::from_parts_with_limit(
                UdpSocket::from_std(socket).unwrap(),
                state,
                GsoSegments::Ten,
                batch,
            );
            // Inject a no-acceptance EAGAIN at the actual adapter boundary. The
            // subsequent readiness wait and sendmmsg are real loopback I/O.
            udp.defer_next_batch_for_test();
            assert!(flush_conn(&udp, &mut first.conns, first.hd, now, &mut scratch).await);
            assert!(udp.send_blocked());
            let queued = udp.pending_send_count();
            assert!(queued > 0);
            assert!(flush_conn(&udp, &mut first.conns, second_hd, now, &mut scratch).await);
            assert_eq!(
                first.conns[&second_hd].stats().udp_tx.datagrams,
                before_second
            );
            assert_eq!(udp.pending_send_count(), queued);
            // Poll then retain the actual PollAdd future across another ready
            // branch, matching the endpoint's persistent select waiter.
            use std::future::Future;
            let mut writable_wait = Box::pin(udp.writable());
            let initial =
                std::future::poll_fn(|cx| std::task::Poll::Ready(writable_wait.as_mut().poll(cx)))
                    .await;
            assert!(initial.is_pending(), "initial io_uring poll is submitted");
            // Neither the blocked sender nor another runnable connection waits
            // inside flush_conn. The actor can still observe an elapsed timer.
            monoio::time::timeout(
                Duration::from_secs(1),
                monoio::time::sleep(Duration::from_millis(1)),
            )
            .await
            .unwrap();
            assert_eq!(udp.pending_send_count(), queued);
            monoio::time::timeout(Duration::from_secs(1), writable_wait.as_mut())
                .await
                .unwrap()
                .unwrap();
            drop(writable_wait);
            assert!(udp.flush_pending());
            assert!(!udp.send_blocked());
            assert_eq!(udp.pending_send_count(), 0);
            flush_conn(
                &udp,
                &mut first.conns,
                second_hd,
                Instant::now(),
                &mut scratch,
            )
            .await;
            assert_eq!(udp.pending_send_count(), 0);

            // A forced grace deadline must not hang waiting for a queued send.
            let conn = first.conns.get_mut(&first.hd).unwrap();
            let more = conn.streams().open(Dir::Uni).unwrap();
            conn.send_stream(more)
                .write(b"forced-close-pending")
                .unwrap();
            udp.defer_next_batch_for_test();
            flush_conn(
                &udp,
                &mut first.conns,
                first.hd,
                Instant::now(),
                &mut scratch,
            )
            .await;
            assert!(udp.has_pending_sends());
            monoio::time::timeout(
                Duration::from_secs(1),
                close_h3_connections(&udp, &mut first.conns, b"drain deadline", &mut scratch),
            )
            .await
            .unwrap();
            assert!(
                first
                    .conns
                    .values()
                    .all(|connection| connection.is_closed())
            );
            assert!(udp.has_pending_sends());
            // Owned pending payloads die with the driver after forced closure.
            drop(udp);
        });
        for (sink, client) in [
            (first_sink, &mut first.client),
            (second_sink, &mut second.client),
        ] {
            sink.set_read_timeout(Some(Duration::from_millis(100)))
                .unwrap();
            let mut bytes = [0u8; MAX_DATAGRAM];
            while let Ok(count) = sink.recv(&mut bytes) {
                if let Some(DatagramEvent::ConnectionEvent(_, event)) = h.client.handle(
                    Instant::now(),
                    SERVER,
                    None,
                    None,
                    BytesMut::from(&bytes[..count]),
                    &mut h.scratch,
                ) {
                    client.handle_event(event);
                }
            }
        }
        assert_eq!(
            read_response(&mut first.client, first_stream).unwrap(),
            body
        );
        assert_eq!(
            read_response(&mut second.client, second_stream).unwrap(),
            body
        );
    }

    #[test]
    fn either_gso_cap_stops_at_quinn_congestion_or_pacing_without_acks() {
        for cap in [10, 20, 32, 48] {
            let mut h = Harness::new(65_000);
            let now = Instant::now();
            let mut e = h.establish(spoofed(99), now);
            let conn = e.conns.get_mut(&e.hd).unwrap();
            let id = conn.streams().open(Dir::Uni).unwrap();
            let body = vec![0x5a; 512 * 1024];
            assert_eq!(conn.send_stream(id).write(&body).unwrap(), body.len());
            let window = conn.stats().path.cwnd;
            let mut bytes = 0usize;
            let mut datagrams = 0;
            let mut stopped = false;
            let mut buffer = Vec::new();
            for _ in 0..64 {
                buffer.clear();
                let Some(tx) = conn.poll_transmit(now, cap, &mut buffer) else {
                    stopped = true;
                    break;
                };
                let segments = tx.segment_size.map_or(1, |size| tx.size.div_ceil(size));
                assert!(segments <= cap);
                datagrams += segments;
                bytes += tx.size;
            }
            assert!(stopped, "GSO{cap} ignored congestion/pacing without ACKs");
            assert!(bytes > 0 && bytes < body.len() / 2);
            // ACK-only/control/probe traffic is not charged identically to new
            // STREAM data. Allow a few control datagrams above the initial cwnd,
            // while proving the GSO limit cannot drain the queued response.
            assert!(
                bytes as u64 <= window + 4 * 1500,
                "{bytes}bytes exceed cwnd{window} under GSO{cap}"
            );
            assert!(
                datagrams <= (window / 1200) as usize + 8,
                "{datagrams} datagrams exceed cwnd{window} bound under GSO{cap}"
            );
        }
    }

    fn read_response(conn: &mut quinn_proto::Connection, id: StreamId) -> Result<Vec<u8>, u64> {
        let mut stream = conn.recv_stream(id);
        let mut chunks = stream.read(true).expect("the response stream is readable");
        let mut body = Vec::new();
        let end = loop {
            match chunks.next(usize::MAX) {
                Ok(Some(chunk)) => body.extend_from_slice(&chunk.bytes),
                Ok(None) => break Ok(()),
                Err(quinn_proto::ReadError::Reset(code)) => break Err(code.into_inner()),
                Err(quinn_proto::ReadError::Blocked) => panic!("the response did not finish"),
            }
        };
        let _ = chunks.finalize();
        end.map(|()| body)
    }

    #[test]
    fn oversized_and_overrunning_uploads_are_refused_like_h1_and_h2() {
        use super::h3_codec_tests::{UPLOAD_HEAD, request_stream};
        let mut h = Harness::new(65_000);
        let now = Instant::now();
        let addr = spoofed(11);
        let mut e = h.establish(addr, now);
        let with_length = |length: &'static [u8]| {
            let mut fields = UPLOAD_HEAD.to_vec();
            fields.push((b"content-length", length));
            fields
        };
        // The harness accepts request streams with 1024-byte header and body caps.
        let requests = [
            (request_stream(&with_length(b"5000"), &[100]), false),
            (request_stream(&with_length(b"10"), &[11]), false),
            (request_stream(&UPLOAD_HEAD, &[600, 600]), false),
            (request_stream(&with_length(b"4"), &[4]), true),
        ];
        let ids: Vec<StreamId> = requests
            .iter()
            .map(|(wire, fin)| {
                let id = e.client.streams().open(Dir::Bi).unwrap();
                let mut send = e.client.send_stream(id);
                assert_eq!(send.write(wire).unwrap(), wire.len());
                if *fin {
                    send.finish().unwrap();
                }
                id
            })
            .collect();
        h.to_server(&mut e.conns, &mut e.client, addr, now);
        let config = H3RequestConfig::new(H3RequestLimits::new(1024, 1024), None);
        service_conn(
            &mut h.server,
            e.conns.get_mut(&e.hd).unwrap(),
            e.h3.entry(e.hd).or_default(),
            e.hd,
            now,
            true,
            config,
        );
        let st = e.h3.get_mut(&e.hd).unwrap();
        let conn = e.conns.get_mut(&e.hd).unwrap();
        assert_eq!(receive_request_streams(conn, st, now), vec![ids[3]]);
        assert!(
            st.inflight_requests
                .get(&ids[3])
                .and_then(|r| r.frames.inspected_content_length())
                .is_some(),
            "the accepted upload validated its head without allocating decoded vecs"
        );
        for id in &ids[..3] {
            assert!(
                !st.inflight_requests.contains_key(id) && !st.inflight_requests.contains_key(id)
            );
        }
        assert!(st.pending.is_empty(), "each 413 was written whole");
        h.to_client(conn, e.client_handle, &mut e.client, now);

        let mut stopped = HashMap::new();
        while let Some(event) = e.client.poll() {
            if let Event::Stream(StreamEvent::Stopped { id, error_code }) = event {
                stopped.insert(id, error_code.into_inner());
            }
        }
        let too_large = h3_payload_too_large();
        let no_error = u64::from(H3_NO_ERROR);
        let message_error = u64::from(H3_MESSAGE_ERROR);
        assert_eq!(read_response(&mut e.client, ids[0]), Ok(too_large.clone()));
        assert_eq!(stopped.get(&ids[0]), Some(&no_error));
        assert_eq!(read_response(&mut e.client, ids[1]), Err(message_error));
        assert_eq!(stopped.get(&ids[1]), Some(&message_error));
        assert_eq!(read_response(&mut e.client, ids[2]), Ok(too_large));
        assert_eq!(stopped.get(&ids[2]), Some(&no_error));
        assert!(!stopped.contains_key(&ids[3]));
    }

    /// An over-limit header section gets a complete 431 and STOP_SENDING(H3_NO_ERROR), as
    /// H1 and H2 answer, not a stream reset the browser reports as a network error.
    #[test]
    fn oversized_request_headers_are_answered_431() {
        use super::h3_codec_tests::request_stream;
        let mut h = Harness::new(65_000);
        let now = Instant::now();
        let addr = spoofed(12);
        let mut e = h.establish(addr, now);
        let big = vec![b'a'; 2000];
        let mut fields = GET_HEAD.to_vec();
        fields.push((b"x-big", &big));
        let wire = request_stream(&fields, &[]);
        let id = e.client.streams().open(Dir::Bi).unwrap();
        // Left open, like an upload still in flight: STOP_SENDING tells it to stop.
        let mut send = e.client.send_stream(id);
        assert_eq!(send.write(&wire).unwrap(), wire.len());
        h.to_server(&mut e.conns, &mut e.client, addr, now);
        let config = H3RequestConfig::new(H3RequestLimits::new(1024, 1024), None);
        service_conn(
            &mut h.server,
            e.conns.get_mut(&e.hd).unwrap(),
            e.h3.entry(e.hd).or_default(),
            e.hd,
            now,
            true,
            config,
        );
        let st = e.h3.get_mut(&e.hd).unwrap();
        let conn = e.conns.get_mut(&e.hd).unwrap();
        assert!(receive_request_streams(conn, st, now).is_empty());
        assert!(st.pending.is_empty(), "the 431 was written whole");
        h.to_client(conn, e.client_handle, &mut e.client, now);
        let mut stopped = None;
        while let Some(event) = e.client.poll() {
            if let Event::Stream(StreamEvent::Stopped {
                id: stream,
                error_code,
            }) = event
                && stream == id
            {
                stopped = Some(error_code.into_inner());
            }
        }
        assert_eq!(
            read_response(&mut e.client, id),
            Ok(h3_error(http::StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE))
        );
        assert_eq!(stopped, Some(u64::from(H3_NO_ERROR)));
    }

    const GET_HEAD: [(&[u8], &[u8]); 4] = [
        (b":method", b"GET"),
        (b":scheme", b"https"),
        (b":authority", b"churn.test"),
        (b":path", b"/"),
    ];

    /// The application error code the client saw the server close with, if it has.
    fn client_close_code(client: &mut quinn_proto::Connection) -> Option<u64> {
        let mut code = None;
        while let Some(event) = client.poll() {
            if let Event::ConnectionLost {
                reason: quinn_proto::ConnectionError::ApplicationClosed(close),
            } = event
            {
                code = Some(close.error_code.into_inner());
            }
        }
        code
    }

    /// Drive one server pass in `drive_one_conn`'s order and return the request
    /// streams that reached dispatch.
    fn serve_pass(h: &mut Harness, e: &mut Established, now: Instant) -> Vec<StreamId> {
        let config = H3RequestConfig::new(H3RequestLimits::new(1024, 1024), None);
        service_conn(
            &mut h.server,
            e.conns.get_mut(&e.hd).unwrap(),
            e.h3.entry(e.hd).or_default(),
            e.hd,
            now,
            true,
            config,
        );
        let st = e.h3.get_mut(&e.hd).unwrap();
        if st.rejected {
            return Vec::new();
        }
        let conn = e.conns.get_mut(&e.hd).unwrap();
        receive_request_streams(conn, st, now)
    }

    /// A real request/response exchange up to the point where the entire body
    /// and FIN are accepted by QUIC, before the server transmits the response.
    fn queued_response(
        h: &mut Harness,
        peer: SocketAddr,
        now: Instant,
    ) -> (
        Established,
        StreamId,
        Vec<u8>,
        Arc<hj_core::budget::BodyBufferBudget>,
    ) {
        let mut e = h.establish(peer, now);
        let id = e.client.streams().open(Dir::Bi).unwrap();
        let request = super::h3_codec_tests::request_stream(&GET_HEAD, &[]);
        let mut send = e.client.send_stream(id);
        assert_eq!(send.write(&request).unwrap(), request.len());
        send.finish().unwrap();
        h.to_server(&mut e.conns, &mut e.client, peer, now);
        assert_eq!(serve_pass(h, &mut e, now), vec![id]);
        drop(reclaim_request(e.h3.get_mut(&e.hd).unwrap(), id));
        e.h3.get_mut(&e.hd)
            .unwrap()
            .request_cancellations
            .insert(id, Some(CancellationToken::new()));
        let wire = encode_h3_response(
            http::StatusCode::OK,
            &http::HeaderMap::new(),
            &vec![0x6b; 192 * 1024],
        );
        let global = Arc::new(hj_core::budget::BodyBufferBudget::new(256 * 1024));
        let lease = H3EgressBudget::new(global.clone())
            .reserve(wire.len())
            .unwrap();
        let epoch = e.h3[&e.hd].epoch;
        let (tx, rx) = std::sync::mpsc::channel();
        let observer = hj_core::ResponseCompletion::counting(move |end, n| {
            tx.send((end, n)).unwrap();
        });
        let completion = Completion {
            conn: e.hd,
            stream: id,
            epoch,
            kind: CompletionKind::Full(wire.clone().into(), Some(observer), Some(lease)),
        };
        write_completion(&mut e.conns, &mut e.h3, completion);
        assert_eq!(
            rx.try_recv().unwrap(),
            (hj_core::ResponseEnd::Complete, Some(wire.len() as u64))
        );
        assert!(e.h3[&e.hd].pending.is_empty());
        assert_eq!(
            e.h3[&e.hd]
                .response_fins
                .keys()
                .copied()
                .collect::<Vec<_>>(),
            vec![id]
        );
        (e, id, wire, global)
    }

    #[test]
    fn graceful_drain_waits_for_the_response_fin_acknowledgement() {
        let mut h = Harness::new(65_000);
        let start = Instant::now();
        let peer = spoofed(90);
        let (mut e, id, expected, global) = queued_response(&mut h, peer, start);
        assert!(
            !h3_drain_complete(&e.h3, 0, true),
            "QUIC has not sent the accepted body"
        );
        assert_eq!(global.in_flight(), expected.len() as u64);
        let mut received = Vec::new();
        let mut peer_fin = false;
        let collect = |client: &mut quinn_proto::Connection, received: &mut Vec<u8>| {
            let mut stream = client.recv_stream(id);
            let Ok(mut chunks) = stream.read(true) else {
                return false;
            };
            let fin = loop {
                match chunks.next(usize::MAX) {
                    Ok(Some(chunk)) => received.extend_from_slice(&chunk.bytes),
                    Ok(None) => break true,
                    Err(quinn_proto::ReadError::Blocked) => break false,
                    Err(error) => panic!("unexpected response read: {error:?}"),
                }
            };
            let _ = chunks.finalize();
            fin
        };
        h.to_client(
            e.conns.get_mut(&e.hd).unwrap(),
            e.client_handle,
            &mut e.client,
            start,
        );
        peer_fin |= collect(&mut e.client, &mut received);
        assert!(
            received.len() < expected.len(),
            "fixture must exceed the initial congestion window"
        );
        assert!(!peer_fin && !h3_drain_complete(&e.h3, 0, true));

        // No real network or sleep: model delayed ACKs, congestion and transport
        // timers under a fixed advancing clock while the server is draining.
        for tick in 1..=500 {
            let now = start + Duration::from_millis(tick);
            for connection in [&mut e.client, e.conns.get_mut(&e.hd).unwrap()] {
                if connection
                    .poll_timeout()
                    .is_some_and(|deadline| deadline <= now)
                {
                    connection.handle_timeout(now);
                }
            }
            h.to_client(
                e.conns.get_mut(&e.hd).unwrap(),
                e.client_handle,
                &mut e.client,
                now,
            );
            peer_fin |= collect(&mut e.client, &mut received);
            h.to_server(&mut e.conns, &mut e.client, peer, now);
            service_conn(
                &mut h.server,
                e.conns.get_mut(&e.hd).unwrap(),
                e.h3.entry(e.hd).or_default(),
                e.hd,
                now,
                false,
                H3RequestConfig::new(H3RequestLimits::new(1024, 1024), None),
            );
            if e.h3[&e.hd].response_fins.is_empty() {
                break;
            }
        }
        assert!(peer_fin);
        assert_eq!(received, expected);
        assert!(!e.h3[&e.hd].rejected);
        assert!(e.h3[&e.hd].response_fins.is_empty());
        assert_eq!(global.in_flight(), 0);
        assert!(h3_drain_complete(&e.h3, 0, true));
        assert!(e.h3[&e.hd].control_stream.is_some());
        assert!(e.h3[&e.hd].qpack_encoder_stream.is_some());
        assert!(e.h3[&e.hd].qpack_decoder_stream.is_some());
    }

    #[test]
    fn peer_stop_retires_a_queued_response_fin_and_its_body_budget() {
        let mut h = Harness::new(65_000);
        let now = Instant::now();
        let peer = spoofed(91);
        let (mut e, id, _, global) = queued_response(&mut h, peer, now);
        e.client
            .recv_stream(id)
            .stop(quinn_proto::VarInt::from_u32(H3_REQUEST_CANCELLED))
            .unwrap();
        h.to_server(&mut e.conns, &mut e.client, peer, now);
        assert!(serve_pass(&mut h, &mut e, now).is_empty());
        assert!(e.h3[&e.hd].response_fins.is_empty());
        assert_eq!(global.in_flight(), 0);
        assert!(h3_drain_complete(&e.h3, 0, true));
    }

    #[test]
    fn fin_progress_renews_only_the_stream_that_made_progress() {
        let now = Instant::now();
        let window = Duration::from_millis(100);
        let grace = window * FIN_ACK_WINDOWS;
        let mut st = H3State {
            send_stall_timeout: Some(window),
            ..Default::default()
        };
        let slow = StreamId::new(quinn_proto::Side::Client, Dir::Bi, 0);
        let stuck = StreamId::new(quinn_proto::Side::Client, Dir::Bi, 1);
        let retired = StreamId::new(quinn_proto::Side::Client, Dir::Bi, 2);
        for id in [slow, stuck, retired] {
            let mut fin = ResponseFin::new(now, None);
            fin.acknowledged = SEND_STALL_MIN_PROGRESS;
            st.insert_response_fin(id, fin);
        }
        let expired = reclaim_stalled_sends(&mut st, now + grace, |id| {
            if id == slow {
                Some(2 * SEND_STALL_MIN_PROGRESS)
            } else if id == stuck {
                Some(2 * SEND_STALL_MIN_PROGRESS - 1)
            } else {
                None
            }
        });
        assert_eq!(expired, [stuck]);
        assert_eq!(st.response_fins.len(), 1);
        assert_eq!(st.next_send_stall_deadline(), Some(now + grace * 2));
        assert_eq!(
            reclaim_stalled_sends(&mut st, now + grace * 2, |_| Some(
                2 * SEND_STALL_MIN_PROGRESS
            )),
            [slow]
        );
        assert!(st.next_send_stall_deadline().is_none());
    }

    #[test]
    fn fin_wait_observes_partial_quic_acknowledgements_and_keeps_the_lease() {
        let mut h = Harness::new(65_000);
        let start = Instant::now();
        let peer = spoofed(94);
        let (mut e, id, expected, global) = queued_response(&mut h, peer, start);
        let window = Duration::from_millis(100);
        let mut prefix = 0;
        for i in 1..=100 {
            let now = start + Duration::from_millis(i);
            for c in [&mut e.client, e.conns.get_mut(&e.hd).unwrap()] {
                if c.poll_timeout().is_some_and(|d| d <= now) {
                    c.handle_timeout(now);
                }
            }
            h.to_client(
                e.conns.get_mut(&e.hd).unwrap(),
                e.client_handle,
                &mut e.client,
                now,
            );
            h.to_server(&mut e.conns, &mut e.client, peer, now);
            let c = e.conns.get_mut(&e.hd).unwrap();
            prefix = c.send_stream(id).acknowledged_offset().unwrap();
            if prefix >= SEND_STALL_MIN_PROGRESS {
                break;
            }
        }
        assert!(prefix >= SEND_STALL_MIN_PROGRESS && prefix < expected.len() as u64);
        let st = e.h3.get_mut(&e.hd).unwrap();
        st.send_stall_timeout = Some(window);
        let deadline = st.next_send_stall_deadline().unwrap();
        let conn = e.conns.get_mut(&e.hd).unwrap();
        let expired = reclaim_stalled_sends(st, deadline, |id| {
            conn.send_stream(id).acknowledged_offset().ok()
        });
        assert!(expired.is_empty());
        assert_eq!(st.response_fins[&id].acknowledged, prefix);
        assert_eq!(global.in_flight(), expected.len() as u64);
        assert_eq!(
            st.next_send_stall_deadline(),
            Some(deadline + window * FIN_ACK_WINDOWS)
        );
    }

    /// A peer that never acknowledges a finished response's data (while keeping the
    /// connection alive) must not hold quinn's copy, and its egress lease, forever.
    #[test]
    fn an_unacknowledged_finished_response_is_reset_after_its_window() {
        let mut h = Harness::new(65_000);
        let now = Instant::now();
        let peer = spoofed(93);
        let (mut e, id, _, global) = queued_response(&mut h, peer, now);
        let window = Duration::from_millis(100);
        e.h3.get_mut(&e.hd).unwrap().send_stall_timeout = Some(window);
        assert!(
            global.in_flight() > 0,
            "quinn holds the unacknowledged body"
        );
        let mut probed = false;
        let early =
            super::reclaim_stalled_sends(e.h3.get_mut(&e.hd).unwrap(), now + window, |_| {
                probed = true;
                None
            });
        assert!(!probed, "stay off the acknowledgement path until expiry");
        assert!(early.is_empty(), "inside its window the response waits");
        // The FIN is stamped with the real clock, which `now` can trail on a busy machine.
        let late = Instant::now() + window * (super::FIN_ACK_WINDOWS + 1);
        assert_eq!(
            e.h3[&e.hd].next_deadline().map(|d| d <= late),
            Some(true),
            "the driver revisits the connection by then"
        );
        let reset = super::reclaim_stalled_sends(e.h3.get_mut(&e.hd).unwrap(), late, |id| {
            e.conns
                .get_mut(&e.hd)
                .unwrap()
                .send_stream(id)
                .acknowledged_offset()
                .ok()
        });
        assert_eq!(reset, vec![id]);
        assert!(e.h3[&e.hd].response_fins.is_empty());
        let _ = e
            .conns
            .get_mut(&e.hd)
            .unwrap()
            .send_stream(id)
            .reset(quinn_proto::VarInt::from_u32(H3_REQUEST_CANCELLED));
        assert_eq!(global.in_flight(), 0, "the reset released the egress lease");
    }

    #[test]
    fn connection_loss_retires_queued_response_fins() {
        let mut h = Harness::new(65_000);
        let now = Instant::now();
        let peer = spoofed(92);
        let (mut e, _, _, global) = queued_response(&mut h, peer, now);
        e.client.close(
            now,
            quinn_proto::VarInt::from_u32(H3_NO_ERROR),
            Bytes::new(),
        );
        h.to_server(&mut e.conns, &mut e.client, peer, now);
        assert!(serve_pass(&mut h, &mut e, now).is_empty());
        assert!(e.h3[&e.hd].rejected);
        assert!(e.h3[&e.hd].response_fins.is_empty());
        assert!(h3_drain_complete(&e.h3, 0, true));
        e.conns.clear();
        assert_eq!(global.in_flight(), 0);
    }

    #[test]
    fn stop_sending_with_its_request_is_never_dispatched_and_churn_closes() {
        use super::h3_codec_tests::request_stream;
        let mut h = Harness::new(65_000);
        let now = Instant::now();
        let addr = spoofed(21);
        let mut e = h.establish(addr, now);
        let wire = request_stream(&GET_HEAD, &[]);
        let mut rounds = 0;
        let mut close_code = None;
        while close_code.is_none() && rounds < 2000 {
            rounds += 1;
            // Request, FIN and STOP_SENDING all reach the server in one flight.
            let id = e.client.streams().open(Dir::Bi).expect("stream credit");
            let mut send = e.client.send_stream(id);
            assert_eq!(send.write(&wire).unwrap(), wire.len());
            send.finish().unwrap();
            e.client
                .recv_stream(id)
                .stop(quinn_proto::VarInt::from_u32(H3_REQUEST_CANCELLED))
                .unwrap();
            h.to_server(&mut e.conns, &mut e.client, addr, now);
            let dispatched = serve_pass(&mut h, &mut e, now);
            assert!(
                dispatched.is_empty(),
                "round {rounds}: a stopped stream was dispatched without a cancellation token"
            );
            let st = &e.h3[&e.hd];
            assert!(!st.inflight_requests.contains_key(&id) && st.request_cancellations.is_empty());
            h.to_client(
                e.conns.get_mut(&e.hd).unwrap(),
                e.client_handle,
                &mut e.client,
                now,
            );
            close_code = client_close_code(&mut e.client);
        }
        assert_eq!(close_code, Some(u64::from(H3_EXCESSIVE_LOAD)));
        assert_eq!(rounds, H3_CANCEL_BURST as usize + 1);
        assert!(e.h3[&e.hd].rejected);
    }

    #[test]
    fn cancelling_dispatched_requests_exhausts_a_budget_completions_never_refund() {
        use super::h3_codec_tests::request_stream;
        let mut h = Harness::new(65_000);
        let now = Instant::now();
        let addr = spoofed(22);
        let mut e = h.establish(addr, now);
        const COMPLETED: usize = 50;
        let wire = request_stream(&GET_HEAD, &[]);
        let mut tokens = Vec::new();
        let mut close_code = None;
        let mut rounds = 0;
        while close_code.is_none() && rounds < 2000 {
            rounds += 1;
            let id = e.client.streams().open(Dir::Bi).expect("stream credit");
            let mut send = e.client.send_stream(id);
            assert_eq!(send.write(&wire).unwrap(), wire.len());
            send.finish().unwrap();
            // Requests the same client lets complete must not buy back budget. The
            // harness never advances time, so total streams stay within one credit.
            let completed = (rounds <= COMPLETED).then(|| {
                let completed = e.client.streams().open(Dir::Bi).expect("stream credit");
                let mut send = e.client.send_stream(completed);
                assert_eq!(send.write(&wire).unwrap(), wire.len());
                send.finish().unwrap();
                completed
            });
            h.to_server(&mut e.conns, &mut e.client, addr, now);
            let mut dispatched = serve_pass(&mut h, &mut e, now);
            dispatched.sort();
            assert_eq!(
                dispatched,
                [Some(id), completed]
                    .into_iter()
                    .flatten()
                    .collect::<Vec<_>>()
            );
            let st = e.h3.get_mut(&e.hd).unwrap();
            for stream in dispatched {
                drop(take_request_for_dispatch(st, stream));
                let token = CancellationToken::new();
                st.request_cancellations.insert(stream, Some(token.clone()));
                tokens.push(token);
            }
            if let Some(completed) = completed {
                st.request_cancellations.remove(&completed);
                let conn = e.conns.get_mut(&e.hd).unwrap();
                let mut response = conn.send_stream(completed);
                response.write(&h3_error(http::StatusCode::OK)).unwrap();
                response.finish().unwrap();
            }

            e.client
                .recv_stream(id)
                .stop(quinn_proto::VarInt::from_u32(H3_REQUEST_CANCELLED))
                .unwrap();
            h.to_server(&mut e.conns, &mut e.client, addr, now);
            serve_pass(&mut h, &mut e, now);
            assert!(!e.h3[&e.hd].request_cancellations.contains_key(&id));
            h.to_client(
                e.conns.get_mut(&e.hd).unwrap(),
                e.client_handle,
                &mut e.client,
                now,
            );
            close_code = client_close_code(&mut e.client);
        }
        assert_eq!(close_code, Some(u64::from(H3_EXCESSIVE_LOAD)));
        assert_eq!(rounds, H3_CANCEL_BURST as usize + 1);
        // The completed requests' tokens were retired before the close.
        assert_eq!(
            tokens.iter().filter(|t| t.is_cancelled()).count(),
            tokens.len() - COMPLETED,
            "every cancelled request's work was cancelled"
        );
    }

    #[test]
    fn empty_data_flood_closes_the_connection_with_excessive_load() {
        use super::h3_codec_tests::{UPLOAD_HEAD, request_stream};
        let mut h = Harness::new(65_000);
        let now = Instant::now();
        let addr = spoofed(23);
        let mut e = h.establish(addr, now);
        let mut wire = request_stream(&UPLOAD_HEAD, &[]);
        for _ in 0..=H3_NO_PROGRESS_FRAMES {
            wire.extend_from_slice(&[0x00, 0x00]);
        }
        let id = e.client.streams().open(Dir::Bi).unwrap();
        let mut send = e.client.send_stream(id);
        assert_eq!(send.write(&wire).unwrap(), wire.len());
        // The client's congestion window spreads the stream over several flights.
        let mut close_code = None;
        for _ in 0..64 {
            h.to_server(&mut e.conns, &mut e.client, addr, now);
            assert!(serve_pass(&mut h, &mut e, now).is_empty());
            h.to_client(
                e.conns.get_mut(&e.hd).unwrap(),
                e.client_handle,
                &mut e.client,
                now,
            );
            close_code = client_close_code(&mut e.client);
            if close_code.is_some() {
                break;
            }
        }
        assert_eq!(close_code, Some(u64::from(H3_EXCESSIVE_LOAD)));
        let st = &e.h3[&e.hd];
        assert!(st.rejected && st.inflight_requests.is_empty() && st.total_req_bytes.get() == 0);
    }

    #[test]
    fn a_receive_pass_reads_only_streams_with_new_data() {
        use super::h3_codec_tests::{UPLOAD_HEAD, request_stream};
        let mut h = Harness::new(65_000);
        let now = Instant::now();
        let addr = spoofed(24);
        let mut e = h.establish(addr, now);
        let head = request_stream(&UPLOAD_HEAD, &[]);
        let ids: Vec<StreamId> = (0..MAX_CONCURRENT_BIDI_STREAMS)
            .map(|_| {
                let id = e.client.streams().open(Dir::Bi).unwrap();
                assert_eq!(e.client.send_stream(id).write(&head).unwrap(), head.len());
                id
            })
            .collect();
        let config = H3RequestConfig::new(H3RequestLimits::new(1024, 1024), None);
        let mut accepted = 0;
        for _ in 0..64 {
            h.to_server(&mut e.conns, &mut e.client, addr, now);
            service_conn(
                &mut h.server,
                e.conns.get_mut(&e.hd).unwrap(),
                e.h3.entry(e.hd).or_default(),
                e.hd,
                now,
                true,
                config,
            );
            let st = e.h3.get_mut(&e.hd).unwrap();
            accepted = st.inflight_requests.len();
            let conn = e.conns.get_mut(&e.hd).unwrap();
            assert!(receive_request_streams(conn, st, now).is_empty());
            assert!(st.readable_requests.is_empty());
            h.to_client(conn, e.client_handle, &mut e.client, now);
            if accepted == ids.len() {
                break;
            }
        }
        assert_eq!(accepted, ids.len(), "every unfinished stream is tracked");

        // Two separate STREAM frames for one stream, then its FIN: one queued read.
        let target = ids[ids.len() / 2];
        for piece in [&[0x00, 0x02, b'o'][..], b"k"] {
            assert_eq!(
                e.client.send_stream(target).write(piece).unwrap(),
                piece.len()
            );
            h.to_server(&mut e.conns, &mut e.client, addr, now);
        }
        e.client.send_stream(target).finish().unwrap();
        h.to_server(&mut e.conns, &mut e.client, addr, now);
        service_conn(
            &mut h.server,
            e.conns.get_mut(&e.hd).unwrap(),
            e.h3.entry(e.hd).or_default(),
            e.hd,
            now,
            true,
            config,
        );
        let st = e.h3.get_mut(&e.hd).unwrap();
        assert_eq!(st.readable_requests, vec![target]);
        let conn = e.conns.get_mut(&e.hd).unwrap();
        assert_eq!(receive_request_streams(conn, st, now), vec![target]);
        assert_eq!(st.inflight_requests[&target].buf, b"ok");
        assert!(st.readable_requests.is_empty());
        assert!(
            st.inflight_requests
                .values()
                .all(|r| r.snapshot.as_ref().is_none_or(|s| !s.read_queued))
        );
    }

    #[test]
    fn quic_timers_share_the_connection_deadline_index() {
        let mut h = Harness::new(65_000);
        let now = Instant::now();
        let mut e = h.establish(spoofed(25), now);
        let quic = e.conns.get_mut(&e.hd).unwrap().poll_timeout();
        assert!(
            quic.is_some(),
            "an established connection arms its idle timer"
        );
        let mut deadlines = ConnectionDeadlineIndex::default();
        deadlines.sync(e.hd, connection_deadline(&mut e.conns, &e.h3, e.hd));
        assert_eq!(deadlines.next(), quic);

        // An earlier HTTP/3 deadline takes over the connection's single node.
        let request = StreamId::new(quinn_proto::Side::Client, Dir::Bi, 0);
        let timeout = Duration::from_millis(1);
        e.h3.get_mut(&e.hd).unwrap().track_request_stream(
            request,
            now,
            H3RequestSnapshot::unscoped(H3RequestConfig::new(
                H3RequestLimits::new(16, 16),
                Some(timeout),
            )),
        );
        deadlines.sync(e.hd, connection_deadline(&mut e.conns, &e.h3, e.hd));
        assert_eq!(deadlines.next(), Some(now + timeout));
        assert_eq!(deadlines.ordered.len(), 1);

        // Once that deadline is gone the QUIC timer is due on its own.
        reclaim_request(e.h3.get_mut(&e.hd).unwrap(), request);
        deadlines.sync(e.hd, connection_deadline(&mut e.conns, &e.h3, e.hd));
        assert_eq!(deadlines.next(), quic);
        let mut due = FxConnSet::default();
        deadlines.extend_due(&mut due, quic.unwrap());
        assert_eq!(due, FxConnSet::from_iter([e.hd]));

        e.conns.clear();
        e.h3.clear();
        deadlines.sync(e.hd, connection_deadline(&mut e.conns, &e.h3, e.hd));
        assert!(deadlines.ordered.is_empty() && deadlines.by_connection.is_empty());
    }

    /// (#1035) How a paced H3 upload ended, measured from stream acceptance on the
    /// harness's virtual clock.
    #[derive(Debug)]
    enum PacedUpload {
        /// FIN reached with every byte buffered: the request goes to dispatch.
        Finished(Duration, usize),
        /// The receive deadline expired; `drive_one_conn` resets both halves.
        Expired(Duration),
    }

    /// Upload `total` body bytes on one request stream, `chunk` bytes every `gap` of
    /// virtual time, driving the server in `drive_one_conn`'s order (expire, then
    /// receive) under `config`.
    fn paced_h3_upload(
        config: H3RequestConfig,
        chunk: usize,
        gap: Duration,
        total: usize,
    ) -> PacedUpload {
        use super::h3_codec_tests::{UPLOAD_HEAD, request_stream};
        let mut h = Harness::new(65_000);
        let start = Instant::now();
        let addr = spoofed(40);
        let mut e = h.establish(addr, start);
        let length = total.to_string();
        let mut fields = UPLOAD_HEAD.to_vec();
        fields.push((b"content-length", length.as_bytes()));
        let wire = request_stream(&fields, &[total]);
        let head = wire.len() - total;
        let id = e.client.streams().open(Dir::Bi).unwrap();
        let mut written = 0;
        let mut finished = false;
        let mut accepted = None;
        let mut now = start;
        while now - start < Duration::from_secs(120) {
            let chunks = ((now - start).as_nanos() / gap.as_nanos()) as usize + 1;
            let goal = (head + chunks * chunk).min(wire.len());
            let mut send = e.client.send_stream(id);
            while written < goal {
                match send.write(&wire[written..goal]) {
                    Ok(n) if n > 0 => written += n,
                    _ => break,
                }
            }
            if written == wire.len() && !finished {
                send.finish().unwrap();
                finished = true;
            }
            if e.client.poll_timeout().is_some_and(|t| t <= now) {
                e.client.handle_timeout(now);
            }
            h.to_server(&mut e.conns, &mut e.client, addr, now);
            if let Some(conn) = e.conns.get_mut(&e.hd)
                && conn.poll_timeout().is_some_and(|t| t <= now)
            {
                conn.handle_timeout(now);
            }
            service_conn(
                &mut h.server,
                e.conns.get_mut(&e.hd).unwrap(),
                e.h3.entry(e.hd).or_default(),
                e.hd,
                now,
                true,
                config,
            );
            let st = e.h3.get_mut(&e.hd).unwrap();
            // `service_conn` stamps acceptance with the real clock; recover it from the
            // stream's initial deadline.
            if accepted.is_none()
                && let (Some(key), Some(timeout)) = (
                    st.inflight_requests
                        .get(&id)
                        .and_then(|r| r.snapshot.as_ref())
                        .and_then(|s| s.deadline),
                    config.timeout,
                )
            {
                accepted = Some(key.when - timeout);
            }
            let since_accept = now - accepted.unwrap_or(now);
            if reclaim_expired_requests(st, now).contains(&id) {
                return PacedUpload::Expired(since_accept);
            }
            let conn = e.conns.get_mut(&e.hd).unwrap();
            if receive_request_streams(conn, st, now).contains(&id) {
                let body = st.inflight_requests.get(&id).map_or(0, |r| r.buf.len());
                return PacedUpload::Finished(since_accept, body);
            }
            h.to_client(conn, e.client_handle, &mut e.client, now);
            now += STEP;
        }
        panic!("the upload neither finished nor expired");
    }

    /// The virtual clock's resolution in [`paced_h3_upload`].
    const STEP: Duration = Duration::from_millis(1);

    fn paced_config(timeout: Duration) -> H3RequestConfig {
        H3RequestConfig::new(H3RequestLimits::new(1024, 1 << 20), Some(timeout))
    }

    #[test]
    fn steady_upload_outlasting_the_timeout_is_received_whole() {
        let timeout = Duration::from_secs(1);
        // 16 KiB per half window for 2.5 windows: past the old absolute deadline.
        let total = 6 * 16 * 1024;
        match paced_h3_upload(
            paced_config(timeout),
            16 * 1024,
            Duration::from_millis(500),
            total,
        ) {
            PacedUpload::Finished(at, body) => {
                assert!(at > 2 * timeout, "{at:?}");
                assert_eq!(body, total);
            }
            other => panic!("a steady upload must not be cut: {other:?}"),
        }
    }

    #[test]
    fn trickled_upload_is_cut_at_the_timeout() {
        let timeout = Duration::from_secs(1);
        match paced_h3_upload(paced_config(timeout), 1, Duration::from_millis(100), 100) {
            PacedUpload::Expired(at) => assert!(at >= timeout && at < timeout + STEP, "{at:?}"),
            other => panic!("a trickle below the floor must be cut: {other:?}"),
        }
    }

    #[test]
    fn steady_upload_is_cut_at_the_ceiling() {
        let timeout = Duration::from_secs(1);
        let ceiling = Duration::from_millis(1500);
        match paced_h3_upload(
            paced_config(timeout).with_body_ceiling(ceiling),
            16 * 1024,
            Duration::from_millis(300),
            10 * 16 * 1024,
        ) {
            PacedUpload::Expired(at) => assert!(at >= ceiling && at < ceiling + STEP, "{at:?}"),
            other => panic!("progress must not outlast the ceiling: {other:?}"),
        }
    }

    #[test]
    fn incoming_decision_admits_retries_and_refuses_by_pressure() {
        use IncomingDecision::*;
        let threshold = H3_RETRY_THRESHOLD_PER_CORE;
        let cap = u64::from(H3_HANDSHAKING_CAP_PER_CORE);
        let cases = [
            (true, true, false, true, 0, Accept),
            (true, true, false, true, threshold - 1, Accept),
            (true, true, false, true, threshold, Retry),
            (true, true, false, false, threshold, Refuse),
            (true, true, true, false, threshold, Accept),
            (true, true, true, false, cap - 1, Accept),
            (true, true, true, false, cap, Refuse),
            (true, false, true, false, 0, Refuse),
            (false, true, true, false, 0, Refuse),
        ];
        for (accepting, budget, validated, may_retry, handshaking, expected) in cases {
            assert_eq!(
                incoming_decision(accepting, budget, validated, may_retry, handshaking),
                expected,
                "accepting={accepting} budget={budget} validated={validated} handshaking={handshaking}"
            );
        }
    }

    #[test]
    fn unvalidated_initial_gets_retry_when_handshaking_cap_exceeded() {
        let mut h = Harness::new(65_000);
        let now = Instant::now();
        let mut held = Vec::new();
        for i in 0..H3_RETRY_THRESHOLD_PER_CORE as u16 {
            let (_, mut conn) = h.connect(now);
            let initial = Harness::first_datagram(&mut conn, now);
            let incoming = h.incoming(spoofed(i), &initial, now);
            match h.admit(incoming, now) {
                Admission::Accepted(handle, conn, slot, _source) => held.push((handle, conn, slot)),
                _ => panic!("below the threshold every Initial is accepted"),
            }
        }
        assert_eq!(h.handshakes.load(Relaxed), H3_RETRY_THRESHOLD_PER_CORE);
        assert_eq!(
            h.active.load(Relaxed),
            0,
            "handshakes never charge the shared budget"
        );

        let retried_from = spoofed(999);
        let (client_handle, mut client) = h.connect(now);
        let initial = Harness::first_datagram(&mut client, now);
        let incoming = h.incoming(retried_from, &initial, now);
        let Admission::Transmit(transmit) = h.admit(incoming, now) else {
            panic!("an unvalidated Initial over the threshold must not be accepted");
        };
        let retry = h.scratch[..transmit.size].to_vec();
        assert_eq!(retry[0] & 0xf0, 0xf0, "a QUIC v1 Retry long header");
        assert_eq!(h.handshakes.load(Relaxed), H3_RETRY_THRESHOLD_PER_CORE);

        let mut scratch = Vec::new();
        match h.client.handle(
            now,
            SERVER,
            None,
            None,
            BytesMut::from(&retry[..]),
            &mut scratch,
        ) {
            Some(DatagramEvent::ConnectionEvent(handle, event)) => {
                assert_eq!(handle, client_handle);
                client.handle_event(event);
            }
            _ => panic!("the client must route the Retry to its connection"),
        }
        let token_initial = Harness::first_datagram(&mut client, now);
        let incoming = h.incoming(retried_from, &token_initial, now);
        assert!(incoming.remote_address_validated());
        let accepted = h.admit(incoming, now);
        assert!(
            matches!(accepted, Admission::Accepted(..)),
            "a token-bearing Initial is accepted under pressure"
        );
        drop(held);
        assert_eq!(h.handshakes.load(Relaxed), 1);
        drop(accepted);
        assert_eq!(h.handshakes.load(Relaxed), 0);
    }

    #[test]
    fn h3_cannot_exhaust_tcp_connection_budget() {
        let cap = 8;
        let mut h = Harness::new(cap);
        let now = Instant::now();
        let policy = h.policy();
        let mut conns = FxConnMap::default();
        let mut h3 = FxConnMap::default();
        let mut clients = Vec::new();
        for i in 0..20u16 {
            let (client_handle, mut client) = h.connect(now);
            let initial = Harness::first_datagram(&mut client, now);
            let incoming = h.incoming(spoofed(i), &initial, now);
            let Admission::Accepted(handle, conn, slot, _source) = h.admit(incoming, now) else {
                panic!("half-open connections below the threshold are accepted");
            };
            conns.insert(handle, conn);
            h3.insert(
                handle,
                h.runtime
                    .accepted_state_with_policy(slot, now, u64::from(i), &policy),
            );
            clients.push((handle, client_handle, client, spoofed(i)));
        }
        assert_eq!(h.active.load(Relaxed), 0);
        assert!(
            crate::uring::ConnectionPermit::try_acquire(h.active.clone(), cap).is_some(),
            "TCP accepts still get the shared budget while 20 H3 handshakes are pending"
        );

        let (hd, client_handle, mut client, addr) = clients.remove(0);
        h.drive_handshake(
            &mut conns,
            &mut h3,
            hd,
            client_handle,
            &mut client,
            addr,
            now,
        );
        assert!(h3[&hd].connected);
        assert_eq!(
            h3[&hd].server_name.as_deref(),
            Some("localhost"),
            "the routing SNI comes from the QUIC handshake"
        );
        assert_eq!(
            h.active.load(Relaxed),
            1,
            "the budget is charged at Connected"
        );
        assert_eq!(
            h.handshakes.load(Relaxed),
            19,
            "the handshake slot is released"
        );

        let tcp: Vec<_> = (0..cap - 1)
            .map(|_| crate::uring::ConnectionPermit::try_acquire(h.active.clone(), cap).unwrap())
            .collect();
        let (hd, client_handle, mut client, addr) = clients.remove(0);
        h.drive_handshake(
            &mut conns,
            &mut h3,
            hd,
            client_handle,
            &mut client,
            addr,
            now,
        );
        assert!(h3[&hd].rejected && !h3[&hd].connected);
        assert_eq!(
            h.active.load(Relaxed),
            u64::from(cap),
            "a full budget is never exceeded"
        );
        drop(tcp);
    }

    #[test]
    fn half_open_h3_connection_is_closed_after_handshake_timeout() {
        let mut h = Harness::new(65_000);
        let now = Instant::now();
        let policy = h.policy();
        let (_, mut client) = h.connect(now);
        let initial = Harness::first_datagram(&mut client, now);
        let incoming = h.incoming(spoofed(1), &initial, now);
        let Admission::Accepted(hd, conn, slot, _source) = h.admit(incoming, now) else {
            panic!("accepted");
        };
        let mut conns: FxConnMap<_> = [(hd, conn)].into_iter().collect();
        let mut h3: FxConnMap<_> = FxConnMap::from_iter([(
            hd,
            h.runtime.accepted_state_with_policy(slot, now, 1, &policy),
        )]);
        assert_eq!(h3[&hd].next_deadline(), Some(now + H3_HANDSHAKE_TIMEOUT));

        let config = H3RequestConfig::new(H3RequestLimits::new(1024, 1024), None);
        let before = H3_HANDSHAKE_TIMEOUTS.load(Relaxed);
        service_conn(
            &mut h.server,
            conns.get_mut(&hd).unwrap(),
            h3.entry(hd).or_default(),
            hd,
            now + Duration::from_secs(9),
            true,
            config,
        );
        assert!(!h3[&hd].rejected);
        assert_eq!(h.handshakes.load(Relaxed), 1);
        service_conn(
            &mut h.server,
            conns.get_mut(&hd).unwrap(),
            h3.entry(hd).or_default(),
            hd,
            now + H3_HANDSHAKE_TIMEOUT,
            true,
            config,
        );
        assert!(h3[&hd].rejected);
        assert_eq!(
            h.handshakes.load(Relaxed),
            0,
            "the handshake slot is released"
        );
        assert_eq!(h3[&hd].next_deadline(), None);
        assert!(H3_HANDSHAKE_TIMEOUTS.load(Relaxed) > before);
    }

    #[test]
    fn handshake_deadline_never_outlives_the_handshake() {
        let t0 = Instant::now();
        let mut st = H3State {
            accepted_at: Some(t0),
            ..Default::default()
        };
        assert_eq!(st.next_deadline(), Some(t0 + H3_HANDSHAKE_TIMEOUT));
        st.connected = true;
        assert_eq!(st.next_deadline(), None);
        assert_eq!(H3State::default().next_deadline(), None);
    }

    #[test]
    fn cancel_budget_allows_a_burst_then_refills_at_its_rate() {
        let t0 = Instant::now();
        let mut budget = CancelBudget::default();
        for _ in 0..H3_CANCEL_BURST {
            assert!(!budget.charge(t0));
        }
        assert!(budget.charge(t0), "one past the burst is excessive");

        let mut budget = CancelBudget::default();
        for _ in 0..H3_CANCEL_BURST {
            assert!(!budget.charge(t0));
        }
        let later = t0 + H3_CANCEL_REFILL * 10;
        for _ in 0..10 {
            assert!(!budget.charge(later), "elapsed time refills the bucket");
        }
        assert!(budget.charge(later));

        // A client cancelling a page's worth of requests now and then never trips it.
        let mut budget = CancelBudget::default();
        for page in 0..100u32 {
            let at = t0 + Duration::from_secs(15) * page;
            for _ in 0..150 {
                assert!(!budget.charge(at));
            }
        }
    }

    #[test]
    fn request_stream_admission_caps_one_drive_at_the_advertised_limit() {
        let st = H3State::default();
        let mut accepted = 0;
        for _ in 0..MAX_CONCURRENT_BIDI_STREAMS {
            assert!(admit_request_stream(&st, &mut accepted).is_ok());
        }
        let error = admit_request_stream(&st, &mut accepted).unwrap_err();
        assert_eq!(error.code, H3_EXCESSIVE_LOAD);
    }

    #[test]
    fn request_stream_admission_caps_live_requests() {
        let mut st = H3State::default();
        for index in 0..u64::from(2 * MAX_CONCURRENT_BIDI_STREAMS - 1) {
            st.inflight_requests
                .entry(StreamId::new(quinn_proto::Side::Client, Dir::Bi, index))
                .or_default();
        }
        let mut accepted = 0;
        assert!(admit_request_stream(&st, &mut accepted).is_ok());
        st.inflight_requests
            .entry(StreamId::new(
                quinn_proto::Side::Client,
                Dir::Bi,
                u64::from(2 * MAX_CONCURRENT_BIDI_STREAMS),
            ))
            .or_default();
        let mut accepted = 0;
        assert_eq!(
            admit_request_stream(&st, &mut accepted).unwrap_err().code,
            H3_EXCESSIVE_LOAD
        );
    }

    #[test]
    fn qpack_static_lookup_matches_table() {
        // Build the oracle map from QPACK_STATIC and verify every (name, value)
        // pair (including empty values and non-matching values) matches qpack_static_lookup.
        let mut oracle: rustc_hash::FxHashMap<&'static str, (u8, Vec<(&'static str, u8)>)> =
            rustc_hash::FxHashMap::default();
        for (i, (name, value)) in QPACK_STATIC.iter().enumerate() {
            let entry = oracle.entry(*name).or_insert((i as u8, Vec::new()));
            if !value.is_empty() {
                entry.1.push((*value, i as u8));
            }
        }
        for (name, (name_idx, values)) in &oracle {
            // Empty value must resolve to NameOnly(name_idx) (never Exact)
            assert_eq!(
                qpack_static_lookup(name, b""),
                QpackStaticMatch::NameOnly(*name_idx),
                "empty value for {name}"
            );
            // Non-matching value must resolve to NameOnly(name_idx)
            assert_eq!(
                qpack_static_lookup(name, b"__non_matching__"),
                QpackStaticMatch::NameOnly(*name_idx),
                "non-matching value for {name}"
            );
            // Every non-empty table value must resolve to Exact(idx)
            for (val, idx) in values {
                assert_eq!(
                    qpack_static_lookup(name, val.as_bytes()),
                    QpackStaticMatch::Exact(*idx),
                    "exact ({name}, {val})"
                );
            }
        }
        assert_eq!(
            qpack_static_lookup("x-unknown", b"1"),
            QpackStaticMatch::None
        );
        assert_eq!(
            qpack_static_lookup("x-unknown", b""),
            QpackStaticMatch::None
        );
    }

    #[test]
    fn cached_shared_field_section_size_matches_uncached_and_populates_wire() {
        let mut hdrs = http::HeaderMap::new();
        hdrs.insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("text/html; charset=utf-8"),
        );
        hdrs.insert(
            http::header::DATE,
            http::HeaderValue::from_static("Fri, 27 Nov 2026 05:50:00 GMT"),
        );
        hdrs.insert(
            http::header::CONTENT_LENGTH,
            http::HeaderValue::from_static("1024"),
        );
        let shared = Arc::new(hdrs);
        let expected_size = h3_field_section_size(http::StatusCode::OK, shared.as_ref());
        let expected_wire =
            encode_h3_headers_frame_with_extra(http::StatusCode::OK, shared.as_ref(), 0);
        // Miss populates both field_section_size and wire; second call hits cache.
        assert_eq!(shared_field_section_size(&shared), expected_size);
        assert_eq!(shared_field_section_size(&shared), expected_size);
        let wire = shared_head_with_room(&shared, 16);
        assert_eq!(wire, expected_wire);
        assert!(wire.capacity() >= expected_wire.len() + 16);
    }

    #[test]
    fn worker_cid_generator_and_dcid_cbpf_attach() {
        use quinn_proto::ConnectionIdGenerator;
        let mut gen_core3 = WorkerCidGenerator::new(3);
        let c1 = gen_core3.generate_cid();
        let c2 = gen_core3.generate_cid();
        assert_eq!(c1.len(), 8);
        assert_eq!(c1[0], 3);
        assert_eq!(c2[0], 3);
        assert_ne!(c1, c2);
        let s1 = reuseport_udp("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = s1.local_addr().unwrap();
        let _s2 = reuseport_udp(addr).unwrap();
        assert!(attach_quic_dcid_reuseport_cbpf(&s1, 2));
    }

    #[test]
    fn dcid_cbpf_routes_long_and_short_headers_across_four_workers() {
        let mut socks = Vec::with_capacity(4);
        let first = reuseport_udp("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = first.local_addr().unwrap();
        first
            .set_read_timeout(Some(Duration::from_millis(250)))
            .unwrap();
        socks.push(first);
        for _ in 1..4 {
            let s = reuseport_udp(addr).unwrap();
            s.set_read_timeout(Some(Duration::from_millis(250)))
                .unwrap();
            socks.push(s);
        }
        assert!(attach_quic_dcid_reuseport_cbpf(&socks[0], socks.len()));

        // One single client UDP socket simulating a multi-connection QUIC endpoint.
        let client = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut buf = [0u8; 64];

        // 1) Long-Header Initial packets with distinct DCID[0] spread deterministically
        //    across all 4 workers (dcid0 % 4), even from one client UDP port.
        let mut counts = [0usize; 4];
        for dcid0 in 0u8..64 {
            let pkt = [0xc0, 0x00, 0x00, 0x00, 0x01, 0x08, dcid0, 0xaa, 0xbb];
            client.send_to(&pkt, addr).unwrap();
            let expected = (dcid0 as usize) % 4;
            let (n, _) = socks[expected]
                .recv_from(&mut buf)
                .unwrap_or_else(|e| panic!("Initial dcid0={dcid0} missed worker {expected}: {e}"));
            assert_eq!(&buf[..n], &pkt);
            counts[expected] += 1;
        }
        assert_eq!(counts, [16, 16, 16, 16]);

        // 2) Long-Header Handshake packets (0xe0) echoing Server SCID[0] = W land on worker W.
        for w in 0u8..4 {
            let pkt = [0xe0, 0x00, 0x00, 0x00, 0x01, 0x08, w, 0x11, 0x22];
            client.send_to(&pkt, addr).unwrap();
            let (n, _) = socks[w as usize]
                .recv_from(&mut buf)
                .unwrap_or_else(|e| panic!("Handshake w={w} missed worker {w}: {e}"));
            assert_eq!(&buf[..n], &pkt);
        }

        // 3) Short-Header 1-RTT packets (0x40) with DCID[0] = W land on worker W.
        for w in 0u8..4 {
            let pkt = [0x40, w, 0x33, 0x44, 0x55];
            client.send_to(&pkt, addr).unwrap();
            let (n, _) = socks[w as usize]
                .recv_from(&mut buf)
                .unwrap_or_else(|e| panic!("Short-Header w={w} missed worker {w}: {e}"));
            assert_eq!(&buf[..n], &pkt);
        }

        // 4) Zero-length DCID Long Header and < 7 B Long Header fall back cleanly to rxhash.
        for pkt in [
            &[0xc0, 0x00, 0x00, 0x00, 0x01, 0x00][..],
            &[0xc0, 0x00, 0x00, 0x01][..],
        ] {
            client.send_to(pkt, addr).unwrap();
            let mut got = false;
            for s in &socks {
                s.set_nonblocking(true).unwrap();
                if let Ok((n, _)) = s.recv_from(&mut buf) {
                    assert_eq!(&buf[..n], pkt);
                    got = true;
                    break;
                }
            }
            assert!(got, "fallback packet was not delivered to any worker");
        }
    }

    #[test]
    fn dynamic_qpack_acks_use_wire_stream_ids() {
        let mut h = Harness::new(65_000);
        let now = Instant::now();
        let peer = spoofed(22);
        let mut e = h.establish(peer, now);
        let request = super::h3_codec_tests::request_stream(&GET_HEAD, &[]);
        let mut fields = http::HeaderMap::new();
        for n in 0..qpack_dyn::MIN_DYNAMIC_HEADERS {
            let name = http::HeaderName::from_bytes(format!("x-example-{n}").as_bytes()).unwrap();
            fields.insert(name, http::HeaderValue::from_static("shared value"));
        }
        let shared = Arc::new(fields);

        // Stream 0 seeds the table. Drive the actual response dispatch boundary on
        // nonzero request streams for both shared and owned headers.
        for wire_id in [0u8, 4, 8] {
            let stream = e.client.streams().open(Dir::Bi).unwrap();
            assert_eq!(u64::from(stream), u64::from(wire_id));
            let mut send = e.client.send_stream(stream);
            assert_eq!(send.write(&request).unwrap(), request.len());
            send.finish().unwrap();
            h.to_server(&mut e.conns, &mut e.client, peer, now);
            assert_eq!(serve_pass(&mut h, &mut e, now), vec![stream]);
            let st = e.h3.get_mut(&e.hd).unwrap();
            drop(reclaim_request(st, stream));
            st.request_cancellations.insert(stream, None);
            if wire_id == 0 {
                st.qpack_dyn.configure_peer_capacity(4096);
            }
            let epoch = st.epoch;
            let headers = if wire_id == 8 {
                H3DynHeaders::Owned((*shared).clone())
            } else {
                H3DynHeaders::Shared(Arc::clone(&shared))
            };
            write_completion(
                &mut e.conns,
                &mut e.h3,
                Completion {
                    conn: e.hd,
                    stream,
                    epoch,
                    kind: CompletionKind::DynamicBuffered {
                        status: http::StatusCode::OK,
                        headers,
                        body: Bytes::from_static(b"hello"),
                        egress_budget: None,
                        completion: None,
                    },
                },
            );
            let encoder = &mut e.h3.get_mut(&e.hd).unwrap().qpack_dyn;
            if wire_id == 0 {
                let inserted = encoder.insert_count();
                assert!((1..63).contains(&inserted));
                encoder.consume_decoder_bytes(&[inserted as u8]).unwrap();
            } else {
                let ack = [0x80 | wire_id];
                assert_eq!(
                    encoder.consume_decoder_bytes(&ack),
                    Ok(()),
                    "ack stream {wire_id}"
                );
            }
        }
        // The fix must still reject a duplicate acknowledgement.
        assert_eq!(
            e.h3.get_mut(&e.hd)
                .unwrap()
                .qpack_dyn
                .consume_decoder_bytes(&[0x88]),
            Err(qpack_dyn::QPACK_DECODER_STREAM_ERROR)
        );
    }

    #[test]
    fn completion_buffered_three_chunk_immediate_and_partial_drain() {
        let mut h = Harness::new(65_000);
        let mut transport = quinn_proto::TransportConfig::default();
        transport.receive_window(8192u32.into());
        transport.stream_receive_window(8192u32.into());
        h.client_config.transport_config(Arc::new(transport));
        let peer_socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let peer = peer_socket.local_addr().unwrap();
        let start = Instant::now();
        let mut e = h.establish(peer, start);

        // Case 1: 6 KiB buffered response fits inside the 8 KiB stream window -> completes
        // immediately in a single 3-chunk write with no entry inserted in `st.pending`.
        let s1 = e
            .conns
            .get_mut(&e.hd)
            .unwrap()
            .streams()
            .open(Dir::Uni)
            .unwrap();
        let head1 = Bytes::from(encode_h3_headers_frame_with_extra(
            http::StatusCode::OK,
            &http::HeaderMap::new(),
            0,
        ));
        let body1 = Bytes::from(vec![b'a'; 6144]);
        let epoch = e.h3[&e.hd].epoch;
        e.h3.get_mut(&e.hd)
            .unwrap()
            .request_cancellations
            .insert(s1, Some(CancellationToken::new()));
        write_completion(
            &mut e.conns,
            &mut e.h3,
            Completion {
                conn: e.hd,
                stream: s1,
                epoch,
                kind: CompletionKind::Buffered {
                    head: head1.clone(),
                    body: body1.clone(),
                    completion: None,
                    lease: None,
                },
            },
        );
        assert!(
            !e.h3[&e.hd].pending.contains_key(&s1),
            "6 KiB buffered response should finish immediately without queueing"
        );

        // Case 2: 24 KiB buffered response exceeds the 8 KiB stream window -> queues the
        // remaining bytes in `st.pending` after hitting Blocked, and drains cleanly.
        let s2 = e
            .conns
            .get_mut(&e.hd)
            .unwrap()
            .streams()
            .open(Dir::Uni)
            .unwrap();
        let body2 = Bytes::from(vec![b'b'; 24 * 1024]);
        e.h3.get_mut(&e.hd)
            .unwrap()
            .request_cancellations
            .insert(s2, Some(CancellationToken::new()));
        write_completion(
            &mut e.conns,
            &mut e.h3,
            Completion {
                conn: e.hd,
                stream: s2,
                epoch,
                kind: CompletionKind::Buffered {
                    head: head1,
                    body: body2,
                    completion: None,
                    lease: None,
                },
            },
        );
        assert!(
            e.h3[&e.hd].pending.contains_key(&s2),
            "24 KiB buffered response must queue remaining chunks after hitting Blocked"
        );
    }

    #[test]
    fn pump_streams_fair_interleaves_concurrent_streams_without_stalling() {
        let mut h = Harness::new(65_000);
        let mut transport = quinn_proto::TransportConfig::default();
        transport.receive_window(65_536u32.into());
        transport.stream_receive_window(65_536u32.into());
        h.client_config.transport_config(Arc::new(transport));
        let peer_socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let peer = peer_socket.local_addr().unwrap();
        let start = Instant::now();
        let mut e = h.establish(peer, start);
        let conn = e.conns.get_mut(&e.hd).unwrap();
        let s1 = conn.streams().open(Dir::Uni).unwrap();
        let s2 = conn.streams().open(Dir::Uni).unwrap();
        let st = e.h3.get_mut(&e.hd).unwrap();
        for (id, fill) in [(s1, b'1'), (s2, b'2')] {
            st.pending.insert(
                id,
                PendingSend {
                    completion: None,
                    parts: std::iter::once(PendingPart::contiguous(vec![fill; 48 * 1024], None))
                        .collect(),
                    fin: true,
                    headers_on_wire: false,
                    stall: None,
                },
            );
        }
        // 48 KiB + 48 KiB = 96 KiB > 64 KiB connection receive window:
        // fair 16 KiB round-robin interleaving must advance BOTH streams equally (32 KiB each)
        // instead of letting s1 drain all 48 KiB and starving s2 to 16 KiB.
        pump_streams_fair(conn, st, &[s1, s2]);
        let rem = |id: StreamId| match st.pending.get(&id).and_then(|p| p.parts.front()) {
            Some(PendingPart::Contiguous { data, .. }) => data.len(),
            _ => 0,
        };
        let rem1 = rem(s1);
        let rem2 = rem(s2);
        assert!(
            rem1 > 0 && rem2 > 0,
            "both streams should be flow-controlled: {rem1}, {rem2}"
        );
        assert!(
            rem1.abs_diff(rem2) <= H3_PUMP_FAIR_QUANTUM as usize,
            "fair quantum should keep concurrent streams within 16 KiB of each other: rem1={rem1}, rem2={rem2}"
        );
    }

    /// Every way a whole response reaches its stream: with its body length, and whether the
    /// peer allows a dynamic QPACK table.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Way {
        Full(usize),
        Buffered(usize),
        Dynamic(usize, bool),
        Memo(usize, bool),
    }

    const WAYS: [Way; 12] = [
        Way::Full(3000),
        Way::Buffered(0),
        Way::Buffered(6000),
        Way::Dynamic(0, false),
        Way::Dynamic(6000, false),
        Way::Dynamic(0, true),
        Way::Dynamic(6000, true),
        Way::Memo(0, false),
        Way::Memo(700, false),
        Way::Memo(6000, false),
        Way::Memo(0, true),
        Way::Memo(6000, true),
    ];

    impl Way {
        fn body(self) -> Bytes {
            let (Self::Full(len)
            | Self::Buffered(len)
            | Self::Dynamic(len, _)
            | Self::Memo(len, _)) = self;
            Bytes::from(vec![b'b'; len])
        }

        fn dynamic_table(self) -> bool {
            matches!(self, Self::Dynamic(_, true) | Self::Memo(_, true))
        }

        fn is_memo(self) -> bool {
            matches!(self, Self::Memo(..))
        }
    }

    /// The server has received one request and is about to answer it.
    struct Answering {
        e: Established,
        way: Way,
        id: StreamId,
        peer: SocketAddr,
        now: Instant,
        headers: Arc<http::HeaderMap>,
        /// What the client must read from the stream.
        wire: Vec<u8>,
        global: Arc<hj_core::budget::BodyBufferBudget>,
        ended: std::sync::mpsc::Receiver<(hj_core::ResponseEnd, Option<u64>)>,
    }

    /// Connection-level credit that holds a part of every response in `WAYS`, and a head of
    /// 24 KB, so that running out of it is the connection's limit and never the stream's.
    const SMALL_CREDIT: u32 = 12_000;

    impl Answering {
        fn new(h: &mut Harness, way: Way, budget: u64, now: Instant) -> Self {
            let peer = spoofed(95);
            let mut e = h.establish(peer, now);
            let mut headers = http::HeaderMap::new();
            for n in 0..12 {
                let name = http::HeaderName::from_bytes(format!("x-big-{n}").as_bytes()).unwrap();
                let value = format!("{n:02}{}", "{".repeat(1998));
                headers.insert(name, http::HeaderValue::from_str(&value).unwrap());
            }
            let headers = Arc::new(headers);
            let id = e.client.streams().open(Dir::Bi).unwrap();
            let request = super::h3_codec_tests::request_stream(&GET_HEAD, &[]);
            let mut send = e.client.send_stream(id);
            assert_eq!(send.write(&request).unwrap(), request.len());
            send.finish().unwrap();
            h.to_server(&mut e.conns, &mut e.client, peer, now);
            assert_eq!(serve_pass(h, &mut e, now), vec![id]);
            let st = e.h3.get_mut(&e.hd).unwrap();
            drop(reclaim_request(st, id));
            st.request_cancellations.insert(id, None);
            assert!(st.control_setup);
            let global = Arc::new(hj_core::budget::BodyBufferBudget::new(budget));
            st.egress_budget = Some(H3EgressBudget::new(global.clone()));

            let body = way.body();
            let mut wire;
            if way.dynamic_table() {
                // The client has acknowledged two of the headers, so the head refers to them.
                let table = &mut st.qpack_dyn;
                table.configure_peer_capacity(4096);
                table.encode_shared_200(400, &headers);
                let inserted = table.insert_count();
                assert!(inserted > 0 && inserted < 63);
                table.consume_decoder_bytes(&[inserted as u8]).unwrap();
                wire = table
                    .encode_shared_200_with_body_len(400, &headers, body.len())
                    .to_vec();
                assert_eq!(table.stream_rics_len(), 1);
                table.rollback_stream_ric(400);
                wire.extend_from_slice(&body);
            } else {
                wire = encode_h3_headers_frame(http::StatusCode::OK, &headers);
                if !body.is_empty() {
                    encode_h3_data_frame(&mut wire, &body);
                }
            }
            let (_, ended) = std::sync::mpsc::channel();
            Self {
                e,
                way,
                id,
                peer,
                now,
                headers,
                wire,
                global,
                ended,
            }
        }

        fn state(&mut self) -> &mut H3State {
            self.e.h3.get_mut(&self.e.hd).unwrap()
        }

        fn conn(&mut self) -> &mut quinn_proto::Connection {
            self.e.conns.get_mut(&self.e.hd).unwrap()
        }

        /// Write the response. False if a memo hit was handed back to the caller.
        fn answer(&mut self) -> bool {
            let (tx, ended) = std::sync::mpsc::channel();
            self.ended = ended;
            let completion = (!self.way.is_memo()).then(|| {
                hj_core::ResponseCompletion::counting(move |end, sent| {
                    tx.send((end, sent)).unwrap();
                })
            });
            let body = self.way.body();
            let headers = self.headers.clone();
            let budget = self.state().egress_budget.clone().unwrap();
            let lease = || Some(budget.reserve(self.wire.len()).unwrap());
            let head = || Bytes::from(encode_h3_headers_frame(http::StatusCode::OK, &self.headers));
            let kind = match self.way {
                Way::Memo(..) => {
                    let (hd, id) = (self.e.hd, self.id);
                    return write_h3_memo_hit_direct(
                        self.e.conns.get_mut(&hd).unwrap(),
                        self.e.h3.get_mut(&hd).unwrap(),
                        id,
                        &headers,
                        &body,
                        None,
                    );
                }
                Way::Full(_) => CompletionKind::Full(self.wire.clone().into(), completion, lease()),
                Way::Buffered(_) => CompletionKind::Buffered {
                    head: head(),
                    body,
                    completion,
                    lease: lease(),
                },
                Way::Dynamic(..) => CompletionKind::DynamicBuffered {
                    status: http::StatusCode::OK,
                    headers: H3DynHeaders::Shared(headers),
                    body,
                    egress_budget: Some(budget.clone()),
                    completion,
                },
            };
            let completion = Completion {
                conn: self.e.hd,
                stream: self.id,
                epoch: self.e.h3[&self.e.hd].epoch,
                kind,
            };
            write_completion(&mut self.e.conns, &mut self.e.h3, completion);
            true
        }

        /// Exchange datagrams until the client has the whole response or sees it reset, and
        /// the server has given back everything it held for it.
        fn deliver(&mut self, h: &mut Harness) -> Result<Vec<u8>, u64> {
            let (peer, id, start) = (self.peer, self.id, self.now);
            let e = &mut self.e;
            let mut received = Vec::new();
            let mut end = None;
            let mut others = Vec::new();
            for tick in 1..=2000 {
                let now = start + Duration::from_millis(tick);
                for connection in [&mut e.client, e.conns.get_mut(&e.hd).unwrap()] {
                    if connection.poll_timeout().is_some_and(|at| at <= now) {
                        connection.handle_timeout(now);
                    }
                }
                let server = e.conns.get_mut(&e.hd).unwrap();
                h.to_client(server, e.client_handle, &mut e.client, now);
                while let Some(other) = e.client.streams().accept(Dir::Uni) {
                    others.push(other);
                }
                for stream in others.iter().copied().chain([id]) {
                    let mut stream_end = None;
                    let mut recv = e.client.recv_stream(stream);
                    let Ok(mut chunks) = recv.read(true) else {
                        continue;
                    };
                    while stream_end.is_none() {
                        match chunks.next(usize::MAX) {
                            Ok(Some(chunk)) if stream == id => {
                                received.extend_from_slice(&chunk.bytes);
                            }
                            Ok(Some(_)) => {}
                            Ok(None) => stream_end = Some(Ok(())),
                            Err(quinn_proto::ReadError::Reset(code)) => {
                                stream_end = Some(Err(code.into_inner()));
                            }
                            Err(quinn_proto::ReadError::Blocked) => break,
                        }
                    }
                    let _ = chunks.finalize();
                    if stream == id {
                        end = end.or(stream_end);
                    }
                }
                h.to_server(&mut e.conns, &mut e.client, peer, now);
                assert!(serve_pass(h, e, now).is_empty());
                let st = &e.h3[&e.hd];
                assert!(!st.rejected);
                if let Some(end) = end
                    && st.response_fins.is_empty()
                    && self.global.in_flight() == 0
                {
                    return end.map(|()| received);
                }
            }
            panic!(
                "{:?}: {} of {} bytes arrived, {} queued, {} charged",
                self.way,
                received.len(),
                self.wire.len(),
                e.h3[&e.hd].pending.len(),
                self.global.in_flight()
            );
        }

        fn ended(&self) -> Option<(hj_core::ResponseEnd, Option<u64>)> {
            self.ended.try_recv().ok()
        }
    }

    fn harness_with_credit(credit: u32) -> Harness {
        let mut h = Harness::new(65_000);
        let mut transport = quinn_proto::TransportConfig::default();
        transport.receive_window(credit.into());
        h.client_config.transport_config(Arc::new(transport));
        h
    }

    const ROOM: u64 = 1 << 20;
    /// Zero means no limit.
    const NO_ROOM: u64 = 1;

    #[test]
    fn a_response_that_fits_is_written_and_finished_at_once() {
        let mut h = Harness::new(65_000);
        for way in WAYS {
            let mut a = Answering::new(&mut h, way, ROOM, Instant::now());
            assert!(a.answer(), "{way:?}");
            let id = a.id;
            assert!(a.state().pending.is_empty(), "{way:?}");
            assert!(a.state().response_fins.contains_key(&id), "{way:?}");
            if !way.is_memo() {
                let sent = Some(a.wire.len() as u64);
                assert_eq!(a.ended(), Some((hj_core::ResponseEnd::Complete, sent)));
            }
            assert_eq!(a.global.in_flight() > 0, !way.is_memo(), "{way:?}");
            assert_eq!(a.deliver(&mut h).as_ref(), Ok(&a.wire), "{way:?}");
        }
    }

    /// The connection runs out of credit inside the head. quinn reports the stream as
    /// writable again only if a write found no credit at all, so stopping after the partial
    /// write would leave the rest queued for ever.
    #[test]
    fn a_response_cut_by_the_connection_window_resumes_with_new_credit() {
        let mut h = harness_with_credit(SMALL_CREDIT);
        for way in WAYS {
            let mut a = Answering::new(&mut h, way, ROOM, Instant::now());
            assert!(a.answer(), "{way:?}");
            let id = a.id;
            let pending = &a.state().pending[&id];
            assert!(
                pending.headers_on_wire && pending.stall.is_some(),
                "{way:?}"
            );
            assert!(
                a.global.in_flight() > 0,
                "{way:?}: queued bytes are charged"
            );
            assert!(a.ended().is_none(), "{way:?}");
            assert_eq!(a.deliver(&mut h).as_ref(), Ok(&a.wire), "{way:?}");
            if !way.is_memo() {
                let sent = Some(a.wire.len() as u64);
                assert_eq!(a.ended(), Some((hj_core::ResponseEnd::Complete, sent)));
            }
        }
    }

    /// Use up the credit of the connection on another stream.
    fn exhaust_credit(conn: &mut quinn_proto::Connection) {
        let filler = conn.streams().open(Dir::Uni).unwrap();
        while conn.send_stream(filler).write(&[0; 1024]).is_ok() {}
    }

    #[test]
    fn a_response_without_any_credit_waits_whole() {
        let mut h = harness_with_credit(SMALL_CREDIT);
        for way in WAYS {
            let mut a = Answering::new(&mut h, way, ROOM, Instant::now());
            exhaust_credit(a.conn());
            assert!(a.answer(), "{way:?}");
            let id = a.id;
            let pending = &a.state().pending[&id];
            assert!(
                !pending.headers_on_wire && pending.stall.is_some(),
                "{way:?}"
            );
            assert!(a.global.in_flight() > 0, "{way:?}");
            assert_eq!(a.deliver(&mut h).as_ref(), Ok(&a.wire), "{way:?}");
        }
    }

    /// Once a part of the head is on the wire the client may acknowledge its references, so a
    /// cancelled response gives its QPACK reservation back only if nothing was sent.
    #[test]
    fn a_cancelled_response_returns_its_table_references_only_if_nothing_was_sent() {
        let mut h = harness_with_credit(SMALL_CREDIT);
        for way in WAYS.into_iter().filter(|way| way.dynamic_table()) {
            for sent in [false, true] {
                let mut a = Answering::new(&mut h, way, ROOM, Instant::now());
                if !sent {
                    exhaust_credit(a.conn());
                }
                assert!(a.answer(), "{way:?}");
                let id = a.id;
                let st = a.state();
                assert_eq!(st.qpack_dyn.stream_rics_len(), 1, "{way:?}");
                cancel_dispatched_request(st, id);
                assert_eq!(st.qpack_dyn.stream_rics_len(), usize::from(sent), "{way:?}");
                a.conn().send_stream(id).reset(0u32.into()).unwrap();
                assert_eq!(a.global.in_flight(), 0, "{way:?}");
            }
        }
    }

    #[test]
    fn a_stopped_or_reset_stream_takes_no_response() {
        let mut h = Harness::new(65_000);
        for way in WAYS {
            for stopped in [true, false] {
                let mut a = Answering::new(&mut h, way, ROOM, Instant::now());
                let (id, now, peer) = (a.id, a.now, a.peer);
                let code = quinn_proto::VarInt::from_u32(H3_REQUEST_CANCELLED);
                if stopped {
                    a.e.client.recv_stream(id).stop(code).unwrap();
                    h.to_server(&mut a.e.conns, &mut a.e.client, peer, now);
                } else {
                    a.conn().send_stream(id).reset(code).unwrap();
                }
                assert!(a.answer(), "{way:?}: no second answer on this stream");
                let st = a.state();
                assert!(st.pending.is_empty(), "{way:?}");
                assert!(st.response_fins.is_empty(), "{way:?}");
                assert!(st.request_cancellations.is_empty() || stopped, "{way:?}");
                assert_eq!(st.qpack_dyn.stream_rics_len(), 0, "{way:?}");
                assert_eq!(a.global.in_flight(), 0, "{way:?}");
                if !way.is_memo() {
                    let (end, _) = a.ended().unwrap();
                    assert_eq!(end, hj_core::ResponseEnd::Cancelled, "{way:?}");
                }
            }
        }
    }

    /// A memo hit that must wait but may not charge its bytes goes back to the caller, which
    /// answers 503, as long as the stream is untouched. Otherwise the stream is reset.
    #[test]
    fn a_memo_hit_over_the_egress_budget_is_handed_back_or_reset() {
        let mut h = harness_with_credit(SMALL_CREDIT);
        for way in WAYS.into_iter().filter(|way| way.is_memo()) {
            let mut a = Answering::new(&mut h, way, NO_ROOM, Instant::now());
            exhaust_credit(a.conn());
            assert!(!a.answer(), "{way:?}");
            assert!(a.state().pending.is_empty(), "{way:?}");
            assert_eq!(a.state().qpack_dyn.stream_rics_len(), 0, "{way:?}");

            let mut a = Answering::new(&mut h, way, NO_ROOM, Instant::now());
            assert!(a.answer(), "{way:?}: part of the answer is on the wire");
            assert!(a.state().pending.is_empty(), "{way:?}");
            assert!(a.state().response_fins.is_empty(), "{way:?}");
            assert_eq!(a.deliver(&mut h), Err(H3_INTERNAL_ERROR.into()), "{way:?}");
        }
    }

    /// The raw memo charges the client before the connection is asked whether it can take the
    /// page, so the refusal is answered there and not by the normal path, which charges too.
    #[tokio::test]
    async fn a_replay_its_connection_cannot_take_is_refused_in_place_and_charged_once() {
        let root = std::env::temp_dir().join(format!("hj-h3-refused-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("page.txt"), b"page").unwrap();
        let mut state = crate::pipeline::e2e::build_state(root.clone());
        Arc::get_mut(&mut state).unwrap().client_throttle = Arc::new(
            hj_acl::ClientThrottle::from_tuning(&hj_core::config::Tuning {
                per_ip_rate: 1000,
                per_ip_rate_window: Duration::from_secs(600),
                ..Default::default()
            }),
        );
        let request = super::h3_codec_tests::request_stream(
            &[
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"canon.test"),
                (b":path", b"/page.txt"),
            ],
            &[],
        );
        let engine = H3RequestEngine::new("http".into());
        let bridge = crate::uring::bridge::spawn_on_current(1, |_, _| async {
            panic!("a static file is served on its core")
        });
        let (peer, now) = (spoofed(96), Instant::now());
        // The first hit in the page memo fills the raw memo.
        for turn in 0.. {
            if state.metrics.fast_memo_hits.load(Relaxed) > 0 {
                break;
            }
            assert!(turn < 20);
            let mut frames = H3FrameCounter::default();
            let mut body = Vec::new();
            let limits = H3RequestLimits::new(4096, 4096);
            frames.consume(&request, &mut body, limits).unwrap();
            handle_h3_request(
                frames,
                body,
                None,
                false,
                None,
                None,
                peer,
                "127.0.0.1:8443".parse().unwrap(),
                &bridge,
                crate::uring::ClientAuth::None,
                limits,
                Some(crate::serving_generation::RequestGeneration(state.clone())),
                Some((&engine, Default::default())),
                None,
                Default::default(),
            )
            .await;
        }

        let mut h = harness_with_credit(SMALL_CREDIT);
        for refusal in [
            None,
            Some(http::StatusCode::INTERNAL_SERVER_ERROR),
            Some(http::StatusCode::SERVICE_UNAVAILABLE),
        ] {
            let mut e = h.establish(peer, now);
            assert!(serve_pass(&mut h, &mut e, now).is_empty());
            let global = Arc::new(hj_core::budget::BodyBufferBudget::new(NO_ROOM));
            let st = e.h3.get_mut(&e.hd).unwrap();
            st.request_engine = Some(engine.clone());
            st.serving_view = Some(crate::serving_generation::ServingView::new(Arc::new(
                ArcSwap::new(state.clone()),
            )));
            st.egress_budget = Some(H3EgressBudget::new(global.clone()));
            match refusal {
                Some(http::StatusCode::INTERNAL_SERVER_ERROR) => {
                    st.peer_max_field_section_size.set(Some(80));
                }
                Some(_) => exhaust_credit(e.conns.get_mut(&e.hd).unwrap()),
                None => {}
            }
            let charged = state.client_throttle.allowed_total();
            let id = e.client.streams().open(Dir::Bi).unwrap();
            let mut send = e.client.send_stream(id);
            assert_eq!(send.write(&request).unwrap(), request.len());
            send.finish().unwrap();
            h.to_server(&mut e.conns, &mut e.client, peer, now);
            let handed_on = serve_pass(&mut h, &mut e, now);
            assert!(handed_on.is_empty(), "{refusal:?}");
            assert_eq!(state.client_throttle.allowed_total(), charged + 1);

            let mut a = Answering {
                e,
                way: Way::Memo(4, false),
                id,
                peer,
                now,
                headers: Default::default(),
                wire: Vec::new(),
                global,
                ended: std::sync::mpsc::channel().1,
            };
            let received = a.deliver(&mut h).unwrap();
            match refusal {
                Some(status) => assert_eq!(received, h3_error(status)),
                None => assert!(received.ends_with(b"page")),
            }
        }
        std::fs::remove_dir_all(root).unwrap();
        crate::pipeline::e2e::remove_root(&state.server.server_root);
    }

    /// When a raw-memo replay is refused by the client's field limit (500) or the send budget
    /// (503), both telemetry (`record_replay`) and the access log must record the refused status
    /// and empty body rather than the cached 200. Check both the throttled (direct) and
    /// unthrottled (`ReplayBatch`) accounting paths.
    #[tokio::test]
    async fn a_refused_raw_memo_replay_logs_and_records_its_actual_status() {
        let prom_counter = |state: &crate::state::ServerState, metric: &str| -> u64 {
            let mut out = String::new();
            state.telemetry.render_into(&mut out);
            out.lines()
                .find_map(|line| {
                    line.strip_prefix(metric)
                        .and_then(|rest| rest.strip_prefix(' '))
                        .and_then(|val| val.parse::<u64>().ok())
                })
                .unwrap_or(0)
        };

        for (case_idx, per_ip_rate) in [(0u16, 0u32), (1u16, 1000u32)] {
            let root = std::env::temp_dir().join(format!(
                "hj-h3-refused-log-{}-{case_idx}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&root);
            std::fs::create_dir_all(&root).unwrap();
            std::fs::write(root.join("page.txt"), b"page").unwrap();
            let log_path = root.join("access.log");
            let logger = Arc::new(hj_log::AccessLogger::spawn(
                log_path.clone(),
                hj_log::LogFormat::CombinedHost,
                10 * 1024 * 1024,
                1,
                false,
            ));

            let mut state = crate::pipeline::e2e::build_state(root.clone());
            {
                let s = Arc::get_mut(&mut state).unwrap();
                s.access_log = Some(logger.clone());
                if per_ip_rate > 0 {
                    s.client_throttle = Arc::new(hj_acl::ClientThrottle::from_tuning(
                        &hj_core::config::Tuning {
                            per_ip_rate,
                            per_ip_rate_window: Duration::from_secs(600),
                            ..Default::default()
                        },
                    ));
                }
            }

            let request = super::h3_codec_tests::request_stream(
                &[
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", b"canon.test"),
                    (b":path", b"/page.txt"),
                ],
                &[],
            );
            let engine = H3RequestEngine::new("http".into());
            let bridge = crate::uring::bridge::spawn_on_current(1, |_, _| async {
                panic!("a static file is served on its core")
            });
            let (peer, now) = (spoofed(97 + case_idx), Instant::now());

            // Warm the page memo and raw memo hint.
            for turn in 0.. {
                if state.metrics.fast_memo_hits.load(Relaxed) > 0 {
                    break;
                }
                assert!(turn < 20);
                let mut frames = H3FrameCounter::default();
                let mut body = Vec::new();
                let limits = H3RequestLimits::new(4096, 4096);
                frames.consume(&request, &mut body, limits).unwrap();
                handle_h3_request(
                    frames,
                    body,
                    None,
                    false,
                    None,
                    None,
                    peer,
                    "127.0.0.1:8443".parse().unwrap(),
                    &bridge,
                    crate::uring::ClientAuth::None,
                    limits,
                    Some(crate::serving_generation::RequestGeneration(state.clone())),
                    Some((&engine, Default::default())),
                    None,
                    Default::default(),
                )
                .await;
            }
            crate::pipeline::flush_access_chunks();
            let base_2xx = prom_counter(&state, "httpjet_status_2xx");
            let base_5xx = prom_counter(&state, "httpjet_status_5xx");

            let mut h = harness_with_credit(SMALL_CREDIT);
            for refusal in [
                None,
                Some(http::StatusCode::INTERNAL_SERVER_ERROR),
                Some(http::StatusCode::SERVICE_UNAVAILABLE),
            ] {
                let mut e = h.establish(peer, now);
                assert!(serve_pass(&mut h, &mut e, now).is_empty());
                let global = Arc::new(hj_core::budget::BodyBufferBudget::new(NO_ROOM));
                let st = e.h3.get_mut(&e.hd).unwrap();
                st.request_engine = Some(engine.clone());
                st.serving_view = Some(crate::serving_generation::ServingView::new(Arc::new(
                    ArcSwap::new(state.clone()),
                )));
                st.egress_budget = Some(H3EgressBudget::new(global.clone()));
                match refusal {
                    Some(http::StatusCode::INTERNAL_SERVER_ERROR) => {
                        st.peer_max_field_section_size.set(Some(80));
                    }
                    Some(_) => exhaust_credit(e.conns.get_mut(&e.hd).unwrap()),
                    None => {}
                }
                let id = e.client.streams().open(Dir::Bi).unwrap();
                let mut send = e.client.send_stream(id);
                assert_eq!(send.write(&request).unwrap(), request.len());
                send.finish().unwrap();
                h.to_server(&mut e.conns, &mut e.client, peer, now);
                let handed_on = serve_pass(&mut h, &mut e, now);
                assert!(handed_on.is_empty(), "{refusal:?}");

                let mut a = Answering {
                    e,
                    way: Way::Memo(4, false),
                    id,
                    peer,
                    now,
                    headers: Default::default(),
                    wire: Vec::new(),
                    global,
                    ended: std::sync::mpsc::channel().1,
                };
                let received = a.deliver(&mut h).unwrap();
                match refusal {
                    Some(status) => assert_eq!(received, h3_error(status)),
                    None => assert!(received.ends_with(b"page")),
                }
            }

            crate::pipeline::flush_access_chunks();
            logger.as_ref().clone().shutdown().await;

            assert_eq!(
                prom_counter(&state, "httpjet_status_2xx"),
                base_2xx + 1,
                "per_ip_rate={per_ip_rate}: only the accepted replay should count as 2xx"
            );
            assert_eq!(
                prom_counter(&state, "httpjet_status_5xx"),
                base_5xx + 2,
                "per_ip_rate={per_ip_rate}: both 500 and 503 refusals should count as 5xx"
            );

            let log_text = std::fs::read_to_string(&log_path).unwrap();
            let count_500 = log_text
                .lines()
                .filter(|l| l.contains("\"GET /page.txt HTTP/3\" 500 - "))
                .count();
            let count_503 = log_text
                .lines()
                .filter(|l| l.contains("\"GET /page.txt HTTP/3\" 503 - "))
                .count();
            assert_eq!(count_500, 1, "per_ip_rate={per_ip_rate}\n{log_text}");
            assert_eq!(count_503, 1, "per_ip_rate={per_ip_rate}\n{log_text}");

            std::fs::remove_dir_all(root).unwrap();
            crate::pipeline::e2e::remove_root(&state.server.server_root);
        }
    }

    /// The decoded `probe_borrowed_h3_memo` path (always taken under `LogFormat::Json` since
    /// JSON bypasses `H3_RAW_MEMO_HINTS`) must also log and count 500/503 refusals accurately
    /// without incrementing 2xx or `fast_memo_hits` (reviews/u-h3h1-2.md finding 1).
    #[tokio::test]
    async fn a_refused_decoded_h3_memo_replay_logs_and_records_its_actual_status_in_json() {
        let prom_counter = |state: &crate::state::ServerState, metric: &str| -> u64 {
            let mut out = String::new();
            state.telemetry.render_into(&mut out);
            out.lines()
                .find_map(|line| {
                    line.strip_prefix(metric)
                        .and_then(|rest| rest.strip_prefix(' '))
                        .and_then(|val| val.parse::<u64>().ok())
                })
                .unwrap_or(0)
        };

        let root =
            std::env::temp_dir().join(format!("hj-h3-refused-json-log-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("page.txt"), b"page").unwrap();
        let log_path = root.join("access.log");
        let logger = Arc::new(hj_log::AccessLogger::spawn(
            log_path.clone(),
            hj_log::LogFormat::Json,
            10 * 1024 * 1024,
            1,
            false,
        ));
        let mut state = crate::pipeline::e2e::build_state(root.clone());
        Arc::get_mut(&mut state).unwrap().access_log = Some(logger.clone());

        let request = super::h3_codec_tests::request_stream(
            &[
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"canon.test"),
                (b":path", b"/page.txt"),
            ],
            &[],
        );
        let engine = H3RequestEngine::new("http".into());
        let bridge = crate::uring::bridge::spawn_on_current(1, |_, _| async {
            panic!("a static file is served on its core")
        });
        let peer = spoofed(109);
        let limits = H3RequestLimits::new(4096, 4096);

        let run_once = |max_fields: Option<u64>, budget: Option<H3EgressBudget>| {
            let state = state.clone();
            let engine = &engine;
            let bridge = &bridge;
            let request = &request;
            async move {
                let mut frames = H3FrameCounter::default();
                let mut body = Vec::new();
                frames.consume(request, &mut body, limits).unwrap();
                let cap = std::rc::Rc::new(std::cell::Cell::new(max_fields));
                handle_h3_request(
                    frames,
                    body,
                    None,
                    false,
                    None,
                    None,
                    peer,
                    "127.0.0.1:8443".parse().unwrap(),
                    bridge,
                    crate::uring::ClientAuth::None,
                    limits,
                    Some(crate::serving_generation::RequestGeneration(state)),
                    Some((engine, Default::default())),
                    budget,
                    cap,
                )
                .await
            }
        };

        // Warm fast_memo until the decoded memo path hits.
        for turn in 0.. {
            if state.metrics.fast_memo_hits.load(Relaxed) > 0 {
                break;
            }
            assert!(turn < 20);
            run_once(None, None).await;
        }
        let base_2xx = prom_counter(&state, "httpjet_status_2xx");
        let base_5xx = prom_counter(&state, "httpjet_status_5xx");
        let base_hits = state.metrics.fast_memo_hits.load(Relaxed);

        // 1. Peer field limit refusal -> 500.
        let out_500 = run_once(Some(80), None).await;
        assert!(
            matches!(out_500.body, H3Body::Full { ref data, .. } if data.as_ref() == h3_error(http::StatusCode::INTERNAL_SERVER_ERROR).as_slice())
        );

        // 2. Exhausted egress budget -> 503.
        let zero_budget =
            H3EgressBudget::new(Arc::new(hj_core::budget::BodyBufferBudget::new(NO_ROOM)));
        let out_503 = run_once(None, Some(zero_budget.clone())).await;
        assert!(
            matches!(out_503.body, H3Body::Full { ref data, .. } if data.as_ref() == h3_error(http::StatusCode::SERVICE_UNAVAILABLE).as_slice())
        );

        // 3. Both at once: the client gets the status that is logged.
        let out_both = run_once(Some(80), Some(zero_budget)).await;
        assert!(
            matches!(out_both.body, H3Body::Full { ref data, .. } if data.as_ref() == h3_error(http::StatusCode::INTERNAL_SERVER_ERROR).as_slice())
        );

        crate::pipeline::flush_access_chunks();
        logger.as_ref().clone().shutdown().await;

        assert_eq!(prom_counter(&state, "httpjet_status_2xx"), base_2xx);
        assert_eq!(prom_counter(&state, "httpjet_status_5xx"), base_5xx + 3);
        assert_eq!(state.metrics.fast_memo_hits.load(Relaxed), base_hits);

        let log_text = std::fs::read_to_string(&log_path).unwrap();
        assert_eq!(
            log_text
                .lines()
                .filter(|l| l.contains("\"status\":500"))
                .count(),
            2,
            "{log_text}"
        );
        assert_eq!(
            log_text
                .lines()
                .filter(|l| l.contains("\"status\":503"))
                .count(),
            1,
            "{log_text}"
        );
        std::fs::remove_dir_all(root).unwrap();
        crate::pipeline::e2e::remove_root(&state.server.server_root);
    }

    #[test]
    fn a_dynamic_response_over_the_egress_budget_becomes_a_503() {
        let mut h = Harness::new(65_000);
        for way in WAYS {
            let Way::Dynamic(..) = way else { continue };
            let mut a = Answering::new(&mut h, way, NO_ROOM, Instant::now());
            assert!(a.answer());
            assert_eq!(a.ended(), Some((hj_core::ResponseEnd::Cancelled, None)));
            assert_eq!(a.state().qpack_dyn.stream_rics_len(), 0, "{way:?}");
            assert_eq!(
                a.deliver(&mut h),
                Ok(h3_error(http::StatusCode::SERVICE_UNAVAILABLE)),
                "{way:?}"
            );
        }
    }
}

/// A handshake that fails before completing keeps its source's count for as long as
/// its core slot is held: a source that aborts each handshake still meets its cap.
#[test]
fn an_aborted_handshake_keeps_its_source_counted() {
    let a: std::net::IpAddr = "203.0.113.9".parse().unwrap();
    let active = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let now = Instant::now();
    for _ in 0..H3_HANDSHAKES_PER_SOURCE {
        let slot = crate::uring::ConnectionPermit::try_acquire(active.clone(), 1024).unwrap();
        let source = SourceHandshake::try_acquire(a).expect("under the cap");
        hold_aborted_handshake_slot(slot, Some(source), now);
    }
    assert!(
        SourceHandshake::try_acquire(a).is_none(),
        "aborted handshakes freed their source at once"
    );
    release_aborted_handshake_slots(now + H3_ABORTED_HANDSHAKE_HOLD);
    assert!(SourceHandshake::try_acquire(a).is_some());
}

#[test]
fn validated_handshakes_are_capped_per_source() {
    let a: std::net::IpAddr = "198.51.100.7".parse().unwrap();
    let held: Vec<_> = (0..H3_HANDSHAKES_PER_SOURCE)
        .map(|_| SourceHandshake::try_acquire(a).expect("under the cap"))
        .collect();
    assert!(
        SourceHandshake::try_acquire(a).is_none(),
        "one source over its cap"
    );
    // Another source, and the same address seen as IPv4-mapped IPv6, are judged apart / together.
    assert!(SourceHandshake::try_acquire("198.51.100.8".parse().unwrap()).is_some());
    assert!(SourceHandshake::try_acquire("::ffff:198.51.100.7".parse().unwrap()).is_none());
    drop(held);
    assert!(
        SourceHandshake::try_acquire(a).is_some(),
        "released on drop"
    );
    // One IPv6 /64 is one source.
    let held: Vec<_> = (0..H3_HANDSHAKES_PER_SOURCE)
        .map(|i| {
            SourceHandshake::try_acquire(format!("2001:db8:1:2::{:x}", i + 1).parse().unwrap())
                .unwrap()
        })
        .collect();
    assert!(SourceHandshake::try_acquire("2001:db8:1:2:ffff::1".parse().unwrap()).is_none());
    assert!(SourceHandshake::try_acquire("2001:db8:1:3::1".parse().unwrap()).is_some());
    drop(held);
}

#[test]
fn h3_dynamic_qpack_compresses_repeated_headers_with_zero_blocked_streams() {
    use std::sync::Arc;
    let mut st = H3State::default();
    st.control_setup = true;
    // Peer advertises SETTINGS_QPACK_MAX_TABLE_CAPACITY = 4096, BLOCKED_STREAMS = 0.
    st.qpack_dyn.configure_peer_capacity(4096);
    assert!(st.qpack_dyn.is_enabled());

    let mut map = http::HeaderMap::new();
    for (k, v) in [
        ("content-type", "text/html; charset=utf-8"),
        (
            "cache-control",
            "public, max-age=3600, stale-while-revalidate=60",
        ),
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "SAMEORIGIN"),
        ("referrer-policy", "strict-origin-when-cross-origin"),
        ("permissions-policy", "interest-cohort=()"),
        (
            "strict-transport-security",
            "max-age=31536000; includeSubDomains",
        ),
        ("x-litespeed-cache", "hit"),
        ("vary", "Accept-Encoding"),
        ("content-security-policy", "default-src 'self' https:"),
        ("x-powered-by", "httpjet"),
    ] {
        map.insert(
            http::header::HeaderName::from_bytes(k.as_bytes()).unwrap(),
            http::HeaderValue::from_str(v).unwrap(),
        );
    }
    let shared = Arc::new(map);

    // Request 1: emits dynamic inserts to encoder stream, encodes safely using static/literal
    // because known_received_count == 0 (never blocks when SETTINGS_QPACK_BLOCKED_STREAMS == 0).
    let first = st.qpack_dyn.encode_shared_200(0, &shared);
    assert!(
        !st.qpack_dyn.pending_encoder_bytes().is_empty(),
        "first response should queue QPACK encoder stream inserts"
    );
    let inserted = st.qpack_dyn.insert_count();
    assert!(
        inserted >= 5,
        "expected dynamic table inserts, got {inserted}"
    );
    let drained_len = st.qpack_dyn.pending_encoder_bytes().len();
    st.qpack_dyn.advance_encoder_bytes(drained_len);

    // Peer acknowledges all inserts via RFC 9204 §4.4.3 Insert Count Increment on decoder stream (0x03).
    // 0b00xxxxxx with 6-bit prefix = inserted.
    let mut dec_instr = Vec::new();
    if inserted < 63 {
        dec_instr.push(inserted as u8);
    } else {
        dec_instr.push(63);
        let mut rem = inserted - 63;
        while rem >= 128 {
            dec_instr.push(((rem & 0x7f) as u8) | 0x80);
            rem >>= 7;
        }
        dec_instr.push(rem as u8);
    }
    assert!(st.qpack_dyn.consume_decoder_bytes(&dec_instr).is_ok());

    // Request 2: all inserted headers are now acknowledged (KRC >= inserted), so the response
    // uses compact dynamic references and shrinks dramatically compared to Request 1.
    let second = st.qpack_dyn.encode_shared_200(4, &shared);
    assert!(
        second.len() * 2 < first.len(),
        "expected dynamic QPACK block ({}) to be <50% of literal block ({})",
        second.len(),
        first.len()
    );
}

#[test]
fn contended_send_limits_leave_standalone_and_solo_unchanged() {
    for mode in [FlushMode::Coalesce, FlushMode::FirstResponse] {
        assert_eq!(mode.with_contention(true).turn_limit(), SHARED_TX_DATAGRAMS);
        assert_eq!(mode.with_contention(false), mode);
    }
    assert_eq!(
        FlushMode::Standalone.with_contention(true),
        FlushMode::Standalone
    );
}

/// #1524: the requests a core cancelled as it stopped were never run again, so each kept
/// its end of the bridge open and a streamed answer blocked for good. A core with none
/// left must stop at once: a reload is refused until the old workers are gone.
#[test]
fn cancelled_requests_end_with_their_core() {
    let (senders, receivers): (Vec<_>, Vec<_>) = (0..16)
        .map(|_| tokio::sync::oneshot::channel::<()>())
        .unzip();
    let mut runtime = super::super::build_core_runtime().unwrap();
    runtime.block_on(async move {
        let mut budget = scheduling::InlineBudget::default();
        let mut start = |head: tokio::sync::oneshot::Receiver<()>| {
            let work = async move { drop(head.await) };
            match scheduling::dispatch_work(work, false, &mut budget) {
                scheduling::Dispatch::Spawned(token) => token,
                scheduling::Dispatch::Inline(_) => unreachable!("not eligible"),
            }
        };
        let (answer, head) = tokio::sync::oneshot::channel();
        start(head);
        answer.send(()).unwrap();
        monoio::time::sleep(Duration::from_millis(20)).await;
        let stopping = Instant::now();
        super::super::connection_task::abandon_tasks().await;
        assert!(stopping.elapsed() < Duration::from_millis(40));

        let requests: Vec<_> = receivers.into_iter().map(start).collect();
        monoio::time::sleep(Duration::from_millis(20)).await;
        requests.iter().for_each(CancellationToken::cancel);
        super::super::connection_task::abandon_tasks().await;
    });
    drop(runtime);
    let waiting = senders.iter().filter(|sender| !sender.is_closed()).count();
    assert_eq!(waiting, 0, "requests still held by a core that is gone");
}

#[test]
fn offset0_stalled_send_rolls_back_qpack_stream_ric_and_advances_floor() {
    let mut st = H3State::default();
    st.send_stall_timeout = Some(Duration::from_secs(1));
    st.qpack_dyn.configure_peer_capacity(1024);

    // Seed entry 0 and acknowledge it via Insert Count Increment.
    let mut seed = http::HeaderMap::new();
    seed.insert("x-seed-entry", http::HeaderValue::from_static("alpha-0001"));
    let seed_arc = Arc::new(seed);
    let _ = st.qpack_dyn.encode_shared_200(0, &seed_arc);
    st.qpack_dyn
        .advance_encoder_bytes(st.qpack_dyn.pending_encoder_bytes().len());
    st.qpack_dyn.consume_decoder_bytes(&[0x01]).unwrap(); // krc = 1

    // Encode dynamic HEADERS for stream 4 referencing entry 0, but simulate
    // immediate QUIC flow-control blockage at offset 0 (`headers_on_wire == false`).
    let stream4 = StreamId::from(quinn_proto::VarInt::from_u32(4));
    let head4 = st
        .qpack_dyn
        .encode_shared_200(u64::from(stream4), &seed_arc);
    assert_eq!(st.qpack_dyn.stream_rics_len(), 1);
    let started = Instant::now();
    st.pending.insert(
        stream4,
        PendingSend {
            completion: None,
            parts: std::iter::once(PendingPart::contiguous(head4, None)).collect(),
            fin: true,
            headers_on_wire: false,
            stall: Some(SendStall {
                since: started,
                progressed: 0,
            }),
        },
    );

    // Stall expires before a single byte of HEADERS entered QUIC.
    let expired = reclaim_stalled_sends(&mut st, started + Duration::from_secs(2), |_| None);
    assert_eq!(expired, vec![stream4]);
    assert_eq!(
        st.qpack_dyn.stream_rics_len(),
        0,
        "offset-0 stalled stream must roll back its QPACK stream_rics reservation"
    );

    // Because stream 4's reservation was rolled back, protected_floor is no longer
    // pinned at abs_index 0 and subsequent large insertions can evict entry 0.
    let mut overflow = http::HeaderMap::new();
    for i in 0..5 {
        let name = http::header::HeaderName::from_bytes(format!("x-evict-{i}").as_bytes()).unwrap();
        let val = http::HeaderValue::from_str(&"z".repeat(220)).unwrap();
        overflow.insert(name, val);
    }
    let _ = st.qpack_dyn.encode_shared_200(8, &Arc::new(overflow));
    assert!(
        st.qpack_dyn.dropped_count() > 0,
        "dynamic table must evict entry 0 once offset-0 stalled stream rolled back"
    );
}

#[test]
fn shared_qpack_date_tick_preserves_original_and_unpatchable_headers() {
    let next = b"Mon, 01 Jan 2024 00:00:01 GMT";
    for date in [
        Some("Mon, 01 Jan 2024 00:00:00 GMT"),
        Some("app-date"),
        None,
    ] {
        let mut headers = http::HeaderMap::new();
        if let Some(value) = date {
            headers.insert(http::header::DATE, http::HeaderValue::from_static(value));
        }
        let original = encode_h3_headers_frame(http::StatusCode::OK, &headers);
        let shared = Arc::new(headers.clone());
        let old = shared_frames(&shared, Suffix::None, None);
        headers.insert(
            http::header::DATE,
            http::HeaderValue::from_bytes(next).unwrap(),
        );
        let expected = encode_h3_headers_frame(http::StatusCode::OK, &headers);
        for _ in 0..2 {
            let patched = shared_frames(&shared, Suffix::None, Some(next));
            assert_eq!(patched.as_ref(), expected.as_slice());
            assert_eq!(
                shared_frames(&shared, Suffix::None, None).as_ref(),
                original.as_slice()
            );
            assert_eq!(old.as_ref(), original.as_slice());
        }
    }
}

/// One slot holds every form of a header map's frames. Each answer must be what a fresh
/// encoding gives, whatever the slot held before, and a clone taken earlier must not change.
#[test]
fn one_cached_head_serves_every_body_and_date() {
    let fresh = |headers: &http::HeaderMap, date: Option<&[u8; 29]>, suffix: Suffix<'_>| {
        let mut headers = headers.clone();
        if let Some(date) = date {
            headers.insert(
                http::header::DATE,
                http::HeaderValue::from_bytes(date).unwrap(),
            );
        }
        let mut out = encode_h3_headers_frame(http::StatusCode::OK, &headers);
        match suffix {
            Suffix::None => {}
            Suffix::DataHeader(len) => encode_h3_data_header(&mut out, len),
            Suffix::Body(body) => encode_h3_data_frame(&mut out, body),
        }
        out
    };
    let bodies = [
        Bytes::from(vec![b'a'; 700]),
        Bytes::from(vec![b'b'; 700]),
        Bytes::from(vec![b'c'; 20]),
    ];
    let suffixes = [
        Suffix::None,
        Suffix::Body(&bodies[0]),
        Suffix::Body(&bodies[1]),
        Suffix::Body(&bodies[2]),
        Suffix::DataHeader(700),
        Suffix::DataHeader(70_000),
    ];
    let dates = [
        None,
        Some(b"Mon, 01 Jan 2024 00:00:01 GMT"),
        Some(b"Mon, 01 Jan 2024 00:00:02 GMT"),
    ];
    for date in [
        &["Mon, 01 Jan 2024 00:00:00 GMT"][..],
        &["app-date"],
        &[
            "Mon, 01 Jan 2024 00:00:00 GMT",
            "Mon, 01 Jan 2024 00:00:00 GMT",
        ],
        &[],
    ] {
        let mut headers = http::HeaderMap::new();
        headers.insert("x-page", http::HeaderValue::from_static("front"));
        for value in date {
            headers.append(http::header::DATE, http::HeaderValue::from_static(value));
        }
        let shared = Arc::new(headers.clone());
        let size = h3_field_section_size(http::StatusCode::OK, &headers);
        let cases = || {
            suffixes
                .into_iter()
                .flat_map(|suffix| dates.map(|date| (suffix, date)))
        };
        let mut earlier = Vec::new();
        for before in cases() {
            for (suffix, date) in [before].into_iter().chain(cases()) {
                let wanted = fresh(&headers, date, suffix);
                let frames = shared_frames(&shared, suffix, date);
                assert_eq!(frames.as_ref(), wanted.as_slice());
                assert_eq!(shared_field_section_size(&shared), size);
                earlier.push((frames, wanted));
            }
        }
        for (frames, wanted) in earlier {
            assert_eq!(frames.as_ref(), wanted.as_slice());
        }
    }
}

/// More live maps than slots: a map must never get the frames of the one before it.
#[test]
fn header_maps_that_share_a_slot_keep_their_own_frames() {
    let body = Bytes::from_static(b"shared body");
    let maps: Vec<_> = (0..300)
        .map(|n| {
            let mut headers = http::HeaderMap::new();
            headers.insert("x-page", http::HeaderValue::from(n));
            Arc::new(headers)
        })
        .collect();
    for _ in 0..2 {
        for headers in &maps {
            let mut wanted = encode_h3_headers_frame(http::StatusCode::OK, headers);
            encode_h3_data_frame(&mut wanted, &body);
            assert_eq!(
                shared_frames(headers, Suffix::Body(&body), None).as_ref(),
                wanted.as_slice()
            );
            assert_eq!(
                shared_field_section_size(headers),
                h3_field_section_size(http::StatusCode::OK, headers)
            );
        }
    }
}
