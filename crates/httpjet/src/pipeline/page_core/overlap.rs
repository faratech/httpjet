//! Share a zstd frame only while its original PHP response is still in flight.
//! Every request executes the script and applies its own policy and headers.
//! A weak slot cannot keep either representation alive. A follower borrows
//! the compressed bytes alone, so it cannot extend the comparison window.
use bytes::Bytes;
use hj_compress::{Encoding, PreEncoded};
use hj_core::{Body, Proto, ReqCtx, Request, Response};
use http::{HeaderValue, StatusCode, Uri, header};
use std::cell::{Cell, RefCell};
use std::fmt::Write;
use std::sync::atomic::{
    AtomicBool, AtomicUsize,
    Ordering::{Acquire, Relaxed, Release},
};
use std::sync::{Arc, LazyLock, Mutex, Weak};

use crate::state::{ServerState, ShardedAtomic};

static ENABLED: LazyLock<bool> =
    LazyLock::new(|| !std::env::var("HJ_PHP_ZSTD_OVERLAP").is_ok_and(|v| v == "0"));

// One pending frame per participating thread per protocol. Bound the
// process total too, including frames that outlive a retiring worker.
const MAX_ACTIVE: usize = 32;
// Equal-sized personalized renders can still differ on every response.
// After one mismatch let a short run through without retaining more inputs.
const BACKOFF: u8 = 16;

#[derive(Default)]
struct Counters {
    active: AtomicUsize,
    shared: ShardedAtomic,
    different: ShardedAtomic,
    peer_hits: ShardedAtomic,
    peers: Option<Box<[Peer; 16]>>,
}

// A QUIC worker consults one recent sender only after a local miss. Different
// hosts or lengths can collide. None of these hints authorize reuse.
#[repr(align(64))]
#[derive(Default)]
struct Peer(Mutex<Weak<Frame>>);

impl Counters {
    fn peer(&self, ctx: &ReqCtx, len: usize) -> Option<&Peer> {
        let table = self.peers.as_ref()?;
        let vhost = Arc::as_ptr(&ctx.vhost) as usize;
        table.get((len ^ (len >> 10) ^ (vhost >> 6)) % table.len())
    }
}

static H2: LazyLock<Counters> = LazyLock::new(Counters::default);
static H3: LazyLock<Counters> = LazyLock::new(|| Counters {
    peers: (!std::env::var("HJ_H3_ZSTD_PEERS").is_ok_and(|v| v == "0")).then(Box::default),
    ..Counters::default()
});

struct Frame {
    generation: u64,
    proto: Proto,
    vhost: Arc<hj_core::config::VHostConfig>,
    host: Option<HeaderValue>,
    uri: Uri,
    tls: bool,
    preset: bool,
    sending: AtomicBool,
    identity: Bytes,
    encoded: Bytes,
    counts: &'static Counters,
}

impl Drop for Frame {
    fn drop(&mut self) {
        self.counts.active.fetch_sub(1, Relaxed);
    }
}

struct First<const CROSS_WORKER: bool>(Arc<Frame>);

impl<const CROSS_WORKER: bool> Drop for First<CROSS_WORKER> {
    fn drop(&mut self) {
        // A different worker can be comparing the input as this send
        // ends. Its transient Arc must not keep the frame eligible.
        if CROSS_WORKER {
            self.0.sending.store(false, Release);
        }
    }
}

impl<const CROSS_WORKER: bool> AsRef<[u8]> for First<CROSS_WORKER> {
    fn as_ref(&self) -> &[u8] {
        &self.0.encoded
    }
}

#[derive(Default)]
struct Slot {
    last_size: Cell<usize>,
    skip: Cell<u8>,
    pending: RefCell<Weak<Frame>>,
}

impl Slot {
    fn probe(&self, len: usize) -> bool {
        if self.last_size.replace(len) != len {
            self.skip.set(0);
            return false;
        }
        if let Some(remaining) = self.skip.get().checked_sub(1) {
            self.skip.set(remaining);
            return false;
        }
        true
    }
}

thread_local! {
    static TCP: Slot = Slot::default();
    static QUIC: Slot = Slot::default();
}

fn eligible(req: &Request, resp: &Response) -> bool {
    let h = req.headers();
    let r = resp.headers();
    req.method() == http::Method::GET
        && req.uri().query().is_none()
        && !h.contains_key(header::AUTHORIZATION)
        && !h.contains_key(header::PROXY_AUTHORIZATION)
        && !h.contains_key(header::COOKIE)
        && !h.contains_key(header::RANGE)
        && !h.contains_key(header::CACHE_CONTROL)
        && !h.contains_key(header::PRAGMA)
        && resp.status() == StatusCode::OK
        && !r.contains_key(header::ETAG)
        && !r.contains_key(header::SET_COOKIE)
        && !r.contains_key(header::CACHE_CONTROL)
        && !r.contains_key(header::PRAGMA)
        && !r.contains_key(header::VARY)
        && !r.contains_key(header::CONTENT_ENCODING)
        && !r.contains_key(header::CONTENT_RANGE)
        && r.get(header::CONTENT_TYPE).is_some_and(|v| {
            v.to_str().is_ok_and(|s| {
                s.split(';')
                    .next()
                    .is_some_and(|t| t.trim().eq_ignore_ascii_case("text/html"))
            })
        })
        && resp.extensions().get::<PreEncoded>().is_none()
        && resp.extensions().get::<hj_core::ProxiedBody>().is_none()
}

/// The source bytes have already been rendered and all response policy
/// applied. Compare the entire input, including the last byte. A URL, tag,
/// fingerprint or length alone can never select another response's bytes.
fn try_share<const CROSS_WORKER: bool>(
    slot: &Slot,
    counts: &'static Counters,
    state: &ServerState,
    ctx: &ReqCtx,
    req: &Request,
    resp: &mut Response,
    preset: bool,
) -> bool {
    let Body::Full(body) = resp.body() else {
        return false;
    };
    if !(48 * 1024..=256 * 1024).contains(&body.len())
        || !slot.probe(body.len())
        || !eligible(req, resp)
        || state.compress.response_encoding(ctx, resp) != Some(Encoding::Zstd)
    {
        return false;
    }
    let encode = |resp: &mut Response| {
        if preset {
            state.compress.transform_php_page(ctx, resp);
        } else {
            state.compress.transform_sync(ctx, resp);
        }
    };
    let local = slot.pending.borrow().upgrade();
    let remote = local.is_none();
    let candidate = local.or_else(|| {
        if !CROSS_WORKER {
            return None;
        }
        let hint = counts.peer(ctx, body.len())?.0.try_lock().ok()?;
        hint.upgrade()
    });
    // No lock is held during matching, compression or sending.
    if let Some(frame) = candidate {
        if frame.generation == state.generation
            && frame.proto == ctx.protocol
            && frame.tls == ctx.is_tls
            && frame.preset == preset
            && Arc::ptr_eq(&frame.vhost, &ctx.vhost)
            && frame.host.as_ref() == req.headers().get(header::HOST)
            && &frame.uri == req.uri()
        {
            if frame.identity != *body {
                slot.skip.set(BACKOFF);
                counts.different.fetch_add(1, Relaxed);
                return false;
            }
            if CROSS_WORKER && !frame.sending.load(Acquire) {
                return false;
            }
            let pre = PreEncoded::new(Encoding::Zstd, body.clone(), frame.encoded.clone());
            resp.extensions_mut().insert(pre);
            encode(resp);
            counts.shared.fetch_add(1, Relaxed);
            if CROSS_WORKER && remote {
                counts.peer_hits.fetch_add(1, Relaxed);
            }
            return true;
        }
        // Do not displace a live local frame for another route. A
        // collision in the process table must not prevent a local store.
        if !remote {
            return false;
        }
    }
    let identity = body.clone();
    encode(resp);
    // Keep the normal FreshBody marker and charge the original response
    // as usual. A marker names the same allocation through the owner.
    if resp
        .headers()
        .get(header::CONTENT_ENCODING)
        .is_some_and(|v| v == "zstd")
        && let Body::Full(encoded) = resp.body_mut()
        && encoded.len() < identity.len()
        && counts
            .active
            .try_update(Relaxed, Relaxed, |n| (n < MAX_ACTIVE).then_some(n + 1))
            .is_ok()
    {
        let frame = Arc::new(Frame {
            generation: state.generation,
            proto: ctx.protocol,
            vhost: Arc::clone(&ctx.vhost),
            host: req.headers().get(header::HOST).cloned(),
            uri: req.uri().clone(),
            tls: ctx.is_tls,
            preset,
            sending: AtomicBool::new(true),
            identity,
            encoded: std::mem::take(encoded),
            counts,
        });
        let weak = Arc::downgrade(&frame);
        if CROSS_WORKER
            && let Some(peer) = counts.peer(ctx, frame.identity.len())
            && let Ok(mut hint) = peer.0.try_lock()
        {
            *hint = weak.clone();
        }
        *slot.pending.borrow_mut() = weak;
        *encoded = Bytes::from_owner(First::<CROSS_WORKER>(frame));
    }
    true
}

pub(in crate::pipeline) fn try_encode(
    state: &ServerState,
    ctx: &ReqCtx,
    req: &Request,
    resp: &mut Response,
    parallel_page: bool,
) -> bool {
    if !*ENABLED {
        return false;
    }
    // The H2 specialization does not consult or publish to the shared
    // table and does not synchronize owner retirement. Never use the H3
    // compression preset for a TCP request.
    match ctx.protocol {
        Proto::Http2 => {
            TCP.with(|slot| try_share::<false>(slot, &H2, state, ctx, req, resp, false))
        }
        Proto::Http3 => QUIC.with(|slot| {
            let preset = parallel_page && state.compress.fast_html_h3_only();
            try_share::<true>(slot, &H3, state, ctx, req, resp, preset)
        }),
        _ => false,
    }
}

pub(in crate::pipeline) fn render(out: &mut String) {
    let _ = writeln!(
        out,
        "# HELP httpjet_php_frame_sharing_enabled In-flight PHP zstd frame sharing enabled.\n\
         # TYPE httpjet_php_frame_sharing_enabled gauge\n\
         httpjet_php_frame_sharing_enabled {}",
        u8::from(*ENABLED)
    );
    if !*ENABLED {
        return;
    }
    out.push_str(
        "# HELP httpjet_php_frame_active Original responses currently eligible for frame sharing.\n\
         # TYPE httpjet_php_frame_active gauge\n\
         # HELP httpjet_php_frame_total PHP responses compared with an in-flight zstd frame.\n\
         # TYPE httpjet_php_frame_total counter\n",
    );
    out.push_str(
        "# HELP httpjet_php_frame_peers_enabled Cross-worker PHP frame lookup by protocol.\n\
         # TYPE httpjet_php_frame_peers_enabled gauge\n\
         # HELP httpjet_php_frame_peer_hits_total Shared frames obtained from other workers.\n\
         # TYPE httpjet_php_frame_peer_hits_total counter\n",
    );
    for (proto, counters) in [("h2", &*H2), ("h3", &*H3)] {
        let _ = writeln!(
            out,
            "httpjet_php_frame_peers_enabled{{proto=\"{proto}\"}} {}\n\
             httpjet_php_frame_peer_hits_total{{proto=\"{proto}\"}} {}",
            u8::from(counters.peers.is_some()),
            counters.peer_hits.load(Relaxed),
        );
        let _ = writeln!(
            out,
            "httpjet_php_frame_active{{proto=\"{proto}\"}} {}",
            counters.active.load(Relaxed)
        );
        for (result, n) in [
            ("shared", &counters.shared),
            ("different", &counters.different),
        ] {
            let _ = writeln!(
                out,
                "httpjet_php_frame_total{{proto=\"{proto}\",result=\"{result}\"}} {}",
                n.load(Relaxed)
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pipeline::{e2e, tests::bare_ctx_for_headers};

    fn request() -> Request {
        http::Request::builder()
            .uri("/one.php")
            .header(header::HOST, "example.org")
            .body(hj_core::empty_incoming())
            .unwrap()
    }

    fn page() -> Response {
        http::Response::builder()
            .header(header::CONTENT_TYPE, "text/html; charset=UTF-8")
            .body(Body::Full(Bytes::from(vec![b'x'; 75_000])))
            .unwrap()
    }

    #[tokio::test]
    async fn only_a_live_unchanged_body_is_shared() {
        static COUNTS: LazyLock<Counters> = LazyLock::new(Counters::default);
        let root = std::env::temp_dir().join(format!("hj-overlap-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let state = e2e::build_state(root.clone());
        let mut ctx = bare_ctx_for_headers();
        ctx.protocol = Proto::Http2;
        ctx.env
            .push((hj_compress::ACCEPT_ENCODING_ENV.into(), "zstd".into()));
        let req = request();
        let slot = Slot::default();
        let try_encode = |ctx: &ReqCtx, req: &Request, resp: &mut Response, preset: bool| {
            try_share::<false>(&slot, &COUNTS, &state, ctx, req, resp, preset)
        };
        let mut first = page();
        assert!(!try_encode(&ctx, &req, &mut first, false));
        assert!(try_encode(&ctx, &req, &mut first, false));
        assert_eq!(COUNTS.active.load(Relaxed), 1);
        let mut different = page();
        let mut changed = vec![b'x'; 75_000];
        changed[74_999] = b'y';
        *different.body_mut() = Body::Full(Bytes::from(changed));
        assert!(!try_encode(&ctx, &req, &mut different, false));
        for _ in 0..BACKOFF {
            assert!(!try_encode(&ctx, &req, &mut page(), false));
        }
        assert_eq!(COUNTS.different.load(Relaxed), 1);
        let mut other = request();
        *other.uri_mut() = "/two.php".parse().unwrap();
        assert!(!try_encode(&ctx, &other, &mut page(), false));
        let mut alternate = ctx.clone();
        alternate.vhost = Arc::new((*ctx.vhost).clone());
        assert!(!try_encode(&alternate, &req, &mut page(), false));
        let mut quic = ctx.clone();
        quic.protocol = Proto::Http3;
        assert!(!try_encode(&quic, &req, &mut page(), false));
        let mut unencoded = ctx.clone();
        unencoded.env.clear();
        assert!(!try_encode(&unencoded, &req, &mut page(), false));
        assert!(!try_encode(&ctx, &req, &mut page(), true));
        let mut second = page();
        second
            .headers_mut()
            .insert("x-test", HeaderValue::from_static("second"));
        assert!(try_encode(&ctx, &req, &mut second, false));
        assert_eq!(COUNTS.shared.load(Relaxed), 1);
        assert_eq!(second.headers()["x-test"], "second");
        assert_eq!(second.headers()[header::CONTENT_ENCODING], "zstd");
        let (Body::Full(a), Body::Full(b)) = (first.body(), second.body()) else {
            panic!()
        };
        assert_eq!(a.as_ptr(), b.as_ptr());
        for (resp, body) in [(&first, a), (&second, b)] {
            assert!(
                resp.extensions()
                    .get::<hj_core::FreshBody>()
                    .unwrap()
                    .names(body)
            );
        }
        drop(first);
        assert_eq!(
            COUNTS.active.load(Relaxed),
            0,
            "a follower cannot keep the input alive"
        );
        assert!(slot.pending.borrow().upgrade().is_none());
        let Body::Full(bytes) = second.body() else {
            panic!()
        };
        assert_eq!(
            hj_compress::decode_bytes(Encoding::Zstd, bytes).unwrap(),
            vec![b'x'; 75_000]
        );
        // A busy process can still finish a valid frame without retaining its input.
        COUNTS.active.store(MAX_ACTIVE, Relaxed);
        let mut over_limit = page();
        assert!(try_encode(&ctx, &req, &mut over_limit, false));
        assert_eq!(over_limit.headers()[header::CONTENT_ENCODING], "zstd");
        assert!(slot.pending.borrow().upgrade().is_none());
        assert_eq!(COUNTS.active.load(Relaxed), MAX_ACTIVE);
        COUNTS.active.store(0, Relaxed);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn tcp_cannot_publish_or_read_another_workers_frame() {
        // Give the specialization a live table even though the real H2
        // configuration never allocates one.
        static COUNTS: LazyLock<Counters> = LazyLock::new(|| Counters {
            peers: Some(Box::default()),
            ..Counters::default()
        });
        let root = std::env::temp_dir().join(format!("hj-overlap-tcp-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let state = e2e::build_state(root.clone());
        let mut ctx = bare_ctx_for_headers();
        ctx.protocol = Proto::Http2;
        ctx.env
            .push((hj_compress::ACCEPT_ENCODING_ENV.into(), "zstd".into()));
        let a = Slot::default();
        let b = Slot::default();
        let mut first = page();
        let mut second = page();
        let req = request();
        assert!(!a.probe(75_000));
        assert!(!b.probe(75_000));
        assert!(try_share::<false>(
            &a, &COUNTS, &state, &ctx, &req, &mut first, false
        ));
        let peer = COUNTS.peer(&ctx, 75_000).unwrap();
        assert!(peer.0.lock().unwrap().upgrade().is_none());
        *peer.0.lock().unwrap() = a.pending.borrow().clone();
        assert!(try_share::<false>(
            &b,
            &COUNTS,
            &state,
            &ctx,
            &req,
            &mut second,
            false
        ));
        assert_eq!(COUNTS.shared.load(Relaxed), 0);
        assert_eq!(COUNTS.active.load(Relaxed), 2);
        let (Body::Full(x), Body::Full(y)) = (first.body(), second.body()) else {
            panic!()
        };
        assert_ne!(x.as_ptr(), y.as_ptr());
        assert_eq!(x, y);
        drop((first, second));
        assert_eq!(COUNTS.active.load(Relaxed), 0);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn a_cross_worker_hit_preserves_headers_and_cannot_extend_the_original_send() {
        static COUNTS: LazyLock<Counters> = LazyLock::new(|| Counters {
            peers: Some(Box::default()),
            ..Counters::default()
        });
        let root = std::env::temp_dir().join(format!("hj-overlap-peers-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let state = e2e::build_state(root.clone());
        let mut ctx = bare_ctx_for_headers();
        ctx.protocol = Proto::Http3;
        ctx.env
            .push((hj_compress::ACCEPT_ENCODING_ENV.into(), "zstd".into()));
        let origin = Slot::default();
        assert!(!origin.probe(75_000));
        let mut first = page();
        assert!(try_share::<true>(
            &origin,
            &COUNTS,
            &state,
            &ctx,
            &request(),
            &mut first,
            false
        ));
        let check = origin.pending.borrow().upgrade().unwrap();
        let state2 = state.clone();
        let ctx2 = ctx.clone();
        let second = std::thread::spawn(move || {
            let other = Slot::default();
            assert!(!other.probe(75_000));
            let mut follower = page();
            follower
                .headers_mut()
                .insert("x-test", HeaderValue::from_static("own"));
            assert!(try_share::<true>(
                &other,
                &COUNTS,
                &state2,
                &ctx2,
                &request(),
                &mut follower,
                false
            ));
            assert_eq!(follower.headers()["x-test"], "own");
            assert!(other.pending.borrow().upgrade().is_none());
            let Body::Full(bytes) = follower.into_body() else {
                panic!()
            };
            bytes
        })
        .join()
        .unwrap();
        assert_eq!(second.as_ptr(), check.encoded.as_ptr());
        assert_eq!(COUNTS.peer_hits.load(Relaxed), 1);
        let probe = Slot::default();
        assert!(!probe.probe(75_000));
        let mut last = vec![b'x'; 75_000];
        last[74_999] = b'y';
        let mut distinct = page();
        *distinct.body_mut() = Body::Full(Bytes::from(last));
        assert!(!try_share::<true>(
            &probe,
            &COUNTS,
            &state,
            &ctx,
            &request(),
            &mut distinct,
            false
        ));
        assert_eq!(COUNTS.different.load(Relaxed), 1);
        drop(first);
        // Simulate a compare racing the last send. Another probe can
        // still upgrade the Weak but may no longer use this body.
        assert!(!check.sending.load(Acquire));
        probe.skip.set(0);
        assert!(!try_share::<true>(
            &probe,
            &COUNTS,
            &state,
            &ctx,
            &request(),
            &mut page(),
            false
        ));
        assert_eq!(COUNTS.peer_hits.load(Relaxed), 1);
        drop(check);
        assert_eq!(COUNTS.active.load(Relaxed), 0);
        assert_eq!(
            hj_compress::decode_bytes(Encoding::Zstd, &second).unwrap(),
            vec![b'x'; 75_000]
        );
        // An occupied hint cannot block a fresh encoding.
        let lock = COUNTS.peer(&ctx, 75_000).unwrap().0.lock().unwrap();
        let mut fresh = page();
        assert!(try_share::<true>(
            &probe,
            &COUNTS,
            &state,
            &ctx,
            &request(),
            &mut fresh,
            false
        ));
        assert_eq!(COUNTS.peer_hits.load(Relaxed), 1);
        drop(lock);
        drop(fresh);
        assert_eq!(COUNTS.active.load(Relaxed), 0);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn private_or_preencoded_pages_are_never_shared() {
        assert!(eligible(&request(), &page()));
        for name in [
            header::AUTHORIZATION,
            header::COOKIE,
            header::PROXY_AUTHORIZATION,
            header::RANGE,
            header::CACHE_CONTROL,
            header::PRAGMA,
        ] {
            let mut req = request();
            req.headers_mut()
                .insert(name, HeaderValue::from_static("value"));
            assert!(!eligible(&req, &page()));
        }
        for name in [
            header::SET_COOKIE,
            header::CONTENT_ENCODING,
            header::CONTENT_RANGE,
            header::CACHE_CONTROL,
            header::PRAGMA,
            header::VARY,
            header::ETAG,
        ] {
            let mut resp = page();
            resp.headers_mut()
                .insert(name, HeaderValue::from_static("private"));
            assert!(!eligible(&request(), &resp));
        }
        let mut req = request();
        *req.uri_mut() = "/one.php?id=7".parse().unwrap();
        assert!(!eligible(&req, &page()));
    }
}
