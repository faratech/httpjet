//! Share a zstd frame with a live sender or, when enabled, among PHP
//! requests already admitted before that frame was offered.
//! Every request executes the script and applies its own policy and headers.
//! A weak slot cannot keep either representation alive. A follower borrows
//! the compressed bytes alone. A fresh sender may offer its own independently
//! rendered input under the same checks and budget. It never owns a previous
//! sender or its input.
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

mod batch;
pub(in crate::pipeline) use batch::Batch;

static ENABLED: LazyLock<bool> =
    LazyLock::new(|| !std::env::var("HJ_PHP_ZSTD_OVERLAP").is_ok_and(|v| v == "0"));

// One local lookup slot per thread and protocol. Bound all senders per
// protocol including earlier sends, retiring workers and admitted batches.
const MAX_ACTIVE: usize = 32;
// Limit successive comparisons using an identical wire allocation. The
// next independent encoder starts again from freshly rendered PHP output.
const MAX_TRANSFERS: u8 = 8;
// Equal-sized personalized renders can still differ on every response.
// After one mismatch let a short run through without retaining more inputs.
const BACKOFF: u8 = 16;

#[derive(Default)]
struct Counters {
    active: AtomicUsize,
    shared: ShardedAtomic,
    different: ShardedAtomic,
    peer_hits: ShardedAtomic,
    new_owners: ShardedAtomic,
    batch_hits: ShardedAtomic,
    batches: Option<Box<batch::Table>>,
    fresh_owner: bool,
    peers: Option<Box<[Peer; 16]>>,
}

// A worker consults one recent sender only after a local miss. Different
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

static H2: LazyLock<Counters> = LazyLock::new(|| Counters {
    batches: std::env::var_os("HJ_H2_PHP_BATCH")
        .is_some_and(|v| v == "1")
        .then(Box::default),
    fresh_owner: std::env::var_os("HJ_H2_FRAME_OWNER").is_some_and(|value| value == "1"),
    peers: std::env::var_os("HJ_H2_ZSTD_PEERS")
        .is_some_and(|value| value == "1")
        .then(Box::default),
    ..Counters::default()
});
static H3: LazyLock<Counters> = LazyLock::new(|| Counters {
    fresh_owner: std::env::var_os("HJ_H3_FRAME_OWNER").is_some_and(|value| value == "1"),
    peers: (!std::env::var("HJ_H3_ZSTD_PEERS").is_ok_and(|v| v == "0")).then(Box::default),
    ..Counters::default()
});

struct Scope {
    generation: u64,
    proto: Proto,
    vhost: Arc<hj_core::config::VHostConfig>,
    host: Option<HeaderValue>,
    uri: Uri,
    tls: bool,
}

struct Frame {
    scope: Scope,
    preset: bool,
    transfers: u8,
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
    alternate: Cell<bool>,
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

pub(in crate::pipeline) fn join_batch(
    state: &ServerState,
    ctx: &ReqCtx,
    req: &Request,
) -> Option<Arc<Batch>> {
    if ctx.protocol != Proto::Http2 || H2.batches.is_none() || !*ENABLED {
        return None;
    }
    Batch::join(&H2, state, ctx, req)
}

fn eligible_request(req: &Request) -> bool {
    let h = req.headers();
    req.method() == http::Method::GET
        && req.uri().query().is_none()
        && !h.contains_key(header::AUTHORIZATION)
        && !h.contains_key(header::PROXY_AUTHORIZATION)
        && !h.contains_key(header::COOKIE)
        && !h.contains_key(header::RANGE)
        && !h.contains_key(header::CACHE_CONTROL)
        && !h.contains_key(header::PRAGMA)
}

fn eligible(req: &Request, resp: &Response) -> bool {
    let r = resp.headers();
    eligible_request(req)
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

impl Scope {
    fn new(state: &ServerState, ctx: &ReqCtx, req: &Request) -> Self {
        Self {
            generation: state.generation,
            proto: ctx.protocol,
            vhost: Arc::clone(&ctx.vhost),
            host: req.headers().get(header::HOST).cloned(),
            uri: req.uri().clone(),
            tls: ctx.is_tls,
        }
    }

    fn matches(&self, state: &ServerState, ctx: &ReqCtx, req: &Request) -> bool {
        self.generation == state.generation
            && self.proto == ctx.protocol
            && self.tls == ctx.is_tls
            && Arc::ptr_eq(&self.vhost, &ctx.vhost)
            && self.host.as_ref() == req.headers().get(header::HOST)
            && &self.uri == req.uri()
    }
}

/// The source bytes have already been rendered and all response policy
/// applied. Compare the entire input, including the last byte. A URL, tag,
/// fingerprint or length alone can never select another response's bytes.
#[allow(clippy::too_many_arguments)]
fn try_share<const CROSS_WORKER: bool>(
    slot: &Slot,
    counts: &'static Counters,
    state: &ServerState,
    ctx: &ReqCtx,
    req: &Request,
    resp: &mut Response,
    preset: bool,
    batch: Option<&Batch>,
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
    let offer = |resp: &mut Response, identity: Bytes, transfers: u8| {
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
            if transfers != 0 {
                counts.new_owners.fetch_add(1, Relaxed);
            }
            let frame = Arc::new(Frame {
                scope: Scope::new(state, ctx, req),
                preset,
                transfers,
                sending: AtomicBool::new(true),
                identity,
                encoded: std::mem::take(encoded),
                counts,
            });
            if CROSS_WORKER && let Some(group) = batch {
                group.publish(&frame);
            }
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
    };
    // Only a member admitted before publication can use a retired frame.
    // A peer-table hit still needs a live sender, even if this batch holds
    // the final strong reference. Reject stale hints before a fresh encode.
    let admitted = batch.and_then(Batch::frame);
    let current = |frame: &Arc<Frame>| {
        !CROSS_WORKER || counts.batches.is_none() || frame.sending.load(Acquire)
    };
    let local = admitted
        .cloned()
        .or_else(|| slot.pending.borrow().upgrade().filter(current));
    let remote = local.is_none();
    let candidate = local.or_else(|| {
        if !CROSS_WORKER {
            return None;
        }
        let hint = counts.peer(ctx, body.len())?.0.try_lock().ok()?;
        hint.upgrade().filter(current)
    });
    // No lock is held during matching, compression or sending.
    if let Some(frame) = candidate {
        if frame.preset == preset && frame.scope.matches(state, ctx, req) {
            if frame.identity != *body {
                slot.skip.set(BACKOFF);
                counts.different.fetch_add(1, Relaxed);
                return false;
            }
            if CROSS_WORKER && admitted.is_none() && !frame.sending.load(Acquire) {
                return false;
            }
            // A remote match can seed this worker. On a busy local lane
            // alternate sends to avoid holding every input simultaneously.
            // Never wrap a previous First. frame.encoded is always the raw
            // codec output, and only this request owns the new comparison.
            let fresh = (counts.fresh_owner
                && admitted.is_none()
                && frame.transfers < MAX_TRANSFERS
                && body.as_ptr() != frame.identity.as_ptr()
                && (remote || slot.alternate.replace(!slot.alternate.get())))
            .then(|| body.clone());
            let pre = PreEncoded::new(Encoding::Zstd, body.clone(), frame.encoded.clone());
            resp.extensions_mut().insert(pre);
            encode(resp);
            if let Some(identity) = fresh {
                offer(resp, identity, frame.transfers + 1);
            }
            if CROSS_WORKER && batch.is_none() {
                Batch::note_shared(counts, state, ctx, req);
            }
            counts.shared.fetch_add(1, Relaxed);
            if admitted.is_some() {
                counts.batch_hits.fetch_add(1, Relaxed);
            } else if CROSS_WORKER && remote {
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
    offer(resp, identity, 0);
    true
}

pub(in crate::pipeline) fn try_encode(
    state: &ServerState,
    ctx: &ReqCtx,
    req: &Request,
    resp: &mut Response,
    parallel_page: bool,
    batch: Option<&Batch>,
) -> bool {
    if !*ENABLED {
        return false;
    }
    // Keep the default H2 path local, including unsynchronized retirement.
    // The optional TCP table has its own budget and always uses the TCP preset.
    match ctx.protocol {
        Proto::Http2 => TCP.with(|slot| {
            if H2.peers.is_some() {
                try_share::<true>(slot, &H2, state, ctx, req, resp, false, batch)
            } else {
                try_share::<false>(slot, &H2, state, ctx, req, resp, false, None)
            }
        }),
        Proto::Http3 => QUIC.with(|slot| {
            let preset = parallel_page && state.compress.fast_html_h3_only();
            try_share::<true>(slot, &H3, state, ctx, req, resp, preset, None)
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
        "# HELP httpjet_php_frame_active Outstanding PHP frame inputs held by senders or active requests.\n\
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
    out.push_str(
        "# HELP httpjet_php_frame_owner_enabled New PHP senders can offer independently rendered identical inputs.\n\
         # TYPE httpjet_php_frame_owner_enabled gauge\n\
         # HELP httpjet_php_frame_owner_total Verified shared encodes offered with a new sender's own identity.\n\
         # TYPE httpjet_php_frame_owner_total counter\n",
    );
    out.push_str(
        "# HELP httpjet_php_batch_enabled Allow sharing a fresh zstd encoding among already admitted PHP requests.\n\
         # TYPE httpjet_php_batch_enabled gauge\n\
         # HELP httpjet_php_batch_total Verified shared encodes from the same group of active PHP requests.\n\
         # TYPE httpjet_php_batch_total counter\n",
    );
    let _ = writeln!(
        out,
        "httpjet_php_batch_enabled{{proto=\"h2\"}} {}\n\
         httpjet_php_batch_total{{proto=\"h2\"}} {}",
        u8::from(H2.batches.is_some() && H2.peers.is_some()),
        H2.batch_hits.load(Relaxed)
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
        let _ = writeln!(
            out,
            "httpjet_php_frame_owner_enabled{{proto=\"{proto}\"}} {}\n\
             httpjet_php_frame_owner_total{{proto=\"{proto}\"}} {}",
            u8::from(counters.fresh_owner),
            counters.new_owners.load(Relaxed)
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

    pub(super) fn request() -> Request {
        http::Request::builder()
            .uri("/one.php")
            .header(header::HOST, "example.org")
            .body(hj_core::empty_incoming())
            .unwrap()
    }

    pub(super) fn page() -> Response {
        http::Response::builder()
            .header(header::CONTENT_TYPE, "text/html; charset=UTF-8")
            .body(Body::Full(Bytes::from(vec![b'x'; 75_000])))
            .unwrap()
    }

    #[tokio::test]
    async fn a_fresh_owner_never_pins_the_previous_sender_and_stops_at_the_limit() {
        static COUNTS: LazyLock<Counters> = LazyLock::new(|| Counters {
            fresh_owner: true,
            peers: Some(Box::default()),
            ..Counters::default()
        });
        let root = std::env::temp_dir().join(format!("hj-frame-owner-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let state = e2e::build_state(root.clone());
        let mut ctx = bare_ctx_for_headers();
        ctx.protocol = Proto::Http2;
        ctx.env
            .push((hj_compress::ACCEPT_ENCODING_ENV.into(), "zstd".into()));
        let req = request();
        let slot = Slot::default();
        assert!(!slot.probe(75_000));
        let send = |slot: &Slot, resp: &mut Response| {
            try_share::<true>(slot, &COUNTS, &state, &ctx, &req, resp, false, None)
        };
        let mut first = page();
        assert!(send(&slot, &mut first));
        let wire_ptr = slot.pending.borrow().upgrade().unwrap().encoded.as_ptr();
        for n in 1..=MAX_TRANSFERS {
            let old = slot.pending.borrow().clone();
            let mut passive = page();
            assert!(send(&slot, &mut passive));
            assert!(Weak::ptr_eq(&old, &slot.pending.borrow()));
            let mut next = page();
            let Body::Full(input) = next.body() else {
                panic!()
            };
            let own_ptr = input.as_ptr();
            assert!(send(&slot, &mut next));
            drop(first);
            assert!(
                old.upgrade().is_none(),
                "no old owner even while two replies share the frame"
            );
            let new = slot.pending.borrow().upgrade().unwrap();
            assert_eq!(new.transfers, n);
            assert_eq!(new.identity.as_ptr(), own_ptr);
            assert_eq!(new.encoded.as_ptr(), wire_ptr);
            assert_eq!(COUNTS.active.load(Relaxed), 1);
            first = next;
        }
        let remote = Slot::default();
        assert!(!remote.probe(75_000));
        let mut last = page();
        assert!(send(&remote, &mut last));
        assert!(remote.pending.borrow().upgrade().is_none());
        assert_eq!(COUNTS.new_owners.load(Relaxed), MAX_TRANSFERS as u64);
        drop(first);
        assert_eq!(COUNTS.active.load(Relaxed), 0);
        let Body::Full(body) = last.body() else {
            panic!()
        };
        assert_eq!(
            hj_compress::decode_bytes(Encoding::Zstd, body).unwrap(),
            vec![b'x'; 75_000]
        );
        let _ = std::fs::remove_dir_all(root);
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
            try_share::<false>(&slot, &COUNTS, &state, ctx, req, resp, preset, None)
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
    async fn local_only_tcp_cannot_publish_or_read_another_workers_frame() {
        // Give the specialization a live table to verify that the
        // local-only mode ignores even a valid cross-worker hit.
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
            &a, &COUNTS, &state, &ctx, &req, &mut first, false, None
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
            false,
            None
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
        fn with_peers() -> Counters {
            Counters {
                peers: Some(Box::default()),
                ..Counters::default()
            }
        }
        static TCP_COUNTS: LazyLock<Counters> = LazyLock::new(with_peers);
        static QUIC_COUNTS: LazyLock<Counters> = LazyLock::new(with_peers);
        check_cross_worker_hit(Proto::Http2, &TCP_COUNTS);
        check_cross_worker_hit(Proto::Http3, &QUIC_COUNTS);
    }

    fn check_cross_worker_hit(proto: Proto, counts: &'static Counters) {
        let root = std::env::temp_dir().join(format!("hj-overlap-peers-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let state = e2e::build_state(root.clone());
        let mut ctx = bare_ctx_for_headers();
        ctx.protocol = proto;
        ctx.env
            .push((hj_compress::ACCEPT_ENCODING_ENV.into(), "zstd".into()));
        let origin = Slot::default();
        assert!(!origin.probe(75_000));
        let mut first = page();
        assert!(try_share::<true>(
            &origin,
            counts,
            &state,
            &ctx,
            &request(),
            &mut first,
            false,
            None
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
                counts,
                &state2,
                &ctx2,
                &request(),
                &mut follower,
                false,
                None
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
        assert_eq!(counts.peer_hits.load(Relaxed), 1);
        let probe = Slot::default();
        assert!(!probe.probe(75_000));
        let mut last = vec![b'x'; 75_000];
        last[74_999] = b'y';
        let mut distinct = page();
        *distinct.body_mut() = Body::Full(Bytes::from(last));
        assert!(!try_share::<true>(
            &probe,
            counts,
            &state,
            &ctx,
            &request(),
            &mut distinct,
            false,
            None
        ));
        assert_eq!(counts.different.load(Relaxed), 1);
        drop(first);
        // Simulate a compare racing the last send. Another probe can
        // still upgrade the Weak but may no longer use this body.
        assert!(!check.sending.load(Acquire));
        probe.skip.set(0);
        assert!(!try_share::<true>(
            &probe,
            counts,
            &state,
            &ctx,
            &request(),
            &mut page(),
            false,
            None
        ));
        assert_eq!(counts.peer_hits.load(Relaxed), 1);
        drop(check);
        assert_eq!(counts.active.load(Relaxed), 0);
        assert_eq!(
            hj_compress::decode_bytes(Encoding::Zstd, &second).unwrap(),
            vec![b'x'; 75_000]
        );
        // An occupied hint cannot block a fresh encoding.
        let lock = counts.peer(&ctx, 75_000).unwrap().0.lock().unwrap();
        let mut fresh = page();
        assert!(try_share::<true>(
            &probe,
            counts,
            &state,
            &ctx,
            &request(),
            &mut fresh,
            false,
            None
        ));
        assert_eq!(counts.peer_hits.load(Relaxed), 1);
        drop(lock);
        drop(fresh);
        assert_eq!(counts.active.load(Relaxed), 0);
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
