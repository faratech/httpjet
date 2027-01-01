//! Offer one independent encoding to requests that have already started PHP.
//!
//! A send can finish while another worker is still reading an identical page.
//! The table holds only weak references. Once a member publishes an encoding,
//! later arrivals enter a different batch. No request waits for a publisher,
//! extends a previous batch, or receives another request's headers or identity.
//! A cancelled member releases its share like any other prepared PHP request.
use super::{Arc, Counters, Frame, Mutex, ReqCtx, Request, Scope, ServerState, Weak};
use std::sync::{
    OnceLock,
    atomic::{
        AtomicBool, AtomicU64,
        Ordering::{Acquire, Relaxed, Release},
    },
};

const MEMBERS: u8 = 32;
pub(super) type Table = [Lane; 16];

#[repr(align(64))]
#[derive(Default)]
pub(super) struct Lane {
    learned: AtomicU64,
    seats: Mutex<Seats>,
}

fn lane<'a>(
    table: &'a Table,
    state: &ServerState,
    ctx: &ReqCtx,
    req: &Request,
) -> Option<(&'a Lane, u64)> {
    use std::hash::{Hash, Hasher};
    let mut hash = rustc_hash::FxHasher::default();
    state.generation.hash(&mut hash);
    Arc::as_ptr(&ctx.vhost).hash(&mut hash);
    req.uri().path().hash(&mut hash);
    let id = hash.finish().max(1);
    Some((table.get(id as usize % table.len())?, id))
}

#[derive(Default)]
struct Seats {
    batch: Weak<Batch>,
    admitted: u8,
}

pub(in crate::pipeline) struct Batch {
    scope: Scope,
    closed: AtomicBool,
    output: OnceLock<Arc<Frame>>,
}

impl Batch {
    /// Do not allocate a seat for every PHP read. Only a verified live
    /// match can make an otherwise cold path worth considering. Hashes
    /// guide admission only. No response data is stored in the hint.
    pub(super) fn note_shared(counts: &Counters, state: &ServerState, ctx: &ReqCtx, req: &Request) {
        if let Some(table) = &counts.batches
            && let Some((entry, id)) = lane(table, state, ctx, req)
            && entry.learned.load(Relaxed) != id
        {
            entry.learned.store(id, Relaxed);
        }
    }

    pub(super) fn join(
        counts: &Counters,
        state: &ServerState,
        ctx: &ReqCtx,
        req: &Request,
    ) -> Option<Arc<Self>> {
        let table = counts.batches.as_ref()?;
        if counts.peers.is_none() || !super::eligible_request(req) {
            return None;
        }
        // A collision only displaces a hint. The full scope must match before
        // joining and again at response time, including across config reloads.
        let (entry, id) = lane(table, state, ctx, req)?;
        if entry.learned.load(Relaxed) != id {
            return None;
        }
        let mut slot = entry.seats.try_lock().ok()?;
        if slot.admitted < MEMBERS
            && let Some(batch) = slot.batch.upgrade()
            && batch.scope.matches(state, ctx, req)
            && !batch.closed.load(Acquire)
        {
            slot.admitted += 1;
            return Some(batch);
        }
        let batch = Arc::new(Self {
            scope: Scope::new(state, ctx, req),
            closed: AtomicBool::new(false),
            output: OnceLock::new(),
        });
        slot.batch = Arc::downgrade(&batch);
        slot.admitted = 1;
        Some(batch)
    }

    pub(super) fn publish(&self, frame: &Arc<Frame>) {
        // Only the first freshly encoded result can win. Racing encoders
        // send their own responses, without waiting for the OnceLock.
        if frame.transfers == 0 && !self.closed.swap(true, Release) {
            let _ = self.output.set(Arc::clone(frame));
        }
    }

    pub(super) fn frame(&self) -> Option<&Arc<Frame>> {
        self.output.get()
    }
}

#[cfg(test)]
mod tests {
    use super::super::{
        Slot,
        tests::{page, request},
        try_share,
    };
    use super::*;
    use crate::pipeline::{e2e, tests::bare_ctx_for_headers};
    use hj_core::{Body, Proto};
    use http::{HeaderValue, header};
    use std::sync::LazyLock;

    fn enabled() -> Counters {
        Counters {
            peers: Some(Box::default()),
            batches: Some(Box::default()),
            fresh_owner: true,
            ..Counters::default()
        }
    }

    #[tokio::test]
    async fn only_earlier_members_can_use_an_encoding_after_its_sender_finishes() {
        static COUNTS: LazyLock<Counters> = LazyLock::new(enabled);
        let root = std::env::temp_dir().join(format!("hj-php-members-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let state = e2e::build_state(root.clone());
        let replacement = ServerState::reload(&state, state.server.clone()).unwrap();
        let mut ctx = bare_ctx_for_headers();
        ctx.env
            .push((hj_compress::ACCEPT_ENCODING_ENV.into(), "zstd".into()));
        ctx.protocol = Proto::Http2;
        let hits = COUNTS.batch_hits.load(Relaxed);
        let req = request();
        Batch::note_shared(&COUNTS, &state, &ctx, &req);
        let enter = || Batch::join(&COUNTS, &state, &ctx, &req).unwrap();
        let producer = enter();
        let consumer = enter();
        assert!(Arc::ptr_eq(&producer, &consumer));
        let lane = Slot::default();
        assert!(!lane.probe(75_000));
        let mut response = page();
        assert!(try_share::<true>(
            &lane,
            &COUNTS,
            &state,
            &ctx,
            &req,
            &mut response,
            false,
            Some(&producer)
        ));
        let first = Arc::downgrade(producer.frame().unwrap());
        let after = enter();
        assert!(!Arc::ptr_eq(&consumer, &after));
        drop((producer, response));
        let original = consumer.frame().unwrap();
        assert!(!original.sending.load(Acquire));
        assert_eq!(COUNTS.active.load(Relaxed), 1);
        // A slot or peer weak pointer may still upgrade. A request
        // outside this group has to pay for a fresh encode.
        let mut next = page();
        assert!(try_share::<true>(
            &lane,
            &COUNTS,
            &state,
            &ctx,
            &req,
            &mut next,
            false,
            Some(&after)
        ));
        assert!(!Arc::ptr_eq(original, after.frame().unwrap()));
        assert_eq!(COUNTS.active.load(Relaxed), 2);
        drop((next, after));
        assert_eq!(COUNTS.active.load(Relaxed), 1);
        // The member must still qualify on its own, after all header work.
        let mut controlled = page();
        controlled
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("private"));
        assert!(!try_share::<true>(
            &lane,
            &COUNTS,
            &state,
            &ctx,
            &req,
            &mut controlled,
            false,
            Some(&consumer)
        ));
        assert!(!try_share::<true>(
            &lane,
            &COUNTS,
            &replacement,
            &ctx,
            &req,
            &mut page(),
            false,
            Some(&consumer)
        ));
        assert!(!try_share::<true>(
            &lane,
            &COUNTS,
            &state,
            &ctx,
            &req,
            &mut page(),
            true,
            Some(&consumer)
        ));
        let mut different = page();
        let mut data = vec![b'x'; 75_000];
        data[74_999] = b'y';
        *different.body_mut() = Body::Full(data.into());
        assert!(!try_share::<true>(
            &lane,
            &COUNTS,
            &state,
            &ctx,
            &req,
            &mut different,
            false,
            Some(&consumer)
        ));
        assert_eq!(COUNTS.batch_hits.load(Relaxed), hits);

        let other = Slot::default();
        assert!(!other.probe(75_000));
        let mut own = page();
        own.headers_mut()
            .insert("x-member", HeaderValue::from_static("own"));
        assert!(try_share::<true>(
            &other,
            &COUNTS,
            &state,
            &ctx,
            &req,
            &mut own,
            false,
            Some(&consumer)
        ));
        assert_eq!(own.headers()["x-member"], "own");
        let Body::Full(wire) = own.body() else {
            panic!()
        };
        assert_eq!(wire.as_ptr(), original.encoded.as_ptr());
        assert_eq!(COUNTS.batch_hits.load(Relaxed), hits + 1);
        assert_eq!(COUNTS.new_owners.load(Relaxed), 0);
        assert!(other.pending.borrow().upgrade().is_none());
        drop(consumer);
        assert!(first.upgrade().is_none());
        assert_eq!(COUNTS.active.load(Relaxed), 0);
        assert_eq!(
            hj_compress::decode_bytes(hj_compress::Encoding::Zstd, wire).unwrap(),
            vec![b'x'; 75_000]
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn matching_live_frames_train_admission_without_retaining_the_input() {
        static COUNTS: LazyLock<Counters> = LazyLock::new(enabled);
        let root = std::env::temp_dir().join(format!("hj-php-learn-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let state = e2e::build_state(root.clone());
        let mut ctx = bare_ctx_for_headers();
        ctx.protocol = Proto::Http2;
        ctx.env
            .push((hj_compress::ACCEPT_ENCODING_ENV.into(), "zstd".into()));
        let req = request();
        let enter = || Batch::join(&COUNTS, &state, &ctx, &req);
        let lane = Slot::default();
        assert!(!lane.probe(75_000));
        let mut first = page();
        let encode = |response: &mut hj_core::Response| {
            try_share::<true>(&lane, &COUNTS, &state, &ctx, &req, response, false, None)
        };
        assert!(encode(&mut first));
        assert!(enter().is_none());
        let mut other = page();
        *other.body_mut() = Body::Full(vec![b'y'; 75_000].into());
        assert!(!encode(&mut other));
        assert!(enter().is_none());
        lane.skip.set(0);
        assert!(encode(&mut page()));
        drop(first);
        assert_eq!(COUNTS.active.load(Relaxed), 0);
        assert!(enter().is_some());
        assert_eq!(COUNTS.batch_hits.load(Relaxed), 0);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn admission_is_bounded_scoped_and_never_waits_for_a_slot() {
        let root = std::env::temp_dir().join(format!("hj-php-seats-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let state = e2e::build_state(root.clone());
        let replacement = ServerState::reload(&state, state.server.clone()).unwrap();
        let mut ctx = bare_ctx_for_headers();
        ctx.protocol = Proto::Http2;
        let req = request();
        let counts = enabled();
        assert!(Batch::join(&Counters::default(), &state, &ctx, &req).is_none());
        assert!(
            Batch::join(
                &Counters {
                    peers: None,
                    ..enabled()
                },
                &state,
                &ctx,
                &req
            )
            .is_none()
        );
        assert!(Batch::join(&counts, &state, &ctx, &req).is_none());
        Batch::note_shared(&counts, &state, &ctx, &req);
        let enter = || Batch::join(&counts, &state, &ctx, &req).unwrap();
        let first = enter();
        for _ in 1..MEMBERS {
            assert!(Arc::ptr_eq(&first, &enter()));
        }
        let second = enter();
        assert!(!Arc::ptr_eq(&first, &second));
        assert!(Batch::join(&counts, &replacement, &ctx, &req).is_none());
        Batch::note_shared(&counts, &replacement, &ctx, &req);
        let changed = Batch::join(&counts, &replacement, &ctx, &req).unwrap();
        assert!(!Arc::ptr_eq(&changed, &second));
        let mut altered = request();
        altered
            .headers_mut()
            .insert(header::HOST, HeaderValue::from_static("another.example"));
        let other = Batch::join(&counts, &replacement, &ctx, &altered).unwrap();
        assert!(!Arc::ptr_eq(&other, &changed));
        drop((first, second, changed, other));
        Batch::note_shared(&counts, &state, &ctx, &req);
        let cancelled = enter();
        let weak = Arc::downgrade(&cancelled);
        drop(cancelled);
        assert!(weak.upgrade().is_none());
        for h in [
            header::AUTHORIZATION,
            header::COOKIE,
            header::RANGE,
            header::PROXY_AUTHORIZATION,
            header::CACHE_CONTROL,
            header::PRAGMA,
        ] {
            let mut sensitive = request();
            sensitive
                .headers_mut()
                .insert(h, HeaderValue::from_static("value"));
            assert!(Batch::join(&counts, &state, &ctx, &sensitive).is_none());
        }
        let mut query = request();
        *query.uri_mut() = "/one.php?q=2".parse().unwrap();
        assert!(Batch::join(&counts, &state, &ctx, &query).is_none());
        let busy: Vec<_> = counts
            .batches
            .as_ref()
            .unwrap()
            .iter()
            .map(|m| m.seats.lock().unwrap())
            .collect();
        assert!(Batch::join(&counts, &state, &ctx, &req).is_none());
        drop(busy);
        std::fs::remove_dir_all(root).unwrap();
    }
}
