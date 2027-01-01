//! Request body queues return stream credit when the backend releases their bytes.

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body::{Body, Frame, SizeHint};
use http_body_util::BodyExt;
use rustc_hash::FxHashMap;
use tokio::sync::{Notify, mpsc};

use hj_core::budget::{BodyBufferBudget, BodyBufferLease};

const FRAME_OVERHEAD: usize = 128;

/// How long after its deadline a call is reset. A handler that keeps the deadline itself
/// answers at that time. The reset is for a client that takes no data.
const DEADLINE_GRACE: Duration = Duration::from_millis(100);

pub(super) struct Shared {
    queued: AtomicUsize,
    pub(super) changed: Notify,
}

impl Shared {
    fn reserve(
        self: &Arc<Self>,
        bytes: usize,
        capacity: usize,
        budget: Option<&Arc<BodyBufferBudget>>,
    ) -> Result<MetadataLease, InputError> {
        self.queued
            .try_update(Ordering::AcqRel, Ordering::Acquire, |queued| {
                queued.checked_add(bytes).filter(|next| *next <= capacity)
            })
            .map_err(|_| InputError::Resource)?;
        let mut global = budget.map(|budget| BodyBufferLease::new(budget.clone()));
        if global
            .as_mut()
            .is_some_and(|lease| !lease.reserve(bytes as u64))
        {
            self.queued.fetch_sub(bytes, Ordering::AcqRel);
            return Err(InputError::Resource);
        }
        Ok(MetadataLease {
            bytes,
            shared: self.clone(),
            _global: global,
        })
    }
}

struct MetadataLease {
    bytes: usize,
    shared: Arc<Shared>,
    _global: Option<BodyBufferLease>,
}

impl Drop for MetadataLease {
    fn drop(&mut self) {
        self.shared.queued.fetch_sub(self.bytes, Ordering::AcqRel);
        self.shared.changed.notify_one();
    }
}

pub(super) struct Credits {
    released: AtomicU64,
    stopped: AtomicBool,
    shared: Arc<Shared>,
}

impl Credits {
    fn release(&self, bytes: u32) {
        if bytes != 0 {
            self.released.fetch_add(u64::from(bytes), Ordering::AcqRel);
            self.shared.changed.notify_one();
        }
    }

    pub(super) fn take(&self) -> u64 {
        self.released.swap(0, Ordering::AcqRel)
    }
}

struct OwnedData {
    data: Vec<u8>,
    flow: u32,
    credits: Arc<Credits>,
    lease: Option<MetadataLease>,
}

impl AsRef<[u8]> for OwnedData {
    fn as_ref(&self) -> &[u8] {
        &self.data
    }
}

impl Drop for OwnedData {
    fn drop(&mut self) {
        drop(std::mem::take(&mut self.data));
        self.lease.take();
        self.credits.release(self.flow);
    }
}

enum Packet {
    Data(Bytes),
    Trailers(http::HeaderMap, MetadataLease),
    End,
}

#[derive(Debug, Clone, Copy)]
pub(super) enum InputError {
    Stopped,
    Resource,
}

pub(super) struct Input {
    sender: Option<mpsc::UnboundedSender<Packet>>,
    pub(super) received: usize,
    pub(super) credits: Arc<Credits>,
    pub(super) pending_credit: u64,
    budget: Option<Arc<BodyBufferBudget>>,
}

impl Input {
    pub(super) fn stopped(&self) -> bool {
        self.credits.stopped.load(Ordering::Acquire)
            || self
                .sender
                .as_ref()
                .is_some_and(mpsc::UnboundedSender::is_closed)
    }

    pub(super) fn push(
        &mut self,
        data: &[u8],
        flow: u32,
        capacity: usize,
    ) -> Result<(), InputError> {
        let sender = self.sender.as_ref().ok_or(InputError::Stopped)?;
        self.received = self
            .received
            .checked_add(data.len())
            .ok_or(InputError::Resource)?;
        if sender.is_closed() {
            return Err(InputError::Stopped);
        }
        if data.is_empty() {
            self.credits.release(flow);
            return Ok(());
        }
        let lease = self.credits.shared.reserve(
            data.len().saturating_add(FRAME_OVERHEAD),
            capacity,
            self.budget.as_ref(),
        )?;
        let data = Bytes::from_owner(OwnedData {
            data: data.to_vec(),
            flow,
            credits: self.credits.clone(),
            lease: Some(lease),
        });
        sender
            .send(Packet::Data(data))
            .map_err(|_| InputError::Stopped)
    }

    pub(super) fn finish(
        &mut self,
        trailers: Option<http::HeaderMap>,
        capacity: usize,
    ) -> Result<(), InputError> {
        let sender = self.sender.take().ok_or(InputError::Stopped)?;
        let packet = if let Some(trailers) = trailers {
            let bytes = trailers
                .iter()
                .map(|(name, value)| name.as_str().len() + value.as_bytes().len() + 64)
                .sum();
            let lease = self
                .credits
                .shared
                .reserve(bytes, capacity, self.budget.as_ref())?;
            Packet::Trailers(trailers, lease)
        } else {
            Packet::End
        };
        sender.send(packet).map_err(|_| InputError::Stopped)
    }
}

pub(super) struct Connection {
    pub(super) shared: Arc<Shared>,
    /// The calls, and when to reset them.
    pub(super) active: FxHashMap<u32, Option<Instant>>,
    /// When the connection last looked for calls to reset.
    pub(super) checked: Instant,
}

impl Default for Connection {
    fn default() -> Self {
        Self {
            shared: Arc::new(Shared {
                queued: AtomicUsize::new(0),
                changed: Notify::new(),
            }),
            active: FxHashMap::default(),
            checked: Instant::now(),
        }
    }
}

impl Connection {
    pub(super) fn track(&mut self, id: u32, deadline: Option<Instant>) {
        let reset = deadline.and_then(|deadline| deadline.checked_add(DEADLINE_GRACE));
        self.active.insert(id, reset);
    }

    pub(super) fn queued_bytes(&self) -> usize {
        self.shared.queued.load(Ordering::Acquire)
    }

    pub(super) fn start(
        &mut self,
        id: u32,
        deadline: Option<Instant>,
        declared: Option<u64>,
        budget: Option<Arc<BodyBufferBudget>>,
        header_lease: Option<BodyBufferLease>,
    ) -> (Box<Input>, hj_core::IncomingBody) {
        self.track(id, deadline);
        let credits = Arc::new(Credits {
            released: AtomicU64::new(0),
            stopped: AtomicBool::new(false),
            shared: self.shared.clone(),
        });
        let (sender, receiver) = mpsc::unbounded_channel();
        let input = Box::new(Input {
            sender: Some(sender),
            received: 0,
            credits: credits.clone(),
            pending_credit: 0,
            budget,
        });
        let body = Incoming {
            receiver,
            credits,
            declared,
            delivered: 0,
            terminal: false,
            _header_lease: header_lease,
            trailer_lease: None,
        }
        .boxed();
        (input, body)
    }

    pub(super) fn deadline(&self) -> Option<tokio::time::Instant> {
        self.active
            .values()
            .filter_map(|deadline| *deadline)
            .min()
            .map(Into::into)
    }
}

struct Incoming {
    receiver: mpsc::UnboundedReceiver<Packet>,
    credits: Arc<Credits>,
    declared: Option<u64>,
    delivered: u64,
    terminal: bool,
    _header_lease: Option<BodyBufferLease>,
    trailer_lease: Option<MetadataLease>,
}

impl Drop for Incoming {
    fn drop(&mut self) {
        if !self.terminal {
            self.credits.stopped.store(true, Ordering::Release);
            self.credits.shared.changed.notify_one();
        }
    }
}

impl Body for Incoming {
    type Data = Bytes;
    type Error = hj_core::BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        if self.terminal {
            return Poll::Ready(None);
        }
        match self.receiver.poll_recv(cx) {
            Poll::Ready(Some(Packet::Data(data))) => {
                self.delivered = self.delivered.saturating_add(data.len() as u64);
                Poll::Ready(Some(Ok(Frame::data(data))))
            }
            Poll::Ready(Some(Packet::Trailers(trailers, lease))) => {
                self.terminal = true;
                self.trailer_lease = Some(lease);
                Poll::Ready(Some(Ok(Frame::trailers(trailers))))
            }
            Poll::Ready(Some(Packet::End)) => {
                self.terminal = true;
                Poll::Ready(None)
            }
            Poll::Ready(None) => {
                self.terminal = true;
                Poll::Ready(Some(Err(
                    "HTTP/2 request body ended before END_STREAM".into()
                )))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.terminal
    }
    fn size_hint(&self) -> SizeHint {
        self.declared
            .map(|bytes| SizeHint::with_exact(bytes.saturating_sub(self.delivered)))
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn receive_credit_and_budget_live_until_the_last_byte_owner_drops() {
        let budget = Arc::new(BodyBufferBudget::new(4096));
        let mut connection = Connection::default();
        let (mut input, mut body) = connection.start(1, None, None, Some(budget.clone()), None);
        input.push(b"hello", 8, 4096).unwrap();
        assert_eq!(input.credits.take(), 0);
        let data = body.frame().await.unwrap().unwrap().into_data().unwrap();
        let alias = data.slice(1..2);
        drop(data);
        assert_eq!(input.credits.take(), 0);
        assert!(budget.in_flight() > 0);
        drop(alias);
        assert_eq!(input.credits.take(), 8);
        assert_eq!(connection.queued_bytes(), 0);
        assert_eq!(budget.in_flight(), 0);
        input.finish(None, 4096).unwrap();
        assert!(body.frame().await.is_none());
    }

    #[tokio::test]
    async fn reset_is_a_body_error_and_never_a_clean_end() {
        let mut connection = Connection::default();
        let (input, mut body) = connection.start(1, None, None, None, None);
        drop(input);
        assert!(body.frame().await.unwrap().is_err());
    }

    async fn next_data(body: &mut hj_core::IncomingBody) -> Bytes {
        body.frame().await.unwrap().unwrap().into_data().unwrap()
    }

    #[tokio::test]
    async fn stalled_stream_keeps_its_charge_while_a_sibling_gets_credit_back() {
        let mut connection = Connection::default();
        let (mut stalled, mut stalled_body) = connection.start(1, None, None, None, None);
        let (mut live, mut live_body) = connection.start(3, None, None, None, None);
        stalled.push(&[1; 16384], 16384, 1 << 20).unwrap();
        for byte in 2..8 {
            live.push(&[byte; 16384], 16384, 1 << 20).unwrap();
            let data = next_data(&mut live_body).await;
            assert!(data.iter().all(|got| *got == byte));
            drop(data);
            assert_eq!(live.credits.take(), 16384);
        }
        assert_eq!(stalled.credits.take(), 0);
        assert_eq!(connection.queued_bytes(), 16384 + FRAME_OVERHEAD);
        let held = next_data(&mut stalled_body).await;
        assert!(held.iter().all(|got| *got == 1));
        drop(held);
        assert_eq!(stalled.credits.take(), 16384);
    }

    #[tokio::test]
    async fn cancelled_body_returns_queued_credit_and_budget() {
        let budget = Arc::new(BodyBufferBudget::new(1 << 20));
        let mut connection = Connection::default();
        let (mut cancelled, body) = connection.start(3, None, None, Some(budget.clone()), None);
        cancelled.push(&[2; 16384], 16400, 1 << 20).unwrap();
        drop(body);
        assert!(cancelled.stopped());
        assert_eq!(cancelled.credits.take(), 16400);
        assert_eq!(connection.queued_bytes(), 0);
        assert_eq!(budget.in_flight(), 0);
    }

    #[tokio::test]
    async fn small_frames_are_charged_their_own_size_and_a_full_queue_is_refused() {
        let mut connection = Connection::default();
        let (mut input, _body) = connection.start(1, None, None, None, None);
        input.push(&[0; 2048], 2048, 1 << 20).unwrap();
        assert_eq!(connection.queued_bytes(), 2048 + FRAME_OVERHEAD);
        let full = connection.queued_bytes() + 2049 + FRAME_OVERHEAD;
        input.push(&[0; 2049], 2049, full).unwrap();
        assert_eq!(connection.queued_bytes(), full);
        assert!(matches!(
            input.push(&[0; 2049], 2049, full),
            Err(InputError::Resource)
        ));
        assert_eq!(connection.queued_bytes(), full);
    }

    #[tokio::test]
    async fn off_thread_release_returns_the_original_lease_and_credit() {
        for len in [2049, 4096, 8192, 16383, 16384] {
            let limit = len + FRAME_OVERHEAD;
            let budget = Arc::new(BodyBufferBudget::new(limit as u64));
            let mut connection = Connection::default();
            let (mut input, mut body) = connection.start(1, None, None, Some(budget.clone()), None);
            input.push(&vec![7; len], len as u32, limit).unwrap();
            let data = next_data(&mut body).await;
            let last = data.slice(1..);
            drop(data);
            assert_eq!(budget.in_flight(), limit as u64);
            assert_eq!(input.credits.take(), 0);
            std::thread::spawn(move || drop(last)).join().unwrap();
            assert_eq!(input.credits.take(), len as u64);
            assert_eq!(budget.in_flight(), 0);
            assert_eq!(connection.queued_bytes(), 0);
        }
    }
}
