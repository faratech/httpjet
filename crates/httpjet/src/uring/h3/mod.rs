//! HTTP/3 over **pure io_uring**: a monoio io_uring UDP loop driving quinn's
//! sans-IO state machine (`quinn-proto`). Each serving core owns its UDP socket;
//! monoio supplies io_uring readiness while quinn-udp supplies batched receives,
//! GSO transmits and ECN metadata. The packet engine owns datagram dispatch and
//! reuses quinn-proto's QUIC, TLS 1.3 and loss recovery.
//!
//! The real-pipeline listener is the sole production H3 transport used by `serve`;
//! it shares the same request pipeline as H1/H2.

mod request_engine;
mod scheduling;
use request_engine::H3RequestEngine;
pub(crate) use request_engine::{H3EngineMode, configure_engine_mode, engine_counts};
pub(crate) use scheduling::counts as scheduling_counts;
use scheduling::{InlineBudget, dispatch_work};

use rustc_hash::FxHashMap;
#[cfg(test)]
use rustc_hash::FxHashSet;
use std::collections::BTreeSet;
#[cfg(test)]
use std::collections::HashMap;

const CONN_SLAB_CAP: usize = 65_536;

// Quinn may keep a high handle alive long after a burst. Grow only its
// small block and release empty blocks without moving unrelated connections.
const CONN_BLOCK: usize = 32;

struct ConnBlock<V> {
    slots: Vec<Option<(ConnectionHandle, V)>>,
    used: usize,
}

struct ConnMap<V> {
    blocks: Vec<ConnBlock<V>>,
    overflow: Option<Box<FxHashMap<ConnectionHandle, V>>>,
}

impl<V> Default for ConnMap<V> {
    fn default() -> Self {
        Self {
            blocks: Vec::new(),
            overflow: None,
        }
    }
}

impl<V> ConnMap<V> {
    #[inline]
    fn get(&self, key: &ConnectionHandle) -> Option<&V> {
        if key.0 < CONN_SLAB_CAP {
            let block = self.blocks.get(key.0 / CONN_BLOCK)?;
            block
                .slots
                .get(key.0 % CONN_BLOCK)?
                .as_ref()
                .map(|(_, v)| v)
        } else {
            self.overflow.as_ref()?.get(key)
        }
    }

    #[inline]
    fn get_mut(&mut self, key: &ConnectionHandle) -> Option<&mut V> {
        if key.0 < CONN_SLAB_CAP {
            let block = self.blocks.get_mut(key.0 / CONN_BLOCK)?;
            block
                .slots
                .get_mut(key.0 % CONN_BLOCK)?
                .as_mut()
                .map(|(_, v)| v)
        } else {
            self.overflow.as_mut()?.get_mut(key)
        }
    }

    #[inline]
    fn contains_key(&self, key: &ConnectionHandle) -> bool {
        self.get(key).is_some()
    }

    #[inline]
    fn insert(&mut self, key: ConnectionHandle, value: V) -> Option<V> {
        if key.0 < CONN_SLAB_CAP {
            let (index, slot) = (key.0 / CONN_BLOCK, key.0 % CONN_BLOCK);
            if index >= self.blocks.len() {
                self.blocks.resize_with(index + 1, || ConnBlock {
                    slots: Vec::new(),
                    used: 0,
                });
            }
            let block = self.blocks.get_mut(index)?;
            if slot >= block.slots.len() {
                let want = (slot + 1).next_power_of_two();
                block.slots.resize_with(want, || None);
            }
            let prev = block.slots.get_mut(slot)?.replace((key, value));
            if prev.is_none() {
                block.used += 1;
            }
            prev.map(|(_, v)| v)
        } else {
            self.overflow
                .get_or_insert_with(Default::default)
                .insert(key, value)
        }
    }

    #[inline]
    fn remove(&mut self, key: &ConnectionHandle) -> Option<V> {
        if key.0 < CONN_SLAB_CAP {
            let index = key.0 / CONN_BLOCK;
            let block = self.blocks.get_mut(index)?;
            let (_, value) = block.slots.get_mut(key.0 % CONN_BLOCK)?.take()?;
            block.used -= 1;
            if block.used == 0 {
                // Keep a small block for churn. Timer entries are tiny and
                // are routinely removed and reinserted on the same turn.
                if std::mem::size_of::<V>() > 128 && (index != 0 || block.slots.len() > 4) {
                    block.slots = Vec::new();
                } else {
                    block.slots.clear();
                }
            }
            Some(value)
        } else {
            let map = self.overflow.as_mut()?;
            let value = map.remove(key)?;
            if map.is_empty() {
                self.overflow = None;
            }
            Some(value)
        }
    }

    #[inline]
    fn keys(&self) -> impl Iterator<Item = &ConnectionHandle> + '_ {
        self.blocks
            .iter()
            .flat_map(|b| b.slots.iter().flatten().map(|(k, _)| k))
            .chain(self.overflow.iter().flat_map(|m| m.keys()))
    }

    #[inline]
    fn values(&self) -> impl Iterator<Item = &V> + '_ {
        self.blocks
            .iter()
            .flat_map(|b| b.slots.iter().flatten().map(|(_, v)| v))
            .chain(self.overflow.iter().flat_map(|m| m.values()))
    }
}

impl<V> FromIterator<(ConnectionHandle, V)> for ConnMap<V> {
    fn from_iter<T: IntoIterator<Item = (ConnectionHandle, V)>>(iter: T) -> Self {
        let mut map = Self::default();
        for (k, v) in iter {
            map.insert(k, v);
        }
        map
    }
}

impl<V> IntoIterator for ConnBlock<V> {
    type Item = Option<(ConnectionHandle, V)>;
    type IntoIter = std::vec::IntoIter<Self::Item>;
    fn into_iter(self) -> Self::IntoIter {
        self.slots.into_iter()
    }
}

impl<V> IntoIterator for ConnMap<V> {
    type Item = (ConnectionHandle, V);
    type IntoIter = std::iter::Chain<
        std::iter::Flatten<std::iter::Flatten<std::vec::IntoIter<ConnBlock<V>>>>,
        std::iter::FlatMap<
            std::option::IntoIter<Box<FxHashMap<ConnectionHandle, V>>>,
            std::collections::hash_map::IntoIter<ConnectionHandle, V>,
            fn(
                Box<FxHashMap<ConnectionHandle, V>>,
            ) -> std::collections::hash_map::IntoIter<ConnectionHandle, V>,
        >,
    >;

    fn into_iter(self) -> Self::IntoIter {
        fn into_map_iter<V>(
            b: Box<FxHashMap<ConnectionHandle, V>>,
        ) -> std::collections::hash_map::IntoIter<ConnectionHandle, V> {
            (*b).into_iter()
        }
        let to_iter: fn(
            Box<FxHashMap<ConnectionHandle, V>>,
        ) -> std::collections::hash_map::IntoIter<ConnectionHandle, V> = into_map_iter;
        self.blocks
            .into_iter()
            .flatten()
            .flatten()
            .chain(self.overflow.into_iter().flat_map(to_iter))
    }
}

impl<V> Extend<(ConnectionHandle, V)> for ConnMap<V> {
    fn extend<T: IntoIterator<Item = (ConnectionHandle, V)>>(&mut self, iter: T) {
        for (k, v) in iter {
            self.insert(k, v);
        }
    }
}

#[cfg(test)]
struct ConnMapEntry<'a, V> {
    map: &'a mut ConnMap<V>,
    key: ConnectionHandle,
}

#[cfg(test)]
impl<'a, V: Default> ConnMapEntry<'a, V> {
    fn or_default(self) -> &'a mut V {
        if !self.map.contains_key(&self.key) {
            self.map.insert(self.key, V::default());
        }
        self.map.get_mut(&self.key).expect("just inserted")
    }
}

#[cfg(test)]
impl<V> ConnMap<V> {
    fn clear(&mut self) {
        *self = Self::default();
    }

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    // Only tests count the entries. Timer rescheduling needs just the
    // per-block occupancy used to release and reuse empty blocks.
    fn len(&self) -> usize {
        self.blocks.iter().map(|b| b.used).sum::<usize>()
            + self.overflow.as_ref().map_or(0, |map| map.len())
    }

    fn entry(&mut self, key: ConnectionHandle) -> ConnMapEntry<'_, V> {
        ConnMapEntry { map: self, key }
    }
}

#[cfg(test)]
impl<V> std::ops::Index<&ConnectionHandle> for ConnMap<V> {
    type Output = V;
    fn index(&self, key: &ConnectionHandle) -> &Self::Output {
        self.get(key).expect("ConnectionHandle not in ConnMap")
    }
}

#[cfg(test)]
impl<V> std::ops::IndexMut<&ConnectionHandle> for ConnMap<V> {
    fn index_mut(&mut self, key: &ConnectionHandle) -> &mut Self::Output {
        self.get_mut(key).expect("ConnectionHandle not in ConnMap")
    }
}

const RUNQ_ABSENT: u8 = 0;
const RUNQ_TOMBSTONE: u8 = 1;
const RUNQ_LIVE: u8 = 2;

/// Deduplicated strict-FIFO round-robin run-queue for `ConnectionHandle`.
/// Uses a 3-state slab (`Absent`/`Tombstone`/`Live`) + `live_len` for O(1)
/// `len()`/`is_empty()` and strictly bounded deque length under `remove()`/`insert()`.
#[derive(Default, Debug)]
struct ConnRunQueue {
    queue: std::collections::VecDeque<ConnectionHandle>,
    state: Vec<u8>,
    // None in the map is absent, false is queued but removed, true is
    // live. Match the slab so revival reuses its original FIFO entry.
    overflow: Option<Box<FxHashMap<ConnectionHandle, bool>>>,
    live_len: usize,
}

impl ConnRunQueue {
    #[inline]
    fn insert(&mut self, hd: ConnectionHandle) -> bool {
        if hd.0 < CONN_SLAB_CAP {
            if hd.0 >= self.state.len() {
                self.state.resize(hd.0 + 1, RUNQ_ABSENT);
            }
            let Some(slot) = self.state.get_mut(hd.0) else {
                return false;
            };
            match *slot {
                RUNQ_LIVE => false,
                RUNQ_TOMBSTONE => {
                    // Already present in `self.queue`; revive in place without pushing a duplicate.
                    *slot = RUNQ_LIVE;
                    self.live_len += 1;
                    true
                }
                _ => {
                    *slot = RUNQ_LIVE;
                    self.live_len += 1;
                    self.queue.push_back(hd);
                    true
                }
            }
        } else {
            let map = self
                .overflow
                .get_or_insert_with(|| Box::new(FxHashMap::default()));
            match map.insert(hd, true) {
                Some(true) => return false,
                Some(false) => {}
                None => self.queue.push_back(hd),
            }
            self.live_len += 1;
            true
        }
    }

    #[inline]
    fn pop_front(&mut self) -> Option<ConnectionHandle> {
        while let Some(hd) = self.queue.pop_front() {
            if hd.0 < CONN_SLAB_CAP {
                if let Some(slot) = self.state.get_mut(hd.0) {
                    let prev = *slot;
                    *slot = RUNQ_ABSENT;
                    if prev == RUNQ_LIVE {
                        self.live_len -= 1;
                        return Some(hd);
                    }
                }
            } else if let Some(map) = self.overflow.as_mut()
                && map.remove(&hd) == Some(true)
            {
                self.live_len -= 1;
                return Some(hd);
            }
        }
        None
    }

    #[inline]
    fn contains(&self, hd: &ConnectionHandle) -> bool {
        if hd.0 < CONN_SLAB_CAP {
            self.state.get(hd.0).copied() == Some(RUNQ_LIVE)
        } else {
            self.overflow.as_ref().and_then(|m| m.get(hd)) == Some(&true)
        }
    }

    #[inline]
    fn remove(&mut self, hd: &ConnectionHandle) -> bool {
        if hd.0 < CONN_SLAB_CAP {
            if let Some(slot) = self.state.get_mut(hd.0)
                && *slot == RUNQ_LIVE
            {
                *slot = RUNQ_TOMBSTONE;
                self.live_len -= 1;
                return true;
            }
            false
        } else if let Some(live) = self.overflow.as_mut().and_then(|map| map.get_mut(hd))
            && *live
        {
            *live = false;
            self.live_len -= 1;
            true
        } else {
            false
        }
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.live_len == 0
    }

    #[inline]
    fn len(&self) -> usize {
        self.live_len
    }

    #[inline]
    fn clear(&mut self) {
        for hd in self.queue.drain(..) {
            if hd.0 < CONN_SLAB_CAP {
                if let Some(slot) = self.state.get_mut(hd.0) {
                    *slot = RUNQ_ABSENT;
                }
            } else if let Some(map) = self.overflow.as_mut() {
                map.remove(&hd);
            }
        }
        self.live_len = 0;
    }

    #[inline]
    fn iter(&self) -> impl Iterator<Item = &ConnectionHandle> + '_ {
        self.queue.iter().filter(|hd| self.contains(hd))
    }

    #[inline]
    fn extend<I: IntoIterator<Item = ConnectionHandle>>(&mut self, iter: I) {
        for hd in iter {
            self.insert(hd);
        }
    }
}

impl FromIterator<ConnectionHandle> for ConnRunQueue {
    fn from_iter<T: IntoIterator<Item = ConnectionHandle>>(iter: T) -> Self {
        let mut q = Self::default();
        q.extend(iter);
        q
    }
}

#[cfg(test)]
impl PartialEq for ConnRunQueue {
    fn eq(&self, other: &Self) -> bool {
        let a: FxHashSet<ConnectionHandle> = self.iter().copied().collect();
        let b: FxHashSet<ConnectionHandle> = other.iter().copied().collect();
        a == b
    }
}

#[cfg(test)]
impl Eq for ConnRunQueue {}

type FxConnMap<V> = ConnMap<V>;
type FxConnSet = ConnRunQueue;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
#[cfg(test)]
use std::os::fd::AsRawFd;

use bytes::{Bytes, BytesMut};
use hj_core::body_deadline::BodyProgress;
use monoio::net::udp::UdpSocket;
use quinn_proto::EndpointConfig;
use quinn_proto::{
    ConnectionHandle, DatagramEvent, Dir, Endpoint, Event, ServerConfig, StreamEvent, StreamId,
    WriteError,
};
use quinn_udp::Transmit as UdpTransmit;
#[cfg(test)]
use quinn_udp::{UdpSockRef, UdpSocketState};

mod datagram;
mod qpack_dyn;
pub(crate) use datagram::{GsoSegments, SendBatch, configure_gso_segments, configure_send_batch};
use datagram::{IoUringDatagram, SendOutcome};

use socket2::{Domain, Protocol, Socket, Type};

pub(crate) use super::h3_wire::H3RequestLimits;
use super::h3_wire::{
    ControlStreamParser, H3_CLOSED_CRITICAL_STREAM, H3_EXCESSIVE_LOAD, H3_FRAME_UNEXPECTED,
    H3_INTERNAL_ERROR, H3_MESSAGE_ERROR, H3_MISSING_SETTINGS, H3_NO_ERROR, H3_REQUEST_CANCELLED,
    H3_STREAM_CREATION_ERROR, H3ConnectionError, H3FrameCounter, IncrementalVarInt, PeerSettings,
    RequestFrameError,
};
#[cfg(test)]
use super::h3_wire::{
    H3_NO_PROGRESS_FRAMES, H3_SETTINGS_ERROR, MAX_SETTINGS_PAYLOAD, ParsedH3Request,
};

/// Max UDP datagram we read in one recv (QUIC datagrams are <= the path MTU;
/// 64 KiB covers any GRO-coalesced jumbo the kernel hands up).
const MAX_DATAGRAM: usize = 64 * 1024;
const GRO_BATCH: usize = 8;
/// Keep each readiness pass finite without falling back to one syscall at a time.
/// A full pass accepts up to 64 message slots, each of which may itself contain
/// multiple GRO-coalesced QUIC datagrams.
const MAX_RECV_DRAIN_BATCHES: usize = 8;
/// Keep a continuously-refilled completion queue from starving absolute request
/// deadlines and the shutdown drain deadline. The first awaited completion is
/// included in this total.
const MAX_COMPLETION_DRAIN_BATCH: usize = 64;
const MAX_PUMP_ROUNDS: usize = 64;
#[cfg(target_arch = "x86_64")]
const MAX_PUMP_TIME: Duration = Duration::from_micros(250);
#[cfg(not(target_arch = "x86_64"))]
const MAX_PUMP_TIME: Duration = Duration::from_micros(1000);
const MAX_PEER_UNI_STREAMS: usize = 16;
/// Advertised MAX_STREAMS for client request streams, and the admission bound the
/// accept loop enforces itself so a transport bug that over-reports peer streams
/// cannot turn into an unbounded loop or allocation.
const MAX_CONCURRENT_BIDI_STREAMS: u32 = 256;
/// Once this many connections on a core are still handshaking, an Initial from an
/// unvalidated address draws a stateless Retry. A spoofed source never returns the
/// token, so it costs one datagram and no connection state.
const H3_RETRY_THRESHOLD_PER_CORE: u64 = 64;
/// Hard per-core bound on concurrent QUIC handshakes, validated or not.
const H3_HANDSHAKING_CAP_PER_CORE: u32 = 256;
/// An amplification-limited handshake arms no quinn timer, so without this bound a
/// spoofed Initial would hold its handshake slot for the whole idle timeout.
const H3_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a handshake that failed before completing keeps counting against its
/// core's handshake slots. A connection that closes itself in its first Initial is
/// gone within one pump; if its slot were freed with it, a flood of such Initials
/// (spoofable, each costing a TLS flight) would never reach the Retry threshold.
const H3_ABORTED_HANDSHAKE_HOLD: Duration = Duration::from_secs(2);

thread_local! {
    /// Slots of handshakes that failed before completing, with their release time.
    /// Per core, and bounded by [`H3_HANDSHAKING_CAP_PER_CORE`]: every slot here was
    /// acquired under that cap.
    static ABORTED_HANDSHAKE_SLOTS: std::cell::RefCell<std::collections::VecDeque<(Instant, super::ConnectionPermit, Option<SourceHandshake>)>> =
        const { std::cell::RefCell::new(std::collections::VecDeque::new()) };
}

/// Keep `slot` counted until [`H3_ABORTED_HANDSHAKE_HOLD`] after `now`.
/// Its source's count is held with it: released at once, a validated source that
/// aborts each handshake would never reach its own cap while filling the core's.
fn hold_aborted_handshake_slot(
    slot: super::ConnectionPermit,
    source: Option<SourceHandshake>,
    now: Instant,
) {
    ABORTED_HANDSHAKE_SLOTS.with(|slots| {
        slots
            .borrow_mut()
            .push_back((now + H3_ABORTED_HANDSHAKE_HOLD, slot, source))
    });
}

/// Release the held slots whose time is up. Called before every admission decision.
fn release_aborted_handshake_slots(now: Instant) {
    ABORTED_HANDSHAKE_SLOTS.with(|slots| {
        let mut slots = slots.borrow_mut();
        while slots.front().is_some_and(|(until, ..)| *until <= now) {
            slots.pop_front();
        }
    });
}

/// Address-validated handshakes one source (an IPv4 address, an IPv6 /64) may
/// hold at once on a core. A validated peer that goes silent holds a slot for the
/// handshake timeout; without a per-source bound a few of them a second held all
/// of a core's slots. Unvalidated Initials (spoofable) are never counted here.
const H3_HANDSHAKES_PER_SOURCE: u32 = 32;

thread_local! {
    static SOURCE_HANDSHAKES: std::cell::RefCell<rustc_hash::FxHashMap<u128, u32>> =
        std::cell::RefCell::new(rustc_hash::FxHashMap::default());
}

fn handshake_source_key(ip: std::net::IpAddr) -> u128 {
    match ip.to_canonical() {
        std::net::IpAddr::V4(v4) => u128::from(u32::from(v4)) | (1u128 << 127),
        std::net::IpAddr::V6(v6) => u128::from(v6) & !((1u128 << 64) - 1),
    }
}

/// One validated handshake counted against its source until dropped.
pub(super) struct SourceHandshake(u128);

impl SourceHandshake {
    fn try_acquire(ip: std::net::IpAddr) -> Option<Self> {
        let key = handshake_source_key(ip);
        SOURCE_HANDSHAKES.with(|map| {
            let mut map = map.borrow_mut();
            let count = map.entry(key).or_insert(0);
            if *count >= H3_HANDSHAKES_PER_SOURCE {
                return None;
            }
            *count += 1;
            Some(Self(key))
        })
    }
}

impl Drop for SourceHandshake {
    fn drop(&mut self) {
        let _ = SOURCE_HANDSHAKES.try_with(|map| {
            let mut map = map.borrow_mut();
            if let Some(count) = map.get_mut(&self.0) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    map.remove(&self.0);
                }
            }
        });
    }
}

static H3_RETRIES_SENT: AtomicU64 = AtomicU64::new(0);
static H3_REFUSED_BUDGET: AtomicU64 = AtomicU64::new(0);
static H3_REFUSED_HANDSHAKES: AtomicU64 = AtomicU64::new(0);
static H3_HANDSHAKE_TIMEOUTS: AtomicU64 = AtomicU64::new(0);
static H3_SEND_STALL_RESETS: AtomicU64 = AtomicU64::new(0);

/// Process-wide HTTP/3 admission counters for the metrics endpoint.
pub(crate) struct H3AdmissionCounts {
    pub retries_sent: u64,
    pub refused_budget: u64,
    pub refused_handshakes: u64,
    pub handshake_timeouts: u64,
    pub send_stall_resets: u64,
}

pub(crate) fn admission_counts() -> H3AdmissionCounts {
    use std::sync::atomic::Ordering::Relaxed;
    H3AdmissionCounts {
        retries_sent: H3_RETRIES_SENT.load(Relaxed),
        refused_budget: H3_REFUSED_BUDGET.load(Relaxed),
        refused_handshakes: H3_REFUSED_HANDSHAKES.load(Relaxed),
        handshake_timeouts: H3_HANDSHAKE_TIMEOUTS.load(Relaxed),
        send_stall_resets: H3_SEND_STALL_RESETS.load(Relaxed),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum IncomingDecision {
    Accept,
    Retry,
    Refuse,
}

/// Admission for a new QUIC connection on one core. `handshaking` counts this
/// core's connections that have not completed the handshake.
fn incoming_decision(
    accepting: bool,
    budget_available: bool,
    address_validated: bool,
    may_retry: bool,
    handshaking: u64,
) -> IncomingDecision {
    if !accepting || !budget_available || handshaking >= u64::from(H3_HANDSHAKING_CAP_PER_CORE) {
        return IncomingDecision::Refuse;
    }
    if !address_validated && handshaking >= H3_RETRY_THRESHOLD_PER_CORE {
        return if may_retry {
            IncomingDecision::Retry
        } else {
            IncomingDecision::Refuse
        };
    }
    IncomingDecision::Accept
}

enum Admission {
    Accepted(
        ConnectionHandle,
        quinn_proto::Connection,
        super::ConnectionPermit,
        Option<SourceHandshake>,
    ),
    /// A Retry, refusal or accept-error response is staged in `scratch`.
    Transmit(quinn_proto::Transmit),
    Dropped,
}

/// Decide and apply admission for one new connection. Accepting takes only a
/// per-core handshake slot; the shared connection budget is charged at
/// `Connected`, so unvalidated Initials can never hold the budget TCP draws from.
fn admit_incoming(
    endpoint: &mut Endpoint,
    incoming: quinn_proto::Incoming,
    now: Instant,
    scratch: &mut Vec<u8>,
    accepting: bool,
    runtime: &H3RuntimeConfig,
    handshakes: &Arc<AtomicU64>,
    replacement_config: Option<Arc<ServerConfig>>,
) -> Admission {
    use std::sync::atomic::Ordering::Relaxed;
    release_aborted_handshake_slots(now);
    let decision = incoming_decision(
        accepting,
        connection_budget_available(&runtime.active_conns, runtime.max_connections()),
        incoming.remote_address_validated(),
        incoming.may_retry(),
        handshakes.load(Relaxed),
    );
    let validated = incoming.remote_address_validated();
    let mut source = None;
    let slot = (decision == IncomingDecision::Accept)
        .then(|| {
            if validated {
                source = Some(SourceHandshake::try_acquire(
                    incoming.remote_address().ip(),
                )?);
            }
            super::ConnectionPermit::try_acquire(handshakes.clone(), H3_HANDSHAKING_CAP_PER_CORE)
        })
        .flatten();
    let Some(slot) = slot else {
        if decision == IncomingDecision::Retry {
            match endpoint.retry(incoming, scratch) {
                Ok(transmit) => {
                    H3_RETRIES_SENT.fetch_add(1, Relaxed);
                    return Admission::Transmit(transmit);
                }
                Err(error) => {
                    H3_REFUSED_HANDSHAKES.fetch_add(1, Relaxed);
                    return Admission::Transmit(endpoint.refuse(error.into_incoming(), scratch));
                }
            }
        }
        if accepting {
            H3_REFUSED_HANDSHAKES.fetch_add(1, Relaxed);
        }
        return Admission::Transmit(endpoint.refuse(incoming, scratch));
    };
    match endpoint.accept(incoming, now, scratch, replacement_config) {
        Ok((handle, conn)) => {
            crate::pipeline::h3_pages::accepted();
            Admission::Accepted(handle, conn, slot, source)
        }
        Err(error) => {
            tracing::debug!(error = ?error.cause, "uring h3: accept rejected");
            error
                .response
                .map_or(Admission::Dropped, Admission::Transmit)
        }
    }
}

fn connection_budget_available(active: &AtomicU64, cap: u32) -> bool {
    cap == 0 || active.load(std::sync::atomic::Ordering::Relaxed) < u64::from(cap)
}

/// A handshaking connection's claim on the process-wide connection budget, which
/// is shared with the TCP accept loops. It is converted into a held permit only
/// when the handshake completes.
struct PendingConnectionBudget {
    active: Arc<AtomicU64>,
    cap: u32,
}

/// One coherent accept-time QUIC policy. The quinn configuration and serving
/// view must move together: a connection may use either the old or new policy
/// during publication, but must never combine one generation's TLS verifier
/// with another generation's request policy.
struct QuicServerPolicy {
    config: Arc<ServerConfig>,
    serving_view: Option<crate::serving_generation::ServingView>,
    client_auth: crate::uring::ClientAuth,
}

impl QuicServerPolicy {
    fn is_current(&self) -> bool {
        self.serving_view
            .as_ref()
            .is_none_or(|view| view.is_current_trust_epoch())
    }
}

/// Fully validated replacement for future QUIC handshakes. Preparing this is
/// fallible; publishing it is one infallible ArcSwap store.
pub(crate) struct PreparedQuicPolicy(Arc<QuicServerPolicy>);

impl PreparedQuicPolicy {
    pub(crate) fn prepare(
        serving_view: crate::serving_generation::ServingView,
        rustls: Arc<rustls::ServerConfig>,
        client_auth: crate::uring::ClientAuth,
    ) -> io::Result<Self> {
        Ok(Self(Arc::new(QuicServerPolicy {
            config: Arc::new(server_config(rustls)?),
            serving_view: Some(serving_view),
            client_auth,
        })))
    }

    fn prepare_unscoped(
        rustls: Arc<rustls::ServerConfig>,
        client_auth: crate::uring::ClientAuth,
    ) -> io::Result<Self> {
        Ok(Self(Arc::new(QuicServerPolicy {
            config: Arc::new(server_config(rustls)?),
            serving_view: None,
            client_auth,
        })))
    }

    pub(crate) fn is_prepared_for(&self, epoch: &Arc<()>) -> bool {
        self.0
            .serving_view
            .as_ref()
            .is_some_and(|view| Arc::ptr_eq(&view.trust_epoch(), epoch))
    }
}

/// Shared by the coordinator and every per-core endpoint. Workers observe the
/// replacement without restarting or rebinding UDP sockets; quinn-proto applies
/// `set_server_config` only to future connections.
#[derive(Clone)]
pub(crate) struct QuicReloadHandle(Arc<ArcSwap<QuicServerPolicy>>);

impl QuicReloadHandle {
    fn new(initial: PreparedQuicPolicy) -> Self {
        Self(Arc::new(ArcSwap::from(initial.0)))
    }

    pub(crate) fn publish(&self, next: PreparedQuicPolicy) {
        self.0.store(next.0);
    }

    fn load_full(&self) -> Arc<QuicServerPolicy> {
        self.0.load_full()
    }

    #[cfg(test)]
    pub(crate) fn test_snapshot(&self) -> (bool, Option<Arc<()>>) {
        let policy = self.load_full();
        (
            policy.client_auth.required(),
            policy
                .serving_view
                .as_ref()
                .map(crate::serving_generation::ServingView::trust_epoch),
        )
    }
}

/// (#509) Request-stream limits captured together from one configuration generation.
/// `timeout` is the budget from stream acceptance through FIN. Only the stream's own
/// progress extends it: each `BODY_MIN_PROGRESS` received restarts the window, up to
/// `body_ceiling` from acceptance (#1035).
#[derive(Clone, Copy)]
pub(crate) struct H3RequestConfig {
    limits: H3RequestLimits,
    timeout: Option<Duration>,
    body_ceiling: Duration,
}

impl H3RequestConfig {
    pub(crate) fn new(limits: H3RequestLimits, timeout: Option<Duration>) -> Self {
        Self {
            limits,
            timeout,
            body_ceiling: hj_core::body_deadline::BODY_DEADLINE_CEILING,
        }
    }

    pub(crate) fn with_body_ceiling(mut self, body_ceiling: Duration) -> Self {
        self.body_ceiling = body_ceiling;
        self
    }
}

/// The one application/configuration generation selected when a request stream
/// is accepted. A compatible reload may change the snapshot for later streams
/// on the same connection, but never for a stream already being received.
#[derive(Clone)]
struct H3RequestSnapshot {
    config: H3RequestConfig,
    generation: Option<crate::serving_generation::RequestGeneration>,
    deadline: Option<DeadlineKey<StreamId>>,
    /// Extension state for `deadline`, armed with it (#1035).
    progress: Option<BodyProgress<Instant>>,
    /// Queued in `H3State::readable_requests`.
    read_queued: bool,
}

impl H3RequestSnapshot {
    #[cfg(test)]
    fn unscoped(config: H3RequestConfig) -> Self {
        Self {
            config,
            generation: None,
            deadline: None,
            progress: None,
            read_queued: false,
        }
    }
}

/// Ordered node for one unfinished request stream. Sequence, rather than
/// StreamId, is the tie-breaker because a whole accept batch commonly shares
/// one deadline.
#[derive(Clone, Copy, Debug)]
struct DeadlineKey<T> {
    when: Instant,
    sequence: u64,
    id: T,
}

impl<T> PartialEq for DeadlineKey<T> {
    fn eq(&self, other: &Self) -> bool {
        self.when == other.when && self.sequence == other.sequence
    }
}

impl<T> Eq for DeadlineKey<T> {}

impl<T> PartialOrd for DeadlineKey<T> {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl<T> Ord for DeadlineKey<T> {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.when
            .cmp(&other.when)
            .then_with(|| self.sequence.cmp(&other.sequence))
    }
}

#[derive(Clone)]
pub(crate) struct H3RuntimeConfig {
    config: Arc<dyn Fn() -> (H3RequestConfig, u32) + Send + Sync>,
    serving_view: Option<crate::serving_generation::ServingView>,
    request_engine: Option<H3RequestEngine>,
    active_conns: Arc<AtomicU64>,
    /// (#236 residual) Server-wide buffered-body cap shared with H1/H2/LSAPI. H3 commits
    /// the whole request-stream buffer before parse, so the reservation is taken when a
    /// finished request is taken for dispatch (per-connection wire bytes are already
    /// bounded separately by `total_req_bytes`).
    body_budget: std::sync::Arc<hj_core::budget::BodyBufferBudget>,
    /// The serving core's shutdown token, handed to every accepted connection so a
    /// streamed response idle on its backend ends during the drain (#1034).
    shutdown: Option<CancellationToken>,
    policy_reload: Option<QuicReloadHandle>,
    steering: Option<datagram::Steering>,
}

impl H3RuntimeConfig {
    pub(crate) fn new<F>(
        config: F,
        active_conns: Arc<AtomicU64>,
        body_budget: std::sync::Arc<hj_core::budget::BodyBufferBudget>,
    ) -> Self
    where
        F: Fn() -> (H3RequestConfig, u32) + Send + Sync + 'static,
    {
        Self {
            config: Arc::new(config),
            serving_view: None,
            request_engine: None,
            active_conns,
            body_budget,
            shutdown: None,
            policy_reload: None,
            steering: None,
        }
    }

    fn with_shutdown(mut self, shutdown: CancellationToken) -> Self {
        self.shutdown = Some(shutdown);
        self
    }

    pub(crate) fn with_serving_view(
        mut self,
        view: crate::serving_generation::ServingView,
    ) -> Self {
        self.serving_view = Some(view);
        self
    }

    pub(crate) fn with_request_engine(mut self, listener_name: Arc<str>) -> Self {
        self.request_engine = Some(H3RequestEngine::configured(listener_name));
        self
    }

    fn request_config(&self) -> H3RequestConfig {
        (self.config)().0
    }

    #[cfg(test)]
    fn request_limits(&self) -> H3RequestLimits {
        self.request_config().limits
    }

    fn max_connections(&self) -> u32 {
        (self.config)().1
    }

    #[cfg(test)]
    fn accepted_state(&self, permit: super::ConnectionPermit, epoch: u64) -> H3State {
        H3State {
            _connection_permit: Some(permit),
            serving_view: self.serving_view.as_ref().map(|view| view.pin_connection()),
            request_engine: self.request_engine.clone(),
            epoch,
            body_budget: Some(self.body_budget.clone()),
            egress_budget: Some(H3EgressBudget::new(self.body_budget.clone())),
            ..Default::default()
        }
    }

    fn accepted_state_with_policy(
        &self,
        handshake_slot: super::ConnectionPermit,
        accepted_at: Instant,
        epoch: u64,
        policy: &QuicServerPolicy,
    ) -> H3State {
        H3State {
            pending_budget: Some(PendingConnectionBudget {
                active: self.active_conns.clone(),
                cap: self.max_connections(),
            }),
            handshake_slot: Some(handshake_slot),
            accepted_at: Some(accepted_at),
            serving_view: policy
                .serving_view
                .as_ref()
                .map(|view| view.pin_connection()),
            client_auth: policy.client_auth,
            request_engine: self.request_engine.clone(),
            epoch,
            body_budget: Some(self.body_budget.clone()),
            egress_budget: Some(H3EgressBudget::new(self.body_budget.clone())),
            shutdown: self.shutdown.clone(),
            _served: Some(super::idle_poll::Served::here()),
            ..Default::default()
        }
    }
}

/// A single H3 connection may retain one maximum-sized cacheable response plus
/// framing, but cannot pin an arbitrary multiple of those responses while its
/// peer withholds QUIC flow-control credit. The process-wide side reuses the
/// existing 512 MiB buffered-memory budget shared by all transports.
const H3_CONNECTION_EGRESS_MEM: u64 = 128 * 1024 * 1024;

#[derive(Clone)]
struct H3EgressBudget {
    global: Arc<hj_core::budget::BodyBufferBudget>,
    connection: Arc<hj_core::budget::BodyBufferBudget>,
    /// The connection's bridge-side share for response streams (`BridgeCtx::response_budget`).
    bridge: Arc<hj_core::budget::BodyBufferBudget>,
}

impl H3EgressBudget {
    fn new(global: Arc<hj_core::budget::BodyBufferBudget>) -> Self {
        Self {
            global,
            connection: Arc::new(hj_core::budget::BodyBufferBudget::new(
                H3_CONNECTION_EGRESS_MEM,
            )),
            bridge: crate::uring::bridge::connection_response_budget(),
        }
    }

    fn reserve(&self, bytes: usize) -> Option<H3EgressLease> {
        self.reserve_with_shared(bytes, 0)
    }

    /// Reserve `owned` bytes that this response alone keeps in memory plus `shared`
    /// bytes it only references (a cached body that stays alive either way). Both
    /// count against the connection, so one peer cannot retain an arbitrary amount
    /// by withholding flow-control credit. Only `owned` counts against the
    /// server-wide budget: charged for shared bodies, a few stalled connections
    /// could exhaust it for every transport without holding any memory of their own.
    fn reserve_with_shared(&self, owned: usize, shared: usize) -> Option<H3EgressLease> {
        let owned = u64::try_from(owned).ok()?;
        let total = owned.checked_add(u64::try_from(shared).ok()?)?;
        let mut connection = hj_core::budget::BodyBufferLease::new(self.connection.clone());
        if !connection.reserve(total) {
            return None;
        }
        let mut global = hj_core::budget::BodyBufferLease::new(self.global.clone());
        if !global.reserve(owned) {
            return None;
        }
        Some(H3EgressLease {
            _global: global,
            _connection: connection,
        })
    }
}

struct H3EgressLease {
    _global: hj_core::budget::BodyBufferLease,
    _connection: hj_core::budget::BodyBufferLease,
}

fn leased_h3_bytes(data: Bytes, lease: Option<H3EgressLease>) -> Bytes {
    match lease {
        Some(lease) => h3_bytes_with_lease(data, lease),
        None => data,
    }
}

fn h3_bytes_with_lease<L: Send + Sync + 'static>(data: Bytes, lease: L) -> Bytes {
    struct Owned<L> {
        data: Bytes,
        _lease: L,
    }
    impl<L> AsRef<[u8]> for Owned<L> {
        fn as_ref(&self) -> &[u8] {
            &self.data
        }
    }
    // A partial QUIC write retains a slice of the original allocation until
    // acknowledgement. Its full reservation must outlive the driver's part.
    Bytes::from_owner(Owned {
        data,
        _lease: lease,
    })
}

fn reserve_h3_egress(
    budget: Option<&H3EgressBudget>,
    bytes: usize,
) -> Result<Option<H3EgressLease>, ()> {
    match budget {
        Some(budget) => budget.reserve(bytes).map(Some).ok_or(()),
        None => Ok(None),
    }
}

/// QUIC Connection ID generator that embeds the owning H3 worker index in
/// DCID byte 0 so Linux `SO_ATTACH_REUSEPORT_CBPF` steers every 1-RTT packet
/// (including after NAT rebinding / migration) straight to its owning core.
/// Remaining 7 bytes come from a buffered 256-byte OS/AWS-LC CSPRNG slice
/// (amortizing `aws_lc_rs::rand::fill` to 1 call per 36 CIDs; RFC 9000 §5.1).
struct WorkerCidGenerator {
    worker_idx: u8,
    rand_buf: [u8; 256],
    rand_pos: usize,
}

impl WorkerCidGenerator {
    fn new(worker_idx: u8) -> Self {
        Self {
            worker_idx,
            rand_buf: [0u8; 256],
            rand_pos: 256,
        }
    }
}

impl quinn_proto::ConnectionIdGenerator for WorkerCidGenerator {
    fn generate_cid(&mut self) -> quinn_proto::ConnectionId {
        if self.rand_pos + 7 > self.rand_buf.len() {
            if aws_lc_rs::rand::fill(&mut self.rand_buf).is_err() {
                use std::hash::{BuildHasher, Hasher};
                for chunk in self.rand_buf.chunks_exact_mut(8) {
                    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
                    h.write_u8(self.worker_idx);
                    chunk.copy_from_slice(&h.finish().to_le_bytes());
                }
            }
            self.rand_pos = 0;
        }
        let mut bytes = [0u8; 8];
        bytes[0] = self.worker_idx;
        if let Some(src) = self.rand_buf.get(self.rand_pos..self.rand_pos + 7) {
            bytes[1..8].copy_from_slice(src);
        }
        self.rand_pos += 7;
        quinn_proto::ConnectionId::new(&bytes)
    }

    fn cid_len(&self) -> usize {
        8
    }

    fn cid_lifetime(&self) -> Option<std::time::Duration> {
        None
    }
}

/// Attach a 9-instruction classic BPF program (`SO_ATTACH_REUSEPORT_CBPF`) to a
/// `SO_REUSEPORT` UDP socket group so QUIC 1-RTT packets steer by `DCID[0] % workers`
/// while Long Header (Initial/Handshake) packets steer by kernel `RXHASH % workers`.
/// Best-effort: returns `false` on kernels or sandboxes that disallow it.
fn attach_quic_dcid_reuseport_cbpf(sock: &std::net::UdpSocket, workers: usize) -> bool {
    if workers <= 1
        || workers > 255
        || std::env::var_os("HJ_H3_DCID_BPF").as_deref() == Some(std::ffi::OsStr::new("0"))
    {
        return false;
    }
    use std::os::fd::AsRawFd;
    const BPF_LD: u16 = 0x00;
    const BPF_ALU: u16 = 0x04;
    const BPF_JMP: u16 = 0x05;
    const BPF_RET: u16 = 0x06;
    const BPF_W: u16 = 0x00;
    const BPF_B: u16 = 0x10;
    const BPF_ABS: u16 = 0x20;
    const BPF_LEN: u16 = 0x80;
    const BPF_AND: u16 = 0x50;
    const BPF_MOD: u16 = 0x90;
    const BPF_JEQ: u16 = 0x10;
    const BPF_JGE: u16 = 0x30;
    const BPF_K: u16 = 0x00;
    const BPF_A: u16 = 0x10;
    const SKF_AD_OFF: u32 = 0xffff_f000;
    const SKF_AD_RXHASH: u32 = 32;
    let w = workers as u32;
    // RFC 9000 §17.2/§17.3 steering:
    // - Short Header (bit 7 == 0): DCID[0] at udp_payload[1] holds the owning
    //   worker index stamped by `WorkerCidGenerator`.
    // - Long Header (bit 7 == 1): [1..5]=version, [5]=dcid_len, [6]=DCID[0].
    //   Client Initial/0-RTT carry a random DCID per connection (spreading
    //   multi-connection endpoints sharing one client UDP port across all
    //   workers), and Client Handshake echoes Server SCID whose byte 0 is the
    //   owning worker index (surviving NAT port migration). Fall back to
    //   `SKF_AD_RXHASH` only when the packet is < 7 bytes or dcid_len == 0.
    let mut prog = [
        // 0: A = udp_payload[0] (QUIC header byte)
        libc::sock_filter {
            code: BPF_LD | BPF_B | BPF_ABS,
            jt: 0,
            jf: 0,
            k: 0,
        },
        // 1: A &= 0x80 (Long Header bit)
        libc::sock_filter {
            code: BPF_ALU | BPF_AND | BPF_K,
            jt: 0,
            jf: 0,
            k: 0x80,
        },
        // 2: if A == 0 (Short Header / 1-RTT) -> [3]; else Long Header -> [6]
        libc::sock_filter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 0,
            jf: 3,
            k: 0,
        },
        // 3: A = udp_payload[1] (Short Header DCID[0] = worker_idx)
        libc::sock_filter {
            code: BPF_LD | BPF_B | BPF_ABS,
            jt: 0,
            jf: 0,
            k: 1,
        },
        // 4: A %= workers
        libc::sock_filter {
            code: BPF_ALU | BPF_MOD | BPF_K,
            jt: 0,
            jf: 0,
            k: w,
        },
        // 5: return A
        libc::sock_filter {
            code: BPF_RET | BPF_A,
            jt: 0,
            jf: 0,
            k: 0,
        },
        // 6: Long Header -> A = skb->len
        libc::sock_filter {
            code: BPF_LD | BPF_W | BPF_LEN,
            jt: 0,
            jf: 0,
            k: 0,
        },
        // 7: if A >= 7 -> [8]; else rxhash fallback -> [13]
        libc::sock_filter {
            code: BPF_JMP | BPF_JGE | BPF_K,
            jt: 0,
            jf: 5,
            k: 7,
        },
        // 8: A = udp_payload[5] (Long Header DCID length)
        libc::sock_filter {
            code: BPF_LD | BPF_B | BPF_ABS,
            jt: 0,
            jf: 0,
            k: 5,
        },
        // 9: if A == 0 -> rxhash fallback [13]; else -> [10]
        libc::sock_filter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 3,
            jf: 0,
            k: 0,
        },
        // 10: A = udp_payload[6] (Long Header DCID[0])
        libc::sock_filter {
            code: BPF_LD | BPF_B | BPF_ABS,
            jt: 0,
            jf: 0,
            k: 6,
        },
        // 11: A %= workers
        libc::sock_filter {
            code: BPF_ALU | BPF_MOD | BPF_K,
            jt: 0,
            jf: 0,
            k: w,
        },
        // 12: return A
        libc::sock_filter {
            code: BPF_RET | BPF_A,
            jt: 0,
            jf: 0,
            k: 0,
        },
        // 13: Fallback -> A = skb rxhash
        libc::sock_filter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: SKF_AD_OFF.wrapping_add(SKF_AD_RXHASH),
        },
        // 14: A %= workers
        libc::sock_filter {
            code: BPF_ALU | BPF_MOD | BPF_K,
            jt: 0,
            jf: 0,
            k: w,
        },
        // 15: return A
        libc::sock_filter {
            code: BPF_RET | BPF_A,
            jt: 0,
            jf: 0,
            k: 0,
        },
    ];
    let fprog = libc::sock_fprog {
        len: prog.len() as u16,
        filter: prog.as_mut_ptr(),
    };
    // SAFETY: `sock` owns a valid UDP fd and `fprog` points to `prog` for the syscall.
    let rc = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_ATTACH_REUSEPORT_CBPF,
            (&fprog as *const libc::sock_fprog).cast(),
            std::mem::size_of::<libc::sock_fprog>() as libc::socklen_t,
        )
    };
    rc == 0
}

/// Build a `SO_REUSEPORT` UDP socket (std) for a monoio runtime to adopt — the
/// per-core QUIC listener, mirroring the TCP reuseport model.
fn reuseport_udp(addr: SocketAddr) -> io::Result<std::net::UdpSocket> {
    let domain = if addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    if addr.is_ipv6() {
        sock.set_only_v6(true)?;
    }
    sock.set_reuse_address(true)?;
    sock.set_reuse_port(true)?;
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())?;
    Ok(sock.into())
}

/// Ephemeral self-signed H3 TLS configuration for isolated tests.
#[cfg(test)]
pub(crate) fn self_signed_config() -> io::Result<Arc<rustls::ServerConfig>> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("rcgen: {e}")))?;
    let cert_der = rustls::pki_types::CertificateDer::from(certified.cert.der().to_vec());
    let key_der = rustls::pki_types::PrivateKeyDer::try_from(certified.signing_key.serialize_der())
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("key der: {e}")))?;
    let mut cfg = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert_der], key_der)
    .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("rustls: {e}")))?;
    cfg.alpn_protocols = vec![b"h3".to_vec()];
    cfg.max_early_data_size = 0;
    Ok(Arc::new(cfg))
}

static ACK_ELICITING_THRESHOLD: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(8);
static MAX_ACK_DELAY_US: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(500);
/// Startup-configured QUIC congestion controller (`0 = cubic`, `1 = bbr`).
static H3_CC_MODE: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
/// Set when `SO_ATTACH_REUSEPORT_CBPF` DCID steering is active (or single-worker),
/// making QUIC connection migration safe across NAT rebinding.
static H3_DCID_CBPF_ACTIVE: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
/// Initial QUIC congestion window in bytes (48 * 1200 B = 57.6 KiB): keeps
/// 96-connection bursts within default 208 KiB peer OS `rmem_max` buffers
/// (~92 kernel `sk_buff`s) to avoid 25–29 ms 1-PTO tail cliffs.
const H3_INITIAL_CWND: u64 = 48 * 1200;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
pub(crate) enum H3CongestionController {
    #[default]
    Cubic,
    Bbr,
}

/// Startup only: select the QUIC congestion controller (`cubic` or `bbr`).
pub(crate) fn configure_congestion_controller(cc: H3CongestionController) {
    H3_CC_MODE.store(
        match cc {
            H3CongestionController::Cubic => 0,
            H3CongestionController::Bbr => 1,
        },
        std::sync::atomic::Ordering::Relaxed,
    );
}

/// Startup only: ask QUIC peers for the ACK_FREQUENCY extension (0 = do not).
pub(crate) fn configure_ack_frequency(threshold: u32, max_ack_delay_us: u32) {
    ACK_ELICITING_THRESHOLD.store(threshold, std::sync::atomic::Ordering::Relaxed);
    MAX_ACK_DELAY_US.store(max_ack_delay_us, std::sync::atomic::Ordering::Relaxed);
}

/// Build the quinn-proto server [`ServerConfig`] from a rustls config that already
/// advertises the `h3` ALPN (aws-lc-rs crypto, matching the process provider).
fn server_config(rustls_cfg: Arc<rustls::ServerConfig>) -> io::Result<ServerConfig> {
    let quic = quinn_proto::crypto::rustls::QuicServerConfig::try_from(rustls_cfg)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("quic crypto: {e}")))?;
    let mut cfg = ServerConfig::with_crypto(Arc::new(quic));
    // (N3) Bound the uring H3 transport like the tokio path (hj-http::quic_server_config),
    // which previously used pure defaults here: cap concurrent streams, add an IDLE DEADLINE
    // (cuts a post-handshake slowloris that otherwise pins the connection forever), and set
    // stream + connection RECEIVE WINDOWS so the peer can't buffer unbounded request data at
    // the QUIC layer. The app-level req_buf cap (below) bounds the post-read accumulation.
    let mut transport = quinn_proto::TransportConfig::default();
    transport.max_concurrent_bidi_streams(MAX_CONCURRENT_BIDI_STREAMS.into());
    transport.max_concurrent_uni_streams((MAX_PEER_UNI_STREAMS as u32).into());
    let idle = std::time::Duration::from_secs(60)
        .try_into()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("idle timeout: {e:?}")))?;
    transport.max_idle_timeout(Some(idle));
    // quinn holds out-of-order STREAM data up to these windows before httpjet reads (and
    // budgets) any of it, so they bound what a peer can park per connection.
    transport.stream_receive_window((1024u32 * 1024).into());
    transport.receive_window((8u32 * 1024 * 1024).into());
    transport.send_window(16 * 1024 * 1024);
    let mut mtu = quinn_proto::MtuDiscoveryConfig::default();
    mtu.upper_bound(1452);
    transport.mtu_discovery_config(Some(mtu));
    transport.initial_rtt(std::time::Duration::from_millis(20));
    match H3_CC_MODE.load(std::sync::atomic::Ordering::Relaxed) {
        1 => {
            let mut bbr = quinn_proto::congestion::BbrConfig::default();
            bbr.initial_window(H3_INITIAL_CWND);
            transport.congestion_controller_factory(Arc::new(bbr));
        }
        _ => {
            let mut cubic = quinn_proto::congestion::CubicConfig::default();
            cubic.initial_window(H3_INITIAL_CWND);
            transport.congestion_controller_factory(Arc::new(cubic));
        }
    }
    // No RFC 9297 support: the default advertised max_datagram_frame_size and buffered
    // up to 1.25 MB of DATAGRAM frames nothing reads for the connection's life (#1047).
    // Unadvertised, a peer DATAGRAM is a PROTOCOL_VIOLATION (RFC 9221 §3).
    transport.datagram_receive_buffer_size(None);
    let threshold = ACK_ELICITING_THRESHOLD.load(std::sync::atomic::Ordering::Relaxed);
    if threshold > 0 {
        // A capable peer sends an ACK when the packet count exceeds the
        // threshold. Its ACK timer and reordering rules can trigger one earlier.
        let mut ack = quinn_proto::AckFrequencyConfig::default();
        ack.ack_eliciting_threshold(threshold.into())
            .max_ack_delay(Some(std::time::Duration::from_micros(u64::from(
                MAX_ACK_DELAY_US.load(std::sync::atomic::Ordering::Relaxed),
            ))));
        transport.ack_frequency_config(Some(ack));
    }
    cfg.transport_config(Arc::new(transport));
    // Enable QUIC connection migration when DCID cBPF steering is active (or single-worker)
    // so migrated 1-RTT packets still land on their owning core.
    cfg.migration(H3_DCID_CBPF_ACTIVE.load(std::sync::atomic::Ordering::Relaxed));
    Ok(cfg)
}

/// Per-stream receive state for an unfinished client request bidi stream.
/// Consolidates the former 5 per-stream maps (`requests`, `request_snapshots`,
/// `req_buf`, `req_frames`, `body_leases`) into a single `FxHashMap` entry so
/// accept, receive, and dispatch each pay ONE hash probe instead of 3–5.
#[derive(Default)]
struct InflightRequest {
    snapshot: Option<H3RequestSnapshot>,
    buf: Vec<u8>,
    frames: H3FrameCounter,
    lease: Option<hj_core::budget::BodyBufferLease>,
    /// True when the single-shot accept fast path already observed stream FIN
    /// and buffered the complete request bytes before falling back to dispatch.
    fin_seen: bool,
    /// True when the single-shot accept fast path already probed
    /// `H3_RAW_MEMO_HINTS` and missed, so `drive_one_conn` skips re-probing.
    raw_memo_probed: bool,
}

/// Per-connection HTTP/3 state.
#[derive(Default)]
struct H3State {
    _connection_permit: Option<super::ConnectionPermit>,
    _served: Option<super::idle_poll::Served>,
    pending_budget: Option<PendingConnectionBudget>,
    /// Released when the handshake completes or the connection is rejected; the
    /// per-core count of these is the Retry/refuse pressure signal.
    handshake_slot: Option<super::ConnectionPermit>,
    /// This handshake's count against its source, released with `handshake_slot`.
    source_handshake: Option<SourceHandshake>,
    accepted_at: Option<Instant>,
    serving_view: Option<crate::serving_generation::ServingView>,
    request_engine: Option<H3RequestEngine>,
    connected: bool,
    control_setup: bool,
    control_stream: Option<StreamId>,
    control_stream_off: usize,
    qpack_encoder_stream: Option<StreamId>,
    qpack_encoder_stream_off: usize,
    qpack_dyn: qpack_dyn::QpackDynamicEncoder,
    qpack_decoder_stream: Option<StreamId>,
    qpack_decoder_stream_off: usize,
    goaway_sent: bool,
    goaway_buf: Vec<u8>,
    goaway_off: usize,
    draining: bool,
    next_request_stream_index: u64,
    /// Keep batching through brief gaps between multiplexed requests.
    coalesce_requests: u8,
    client_leaf: Option<rustls::pki_types::CertificateDer<'static>>,
    /// The connection's TLS parameters, built once at `Connected` (as the TCP paths do) and
    /// shared by every request.
    tls: Option<hj_core::TlsParams>,
    /// TLS SNI from the QUIC handshake: the routing fallback, like H2's
    /// `server_name()`, never derived from `:authority`.
    server_name: Option<Arc<str>>,
    /// In-flight unfinished client request bidi streams (removed once dispatched
    /// or reclaimed) — single map holding snapshot, frame buffer, counters, and
    /// body-buffer lease so accept/receive/dispatch each do ONE hash lookup.
    inflight_requests: FxHashMap<StreamId, InflightRequest>,
    /// Receive deadlines for unfinished request streams. The same key is held
    /// in `inflight_requests[id].snapshot`, so completion removes it directly in
    /// O(log N). Equal batch deadlines never trigger a scan of remaining streams.
    request_deadlines: BTreeSet<DeadlineKey<StreamId>>,
    next_request_deadline_sequence: u64,
    /// Unfinished request streams with data, FIN or a reset to read: each newly
    /// accepted stream and each `StreamEvent::Readable`, at most once per stream
    /// (`H3RequestSnapshot::read_queued`). A drive reads only these.
    readable_requests: Vec<StreamId>,
    /// (security #263) Server-wide buffered-body budget shared with H1/H2/LSAPI,
    /// installed by the connection driver. Accumulated request bytes reserve
    /// against it so pre-dispatch buffering stays server-bounded.
    body_budget: Option<std::sync::Arc<hj_core::budget::BodyBufferBudget>>,
    /// Byte-weighted response retention guard. A lease follows every encoded
    /// response part until quinn accepts it or the stream/connection is reset.
    egress_budget: Option<H3EgressBudget>,
    /// Every accepted peer unidirectional stream remains here until FIN/reset. HTTP/3
    /// control and QPACK streams are critical and must be continuously drained; accepting
    /// and reading them once loses split stream-type/SETTINGS delivery and hides closure.
    peer_uni: rustc_hash::FxHashMap<StreamId, PeerUniStream>,
    peer_control: Option<StreamId>,
    peer_qpack_encoder: Option<StreamId>,
    peer_qpack_decoder: Option<StreamId>,
    peer_settings: Option<PeerSettings>,
    peer_max_field_section_size: std::rc::Rc<std::cell::Cell<Option<u64>>>,
    /// Total raw request bytes retained across all unfinished streams on this connection.
    total_req_bytes: std::rc::Rc<std::cell::Cell<usize>>,
    /// Set once a required-client-certificate decision closes the connection.
    rejected: bool,
    /// The connection was lost before its handshake completed. quinn can keep such a
    /// connection in its draining state until the idle timeout (a CONNECTION_CLOSE in
    /// the first Initial arms no close timer), so the reap removes it itself.
    discard: bool,
    /// The endpoint has received this connection's `Drained` event and must get no
    /// further event for its handle.
    endpoint_drained: bool,
    /// Accept-time mTLS policy. Established connections retain the decision
    /// from the QUIC configuration that authenticated their handshake.
    client_auth: crate::uring::ClientAuth,
    /// Encoded response bytes not yet fully written to the send stream, with the
    /// byte offset already accepted. QUIC stream flow control bounds how much
    /// `SendStream::write` accepts at once, so a large response (> the peer's stream
    /// window, e.g. a multi-MB file) is written incrementally: the remainder is pumped
    /// as the peer grants more window (`StreamEvent::Writable`). Without this, a large
    /// response is silently truncated to the first window.
    pending: rustc_hash::FxHashMap<StreamId, PendingSend>,
    /// Response FINs accepted by QUIC but not yet fully acknowledged. An empty
    /// application queue does not mean QUIC sent every byte: congestion/pacing
    /// can leave a whole buffered response queued inside the transport. Only
    /// client-initiated bidi streams belong here, never permanent H3 control or
    /// QPACK streams. The peer's MAX_STREAMS bound also bounds these live sends.
    /// Responses whose FIN quinn accepted, by when: quinn still holds their data
    /// until the peer acknowledges it ([`StreamEvent::Finished`]).
    response_fins: rustc_hash::FxHashMap<StreamId, ResponseFin>,
    /// Earliest quantized `ResponseFin::at` currently in `response_fins`, cached so
    /// `reclaim_stalled_sends` and `next_send_stall_deadline` stay O(1) per drive.
    /// `min_fin_dirty` defers O(N) recomputation after removing the oldest FIN until
    /// `next_send_stall_deadline` or `reclaim_stalled_sends` actually inspects it.
    min_fin_at: Option<Instant>,
    min_fin_dirty: bool,
    /// Live `header_read_timeout`, refreshed per drive: how long a response may wait
    /// on the peer's flow-control credit without [`SEND_STALL_MIN_PROGRESS`] progress.
    send_stall_timeout: Option<Duration>,
    /// Cancellation handles for requests already dispatched through the bridge. A peer
    /// STOP_SENDING must drop the monoio request task so the bridge drops its response
    /// receiver, cancels the tokio pipeline future, and releases the global slot.
    request_cancellations: RequestCancellations,
    /// Concurrent handlers for this connection, including handlers
    /// admitted while a previous request was waiting for PHP.
    active_handlers: Option<std::rc::Rc<std::cell::Cell<usize>>>,
    cancel_budget: CancelBudget,
    /// Per-connection generation, assigned from a per-core counter at accept. quinn-proto
    /// reuses `ConnectionHandle` indices after a connection drains, so a response from a
    /// spawned task that finished AFTER its connection closed (and the handle was reused by
    /// a NEW connection) must be dropped — guarded by comparing this epoch (see
    /// [`Completion`] / `write_completion`).
    epoch: u64,
    /// The serving core's shutdown token (see [`H3RuntimeConfig`]).
    shutdown: Option<CancellationToken>,
    /// Immutable remote address captured at accept/handshake time. All identity,
    /// mTLS exemption, ACL, trusted-proxy, throttle, and access-log decisions
    /// derive from this address rather than an unvalidated migrated source IP.
    handshake_peer: Option<SocketAddr>,
    /// Last peer IP checked against peer deny rules; updated on QUIC migration
    /// so a migrated IP is checked once against ACL deny rules.
    last_checked_peer_ip: Option<std::net::IpAddr>,
}

impl H3State {
    fn request_snapshot(&self, fallback: H3RequestConfig) -> H3RequestSnapshot {
        let generation = self
            .serving_view
            .as_ref()
            .map(|view| crate::serving_generation::RequestGeneration(view.load_full()));
        let config = generation
            .as_ref()
            .map(|generation| {
                H3RequestConfig::new(
                    H3RequestLimits::new(
                        generation.0.serve_config.max_req_header_size,
                        generation.0.serve_config.max_req_body_size,
                    ),
                    generation.0.serve_config.header_read_timeout,
                )
                .with_body_ceiling(generation.0.serve_config.request_body_ceiling)
            })
            .unwrap_or(fallback);
        H3RequestSnapshot {
            config,
            generation,
            deadline: None,
            progress: None,
            read_queued: false,
        }
    }

    fn track_request_stream(
        &mut self,
        id: StreamId,
        accepted_at: Instant,
        mut snapshot: H3RequestSnapshot,
    ) {
        // accept(Dir::Bi) yields each stream once. Keeping the insertion guard
        // makes a re-accept unable to restart the deadline even if that assumption
        // ever changes in quinn-proto.
        if let std::collections::hash_map::Entry::Vacant(slot) = self.inflight_requests.entry(id) {
            if let Some(timeout) = snapshot.config.timeout {
                let deadline = accepted_at + timeout;
                let key = DeadlineKey {
                    when: deadline,
                    sequence: self.next_request_deadline_sequence,
                    id,
                };
                snapshot.deadline = Some(key);
                snapshot.progress = Some(BodyProgress::new(
                    accepted_at,
                    snapshot.config.body_ceiling,
                    0,
                ));
                self.request_deadlines.insert(key);
                self.next_request_deadline_sequence =
                    self.next_request_deadline_sequence.wrapping_add(1);
            }
            // Its first bytes arrived with the frame that opened it, which quinn
            // reports as `Opened`, never as `Readable`.
            snapshot.read_queued = true;
            self.readable_requests.push(id);
            slot.insert(InflightRequest {
                snapshot: Some(snapshot),
                ..InflightRequest::default()
            });
        }
    }

    /// Queue request stream `id` for the next receive pass after a
    /// `StreamEvent::Readable`; false if it is not an unfinished request stream.
    fn queue_readable_request(&mut self, id: StreamId) -> bool {
        let Some(req) = self.inflight_requests.get_mut(&id) else {
            return false;
        };
        match req.snapshot.as_mut() {
            Some(snapshot) => {
                if !std::mem::replace(&mut snapshot.read_queued, true) {
                    self.readable_requests.push(id);
                }
                true
            }
            None => {
                // A tracked stream without a snapshot is reclaimed by the receive pass.
                self.readable_requests.push(id);
                true
            }
        }
    }

    fn next_request_deadline(&self) -> Option<Instant> {
        self.request_deadlines.first().map(|key| key.when)
    }

    /// (#1035) The request stream `id` has `buffered` bytes: once that is
    /// `BODY_MIN_PROGRESS` past its last extension, move its deadline (re-keyed in the
    /// ordered set) to `now + timeout`, capped at its ceiling.
    fn extend_request_deadline(&mut self, id: StreamId, buffered: usize, now: Instant) {
        let Some(snapshot) = self
            .inflight_requests
            .get_mut(&id)
            .and_then(|req| req.snapshot.as_mut())
        else {
            return;
        };
        let (Some(timeout), Some(key), Some(progress)) = (
            snapshot.config.timeout,
            snapshot.deadline.as_mut(),
            snapshot.progress.as_mut(),
        ) else {
            return;
        };
        let mut when = key.when;
        if progress.extend(&mut when, buffered as u64, timeout, || now) {
            self.request_deadlines.remove(key);
            key.when = when;
            self.request_deadlines.insert(*key);
        }
    }

    fn handshake_deadline(&self) -> Option<Instant> {
        match self.accepted_at {
            Some(at) if !self.connected && !self.rejected => Some(at + H3_HANDSHAKE_TIMEOUT),
            _ => None,
        }
    }

    #[inline]
    fn insert_response_fin(&mut self, id: StreamId, fin: ResponseFin) {
        let at = fin.at;
        self.response_fins.insert(id, fin);
        if !self.min_fin_dirty {
            self.min_fin_at = Some(match self.min_fin_at {
                Some(cur) => cur.min(at),
                None => at,
            });
        }
    }

    #[inline]
    fn remove_response_fin(&mut self, id: StreamId) {
        if let Some(removed) = self.response_fins.remove(&id) {
            if self.response_fins.is_empty() {
                self.min_fin_at = None;
                self.min_fin_dirty = false;
            } else if !self.min_fin_dirty && self.min_fin_at == Some(removed.at) {
                self.min_fin_dirty = true;
            }
        }
    }

    #[inline]
    fn clear_response_fins(&mut self) {
        self.response_fins.clear();
        self.min_fin_at = None;
        self.min_fin_dirty = false;
    }

    #[inline]
    fn resolved_min_fin_at(&self) -> Option<Instant> {
        if self.min_fin_dirty {
            self.response_fins.values().map(|f| f.at).min()
        } else {
            self.min_fin_at
        }
    }

    fn next_send_stall_deadline(&self) -> Option<Instant> {
        let timeout = self.send_stall_timeout?;
        let fin_wait = timeout.saturating_mul(FIN_ACK_WINDOWS);
        let pending_min = self
            .pending
            .values()
            .filter_map(|p| p.stall.map(|s| s.since + timeout))
            .min();
        let fin_min = self.resolved_min_fin_at().map(|at| at + fin_wait);
        match (pending_min, fin_min) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// The earliest instant the driver must revisit this connection on its own.
    fn next_deadline(&self) -> Option<Instant> {
        [
            self.handshake_deadline(),
            self.next_request_deadline(),
            self.next_send_stall_deadline(),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    fn first_expired_request(&self, now: Instant) -> Option<StreamId> {
        self.request_deadlines
            .first()
            .filter(|key| key.when <= now)
            .map(|key| key.id)
    }
}

fn request_local_addr(bound: SocketAddr, dst_ip: Option<std::net::IpAddr>) -> SocketAddr {
    match dst_ip {
        // A dual-stack `[::]` socket reports an IPv4 destination as `::ffff:a.b.c.d`.
        Some(ip) if bound.ip().is_unspecified() => SocketAddr::new(ip.to_canonical(), bound.port()),
        _ => bound,
    }
}

fn recv_drain_should_continue(completed_batches: usize, received_messages: usize) -> bool {
    received_messages == GRO_BATCH && completed_batches < MAX_RECV_DRAIN_BATCHES
}

/// Per-core index of each connection's next deadline: its QUIC timer or an HTTP/3
/// handshake, request or send-stall deadline ([`connection_deadline`]). There is
/// exactly one node per connection, so neither packet processing nor the timer wait
/// scans every connection, and the index cannot accumulate lazy tombstones. Every
/// path that touches a connection drives it, and every drive re-syncs its node.
#[derive(Default)]
struct ConnectionDeadlineIndex {
    ordered: BTreeSet<DeadlineKey<ConnectionHandle>>,
    by_connection: FxConnMap<DeadlineKey<ConnectionHandle>>,
    next_sequence: u64,
}

impl ConnectionDeadlineIndex {
    fn sync(&mut self, handle: ConnectionHandle, deadline: Option<Instant>) {
        let Some(when) = deadline else {
            self.remove(handle);
            return;
        };
        let sequence = self.next_sequence;
        if let Some(key) = self.by_connection.get_mut(&handle) {
            if key.when == when {
                return;
            }
            self.ordered.remove(key);
            key.when = when;
            key.sequence = sequence;
            self.ordered.insert(*key);
        } else {
            let key = DeadlineKey {
                when,
                sequence,
                id: handle,
            };
            self.by_connection.insert(handle, key);
            self.ordered.insert(key);
        }
        self.next_sequence = sequence.wrapping_add(1);
    }

    fn remove(&mut self, handle: ConnectionHandle) {
        if let Some(key) = self.by_connection.remove(&handle) {
            self.ordered.remove(&key);
        }
    }

    fn next(&self) -> Option<Instant> {
        self.ordered.first().map(|key| key.when)
    }

    fn extend_due(&mut self, affected: &mut FxConnSet, now: Instant) {
        while let Some(key) = self.ordered.first().copied() {
            if key.when > now {
                break;
            }
            self.ordered.remove(&key);
            self.by_connection.remove(&key.id);
            affected.insert(key.id);
        }
    }
}

/// When the driver must next revisit `hd` on its own: the earlier of its QUIC timer
/// (which only quinn calls on the connection can move) and its HTTP/3 deadlines.
fn connection_deadline(
    conns: &mut FxConnMap<quinn_proto::Connection>,
    h3: &FxConnMap<H3State>,
    hd: ConnectionHandle,
) -> Option<Instant> {
    let quic = conns
        .get_mut(&hd)
        .and_then(quinn_proto::Connection::poll_timeout);
    let h3 = h3.get(&hd).and_then(H3State::next_deadline);
    match (quic, h3) {
        (Some(quic), Some(h3)) => Some(quic.min(h3)),
        (quic, h3) => quic.or(h3),
    }
}

/// A slot always identifies a dispatched request until the driver
/// takes its completion. An inline response needs no task to cancel.
#[derive(Default)]
struct RequestCancellations(rustc_hash::FxHashMap<StreamId, Option<CancellationToken>>);

impl std::ops::Deref for RequestCancellations {
    type Target = rustc_hash::FxHashMap<StreamId, Option<CancellationToken>>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for RequestCancellations {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Drop for RequestCancellations {
    fn drop(&mut self) {
        for token in self.values().flatten() {
            token.cancel();
        }
    }
}

/// A response (or response fragment) handed back from a spawned per-request task to the
/// connection-owning driver loop (the concurrent H3 path). The driver writes onto the owning
/// connection's send stream — but only if the connection still exists AND its `epoch` still
/// matches (else the handle was reused by a different connection → drop it).
struct Completion {
    conn: ConnectionHandle,
    stream: StreamId,
    epoch: u64,
    kind: CompletionKind,
}

enum H3DynHeaders {
    Shared(Arc<http::HeaderMap>),
    Owned(http::HeaderMap),
}

impl H3DynHeaders {
    fn as_ref(&self) -> &http::HeaderMap {
        match self {
            H3DynHeaders::Shared(s) => s.as_ref(),
            H3DynHeaders::Owned(h) => h,
        }
    }
}

/// What a [`Completion`] carries. A small/HIT/buffered response is one `Full`; a large
/// (bridge-streamed) response is a `Head` (HEADERS frame) then a sequence of `Chunk`s, so
/// the body flows out as the backend produces it instead of being buffered whole.
enum CompletionKind {
    /// Whole encoded response (HEADERS [+ DATA]) — finish the stream once drained.
    Full(
        Bytes,
        Option<hj_core::ResponseCompletion>,
        Option<H3EgressLease>,
    ),
    /// Buffered body retains its original shared allocation. The driver queues
    /// HEADERS and an inline DATA prefix without copying the payload into wire storage.
    Buffered {
        head: Bytes,
        body: Bytes,
        completion: Option<hj_core::ResponseCompletion>,
        lease: Option<H3EgressLease>,
    },
    /// Buffered body with deferred QPACK header encoding on the monoio H3 core so
    /// `st.qpack_dyn` compresses responses with `>= MIN_DYNAMIC_HEADERS` headers
    /// across PHP, private cache, cold static, and redirect paths.
    DynamicBuffered {
        status: http::StatusCode,
        headers: H3DynHeaders,
        body: Bytes,
        egress_budget: Option<H3EgressBudget>,
        completion: Option<hj_core::ResponseCompletion>,
    },
    /// HEADERS frame only; DATA `Chunk`s follow. The stream stays open until `Chunk{fin}`.
    Head(
        Vec<u8>,
        Option<hj_core::ResponseCompletion>,
        Option<H3EgressLease>,
    ),
    /// One DATA payload; the driver emits its frame header without copying the payload.
    /// `fin` marks the last chunk (then finish the stream).
    Chunk {
        data: Bytes,
        fin: bool,
        ack: Option<LocalChunkAckTx>,
        lease: Option<H3EgressLease>,
    },
    /// An encoded trailing HEADERS section, emitted without DATA framing.
    Trailers {
        data: Bytes,
        ack: LocalChunkAckTx,
        lease: Option<H3EgressLease>,
    },
    /// Reset the send stream with this RFC 9114 code: a mid-stream upstream abort, or a
    /// body left idle on its backend through the shutdown grace (#1034).
    Abort(u32),
}

/// Intra-core chunk acknowledgement replacing per-chunk `flume::bounded(1)`.
struct LocalChunkAck {
    state: std::cell::Cell<u8>,
    waker: std::cell::Cell<Option<std::task::Waker>>,
}

impl LocalChunkAck {
    fn new() -> std::rc::Rc<Self> {
        std::rc::Rc::new(Self {
            state: std::cell::Cell::new(0),
            waker: std::cell::Cell::new(None),
        })
    }

    #[inline]
    fn reset(&self) {
        self.state.set(0);
        self.waker.set(None);
    }

    #[inline]
    fn tx(self: &std::rc::Rc<Self>) -> LocalChunkAckTx {
        self.reset();
        LocalChunkAckTx(self.clone())
    }

    async fn wait(&self) -> Result<(), ()> {
        std::future::poll_fn(|cx| match self.state.get() {
            1 => std::task::Poll::Ready(Ok(())),
            2 => std::task::Poll::Ready(Err(())),
            _ => {
                self.waker.set(Some(cx.waker().clone()));
                std::task::Poll::Pending
            }
        })
        .await
    }
}

struct LocalChunkAckTx(std::rc::Rc<LocalChunkAck>);

impl LocalChunkAckTx {
    #[inline]
    fn acknowledge(self) {
        self.0.state.set(1);
        if let Some(w) = self.0.waker.take() {
            w.wake();
        }
    }
}

impl Drop for LocalChunkAckTx {
    fn drop(&mut self) {
        if self.0.state.get() == 0 {
            self.0.state.set(2);
            if let Some(w) = self.0.waker.take() {
                w.wake();
            }
        }
    }
}

/// A response buffered in the driver awaiting the QUIC flow-control window. Parts advance
/// shared Bytes handles, so partial writes never copy or memmove a body.
/// Streamed DATA keeps the bridge's original `Bytes` and an inline frame header, avoiding both
/// copies formerly made while framing and appending each chunk.
struct PendingSend {
    completion: Option<hj_core::ResponseCompletion>,
    parts: std::collections::VecDeque<PendingPart>,
    fin: bool,
    /// True once at least one byte of this response (i.e. its HEADERS frame) has
    /// entered `quinn_proto::SendStream`. If cancelled/reclaimed while still `false`,
    /// any QPACK dynamic `stream_rics` reservation for this stream can be rolled back.
    headers_on_wire: bool,
    /// Runs while queued bytes wait on the peer's flow-control credit (#599 on h2).
    stall: Option<SendStall>,
}

/// Bytes a response must deliver per send-stall window while it waits on credit, so
/// a peer granting a byte at a time cannot restart the deadline forever (as on h2).
const SEND_STALL_MIN_PROGRESS: u64 = 16 * 1024;

#[derive(Clone, Copy, Debug)]
struct SendStall {
    since: Instant,
    progressed: u64,
}

/// Advance a response's send-stall clock after a pump that accepted `sent` bytes. The
/// clock runs only while bytes remain `waiting` (a slow backend leaves none queued).
fn advance_send_stall(
    stall: Option<SendStall>,
    sent: u64,
    waiting: bool,
    now: Instant,
) -> Option<SendStall> {
    if !waiting {
        return None;
    }
    match stall {
        Some(s) if s.progressed.saturating_add(sent) < SEND_STALL_MIN_PROGRESS => Some(SendStall {
            since: s.since,
            progressed: s.progressed + sent,
        }),
        _ => Some(SendStall {
            since: now,
            progressed: 0,
        }),
    }
}
impl PendingSend {
    #[cfg(test)]
    fn buffered(
        head: Vec<u8>,
        body: Bytes,
        completion: Option<hj_core::ResponseCompletion>,
        lease: Option<H3EgressLease>,
    ) -> Self {
        let mut parts = std::collections::VecDeque::with_capacity(2);
        if body.is_empty() {
            parts.push_back(PendingPart::contiguous(head, lease));
        } else {
            let (head, body) = match lease {
                Some(lease) => {
                    let lease = Arc::new(lease);
                    (
                        h3_bytes_with_lease(Bytes::from(head), lease.clone()),
                        h3_bytes_with_lease(body, lease),
                    )
                }
                None => (Bytes::from(head), body),
            };
            // ACKs can retire DATA before a lost HEADERS packet. Either original
            // allocation must retain the combined reservation independently.
            parts.push_back(PendingPart::Contiguous {
                data: head,
                ack: None,
            });
            parts.push_back(PendingPart::data_frame(body, None, None));
        }
        Self {
            completion,
            parts,
            fin: true,
            headers_on_wire: false,
            stall: None,
        }
    }

    /// Report completion only after every queued byte has entered QUIC and its
    /// FIN is accepted. This is not acknowledgement by the remote application.
    fn finish_if_drained(&mut self, finish: impl FnOnce() -> bool) -> bool {
        if !self.fin || !self.parts.is_empty() {
            return false;
        }
        let accepted = finish();
        if let Some(completion) = self.completion.take() {
            completion.finish(if accepted {
                hj_core::ResponseEnd::Complete
            } else {
                hj_core::ResponseEnd::Cancelled
            });
        }
        true
    }
}

enum PendingPart {
    Contiguous {
        data: Bytes,
        ack: Option<LocalChunkAckTx>,
    },
    DataFrame {
        header: [u8; 16],
        header_len: usize,
        header_off: usize,
        data: Bytes,
        ack: Option<LocalChunkAckTx>,
    },
}

impl PendingPart {
    fn contiguous(data: impl Into<Bytes>, lease: Option<H3EgressLease>) -> Self {
        Self::Contiguous {
            data: leased_h3_bytes(data.into(), lease),
            ack: None,
        }
    }

    fn data_frame(data: Bytes, ack: Option<LocalChunkAckTx>, lease: Option<H3EgressLease>) -> Self {
        let mut header = [0u8; 16];
        let mut header_len = 0;
        write_varint_fixed(&mut header, &mut header_len, 0x00);
        write_varint_fixed(&mut header, &mut header_len, data.len() as u64);
        Self::DataFrame {
            header,
            header_len,
            header_off: 0,
            data: leased_h3_bytes(data, lease),
            ack,
        }
    }

    fn acknowledge(mut self) {
        let ack = match &mut self {
            Self::Contiguous { ack, .. } | Self::DataFrame { ack, .. } => ack.take(),
        };
        if let Some(ack) = ack {
            ack.acknowledge();
        }
    }

    /// Write until the part is complete (`Ok(true)`) or the stream reports
    /// `Err(Blocked)`. MUST NOT stop after a partial write while another
    /// `write()` call would still be accepted: quinn-proto registers the
    /// CONNECTION-flow-control waker (`Streams::connection_blocked`, the only
    /// source of a `StreamEvent::Writable` after MAX_DATA arrives) exclusively
    /// inside a `write()` call that finds the window at zero and returns
    /// `Blocked`. Returning early after a partial write that landed exactly on
    /// the connection window left the stream unregistered and the response
    /// stalled forever — any body larger than the client's initial MAX_DATA
    /// (aioquic/Chrome default 1 MiB) hung mid-transfer (found by
    /// h3_transfer_check.sh: stall at exactly 1 MiB of stream bytes).
    /// `Ok(false)` remains only as a defensive can't-spin exit for a
    /// zero-progress `Ok(0)`, which quinn-proto never produces for non-empty
    /// input.
    fn write(
        &mut self,
        stream: &mut quinn_proto::SendStream<'_>,
        sent: &mut u64,
    ) -> Result<bool, WriteError> {
        self.write_capped(stream, sent, None)
    }

    fn write_capped(
        &mut self,
        stream: &mut quinn_proto::SendStream<'_>,
        sent: &mut u64,
        cap: Option<u64>,
    ) -> Result<bool, WriteError> {
        match self {
            Self::Contiguous { data, .. } => {
                while !data.is_empty() {
                    if let Some(limit) = cap {
                        if *sent >= limit {
                            return Ok(false);
                        }
                        let avail = (limit - *sent) as usize;
                        if data.len() > avail {
                            let mut piece = data.slice(..avail);
                            let n = stream.write_chunks(std::slice::from_mut(&mut piece))?.bytes;
                            bytes::Buf::advance(data, n);
                            *sent += n as u64;
                            if n == 0 || *sent >= limit {
                                return Ok(false);
                            }
                            continue;
                        }
                    }
                    let n = stream.write_chunks(std::slice::from_mut(data))?.bytes;
                    *sent += n as u64;
                    if n == 0 {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            Self::DataFrame {
                header,
                header_len,
                header_off,
                data,
                ..
            } => {
                while *header_off < *header_len {
                    let n = stream.write(&header[*header_off..*header_len])?;
                    *header_off += n;
                    *sent += n as u64;
                    if n == 0 {
                        return Ok(false);
                    }
                }
                while !data.is_empty() {
                    if let Some(limit) = cap {
                        if *sent >= limit {
                            return Ok(false);
                        }
                        let avail = (limit - *sent) as usize;
                        if data.len() > avail {
                            let mut piece = data.slice(..avail);
                            let n = stream.write_chunks(std::slice::from_mut(&mut piece))?.bytes;
                            bytes::Buf::advance(data, n);
                            *sent += n as u64;
                            if n == 0 || *sent >= limit {
                                return Ok(false);
                            }
                            continue;
                        }
                    }
                    let n = stream.write_chunks(std::slice::from_mut(data))?.bytes;
                    *sent += n as u64;
                    if n == 0 {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
        }
    }
}

/// Peer cancellations (RESET_STREAM or STOP_SENDING) of request streams that were still
/// being received or still had dispatched work: a burst of `H3_CANCEL_BURST`, then one
/// per `H3_CANCEL_REFILL`. Completed responses never refund it, so open→cancel churn
/// cannot keep it level the way a net counter can; a browser abandoning a page's
/// in-flight requests stays far inside the burst.
const H3_CANCEL_BURST: u32 = 200;
const H3_CANCEL_REFILL: Duration = Duration::from_millis(100);

/// GCRA form of a token bucket: one instant per connection, O(1) per charge.
#[derive(Default)]
struct CancelBudget {
    /// When the charges so far are fully paid back at the refill rate.
    debt_until: Option<Instant>,
}

impl CancelBudget {
    /// Charge one cancellation at `now`; true once the burst is exhausted.
    fn charge(&mut self, now: Instant) -> bool {
        let debt_until = self.debt_until.filter(|t| *t > now).unwrap_or(now) + H3_CANCEL_REFILL;
        self.debt_until = Some(debt_until);
        debt_until - now > H3_CANCEL_REFILL * H3_CANCEL_BURST
    }
}

/// Charge one peer cancellation of an unanswered request stream. Once the budget is
/// exhausted every dispatched request is cancelled and the error to close with returned.
fn charge_request_cancel(st: &mut H3State, now: Instant) -> Option<H3ConnectionError> {
    if !st.cancel_budget.charge(now) {
        return None;
    }
    cancel_all_dispatched_requests(st);
    st.rejected = true;
    Some(H3ConnectionError::new(
        H3_EXCESSIVE_LOAD,
        b"excessive HTTP/3 request cancellation",
    ))
}

fn cancel_dispatched_request(st: &mut H3State, id: StreamId) {
    if let Some(Some(token)) = st.request_cancellations.remove(&id) {
        token.cancel();
    }
    if let Some(pending) = st.pending.remove(&id)
        && !pending.headers_on_wire
    {
        st.qpack_dyn.rollback_stream_ric(u64::from(id));
    }
    st.remove_response_fin(id);
}

fn cancel_all_dispatched_requests(st: &mut H3State) {
    for token in st.request_cancellations.drain().filter_map(|(_, t)| t) {
        token.cancel();
    }
    st.pending.clear();
    st.clear_response_fins();
}

fn reject_stopped_local_critical_stream(
    st: &mut H3State,
    id: StreamId,
) -> Option<H3ConnectionError> {
    let critical = st.control_stream == Some(id)
        || st.qpack_encoder_stream == Some(id)
        || st.qpack_decoder_stream == Some(id);
    if !critical {
        return None;
    }
    cancel_all_dispatched_requests(st);
    st.rejected = true;
    Some(H3ConnectionError::new(
        H3_CLOSED_CRITICAL_STREAM,
        b"local HTTP/3 critical stream stopped",
    ))
}

pin_project_lite::pin_project! {
    // Keep one copy of the handler, including when a busy worker spills
    // a full request directly into a task instead of recycling it.
    struct CancelableRequest<F> {
        #[pin]
        cancelled: tokio_util::sync::WaitForCancellationFutureOwned,
        #[pin]
        work: Option<F>,
    }
}

fn run_cancelable_request<F>(cancel: CancellationToken, work: F) -> CancelableRequest<F>
where
    F: std::future::Future<Output = ()>,
{
    CancelableRequest {
        cancelled: cancel.cancelled_owned(),
        work: Some(work),
    }
}

impl<F: std::future::Future<Output = ()>> std::future::Future for CancelableRequest<F> {
    type Output = ();

    fn poll(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<()> {
        let mut this = self.project();
        if let Some(work) = this.work.as_mut().as_pin_mut() {
            // Preserve the biased select. A reset already observed at
            // the start of a poll must win even if the handler is ready.
            if this.cancelled.poll(cx).is_pending() {
                std::task::ready!(work.poll(cx));
            }
            this.work.set(None);
        }
        std::task::Poll::Ready(())
    }
}

fn acknowledge_front_part(entry: &mut PendingSend) -> bool {
    let Some(part) = entry.parts.pop_front() else {
        return false;
    };
    part.acknowledge();
    true
}

/// RAII slot for the per-core in-flight-request cap: incremented before spawn, decremented
/// when the spawned task ends (covers normal completion, drop, and panic). Single-threaded
/// monoio core ⇒ `Rc<Cell>`, no atomics.
struct InflightGuard(std::rc::Rc<std::cell::Cell<usize>>);

impl H3State {
    fn enter_handler(&mut self) -> (InflightGuard, hj_h2::server::StreamLoad) {
        let active = self.active_handlers.get_or_insert_with(Default::default);
        active.set(active.get() + 1);
        // A flow-controlled send can keep the connection busy after its
        // handler has finished. Treat it as competing for this dispatch.
        let load = if self.pending.is_empty() {
            hj_h2::server::StreamLoad::tracked(active.clone())
        } else {
            hj_h2::server::StreamLoad::from(active.get() + self.pending.len())
        };
        (InflightGuard(active.clone()), load)
    }
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        self.0.set(self.0.get().saturating_sub(1));
    }
}

struct RequestChargeGuard {
    total: std::rc::Rc<std::cell::Cell<usize>>,
    bytes: usize,
}

impl Drop for RequestChargeGuard {
    fn drop(&mut self) {
        self.total.set(self.total.get().saturating_sub(self.bytes));
    }
}

/// Per-core cap on concurrently-dispatched H3 requests (bounds RAM: each in-flight request
/// pins its bytes + a PHP/pipeline request). At the cap the driver sheds with a 503 rather
/// than spawning, so a flood can't OOM the core.
const MAX_INFLIGHT_PER_CORE: usize = 1024;

/// Write a QUIC/HTTP-3 variable-length integer (RFC 9000 §16).
fn write_varint(out: &mut Vec<u8>, v: u64) {
    if v < 64 {
        out.push(v as u8);
    } else if v < 16384 {
        out.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes());
    } else if v < 1_073_741_824 {
        out.extend_from_slice(&((v as u32) | 0x8000_0000).to_be_bytes());
    } else {
        out.extend_from_slice(&(v | 0xc000_0000_0000_0000).to_be_bytes());
    }
}

fn write_varint_fixed(out: &mut [u8; 16], pos: &mut usize, v: u64) {
    if v < 64 {
        out[*pos] = v as u8;
        *pos += 1;
    } else if v < 16384 {
        let bytes = ((v as u16) | 0x4000).to_be_bytes();
        out[*pos..*pos + 2].copy_from_slice(&bytes);
        *pos += 2;
    } else if v < 1_073_741_824 {
        let bytes = ((v as u32) | 0x8000_0000).to_be_bytes();
        out[*pos..*pos + 4].copy_from_slice(&bytes);
        *pos += 4;
    } else {
        let bytes = (v | 0xc000_0000_0000_0000).to_be_bytes();
        out[*pos..*pos + 8].copy_from_slice(&bytes);
        *pos += 8;
    }
}

/// HPACK/QPACK integer with an `prefix_bits`-bit prefix (RFC 7541 §5.1).
fn qpack_int(out: &mut Vec<u8>, flags: u8, prefix_bits: u32, mut val: u64) {
    let max = (1u64 << prefix_bits) - 1;
    if val < max {
        out.push(flags | val as u8);
        return;
    }
    out.push(flags | max as u8);
    val -= max;
    while val >= 128 {
        out.push((val as u8 & 0x7f) | 0x80);
        val >>= 7;
    }
    out.push(val as u8);
}

/// Emit a QPACK string literal (H bit at `prefix_bits`, length, octets), using HPACK
/// Huffman coding when it produces fewer bytes than the raw octets.
#[inline]
fn qpack_write_str(out: &mut Vec<u8>, flags: u8, prefix_bits: u32, data: &[u8]) {
    let hlen = hj_h2::hpack::huffman::encoded_len(data);
    if hlen < data.len() {
        qpack_int(out, flags | (1u8 << prefix_bits), prefix_bits, hlen as u64);
        hj_h2::hpack::huffman::encode_sized(out, data, hlen);
    } else {
        qpack_int(out, flags, prefix_bits, data.len() as u64);
        out.extend_from_slice(data);
    }
}

/// Memoized QPACK 7-bit-prefixed string literal for `Date` (29 bytes, changes once/sec)
/// and repeated long non-secret response values (>= 128 B, e.g. preload `Link` / CSP),
/// mirroring `hj_h2::hpack`'s `DATE_LITERAL` and `LONG_LITERALS`.
fn qpack_write_value(out: &mut Vec<u8>, name: &str, value: &[u8]) {
    const LONG_MIN: usize = 128;
    const LONG_MAX: usize = 16 * 1024;
    const LONG_SLOTS: usize = 16;

    if name == "date" && value.len() == 29 {
        // Emit fixed-width non-Huffman ASCII literal (H=0, len=29) so QPACK
        // shared/coalesced templates can patch the 29-byte HTTP-date once per
        // second without invalidating `Weak<HeaderMap>` caches.
        out.push(29u8);
        out.extend_from_slice(value);
        return;
    }
    if name == "date" && !value.is_empty() && value.len() <= 64 {
        thread_local! {
            static QPACK_DATE: std::cell::RefCell<(Vec<u8>, Vec<u8>)> =
                const { std::cell::RefCell::new((Vec::new(), Vec::new())) };
        }
        let hit = QPACK_DATE.with(|cell| {
            let Ok(mut slot) = cell.try_borrow_mut() else {
                return false;
            };
            if slot.1.is_empty() || slot.0.as_slice() != value {
                slot.0.clear();
                slot.0.extend_from_slice(value);
                slot.1.clear();
                qpack_write_str(&mut slot.1, 0x00, 7, value);
            }
            out.extend_from_slice(&slot.1);
            true
        });
        if hit {
            return;
        }
    } else if value.len() >= LONG_MIN
        && value.len() <= LONG_MAX
        && !matches!(name, "set-cookie" | "authorization" | "cookie")
    {
        thread_local! {
            static QPACK_LONG: std::cell::RefCell<[(u64, Vec<u8>, Vec<u8>); LONG_SLOTS]> =
                std::cell::RefCell::new(std::array::from_fn(|_| (0, Vec::new(), Vec::new())));
        }
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for &b in value {
            h ^= b as u64;
            h = h.wrapping_mul(0x0000_0100_0000_01B3);
        }
        let idx = (h as usize) & (LONG_SLOTS - 1);
        let hit = QPACK_LONG.with(|cell| {
            let Ok(mut table) = cell.try_borrow_mut() else {
                return false;
            };
            let Some(slot) = table.get_mut(idx) else {
                return false;
            };
            if slot.0 != h || slot.1.as_slice() != value {
                slot.0 = h;
                slot.1.clear();
                slot.1.extend_from_slice(value);
                slot.2.clear();
                qpack_write_str(&mut slot.2, 0x00, 7, value);
            }
            out.extend_from_slice(&slot.2);
            true
        });
        if hit {
            return;
        }
    }
    qpack_write_str(out, 0x00, 7, value);
}

/// QPACK "Literal Field Line with Literal Name" (RFC 9204 §4.5.6), Huffman-coded when
/// shorter, not never-indexed. Always valid regardless of the peer's dynamic-table capacity.
fn qpack_literal(out: &mut Vec<u8>, name: &[u8], value: &[u8]) {
    qpack_write_str(out, 0b0010_0000, 3, name); // 001 N=0 H + 3-bit name len
    qpack_write_value(out, std::str::from_utf8(name).unwrap_or(""), value); // H + 7-bit value len
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum QpackStaticMatch {
    Exact(u8),
    NameOnly(u8),
    None,
}

/// (#287 / P36) Compile-time `match` over RFC 9204 Appendix A (`QPACK_STATIC`):
/// returns `Exact(idx)` for an exact non-empty `(name, value)` match, `NameOnly(idx)`
/// for the lowest static index carrying `name`, or `None`. Zero `OnceLock`, zero hash,
/// zero `Vec` scan; proven 100% identical to `QPACK_STATIC` by unit test.
#[inline]
fn qpack_static_lookup(name: &str, value: &[u8]) -> QpackStaticMatch {
    use QpackStaticMatch::{Exact, NameOnly, None};
    match name {
        ":authority" => NameOnly(0),
        ":path" => {
            if value == b"/" {
                Exact(1)
            } else {
                NameOnly(1)
            }
        }
        "age" => {
            if value == b"0" {
                Exact(2)
            } else {
                NameOnly(2)
            }
        }
        "content-disposition" => NameOnly(3),
        "content-length" => {
            if value == b"0" {
                Exact(4)
            } else {
                NameOnly(4)
            }
        }
        "cookie" => NameOnly(5),
        "date" => NameOnly(6),
        "etag" => NameOnly(7),
        "if-modified-since" => NameOnly(8),
        "if-none-match" => NameOnly(9),
        "last-modified" => NameOnly(10),
        "link" => NameOnly(11),
        "location" => NameOnly(12),
        "referer" => NameOnly(13),
        "set-cookie" => NameOnly(14),
        ":method" => match value {
            b"CONNECT" => Exact(15),
            b"DELETE" => Exact(16),
            b"GET" => Exact(17),
            b"HEAD" => Exact(18),
            b"OPTIONS" => Exact(19),
            b"POST" => Exact(20),
            b"PUT" => Exact(21),
            _ => NameOnly(15),
        },
        ":scheme" => match value {
            b"http" => Exact(22),
            b"https" => Exact(23),
            _ => NameOnly(22),
        },
        ":status" => match value {
            b"103" => Exact(24),
            b"200" => Exact(25),
            b"304" => Exact(26),
            b"404" => Exact(27),
            b"503" => Exact(28),
            b"100" => Exact(63),
            b"204" => Exact(64),
            b"206" => Exact(65),
            b"302" => Exact(66),
            b"400" => Exact(67),
            b"403" => Exact(68),
            b"421" => Exact(69),
            b"425" => Exact(70),
            b"500" => Exact(71),
            _ => NameOnly(24),
        },
        "accept" => match value {
            b"*/*" => Exact(29),
            b"application/dns-message" => Exact(30),
            _ => NameOnly(29),
        },
        "accept-encoding" => {
            if value == b"gzip, deflate, br" {
                Exact(31)
            } else {
                NameOnly(31)
            }
        }
        "accept-ranges" => {
            if value == b"bytes" {
                Exact(32)
            } else {
                NameOnly(32)
            }
        }
        "access-control-allow-headers" => match value {
            b"cache-control" => Exact(33),
            b"content-type" => Exact(34),
            b"*" => Exact(75),
            _ => NameOnly(33),
        },
        "access-control-allow-origin" => {
            if value == b"*" {
                Exact(35)
            } else {
                NameOnly(35)
            }
        }
        "cache-control" => match value {
            b"max-age=0" => Exact(36),
            b"max-age=2592000" => Exact(37),
            b"max-age=604800" => Exact(38),
            b"no-cache" => Exact(39),
            b"no-store" => Exact(40),
            b"public, max-age=31536000" => Exact(41),
            _ => NameOnly(36),
        },
        "content-encoding" => match value {
            b"br" => Exact(42),
            b"gzip" => Exact(43),
            _ => NameOnly(42),
        },
        "content-type" => match value {
            b"application/dns-message" => Exact(44),
            b"application/javascript" => Exact(45),
            b"application/json" => Exact(46),
            b"application/x-www-form-urlencoded" => Exact(47),
            b"image/gif" => Exact(48),
            b"image/jpeg" => Exact(49),
            b"image/png" => Exact(50),
            b"text/css" => Exact(51),
            b"text/html; charset=utf-8" => Exact(52),
            b"text/plain" => Exact(53),
            b"text/plain;charset=utf-8" => Exact(54),
            _ => NameOnly(44),
        },
        "range" => {
            if value == b"bytes=0-" {
                Exact(55)
            } else {
                NameOnly(55)
            }
        }
        "strict-transport-security" => match value {
            b"max-age=31536000" => Exact(56),
            b"max-age=31536000; includesubdomains" => Exact(57),
            b"max-age=31536000; includesubdomains; preload" => Exact(58),
            _ => NameOnly(56),
        },
        "vary" => match value {
            b"accept-encoding" => Exact(59),
            b"origin" => Exact(60),
            _ => NameOnly(59),
        },
        "x-content-type-options" => {
            if value == b"nosniff" {
                Exact(61)
            } else {
                NameOnly(61)
            }
        }
        "x-xss-protection" => {
            if value == b"1; mode=block" {
                Exact(62)
            } else {
                NameOnly(62)
            }
        }
        "accept-language" => NameOnly(72),
        "access-control-allow-credentials" => match value {
            b"FALSE" => Exact(73),
            b"TRUE" => Exact(74),
            _ => NameOnly(73),
        },
        "access-control-allow-methods" => match value {
            b"get" => Exact(76),
            b"get, post, options" => Exact(77),
            b"options" => Exact(78),
            _ => NameOnly(76),
        },
        "access-control-expose-headers" => {
            if value == b"content-length" {
                Exact(79)
            } else {
                NameOnly(79)
            }
        }
        "access-control-request-headers" => {
            if value == b"content-type" {
                Exact(80)
            } else {
                NameOnly(80)
            }
        }
        "access-control-request-method" => match value {
            b"get" => Exact(81),
            b"post" => Exact(82),
            _ => NameOnly(81),
        },
        "alt-svc" => {
            if value == b"clear" {
                Exact(83)
            } else {
                NameOnly(83)
            }
        }
        "authorization" => NameOnly(84),
        "content-security-policy" => {
            if value == b"script-src 'none'; object-src 'none'; base-uri 'none'" {
                Exact(85)
            } else {
                NameOnly(85)
            }
        }
        "early-data" => {
            if value == b"1" {
                Exact(86)
            } else {
                NameOnly(86)
            }
        }
        "expect-ct" => NameOnly(87),
        "forwarded" => NameOnly(88),
        "if-range" => NameOnly(89),
        "origin" => NameOnly(90),
        "purpose" => {
            if value == b"prefetch" {
                Exact(91)
            } else {
                NameOnly(91)
            }
        }
        "server" => NameOnly(92),
        "timing-allow-origin" => {
            if value == b"*" {
                Exact(93)
            } else {
                NameOnly(93)
            }
        }
        "upgrade-insecure-requests" => {
            if value == b"1" {
                Exact(94)
            } else {
                NameOnly(94)
            }
        }
        "user-agent" => NameOnly(95),
        "x-forwarded-for" => NameOnly(96),
        "x-frame-options" => match value {
            b"deny" => Exact(97),
            b"sameorigin" => Exact(98),
            _ => NameOnly(97),
        },
        _ => None,
    }
}

/// (#287) Emit one response field line using the static table where it helps:
/// an exact (name, value) match becomes an Indexed Field Line (RFC 9204
/// §4.5.2, 1-2 bytes); a known name becomes a Literal Field Line With Name
/// Reference (§4.5.4); anything else keeps the always-valid
/// literal-with-literal-name form. Static references only — no dynamic table,
/// no encoder state.
fn qpack_field(out: &mut Vec<u8>, name: &str, value: &[u8]) {
    match qpack_static_lookup(name, value) {
        QpackStaticMatch::Exact(idx) => {
            qpack_int(out, 0b1100_0000, 6, idx as u64); // 1 T=1 + 6-bit index
        }
        QpackStaticMatch::NameOnly(name_idx) => {
            qpack_int(out, 0b0101_0000, 4, name_idx as u64); // 01 N=0 T=1 + 4-bit name index
            qpack_write_value(out, name, value); // H + 7-bit value len
        }
        QpackStaticMatch::None => {
            qpack_literal(out, name.as_bytes(), value);
        }
    }
}

/// How a `read_stream` pass ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadEnd {
    /// No more bytes available right now, but the stream is still open (no FIN yet).
    Open,
    /// Clean end of stream — FIN received; the buffered request is complete.
    Fin,
    /// The stream is gone: peer `RESET_STREAM`, or it is otherwise closed/unreadable.
    /// Its per-connection bookkeeping MUST be reclaimed — leaving it in `requests`
    /// would strand the slot + buffered bytes until the whole connection drains, which
    /// a client can abuse (open many streams, send partial bodies, reset without FIN)
    /// to pin per-connection memory.
    Gone,
}

fn for_each_stream_chunk<E, F>(
    conn: &mut quinn_proto::Connection,
    id: StreamId,
    mut consume: F,
) -> (ReadEnd, Result<(), E>)
where
    F: FnMut(&[u8]) -> Result<(), E>,
{
    let mut end = ReadEnd::Open;
    let mut result = Ok(());
    match conn.recv_stream(id).read(true) {
        Ok(mut chunks) => {
            loop {
                match chunks.next(usize::MAX) {
                    Ok(Some(c)) => {
                        if let Err(error) = consume(&c.bytes) {
                            result = Err(error);
                            break;
                        }
                    }
                    Ok(None) => {
                        end = ReadEnd::Fin; // clean end of stream
                        break;
                    }
                    Err(quinn_proto::ReadError::Blocked) => break, // no more right now
                    Err(quinn_proto::ReadError::Reset(_)) => {
                        end = ReadEnd::Gone; // peer abandoned the stream
                        break;
                    }
                }
            }
            let _ = chunks.finalize();
        }
        // ClosedStream / IllegalOrderedRead: the stream can't be read again — reclaim it.
        Err(_) => end = ReadEnd::Gone,
    }
    (end, result)
}

/// Reclaim a request stream's per-connection bookkeeping (slot + buffered bytes),
/// returning whatever body was buffered. Used when a stream is gone (reset/closed),
/// oversize, or fully received — every removal from `requests` goes through here so a
/// stream can never be dropped from one map but left in the other.
fn reclaim_request(st: &mut H3State, id: StreamId) -> Bytes {
    let taken = take_request_for_dispatch(st, id);
    release_request_charge(st, taken.frames.charged);
    match taken.lease {
        Some(lease) => lease.into_bytes(taken.body),
        None => Bytes::from(taken.body),
    }
}

/// A request stream's receive state, removed from the connection in one step.
struct TakenRequest {
    body: Vec<u8>,
    frames: H3FrameCounter,
    lease: Option<hj_core::budget::BodyBufferLease>,
    snapshot: Option<H3RequestSnapshot>,
    raw_memo_probed: bool,
}

fn take_request_for_dispatch(st: &mut H3State, id: StreamId) -> TakenRequest {
    let Some(req) = st.inflight_requests.remove(&id) else {
        return TakenRequest {
            body: Vec::new(),
            frames: H3FrameCounter::default(),
            lease: None,
            snapshot: None,
            raw_memo_probed: false,
        };
    };
    if let Some(deadline) = req.snapshot.as_ref().and_then(|snapshot| snapshot.deadline) {
        st.request_deadlines.remove(&deadline);
    }
    TakenRequest {
        body: req.buf,
        frames: req.frames,
        lease: req.lease,
        snapshot: req.snapshot,
        raw_memo_probed: req.raw_memo_probed,
    }
}

/// Release unfinished request allocations as soon as the connection is lost.
/// Dispatched requests own separate leases and keep their remaining charge.
fn reclaim_buffered_requests(st: &mut H3State) {
    let bytes: usize = st
        .inflight_requests
        .values()
        .map(|req| req.frames.charged)
        .sum();
    st.inflight_requests.clear();
    st.readable_requests.clear();
    st.request_deadlines.clear();
    release_request_charge(st, bytes);
}

/// Reclaim every request stream whose receive deadline has elapsed.
/// The caller resets both QUIC halves for each returned id so MAX_STREAMS credit
/// is released. The empty fast path does not allocate.
fn reclaim_expired_requests(st: &mut H3State, now: Instant) -> Vec<StreamId> {
    let mut expired = Vec::new();
    while let Some(id) = st.first_expired_request(now) {
        drop(reclaim_request(st, id));
        expired.push(id);
    }
    expired
}

fn release_request_charge(st: &mut H3State, bytes: usize) {
    st.total_req_bytes
        .set(st.total_req_bytes.get().saturating_sub(bytes));
}

/// Returns the stream's received bytes, framing included.
fn append_request_bytes(
    st: &mut H3State,
    id: StreamId,
    bytes: &[u8],
    limits: H3RequestLimits,
) -> Result<usize, RequestFrameError> {
    let Some(total) = st.total_req_bytes.get().checked_add(bytes.len()) else {
        return Err(RequestFrameError::Limit);
    };
    if total > limits.max_connection_bytes {
        return Err(RequestFrameError::Limit);
    }
    let req = st.inflight_requests.entry(id).or_default();
    let decoded_before = req.frames.head_footprint;
    req.frames.consume(bytes, &mut req.buf, limits)?;
    // The head decodes at most once, at the first DATA frame header.
    let charge = bytes.len() + (req.frames.head_footprint - decoded_before);
    let Some(total) = total.checked_add(charge - bytes.len()) else {
        return Err(RequestFrameError::Limit);
    };
    if total > limits.max_connection_bytes {
        return Err(RequestFrameError::Limit);
    }
    // (security #263) Reserve against the server-wide budget before accounting, so
    // pre-dispatch accumulation is bounded by the same cap as H1/H2/LSAPI. The
    // owned reservation follows the body through dispatch and every drop path.
    if let Some(ref budget) = st.body_budget {
        let lease = req
            .lease
            .get_or_insert_with(|| hj_core::budget::BodyBufferLease::new(Arc::clone(budget)));
        if !lease.reserve(charge as u64) {
            return Err(RequestFrameError::Limit);
        }
    }
    req.frames.charged += charge;
    req.frames.wire_bytes += bytes.len();
    st.total_req_bytes.set(total);
    if req.frames.wire_bytes > limits.max_request_wire_bytes {
        Err(RequestFrameError::Limit)
    } else {
        Ok(req.frames.wire_bytes)
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum PeerUniKind {
    #[default]
    Pending,
    Control,
    QpackEncoder,
    QpackDecoder,
    Unknown,
}

#[derive(Default)]
struct PeerUniStream {
    kind: PeerUniKind,
    stream_type: IncrementalVarInt,
    control: ControlStreamParser,
}

fn register_peer_uni_type(
    state: &mut H3State,
    id: StreamId,
    stream_type: u64,
) -> Result<PeerUniKind, H3ConnectionError> {
    let (slot, kind) = match stream_type {
        0x00 => (&mut state.peer_control, PeerUniKind::Control),
        0x01 => {
            return Err(H3ConnectionError::new(
                H3_STREAM_CREATION_ERROR,
                b"client opened an HTTP/3 push stream",
            ));
        }
        0x02 => (&mut state.peer_qpack_encoder, PeerUniKind::QpackEncoder),
        0x03 => (&mut state.peer_qpack_decoder, PeerUniKind::QpackDecoder),
        _ => return Ok(PeerUniKind::Unknown),
    };
    if slot.is_some() {
        return Err(H3ConnectionError::new(
            H3_STREAM_CREATION_ERROR,
            b"duplicate HTTP/3 critical stream",
        ));
    }
    *slot = Some(id);
    Ok(kind)
}

fn consume_peer_uni(
    state: &mut H3State,
    id: StreamId,
    stream: &mut PeerUniStream,
    input: &[u8],
) -> Result<(), H3ConnectionError> {
    let mut pos = 0;
    if stream.kind == PeerUniKind::Pending {
        let Some(stream_type) = stream.stream_type.consume(input, &mut pos) else {
            return Ok(());
        };
        stream.kind = register_peer_uni_type(state, id, stream_type)?;
    }
    if stream.kind == PeerUniKind::Control {
        stream
            .control
            .note_requests(state.next_request_stream_index);
        stream.control.consume(&input[pos..])?;
        if let Some(settings) = stream.control.completed_settings.take() {
            state
                .peer_max_field_section_size
                .set(settings.max_field_section_size);
            state
                .qpack_dyn
                .configure_peer_capacity(settings.qpack_max_table_capacity.unwrap_or(0));
            state.peer_settings = Some(settings);
        }
    } else if stream.kind == PeerUniKind::QpackDecoder {
        state
            .qpack_dyn
            .consume_decoder_bytes(input.get(pos..).unwrap_or_default())
            .map_err(|code| H3ConnectionError::new(code, b"QPACK decoder stream error"))?;
    }
    Ok(())
}

fn finish_peer_uni(stream: &PeerUniStream) -> Result<(), H3ConnectionError> {
    match stream.kind {
        // RFC 9114 §6.2: a receiver MUST tolerate a unidirectional stream closed or reset
        // before its stream type arrives.
        PeerUniKind::Pending => Ok(()),
        PeerUniKind::Control if !stream.control.settings_received => Err(H3ConnectionError::new(
            H3_MISSING_SETTINGS,
            b"control stream closed before SETTINGS",
        )),
        PeerUniKind::Control | PeerUniKind::QpackEncoder | PeerUniKind::QpackDecoder => Err(
            H3ConnectionError::new(H3_CLOSED_CRITICAL_STREAM, b"HTTP/3 critical stream closed"),
        ),
        PeerUniKind::Unknown => Ok(()),
    }
}

fn service_peer_uni(
    conn: &mut quinn_proto::Connection,
    state: &mut H3State,
) -> Result<(), H3ConnectionError> {
    while let Some(id) = conn.streams().accept(Dir::Uni) {
        state.peer_uni.entry(id).or_default();
    }
    let mut ids = [None; MAX_PEER_UNI_STREAMS];
    for (slot, id) in ids.iter_mut().zip(state.peer_uni.keys().copied()) {
        *slot = Some(id);
    }
    for id in ids.into_iter().flatten() {
        let Some(mut stream) = state.peer_uni.remove(&id) else {
            continue;
        };
        let (end, consumed) = for_each_stream_chunk(conn, id, |bytes| {
            consume_peer_uni(state, id, &mut stream, bytes)
        });
        consumed?;
        match end {
            ReadEnd::Open => {
                state.peer_uni.insert(id, stream);
            }
            ReadEnd::Fin | ReadEnd::Gone => finish_peer_uni(&stream)?,
        }
    }
    Ok(())
}

async fn send_endpoint_datagram(
    udp: &IoUringDatagram,
    payload: &[u8],
    destination: SocketAddr,
    src_ip: Option<std::net::IpAddr>,
) {
    // Reply from the address the client's Initial was sent to: on a wildcard bind a
    // plain send_to lets the kernel pick another local address, and a connected
    // client socket drops the Retry/refusal (#894).
    let transmit = UdpTransmit {
        destination,
        ecn: None,
        contents: payload,
        segment_size: None,
        src_ip,
    };
    let _ = udp.send(&transmit).await;
}

const LOCAL_CONTROL_PREFIX: &[u8] = &[0x00, 0x04, 0x00];
const LOCAL_QPACK_ENCODER_PREFIX: &[u8] = &[0x02];
const LOCAL_QPACK_DECODER_PREFIX: &[u8] = &[0x03];

trait LocalUniIo {
    fn open_uni(&mut self) -> Option<StreamId>;
    fn write_uni(&mut self, id: StreamId, bytes: &[u8]) -> Result<usize, WriteError>;
}

impl LocalUniIo for quinn_proto::Connection {
    fn open_uni(&mut self) -> Option<StreamId> {
        self.streams().open(Dir::Uni)
    }

    fn write_uni(&mut self, id: StreamId, bytes: &[u8]) -> Result<usize, WriteError> {
        self.send_stream(id).write(bytes)
    }
}

fn pump_local_uni_prefix<I: LocalUniIo>(
    io: &mut I,
    stream: &mut Option<StreamId>,
    offset: &mut usize,
    prefix: &[u8],
) -> Result<bool, WriteError> {
    if *offset == prefix.len() {
        return Ok(true);
    }
    if stream.is_none() {
        *stream = io.open_uni();
    }
    let Some(id) = *stream else {
        return Ok(false);
    };
    while *offset < prefix.len() {
        match io.write_uni(id, &prefix[*offset..]) {
            Ok(0) | Err(WriteError::Blocked) => return Ok(false),
            Ok(written) => {
                assert!(
                    written <= prefix.len() - *offset,
                    "QUIC stream write exceeded the supplied prefix"
                );
                *offset += written;
            }
            Err(error) => return Err(error),
        }
    }
    Ok(true)
}

fn flush_qpack_encoder_stream<I: LocalUniIo>(
    io: &mut I,
    st: &mut H3State,
) -> Result<(), WriteError> {
    if !st.control_setup || !st.qpack_dyn.has_pending_encoder_bytes() {
        return Ok(());
    }
    let Some(id) = st.qpack_encoder_stream else {
        return Ok(());
    };
    while st.qpack_dyn.has_pending_encoder_bytes() {
        let pending = st.qpack_dyn.pending_encoder_bytes();
        match io.write_uni(id, pending) {
            Ok(0) | Err(WriteError::Blocked) => break,
            Err(err @ WriteError::Stopped(_)) => return Err(err),
            Err(_) => break,
            Ok(written) => st.qpack_dyn.advance_encoder_bytes(written),
        }
    }
    Ok(())
}

fn pump_local_h3_setup<I: LocalUniIo>(io: &mut I, st: &mut H3State) -> Result<(), WriteError> {
    if st.control_setup {
        return flush_qpack_encoder_stream(io, st);
    }
    if !pump_local_uni_prefix(
        io,
        &mut st.control_stream,
        &mut st.control_stream_off,
        LOCAL_CONTROL_PREFIX,
    )? {
        return Ok(());
    }
    if !pump_local_uni_prefix(
        io,
        &mut st.qpack_encoder_stream,
        &mut st.qpack_encoder_stream_off,
        LOCAL_QPACK_ENCODER_PREFIX,
    )? {
        return Ok(());
    }
    if !pump_local_uni_prefix(
        io,
        &mut st.qpack_decoder_stream,
        &mut st.qpack_decoder_stream_off,
        LOCAL_QPACK_DECODER_PREFIX,
    )? {
        return Ok(());
    }
    st.control_setup = true;
    Ok(())
}

/// Service one connection's non-request I/O in the concurrent packet engine:
/// a due timeout, the endpoint↔connection event feedback loop, app events (Connected →
/// open the HTTP/3 control + QPACK streams + SETTINGS per RFC 9114 §6.2), and accept +
/// drain client uni (control/QPACK) streams + accept new request bidi streams. Request
/// serving + datagram flush are the caller's job (they differ between drivers).
fn service_conn(
    endpoint: &mut Endpoint,
    conn: &mut quinn_proto::Connection,
    st: &mut H3State,
    hd: ConnectionHandle,
    now: Instant,
    accepting_requests: bool,
    fallback_request_config: H3RequestConfig,
) {
    if conn.poll_timeout().is_some_and(|t| t <= now) {
        conn.handle_timeout(now);
    }
    let mut endpoint_drained = false;
    while let Some(ev) = conn.poll_endpoint_events() {
        endpoint_drained |= ev.is_drained();
        if let Some(cev) = endpoint.handle_event(hd, ev) {
            conn.handle_event(cev);
        }
    }
    st.endpoint_drained |= endpoint_drained;
    if !accepting_requests {
        st.draining = true;
    }
    let handshake_peer = *st
        .handshake_peer
        .get_or_insert_with(|| conn.remote_address());
    let current_ip = conn.remote_address().ip();
    if st.last_checked_peer_ip.is_none() {
        st.last_checked_peer_ip = Some(handshake_peer.ip());
    }
    if !st.rejected && st.last_checked_peer_ip != Some(current_ip) {
        st.last_checked_peer_ip = Some(current_ip);
        if let Some(view) = st.serving_view.as_ref()
            && !view.load().acl.check_peer(current_ip).is_allowed()
        {
            st.rejected = true;
            conn.close(
                now,
                quinn_proto::VarInt::from_u32(0x010b),
                bytes::Bytes::from_static(b"peer denied"),
            );
            return;
        }
    }
    struct ServiceConnScratch {
        writable: Vec<StreamId>,
        readable: Vec<StreamId>,
        stopped: Vec<StreamId>,
    }
    thread_local! {
        static SERVICE_SCRATCH: std::cell::RefCell<ServiceConnScratch> =
            const {
                std::cell::RefCell::new(ServiceConnScratch {
                    writable: Vec::new(),
                    readable: Vec::new(),
                    stopped: Vec::new(),
                })
            };
    }
    let (mut writable, mut readable, mut stopped) = SERVICE_SCRATCH.with(|cell| {
        if let Ok(mut s) = cell.try_borrow_mut() {
            (
                std::mem::take(&mut s.writable),
                std::mem::take(&mut s.readable),
                std::mem::take(&mut s.stopped),
            )
        } else {
            (Vec::new(), Vec::new(), Vec::new())
        }
    });
    writable.clear();
    readable.clear();
    stopped.clear();
    struct ReturnServiceScratch {
        writable: Vec<StreamId>,
        readable: Vec<StreamId>,
        stopped: Vec<StreamId>,
    }
    impl Drop for ReturnServiceScratch {
        fn drop(&mut self) {
            self.writable.clear();
            self.readable.clear();
            self.stopped.clear();
            if self.writable.capacity() > 256 {
                self.writable.shrink_to(256);
            }
            if self.readable.capacity() > 256 {
                self.readable.shrink_to(256);
            }
            if self.stopped.capacity() > 256 {
                self.stopped.shrink_to(256);
            }
            let _ = SERVICE_SCRATCH.try_with(|cell| {
                if let Ok(mut s) = cell.try_borrow_mut() {
                    s.writable = std::mem::take(&mut self.writable);
                    s.readable = std::mem::take(&mut self.readable);
                    s.stopped = std::mem::take(&mut self.stopped);
                }
            });
        }
    }
    let mut ev_scratch = ReturnServiceScratch {
        writable,
        readable,
        stopped,
    };
    let mut connection_lost = false;
    while let Some(ev) = conn.poll() {
        match ev {
            Event::Connected => {
                let leaf = conn
                    .crypto_session()
                    .peer_identity()
                    .and_then(|identity| {
                        identity
                            .downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>()
                            .ok()
                    })
                    .and_then(|certificates| {
                        certificate_chain_present(&certificates).then(|| certificates[0].clone())
                    });
                let eligible =
                    h3_client_eligible(st.client_auth.required(), leaf.is_some(), handshake_peer);
                let budget = match st.pending_budget.take() {
                    Some(pending) => {
                        super::ConnectionPermit::try_acquire(pending.active, pending.cap)
                            .map(Some)
                            .ok_or(())
                    }
                    None => Ok(None),
                };
                if !eligible {
                    st.rejected = true;
                    conn.close(
                        now,
                        quinn_proto::VarInt::from_u32(0x010b),
                        bytes::Bytes::from_static(b"client certificate required"),
                    );
                } else if let Ok(permit) = budget {
                    if permit.is_some() {
                        st._connection_permit = permit;
                    }
                    // always TLS 1.3 (RFC 9001); quinn-proto exposes the client cert chain but
                    // not the negotiated cipher, so report the QUIC-mandatory AEAD — same as
                    // the tokio H3 path — and parse the client leaf for SSL_CLIENT_* CGI vars.
                    st.tls = Some(hj_tls::tls_params_from_static_parts(
                        "TLSv1.3",
                        "TLS_AES_128_GCM_SHA256",
                        leaf.as_ref(),
                    ));
                    st.client_leaf = leaf;
                    st.server_name = h3_handshake_server_name(conn);
                    st.connected = true;
                    tracing::debug!("uring h3: QUIC handshake complete (Connected)");
                } else {
                    H3_REFUSED_BUDGET.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    st.rejected = true;
                    conn.close(
                        now,
                        quinn_proto::VarInt::from_u32(H3_EXCESSIVE_LOAD),
                        bytes::Bytes::from_static(b"connection budget exhausted"),
                    );
                }
            }
            // A previously flow-control-blocked response stream can now write more.
            Event::Stream(StreamEvent::Writable { id }) => ev_scratch.writable.push(id),
            Event::Stream(StreamEvent::Readable { id }) => ev_scratch.readable.push(id),
            Event::Stream(StreamEvent::Stopped { id, .. }) => ev_scratch.stopped.push(id),
            Event::Stream(StreamEvent::Finished { id }) => {
                st.remove_response_fin(id);
            }
            Event::ConnectionLost { .. } => connection_lost = true,
            _ => {}
        }
    }
    if connection_lost {
        cancel_all_dispatched_requests(st);
        reclaim_buffered_requests(st);
        if !st.connected && !st.rejected {
            // Lost before the handshake completed and not closed by us: there is
            // nothing to drain. The reap drops it now and holds its handshake slot
            // for a moment instead of freeing it here.
            st.discard = true;
        } else {
            st.handshake_slot = None;
            st.source_handshake = None;
        }
        st.rejected = true;
        return;
    }
    if st
        .handshake_deadline()
        .is_some_and(|deadline| deadline <= now)
    {
        H3_HANDSHAKE_TIMEOUTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        st.rejected = true;
        conn.close(
            now,
            quinn_proto::VarInt::from_u32(H3_EXCESSIVE_LOAD),
            Bytes::from_static(b"handshake timeout"),
        );
    }
    // A discarded connection is serviced again when another datagram reaches it before
    // the reap; its slot must still be there for the reap to hold.
    if (st.connected || st.rejected) && !st.discard {
        st.handshake_slot = None;
    }
    if (st.connected || st.rejected) && !st.discard {
        st.source_handshake = None;
    }
    for &id in &ev_scratch.readable {
        if st.queue_readable_request(id) || !st.request_cancellations.contains_key(&id) {
            continue;
        }
        let reset = conn
            .recv_stream(id)
            .received_reset()
            .ok()
            .flatten()
            .is_some();
        if reset {
            cancel_dispatched_request(st, id);
            let _ = conn
                .send_stream(id)
                .reset(quinn_proto::VarInt::from_u32(H3_REQUEST_CANCELLED));
            if let Some(error) = charge_request_cancel(st, now) {
                close_h3_connection(conn, st, now, error);
                return;
            }
        }
    }
    if st.rejected {
        cancel_all_dispatched_requests(st);
        return;
    }
    // Resume any large responses that were blocked on the stream window, interleaving
    // concurrent streams in fair 16 KiB quanta so a single large body does not monopolize
    // the connection send queue ahead of smaller sibling streams.
    pump_streams_fair(conn, st, &ev_scratch.writable);
    if st.connected && !st.control_setup {
        // Each prefix retains its accepted offset. QUIC may accept only a prefix or return
        // Blocked when the peer's uni-stream data window is small; setup remains unlatched
        // and retries after the corresponding Writable/MAX_STREAM_DATA event.
        if pump_local_h3_setup(conn, st).is_err() {
            st.rejected = true;
            conn.close(
                now,
                quinn_proto::VarInt::from_u32(H3_CLOSED_CRITICAL_STREAM),
                Bytes::from_static(b"local HTTP/3 critical stream closed"),
            );
        }
    }
    if st.draining {
        send_h3_goaway(conn, st);
    }
    if let Err(error) = service_peer_uni(conn, st) {
        st.rejected = true;
        conn.close(
            now,
            quinn_proto::VarInt::from_u32(error.code),
            Bytes::from_static(error.reason),
        );
        return;
    }
    // Read the clock only if this drive actually accepts a request stream. All
    // streams already available in the batch share one fresh acceptance time
    // and configuration generation. Keeping both lazy avoids an Arc clone and
    // clock read on the much more common packet drive with no newly accepted
    // request stream.
    let mut accepted_at = None;
    let mut request_snapshot = None;
    let mut accepted_this_drive = 0u32;
    let mut inline_listener: Option<Option<Arc<str>>> = None;
    let peer_ip = handshake_peer.ip();
    let has_client_cert = st.client_leaf.is_some();
    let mtls_inline_ok = !(st.client_auth.required()
        && !has_client_cert
        && !hj_core::is_trusted_internal_peer(peer_ip));
    let peer_max_fields = st.peer_max_field_section_size.get();
    while let Some(id) = conn.streams().accept(Dir::Bi) {
        if let Err(error) = admit_request_stream(st, &mut accepted_this_drive) {
            st.rejected = true;
            conn.close(
                now,
                quinn_proto::VarInt::from_u32(error.code),
                Bytes::from_static(error.reason),
            );
            break;
        }
        if accepting_requests {
            st.next_request_stream_index = st.next_request_stream_index.max(id.index() + 1);
            if request_snapshot.is_none() {
                request_snapshot = Some(st.request_snapshot(fallback_request_config));
            }
            let inline_listener_ref = inline_listener
                .get_or_insert_with(|| {
                    st.request_engine
                        .as_ref()
                        .filter(|e| e.allows_inline())
                        .map(H3RequestEngine::listener_name_arc)
                })
                .as_deref();
            // F1 zero-map single-shot fast path: when a newly accepted bidi
            // stream delivers a complete bodiless HEADERS frame in its very
            // first QUIC chunk and matches `H3_RAW_MEMO_HINTS`, write the
            // response directly into QUIC without touching `inflight_requests`,
            // `request_deadlines`, `Vec<u8>` buffers, or `Arc<ServerState>` clones.
            let mut pre_read: Option<(Bytes, Option<Bytes>, bool)> = None;
            let mut raw_memo_probed = false;
            if let Some(listener_name) = inline_listener_ref
                && mtls_inline_ok
                && !ev_scratch.stopped.contains(&id)
                && let Some(snap_ref) = request_snapshot.as_ref()
                && let Some(req_gen) = snap_ref.generation.as_ref()
            {
                let read_out: Option<(Bytes, Option<Bytes>, bool)> = {
                    let mut stream = conn.recv_stream(id);
                    if let Ok(mut chunks) = stream.read(true) {
                        match chunks.next(usize::MAX) {
                            Ok(Some(c1)) => match chunks.next(usize::MAX) {
                                Ok(None) => {
                                    let _ = chunks.finalize();
                                    Some((c1.bytes, None, true))
                                }
                                Ok(Some(c2)) => {
                                    let _ = chunks.finalize();
                                    Some((c1.bytes, Some(c2.bytes), false))
                                }
                                Err(quinn_proto::ReadError::Blocked) => {
                                    let _ = chunks.finalize();
                                    Some((c1.bytes, None, false))
                                }
                                Err(_) => {
                                    let _ = chunks.finalize();
                                    None
                                }
                            },
                            Ok(None) => {
                                let _ = chunks.finalize();
                                Some((Bytes::new(), None, true))
                            }
                            Err(_) => {
                                let _ = chunks.finalize();
                                None
                            }
                        }
                    } else {
                        None
                    }
                };
                if let Some((c1, None, true)) = read_out {
                    if let Some(raw_field) = parse_single_bodiless_h3_headers(
                        &c1,
                        snap_ref.config.limits.max_header_bytes,
                    ) {
                        let mut served_inline = false;
                        let started = hj_core::timing::probe_start();
                        crate::pipeline::probe_borrowed_h3_raw_memo(
                            &req_gen.0,
                            listener_name,
                            peer_ip,
                            st.client_auth.requested(),
                            has_client_cert,
                            raw_field,
                            now,
                            &mut |shared_headers, body, date_override| {
                                if let Some(max_fields) = peer_max_fields
                                    && cached_h3_shared_field_section_size(shared_headers)
                                        > max_fields
                                {
                                    return false;
                                }
                                if write_h3_memo_hit_direct(
                                    conn,
                                    st,
                                    id,
                                    shared_headers,
                                    body,
                                    date_override,
                                ) {
                                    if let Some(done) = req_gen.0.telemetry.borrowed_path(
                                        hj_core::Proto::Http3,
                                        started,
                                        body.len(),
                                    ) {
                                        if let Some(entry) = st.pending.get_mut(&id) {
                                            if let Some(t) = done.trace() {
                                                t.credit(true);
                                            }
                                            entry.completion = Some(done);
                                        } else if st.response_fins.contains_key(&id) {
                                            done.mark_written();
                                            done.finish(hj_core::ResponseEnd::Complete);
                                        } else {
                                            done.finish(hj_core::ResponseEnd::Cancelled);
                                        }
                                    }
                                    served_inline = true;
                                    true
                                } else {
                                    false
                                }
                            },
                        );
                        if served_inline {
                            request_engine::record_on_core_response();
                            continue;
                        }
                        raw_memo_probed = true;
                    }
                    pre_read = Some((c1, None, true));
                } else {
                    pre_read = read_out;
                }
            }
            let accepted_at = *accepted_at.get_or_insert_with(Instant::now);
            let snap_clone = request_snapshot
                .as_ref()
                .expect("accepted request snapshot was initialized")
                .clone();
            let req_limits = snap_clone.config.limits;
            st.track_request_stream(id, accepted_at, snap_clone);
            if let Some((c1, c2, fin)) = pre_read {
                let mut append_err = None;
                if !c1.is_empty()
                    && let Err(e) = append_request_bytes(st, id, &c1, req_limits)
                {
                    append_err = Some(e);
                }
                if append_err.is_none()
                    && let Some(c2) = c2
                    && !c2.is_empty()
                    && let Err(e) = append_request_bytes(st, id, &c2, req_limits)
                {
                    append_err = Some(e);
                }
                if let Some(error) = append_err {
                    reclaim_request(st, id);
                    if matches!(
                        error,
                        RequestFrameError::Unexpected | RequestFrameError::ExcessiveLoad
                    ) {
                        st.rejected = true;
                        let (code, reason): (u32, &'static [u8]) =
                            if error == RequestFrameError::Unexpected {
                                (
                                    H3_FRAME_UNEXPECTED,
                                    b"frame is forbidden on a request stream",
                                )
                            } else {
                                (H3_EXCESSIVE_LOAD, b"request stream frames make no progress")
                            };
                        conn.close(
                            now,
                            quinn_proto::VarInt::from_u32(code),
                            Bytes::from_static(reason),
                        );
                        break;
                    }
                    refuse_request_stream(conn, st, id, error);
                } else if (fin || raw_memo_probed)
                    && let Some(req) = st.inflight_requests.get_mut(&id)
                {
                    if fin {
                        req.fin_seen = true;
                    }
                    if raw_memo_probed {
                        req.raw_memo_probed = true;
                    }
                }
            }
        } else {
            let code = quinn_proto::VarInt::from_u32(0x010b);
            let _ = conn.recv_stream(id).stop(code);
            let _ = conn.send_stream(id).reset(code);
        }
    }
    if st.rejected {
        return;
    }
    // After the accept loop: a STOP_SENDING that arrived with its request must find the
    // stream tracked, or the stream would later be dispatched with no cancellation token.
    for &id in &ev_scratch.stopped {
        if let Some(error) = reject_stopped_local_critical_stream(st, id) {
            close_h3_connection(conn, st, now, error);
            return;
        }
        let receiving = st.inflight_requests.contains_key(&id);
        let unanswered = receiving || st.request_cancellations.contains_key(&id);
        if receiving {
            reclaim_request(st, id);
        }
        cancel_dispatched_request(st, id);
        let _ = conn
            .send_stream(id)
            .reset(quinn_proto::VarInt::from_u32(H3_REQUEST_CANCELLED));
        if receiving {
            let _ = conn
                .recv_stream(id)
                .stop(quinn_proto::VarInt::from_u32(H3_REQUEST_CANCELLED));
        }
        if unanswered && let Some(error) = charge_request_cancel(st, now) {
            close_h3_connection(conn, st, now, error);
            return;
        }
    }
}

/// Parse a complete single-chunk bodiless HTTP/3 `HEADERS` frame on the stack
/// (frame type `0x01`, payload filling the rest of `buf` up to `max_header_bytes`).
#[inline]
fn decode_quic_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let len = 1usize << (first >> 6);
    let bytes = buf.get(..len)?;
    let mut val = u64::from(first & 0x3f);
    for &b in &bytes[1..] {
        val = (val << 8) | u64::from(b);
    }
    Some((val, len))
}

#[inline]
fn parse_single_bodiless_h3_headers(buf: &[u8], max_header_bytes: usize) -> Option<&[u8]> {
    let (ty, n1) = decode_quic_varint(buf)?;
    if ty != 0x01 {
        return None;
    }
    let rest = buf.get(n1..)?;
    let (len, n2) = decode_quic_varint(rest)?;
    let len = usize::try_from(len).ok()?;
    if len == 0 || len > max_header_bytes {
        return None;
    }
    let field = rest.get(n2..)?;
    if field.len() == len {
        Some(field)
    } else {
        None
    }
}

fn close_h3_connection(
    conn: &mut quinn_proto::Connection,
    st: &mut H3State,
    now: Instant,
    error: H3ConnectionError,
) {
    st.rejected = true;
    cancel_all_dispatched_requests(st);
    conn.close(
        now,
        quinn_proto::VarInt::from_u32(error.code),
        Bytes::from_static(error.reason),
    );
}

/// Bound request-stream admission independently of the QUIC layer. A conformant
/// peer can never have more than the advertised MAX_STREAMS open, so one drive can
/// accept at most that many. The live-request bound keeps a 2x margin because a
/// stream leaves `requests` only when this driver observes its completion.
fn admit_request_stream(
    st: &H3State,
    accepted_this_drive: &mut u32,
) -> Result<(), H3ConnectionError> {
    *accepted_this_drive += 1;
    if *accepted_this_drive > MAX_CONCURRENT_BIDI_STREAMS
        || st.inflight_requests.len() >= 2 * MAX_CONCURRENT_BIDI_STREAMS as usize
    {
        return Err(H3ConnectionError::new(
            H3_EXCESSIVE_LOAD,
            b"request streams exceed the advertised limit",
        ));
    }
    Ok(())
}

fn send_h3_goaway(conn: &mut quinn_proto::Connection, st: &mut H3State) {
    if st.goaway_sent || !st.control_setup {
        return;
    }
    let Some(control) = st.control_stream else {
        return;
    };
    if st.goaway_buf.is_empty() {
        let id = quinn_proto::VarInt::from(StreamId::new(
            quinn_proto::Side::Client,
            Dir::Bi,
            st.next_request_stream_index,
        ))
        .into_inner();
        let mut payload = Vec::new();
        write_varint(&mut payload, id);
        write_varint(&mut st.goaway_buf, 0x07);
        write_varint(&mut st.goaway_buf, payload.len() as u64);
        st.goaway_buf.extend_from_slice(&payload);
    }
    while st.goaway_off < st.goaway_buf.len() {
        match conn
            .send_stream(control)
            .write(&st.goaway_buf[st.goaway_off..])
        {
            Ok(0) | Err(WriteError::Blocked) => break,
            Ok(n) => {
                st.goaway_off += n;
                if st.goaway_off == st.goaway_buf.len() {
                    st.goaway_sent = true;
                }
            }
            Err(_) => {
                st.goaway_sent = true;
                break;
            }
        }
    }
}

fn h3_client_eligible(require_client_cert: bool, has_client_cert: bool, peer: SocketAddr) -> bool {
    !require_client_cert || has_client_cert || hj_core::is_trusted_internal_peer(peer.ip())
}

fn certificate_chain_present(certificates: &[rustls::pki_types::CertificateDer<'static>]) -> bool {
    !certificates.is_empty()
}

/// Datagrams per cooperative flush (Quinn's driver takes 48). GSO grouping
/// is selected at startup (default10, experimental20). Draining the
/// WHOLE congestion window in one synchronous burst (our old behavior, GSO
/// 64, loop-until-None) starves incoming ACK processing, so quinn-proto's loss detection
/// misfires → spurious loss → cwnd collapse (measured ~48% "loss" on large transfers). Sending
/// a bounded chunk then RETURNING lets the loop process ACKs (recv arm) before sending more,
/// exactly like quinn's send/yield interleave. Returns true if more remains (caller re-drives).
/// Two full GSO messages: with one, a connection alone on its core paid a system call for each,
/// and with three the p99 of 64 KB files rose.
const MAX_TX_DATAGRAMS: usize = 96;
/// The turn while other connections of the core have work too: with the full one, small files
/// beside large downloads had a 20% higher p99.
const SHARED_TX_DATAGRAMS: usize = 48;
/// What a lone first response sends before the rest of its turn.
const FIRST_RESPONSE_DATAGRAMS: usize = 24;

/// The part of a `turn` that fills whole GSO messages of `segments` datagrams, when what is left
/// over would make a message under half that size (45 + 3 at a 1,452-byte MTU). A short message
/// costs the kernel and the peer about as much as a full one; its datagrams open the next turn.
fn whole_messages(turn: usize, segments: usize) -> usize {
    let rest = turn % segments.max(1);
    if turn > segments && rest * 2 < segments {
        turn - rest
    } else {
        turn
    }
}

/// `HJ_H3_WHOLE_GSO=0` always sends the full turn.
static WHOLE_GSO: std::sync::LazyLock<bool> =
    std::sync::LazyLock::new(|| std::env::var_os("HJ_H3_WHOLE_GSO").is_none_or(|v| v != "0"));

pub(crate) static MIXED_YIELDS: std::sync::LazyLock<crate::state::PaddedAtomic> =
    std::sync::LazyLock::new(crate::state::PaddedAtomic::default);

/// Flushes that ended with data left to send, by what they waited for.
#[derive(Default)]
pub(crate) struct SendWaits {
    pub congestion: crate::state::PaddedAtomic,
    pub pacing: crate::state::PaddedAtomic,
    pub pacing_micros: crate::state::PaddedAtomic,
    /// The turn's datagram budget: the connection yields to the others and to incoming ACKs.
    pub turn: crate::state::PaddedAtomic,
}

pub(crate) static SEND_WAITS: std::sync::LazyLock<SendWaits> =
    std::sync::LazyLock::new(SendWaits::default);

#[inline]
fn note_send_wait(conn: &quinn_proto::Connection, now: Instant) {
    use std::sync::atomic::Ordering::Relaxed;
    match conn.send_wait() {
        None => {}
        Some(quinn_proto::SendWait::Congestion) => {
            SEND_WAITS.congestion.fetch_add(1, Relaxed);
        }
        Some(quinn_proto::SendWait::Pacing(until)) => {
            SEND_WAITS.pacing.fetch_add(1, Relaxed);
            let micros = until.saturating_duration_since(now).as_micros() as u64;
            SEND_WAITS.pacing_micros.fetch_add(micros, Relaxed);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FlushMode {
    Standalone,
    Coalesce,
    FirstResponse,
    Competing(usize),
}

impl FlushMode {
    #[inline]
    fn with_contention(self, competing: bool, limit: usize) -> Self {
        if competing && limit != 0 && limit < MAX_TX_DATAGRAMS && self != Self::Standalone {
            Self::Competing(limit)
        } else {
            self
        }
    }

    #[inline]
    fn turn_limit(self) -> usize {
        if let Self::Competing(n) = self {
            n
        } else {
            MAX_TX_DATAGRAMS
        }
    }

    #[inline]
    fn note_budget_exhaustion(self) {
        SEND_WAITS
            .turn
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if matches!(self, Self::Competing(_)) {
            MIXED_YIELDS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }

    fn for_requests(
        accepted: bool,
        conn: &mut quinn_proto::Connection,
        coalesce_requests: &mut u8,
    ) -> Self {
        // A busy connection may momentarily have just one stream left.
        // Splitting sends in these gaps cost throughput on ARM. Count
        // consecutive lone requests, ignoring ACKs and pump iterations.
        if !accepted {
            return Self::Coalesce;
        }
        if conn.streams().remote_open_streams(Dir::Bi) != 1 {
            *coalesce_requests = 8;
            return Self::Coalesce;
        }
        if *coalesce_requests > 0 {
            *coalesce_requests -= 1;
            return Self::Coalesce;
        }
        Self::FirstResponse
    }

    // Let a lone receiver start decrypting while we prepare the rest of
    // the first flight. Keep the full budget on subsequent pump rounds.
    fn first_batch(self, udp: &IoUringDatagram) -> usize {
        if let Self::Competing(n) = self {
            return n;
        }
        if self == Self::FirstResponse
            && !udp.has_pending_sends()
            && udp.transmit_segment_cap(MAX_TX_DATAGRAMS) > FIRST_RESPONSE_DATAGRAMS
        {
            FIRST_RESPONSE_DATAGRAMS
        } else {
            MAX_TX_DATAGRAMS
        }
    }
}

async fn flush_conn(
    udp: &IoUringDatagram,
    conns: &mut FxConnMap<quinn_proto::Connection>,
    hd: ConnectionHandle,
    now: Instant,
    tbuf: &mut Vec<u8>,
) -> bool {
    flush_conn_with_mode(udp, conns, hd, now, tbuf, FlushMode::Standalone).await
}

async fn flush_conn_with_mode(
    udp: &IoUringDatagram,
    conns: &mut FxConnMap<quinn_proto::Connection>,
    hd: ConnectionHandle,
    now: Instant,
    tbuf: &mut Vec<u8>,
    mode: FlushMode,
) -> bool {
    if udp.batch_enabled() {
        return flush_conn_batched(udp, conns, hd, now, tbuf, mode);
    }
    let Some(conn) = conns.get_mut(&hd) else {
        tbuf.clear();
        return false;
    };
    let mut datagrams = 0usize;
    loop {
        tbuf.clear();
        // Count individual datagrams, not send syscalls. A larger GSO batch
        // never extends the existing cooperative budget, including after an
        // earlier short batch. Quinn still enforces cwnd/pacing per datagram.
        let seg_cap = udp.transmit_segment_cap(mode.turn_limit() - datagrams);
        let Some(t) = conn.poll_transmit(now, seg_cap, tbuf) else {
            note_send_wait(conn, now);
            return false;
        };
        datagrams += t.segment_size.map_or(1, |s| t.size.div_ceil(s));
        // quinn-proto and quinn-udp each define EcnCodepoint; map by codepoint bits.
        let ecn = t
            .ecn
            .and_then(|e| quinn_udp::EcnCodepoint::from_bits(e as u8));
        let transmit = UdpTransmit {
            destination: t.destination,
            ecn,
            contents: &tbuf[..t.size],
            segment_size: t.segment_size,
            src_ip: t.src_ip,
        };
        if udp.send(&transmit).await == SendOutcome::Unavailable {
            return false;
        }
        if datagrams >= mode.turn_limit() {
            mode.note_budget_exhaustion();
            return true; // more may remain — yield so ACKs are processed before sending more
        }
    }
}

/// Gather one connection's existing cooperative budget into owned buffers.
/// A short send or EAGAIN retains the unaccepted prefix in the endpoint queue;
/// it never asks Quinn to regenerate packets already removed by poll_transmit.
fn flush_conn_batched(
    udp: &IoUringDatagram,
    conns: &mut FxConnMap<quinn_proto::Connection>,
    hd: ConnectionHandle,
    now: Instant,
    tbuf: &mut Vec<u8>,
    mode: FlushMode,
) -> bool {
    let flush_tail = mode == FlushMode::Standalone;
    if udp.send_blocked() || (flush_tail && udp.has_pending_sends()) {
        // Completing a previously-blocked flush consumes this turn's send budget.
        udp.flush_pending();
        return true;
    }
    let mut datagrams = 0;
    let mut conn = conns.get_mut(&hd);
    let mut turn = mode.turn_limit();
    let mut batch_end = mode.first_batch(udp).min(turn);
    // A first response goes out in two even messages already.
    if *WHOLE_GSO
        && batch_end == turn
        && let Some(conn) = conn.as_deref()
    {
        let by_size = MAX_DATAGRAM / usize::from(conn.current_mtu()).max(1);
        turn = whole_messages(turn, udp.transmit_segment_cap(turn).min(by_size));
        batch_end = turn;
    }
    loop {
        tbuf.clear();
        let cap = udp.transmit_segment_cap(batch_end - datagrams);
        let transmit = conn.as_deref_mut().and_then(|conn| {
            // Each pooled wire buffer is bounded at 64 KiB, even if a path
            // discovers a jumbo MTU. Quinn's MTU probes remain single datagrams.
            let cap = cap.min(MAX_DATAGRAM / usize::from(conn.current_mtu()).max(1));
            conn.poll_transmit(now, cap.max(1), tbuf)
        });
        let Some(transmit) = transmit else {
            if let Some(conn) = conn.as_deref() {
                note_send_wait(conn, now);
            }
            if flush_tail {
                // Flush a short batch promptly when called outside a multi-connection
                // pump round.
                return !udp.flush_pending();
            }
            return false;
        };
        datagrams += transmit
            .segment_size
            .map_or(1, |size| transmit.size.div_ceil(size));
        udp.queue_transmit(transmit, tbuf);
        // The last few datagrams of a reply go now rather than after everyone else's turn.
        let spare = mode.turn_limit() - datagrams.min(mode.turn_limit());
        if datagrams >= turn
            && spare > 0
            && conn
                .as_deref()
                .is_some_and(|conn| conn.finishes_within(spare))
        {
            turn = mode.turn_limit();
            if batch_end >= datagrams {
                batch_end = turn;
            }
        }
        if !udp.batch_has_room() || (batch_end < turn && datagrams >= batch_end) {
            if !udp.flush_pending() {
                return true;
            }
            if datagrams >= turn {
                mode.note_budget_exhaustion();
                return true;
            }
            batch_end = turn;
        } else if datagrams >= turn {
            mode.note_budget_exhaustion();
            if flush_tail {
                let _ = udp.flush_pending();
            }
            return true;
        }
    }
}

/// Write a spawned request's finished response back onto its connection's send stream, then
/// flush. Dropped if the connection is gone OR its epoch changed (the `ConnectionHandle` was
/// reused by a NEWER connection while the request was in flight) — never cross-writes.
/// A spawned request's response may write back only if its connection still exists, remains
/// protocol-eligible, and its epoch is unchanged (the `ConnectionHandle` was not reused by a
/// newer connection while the request was in flight). Pure so it can be unit-tested.
#[cfg(test)]
fn completion_is_live(h3: &FxConnMap<H3State>, conn: ConnectionHandle, epoch: u64) -> bool {
    h3.get(&conn)
        .is_some_and(|state| state.epoch == epoch && !state.rejected)
}

/// Write as much of a stream's pending response as the QUIC flow-control window allows,
/// advancing its offset; `finish()` + drop the entry once fully written. On `Blocked` it
/// stops (resumes on the next `StreamEvent::Writable`); on `Stopped`/`ClosedStream` (peer
/// cancelled) it drops the entry. This is what makes responses larger than one stream
/// window (e.g. multi-MB files) stream out correctly instead of truncating.
/// Per-turn fair quantum when multiple H3 streams on the same connection are writable
/// simultaneously: interleaves 16 KiB slices across sibling streams before every
/// unfinished stream runs to `WriteError::Blocked` (guaranteeing `StreamEvent::Writable`).
const H3_PUMP_FAIR_QUANTUM: u64 = 16 * 1024;

fn pump_streams_fair(conn: &mut quinn_proto::Connection, st: &mut H3State, writable: &[StreamId]) {
    if writable.is_empty() {
        return;
    }
    if writable.len() == 1 {
        pump_stream(conn, st, writable[0]);
        return;
    }
    let mut queue: std::collections::VecDeque<StreamId> = writable.iter().copied().collect();
    while let Some(id) = queue.pop_front() {
        let cap = (queue.is_empty() && st.pending.len() <= 1)
            .then_some(None)
            .unwrap_or(Some(H3_PUMP_FAIR_QUANTUM));
        if pump_stream_capped(conn, st, id, cap) {
            queue.push_back(id);
        }
    }
}

fn pump_stream(conn: &mut quinn_proto::Connection, st: &mut H3State, id: StreamId) {
    let _ = pump_stream_capped(conn, st, id, None);
}

/// Write as much of a stream's pending response as the QUIC flow-control window (and
/// optional `cap`) allows, advancing its offset; `finish()` + drop the entry once fully
/// written. Returns `true` only when `cap` was hit with the stream still open and making
/// progress, so callers can revisit it round-robin until it finishes or hits `Blocked`.
fn pump_stream_capped(
    conn: &mut quinn_proto::Connection,
    st: &mut H3State,
    id: StreamId,
    cap: Option<u64>,
) -> bool {
    let Some(entry) = st.pending.get_mut(&id) else {
        return false;
    };
    credit(&entry.completion, false);
    let mut ss = conn.send_stream(id);
    let mut cancelled = false;
    let mut fin_accepted = false;
    let mut sent = 0u64;
    let mut blocked = false;
    let done = loop {
        let Some(part) = entry.parts.front_mut() else {
            break false;
        };
        match part.write_capped(&mut ss, &mut sent, cap) {
            Ok(true) => {
                acknowledge_front_part(entry);
            }
            Ok(false) => break false,
            Err(WriteError::Blocked) => {
                blocked = true;
                break false;
            }
            // The peer's STOP_SENDING is also queued as `StreamEvent::Stopped`, which
            // cancels the dispatched work and charges the cancellation budget.
            Err(WriteError::Stopped(_)) => break true,
            Err(_) => {
                cancelled = true;
                break true;
            }
        }
    };
    // FIN consumes the completion. Include this turn's final bytes first,
    // including when the entire stream drained in one writable event.
    if sent > 0 {
        entry.headers_on_wire = true;
    }
    count_sent(&entry.completion, sent);
    if blocked {
        credit(&entry.completion, true);
    }
    let done = done
        || entry.finish_if_drained(|| {
            fin_accepted = ss.finish().is_ok();
            fin_accepted
        });
    if cancelled {
        cancel_dispatched_request(st, id);
        false
    } else if done {
        if let Some(pending) = st.pending.remove(&id)
            && !pending.headers_on_wire
        {
            st.qpack_dyn.rollback_stream_ric(u64::from(id));
        }
        if fin_accepted && id.dir() == Dir::Bi && id.initiator() == quinn_proto::Side::Client {
            // Only a multi-turn write can have earlier acknowledgements at FIN.
            let mut fin = ResponseFin::new(fin_coarse_now(), None);
            fin.acknowledged = ss.acknowledged_offset().unwrap_or_default();
            st.insert_response_fin(id, fin);
        }
        false
    } else {
        entry.stall =
            advance_send_stall(entry.stall, sent, !entry.parts.is_empty(), Instant::now());
        cap.is_some_and(|limit| !blocked && sent >= limit && !entry.parts.is_empty())
    }
}

/// Reset every response whose send-stall window expired, releasing its bridge
/// admission slot, backend body and egress leases (the H3 form of h2's #599).
fn reclaim_stalled_sends(
    st: &mut H3State,
    now: Instant,
    mut acknowledged: impl FnMut(StreamId) -> Option<u64>,
) -> Vec<StreamId> {
    let Some(timeout) = st.send_stall_timeout else {
        return Vec::new();
    };
    let expired: Vec<StreamId> = st
        .pending
        .iter()
        .filter(|(_, p)| p.stall.is_some_and(|s| s.since + timeout <= now))
        .map(|(id, _)| *id)
        .collect();
    for id in &expired {
        H3_SEND_STALL_RESETS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        cancel_dispatched_request(st, *id);
    }
    // A finished response whose data the peer never acknowledges stays in quinn's
    // send buffer (and its egress leases stay charged) until the connection ends;
    // a peer PINGing without ACKing stream data could hold it indefinitely.
    let fin_wait = timeout.saturating_mul(FIN_ACK_WINDOWS);
    let mut expired = expired;
    if st.min_fin_dirty {
        st.min_fin_at = st.response_fins.values().map(|f| f.at).min();
        st.min_fin_dirty = false;
    }
    if st.min_fin_at.is_some_and(|at| at + fin_wait <= now) {
        let mut next = None;
        st.response_fins.retain(|id, fin| {
            if fin.at + fin_wait <= now {
                let Some(offset) = acknowledged(*id) else {
                    // Already retired by QUIC. Do not count a reset.
                    return false;
                };
                if offset.saturating_sub(fin.acknowledged) < SEND_STALL_MIN_PROGRESS {
                    H3_SEND_STALL_RESETS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    expired.push(*id);
                    return false;
                }
                fin.acknowledged = offset;
                fin.at = now;
            }
            next = Some(next.map_or(fin.at, |at: Instant| at.min(fin.at)));
            true
        });
        st.min_fin_at = next;
        st.min_fin_dirty = false;
    }
    expired
}

thread_local! {
    static FIN_COARSE_NOW: std::cell::Cell<Option<Instant>> = const { std::cell::Cell::new(None) };
}

#[inline]
fn set_fin_coarse_now(now: Instant) {
    static BASE: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    let base = *BASE.get_or_init(|| now);
    let secs = now.saturating_duration_since(base).as_secs();
    FIN_COARSE_NOW.with(|c| c.set(Some(base + Duration::from_secs(secs))));
}

#[inline]
fn fin_coarse_now() -> Instant {
    if let Some(cached) = FIN_COARSE_NOW.with(std::cell::Cell::get) {
        return cached;
    }
    static BASE: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    let base = *BASE.get_or_init(Instant::now);
    let secs = base.elapsed().as_secs();
    base + Duration::from_secs(secs)
}

/// Preserve the existing FIN grace period. Only check the stream at expiry,
/// and renew for meaningful progress on the same stream.
const FIN_ACK_WINDOWS: u32 = 32;

/// A response whose FIN quinn accepted: when, and the egress lease for body bytes
/// quinn still holds that are not leased through their own `Bytes` owner.
pub(super) struct ResponseFin {
    pub(super) at: Instant,
    acknowledged: u64,
    _lease: Option<H3EgressLease>,
}

impl ResponseFin {
    fn new(at: Instant, lease: Option<H3EgressLease>) -> Self {
        Self {
            at,
            acknowledged: 0,
            _lease: lease,
        }
    }
}

#[allow(clippy::too_many_arguments)]
/// Direct-write helper for complete single-response completions (`Full` / `Buffered`):
/// writes parts straight into `conn.send_stream(stream)` without allocating a `VecDeque`
mod memo_wire;
use memo_wire::*;

fn credit(completion: &Option<hj_core::ResponseCompletion>, waiting: bool) {
    if let Some(trace) = completion
        .as_ref()
        .and_then(hj_core::ResponseCompletion::trace)
    {
        trace.credit(waiting);
    }
}

/// or inserting/removing an entry in `st.pending` when the entire response fits in the
/// initial QUIC stream window (the common case for HTML/JSON/CSS/JS/cached pages).
/// Falls back to `st.pending.insert(...)` only if QUIC blocks mid-response.
fn write_direct_or_queue(
    conn: &mut quinn_proto::Connection,
    st: &mut H3State,
    stream: StreamId,
    mut first: PendingPart,
    mut second: Option<PendingPart>,
    completion: Option<hj_core::ResponseCompletion>,
) -> bool {
    let mut ss = conn.send_stream(stream);
    let mut sent = 0u64;
    match first.write(&mut ss, &mut sent) {
        Ok(true) => {
            first.acknowledge();
        }
        Ok(false) | Err(WriteError::Blocked) => {
            count_sent(&completion, sent);
            credit(&completion, true);
            let mut parts =
                std::collections::VecDeque::with_capacity(if second.is_some() { 2 } else { 1 });
            parts.push_back(first);
            if let Some(p2) = second {
                parts.push_back(p2);
            }
            st.pending.insert(
                stream,
                PendingSend {
                    completion,
                    parts,
                    fin: true,
                    headers_on_wire: sent > 0,
                    stall: advance_send_stall(None, sent, true, Instant::now()),
                },
            );
            return true;
        }
        Err(WriteError::Stopped(_)) => {
            count_sent(&completion, sent);
            return sent > 0;
        }
        Err(_) => {
            count_sent(&completion, sent);
            cancel_dispatched_request(st, stream);
            return sent > 0;
        }
    }
    if let Some(mut p2) = second.take() {
        match p2.write(&mut ss, &mut sent) {
            Ok(true) => {
                p2.acknowledge();
            }
            Ok(false) | Err(WriteError::Blocked) => {
                count_sent(&completion, sent);
                credit(&completion, true);
                let mut parts = std::collections::VecDeque::with_capacity(1);
                parts.push_back(p2);
                st.pending.insert(
                    stream,
                    PendingSend {
                        completion,
                        parts,
                        fin: true,
                        headers_on_wire: sent > 0,
                        stall: advance_send_stall(None, sent, true, Instant::now()),
                    },
                );
                return true;
            }
            Err(WriteError::Stopped(_)) => {
                count_sent(&completion, sent);
                return sent > 0;
            }
            Err(_) => {
                count_sent(&completion, sent);
                cancel_dispatched_request(st, stream);
                return sent > 0;
            }
        }
    }
    count_sent(&completion, sent);
    let fin_accepted = ss.finish().is_ok();
    if let Some(completion) = completion {
        completion.finish(if fin_accepted {
            hj_core::ResponseEnd::Complete
        } else {
            hj_core::ResponseEnd::Cancelled
        });
    }
    if fin_accepted && stream.dir() == Dir::Bi && stream.initiator() == quinn_proto::Side::Client {
        st.insert_response_fin(stream, ResponseFin::new(fin_coarse_now(), None));
    }
    true
}

/// Report bytes written for a response whose owner asked for the count.
fn count_sent(completion: &Option<hj_core::ResponseCompletion>, sent: u64) {
    if sent > 0
        && let Some(completion) = completion
    {
        completion.mark_written();
        completion.add_sent(sent);
    }
}

/// Queue a finished request's response on its stream. The caller then drives the
/// connection, whose flush sends every completion of the batch together.
fn write_completion(
    conns: &mut FxConnMap<quinn_proto::Connection>,
    h3: &mut FxConnMap<H3State>,
    c: Completion,
) {
    let Completion {
        conn: ch,
        stream,
        epoch,
        kind,
    } = c;
    let (Some(conn), Some(st)) = (conns.get_mut(&ch), h3.get_mut(&ch)) else {
        return;
    };
    if st.epoch != epoch || st.rejected || !st.request_cancellations.contains_key(&stream) {
        return; // connection/stream gone, rejected, or handle reused by a different connection
    }
    match kind {
        // A whole buffered response: write directly into QUIC; only allocate/queue
        // a PendingSend if stream flow control blocks before FIN.
        CompletionKind::Full(resp, completion, lease) => {
            st.request_cancellations.remove(&stream);
            write_direct_or_queue(
                conn,
                st,
                stream,
                PendingPart::contiguous(resp, lease),
                None,
                completion,
            );
            return;
        }
        CompletionKind::Buffered {
            head,
            body,
            completion,
            lease,
        } => {
            st.request_cancellations.remove(&stream);
            if body.is_empty() {
                write_direct_or_queue(
                    conn,
                    st,
                    stream,
                    PendingPart::contiguous(head, lease),
                    None,
                    completion,
                );
            } else {
                // Attempt an immediate 3-chunk write (`HEADERS`, `DATA` frame header, `body`)
                // before wrapping `lease` in `Arc::new` + 2× `Bytes::from_owner`. When the
                // entire response fits in the stream window (the common case for `> 4 KiB`
                // HTML/JSON/cached pages), `lease` drops inline with zero heap allocations.
                let mut hdr = [0u8; 16];
                let mut hdr_len = 0;
                write_varint_fixed(&mut hdr, &mut hdr_len, 0x00);
                write_varint_fixed(&mut hdr, &mut hdr_len, body.len() as u64);
                let data_hdr = Bytes::copy_from_slice(&hdr[..hdr_len]);
                let mut chunks = [head, data_hdr, body];
                let mut ss = conn.send_stream(stream);
                let mut sent = 0u64;
                let mut done = false;
                let mut stopped = false;
                let mut err_cancel = false;
                loop {
                    match ss.write_chunks(&mut chunks) {
                        Ok(written) => {
                            sent += written.bytes as u64;
                            if chunks[0].is_empty() && chunks[1].is_empty() && chunks[2].is_empty()
                            {
                                done = true;
                                break;
                            }
                            if written.bytes == 0 {
                                break;
                            }
                        }
                        Err(WriteError::Blocked) => break,
                        Err(WriteError::Stopped(_)) => {
                            stopped = true;
                            break;
                        }
                        Err(_) => {
                            err_cancel = true;
                            break;
                        }
                    }
                }
                if done {
                    let fin_accepted = ss.finish().is_ok();
                    count_sent(&completion, sent);
                    if let Some(completion) = completion {
                        completion.finish(if fin_accepted {
                            hj_core::ResponseEnd::Complete
                        } else {
                            hj_core::ResponseEnd::Cancelled
                        });
                    }
                    if fin_accepted
                        && stream.dir() == Dir::Bi
                        && stream.initiator() == quinn_proto::Side::Client
                    {
                        // quinn holds `body` until the peer acknowledges it: keep its
                        // egress lease charged until then.
                        st.insert_response_fin(stream, ResponseFin::new(fin_coarse_now(), lease));
                    }
                } else if stopped {
                    count_sent(&completion, sent);
                } else if err_cancel {
                    count_sent(&completion, sent);
                    credit(&completion, true);
                    cancel_dispatched_request(st, stream);
                } else {
                    count_sent(&completion, sent);
                    let [head_rem, hdr_rem, body_rem] = chunks;
                    let non_empty = usize::from(!head_rem.is_empty())
                        + usize::from(!hdr_rem.is_empty())
                        + usize::from(!body_rem.is_empty());
                    let mut parts = std::collections::VecDeque::with_capacity(non_empty);
                    let mut single_lease = lease;
                    let shared_lease = if non_empty > 1 {
                        single_lease.take().map(Arc::new)
                    } else {
                        None
                    };
                    for chunk in [head_rem, hdr_rem, body_rem] {
                        if chunk.is_empty() {
                            continue;
                        }
                        let data = if let Some(shared) = shared_lease.as_ref() {
                            h3_bytes_with_lease(chunk, shared.clone())
                        } else {
                            leased_h3_bytes(chunk, single_lease.take())
                        };
                        parts.push_back(PendingPart::Contiguous { data, ack: None });
                    }
                    st.pending.insert(
                        stream,
                        PendingSend {
                            completion,
                            parts,
                            fin: true,
                            headers_on_wire: sent > 0,
                            stall: advance_send_stall(None, sent, true, Instant::now()),
                        },
                    );
                }
            }
            return;
        }
        CompletionKind::DynamicBuffered {
            status,
            headers,
            body,
            egress_budget,
            mut completion,
        } => {
            st.request_cancellations.remove(&stream);
            // QPACK feedback identifies the full QUIC stream (RFC 9204 §4.4).
            // StreamId::index() drops the two low bits, so stream 4 would be filed as 1.
            let stream_id = u64::from(stream);
            let mut used_qpack_dyn = false;
            let (head, has_data_hdr) = if st.qpack_dyn.is_enabled() {
                used_qpack_dyn = true;
                if status == http::StatusCode::OK
                    && let H3DynHeaders::Shared(ref shared) = headers
                {
                    let body_len = body.len();
                    let h = st
                        .qpack_dyn
                        .encode_shared_200_with_body_len(stream_id, shared, body_len);
                    let _ = flush_qpack_encoder_stream(conn, st);
                    (h, body_len > 0)
                } else {
                    let h = st
                        .qpack_dyn
                        .encode_response(stream_id, status, headers.as_ref());
                    let _ = flush_qpack_encoder_stream(conn, st);
                    (h, false)
                }
            } else {
                let h = if status == http::StatusCode::OK
                    && let H3DynHeaders::Shared(ref shared) = headers
                {
                    encode_cached_h3_shared_headers_bytes(shared)
                } else {
                    Bytes::from(encode_h3_headers_frame(status, headers.as_ref()))
                };
                (h, false)
            };
            let framed_body = if body.is_empty() {
                0
            } else if has_data_hdr {
                body.len()
            } else {
                body.len().saturating_add(16)
            };
            let (owned, shared) = if body.is_unique() {
                (head.len().saturating_add(framed_body), 0)
            } else {
                (head.len(), framed_body)
            };
            let lease = match egress_budget.as_ref() {
                Some(budget) => match budget.reserve_with_shared(owned, shared) {
                    Some(lease) => Some(lease),
                    None => {
                        if used_qpack_dyn {
                            st.qpack_dyn.rollback_stream_ric(stream_id);
                        }
                        if let Some(c) = completion.take() {
                            c.finish(hj_core::ResponseEnd::Cancelled);
                        }
                        write_direct_or_queue(
                            conn,
                            st,
                            stream,
                            PendingPart::contiguous(
                                h3_error(http::StatusCode::SERVICE_UNAVAILABLE),
                                None,
                            ),
                            None,
                            None,
                        );
                        return;
                    }
                },
                None => None,
            };
            if body.is_empty() {
                if !write_direct_or_queue(
                    conn,
                    st,
                    stream,
                    PendingPart::contiguous(head, lease),
                    None,
                    completion,
                ) && used_qpack_dyn
                {
                    st.qpack_dyn.rollback_stream_ric(stream_id);
                }
            } else {
                let data_hdr = if has_data_hdr {
                    Bytes::new()
                } else {
                    let mut hdr = [0u8; 16];
                    let mut hdr_len = 0;
                    write_varint_fixed(&mut hdr, &mut hdr_len, 0x00);
                    write_varint_fixed(&mut hdr, &mut hdr_len, body.len() as u64);
                    Bytes::copy_from_slice(&hdr[..hdr_len])
                };
                let mut chunks = [head, data_hdr, body];
                let mut ss = conn.send_stream(stream);
                let mut sent = 0u64;
                let mut done = false;
                let mut stopped = false;
                let mut err_cancel = false;
                loop {
                    match ss.write_chunks(&mut chunks) {
                        Ok(written) => {
                            sent += written.bytes as u64;
                            if chunks[0].is_empty() && chunks[1].is_empty() && chunks[2].is_empty()
                            {
                                done = true;
                                break;
                            }
                            if written.bytes == 0 {
                                break;
                            }
                        }
                        Err(WriteError::Blocked) => break,
                        Err(WriteError::Stopped(_)) => {
                            stopped = true;
                            break;
                        }
                        Err(_) => {
                            err_cancel = true;
                            break;
                        }
                    }
                }
                if done {
                    let fin_accepted = ss.finish().is_ok();
                    count_sent(&completion, sent);
                    if let Some(completion) = completion {
                        completion.finish(if fin_accepted {
                            hj_core::ResponseEnd::Complete
                        } else {
                            hj_core::ResponseEnd::Cancelled
                        });
                    }
                    if fin_accepted
                        && stream.dir() == Dir::Bi
                        && stream.initiator() == quinn_proto::Side::Client
                    {
                        st.insert_response_fin(stream, ResponseFin::new(fin_coarse_now(), lease));
                    }
                } else if stopped {
                    if used_qpack_dyn && sent == 0 {
                        st.qpack_dyn.rollback_stream_ric(stream_id);
                    }
                    count_sent(&completion, sent);
                } else if err_cancel {
                    if used_qpack_dyn && sent == 0 {
                        st.qpack_dyn.rollback_stream_ric(stream_id);
                    }
                    count_sent(&completion, sent);
                    cancel_dispatched_request(st, stream);
                } else {
                    count_sent(&completion, sent);
                    credit(&completion, true);
                    let [head_rem, hdr_rem, body_rem] = chunks;
                    let non_empty = usize::from(!head_rem.is_empty())
                        + usize::from(!hdr_rem.is_empty())
                        + usize::from(!body_rem.is_empty());
                    let mut parts = std::collections::VecDeque::with_capacity(non_empty);
                    let mut single_lease = lease;
                    let shared_lease = if non_empty > 1 {
                        single_lease.take().map(Arc::new)
                    } else {
                        None
                    };
                    for chunk in [head_rem, hdr_rem, body_rem] {
                        if chunk.is_empty() {
                            continue;
                        }
                        let data = if let Some(shared) = shared_lease.as_ref() {
                            h3_bytes_with_lease(chunk, shared.clone())
                        } else {
                            leased_h3_bytes(chunk, single_lease.take())
                        };
                        parts.push_back(PendingPart::Contiguous { data, ack: None });
                    }
                    st.pending.insert(
                        stream,
                        PendingSend {
                            completion,
                            parts,
                            fin: true,
                            headers_on_wire: sent > 0,
                            stall: advance_send_stall(None, sent, true, Instant::now()),
                        },
                    );
                }
            }
            return;
        }
        // HEADERS of a streamed response: DATA chunks follow, so don't finish yet.
        CompletionKind::Head(head, completion, lease) => {
            st.pending.insert(
                stream,
                PendingSend {
                    completion,
                    parts: std::iter::once(PendingPart::contiguous(head, lease)).collect(),
                    fin: false,
                    headers_on_wire: false,
                    stall: None,
                },
            );
        }
        CompletionKind::Trailers { data, ack, lease } => {
            if let Some(entry) = st.pending.get_mut(&stream) {
                entry.parts.push_back(PendingPart::Contiguous {
                    data: leased_h3_bytes(data, lease),
                    ack: Some(ack),
                });
                entry.fin = true;
                st.request_cancellations.remove(&stream);
            }
        }
        // Append a DATA chunk to the open stream; `fin` marks the body complete. No live
        // pending entry ⇒ the stream was cancelled / its conn went away → drop the chunk.
        CompletionKind::Chunk {
            data,
            fin,
            ack,
            lease,
        } => match st.pending.get_mut(&stream) {
            Some(entry) => {
                if !data.is_empty() {
                    entry
                        .parts
                        .push_back(PendingPart::data_frame(data, ack, lease));
                }
                if fin {
                    entry.fin = true;
                    st.request_cancellations.remove(&stream);
                }
            }
            None => return,
        },
        // Mid-stream abort: reset the send stream rather than a clean finish, so the
        // peer sees the body was truncated (mirrors the H1 path).
        CompletionKind::Abort(code) => {
            st.request_cancellations.remove(&stream);
            st.remove_response_fin(stream);
            if let Some(mut pending) = st.pending.remove(&stream) {
                if !pending.headers_on_wire {
                    st.qpack_dyn.rollback_stream_ric(u64::from(stream));
                }
                if let Some(completion) = pending.completion.take() {
                    completion.finish(hj_core::ResponseEnd::Error);
                }
            }
            let _ = conn
                .send_stream(stream)
                .reset(quinn_proto::VarInt::from_u32(code));
            return;
        }
    }
    pump_stream(conn, st, stream); // write what the window allows; remainder pumps on Writable
}

/// Read every unfinished request stream into its buffer, retiring the ones that
/// are gone or refused, and return those that reached FIN. A forbidden frame closes
/// the connection (`st.rejected`), which ends the pass.
fn receive_request_streams(
    c: &mut quinn_proto::Connection,
    st: &mut H3State,
    now: Instant,
) -> Vec<StreamId> {
    let mut req_ids = std::mem::take(&mut st.readable_requests);
    let mut finished = Vec::new();
    for &id in &req_ids {
        let Some(req) = st.inflight_requests.get_mut(&id) else {
            // Reclaimed (stopped, expired or refused) since it was queued.
            continue;
        };
        let Some((request_limits, progress, fin_seen)) = req.snapshot.as_mut().map(|snapshot| {
            snapshot.read_queued = false;
            (snapshot.config.limits, snapshot.progress, req.fin_seen)
        }) else {
            // Internal invariant failure: never receive under a live-reloaded
            // policy chosen after this stream began. Reclaim and fail closed.
            reclaim_request(st, id);
            refuse_request_stream(c, st, id, RequestFrameError::Limit);
            continue;
        };
        if fin_seen {
            finished.push(id);
            continue;
        }
        let mut buffered = None;
        let (end, append) = for_each_stream_chunk(c, id, |bytes| {
            append_request_bytes(st, id, bytes, request_limits).map(|len| buffered = Some(len))
        });
        if end == ReadEnd::Gone {
            // Peer RESET_STREAM (or the stream is otherwise gone): reclaim the slot +
            // buffer now. Without this, a reset-without-FIN stream stays in `requests`
            // and its buffered bytes in `req_buf` until the whole connection drains —
            // a per-connection memory-exhaustion vector on the H3 path.
            reclaim_request(st, id);
            // Also retire the server's SEND half of this client-initiated BIDI stream.
            // quinn-proto reissues the remote-bidi MAX_STREAMS credit only when the stream is
            // FULLY freed, which for the recv half requires the send half to be finished/reset
            // too. A client that RESET_STREAMs its send side (our recv) WITHOUT STOP_SENDING our
            // send side would otherwise leave `self.send` holding the id forever — 256 such
            // recv-only resets exhaust max_concurrent_bidi_streams and wedge the connection.
            let _ = c
                .send_stream(id)
                .reset(quinn_proto::VarInt::from_u32(H3_REQUEST_CANCELLED));
            if let Some(error) = charge_request_cancel(st, now) {
                st.rejected = true;
                c.close(
                    now,
                    quinn_proto::VarInt::from_u32(error.code),
                    Bytes::from_static(error.reason),
                );
                break;
            }
            continue;
        }
        match append {
            Err(error @ (RequestFrameError::Unexpected | RequestFrameError::ExcessiveLoad)) => {
                reclaim_request(st, id);
                st.rejected = true;
                let (code, reason): (u32, &'static [u8]) = if error == RequestFrameError::Unexpected
                {
                    (
                        H3_FRAME_UNEXPECTED,
                        b"frame is forbidden on a request stream",
                    )
                } else {
                    (H3_EXCESSIVE_LOAD, b"request stream frames make no progress")
                };
                c.close(
                    now,
                    quinn_proto::VarInt::from_u32(code),
                    Bytes::from_static(reason),
                );
                break;
            }
            Err(error) => {
                reclaim_request(st, id);
                refuse_request_stream(c, st, id, error);
                continue;
            }
            Ok(()) => {}
        }
        if end == ReadEnd::Fin {
            finished.push(id);
        } else if let Some(buffered) = buffered
            && progress.is_some_and(|progress| progress.due(buffered as u64))
        {
            st.extend_request_deadline(id, buffered, now);
        }
    }
    // Keep the allocation for the next pass.
    req_ids.clear();
    if st.readable_requests.is_empty() {
        st.readable_requests = req_ids;
    }
    finished
}

/// Retire a request stream the receive path refused, closing both halves so
/// quinn-proto frees it and reissues the peer's MAX_STREAMS credit.
fn refuse_request_stream(
    c: &mut quinn_proto::Connection,
    st: &mut H3State,
    id: StreamId,
    error: RequestFrameError,
) {
    let code = match error {
        RequestFrameError::TooLarge | RequestFrameError::HeadersTooLarge => {
            // (#1049) As H1/H2 (#1014): a complete 413/431 rather than a reset the
            // client may retry with the whole request, then STOP_SENDING(H3_NO_ERROR) so
            // it stops sending and keeps the response (RFC 9114 §4.1). Dispatch waits
            // for FIN, so no response has started on this stream.
            let _ = c
                .recv_stream(id)
                .stop(quinn_proto::VarInt::from_u32(H3_NO_ERROR));
            let response = if error == RequestFrameError::TooLarge {
                h3_payload_too_large()
            } else {
                h3_error(http::StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE)
            };
            queue_final_response(c, st, id, response);
            return;
        }
        RequestFrameError::Malformed => H3_MESSAGE_ERROR,
        RequestFrameError::ExcessiveLoad => H3_EXCESSIVE_LOAD,
        RequestFrameError::Limit | RequestFrameError::Unexpected => H3_REQUEST_CANCELLED,
    };
    let code = quinn_proto::VarInt::from_u32(code);
    let _ = c.recv_stream(id).stop(code);
    let _ = c.send_stream(id).reset(code);
}

/// Single-threaded completion queue shared between monoio request tasks and the
/// H3 endpoint actor on the same core. Eliminates `flume`'s cross-thread
/// spinlock and atomic RMWs on every non-F1 request and UDP wakeup.
struct LocalCompInner {
    queue: std::collections::VecDeque<Completion>,
    rx_waker: Option<std::task::Waker>,
    tx_wakers: std::collections::VecDeque<SenderSlot>,
    capacity: usize,
    rx_closed: bool,
}

// One slot per blocked send, allocated only when the queue fills. Different
// futures can share a task waker, and one future can be polled by a new task.
// Taking the waker marks a slot selected before the task is woken.
type SenderSlot = std::rc::Rc<std::cell::Cell<Option<std::task::Waker>>>;

impl LocalCompInner {
    fn next_sender(&mut self) -> Option<std::task::Waker> {
        self.tx_wakers.pop_front().and_then(|slot| slot.take())
    }
}

struct SendWait<'a> {
    tx: &'a LocalCompTx,
    slot: Option<SenderSlot>,
}

impl SendWait<'_> {
    fn register(&mut self, inner: &mut LocalCompInner, waker: &std::task::Waker) {
        let slot = self.slot.get_or_insert_with(SenderSlot::default);
        if slot.replace(Some(waker.clone())).is_none() {
            inner.tx_wakers.push_back(slot.clone());
        }
    }

    // A spurious poll may win a slot before this sender's wake. Unlink its
    // registration in that case as well as on cancellation.
    fn unlink(&mut self, inner: &mut LocalCompInner) -> bool {
        let Some(slot) = self.slot.take() else {
            return false;
        };
        if slot.take().is_some() {
            inner
                .tx_wakers
                .retain(|other| !std::rc::Rc::ptr_eq(other, &slot));
            false
        } else {
            true
        }
    }
}

impl Drop for SendWait<'_> {
    fn drop(&mut self) {
        if self.slot.is_none() {
            return;
        }
        let wake = {
            let mut inner = self.tx.0.borrow_mut();
            // A selected sender may be cancelled before being polled. Pass
            // that notification on if the space is still available.
            if !inner.rx_closed && self.unlink(&mut inner) && inner.queue.len() < inner.capacity {
                inner.next_sender()
            } else {
                None
            }
        };
        if let Some(waker) = wake {
            waker.wake();
        }
    }
}

#[derive(Clone)]
struct LocalCompTx(std::rc::Rc<std::cell::RefCell<LocalCompInner>>);

struct LocalCompRx(std::rc::Rc<std::cell::RefCell<LocalCompInner>>);

fn local_comp_channel(capacity: usize) -> (LocalCompTx, LocalCompRx) {
    let inner = std::rc::Rc::new(std::cell::RefCell::new(LocalCompInner {
        queue: std::collections::VecDeque::with_capacity(capacity.min(256)),
        rx_waker: None,
        tx_wakers: std::collections::VecDeque::new(),
        capacity,
        rx_closed: false,
    }));
    (LocalCompTx(std::rc::Rc::clone(&inner)), LocalCompRx(inner))
}

impl LocalCompTx {
    fn send_async(
        &self,
        item: Completion,
    ) -> impl std::future::Future<Output = Result<(), ()>> + '_ {
        let mut item = Some(item);
        let mut wait = SendWait {
            tx: self,
            slot: None,
        };
        std::future::poll_fn(move |cx| {
            let wake_rx = {
                let mut inner = self.0.borrow_mut();
                if inner.rx_closed {
                    return std::task::Poll::Ready(Err(()));
                }
                if inner.queue.len() < inner.capacity {
                    wait.unlink(&mut inner);
                    if let Some(val) = item.take() {
                        inner.queue.push_back(val);
                    }
                    inner.rx_waker.take()
                } else {
                    wait.register(&mut inner, cx.waker());
                    return std::task::Poll::Pending;
                }
            };
            if let Some(w) = wake_rx {
                w.wake();
            }
            std::task::Poll::Ready(Ok(()))
        })
    }
}

impl LocalCompRx {
    #[inline]
    fn is_empty(&self) -> bool {
        self.0.borrow().queue.is_empty()
    }

    #[inline]
    fn try_recv(&self) -> Result<Completion, ()> {
        let (item, wake_tx) = {
            let mut inner = self.0.borrow_mut();
            match inner.queue.pop_front() {
                Some(c) => (Some(c), inner.next_sender()),
                None => (None, None),
            }
        };
        if let Some(w) = wake_tx {
            w.wake();
        }
        item.ok_or(())
    }

    fn recv_async(&self) -> impl std::future::Future<Output = Result<Completion, ()>> + '_ {
        std::future::poll_fn(move |cx| {
            let (item, wake_tx) = {
                let mut inner = self.0.borrow_mut();
                if let Some(c) = inner.queue.pop_front() {
                    (Some(c), inner.next_sender())
                } else {
                    inner.rx_waker = Some(cx.waker().clone());
                    return std::task::Poll::Pending;
                }
            };
            if let Some(w) = wake_tx {
                w.wake();
            }
            std::task::Poll::Ready(Ok(item.expect("popped above")))
        })
    }
}

impl Drop for LocalCompRx {
    fn drop(&mut self) {
        let waiters = {
            let mut inner = self.0.borrow_mut();
            inner.rx_closed = true;
            std::mem::take(&mut inner.tx_wakers)
        };
        for slot in waiters {
            if let Some(waker) = slot.take() {
                waker.wake();
            }
        }
    }
}

/// Drive ONE connection: service its I/O, spawn a task per finished request (QPACK decode +
/// bridge dispatch to PHP/pipeline + response encode → handed back over `comp_tx`, so a slow
/// request never head-of-line-blocks other streams/connections), then flush. Backpressure: at
/// `MAX_INFLIGHT_PER_CORE`, shed a 503. A received datagram affects exactly ONE connection, so
/// the loop drives only that handle — O(1) per packet, not O(conns) (the latter collapsed
/// large-transfer throughput to ~0.34× tokio/quinn).
#[allow(clippy::too_many_arguments)]
async fn drive_one_conn(
    udp: &IoUringDatagram,
    endpoint: &mut Endpoint,
    conns: &mut FxConnMap<quinn_proto::Connection>,
    h3: &mut FxConnMap<H3State>,
    hd: ConnectionHandle,
    now: Instant,
    local: SocketAddr,
    bridge: &std::rc::Rc<Bridge>,
    inflight: &std::rc::Rc<std::cell::Cell<usize>>,
    comp_tx: &LocalCompTx,
    comp_rx: &LocalCompRx,
    other_work: &mut FxConnSet,
    fallback_request_config: H3RequestConfig,
    other_connections: bool,
    accepting_requests: bool,
    tx_scratch: &mut Vec<u8>,
) -> bool {
    let Some(conn) = conns.get_mut(&hd) else {
        return false;
    };
    if !h3.contains_key(&hd) {
        h3.insert(hd, H3State::default());
    }
    let Some(st) = h3.get_mut(&hd) else {
        return false;
    };
    let previous_index = st.next_request_stream_index;
    service_conn(
        endpoint,
        conn,
        st,
        hd,
        now,
        accepting_requests,
        fallback_request_config,
    );
    if st.rejected {
        cancel_all_dispatched_requests(st);
        reclaim_buffered_requests(st);
        return flush_conn_with_mode(udp, conns, hd, now, tx_scratch, FlushMode::Coalesce).await;
    }
    let epoch = st.epoch;
    let client_auth = st.client_auth;
    let flush_mode = FlushMode::for_requests(
        st.next_request_stream_index != previous_index,
        conn,
        &mut st.coalesce_requests,
    );

    // Bound one busy connection without penalizing an uncontended transfer.
    // Quinn still owns pacing, congestion credit and retransmission.
    static MIXED: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    let limit = *MIXED.get_or_init(|| {
        match std::env::var("HJ_H3_MIXED_DATAGRAMS")
            .ok()
            .and_then(|s| s.parse().ok())
        {
            Some(n @ (8 | 12 | 16 | 20 | 24 | 32)) => n,
            _ => 0,
        }
    });
    let flush_mode = if limit == 0 {
        flush_mode.with_contention(other_connections, SHARED_TX_DATAGRAMS)
    } else {
        flush_mode.with_contention(
            other_connections || conn.streams().remote_open_streams(Dir::Bi) > 1,
            limit,
        )
    };

    // A live connection can receive traffic on other streams forever, so QUIC's
    // connection-wide idle timer cannot bound an unfinished request. Expire these
    // streams independently and reset both halves to return MAX_STREAMS credit.
    for id in reclaim_expired_requests(st, now) {
        let code = quinn_proto::VarInt::from_u32(H3_REQUEST_CANCELLED);
        let _ = conn.recv_stream(id).stop(code);
        let _ = conn.send_stream(id).reset(code);
    }
    // QUIC's idle timer restarts on any peer packet (a PING), so it cannot bound a
    // response the peer starves of flow-control credit.
    st.send_stall_timeout = fallback_request_config.timeout;
    for id in reclaim_stalled_sends(st, now, |id| {
        conn.send_stream(id).acknowledged_offset().ok()
    }) {
        let _ = conn
            .send_stream(id)
            .reset(quinn_proto::VarInt::from_u32(H3_REQUEST_CANCELLED));
    }
    let finished = receive_request_streams(conn, st, now);
    if st.rejected {
        for id in finished {
            reclaim_request(st, id);
        }
        cancel_all_dispatched_requests(st);
        reclaim_buffered_requests(st);
        return flush_conn_with_mode(udp, conns, hd, now, tx_scratch, FlushMode::Coalesce).await;
    }
    let mut inline_budget = InlineBudget::default();
    for id in finished {
        let TakenRequest {
            body: req_body,
            frames: req_frames,
            lease: body_lease,
            snapshot: request_snapshot,
            raw_memo_probed,
        } = take_request_for_dispatch(st, id);
        let req_charge = req_frames.charged;
        let Some(request_snapshot) = request_snapshot else {
            release_request_charge(st, req_charge);
            let code = quinn_proto::VarInt::from_u32(H3_REQUEST_CANCELLED);
            let _ = conn.recv_stream(id).stop(code);
            let _ = conn.send_stream(id).reset(code);
            continue;
        };
        // Immutable handshake peer address (never an unvalidated migrated IP);
        // defer cloning `sni`/`tls` until after the inline raw-QPACK memo check.
        let peer = st.handshake_peer.unwrap_or_else(|| conn.remote_address());
        let has_client_cert = st.client_leaf.is_some();
        if inflight.get() >= MAX_INFLIGHT_PER_CORE {
            // Backpressure: shed inline rather than spawning (bounds RAM under a flood).
            queue_final_response(
                conn,
                st,
                id,
                h3_error(http::StatusCode::SERVICE_UNAVAILABLE),
            );
            release_request_charge(st, req_charge);
            continue;
        }
        // B1+B2 fast path: for repeated bodiless GET requests whose raw QPACK
        // field section matches a previously validated fast-memo entry on this
        // core, write the response directly into QUIC without QPACK decoding,
        // `http::Request`/`HeaderMap` allocation, `Recycled<F>` boxing, or
        // `flume` completion-channel hops.
        if !raw_memo_probed
            && let Some(raw_field) = req_frames.raw_bodiless_field(req_body.is_empty())
            && let Some(listener_name) = st
                .request_engine
                .as_ref()
                .filter(|e| e.allows_inline())
                .map(H3RequestEngine::listener_name_arc)
            && !(client_auth.required()
                && !has_client_cert
                && !hj_core::is_trusted_internal_peer(peer.ip()))
            && let Some(ref snapshot) = request_snapshot.generation
        {
            let peer_max_fields = st.peer_max_field_section_size.get();
            let mut served_inline = false;
            let started = hj_core::timing::probe_start();
            crate::pipeline::probe_borrowed_h3_raw_memo(
                &snapshot.0,
                &listener_name,
                peer.ip(),
                client_auth.requested(),
                has_client_cert,
                raw_field,
                now,
                &mut |shared_headers, body, date_override| {
                    if let Some(max_fields) = peer_max_fields
                        && cached_h3_shared_field_section_size(shared_headers) > max_fields
                    {
                        return false;
                    }
                    if write_h3_memo_hit_direct(conn, st, id, shared_headers, body, date_override) {
                        if let Some(done) = snapshot.0.telemetry.borrowed_path(
                            hj_core::Proto::Http3,
                            started,
                            body.len(),
                        ) {
                            if let Some(entry) = st.pending.get_mut(&id) {
                                if let Some(t) = done.trace() {
                                    t.credit(true);
                                }
                                entry.completion = Some(done);
                            } else if st.response_fins.contains_key(&id) {
                                done.mark_written();
                                done.finish(hj_core::ResponseEnd::Complete);
                            } else {
                                done.finish(hj_core::ResponseEnd::Cancelled);
                            }
                        }
                        served_inline = true;
                        true
                    } else {
                        false
                    }
                },
            );
            if served_inline {
                request_engine::record_on_core_response();
                release_request_charge(st, req_charge);
                continue;
            }
        }
        // SERVER_ADDR is the interface the client reached, not a wildcard bind (the
        // TCP paths take it from getsockname; QUIC from the datagram's IP_PKTINFO).
        let local = request_local_addr(local, conn.local_ip());
        let sni = st.server_name.clone();
        let tls = st.tls.clone();
        inflight.set(inflight.get() + 1);
        let guard = InflightGuard(inflight.clone());
        let charge = RequestChargeGuard {
            total: st.total_req_bytes.clone(),
            bytes: req_charge,
        };
        let egress_budget = st.egress_budget.clone();
        let shutdown = st.shutdown.clone();
        let peer_max_field_section = st.peer_max_field_section_size.clone();
        let bridge = std::rc::Rc::clone(bridge);
        let tx = comp_tx.clone();
        let request_limits = request_snapshot.config.limits;
        let request_generation = request_snapshot.generation;
        let request_engine = st.request_engine.clone();
        let handler = crate::pipeline::h3_pages::adaptive().then(|| st.enter_handler());
        let inline = req_body.is_empty()
            && request_engine
                .as_ref()
                .is_some_and(H3RequestEngine::allows_inline);
        // spawn() is synchronous (no await) — `st`'s borrow of `h3` is not held across an await.
        let work = async move {
            let _g = guard; // frees the in-flight slot on completion / drop / panic
            let (_active, stream_load) = handler.unzip();
            let send = |kind| {
                tx.send_async(Completion {
                    conn: hd,
                    stream: id,
                    epoch,
                    kind,
                })
            };
            let outcome = handle_h3_request(
                req_frames,
                req_body,
                body_lease,
                has_client_cert,
                tls,
                sni,
                peer,
                local,
                &bridge,
                client_auth,
                request_limits,
                request_generation,
                request_engine
                    .as_ref()
                    .map(|engine| (engine, stream_load.unwrap_or_default())),
                egress_budget.clone(),
                peer_max_field_section,
            )
            .await;
            drop(charge);
            let _ = async {
                let H3Outcome { body, completion } = outcome;
                match body {
                    H3Body::Full { data, lease } => {
                        send(CompletionKind::Full(data, completion, lease))
                            .await
                            .map_err(|_| ())?;
                    }
                    H3Body::Buffered { head, body, lease } => {
                        send(CompletionKind::Buffered {
                            head,
                            body,
                            completion,
                            lease,
                        })
                        .await
                        .map_err(|_| ())?;
                    }
                    H3Body::DynamicBuffered {
                        status,
                        headers,
                        body,
                        egress_budget,
                    } => {
                        send(CompletionKind::DynamicBuffered {
                            status,
                            headers,
                            body,
                            egress_budget,
                            completion,
                        })
                        .await
                        .map_err(|_| ())?;
                    }
                    H3Body::Frames(frames) => {
                        let H3FramesBody {
                            head,
                            head_lease,
                            mut rx,
                            max_fields,
                        } = *frames;
                        send(CompletionKind::Head(head, completion, head_lease))
                            .await
                            .map_err(|_| ())?;
                        let chunk_ack = LocalChunkAck::new();
                        let mut stopping = false;
                        loop {
                            let next = match &shutdown {
                                Some(shutdown) => {
                                    super::next_stream_chunk(&mut rx, shutdown, &mut stopping).await
                                }
                                None => Ok(rx.recv().await),
                            };
                            let envelope = match next {
                                Ok(Some(Ok(envelope))) => envelope,
                                Ok(None) => {
                                    send(CompletionKind::Chunk {
                                        data: Bytes::new(),
                                        fin: true,
                                        ack: None,
                                        lease: None,
                                    })
                                    .await
                                    .map_err(|_| ())?;
                                    break;
                                }
                                _ => {
                                    send(CompletionKind::Abort(H3_INTERNAL_ERROR))
                                        .await
                                        .map_err(|_| ())?;
                                    break;
                                }
                            };
                            let ack = chunk_ack.tx();
                            let terminal = envelope.frame.is_trailers();
                            let (data, trailers) = match envelope.frame.into_data() {
                                Ok(data) => (data, false),
                                Err(frame) => {
                                    let fields = frame.into_trailers().map_err(|_| ())?;
                                    if hj_core::trailers::validate_trailers(&fields, max_fields)
                                        .is_err()
                                    {
                                        send(CompletionKind::Abort(H3_INTERNAL_ERROR))
                                            .await
                                            .map_err(|_| ())?;
                                        break;
                                    }
                                    let encoded = Bytes::from(encode_h3_trailers_frame(&fields));
                                    let data = match envelope.trailer_lease {
                                        Some(lease) => {
                                            crate::uring::bridge::leased_bytes(encoded, lease)
                                        }
                                        None => encoded,
                                    };
                                    (data, true)
                                }
                            };
                            let lease = match egress_budget.as_ref() {
                                Some(budget) => match budget.reserve(data.len().saturating_add(16))
                                {
                                    Some(lease) => Some(lease),
                                    None => {
                                        send(CompletionKind::Abort(H3_INTERNAL_ERROR))
                                            .await
                                            .map_err(|_| ())?;
                                        break;
                                    }
                                },
                                None => None,
                            };
                            let item = if trailers {
                                CompletionKind::Trailers { data, ack, lease }
                            } else {
                                CompletionKind::Chunk {
                                    data,
                                    fin: false,
                                    ack: Some(ack),
                                    lease,
                                }
                            };
                            send(item).await.map_err(|_| ())?;
                            chunk_ack.wait().await?;
                            if terminal {
                                break;
                            }
                        }
                    }
                    H3Body::Stream {
                        head,
                        head_lease,
                        mut rx,
                    } => {
                        // The driver is the sole stream writer: send the HEADERS, then forward each
                        // DATA chunk in order. Each chunk is acknowledged only after QUIC drains it.
                        send(CompletionKind::Head(head, completion, head_lease))
                            .await
                            .map_err(|_| ())?;
                        let chunk_ack = LocalChunkAck::new();
                        let mut stopping = false;
                        loop {
                            let next = match &shutdown {
                                Some(shutdown) => {
                                    super::next_stream_chunk(&mut rx, shutdown, &mut stopping).await
                                }
                                None => Ok(rx.recv().await),
                            };
                            let Ok(next) = next else {
                                send(CompletionKind::Abort(H3_REQUEST_CANCELLED))
                                    .await
                                    .map_err(|_| ())?;
                                break;
                            };
                            match next {
                                Some(Ok(chunk)) => {
                                    if chunk.is_empty() {
                                        continue;
                                    }
                                    let ack_tx = chunk_ack.tx();
                                    let lease = match egress_budget.as_ref() {
                                        Some(budget) => {
                                            let Some(lease) =
                                                budget.reserve(chunk.len().saturating_add(16))
                                            else {
                                                send(CompletionKind::Abort(H3_INTERNAL_ERROR))
                                                    .await
                                                    .map_err(|_| ())?;
                                                break;
                                            };
                                            Some(lease)
                                        }
                                        None => None,
                                    };
                                    send(CompletionKind::Chunk {
                                        data: chunk,
                                        fin: false,
                                        ack: Some(ack_tx),
                                        lease,
                                    })
                                    .await
                                    .map_err(|_| ())?;
                                    chunk_ack.wait().await?;
                                }
                                Some(Err(())) => {
                                    send(CompletionKind::Abort(H3_INTERNAL_ERROR))
                                        .await
                                        .map_err(|_| ())?;
                                    break;
                                }
                                None => {
                                    send(CompletionKind::Chunk {
                                        data: Bytes::new(),
                                        fin: true,
                                        ack: None,
                                        lease: None,
                                    })
                                    .await
                                    .map_err(|_| ())?;
                                    break;
                                }
                            }
                        }
                    }
                }
                Ok::<(), ()>(())
            }
            .await;
        };
        // The inline attempt polls once and returns without yielding the
        // driver. Register the slot before processing any queued completions
        // or peer events, even when all work has finished during that poll.
        let token = match dispatch_work(work, inline, &mut inline_budget) {
            scheduling::Dispatch::Spawned(cancel) => Some(cancel),
            scheduling::Dispatch::Inline(future) => scheduling::inline_recycled(future).await,
        };
        st.request_cancellations.insert(id, token);
    }
    // Requests that finished inline above already sit in the completion channel.
    // Writing them now lets their responses leave in this flush rather than an
    // ACK-only datagram now and the responses only after the whole pump. The
    // channel is drained in order, so a stream's completions keep their order.
    for _ in 0..MAX_COMPLETION_DRAIN_BATCH {
        let Ok(c) = comp_rx.try_recv() else {
            break;
        };
        let owner = c.conn;
        write_completion(conns, h3, c);
        if owner != hd {
            other_work.insert(owner);
        }
    }
    flush_conn_with_mode(udp, conns, hd, now, tx_scratch, flush_mode).await
}

/// recvmmsg slots: fixed, initialized storage the kernel writes into on every pass.
/// Nothing handed to quinn-proto ever borrows from them (see [`received_segments`]).
type RecvSlots = [Vec<u8>; GRO_BATCH];

fn recv_slots() -> RecvSlots {
    std::array::from_fn(|_| vec![0u8; MAX_DATAGRAM])
}

fn recv_iovecs(slots: &mut RecvSlots) -> [std::io::IoSliceMut<'_>; GRO_BATCH] {
    slots.each_mut().map(|slot| std::io::IoSliceMut::new(slot))
}

/// Copy one received message out of its slot as one exact-size buffer per GRO
/// segment (`stride` 0 = not coalesced). quinn-proto retains received CRYPTO and
/// STREAM frames as slices of the datagram it is handed but charges only the packet
/// payload, so a datagram sharing a larger allocation (the 64 KiB slot, or the
/// coalesced message) let a peer pin that whole allocation per tiny packet (#1046).
#[cfg_attr(not(test), allow(dead_code))]
fn received_segments(message: &[u8], stride: usize) -> impl Iterator<Item = BytesMut> + '_ {
    let stride = if stride == 0 { message.len() } else { stride };
    message.chunks(stride.max(1)).map(BytesMut::from)
}

/// `#1046`-safe per-worker reclaimable RX packet arena.
///
/// Stages one UDP packet at a time into a size-matched `BytesMut` (`128 B`,
/// `256 B`, `512 B`, `1024 B`, or `1536 B` — zero gaps across `1..=1536 B`)
/// via `split_to(seg.len())`. Immediately after `endpoint.handle` /
/// `conn.handle_event` finishes:
/// - For ACK / MAX_DATA / PING / dropped packets, `quinn-proto` has already
///   dropped the buffer, so `BytesMut::try_reclaim` recovers the backing at
///   offset 0 in O(1) with **zero heap allocations**.
/// - If `quinn-proto` retained a `CRYPTO`/`STREAM` slice (`try_reclaim` returns
///   `false`), our tail handle is immediately dropped so that retained packet is
///   the sole owner of its bounded allocation (never sharing across packets and
///   never pinning a 64 KiB `RecvSlots` or GRO buffer).
const RX_RING_SLOTS: usize = 32;

struct RxPacketArena {
    b128: BytesMut,
    b256: [BytesMut; RX_RING_SLOTS],
    b256_next: usize,
    b256_dirty: u32,
    b512: BytesMut,
    b1024: BytesMut,
    b1536: [BytesMut; RX_RING_SLOTS],
    b1536_next: usize,
    b1536_dirty: u32,
    /// Bitmask of single-slot buckets staged since the last `reclaim_dirty()` pass.
    dirty_mask: u8,
}

impl Default for RxPacketArena {
    fn default() -> Self {
        Self {
            b128: BytesMut::new(),
            b256: std::array::from_fn(|_| BytesMut::new()),
            b256_next: 0,
            b256_dirty: 0,
            b512: BytesMut::new(),
            b1024: BytesMut::new(),
            b1536: std::array::from_fn(|_| BytesMut::new()),
            b1536_next: 0,
            b1536_dirty: 0,
            dirty_mask: 0,
        }
    }
}

impl RxPacketArena {
    #[inline]
    fn stage(&mut self, seg: &[u8]) -> BytesMut {
        let len = seg.len();
        if len == 0 {
            return BytesMut::new();
        }
        if len <= 256 && len > 128 {
            let idx = self.b256_next & (RX_RING_SLOTS - 1);
            self.b256_next = self.b256_next.wrapping_add(1);
            let slot = &mut self.b256[idx];
            if slot.capacity() < len && !slot.try_reclaim(256) {
                *slot = BytesMut::with_capacity(256);
            }
            self.b256_dirty |= 1u32 << idx;
            slot.clear();
            slot.extend_from_slice(seg);
            return slot.split_to(len);
        }
        if len > 1024 && len <= 1536 {
            let idx = self.b1536_next & (RX_RING_SLOTS - 1);
            self.b1536_next = self.b1536_next.wrapping_add(1);
            let slot = &mut self.b1536[idx];
            if slot.capacity() < len && !slot.try_reclaim(1536) {
                *slot = BytesMut::with_capacity(1536);
            }
            self.b1536_dirty |= 1u32 << idx;
            slot.clear();
            slot.extend_from_slice(seg);
            return slot.split_to(len);
        }
        let (slot, cap, bit) = if len <= 128 {
            (&mut self.b128, 128usize, 1u8 << 0)
        } else if len <= 512 {
            (&mut self.b512, 512usize, 1u8 << 2)
        } else if len <= 1024 {
            (&mut self.b1024, 1024usize, 1u8 << 3)
        } else {
            return BytesMut::from(seg);
        };
        if slot.capacity() < len && !slot.try_reclaim(cap) {
            *slot = BytesMut::with_capacity(cap);
        }
        self.dirty_mask |= bit;
        slot.clear();
        slot.extend_from_slice(seg);
        slot.split_to(len)
    }

    #[inline]
    fn reclaim_dirty(&mut self) {
        let mask = self.dirty_mask;
        if mask != 0 {
            self.dirty_mask = 0;
            let check = |bit: u8, slot: &mut BytesMut, cap: usize| {
                if mask & bit != 0 && !slot.try_reclaim(cap) {
                    *slot = BytesMut::new();
                }
            };
            check(1 << 0, &mut self.b128, 128);
            check(1 << 2, &mut self.b512, 512);
            check(1 << 3, &mut self.b1024, 1024);
        }
        let mut d256 = self.b256_dirty;
        if d256 != 0 {
            self.b256_dirty = 0;
            while d256 != 0 {
                let idx = d256.trailing_zeros() as usize;
                d256 &= d256 - 1;
                if !self.b256[idx].try_reclaim(256) {
                    self.b256[idx] = BytesMut::new();
                }
            }
        }
        let mut d1536 = self.b1536_dirty;
        if d1536 != 0 {
            self.b1536_dirty = 0;
            while d1536 != 0 {
                let idx = d1536.trailing_zeros() as usize;
                d1536 &= d1536 - 1;
                if !self.b1536[idx].try_reclaim(1536) {
                    self.b1536[idx] = BytesMut::new();
                }
            }
        }
    }
}

thread_local! {
    static RX_PACKET_ARENA: std::cell::RefCell<RxPacketArena> =
        std::cell::RefCell::new(RxPacketArena::default());
}

#[inline]
fn stage_rx_segment(seg: &[u8]) -> BytesMut {
    RX_PACKET_ARENA.with(|arena| arena.borrow_mut().stage(seg))
}

#[inline]
fn reclaim_rx_arena() {
    RX_PACKET_ARENA.with(|arena| arena.borrow_mut().reclaim_dirty());
}

/// Process one received UDP datagram (potentially GRO-coalesced into multiple
/// QUIC packets separated by `stride`) and merge affected connections into `affected`.
#[allow(clippy::too_many_arguments)]
async fn handle_received_datagram(
    udp: &IoUringDatagram,
    addr: SocketAddr,
    dst_ip: Option<std::net::IpAddr>,
    pecn: Option<quinn_proto::EcnCodepoint>,
    message: &[u8],
    stride: usize,
    scratch: &mut Vec<u8>,
    endpoint: &mut Endpoint,
    conns: &mut FxConnMap<quinn_proto::Connection>,
    h3: &mut FxConnMap<H3State>,
    epoch_ctr: &mut u64,
    handshakes: &Arc<AtomicU64>,
    runtime: &H3RuntimeConfig,
    policy: &QuicServerPolicy,
    accepting_connections: bool,
    now: Instant,
    affected: &mut FxConnSet,
) {
    let stride = if stride == 0 { message.len() } else { stride };
    udp.watch_merged(message, stride);
    for raw_seg in message.chunks(stride.max(1)) {
        let seg = stage_rx_segment(raw_seg);
        scratch.clear();
        if let Some(ev) = endpoint.handle(now, addr, dst_ip, pecn, seg, scratch) {
            match ev {
                DatagramEvent::Response(t) => {
                    send_endpoint_datagram(udp, &scratch[..t.size], t.destination, t.src_ip).await;
                }
                DatagramEvent::NewConnection(incoming) => {
                    scratch.clear();
                    // Publication can race a worker asleep in the readiness wait.
                    // Only new admissions need to refresh stale policy; established
                    // connections keep their original serving and trust snapshots.
                    let refreshed;
                    let (policy, replacement_config) =
                        if accepting_connections && !policy.is_current() {
                            refreshed = runtime
                                .policy_reload
                                .as_ref()
                                .map(QuicReloadHandle::load_full);
                            let Some(latest) =
                                refreshed.as_deref().filter(|latest| latest.is_current())
                            else {
                                // The application and TLS policy stores have not both
                                // reached this worker. Let the client retransmit its Initial.
                                endpoint.ignore(incoming);
                                continue;
                            };
                            endpoint.set_server_config(Some(latest.config.clone()));
                            // Quinn captured the former config when it decoded this
                            // Initial. Apply the matching replacement explicitly.
                            (latest, Some(latest.config.clone()))
                        } else {
                            (policy, None)
                        };
                    match admit_incoming(
                        endpoint,
                        incoming,
                        now,
                        scratch,
                        accepting_connections,
                        runtime,
                        handshakes,
                        replacement_config,
                    ) {
                        Admission::Accepted(handle, conn, slot, source) => {
                            *epoch_ctr += 1;
                            let peer = conn.remote_address();
                            conns.insert(handle, conn);
                            let mut state =
                                runtime.accepted_state_with_policy(slot, now, *epoch_ctr, policy);
                            state.source_handshake = source;
                            state.handshake_peer = Some(peer);
                            state.last_checked_peer_ip = Some(peer.ip());
                            h3.insert(handle, state);
                            affected.insert(handle);
                        }
                        Admission::Transmit(transmit) => {
                            send_endpoint_datagram(
                                udp,
                                &scratch[..transmit.size],
                                transmit.destination,
                                transmit.src_ip,
                            )
                            .await;
                        }
                        Admission::Dropped => {}
                    }
                }
                DatagramEvent::ConnectionEvent(handle, cev) => {
                    if let Some(conn) = conns.get_mut(&handle) {
                        conn.handle_event(cev);
                        affected.insert(handle);
                    }
                }
            }
        }
    }
}

/// Non-blocking GRO drain: pull up to [`MAX_RECV_DRAIN_BATCHES`] batches (recvmmsg into
/// reused slots, GRO-coalesced, split by `stride`), feed quinn-proto, and merge affected
/// connections into the caller's pending work. Include absolute request deadlines that
/// became due during the bounded drain so the caller drives them immediately.
#[allow(clippy::too_many_arguments)]
async fn recv_drain(
    udp: &IoUringDatagram,
    recv_bufs: &mut Option<Box<RecvSlots>>,
    recv_metas: &mut [quinn_udp::RecvMeta; GRO_BATCH],
    scratch: &mut Vec<u8>,
    endpoint: &mut Endpoint,
    conns: &mut FxConnMap<quinn_proto::Connection>,
    h3: &mut FxConnMap<H3State>,
    deadlines: &mut ConnectionDeadlineIndex,
    epoch_ctr: &mut u64,
    handshakes: &Arc<AtomicU64>,
    runtime: &H3RuntimeConfig,
    policy: &QuicServerPolicy,
    accepting_connections: bool,
    now: Instant,
    affected: &mut FxConnSet,
) {
    let recv_bufs = recv_bufs.get_or_insert_with(|| Box::new(recv_slots()));
    let mut completed_batches = 0;
    loop {
        let nmsg = {
            let mut iov = recv_iovecs(recv_bufs);
            match udp.recv(&mut iov, recv_metas) {
                Ok(n) => n,
                Err(_) => break, // WouldBlock (drained) or error → stop
            }
        };
        if nmsg == 0 {
            break;
        }
        completed_batches += 1;
        for (meta, buf) in recv_metas.iter().zip(recv_bufs.iter()).take(nmsg) {
            let Some(message) = buf.get(..meta.len) else {
                continue;
            };
            let pecn = meta
                .ecn
                .and_then(|e| quinn_proto::EcnCodepoint::from_bits(e as u8));
            handle_received_datagram(
                udp,
                meta.addr,
                meta.dst_ip,
                pecn,
                message,
                meta.stride,
                scratch,
                endpoint,
                conns,
                h3,
                epoch_ctr,
                handshakes,
                runtime,
                policy,
                accepting_connections,
                now,
                affected,
            )
            .await;
        }
        if !recv_drain_should_continue(completed_batches, nmsg) {
            break; // short batch drained the socket; full batches stop at the cooperative cap
        }
    }
    deadlines.extend_due(affected, Instant::now());
}

/// Drain incoming UDP datagrams: prefers already-reaped `IORING_OP_RECVMSG_MULTI`
/// completions from the `ProvidedBufRing` with zero `recvmmsg` syscalls, falling
/// back to `recv_drain` only when multishot is inactive or terminates (e.g. ENOBUFS).
#[allow(clippy::too_many_arguments)]
async fn drain_rx(
    udp: &IoUringDatagram,
    pbuf_ring: Option<&std::rc::Rc<monoio::buf_ring::ProvidedBufRing>>,
    recv_multi: &mut Option<monoio::buf_ring::RecvMsgMultiStream>,
    max_multi: usize,
    recv_bufs: &mut Option<Box<RecvSlots>>,
    recv_metas: &mut [quinn_udp::RecvMeta; GRO_BATCH],
    scratch: &mut Vec<u8>,
    endpoint: &mut Endpoint,
    conns: &mut FxConnMap<quinn_proto::Connection>,
    h3: &mut FxConnMap<H3State>,
    deadlines: &mut ConnectionDeadlineIndex,
    epoch_ctr: &mut u64,
    handshakes: &Arc<AtomicU64>,
    runtime: &H3RuntimeConfig,
    policy: &QuicServerPolicy,
    accepting_connections: bool,
    now: Instant,
    affected: &mut FxConnSet,
) {
    if recv_multi.is_some() {
        let mut rearm_needed = false;
        let mut recycled_any = false;
        for _ in 0..max_multi {
            let Some(next) = recv_multi.as_mut().and_then(|s| s.try_next_msg()) else {
                break;
            };
            match next {
                Ok(Some(lease)) => {
                    let parsed = recv_multi
                        .as_ref()
                        .and_then(|s| datagram::parse_recvmsg_multi(&lease, s.msghdr()));
                    if let Some(p) = parsed {
                        handle_received_datagram(
                            udp,
                            p.addr,
                            p.dst_ip,
                            p.ecn,
                            p.payload,
                            p.stride,
                            scratch,
                            endpoint,
                            conns,
                            h3,
                            epoch_ctr,
                            handshakes,
                            runtime,
                            policy,
                            accepting_connections,
                            now,
                            affected,
                        )
                        .await;
                    }
                    lease.recycle_deferred();
                    recycled_any = true;
                }
                Ok(None) | Err(_) => {
                    rearm_needed = true;
                    break;
                }
            }
        }
        if recycled_any && let Some(ring) = pbuf_ring {
            ring.publish_tail();
        }
        if rearm_needed {
            *recv_multi = pbuf_ring.and_then(|ring| udp.rearm_recvmsg_multi(ring));
            recv_drain(
                udp,
                recv_bufs,
                recv_metas,
                scratch,
                endpoint,
                conns,
                h3,
                deadlines,
                epoch_ctr,
                handshakes,
                runtime,
                policy,
                accepting_connections,
                now,
                affected,
            )
            .await;
        } else {
            deadlines.extend_due(affected, now);
        }
        return;
    }
    recv_drain(
        udp,
        recv_bufs,
        recv_metas,
        scratch,
        endpoint,
        conns,
        h3,
        deadlines,
        epoch_ctr,
        handshakes,
        runtime,
        policy,
        accepting_connections,
        now,
        affected,
    )
    .await;
}

/// Cooperative send/recv pump (mirrors quinn's drive_transmit + wake_by_ref interleave):
/// drive the `to_drive` connections (each sends a bounded ≤20-datagram chunk), then process
/// any ACKs those sends elicited, and repeat — so a connection streams its whole
/// congestion-window of data back-to-back WITHOUT a per-chunk RTT wait, while ACK processing
/// stays interleaved so loss detection doesn't misfire. The round cap and the x86-64
/// accelerated engine's time budget keep the pump from owning the core indefinitely.
/// The endpoint retains the remainder and resumes after a cooperative yield or I/O.
#[allow(clippy::too_many_arguments)]
async fn pump<const ROUND_LIMIT: usize>(
    udp: &IoUringDatagram,
    pbuf_ring: Option<&std::rc::Rc<monoio::buf_ring::ProvidedBufRing>>,
    recv_multi: &mut Option<monoio::buf_ring::RecvMsgMultiStream>,
    recv_bufs: &mut Option<Box<RecvSlots>>,
    recv_metas: &mut [quinn_udp::RecvMeta; GRO_BATCH],
    scratch: &mut Vec<u8>,
    tx_scratch: &mut Vec<u8>,
    endpoint: &mut Endpoint,
    conns: &mut FxConnMap<quinn_proto::Connection>,
    h3: &mut FxConnMap<H3State>,
    deadlines: &mut ConnectionDeadlineIndex,
    epoch_ctr: &mut u64,
    handshakes: &Arc<AtomicU64>,
    inflight: &std::rc::Rc<std::cell::Cell<usize>>,
    bridge: &std::rc::Rc<Bridge>,
    local: SocketAddr,
    comp_tx: &LocalCompTx,
    comp_rx: &LocalCompRx,
    runtime: &H3RuntimeConfig,
    policy: &QuicServerPolicy,
    accepting: bool,
    to_drive: &mut FxConnSet,
) {
    thread_local! {
        static PUMP_SCRATCH: std::cell::RefCell<(Vec<ConnectionHandle>, FxConnSet)> =
            std::cell::RefCell::new((Vec::new(), FxConnSet::default()));
    }
    let (mut touched, mut next) = PUMP_SCRATCH.with(|cell| {
        if let Ok(mut guard) = cell.try_borrow_mut() {
            let t = std::mem::take(&mut guard.0);
            let n = std::mem::take(&mut guard.1);
            (t, n)
        } else {
            (Vec::new(), FxConnSet::default())
        }
    });
    touched.clear();
    next.clear();
    // Batched ARM sends can also keep the endpoint busy across successive
    // rounds while request completions are waiting to run on the same core.
    let bound_pump_time = (cfg!(target_arch = "x86_64")
        || (cfg!(target_arch = "aarch64") && udp.batch_enabled()))
        && runtime
            .request_engine
            .as_ref()
            .is_some_and(H3RequestEngine::allows_inline);
    let pump_started = (bound_pump_time && !to_drive.is_empty()).then(Instant::now);
    let mut rounds = 0;
    let batch_enabled = udp.batch_enabled();
    let req_cfg = runtime.request_config();
    while !to_drive.is_empty() && rounds < ROUND_LIMIT {
        rounds += 1;
        next.clear();
        let round_now = batch_enabled.then(Instant::now);
        if let Some(rn) = round_now {
            set_fin_coarse_now(rn);
        }
        let mut budget_exceeded = false;
        let mut driven_in_round = 0usize;
        let round_budget = to_drive.len();
        while driven_in_round < round_budget
            && let Some(hd) = to_drive.pop_front()
        {
            touched.push(hd);
            // Batched sends enqueue synchronously without awaiting UDP writability,
            // so one timestamp per round suffices; scalar sends refresh per handle.
            let now = round_now.unwrap_or_else(Instant::now);
            let more_to_send = drive_one_conn(
                udp,
                endpoint,
                conns,
                h3,
                hd,
                now,
                local,
                bridge,
                inflight,
                comp_tx,
                comp_rx,
                &mut next,
                req_cfg,
                round_budget > 1,
                accepting,
                tx_scratch,
            )
            .await;
            deadlines.sync(hd, connection_deadline(conns, h3, hd));
            if more_to_send {
                next.insert(hd); // hit the per-flush datagram cap → more to send
            }
            driven_in_round += 1;
            // Enforce MAX_PUMP_TIME *inside* the round (every 8 handles) so a
            // 50–96 connection burst cannot starve RX ProvidedBufRing reaping
            // or comp_rx completions for 1.5–3 ms.
            if driven_in_round & 7 == 0
                && pump_started.is_some_and(|start| start.elapsed() >= MAX_PUMP_TIME)
            {
                budget_exceeded = true;
                break;
            }
        }
        // Flush any coalesced cross-connection sendmmsg tail once per pump round
        // before draining incoming ACKs.
        if udp.batch_enabled() && udp.has_pending_sends() {
            udp.flush_pending();
        }
        // Process ACKs our sends elicited so cwnd/loss-detection stay current.
        // When `IORING_OP_RECVMSG_MULTI` is armed (`recv_multi.is_some()`), kernel
        // softirq posts incoming UDP packets directly into the mmap'd CQ ring:
        // reap CQEs in userspace (`reap_completions`, zero syscalls!) and drain via
        // `drain_rx` instead of issuing a redundant `recvmmsg` (`EAGAIN`) syscall
        // on every single-packet flush.
        if recv_multi.is_some() {
            monoio::buf_ring::reap_completions();
            let now = Instant::now();
            drain_rx(
                udp,
                pbuf_ring,
                recv_multi,
                MAX_RECV_DRAIN_BATCHES * GRO_BATCH,
                recv_bufs,
                recv_metas,
                scratch,
                endpoint,
                conns,
                h3,
                deadlines,
                epoch_ctr,
                handshakes,
                runtime,
                policy,
                accepting,
                now,
                &mut next,
            )
            .await;
        } else {
            let now = Instant::now();
            recv_drain(
                udp, recv_bufs, recv_metas, scratch, endpoint, conns, h3, deadlines, epoch_ctr,
                handshakes, runtime, policy, accepting, now, &mut next,
            )
            .await;
        }
        // Keep undriven handles at the front of `to_drive` and append newly
        // woken / `more_to_send` handles at the back for strict FIFO fairness.
        while let Some(hd) = next.pop_front() {
            to_drive.insert(hd);
        }
        if udp.send_blocked() {
            // Pending work and payloads survive until the socket-writable arm;
            // the endpoint can still process RX, shutdown and absolute timers.
            break;
        }
        // Each completed round serviced its ready handles and drained fresh
        // ACKs. Yield between rounds when there is more work so completion
        // events and other tasks get a chance to run.
        if !to_drive.is_empty()
            && (budget_exceeded
                || pump_started.is_some_and(|start| start.elapsed() >= MAX_PUMP_TIME))
        {
            break;
        }
    }
    // A deadline can become due in recv_drain() after the final cooperative
    // round, and that drain's events can move a QUIC timer. extend_due() removes
    // a due node while adding the handle to `to_drive`; if the round cap then ends
    // the loop, re-sync every such handle so the endpoint's outer pre-select check
    // (or its timer) drives it. The endpoint owns `to_drive`, so queued Writable
    // events and transmit work also survive the cap even without another packet
    // or a near QUIC timer. Its cooperative select arm resumes that local work.
    for hd in to_drive.iter() {
        deadlines.sync(*hd, connection_deadline(conns, h3, *hd));
    }
    reclaim_rx_arena();
    touched.extend(to_drive.iter().copied());
    let mut touched = reap_connections(endpoint, conns, h3, deadlines, to_drive, touched);
    touched.clear();
    next.clear();
    if touched.capacity() <= 1024 && next.queue.capacity() <= 1024 {
        PUMP_SCRATCH.with(|cell| {
            if let Ok(mut guard) = cell.try_borrow_mut() {
                guard.0 = touched;
                guard.1 = next;
            }
        });
    }
}

/// Whether `hd` is finished: quinn drained it, or it was lost before its handshake
/// completed (see [`H3State::discard`]).
fn connection_finished(
    conns: &FxConnMap<quinn_proto::Connection>,
    h3: &FxConnMap<H3State>,
    hd: &ConnectionHandle,
) -> bool {
    conns.get(hd).is_some_and(|c| c.is_drained()) || h3.get(hd).is_some_and(|st| st.discard)
}

/// Remove finished connections from every index. A connection finishes only inside a
/// quinn call on its own handle, and the pump made those calls on the handles it
/// `touched`; scanning every connection after every event made each wakeup cost
/// O(connections). A full scan still runs at most once a second.
fn reap_connections(
    endpoint: &mut Endpoint,
    conns: &mut FxConnMap<quinn_proto::Connection>,
    h3: &mut FxConnMap<H3State>,
    deadlines: &mut ConnectionDeadlineIndex,
    to_drive: &mut FxConnSet,
    mut touched: Vec<ConnectionHandle>,
) -> Vec<ConnectionHandle> {
    let now = Instant::now();
    let full = LAST_FULL_REAP.with(|last| {
        let due = now.duration_since(last.get()) >= FULL_REAP_EVERY;
        if due {
            last.set(now);
        }
        due
    });
    let mut finished: Vec<ConnectionHandle> = if full {
        touched.clear();
        touched.extend(
            conns
                .keys()
                .filter(|hd| connection_finished(conns, h3, hd))
                .copied(),
        );
        touched
    } else {
        touched.retain(|hd| connection_finished(conns, h3, hd));
        touched.sort_unstable_by_key(|hd| hd.0);
        touched.dedup();
        touched
    };
    for hd in finished.drain(..) {
        let Some(mut conn) = conns.remove(&hd) else {
            continue;
        };
        tracing::debug!(connection = hd.0, peer = %conn.remote_address(), stats = ?conn.stats(), "H3 transport final stats");
        let state = h3.remove(&hd);
        // The endpoint frees a connection's routing state only on its `Drained` event,
        // exactly once. A connection killed inside `handle_event` queues that event
        // after its last service pass, and a discarded one never emits it.
        if !state.as_ref().is_some_and(|st| st.endpoint_drained) {
            let mut told = false;
            while let Some(event) = conn.poll_endpoint_events() {
                told = event.is_drained();
                let _ = endpoint.handle_event(hd, event);
                if told {
                    break;
                }
            }
            if !told {
                let _ = endpoint.handle_event(hd, quinn_proto::EndpointEvent::drained());
            }
        }
        if let Some((slot, source)) = state.filter(|st| st.discard).and_then(|mut st| {
            let source = st.source_handshake.take();
            st.handshake_slot.take().map(|slot| (slot, source))
        }) {
            hold_aborted_handshake_slot(slot, source, now);
        }
        deadlines.remove(hd);
        to_drive.remove(&hd);
    }
    finished
}

/// A capped pump retains runnable work. Yield once before resuming it so request
/// tasks can run and the select's higher-priority input/completion arms can win.
/// An empty queue never self-wakes: flow-control-blocked connections wait for
/// genuine credit or timer events instead of spinning.
async fn pending_work_wait(has_pending: bool, has_inflight: bool) {
    if !has_pending {
        return std::future::pending().await;
    }
    if has_inflight {
        yield_to_queued_tasks().await;
    } else {
        // Ensure newly queued SQEs (e.g. rearm_recvmsg_multi after ENOBUFS or
        // timeout cancellations) are submitted even when skipping the task yield.
        monoio::buf_ring::submit_if_pending();
    }
}

async fn yield_to_queued_tasks() {
    let mut yielded = false;
    std::future::poll_fn(|cx| {
        if yielded {
            std::task::Poll::Ready(())
        } else {
            yielded = true;
            cx.waker().wake_by_ref();
            std::task::Poll::Pending
        }
    })
    .await;
}

/// An overdue pump can complete synchronously and leave another deadline due. Yield
/// before taking that continuation so spawned request tasks get their first poll even
/// when the endpoint never reaches the select's socket wait or pending-work branch.
async fn complete_overdue_pump(pump: impl std::future::Future<Output = ()>, has_inflight: bool) {
    pump.await;
    if has_inflight {
        yield_to_queued_tasks().await;
    }
}

/// How often [`pump`] also checks every connection for a drained one (see its end).
const FULL_REAP_EVERY: Duration = Duration::from_secs(1);

thread_local! {
    static LAST_FULL_REAP: std::cell::Cell<Instant> = std::cell::Cell::new(Instant::now());
}

fn h3_drain_complete(
    h3: &FxConnMap<H3State>,
    inflight: usize,
    completion_queue_empty: bool,
) -> bool {
    inflight == 0
        && completion_queue_empty
        && h3.values().all(|state| {
            state.inflight_requests.is_empty()
                && state.pending.is_empty()
                && state.response_fins.is_empty()
                && state.total_req_bytes.get() == 0
        })
}

async fn close_h3_connections(
    udp: &IoUringDatagram,
    conns: &mut FxConnMap<quinn_proto::Connection>,
    reason: &'static [u8],
    tx_scratch: &mut Vec<u8>,
) {
    let now = Instant::now();
    let handles: Vec<ConnectionHandle> = conns.keys().copied().collect();
    for hd in handles {
        if let Some(conn) = conns.get_mut(&hd) {
            tracing::debug!(connection = hd.0, peer = %conn.remote_address(), stats = ?conn.stats(), "H3 transport final stats");
            conn.close(
                now,
                quinn_proto::VarInt::from_u32(0x0100),
                bytes::Bytes::from_static(reason),
            );
        }
        flush_conn(udp, conns, hd, now, tx_scratch).await;
    }
}

/// The production io_uring H3 per-core loop: `select!` over (1) a finished-request completion
/// (write its response back + flush), (2) an inbound datagram (feed quinn-proto), (3) the
/// nearest QUIC, request-stream, or drain timer. Per-request dispatch runs in spawned tasks (see
/// [`drive_one_conn`]), so PHP/pipeline latency never stalls the datagram loop.
async fn endpoint_loop_concurrent(
    udp: UdpSocket,
    mut endpoint: Endpoint,
    local: SocketAddr,
    bridge: Bridge,
    policy_handle: QuicReloadHandle,
    runtime: H3RuntimeConfig,
    shutdown: CancellationToken,
    ready: super::WorkerReadyTx,
    activation: super::worker_group::ActivationGate,
) -> io::Result<()> {
    // The bridge crosses cores at startup. Every request future spawned
    // below stays on this monoio worker, so cloning the queue, runtime,
    // admission and budget handles per stream would only add atomic traffic.
    let bridge = std::rc::Rc::new(bridge);
    let mut runtime = runtime.with_shutdown(shutdown.clone());
    runtime.policy_reload = Some(policy_handle.clone());
    let mut conns: FxConnMap<quinn_proto::Connection> = FxConnMap::default();
    let mut h3: FxConnMap<H3State> = FxConnMap::default();
    let mut scratch: Vec<u8> = Vec::with_capacity(MAX_DATAGRAM);
    let mut tx_scratch: Vec<u8> = Vec::with_capacity(MAX_DATAGRAM);
    let (comp_tx, comp_rx) = local_comp_channel(MAX_INFLIGHT_PER_CORE * 2);
    let inflight = std::rc::Rc::new(std::cell::Cell::new(0usize));
    let mut epoch_ctr: u64 = 0;
    let handshakes = Arc::new(AtomicU64::new(0));
    // quinn-udp socket state for GSO send (probes UDP_SEGMENT support once per core;
    // flush_conn re-reads the cap it may lower later).
    let udp = IoUringDatagram::new(udp, runtime.steering.clone())?;
    // Prefer direct `io_uring` `IORING_OP_RECVMSG_MULTI` + `ProvidedBufRing`
    // (eliminates `PollAdd` + `recvmmsg` round-trips per wake), falling back
    // seamlessly to `PollAdd` + `recvmmsg` on older kernels or `HJ_H3_PBUF_RING=0`.
    let (pbuf_ring, mut recv_multi) = match udp.try_open_recvmsg_multi() {
        Some((ring, stream)) => (Some(ring), Some(stream)),
        None => (None, None),
    };
    // Retain poll/cancellation futures across losing select branches so busy
    // completions or timers never cancel and re-register UDP readiness or
    // re-subscribe to `CancellationToken` on every loop iteration.
    let mut writable_wait = udp.batch_enabled().then(|| Box::pin(udp.writable()));
    let mut readable_wait = std::pin::pin!(udp.readable());
    let mut shutdown_wait = std::pin::pin!(shutdown.cancelled());
    // Lazily allocate the 2 MiB GRO recvmmsg fallback slab only if multishot
    // `IORING_OP_RECVMSG_MULTI` is unavailable or ever falls back to `recv_drain`.
    let mut recv_bufs: Option<Box<RecvSlots>> = None;
    let mut recv_metas = [quinn_udp::RecvMeta::default(); GRO_BATCH];
    let mut deadlines = ConnectionDeadlineIndex::default();
    let mut pending_work = FxConnSet::default();
    let mut draining = false;
    let mut drain_deadline: Option<Instant> = None;
    enum H3Timer {
        Wheel(std::pin::Pin<Box<monoio::time::Sleep>>),
        Precise(std::pin::Pin<Box<monoio::buf_ring::PreciseSleep>>),
    }
    const PRECISE_TIMEOUT_MAX: Duration = Duration::from_millis(2);
    const MAX_OVERDUE_STREAK: u32 = 16;
    let mut overdue_streak: u32 = 0;
    let mut timeout_sleep: Option<(Instant, H3Timer)> = None;
    // Socket capability probing and driver allocations belong to preparation,
    // not the published serving lifetime. No packet is consumed before release.
    if ready.send(Ok(())).is_err() || !activation.wait().await {
        return Ok(());
    }
    let mut policy = policy_handle.load_full();
    loop {
        crate::memtrim::collect_if_requested_on_thread();
        {
            let latest = policy_handle.0.load();
            if !Arc::ptr_eq(&policy, &latest) {
                endpoint.set_server_config(Some(latest.config.clone()));
                policy = Arc::clone(&latest);
            }
        }
        if draining
            && !udp.has_pending_sends()
            && h3_drain_complete(&h3, inflight.get(), comp_rx.is_empty())
        {
            close_h3_connections(&udp, &mut conns, b"shutdown", &mut tx_scratch).await;
            return Ok(());
        }
        let now = Instant::now();
        if drain_deadline.is_some_and(|deadline| now >= deadline) {
            close_h3_connections(&udp, &mut conns, b"drain deadline", &mut tx_scratch).await;
            return Ok(());
        }
        // The select is intentionally biased toward completions and socket input.
        // Service overdue connections before re-entering it so traffic on unrelated
        // connections cannot starve a QUIC timer or absolute deadline indefinitely.
        // Overdue deadlines are serviced at once, but never so long in a row that
        // the select below (completions, shutdown, socket readiness) starves.
        if overdue_streak < MAX_OVERDUE_STREAK
            && deadlines.next().is_some_and(|deadline| deadline <= now)
        {
            overdue_streak += 1;
            deadlines.extend_due(&mut pending_work, now);
            complete_overdue_pump(
                pump::<MAX_PUMP_ROUNDS>(
                    &udp,
                    pbuf_ring.as_ref(),
                    &mut recv_multi,
                    &mut recv_bufs,
                    &mut recv_metas,
                    &mut scratch,
                    &mut tx_scratch,
                    &mut endpoint,
                    &mut conns,
                    &mut h3,
                    &mut deadlines,
                    &mut epoch_ctr,
                    &handshakes,
                    &inflight,
                    &bridge,
                    local,
                    &comp_tx,
                    &comp_rx,
                    &runtime,
                    &policy,
                    !draining,
                    &mut pending_work,
                ),
                inflight.get() > 0,
            )
            .await;
            continue;
        }
        overdue_streak = 0;
        let has_pending_work = !pending_work.is_empty() && !udp.send_blocked();
        let next_timeout = deadlines.next().into_iter().chain(drain_deadline).min();
        monoio::select! {
            biased;
            // (0) Stop new admissions, send GOAWAY, and keep driving established streams
            // until every response drains or the same bounded grace used by TCP expires.
            _ = &mut shutdown_wait, if !draining => {
                draining = true;
                let now = Instant::now();
                drain_deadline = Some(now + super::URING_DRAIN_GRACE);
                pending_work.extend(conns.keys().copied());
                pump::<MAX_PUMP_ROUNDS>(&udp, pbuf_ring.as_ref(), &mut recv_multi, &mut recv_bufs, &mut recv_metas, &mut scratch, &mut tx_scratch, &mut endpoint, &mut conns, &mut h3, &mut deadlines, &mut epoch_ctr, &handshakes, &inflight, &bridge, local, &comp_tx, &comp_rx, &runtime, &policy, false, &mut pending_work).await;
            }
            // Queued sendmmsg payloads wait here instead of monopolizing the
            // actor in an async send. Readiness waits carry no payload pointers.
            // This precedes continuously-ready completion/RX branches so a
            // blocked queue cannot starve its own readiness recovery. Pump still
            // drains RX and the outer loop checks absolute deadlines first.
            result = async {
                match writable_wait.as_mut() {
                    Some(wait) => wait.as_mut().await,
                    None => std::future::pending::<io::Result<()>>().await,
                }
            }, if udp.has_pending_sends() => {
                result?;
                if let Some(wait) = writable_wait.as_mut() {
                    wait.as_mut().set(udp.writable());
                }
                udp.flush_pending();
                pump::<MAX_PUMP_ROUNDS>(&udp, pbuf_ring.as_ref(), &mut recv_multi, &mut recv_bufs, &mut recv_metas, &mut scratch, &mut tx_scratch, &mut endpoint, &mut conns, &mut h3, &mut deadlines, &mut epoch_ctr, &handshakes, &inflight, &bridge, local, &comp_tx, &comp_rx, &runtime, &policy, !draining, &mut pending_work).await;
            }
            // (1) Finished request(s): write each response into its stream, then pump the
            // sends (the response streams out cooperatively, interleaved with ACK processing).
            // Gated when `inflight == 0 && comp_rx.is_empty()` so F1 on-core memo hits
            // never acquire/release `flume`'s cross-thread spinlock on every UDP wakeup.
            comp = comp_rx.recv_async(), if inflight.get() > 0 || !comp_rx.is_empty() => {
                let mut completed = 0;
                if let Ok(c) = comp {
                    let hd = c.conn;
                    write_completion(&mut conns, &mut h3, c);
                    pending_work.insert(hd);
                    completed = 1;
                }
                while completed < MAX_COMPLETION_DRAIN_BATCH {
                    let Ok(c) = comp_rx.try_recv() else {
                        break;
                    };
                    let hd = c.conn;
                    write_completion(&mut conns, &mut h3, c);
                    pending_work.insert(hd);
                    completed += 1;
                }
                pump::<MAX_PUMP_ROUNDS>(&udp, pbuf_ring.as_ref(), &mut recv_multi, &mut recv_bufs, &mut recv_metas, &mut scratch, &mut tx_scratch, &mut endpoint, &mut conns, &mut h3, &mut deadlines, &mut epoch_ctr, &handshakes, &inflight, &bridge, local, &comp_tx, &comp_rx, &runtime, &policy, !draining, &mut pending_work).await;
            }
            // (2a) Direct io_uring multishot recvmsg over ProvidedBufRing: the
            // kernel delivers incoming UDP/GRO datagrams directly into ring
            // buffers with zero PollAdd/recvmmsg round-trip.
            msg = async {
                match recv_multi.as_mut() {
                    Some(stream) => stream.next_msg().await,
                    None => std::future::pending::<io::Result<Option<monoio::buf_ring::BufRingLease>>>().await,
                }
            }, if recv_multi.is_some() => {
                let now = Instant::now();
                match msg {
                    Ok(Some(lease)) => {
                        let parsed = recv_multi
                            .as_ref()
                            .and_then(|s| datagram::parse_recvmsg_multi(&lease, s.msghdr()));
                        if let Some(p) = parsed {
                            handle_received_datagram(
                                &udp,
                                p.addr,
                                p.dst_ip,
                                p.ecn,
                                p.payload,
                                p.stride,
                                &mut scratch,
                                &mut endpoint,
                                &mut conns,
                                &mut h3,
                                &mut epoch_ctr,
                                &handshakes,
                                &runtime,
                                &policy,
                                !draining,
                                now,
                                &mut pending_work,
                            )
                            .await;
                        }
                        lease.recycle_deferred();
                        drain_rx(&udp, pbuf_ring.as_ref(), &mut recv_multi, MAX_RECV_DRAIN_BATCHES * GRO_BATCH - 1, &mut recv_bufs, &mut recv_metas, &mut scratch, &mut endpoint, &mut conns, &mut h3, &mut deadlines, &mut epoch_ctr, &handshakes, &runtime, &policy, !draining, now, &mut pending_work).await;
                        if let Some(ring) = pbuf_ring.as_ref() {
                            ring.publish_tail();
                        }
                        pump::<MAX_PUMP_ROUNDS>(&udp, pbuf_ring.as_ref(), &mut recv_multi, &mut recv_bufs, &mut recv_metas, &mut scratch, &mut tx_scratch, &mut endpoint, &mut conns, &mut h3, &mut deadlines, &mut epoch_ctr, &handshakes, &inflight, &bridge, local, &comp_tx, &comp_rx, &runtime, &policy, !draining, &mut pending_work).await;
                    }
                    Ok(None) | Err(_) => {
                        // Multishot stream terminated (e.g. ENOBUFS); re-arm on the
                        // registered ring or fall back cleanly to PollAdd + recvmmsg.
                        recv_multi = pbuf_ring
                            .as_ref()
                            .and_then(|ring| udp.rearm_recvmsg_multi(ring));
                        recv_drain(&udp, &mut recv_bufs, &mut recv_metas, &mut scratch, &mut endpoint, &mut conns, &mut h3, &mut deadlines, &mut epoch_ctr, &handshakes, &runtime, &policy, !draining, now, &mut pending_work).await;
                        pump::<MAX_PUMP_ROUNDS>(&udp, pbuf_ring.as_ref(), &mut recv_multi, &mut recv_bufs, &mut recv_metas, &mut scratch, &mut tx_scratch, &mut endpoint, &mut conns, &mut h3, &mut deadlines, &mut epoch_ctr, &handshakes, &inflight, &bridge, local, &comp_tx, &comp_rx, &runtime, &policy, !draining, &mut pending_work).await;
                    }
                }
            }
            // (2b) Fallback socket readable: GRO-drain queued datagrams, then pump.
            _ = &mut readable_wait, if recv_multi.is_none() => {
                readable_wait.set(udp.readable());
                let now = Instant::now();
                recv_drain(&udp, &mut recv_bufs, &mut recv_metas, &mut scratch, &mut endpoint, &mut conns, &mut h3, &mut deadlines, &mut epoch_ctr, &handshakes, &runtime, &policy, !draining, now, &mut pending_work).await;
                pump::<MAX_PUMP_ROUNDS>(&udp, pbuf_ring.as_ref(), &mut recv_multi, &mut recv_bufs, &mut recv_metas, &mut scratch, &mut tx_scratch, &mut endpoint, &mut conns, &mut h3, &mut deadlines, &mut epoch_ctr, &handshakes, &inflight, &bridge, local, &comp_tx, &comp_rx, &runtime, &policy, !draining, &mut pending_work).await;
            }
            // (3) A QUIC timer (handshake retransmit / idle / pacing) or absolute
            // HTTP/3 deadline fired — pump every connection the index holds as due.
            // Lazily arms/rearms `PreciseSleep` / `Wheel` ONLY when arms (0)..(2b)
            // are all Pending, avoiding `IORING_OP_TIMEOUT` + `AsyncCancel` SQE
            // churn on every active packet burst.
            _ = async {
                if has_pending_work {
                    std::future::pending::<()>().await;
                }
                if let Some(target_dl) = next_timeout {
                    const PRECISE_COALESCE_HYSTERESIS: Duration = Duration::from_micros(40);
                    let needs_rearm = match &timeout_sleep {
                        None => true,
                        Some((armed_dl, H3Timer::Precise(_))) => {
                            *armed_dl <= now
                                || armed_dl.saturating_duration_since(target_dl)
                                    > PRECISE_COALESCE_HYSTERESIS
                        }
                        Some((armed_dl, H3Timer::Wheel(_))) => target_dl < *armed_dl,
                    };
                    if needs_rearm {
                        let wait = target_dl.saturating_duration_since(now);
                        if wait < PRECISE_TIMEOUT_MAX {
                            timeout_sleep = Some((
                                target_dl,
                                H3Timer::Precise(Box::pin(monoio::buf_ring::PreciseSleep::new(
                                    wait,
                                ))),
                            ));
                        } else {
                            match timeout_sleep.as_mut() {
                                Some((armed_dl, H3Timer::Wheel(sleep))) => {
                                    *armed_dl = target_dl;
                                    sleep.as_mut().set(monoio::time::sleep(wait));
                                }
                                _ => {
                                    timeout_sleep = Some((
                                        target_dl,
                                        H3Timer::Wheel(Box::pin(monoio::time::sleep(wait))),
                                    ));
                                }
                            }
                        }
                    }
                }
                match timeout_sleep.as_mut() {
                    Some((_, H3Timer::Wheel(sleep))) => sleep.as_mut().await,
                    Some((_, H3Timer::Precise(fut))) => fut.as_mut().await,
                    None => std::future::pending::<()>().await,
                }
            }, if !has_pending_work && next_timeout.is_some() => {
                let now = Instant::now();
                if let Some(target_dl) = next_timeout
                    && now < target_dl
                {
                    let wait = target_dl - now;
                    if wait < PRECISE_TIMEOUT_MAX {
                        timeout_sleep = Some((
                            target_dl,
                            H3Timer::Precise(Box::pin(monoio::buf_ring::PreciseSleep::new(wait))),
                        ));
                    } else if let Some((armed_dl, H3Timer::Wheel(sleep))) = timeout_sleep.as_mut() {
                        *armed_dl = target_dl;
                        sleep.as_mut().set(monoio::time::sleep(wait));
                    } else {
                        timeout_sleep = Some((
                            target_dl,
                            H3Timer::Wheel(Box::pin(monoio::time::sleep(wait))),
                        ));
                    }
                } else {
                    timeout_sleep = None;
                    deadlines.extend_due(&mut pending_work, now);
                    pump::<MAX_PUMP_ROUNDS>(&udp, pbuf_ring.as_ref(), &mut recv_multi, &mut recv_bufs, &mut recv_metas, &mut scratch, &mut tx_scratch, &mut endpoint, &mut conns, &mut h3, &mut deadlines, &mut epoch_ctr, &handshakes, &inflight, &bridge, local, &comp_tx, &comp_rx, &runtime, &policy, !draining, &mut pending_work).await;
                }
            }
            // (4) Locally runnable work left by the cooperative round cap. It
            // does not depend on a fresh packet or an unrelated QUIC timeout.
            _ = pending_work_wait(has_pending_work, inflight.get() > 0) => {
                pump::<MAX_PUMP_ROUNDS>(&udp, pbuf_ring.as_ref(), &mut recv_multi, &mut recv_bufs, &mut recv_metas, &mut scratch, &mut tx_scratch, &mut endpoint, &mut conns, &mut h3, &mut deadlines, &mut epoch_ctr, &handshakes, &inflight, &bridge, local, &comp_tx, &comp_rx, &runtime, &policy, !draining, &mut pending_work).await;
            }
        }
    }
}

// ───────────────────────── real-pipeline H3 ─────────────────────────
// Decode the client's QPACK request headers + H3 frames, build an hj_core::Request,
// dispatch it through the cross-runtime bridge (the SAME pipeline the H1/H2 uring paths
// use), and encode the real response. This is the production H3 implementation; the
// tokio/quinn transport adapter no longer exists.

#[cfg(test)]
use super::qpack::QPACK_STATIC;
#[cfg(test)]
use super::qpack::qpack_decode;
use super::qpack::qpack_decode_into;
#[cfg(test)]
use super::qpack::qpack_decode_limited;
use crate::uring::bridge::{Bridge, BridgeCtx};
use hj_core::Proto;
use tokio_util::sync::CancellationToken;

/// Read a QUIC/HTTP-3 variable-length integer (RFC 9000 §16) at `*pos`.
#[cfg(test)]
fn read_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let first = *buf.get(*pos)?;
    let len = 1usize << (first >> 6);
    let bytes = buf.get(*pos..*pos + len)?;
    *pos += len;
    let mut v = (first & 0x3f) as u64;
    for &b in &bytes[1..] {
        v = (v << 8) | b as u64;
    }
    Some(v)
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum H3RequestParseError {
    Malformed,
    UnexpectedFrame,
}

/// Parse a whole HTTP/3 message stream with the receive path's incremental parser.
#[cfg(test)]
fn parse_h3_request(data: Vec<u8>) -> Result<ParsedH3Request, H3RequestParseError> {
    let mut frames = H3FrameCounter::default();
    let mut body = Vec::new();
    frames
        .consume(
            &data,
            &mut body,
            H3RequestLimits::new(usize::MAX, usize::MAX),
        )
        .map_err(|error| match error {
            RequestFrameError::Unexpected => H3RequestParseError::UnexpectedFrame,
            _ => H3RequestParseError::Malformed,
        })?;
    frames
        .finish(body, None)
        .map(|(parsed, _)| parsed)
        .ok_or(H3RequestParseError::Malformed)
}

fn prepare_h3_response_headers(
    headers: &mut http::HeaderMap,
    is_head: bool,
    status: http::StatusCode,
    streaming_unknown_len: bool,
) -> bool {
    hj_core::strip_hop_by_hop_response(headers);
    hj_core::sanitize_h2_h3_body_headers(headers, is_head, status, streaming_unknown_len);
    hj_core::response_body_forbidden(is_head, status)
}

/// Keep the shared allocation for whole responses, but compact a partial body.
/// A cached byte range can be a tiny slice of a very large file; charging only
/// the slice while retaining that backing allocation would defeat egress bounds.
fn buffered_h3_body(status: http::StatusCode, forbidden: bool, body: Bytes) -> Bytes {
    if forbidden {
        Bytes::new()
    } else if status == http::StatusCode::PARTIAL_CONTENT {
        Bytes::copy_from_slice(&body)
    } else {
        body
    }
}

/// Encode an HTTP/3 response HEADERS frame (QPACK field section using static-table
/// references where they help, literals otherwise — see [`qpack_field`]). Split out so the
/// streaming path can send the head before the body and frame each DATA chunk separately.
/// RFC 9114 §7.2.4.1 field-section size: sum of name+value lengths plus 32
/// bytes of overhead per field (the HTTP/2 §6.5.2 accounting H3 reuses).
fn h3_field_section_size(status: http::StatusCode, headers: &http::HeaderMap) -> u64 {
    let mut size: u64 = 32 + 7 + status.as_str().len() as u64;
    for (name, value) in headers {
        size = size.saturating_add(32 + name.as_str().len() as u64 + value.len() as u64);
    }
    size
}

fn encode_h3_headers_frame(status: http::StatusCode, headers: &http::HeaderMap) -> Vec<u8> {
    encode_h3_headers_frame_with_extra(status, headers, 0)
}

/// Encode an HTTP/3 HEADERS frame directly into its final wire buffer (plus `extra_cap`
const QPACK_SHARED_SLOTS: usize = 64;

struct CachedQpackHeaders {
    ptr: usize,
    guard: std::sync::Weak<http::HeaderMap>,
    field_section_size: u64,
    template: Box<[u8]>,
    date_offset: Option<u16>,
    original_date: [u8; 29],
    applied_date: [u8; 29],
    wire: Bytes,
}

thread_local! {
    static QPACK_SHARED_HEADERS_CACHE: std::cell::RefCell<[Option<CachedQpackHeaders>; QPACK_SHARED_SLOTS]> =
        const { std::cell::RefCell::new([const { None }; QPACK_SHARED_SLOTS]) };
}

fn populate_cached_h3_shared_headers(
    shared: &Arc<http::HeaderMap>,
    ptr: usize,
    slot: usize,
    extra_cap: usize,
    date_override: Option<&[u8; 29]>,
) -> (
    u64,
    Bytes,
    Option<(Vec<u8>, Option<u16>, [u8; 29], [u8; 29])>,
) {
    let field_section_size = h3_field_section_size(http::StatusCode::OK, shared.as_ref());
    let (mut raw, date_offset, original_date) =
        encode_h3_headers_frame_with_date_offset(http::StatusCode::OK, shared.as_ref(), 0);
    let mut applied_date = original_date;
    if let Some(d) = date_override {
        if let Some(off) = date_offset
            && let Some(dst) = raw.get_mut(usize::from(off)..usize::from(off) + 29)
        {
            dst.copy_from_slice(d);
            applied_date = *d;
        } else if let Ok(value) = http::HeaderValue::from_bytes(d) {
            // No in-place slot. Encode this hit separately so it can neither
            // lose its Date nor change the next hit on the original map.
            let mut patched = (**shared).clone();
            patched.insert(http::header::DATE, value);
            let size = h3_field_section_size(http::StatusCode::OK, &patched);
            let (wire, off, date) =
                encode_h3_headers_frame_with_date_offset(http::StatusCode::OK, &patched, 0);
            let out = (extra_cap != usize::MAX).then(|| {
                let mut buf = Vec::with_capacity(wire.len() + extra_cap);
                buf.extend_from_slice(&wire);
                (buf, off, date, date)
            });
            return (size, Bytes::from(wire), out);
        }
    }
    let template: Box<[u8]> = raw.as_slice().into();
    let wire = Bytes::from(raw);
    let out = if extra_cap != usize::MAX {
        let need = wire.len() + extra_cap;
        let mut buf = hj_core::recycle::BODY_BUFS.take_buf(need, need);
        buf.extend_from_slice(&wire);
        Some((buf, date_offset, original_date, applied_date))
    } else {
        None
    };
    QPACK_SHARED_HEADERS_CACHE.with(|cell| {
        let mut table = cell.borrow_mut();
        if let Some(dst) = table.get_mut(slot) {
            *dst = Some(CachedQpackHeaders {
                ptr,
                guard: Arc::downgrade(shared),
                field_section_size,
                template,
                date_offset,
                original_date,
                applied_date,
                wire: wire.clone(),
            });
        }
    });
    (field_section_size, wire, out)
}

/// Return the cached RFC 9114 §4.2.2 field-section size for a shared status-200
/// `HeaderMap`, populating `QPACK_SHARED_HEADERS_CACHE` on miss so the subsequent
/// QPACK wire encode hits the same slot without re-traversing the `HeaderMap`.
fn cached_h3_shared_field_section_size(shared: &Arc<http::HeaderMap>) -> u64 {
    let ptr = Arc::as_ptr(shared) as usize;
    let slot = (ptr >> 6) & (QPACK_SHARED_SLOTS - 1);
    let cached = QPACK_SHARED_HEADERS_CACHE.with(|cell| {
        let table = cell.borrow();
        let entry = table.get(slot)?.as_ref()?;
        if entry.ptr == ptr && entry.guard.strong_count() > 0 {
            Some(entry.field_section_size)
        } else {
            None
        }
    });
    if let Some(size) = cached {
        return size;
    }
    populate_cached_h3_shared_headers(shared, ptr, slot, usize::MAX, None).0
}

/// Zero-copy cached status-200 QPACK HEADERS frame `Bytes` (atomic refcount clone only).
/// When `date_override` advances on a 1-second tick, patches the 29-byte `date`
/// inside `template` and re-freezes a fresh `Bytes` once per second (never mutating
/// live `Bytes` shared with QUIC retransmit queues).
fn with_cached_h3_shared_headers_bytes_with_date<R, F: FnOnce(&Bytes) -> R>(
    shared: &Arc<http::HeaderMap>,
    date_override: Option<&[u8; 29]>,
    f: F,
) -> R {
    let ptr = Arc::as_ptr(shared) as usize;
    let slot = (ptr >> 6) & (QPACK_SHARED_SLOTS - 1);
    let res = QPACK_SHARED_HEADERS_CACHE.with(|cell| {
        let mut table = cell.borrow_mut();
        if let Some(entry) = table.get_mut(slot).and_then(Option::as_mut)
            && entry.ptr == ptr
            && entry.guard.strong_count() > 0
        {
            if let Some(off) = entry.date_offset {
                let desired = date_override.unwrap_or(&entry.original_date);
                if *desired != entry.applied_date {
                    let start = usize::from(off);
                    if let Some(dst) = entry.template.get_mut(start..start + 29) {
                        dst.copy_from_slice(desired);
                        entry.applied_date = *desired;
                        entry.wire = Bytes::copy_from_slice(&entry.template);
                    } else {
                        return Err(f);
                    }
                }
                return Ok(f(&entry.wire));
            } else if date_override.is_none() {
                return Ok(f(&entry.wire));
            }
        }
        Err(f)
    });
    match res {
        Ok(val) => val,
        Err(f) => {
            let wire =
                populate_cached_h3_shared_headers(shared, ptr, slot, usize::MAX, date_override).1;
            f(&wire)
        }
    }
}

fn with_cached_h3_shared_headers_bytes<R, F: FnOnce(&Bytes) -> R>(
    shared: &Arc<http::HeaderMap>,
    f: F,
) -> R {
    with_cached_h3_shared_headers_bytes_with_date(shared, None, f)
}

fn encode_cached_h3_shared_headers_bytes(shared: &Arc<http::HeaderMap>) -> Bytes {
    with_cached_h3_shared_headers_bytes(shared, Bytes::clone)
}

/// Cache encoded status-200 QPACK HEADERS frame bytes per `Arc<HeaderMap>`
/// identity on the current H3 core (keyed by pointer + `Weak` liveness guard,
/// just like H2's `replay_shared_response`).
fn encode_cached_h3_shared_headers_with_meta(
    shared: &Arc<http::HeaderMap>,
    extra_cap: usize,
    date_override: Option<&[u8; 29]>,
) -> (Vec<u8>, Option<u16>, [u8; 29], [u8; 29]) {
    let ptr = Arc::as_ptr(shared) as usize;
    let slot = (ptr >> 6) & (QPACK_SHARED_SLOTS - 1);
    let cached = QPACK_SHARED_HEADERS_CACHE.with(|cell| {
        let mut table = cell.borrow_mut();
        let entry = table.get_mut(slot)?.as_mut()?;
        if entry.ptr == ptr && entry.guard.strong_count() > 0 {
            if let Some(off) = entry.date_offset {
                let desired = date_override.unwrap_or(&entry.original_date);
                if *desired != entry.applied_date {
                    let start = usize::from(off);
                    if let Some(dst) = entry.template.get_mut(start..start + 29) {
                        dst.copy_from_slice(desired);
                        entry.applied_date = *desired;
                        entry.wire = Bytes::copy_from_slice(&entry.template);
                    } else {
                        return None;
                    }
                }
            } else if date_override.is_some() {
                return None;
            }
            let need = entry.wire.len() + extra_cap;
            let mut out = hj_core::recycle::BODY_BUFS.take_buf(need, need);
            out.extend_from_slice(&entry.wire);
            Some((
                out,
                entry.date_offset,
                entry.original_date,
                entry.applied_date,
            ))
        } else {
            None
        }
    });
    if let Some(out) = cached {
        return out;
    }
    populate_cached_h3_shared_headers(shared, ptr, slot, extra_cap, date_override)
        .2
        .unwrap_or_else(|| (Vec::new(), None, [0u8; 29], [0u8; 29]))
}

fn encode_cached_h3_shared_headers_with_extra(
    shared: &Arc<http::HeaderMap>,
    extra_cap: usize,
) -> Vec<u8> {
    encode_cached_h3_shared_headers_with_meta(shared, extra_cap, None).0
}

/// headroom for coalescing a small DATA frame) with zero intermediate scratch copy:
/// reserves a 3-byte prefix `[0x01, len_hi, len_lo]` which covers the common
/// `64..16384`-byte field-section length in place, shifts `< 64` bytes by 1 byte for
/// minimal 1-byte varints, and splices only for rare `>= 16384`-byte blocks.
fn encode_h3_headers_frame_with_date_offset(
    status: http::StatusCode,
    headers: &http::HeaderMap,
    extra_cap: usize,
) -> (Vec<u8>, Option<u16>, [u8; 29]) {
    let cap = 3 + 2 + 16 + headers.len() * 24 + extra_cap;
    let mut out = Vec::with_capacity(cap);
    out.extend_from_slice(&[0x01, 0x00, 0x00, 0x00, 0x00]); // 3-byte frame hdr placeholder + RIC=0, Base=0
    qpack_field(&mut out, ":status", status.as_str().as_bytes());
    let mut date_pos_pre_shift: Option<usize> = None;
    let mut dup_date = false;
    let mut original_date = [0u8; 29];
    for (name, value) in headers {
        let raw = value.as_bytes();
        qpack_field(&mut out, name.as_str(), raw);
        if name == http::header::DATE {
            if date_pos_pre_shift.is_none() && !dup_date && raw.len() == 29 {
                let pos = out.len().saturating_sub(29);
                if out.get(pos..out.len()) == Some(raw) {
                    date_pos_pre_shift = Some(pos);
                    original_date.copy_from_slice(raw);
                }
            } else {
                dup_date = true;
                date_pos_pre_shift = None;
            }
        }
    }
    let field_len = out.len() - 3;
    let final_pos = if (64..16384).contains(&field_len) {
        if let Some([h1, h2]) = out.get_mut(1..3) {
            *h1 = 0x40 | ((field_len >> 8) as u8);
            *h2 = (field_len & 0xff) as u8;
        }
        date_pos_pre_shift
    } else if field_len < 64 {
        if let Some(slot) = out.get_mut(1) {
            *slot = field_len as u8;
        }
        out.copy_within(3.., 2);
        out.pop();
        date_pos_pre_shift.and_then(|p| p.checked_sub(1))
    } else {
        let mut hdr = Vec::with_capacity(9);
        write_varint(&mut hdr, 0x01);
        write_varint(&mut hdr, field_len as u64);
        let delta = hdr.len().saturating_sub(3);
        out.splice(0..3, hdr);
        date_pos_pre_shift.and_then(|p| p.checked_add(delta))
    };
    let date_offset = final_pos
        .and_then(|p| u16::try_from(p).ok())
        .filter(|&p| out.get(usize::from(p)..usize::from(p) + 29) == Some(&original_date[..]));
    (out, date_offset, original_date)
}

fn encode_h3_headers_frame_with_extra(
    status: http::StatusCode,
    headers: &http::HeaderMap,
    extra_cap: usize,
) -> Vec<u8> {
    encode_h3_headers_frame_with_date_offset(status, headers, extra_cap).0
}
fn encode_h3_trailers_frame(headers: &http::HeaderMap) -> Vec<u8> {
    let cap = 3 + 2 + 16 + headers.len() * 24;
    let mut out = Vec::with_capacity(cap);
    out.extend_from_slice(&[0x01, 0x00, 0x00, 0x00, 0x00]); // 3-byte frame hdr placeholder + RIC=0, Base=0
    for (name, value) in headers {
        qpack_field(&mut out, name.as_str(), value.as_bytes());
    }
    let field_len = out.len() - 3;
    if (64..16384).contains(&field_len) {
        if let Some([h1, h2]) = out.get_mut(1..3) {
            *h1 = 0x40 | ((field_len >> 8) as u8);
            *h2 = (field_len & 0xff) as u8;
        }
    } else if field_len < 64 {
        if let Some(slot) = out.get_mut(1) {
            *slot = field_len as u8;
        }
        out.copy_within(3.., 2);
        out.pop();
    } else {
        let mut hdr = Vec::with_capacity(9);
        write_varint(&mut hdr, 0x01);
        write_varint(&mut hdr, field_len as u64);
        out.splice(0..3, hdr);
    }
    out
}
/// Frame one DATA chunk (`0x00` type + length + payload). Concatenated DATA frames
/// reassemble byte-identically to one big DATA frame, so the streaming path is wire-equal
/// to the buffered path for the same body.
fn encode_h3_data_frame(out: &mut Vec<u8>, chunk: &[u8]) {
    write_varint(out, 0x00); // DATA
    write_varint(out, chunk.len() as u64);
    out.extend_from_slice(chunk);
}

/// Encode a complete HTTP/3 response: HEADERS frame + (optional) single DATA frame.
fn encode_h3_response(status: http::StatusCode, headers: &http::HeaderMap, body: &[u8]) -> Vec<u8> {
    let mut out = encode_h3_headers_frame(status, headers);
    if !body.is_empty() {
        encode_h3_data_frame(&mut out, body);
    }
    out
}

/// Send `response` as the stream's whole response through the pending-send machinery, so a
/// blocked stream drains on Writable instead of being cut short.
fn queue_final_response(
    c: &mut quinn_proto::Connection,
    st: &mut H3State,
    id: StreamId,
    response: Vec<u8>,
) {
    st.pending.insert(
        id,
        PendingSend {
            completion: None,
            parts: std::iter::once(PendingPart::contiguous(response, None)).collect(),
            fin: true,
            headers_on_wire: false,
            stall: None,
        },
    );
    pump_stream(c, st, id);
}

/// A minimal HTTP/3 error response (status only).
fn h3_error(status: http::StatusCode) -> Vec<u8> {
    encode_h3_response(status, &http::HeaderMap::new(), b"")
}

/// The bodiless 413 H1 and H2 send for an over-limit request body.
fn h3_payload_too_large() -> Vec<u8> {
    let mut headers = http::HeaderMap::new();
    headers.insert(
        http::header::CONTENT_LENGTH,
        http::HeaderValue::from_static("0"),
    );
    encode_h3_response(http::StatusCode::PAYLOAD_TOO_LARGE, &headers, b"")
}

/// The result of dispatching an H3 request: either a whole buffered response (errors,
/// small/HIT bodies — sent as one `Completion::Full`) or a streamed response (HEADERS frame
/// + a chunk source the spawn task forwards as `Completion::Chunk`s, so a large body flows
/// out as the backend produces it instead of buffering whole).
struct H3Outcome {
    body: H3Body,
    completion: Option<hj_core::ResponseCompletion>,
}
impl H3Outcome {
    fn full(data: Vec<u8>) -> Self {
        Self {
            body: H3Body::Full {
                data: Bytes::from(data),
                lease: None,
            },
            completion: None,
        }
    }
}
struct H3FramesBody {
    head: Vec<u8>,
    head_lease: Option<H3EgressLease>,
    rx: tokio::sync::mpsc::Receiver<Result<crate::uring::bridge::StreamFrame, ()>>,
    max_fields: usize,
}
enum H3Body {
    Full {
        data: Bytes,
        lease: Option<H3EgressLease>,
    },
    Buffered {
        head: Bytes,
        body: Bytes,
        lease: Option<H3EgressLease>,
    },
    DynamicBuffered {
        status: http::StatusCode,
        headers: H3DynHeaders,
        body: Bytes,
        egress_budget: Option<H3EgressBudget>,
    },
    Stream {
        head: Vec<u8>,
        head_lease: Option<H3EgressLease>,
        rx: tokio::sync::mpsc::Receiver<Result<bytes::Bytes, ()>>,
    },
    Frames(Box<H3FramesBody>),
}

struct H3RequestHeaders {
    method: Vec<u8>,
    path: Vec<u8>,
    authority: Option<Vec<u8>>,
    regular: Vec<(Vec<u8>, Vec<u8>)>,
}

fn h3_handshake_server_name(conn: &quinn_proto::Connection) -> Option<Arc<str>> {
    conn.crypto_session()
        .handshake_data()?
        .downcast::<quinn_proto::crypto::rustls::HandshakeData>()
        .ok()?
        .server_name
        .map(|name| Arc::from(name.as_str()))
}

fn split_h3_request_headers(headers: Vec<(Vec<u8>, Vec<u8>)>) -> Option<H3RequestHeaders> {
    let (mut method, mut scheme, mut path, mut authority) = (None, None, None, None);
    let mut regular = Vec::new();
    let mut seen_regular = false;
    for (name, value) in headers {
        if name.first() == Some(&b':') {
            if seen_regular {
                return None;
            }
            let duplicate = match name.as_slice() {
                b":method" => method.replace(value).is_some(),
                b":scheme" => scheme.replace(value).is_some(),
                b":path" => path.replace(value).is_some(),
                b":authority" => authority.replace(value).is_some(),
                _ => return None,
            };
            if duplicate {
                return None;
            }
        } else {
            seen_regular = true;
            regular.push((name, value));
        }
    }
    if scheme.as_deref() != Some(b"https") || method.as_deref() == Some(b"CONNECT") {
        return None;
    }
    Some(H3RequestHeaders {
        method: method?,
        path: path?,
        authority,
        regular,
    })
}

fn decode_h3_trailers(field: &[u8], max_field_section_size: usize) -> Option<http::HeaderMap> {
    let mut fields = http::HeaderMap::new();
    qpack_decode_into(field, max_field_section_size, |name, value| {
        if name.first() == Some(&b':') || name.iter().any(|b| b.is_ascii_uppercase()) {
            return false;
        }
        let (Ok(name), Ok(value)) = (
            http::HeaderName::from_bytes(name),
            http::HeaderValue::from_bytes(value),
        ) else {
            return false;
        };
        fields.append(name, value);
        true
    })?;
    hj_core::trailers::validate_trailers(&fields, max_field_section_size).ok()?;
    Some(fields)
}

#[cfg(test)]
fn valid_h3_trailers(field: &[u8], max_field_section_size: usize) -> bool {
    decode_h3_trailers(field, max_field_section_size).is_some()
}

/// Single-pass zero-intermediate-Vec QPACK request head decoder and validator for the
/// common bodiless-request path (`decoded_head.is_none()`). Enforces the exact same
/// RFC 9114 rules as `split_h3_request_headers` + `resolve_content_length` +
/// `build_h3_request_head`.
fn decode_h3_request_direct(
    field: &[u8],
    max_header_bytes: usize,
    body_len: usize,
    inbody: hj_core::IncomingBody,
) -> Option<(hj_core::Request, usize)> {
    let mut method: Option<http::Method> = None;
    let mut scheme_ok = false;
    let mut seen_scheme = false;
    let mut uri: Option<http::Uri> = None;
    let mut is_star_path = false;
    let mut authority: Option<http::HeaderValue> = None;
    let mut regular_host: Option<http::HeaderValue> = None;
    let mut seen_regular = false;
    let mut headers = http::HeaderMap::with_capacity(16);
    let mut cookie_count = 0usize;
    let mut declared_cl: Option<usize> = None;

    let decoded_size = qpack_decode_into(field, max_header_bytes, |name, value| {
        if name.first() == Some(&b':') {
            if seen_regular {
                return false;
            }
            match name {
                b":method" => {
                    if method.is_some() || value == b"CONNECT" {
                        return false;
                    }
                    let m = match value {
                        b"GET" => http::Method::GET,
                        b"HEAD" => http::Method::HEAD,
                        b"POST" => http::Method::POST,
                        _ => {
                            let Ok(m) = http::Method::from_bytes(value) else {
                                return false;
                            };
                            m
                        }
                    };
                    method = Some(m);
                }
                b":scheme" => {
                    if seen_scheme {
                        return false;
                    }
                    seen_scheme = true;
                    scheme_ok = value == b"https";
                }
                b":path" => {
                    if uri.is_some() {
                        return false;
                    }
                    let Ok(path_str) = std::str::from_utf8(value) else {
                        return false;
                    };
                    if value.contains(&b'#')
                        || !(value.starts_with(b"/") || value == b"*")
                        || value.starts_with(b"//")
                        || value.starts_with(b"/\\")
                    {
                        return false;
                    }
                    is_star_path = value == b"*";
                    let Ok(u) = path_str.parse::<http::Uri>() else {
                        return false;
                    };
                    uri = Some(u);
                }
                b":authority" => {
                    if authority.is_some() {
                        return false;
                    }
                    let Ok(text) = std::str::from_utf8(value) else {
                        return false;
                    };
                    if !hj_core::valid_http_authority(text) {
                        return false;
                    }
                    let Ok(hv) = http::HeaderValue::from_bytes(value) else {
                        return false;
                    };
                    authority = Some(hv);
                }
                _ => return false,
            }
            return true;
        }
        seen_regular = true;
        if name.iter().any(|b| b.is_ascii_uppercase()) {
            return false;
        }
        let (Ok(hname), Ok(hval)) = (
            http::HeaderName::from_bytes(name),
            http::HeaderValue::from_bytes(value),
        ) else {
            return false;
        };
        if hj_core::is_connection_specific_request_header(hname.as_str()) {
            return false;
        }
        if hname == http::header::TE && !hval.as_bytes().eq_ignore_ascii_case(b"trailers") {
            return false;
        }
        if matches!(hval.as_bytes().first(), Some(b' ' | b'\t'))
            || matches!(hval.as_bytes().last(), Some(b' ' | b'\t'))
        {
            return false;
        }
        if hname == http::header::CONTENT_LENGTH {
            let Ok(Some(parsed_cl)) = super::codec::resolve_content_length(std::iter::once(value))
            else {
                return false;
            };
            if let Some(prev) = declared_cl
                && prev != parsed_cl
            {
                return false;
            }
            declared_cl = Some(parsed_cl);
        }
        if hname == http::header::HOST {
            let Ok(text) = hval.to_str() else {
                return false;
            };
            if !hj_core::valid_http_authority(text) {
                return false;
            }
            if regular_host.replace(hval).is_some() {
                return false;
            }
        } else {
            if hname == http::header::COOKIE {
                cookie_count += 1;
            }
            headers.append(hname, hval);
        }
        true
    })?;

    if !scheme_ok {
        return None;
    }
    let method = method?;
    let uri = uri?;
    if is_star_path && method != http::Method::OPTIONS {
        return None;
    }
    if declared_cl.is_some_and(|cl| cl != body_len) {
        return None;
    }
    match (authority, regular_host) {
        (Some(auth), Some(host)) if auth.as_bytes() != host.as_bytes() => return None,
        (Some(auth), _) => {
            headers.append(http::header::HOST, auth);
        }
        (None, Some(host)) => {
            headers.append(http::header::HOST, host);
        }
        (None, None) => return None,
    }
    if cookie_count > 1 {
        hj_core::coalesce_cookie_crumbs(&mut headers);
    }
    let mut req = http::Request::new(inbody);
    *req.version_mut() = http::Version::HTTP_3;
    *req.method_mut() = method;
    *req.uri_mut() = uri;
    *req.headers_mut() = headers;
    Some((req, decoded_size))
}

/// Validate the decoded H3 request head and construct the HTTP request builder.
/// Keeping raw pseudo-header checks here avoids `http::Uri` silently discarding
/// fragments, and gives tests a seam that consumes real QPACK-decoded fields.
fn build_h3_request_head(head: H3RequestHeaders) -> Option<http::request::Builder> {
    let H3RequestHeaders {
        method,
        path,
        authority,
        regular,
    } = head;
    let method = http::Method::from_bytes(&method).ok()?;
    let path_str = std::str::from_utf8(&path).ok()?;
    if path.contains(&b'#') || !(path.starts_with(b"/") || path.as_slice() == b"*") {
        return None;
    }
    // Network-path reference (//authority/...): http::Uri would parse the
    // authority out of :path, diverging from the routed :authority (#587).
    if path.starts_with(b"//") || path.starts_with(b"/\\") {
        return None;
    }
    if path.as_slice() == b"*" && method != http::Method::OPTIONS {
        return None;
    }

    let authority_value = match authority.as_deref() {
        Some(raw) => {
            let text = std::str::from_utf8(raw).ok()?;
            // H3 is HTTPS-only here. RFC 9113/9114 forbid empty HTTP(S)
            // authorities and userinfo even though generic URI syntax permits both.
            if !hj_core::valid_http_authority(text) {
                return None;
            }
            Some(http::HeaderValue::from_bytes(raw).ok()?)
        }
        None => None,
    };
    let mut builder = http::Request::builder()
        .version(http::Version::HTTP_3)
        .method(method)
        .uri(path_str);
    let mut regular_host: Option<http::HeaderValue> = None;
    for (raw_name, raw_value) in regular {
        if raw_name.iter().any(|b| b.is_ascii_uppercase()) {
            return None;
        }
        let name = http::HeaderName::from_bytes(&raw_name).ok()?;
        let value = http::HeaderValue::from_bytes(&raw_value).ok()?;
        if hj_core::is_connection_specific_request_header(name.as_str()) {
            return None;
        }
        if name == http::header::TE && !value.as_bytes().eq_ignore_ascii_case(b"trailers") {
            return None;
        }
        if matches!(value.as_bytes().first(), Some(b' ' | b'\t'))
            || matches!(value.as_bytes().last(), Some(b' ' | b'\t'))
        {
            return None;
        }
        if name == http::header::HOST {
            let text = value.to_str().ok()?;
            if !hj_core::valid_http_authority(text) {
                return None;
            }
            if regular_host.replace(value).is_some() {
                return None;
            }
        } else {
            builder = builder.header(name, value);
        }
    }

    match (authority_value, regular_host) {
        (Some(authority), Some(host)) if authority.as_bytes() != host.as_bytes() => return None,
        (Some(authority), _) => builder = builder.header(http::header::HOST, authority),
        (None, Some(host)) => builder = builder.header(http::header::HOST, host),
        // RFC 9114 §4.3.1: an https request MUST carry :authority or Host
        // (H1 answers the same shape with 400).
        (None, None) => return None,
    }
    Some(builder)
}

/// Validate one H3 request and dispatch it through the selected application
/// engine. App-layer mTLS and response framing are shared by both engines.
async fn handle_h3_request(
    req_frames: H3FrameCounter,
    req_body: Vec<u8>,
    body_lease: Option<hj_core::budget::BodyBufferLease>,
    has_client_cert: bool,
    tls: Option<hj_core::TlsParams>,
    sni: Option<Arc<str>>,
    peer: SocketAddr,
    local: SocketAddr,
    bridge: &Bridge,
    client_auth: crate::uring::ClientAuth,
    request_limits: H3RequestLimits,
    request_generation: Option<crate::serving_generation::RequestGeneration>,
    request_engine: Option<(&H3RequestEngine, hj_h2::server::StreamLoad)>,
    egress_budget: Option<H3EgressBudget>,
    max_field_section_size: std::rc::Rc<std::cell::Cell<Option<u64>>>,
) -> H3Outcome {
    if client_auth.required() && !has_client_cert && !hj_core::is_trusted_internal_peer(peer.ip()) {
        return H3Outcome::full(h3_error(http::StatusCode::FORBIDDEN));
    }
    let trailer_budget = if req_frames.trailers.is_some() {
        body_lease.as_ref().map(|lease| lease.budget().clone())
    } else {
        None
    };
    let Some((parsed, decoded_head)) = req_frames.finish(req_body, body_lease) else {
        return H3Outcome::full(h3_error(http::StatusCode::BAD_REQUEST));
    };
    if parsed.body.len() > request_limits.max_body_bytes {
        return H3Outcome::full(h3_error(http::StatusCode::PAYLOAD_TOO_LARGE));
    }
    let body_b = parsed.body;
    let body_len = body_b.len();
    let inbody: hj_core::IncomingBody = if body_b.is_empty() {
        hj_core::empty_incoming()
    } else {
        use http_body_util::BodyExt;
        http_body_util::Full::new(body_b)
            .map_err(|n| match n {})
            .boxed()
    };
    let had_decoded_head = decoded_head.is_some();
    let (mut req, initial_field_size) = if let Some((headers, initial_field_size)) = decoded_head {
        let head = match split_h3_request_headers(headers) {
            Some(h) => h,
            None => return H3Outcome::full(h3_error(http::StatusCode::BAD_REQUEST)),
        };
        let declared_cl = {
            let values = head
                .regular
                .iter()
                .filter(|(n, _)| n.as_slice() == b"content-length")
                .map(|(_, v)| v.as_slice());
            match super::codec::resolve_content_length(values) {
                Ok(cl) => cl,
                Err(()) => return H3Outcome::full(h3_error(http::StatusCode::BAD_REQUEST)),
            }
        };
        if declared_cl.is_some_and(|cl| cl != body_len) {
            return H3Outcome::full(h3_error(http::StatusCode::BAD_REQUEST));
        }
        let builder = match build_h3_request_head(head) {
            Some(head) => head,
            None => return H3Outcome::full(h3_error(http::StatusCode::BAD_REQUEST)),
        };
        let mut req = match builder.body(inbody) {
            Ok(r) => r,
            Err(_) => return H3Outcome::full(h3_error(http::StatusCode::BAD_REQUEST)),
        };
        hj_core::coalesce_cookie_crumbs(req.headers_mut());
        (req, initial_field_size)
    } else {
        match decode_h3_request_direct(
            &parsed.field,
            request_limits.max_header_bytes,
            body_len,
            inbody,
        ) {
            Some(pair) => pair,
            None => return H3Outcome::full(h3_error(http::StatusCode::BAD_REQUEST)),
        }
    };
    if let Some(field) = parsed.trailers.as_deref() {
        let Some(fields) = decode_h3_trailers(
            field,
            request_limits
                .max_header_bytes
                .saturating_sub(initial_field_size),
        ) else {
            return H3Outcome::full(h3_error(http::StatusCode::BAD_REQUEST));
        };
        let bytes: usize = fields
            .iter()
            .map(|(name, value)| name.as_str().len() + value.as_bytes().len() + 64)
            .sum();
        let mut lease = trailer_budget.map(hj_core::budget::BodyBufferLease::new);
        if lease
            .as_mut()
            .is_some_and(|lease| !lease.reserve(bytes as u64))
        {
            return H3Outcome::full(h3_error(http::StatusCode::SERVICE_UNAVAILABLE));
        }
        req.extensions_mut().insert(hj_core::body::RequestTrailers(
            fields.keys().cloned().collect(),
        ));
        let body = std::mem::replace(req.body_mut(), hj_core::empty_incoming());
        *req.body_mut() = hj_core::body::with_leased_incoming_trailers(body, fields, lease);
    }
    let ctx = BridgeCtx {
        peer,
        local,
        proto: Proto::Http3,
        is_tls: true,
        direct_file_egress: false,
        peer_unix: false,
        client_auth_requested: client_auth.requested(),
        sni,
        tls,
        request_generation,
        prepared_prefix: None,
        queued_at: None,
        trace: None,
        lsapi_resume: None,
        response_budget: egress_budget
            .as_ref()
            .map_or_else(crate::uring::bridge::connection_response_budget, |budget| {
                budget.bridge.clone()
            }),
        tcp_fd: None,
    };
    // A HEAD response must carry no DATA (RFC 9114): even if the pipeline streams a body,
    // emit headers only and don't open a streamed body.
    let is_head = req.method() == http::Method::HEAD;
    let static_only_qpack = parsed.field.len() >= 2 && parsed.field[0] == 0 && parsed.field[1] == 0;
    let raw_qpack =
        (body_len == 0 && parsed.trailers.is_none() && (!had_decoded_head || static_only_qpack))
            .then_some(parsed.field.as_slice());
    let response = match request_engine {
        Some((engine, stream_load)) => {
            engine
                .dispatch_with_raw_qpack(bridge, req, ctx, raw_qpack, stream_load)
                .await
        }
        None => bridge.dispatch(req, ctx).await,
    };
    match response.map(crate::uring::bridge::no_upgrade_final) {
        Some(mut r) => {
            let mut completion = r.completion;
            let status = r.status;
            let shared_headers = r.shared_headers;
            let mut headers = r.headers;
            let streaming_unknown_len = match &r.body {
                crate::uring::bridge::BridgeBody::Stream { len: Some(n), .. } => {
                    // The bridge stripped the file's framing; restate its known length.
                    headers.insert(http::header::CONTENT_LENGTH, http::HeaderValue::from(*n));
                    false
                }
                crate::uring::bridge::BridgeBody::Stream { len: None, .. }
                | crate::uring::bridge::BridgeBody::Frames { .. } => true,
                _ => false,
            };
            // Fast-memo hits carry pre-sanitized status-200 GET headers in `shared_headers`
            // so we encode straight from `&Arc<HeaderMap>` without cloning `HeaderMap`.
            let shared_200 = if let Some(ref shared) = shared_headers
                && !is_head
                && status == http::StatusCode::OK
                && !streaming_unknown_len
            {
                Some(shared)
            } else {
                None
            };
            let (body_forbidden, headers_ref): (bool, &http::HeaderMap) =
                if let Some(shared) = shared_200 {
                    (false, shared.as_ref())
                } else {
                    if let Some(shared) = shared_headers.as_ref()
                        && headers.is_empty()
                    {
                        headers = (**shared).clone();
                    }
                    let forbidden = prepare_h3_response_headers(
                        &mut headers,
                        is_head,
                        status,
                        streaming_unknown_len,
                    );
                    (forbidden, &headers)
                };
            // #626 (RFC 9114 §7.2.4.1): never emit a field section larger than
            // the peer's SETTINGS_MAX_FIELD_SECTION_SIZE — a conforming client
            // would abort the stream with H3_MESSAGE_ERROR. Fall back to a
            // minimal 500 head (status only, the smallest legal section).
            if max_field_section_size.get().is_some_and(|limit| {
                let size = match shared_200 {
                    Some(shared) => cached_h3_shared_field_section_size(shared),
                    None => h3_field_section_size(status, headers_ref),
                };
                size > limit
            }) {
                if let crate::uring::bridge::BridgeBody::Stream { rx, .. } = &mut r.body {
                    rx.close();
                }
                if let Some(completion) = completion.take() {
                    completion.finish(hj_core::ResponseEnd::Cancelled);
                }
                return H3Outcome::full(h3_error(http::StatusCode::INTERNAL_SERVER_ERROR));
            }
            match r.body {
                // Small / HIT / sub-threshold dynamic bodies: buffered + sent whole — byte-identical
                // to the previous path.
                crate::uring::bridge::BridgeBody::Full(b) => {
                    const H3_COALESCE_BODY_MAX: usize = 4096;
                    let body = buffered_h3_body(status, body_forbidden, b);
                    if headers_ref.len() >= qpack_dyn::MIN_DYNAMIC_HEADERS {
                        let dyn_headers = match shared_200 {
                            Some(shared) => H3DynHeaders::Shared(Arc::clone(shared)),
                            None => H3DynHeaders::Owned(headers),
                        };
                        H3Outcome {
                            body: H3Body::DynamicBuffered {
                                status,
                                headers: dyn_headers,
                                body,
                                egress_budget,
                            },
                            completion,
                        }
                    } else if !body.is_empty() && body.len() <= H3_COALESCE_BODY_MAX {
                        // Small-body coalescing: append DATA frame directly onto `head`
                        // and emit `H3Body::Full` — eliminates Arc<H3EgressLease>, a
                        // second `Bytes::from_owner`, and 2 extra quinn SendStream writes.
                        let mut data = if let Some(shared) = shared_200 {
                            encode_cached_h3_shared_headers_with_extra(shared, body.len() + 4)
                        } else {
                            encode_h3_headers_frame_with_extra(status, headers_ref, body.len() + 4)
                        };
                        encode_h3_data_frame(&mut data, &body);
                        let lease = match reserve_h3_egress(egress_budget.as_ref(), data.len()) {
                            Ok(lease) => lease,
                            Err(()) => {
                                if let Some(completion) = completion.take() {
                                    completion.finish(hj_core::ResponseEnd::Cancelled);
                                }
                                return H3Outcome::full(h3_error(
                                    http::StatusCode::SERVICE_UNAVAILABLE,
                                ));
                            }
                        };
                        H3Outcome {
                            body: H3Body::Full {
                                data: hj_core::recycle::BODY_BUFS
                                    .freeze(data, hj_core::recycle::BODY_BUF_CAP),
                                lease,
                            },
                            completion,
                        }
                    } else {
                        let head = if let Some(shared) = shared_200 {
                            encode_cached_h3_shared_headers_bytes(shared)
                        } else {
                            Bytes::from(encode_h3_headers_frame(status, headers_ref))
                        };
                        let framed_body = if body.is_empty() {
                            0
                        } else {
                            body.len().saturating_add(16)
                        };
                        // A body with another owner (page cache, static cache, memo, or a
                        // buffer the bridge already leased) adds no memory of its own.
                        let (owned, shared) = if body.is_unique() {
                            (head.len().saturating_add(framed_body), 0)
                        } else {
                            (head.len(), framed_body)
                        };
                        let reserved = match egress_budget.as_ref() {
                            Some(budget) => budget
                                .reserve_with_shared(owned, shared)
                                .map(Some)
                                .ok_or(()),
                            None => Ok(None),
                        };
                        let lease = match reserved {
                            Ok(lease) => lease,
                            Err(()) => {
                                if let Some(completion) = completion.take() {
                                    completion.finish(hj_core::ResponseEnd::Cancelled);
                                }
                                return H3Outcome::full(h3_error(
                                    http::StatusCode::SERVICE_UNAVAILABLE,
                                ));
                            }
                        };
                        H3Outcome {
                            body: if body.is_empty() {
                                H3Body::Full { data: head, lease }
                            } else {
                                H3Body::Buffered { head, body, lease }
                            },
                            completion,
                        }
                    }
                }
                crate::uring::bridge::BridgeBody::File(_) => {
                    H3Outcome::full(h3_error(http::StatusCode::INTERNAL_SERVER_ERROR))
                }
                crate::uring::bridge::BridgeBody::Frames { mut rx, .. } => {
                    let head = encode_h3_headers_frame(status, headers_ref);
                    let lease = match reserve_h3_egress(egress_budget.as_ref(), head.len()) {
                        Ok(lease) => lease,
                        Err(()) => {
                            rx.close();
                            return H3Outcome::full(h3_error(
                                http::StatusCode::SERVICE_UNAVAILABLE,
                            ));
                        }
                    };
                    if body_forbidden {
                        rx.close();
                        H3Outcome {
                            body: H3Body::Full {
                                data: Bytes::from(head),
                                lease,
                            },
                            completion,
                        }
                    } else {
                        H3Outcome {
                            body: H3Body::Frames(Box::new(H3FramesBody {
                                head,
                                head_lease: lease,
                                rx,
                                max_fields: max_field_section_size
                                    .get()
                                    .unwrap_or(64 * 1024)
                                    .min(64 * 1024)
                                    as usize,
                            })),
                            completion,
                        }
                    }
                }
                // Large / SSE / proxy bodies: stream the HEADERS now and forward DATA chunks as the
                // backend produces them, instead of buffering the whole body first.
                crate::uring::bridge::BridgeBody::Stream { mut rx, .. } => {
                    let head = encode_h3_headers_frame(status, headers_ref);
                    let head_lease = match reserve_h3_egress(egress_budget.as_ref(), head.len()) {
                        Ok(lease) => lease,
                        Err(()) => {
                            rx.close();
                            if let Some(completion) = completion.take() {
                                completion.finish(hj_core::ResponseEnd::Cancelled);
                            }
                            return H3Outcome::full(h3_error(
                                http::StatusCode::SERVICE_UNAVAILABLE,
                            ));
                        }
                    };
                    if body_forbidden {
                        rx.close();
                        H3Outcome {
                            body: H3Body::Full {
                                data: Bytes::from(head),
                                lease: head_lease,
                            },
                            completion,
                        }
                    } else {
                        H3Outcome {
                            body: H3Body::Stream {
                                head,
                                head_lease,
                                rx,
                            },
                            completion,
                        }
                    }
                }
            }
        }
        None => H3Outcome::full(h3_error(http::StatusCode::BAD_GATEWAY)),
    }
}

/// Real-pipeline io_uring H3 listener: per-core monoio runtimes driving quinn-proto, each
/// dispatching requests through `bridge`. This is the ONLY H3 transport (the tokio/quinn
/// adapter was removed 2026-06-21); production serves H3 here unconditionally.
/// The returned group is prepared, not serving; its owner must call `activate`.
pub(crate) fn serve_h3_pipeline(
    addr: SocketAddr,
    workers: usize,
    rustls_cfg: Arc<rustls::ServerConfig>,
    bridge: Bridge,
    client_auth: crate::uring::ClientAuth,
    mut runtime: H3RuntimeConfig,
    inherited: Option<Vec<std::net::UdpSocket>>,
    shutdown: CancellationToken,
) -> io::Result<(super::WorkerGroup, QuicReloadHandle)> {
    // Bind UDP sockets + attach SO_ATTACH_REUSEPORT_CBPF *before* preparing the
    // initial QuicServerPolicy so `server_config()` observes the final
    // `H3_DCID_CBPF_ACTIVE` flag on boot (not only after a SIGHUP reload).
    let sockets = h3_udp_sockets(inherited, addr, workers)?;
    let serving_view = runtime.serving_view.clone();
    let policy = match serving_view.clone() {
        Some(view) => PreparedQuicPolicy::prepare(view, rustls_cfg, client_auth)?,
        None => PreparedQuicPolicy::prepare_unscoped(rustls_cfg, client_auth)?,
    };
    let policy_handle = QuicReloadHandle::new(policy);
    let worker_count = sockets.len();
    if H3_DCID_CBPF_ACTIVE.load(std::sync::atomic::Ordering::Relaxed) {
        runtime.steering = datagram::Steering::new(worker_count);
    }
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let mut group = match serving_view {
        Some(view) => super::WorkerGroup::for_epoch(&shutdown, view.trust_epoch()),
        None => super::WorkerGroup::new(&shutdown),
    };
    for (core, std_sock) in sockets.into_iter().enumerate() {
        let bridge = bridge.clone();
        let runtime = runtime.clone();
        let policy_handle = policy_handle.clone();
        let ready = ready_tx.clone();
        let activation = group.activation_gate();
        group.spawn(
            std::thread::Builder::new()
                .name(format!("hj-uring-h3p-{core}"))
                .stack_size(crate::RUNTIME_THREAD_STACK_BYTES),
            move |shutdown| {
                super::place_serving_thread(core, worker_count);
                per_core_h3_pipeline(
                    core,
                    std_sock,
                    addr,
                    bridge,
                    policy_handle,
                    runtime,
                    shutdown,
                    ready,
                    activation,
                )
            },
        )?;
    }
    drop(ready_tx);
    super::wait_for_worker_readiness("HTTP/3", worker_count, ready_rx)?;
    Ok((group, policy_handle))
}

/// The per-core UDP socket set for the io_uring H3 transport: the inherited
/// socket-activation fds when present (kernel SO_REUSEPORT fan-out, already bound as
/// root by the `.socket` unit) — the process runs as `nobody` and CANNOT self-bind
/// privileged :443, so adopting these is mandatory in prod. One monoio core per
/// inherited fd; self-bind `workers`-many only for non-activated alt-port / manual runs.
/// Mirrors `server::take_or_bind_udp` (the tokio H3 path) and `uring::uring_listeners`.
fn h3_udp_sockets(
    inherited: Option<Vec<std::net::UdpSocket>>,
    addr: SocketAddr,
    workers: usize,
) -> io::Result<Vec<std::net::UdpSocket>> {
    let socks: Vec<std::net::UdpSocket> = match inherited {
        Some(v) if !v.is_empty() => {
            for s in &v {
                s.set_nonblocking(true)?;
            }
            v
        }
        _ => (0..workers.max(1))
            .map(|_| reuseport_udp(addr))
            .collect::<io::Result<_>>()?,
    };
    // Bump SO_SNDBUF/SO_RCVBUF: the default (~208 KiB) caps a single send burst, so a
    // response > ~256 KiB fills the kernel send buffer mid-burst → EWOULDBLOCK → a
    // writability stall per refill (the measured >256 KiB throughput cliff). A larger
    // socket buffer lets quinn-proto's congestion-window-sized bursts leave in one go.
    // (Capped by net.core.{w,r}mem_max; best-effort.)
    for s in &socks {
        let r = socket2::SockRef::from(s);
        let _ = r.set_send_buffer_size(8 << 20);
        let _ = r.set_recv_buffer_size(8 << 20);
    }
    let dcid_active = socks.len() == 1
        || socks
            .first()
            .is_some_and(|first| attach_quic_dcid_reuseport_cbpf(first, socks.len()));
    H3_DCID_CBPF_ACTIVE.store(dcid_active, std::sync::atomic::Ordering::Relaxed);
    if dcid_active && socks.len() > 1 {
        tracing::info!(
            workers = socks.len(),
            "H3 SO_REUSEPORT QUIC DCID cBPF steering enabled (migration=true)"
        );
    }
    Ok(socks)
}

fn per_core_h3_pipeline(
    core: usize,
    std_sock: std::net::UdpSocket,
    local: SocketAddr,
    bridge: Bridge,
    policy_handle: QuicReloadHandle,
    runtime: H3RuntimeConfig,
    shutdown: CancellationToken,
    ready: super::WorkerReadyTx,
    activation: super::worker_group::ActivationGate,
) {
    let _pinned_classes =
        crate::memtrim::pin_size_classes(super::WORKER_PIN_MIN_CLASS, super::WORKER_PIN_MAX_CLASS);
    let _pinned_h3_burst = crate::memtrim::worker_burst_pins(crate::memtrim::Transport::Quic);
    let initial_policy = policy_handle.load_full();
    let mut rt = match super::build_h3_core_runtime() {
        Ok(runtime) => runtime,
        Err(error) => {
            let _ = ready.send(Err(format!("build monoio runtime: {error}")));
            return;
        }
    };
    rt.block_on(async move {
        let udp = match UdpSocket::from_std(std_sock) {
            Ok(u) => u,
            Err(e) => {
                let _ = ready.send(Err(format!("adopt UDP listener: {e}")));
                tracing::error!(core, error = %e, "uring h3-pipeline: adopt reuseport udp failed");
                return;
            }
        };
        let mut ep_cfg = EndpointConfig::default();
        let worker_cid_idx = (core & 0xff) as u8;
        crate::pipeline::h3_pages::register(core);
        ep_cfg.cid_generator(move || Box::new(WorkerCidGenerator::new(worker_cid_idx)));
        let endpoint = Endpoint::new(
            Arc::new(ep_cfg),
            Some(initial_policy.config.clone()),
            true,
            None,
        );
        thread_local! {
            static H3_CHUNK_TICKER: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        }
        let core_shutdown = super::CoreShutdown::from_parent(shutdown);
        let shutdown = core_shutdown.token();
        if !H3_CHUNK_TICKER.with(|started| started.replace(true)) {
            monoio::spawn(super::access_chunk_flush_ticker(shutdown.clone(), None));
        }
        if let Err(e) = endpoint_loop_concurrent(
            udp,
            endpoint,
            local,
            bridge,
            policy_handle,
            runtime,
            shutdown,
            ready.clone(),
            activation,
        )
        .await
        {
            // Before readiness this rejects the entire candidate; after readiness
            // the receiver is gone and the error is a serving-runtime failure.
            let _ = ready.send(Err(format!("prepare or drive QUIC endpoint: {e}")));
            tracing::error!(core, error = %e, "uring h3-pipeline: endpoint loop ended");
        }
        super::connection_task::abandon_tasks().await;
        // The ticker can stop at the shutdown signal while established streams
        // continue draining. Flush pending batched H3 memo hints and ship final
        // access-log chunks on this same worker before it joins.
        crate::pipeline::flush_access_chunks();
    });
}

#[cfg(test)]
mod tests;
