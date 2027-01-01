use super::*;
use hj_core::config::{AffinityKey, LoadBalanceConfig, LoadBalancePolicy};
use sha1::{Digest, Sha1};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct GroupKey {
    peers: Vec<PoolKey>,
    config: LoadBalanceConfig,
}
impl GroupKey {
    pub(super) fn new(t: &ProxyTarget, max: u32, keep: Duration, connect: Duration) -> Self {
        let target = GroupKeyRef {
            target: t,
            max,
            keep,
            connect,
        };
        Self {
            peers: target.peers().map(PoolKeyRef::to_key).collect(),
            config: t.load_balance.clone(),
        }
    }
    pub(super) fn authenticated(&self) -> bool {
        self.peers.iter().any(PoolKey::has_configured_tls_files)
    }
}
// A lookup key borrows the request target: constructing the owned key clones
// every peer and its full failover list. Keep equality exact after hashing.
struct GroupKeyRef<'a> {
    target: &'a ProxyTarget,
    max: u32,
    keep: Duration,
    connect: Duration,
}
impl<'a> GroupKeyRef<'a> {
    fn peers(&self) -> impl Iterator<Item = PoolKeyRef<'a>> {
        let t = self.target;
        PoolKeyRef::peers(
            t,
            0,
            t.max_conns.unwrap_or(self.max),
            t.keep_alive.unwrap_or(self.keep),
            t.connect_timeout.unwrap_or(self.connect),
        )
    }
}
impl std::hash::Hash for GroupKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.peers.len().hash(state);
        for peer in &self.peers {
            peer.hash(state);
        }
        self.config.hash(state);
    }
}
impl std::hash::Hash for GroupKeyRef<'_> {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        (1 + self.target.failover.len()).hash(state);
        for peer in self.peers() {
            peer.hash(state);
        }
        self.target.load_balance.hash(state);
    }
}
impl hashbrown::Equivalent<GroupKey> for GroupKeyRef<'_> {
    fn equivalent(&self, key: &GroupKey) -> bool {
        key.config == self.target.load_balance
            && key.peers.len() == 1 + self.target.failover.len()
            && self
                .peers()
                .zip(&key.peers)
                .all(|(peer, key)| peer.equivalent(key))
    }
}
pub(super) struct Peer {
    pub(super) health: Mutex<super::health::HealthState>,
    pub(super) target: ProxyTarget,
    pub(super) upstream: Arc<Upstream>,
    weight: u16,
    active: AtomicU64,
    selected: AtomicU64,
    failures: AtomicU64,
}
pub(super) struct Group {
    pub(super) peers: Vec<Arc<Peer>>,
    pub(super) config: LoadBalanceConfig,
    turns: Mutex<Vec<Turn>>,
}
/// The scheduler's record of one peer.
#[derive(Clone, Default)]
struct Turn {
    /// Smooth weighted round robin: grows by the peer's weight each time it is a candidate,
    /// and falls by the sum of those weights when it is chosen.
    current: i64,
    /// Scratch of one selection: the peer's requests in flight (0 if the policy does not
    /// count them), or `None` if it cannot take this request.
    active: Option<u64>,
}
/// A request, not a reusable connection. Move into the response or relay owner.
pub struct RequestReservation {
    peer: Arc<Peer>,
    successful: bool,
    pub(crate) permit: Option<OwnedSemaphorePermit>,
}
impl RequestReservation {
    pub(crate) fn response_received(&mut self) {
        self.successful = true;
    }
}
impl Drop for RequestReservation {
    fn drop(&mut self) {
        self.peer.active.fetch_sub(1, Ordering::Relaxed);
        if !self.successful {
            self.peer.failures.fetch_add(1, Ordering::Relaxed);
        }
    }
}
#[derive(Debug)]
pub struct PeerSnapshot {
    pub healthy: bool,
    pub probes: u64,
    pub transitions: u64,
    pub scope: String,
    pub group: String,
    pub peer: usize,
    pub active: u64,
    pub selections: u64,
    pub failures: u64,
}
impl Group {
    fn select(
        &self,
        request: Option<(std::net::IpAddr, &http::HeaderMap)>,
    ) -> Option<(Arc<Upstream>, RequestReservation)> {
        if let (LoadBalancePolicy::ConsistentHash(source), Some((ip, headers))) =
            (&self.config.policy, request)
            && let Some(key) = affinity_digest(source, ip, headers)
        {
            return self.select_affinity(&key);
        }
        let now = now_epoch_ms();
        if self.config.policy == LoadBalancePolicy::PrimaryFirst {
            let first = self.peers.iter().find(|peer| peer.available(now))?;
            return Some(Self::reserve(first.clone()));
        }
        let least_active = self.config.policy == LoadBalancePolicy::WeightedLeastActive;
        // `active / weight` of two peers is compared crosswise, without dividing.
        let scaled = |active: u64, weight: u16| u128::from(active) * u128::from(weight);
        let mut turns = self.turns.lock();
        // The smallest load, as the requests in flight and the weight of a peer that has it.
        let mut least: Option<(u64, u16)> = None;
        for (turn, peer) in turns.iter_mut().zip(&self.peers) {
            let active = if least_active {
                peer.active.load(Ordering::Relaxed)
            } else {
                0
            };
            turn.active = peer.available(now).then_some(active);
            if turn.active.is_some()
                && least.is_none_or(|(a, w)| scaled(active, w) < scaled(a, peer.weight))
            {
                least = Some((active, peer.weight));
            }
        }
        let (least, weight) = least?;
        // Smooth weighted round robin among the peers with that load: the first of those that
        // waited longest.
        let mut total = 0;
        let mut best: Option<(&mut Turn, &Arc<Peer>)> = None;
        for (turn, peer) in turns.iter_mut().zip(&self.peers) {
            let Some(active) = turn.active else {
                continue;
            };
            if scaled(active, weight) != scaled(least, peer.weight) {
                continue;
            }
            turn.current += i64::from(peer.weight);
            total += i64::from(peer.weight);
            if best.as_ref().is_none_or(|(b, _)| turn.current > b.current) {
                best = Some((turn, peer));
            }
        }
        let (turn, peer) = best?;
        turn.current -= total;
        Some(Self::reserve(peer.clone()))
    }

    #[cold]
    fn select_affinity(&self, key: &[u8; 20]) -> Option<(Arc<Upstream>, RequestReservation)> {
        let now = now_epoch_ms();
        let (_, peer) = self
            .peers
            .iter()
            .filter(|peer| peer.available(now))
            .map(|peer| (affinity_score(key, peer), peer))
            .min_by(|(a, _), (b, _)| a.total_cmp(b))?;
        Some(Self::reserve(peer.clone()))
    }

    fn reserve(peer: Arc<Peer>) -> (Arc<Upstream>, RequestReservation) {
        peer.active.fetch_add(1, Ordering::Relaxed);
        peer.selected.fetch_add(1, Ordering::Relaxed);
        (
            peer.upstream.clone(),
            RequestReservation {
                peer,
                successful: false,
                permit: None,
            },
        )
    }
}

impl Peer {
    fn available(&self, now: u64) -> bool {
        self.upstream.selectable(now) && self.health.lock().healthy
    }
}

fn affinity_digest(
    source: &AffinityKey,
    ip: std::net::IpAddr,
    headers: &http::HeaderMap,
) -> Option<[u8; 20]> {
    let mut digest = Sha1::new();
    match source {
        AffinityKey::ClientIp => match ip.to_canonical() {
            std::net::IpAddr::V4(ip) => digest.update(ip.octets()),
            std::net::IpAddr::V6(ip) => digest.update(ip.octets()),
        },
        AffinityKey::Header(name) => {
            let value = headers.get(name.as_str())?.as_bytes();
            if value.is_empty() {
                return None;
            }
            digest.update(value);
        }
        AffinityKey::Cookie(name) => {
            let value = headers
                .get_all(http::header::COOKIE)
                .iter()
                .filter_map(|header| header.to_str().ok())
                .flat_map(|header| header.split(';'))
                .filter_map(|pair| pair.trim().split_once('='))
                .find_map(|(key, value)| (key == name && !value.is_empty()).then_some(value))?;
            digest.update(value.as_bytes());
        }
    }
    Some(digest.finalize().into())
}

fn affinity_score(key: &[u8; 20], peer: &Peer) -> f64 {
    let (kind, endpoint) = match &peer.target.transport {
        TargetTransport::Tcp(addr) => (0, addr),
        TargetTransport::Uds(path) => (1, path),
    };
    let mut digest = Sha1::new();
    digest.update(key);
    digest.update([kind]);
    digest.update(endpoint.as_bytes());
    let hash = digest.finalize();
    let bits = u64::from_be_bytes(std::array::from_fn(|i| hash[i])) >> 12;
    let uniform = (bits + 1) as f64 / ((1u64 << 52) + 1) as f64;
    -uniform.ln() / f64::from(peer.weight.max(1))
}

impl UpstreamPool {
    pub(crate) fn select(
        &self,
        target: &ProxyTarget,
        max: u32,
        keep: Duration,
        connect: Duration,
        request: Option<(std::net::IpAddr, &http::HeaderMap)>,
    ) -> Result<(Arc<Upstream>, Option<RequestReservation>), hj_core::HandlerError> {
        // No group allocation or scheduler on the unchanged default path.
        if target.name.is_none() || target.load_balance == LoadBalanceConfig::default() {
            return Ok((self.get_or_create(target, max, keep, connect)?, None));
        }
        self.group(target, max, keep, connect)?
            .select(request)
            .map(|(up, r)| (up, Some(r)))
            .ok_or(hj_core::HandlerError::ServiceUnavailable)
    }
    pub(super) fn group(
        &self,
        target: &ProxyTarget,
        max: u32,
        keep: Duration,
        connect: Duration,
    ) -> Result<Arc<Group>, hj_core::HandlerError> {
        let key_ref = GroupKeyRef {
            target,
            max,
            keep,
            connect,
        };
        let mut groups = self.groups.lock();
        if let Some(group) = groups.get(&key_ref) {
            return Ok(group.clone());
        }
        let mut peers = Vec::new();
        for (i, mut p) in target.peers().into_iter().enumerate() {
            p.failover.clear();
            let upstream = self.get_or_create(
                &p,
                target.max_conns.unwrap_or(max),
                target.keep_alive.unwrap_or(keep),
                target.connect_timeout.unwrap_or(connect),
            )?;
            peers.push(Arc::new(Peer {
                health: Mutex::new(super::health::HealthState::new(
                    target.load_balance.health_check.is_none(),
                )),
                target: p,
                upstream,
                weight: target
                    .load_balance
                    .weights
                    .get(i)
                    .copied()
                    .unwrap_or(1)
                    .max(1),
                active: AtomicU64::new(0),
                selected: AtomicU64::new(0),
                failures: AtomicU64::new(0),
            }));
        }
        let group = Arc::new(Group {
            turns: Mutex::new(vec![Turn::default(); peers.len()]),
            peers,
            config: target.load_balance.clone(),
        });
        let key = GroupKey::new(target, max, keep, connect);
        groups.insert(key, group.clone());
        Ok(group)
    }
    pub fn peer_snapshots(&self) -> Vec<PeerSnapshot> {
        let published = self.published_groups.lock().clone();
        let groups = published.unwrap_or_else(|| self.groups.lock().values().cloned().collect());
        groups
            .iter()
            .flat_map(|g| {
                g.peers.iter().enumerate().map(|(i, p)| {
                    let health = p.health.lock();
                    PeerSnapshot {
                        healthy: health.healthy,
                        probes: health.probes,
                        transitions: health.transitions,
                        scope: p.target.scope.clone().unwrap_or_default(),
                        group: p.target.name.clone().unwrap_or_default(),
                        peer: i,
                        active: p.active.load(Ordering::Relaxed),
                        selections: p.selected.load(Ordering::Relaxed),
                        failures: p.failures.load(Ordering::Relaxed),
                    }
                })
            })
            .collect()
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn target(policy: LoadBalancePolicy) -> ProxyTarget {
        let mut t = ProxyTarget::parse_url("http://127.0.0.1:1")
            .unwrap()
            .in_scope("server");
        t.name = Some("test".into());
        t.failover.push(TargetTransport::Tcp("127.0.0.1:2".into()));
        t.load_balance = LoadBalanceConfig {
            policy,
            weights: vec![2, 1],
            ..Default::default()
        };
        t
    }
    fn select(pool: &UpstreamPool, t: &ProxyTarget) -> (Arc<Upstream>, Option<RequestReservation>) {
        pool.select(t, 10, Duration::from_secs(5), Duration::from_secs(1), None)
            .unwrap()
    }
    #[test]
    fn borrowed_group_lookup_reuses_only_exact_pool_identity() {
        let pool = UpstreamPool::new();
        let t = target(LoadBalancePolicy::WeightedRoundRobin);
        let group = |t: &ProxyTarget| {
            pool.group(t, 10, Duration::from_secs(5), Duration::from_secs(1))
                .unwrap()
        };
        let original = group(&t);
        assert!(Arc::ptr_eq(&original, &group(&t.clone())));
        let mut path_only = t.clone();
        path_only.path_and_query = "/another".into();
        assert!(Arc::ptr_eq(&original, &group(&path_only)));
        let mut variants = Vec::new();
        let mut v = t.clone();
        v.scope = Some("other".into());
        variants.push(v);
        let mut v = t.clone();
        v.authority = "other:443".into();
        variants.push(v);
        let mut v = t.clone();
        v.failover
            .push(TargetTransport::Uds("/tmp/another.sock".into()));
        variants.push(v);
        let mut v = t.clone();
        v.client_cert_file = Some("/tmp/cert".into());
        variants.push(v);
        let mut v = t.clone();
        v.client_key_file = Some("/tmp/key".into());
        variants.push(v);
        let mut v = t.clone();
        v.upstream_ca_file = Some("/tmp/ca".into());
        variants.push(v);
        let mut v = t.clone();
        v.max_conns = Some(99);
        variants.push(v);
        let mut v = t.clone();
        v.load_balance.weights = vec![1, 2];
        variants.push(v);
        let key = GroupKey::new(&t, 10, Duration::from_secs(5), Duration::from_secs(1));
        for v in variants {
            let borrowed = GroupKeyRef {
                target: &v,
                max: 10,
                keep: Duration::from_secs(5),
                connect: Duration::from_secs(1),
            };
            assert!(!hashbrown::Equivalent::equivalent(&borrowed, &key));
        }
    }

    #[test]
    fn weighted_round_robin_and_drop_accounting() {
        let p = UpstreamPool::new();
        let t = target(LoadBalancePolicy::WeightedRoundRobin);
        let mut counts = [0; 2];
        for _ in 0..300 {
            let (up, mut guard) = select(&p, &t);
            counts[usize::from(up.authority.ends_with(":2"))] += 1;
            guard.as_mut().unwrap().response_received();
        }
        assert_eq!(counts, [200, 100]);
        assert!(
            p.peer_snapshots()
                .iter()
                .all(|s| s.active == 0 && s.failures == 0)
        );
    }
    /// A group of `weights.len()` peers, and the order in which `n` requests that end at once
    /// reach them.
    fn group_and_order(
        policy: LoadBalancePolicy,
        weights: &[u16],
        n: usize,
    ) -> (Arc<Group>, Vec<usize>) {
        let mut t = target(policy);
        t.failover = (1..weights.len())
            .map(|i| TargetTransport::Tcp(format!("127.0.0.1:{}", i + 1)))
            .collect();
        t.load_balance.weights = weights.to_vec();
        let group = UpstreamPool::new()
            .group(&t, 10, Duration::from_secs(5), Duration::from_secs(1))
            .unwrap();
        let order = (0..n).map(|_| chosen(&group).0).collect();
        (group, order)
    }
    fn chosen(group: &Group) -> (usize, RequestReservation) {
        let (upstream, reservation) = group.select(None).unwrap();
        let same = |peer: &Arc<Peer>| Arc::ptr_eq(&peer.upstream, &upstream);
        (group.peers.iter().position(same).unwrap(), reservation)
    }

    #[test]
    fn groups_of_any_size_follow_their_weights() {
        use LoadBalancePolicy::*;
        // The textbook order of smooth weighted round robin for 5:1:1.
        let (_, order) = group_and_order(WeightedRoundRobin, &[5, 1, 1], 14);
        assert_eq!(order, [0, 0, 1, 0, 2, 0, 0, 0, 0, 1, 0, 2, 0, 0]);
        for peers in [1, 2, 16, 17, 40] {
            let weights: Vec<u16> = (0..peers).map(|i| 1 + i % 5).collect();
            let total: usize = weights.iter().map(|w| usize::from(*w)).sum();
            let (group, order) = group_and_order(WeightedRoundRobin, &weights, 3 * total);
            for (peer, weight) in weights.iter().enumerate() {
                let share = order.iter().filter(|chosen| **chosen == peer).count();
                assert_eq!(share, 3 * usize::from(*weight), "peer {peer} of {peers}");
            }
            // A peer that is down gets nothing, and the last one up gets everything.
            for peer in group.peers.iter().skip(1) {
                peer.health.lock().healthy = false;
            }
            assert!((0..10).all(|_| chosen(&group).0 == 0));
            group.peers[0].health.lock().healthy = false;
            assert!(group.select(None).is_none());

            let (group, _) = group_and_order(WeightedLeastActive, &weights, 0);
            let _held: Vec<_> = (0..2 * total).map(|_| chosen(&group)).collect();
            for (peer, weight) in group.peers.iter().zip(&weights) {
                let active = peer.active.load(Ordering::Relaxed);
                assert_eq!(active, 2 * u64::from(*weight), "{peers} peers");
            }

            let (group, order) = group_and_order(PrimaryFirst, &weights, 3);
            assert_eq!(order, [0, 0, 0]);
            group.peers[0].health.lock().healthy = false;
            assert_eq!(group.select(None).is_some(), peers > 1);
        }
    }

    /// While every request is held, least active and round robin choose alike. They differ once
    /// some end before others.
    #[test]
    fn least_active_sends_a_request_where_the_fewest_run() {
        let (group, _) = group_and_order(LoadBalancePolicy::WeightedLeastActive, &[2, 1, 1], 0);
        let mut held: Vec<_> = (0..8).map(|_| chosen(&group)).collect();
        // 4:2:2 in flight. Peer 2 finishes both of its requests, peer 0 one.
        held.retain(|(peer, _)| *peer != 2);
        let first = held.iter().position(|(peer, _)| *peer == 0).unwrap();
        held.remove(first);
        for expected in [2, 2, 0] {
            let (peer, reservation) = chosen(&group);
            assert_eq!(peer, expected);
            held.push((peer, reservation));
        }
        // 4:2:2 again. A peer that keeps its requests gets none of the next ones.
        for _ in 0..6 {
            held.retain(|(peer, _)| *peer != 1);
            assert_eq!(chosen(&group).0, 1);
        }
    }

    #[test]
    #[ignore = "release-only isolated selector comparison"]
    fn release_default_selection_comparison() {
        assert!(!cfg!(debug_assertions), "run with --release");
        let p = UpstreamPool::new();
        let mut t = target(LoadBalancePolicy::PrimaryFirst);
        t.load_balance = LoadBalanceConfig::default();
        let mut direct = Vec::new();
        let mut selection = Vec::new();
        for round in 0..10 {
            for indirect in [round % 2 == 0, round % 2 != 0] {
                let start = std::time::Instant::now();
                for _ in 0..20_000 {
                    if indirect {
                        std::hint::black_box(select(&p, &t));
                    } else {
                        std::hint::black_box(
                            p.get_or_create(&t, 10, Duration::from_secs(5), Duration::from_secs(1))
                                .unwrap(),
                        );
                    }
                }
                let elapsed = start.elapsed().as_nanos();
                if indirect {
                    selection.push(elapsed);
                } else {
                    direct.push(elapsed);
                }
            }
        }
        direct.sort_unstable();
        selection.sort_unstable();
        let ratio = selection[5] as f64 / direct[5] as f64;
        eprintln!(
            "default selector/direct median ratio: {ratio:.3}; selector {} ns/op",
            selection[5] / 20_000
        );
        assert!(
            p.groups.lock().is_empty(),
            "default must allocate no groups"
        );
        // A generous smoke threshold avoids treating host scheduling noise as a benchmark.
        assert!(ratio < 2.0, "unexpected default-path selection overhead");
    }

    #[test]
    fn affinity_survives_reordering_and_uses_healthy_peers() {
        let pool = UpstreamPool::new();
        let mut target = target(LoadBalancePolicy::ConsistentHash(AffinityKey::Cookie(
            "session".into(),
        )));
        let mut headers = http::HeaderMap::new();
        headers.append(http::header::COOKIE, "ignored=1".parse().unwrap());
        headers.append(
            http::header::COOKIE,
            "session=sticky; another=2".parse().unwrap(),
        );
        let request = Some(("127.0.0.1".parse().unwrap(), &headers));
        let group = |target: &ProxyTarget| {
            pool.group(target, 10, Duration::from_secs(5), Duration::from_secs(1))
                .unwrap()
        };
        let first = group(&target);
        let chosen = first.select(request).unwrap().0.authority.clone();
        for _ in 0..4 {
            assert_eq!(first.select(request).unwrap().0.authority, chosen);
        }
        let second = match target.failover.pop().unwrap() {
            TargetTransport::Tcp(addr) => addr,
            TargetTransport::Uds(_) => unreachable!(),
        };
        target.failover.push(target.transport.clone());
        target.transport = TargetTransport::Tcp(second.clone());
        target.authority = second;
        target.load_balance.weights.reverse();
        assert_eq!(group(&target).select(request).unwrap().0.authority, chosen);
        let peer = first
            .peers
            .iter()
            .find(|peer| peer.upstream.authority == chosen)
            .unwrap();
        peer.health.lock().healthy = false;
        assert_ne!(first.select(request).unwrap().0.authority, chosen);
        peer.health.lock().healthy = true;
        assert_eq!(first.select(request).unwrap().0.authority, chosen);
    }

    #[test]
    fn least_active_counts_retained_requests_and_isolates_scopes() {
        let p = UpstreamPool::new();
        let t = target(LoadBalancePolicy::WeightedLeastActive);
        let (a, ga) = select(&p, &t);
        let (b, gb) = select(&p, &t);
        assert_ne!(a.authority, b.authority);
        let (_, gc) = select(&p, &t);
        assert_eq!(p.peer_snapshots().iter().map(|s| s.active).sum::<u64>(), 3);
        let (_, gd) = select(&p, &t.clone().in_scope("vhost:other"));
        assert_eq!(p.groups.lock().len(), 2);
        drop((ga, gb, gc, gd));
        assert!(p.peer_snapshots().iter().all(|s| s.active == 0));
    }
}
