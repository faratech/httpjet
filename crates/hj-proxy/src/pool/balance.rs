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
        Self {
            peers: t
                .peers()
                .iter()
                .map(|p| {
                    PoolKey::new(
                        p,
                        t.max_conns.unwrap_or(max),
                        t.keep_alive.unwrap_or(keep),
                        t.connect_timeout.unwrap_or(connect),
                    )
                })
                .collect(),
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
impl GroupKeyRef<'_> {
    fn for_each_peer(&self, mut f: impl FnMut(PoolKeyRef<'_>)) {
        let t = self.target;
        let max = t.max_conns.unwrap_or(self.max);
        let keep = t.keep_alive.unwrap_or(self.keep);
        let connect = t.connect_timeout.unwrap_or(self.connect);
        f(PoolKeyRef::from_target(t, max, keep, connect));
        for transport in &t.failover {
            let mut peer = PoolKeyRef::from_target(t, max, keep, connect);
            peer.transport = transport;
            peer.authority = match transport {
                TargetTransport::Tcp(addr) => addr,
                TargetTransport::Uds(_) => "localhost",
            };
            f(peer);
        }
    }
}
impl std::hash::Hash for GroupKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.peers.len().hash(state);
        for peer in &self.peers {
            peer.hash64().hash(state);
        }
        self.config.hash(state);
    }
}
impl std::hash::Hash for GroupKeyRef<'_> {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        (1 + self.target.failover.len()).hash(state);
        self.for_each_peer(|peer| peer.hash64().hash(state));
        self.target.load_balance.hash(state);
    }
}
impl hashbrown::Equivalent<GroupKey> for GroupKeyRef<'_> {
    fn equivalent(&self, key: &GroupKey) -> bool {
        if key.config != self.target.load_balance
            || key.peers.len() != 1 + self.target.failover.len()
        {
            return false;
        }
        let mut i = 0;
        let mut matches = true;
        self.for_each_peer(|peer| {
            matches &= key.peers[i].eq_ref(&peer);
            i += 1;
        });
        matches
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
    currents: Mutex<Vec<i64>>,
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
        let mut current = self.currents.lock();
        let least_active = self.config.policy == LoadBalancePolicy::WeightedLeastActive;
        let peer_count = self.peers.len();
        let now = now_epoch_ms();
        // Stack fast path for <= 16 peers (covers all typical backend groups with zero heap allocs).
        if peer_count <= 16 {
            let mut active_arr = [0u64; 16];
            let mut cand_arr = [0usize; 16];
            let mut cand_len = 0usize;
            for (i, p) in self.peers.iter().enumerate() {
                if least_active && let Some(slot) = active_arr.get_mut(i) {
                    *slot = p.active.load(Ordering::Relaxed);
                }
                if p.available(now)
                    && let Some(slot) = cand_arr.get_mut(cand_len)
                {
                    *slot = i;
                    cand_len += 1;
                }
            }
            if cand_len == 0 {
                return None;
            }
            if least_active {
                let mut best = *cand_arr.first()?;
                for &idx in cand_arr.get(1..cand_len).unwrap_or_default() {
                    let lhs = u128::from(active_arr.get(idx).copied().unwrap_or(0))
                        * u128::from(self.peers.get(best).map_or(1, |p| p.weight));
                    let rhs = u128::from(active_arr.get(best).copied().unwrap_or(0))
                        * u128::from(self.peers.get(idx).map_or(1, |p| p.weight));
                    if lhs < rhs {
                        best = idx;
                    }
                }
                let min = active_arr.get(best).copied().unwrap_or(0);
                let weight = self.peers.get(best).map_or(1, |p| p.weight);
                let mut write = 0usize;
                for read in 0..cand_len {
                    let i = cand_arr.get(read).copied().unwrap_or(0);
                    let lhs =
                        u128::from(active_arr.get(i).copied().unwrap_or(0)) * u128::from(weight);
                    let rhs =
                        u128::from(min) * u128::from(self.peers.get(i).map_or(1, |p| p.weight));
                    if lhs == rhs {
                        if let Some(dst) = cand_arr.get_mut(write) {
                            *dst = i;
                        }
                        write += 1;
                    }
                }
                cand_len = write;
            }
            let selected = if self.config.policy == LoadBalancePolicy::PrimaryFirst {
                *cand_arr.first()?
            } else {
                let mut total = 0i64;
                for &i in cand_arr.get(..cand_len).unwrap_or_default() {
                    let w = i64::from(self.peers.get(i).map_or(1, |p| p.weight));
                    if let Some(c) = current.get_mut(i) {
                        *c += w;
                    }
                    total += w;
                }
                let best = cand_arr
                    .get(..cand_len)
                    .unwrap_or_default()
                    .iter()
                    .copied()
                    .max_by_key(|&i| {
                        (
                            current.get(i).copied().unwrap_or(i64::MIN),
                            std::cmp::Reverse(i),
                        )
                    })?;
                if let Some(c) = current.get_mut(best) {
                    *c -= total;
                }
                best
            };
            return self.peers.get(selected).cloned().map(Self::reserve);
        }
        let active: Vec<_> = if least_active {
            self.peers
                .iter()
                .map(|p| p.active.load(Ordering::Relaxed))
                .collect()
        } else {
            Vec::new()
        };
        let mut candidates: Vec<usize> = self
            .peers
            .iter()
            .enumerate()
            .filter_map(|(i, p)| p.available(now).then_some(i))
            .collect();
        if least_active {
            if let Some(best) = candidates.iter().copied().min_by(|&a, &b| {
                (u128::from(active[a]) * u128::from(self.peers[b].weight))
                    .cmp(&(u128::from(active[b]) * u128::from(self.peers[a].weight)))
            }) {
                let min = active[best];
                let weight = self.peers[best].weight;
                candidates.retain(|&i| {
                    u128::from(active[i]) * u128::from(weight)
                        == u128::from(min) * u128::from(self.peers[i].weight)
                });
            }
        }
        let selected = if self.config.policy == LoadBalancePolicy::PrimaryFirst {
            *candidates.first()?
        } else {
            let mut total = 0i64;
            for &i in &candidates {
                let w = i64::from(self.peers[i].weight);
                current[i] += w;
                total += w;
            }
            let best = candidates
                .into_iter()
                .max_by_key(|&i| (current[i], std::cmp::Reverse(i)))?;
            current[best] -= total;
            best
        };
        Some(Self::reserve(self.peers[selected].clone()))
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
        let bad = self.upstream.bad_until.load().load(Ordering::Relaxed);
        bad <= now && self.health.lock().healthy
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
    let bits = u64::from_be_bytes(hash[..8].try_into().unwrap()) >> 12;
    let uniform = (bits + 1) as f64 / ((1u64 << 52) + 1) as f64;
    -uniform.ln() / f64::from(peer.weight)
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
        self.group(target, max, keep, connect)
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
    ) -> Arc<Group> {
        let key_ref = GroupKeyRef {
            target,
            max,
            keep,
            connect,
        };
        let mut groups = self.groups.lock();
        if let Some(group) = groups.get(&key_ref) {
            return group.clone();
        }
        let key = GroupKey::new(target, max, keep, connect);
        groups
            .entry(key)
            .or_insert_with(|| {
                let peers: Vec<_> = target
                    .peers()
                    .into_iter()
                    .enumerate()
                    .map(|(i, mut p)| {
                        p.failover.clear();
                        let upstream = self
                            .get_or_create(
                                &p,
                                target.max_conns.unwrap_or(max),
                                target.keep_alive.unwrap_or(keep),
                                target.connect_timeout.unwrap_or(connect),
                            )
                            .expect("operator-named upstream allocation");
                        Arc::new(Peer {
                            health: Mutex::new(super::health::HealthState::new(
                                target.load_balance.health_check.is_none(),
                            )),
                            target: p,
                            upstream,
                            weight: target.load_balance.weights.get(i).copied().unwrap_or(1),
                            active: AtomicU64::new(0),
                            selected: AtomicU64::new(0),
                            failures: AtomicU64::new(0),
                        })
                    })
                    .collect();
                Arc::new(Group {
                    currents: Mutex::new(vec![0; peers.len()]),
                    peers,
                    config: target.load_balance.clone(),
                })
            })
            .clone()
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
        let group =
            |t: &ProxyTarget| pool.group(t, 10, Duration::from_secs(5), Duration::from_secs(1));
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
