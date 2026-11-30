//! Per-client-IP request throttle (audit 2026-08-30 Tier 1.1).
//!
//! LSWS's signature anti-abuse feature and the one protection the transports
//! cannot provide: global admission gates (`maxConnections`, the bridge's
//! in-flight cap) are indifferent to WHO is spending the budget, so a single
//! flood source can starve everyone. This throttle keeps a fixed-window request
//! count per client IP and refuses further requests from an IP once it exceeds
//! the configured rate.
//!
//! Deliberate posture:
//! * **Disabled by default.** Limits are operator opt-in (`<perIpRate>`); a
//!   shared NAT/campus egress IP aggregates many real visitors, and a wrongly
//!   defaulted limit would lock them all out.
//! * **Fail-open on state pressure.** A shard that saturates with distinct IPs
//!   evicts expired windows first; if it is still full, the request is ALLOWED
//!   untracked — an untracked flood degrades fairness, never availability.
//! * **Fixed window.** Cheap and deterministic; the boundary burst (2× rate) is
//!   acceptable for an origin shielded by Cloudflare's edge.

use std::net::IpAddr;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use rustc_hash::FxHashMap;

/// Shard count: lock isolation across cores without per-IP hashing cost beyond
/// one multiply. 64 × 128-entry typical occupancy is a few KB.
const SHARDS: usize = 64;

/// Hard cap on tracked IPs per shard. Bounds memory against a spoofed/distinct-IP
/// flood regardless of window size.
const MAX_IPS_PER_SHARD: usize = 4096;

#[derive(Clone, Copy)]
struct Window {
    start: Instant,
    count: u32,
}

#[derive(Default)]
struct Shard {
    map: FxHashMap<IpAddr, Window>,
    /// When a full shard's earliest window expires. Until then an expiry sweep frees
    /// nothing, and sweeping on every new address of a distinct-IP flood would cost a
    /// full pass under the lock per request.
    sweep_after: Option<Instant>,
    /// Per-shard counters updated under the shard lock (zero cross-core atomic RMWs).
    allowed: u64,
    rejected: u64,
}

/// Cache-line-padded shard mutex to prevent false sharing across worker cores.
#[repr(align(128))]
#[derive(Default)]
struct PaddedShard(Mutex<Shard>);

pub struct ClientThrottle {
    rate: u32,
    window: Duration,
    shards: Vec<PaddedShard>,
}

impl std::fmt::Debug for ClientThrottle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientThrottle")
            .field("rate", &self.rate)
            .field("window", &self.window)
            .finish()
    }
}

impl ClientThrottle {
    /// Disabled throttle: every request is allowed and nothing is tracked.
    pub fn disabled() -> Self {
        Self {
            rate: 0,
            window: Duration::from_secs(1),
            shards: (0..SHARDS).map(|_| PaddedShard::default()).collect(),
        }
    }

    /// Build from the server `<tuning>` block. `per_ip_rate == 0` disables.
    pub fn from_tuning(t: &hj_core::config::Tuning) -> Self {
        if t.per_ip_rate == 0 {
            return Self::disabled();
        }
        let mut throttle = Self {
            rate: t.per_ip_rate,
            window: t.per_ip_rate_window,
            ..Self::disabled()
        };
        throttle.rate = t.per_ip_rate;
        throttle.window = t.per_ip_rate_window;
        throttle
    }

    pub fn enabled(&self) -> bool {
        self.rate != 0
    }

    /// Same rate and window: a config reload keeps this throttle's per-IP windows.
    pub fn same_limits(&self, other: &Self) -> bool {
        self.rate == other.rate && self.window == other.window
    }

    /// Continue `old`'s monotonic counters when a reload changes the limits.
    pub fn inherit_counters(&self, old: &Self) {
        let rej = old.rejected_total();
        let all = old.allowed_total();
        if let Some(first) = self.shards.first() {
            let mut s = first.0.lock();
            s.rejected += rej;
            s.allowed += all;
        }
    }

    /// Count one request from `ip`; `false` when the IP is over its window rate.
    pub fn allow(&self, ip: IpAddr) -> bool {
        self.admit_at(ip, true, None)
    }

    /// [`allow`](Self::allow) for a caller that hands a refusal to another path
    /// which calls `allow` itself: an admission is charged, a refusal is not
    /// counted here, so one 429 counts once.
    pub fn allow_deferring_rejection(&self, ip: IpAddr) -> bool {
        self.admit_at(ip, false, None)
    }

    /// True when per-IP rate limiting is disabled (`rate == 0`).
    #[inline]
    pub fn is_disabled(&self) -> bool {
        self.rate == 0
    }

    /// Like [`allow_deferring_rejection`](Self::allow_deferring_rejection), reusing a
    /// caller-captured `now` timestamp to avoid an extra `Instant::now()` syscall.
    #[inline]
    pub fn allow_deferring_rejection_at(&self, ip: IpAddr, now: Instant) -> bool {
        if self.rate == 0 {
            return true;
        }
        self.admit_at(ip, false, Some(now))
    }

    /// Whether `ip` is under its rate right now, without counting anything: a
    /// precheck for a path that must not do work for a request about to be refused.
    pub fn would_allow(&self, ip: IpAddr) -> bool {
        if self.rate == 0 {
            return true;
        }
        let ip = throttle_key(ip);
        let now = Instant::now();
        let shard = self.shards[shard_of_canonical(ip)].0.lock();
        shard
            .map
            .get(&ip)
            .is_none_or(|w| now.duration_since(w.start) >= self.window || w.count < self.rate)
    }

    fn admit_at(&self, ip: IpAddr, count_rejection: bool, now: Option<Instant>) -> bool {
        if self.rate == 0 {
            return true;
        }
        // The shard hash already canonicalizes IPv4-mapped IPv6 addresses;
        // canonicalize the map key too so one client cannot obtain two windows
        // through equivalent address representations.
        let ip = throttle_key(ip);
        let now = now.unwrap_or_else(Instant::now);
        let mut shard = self.shards[shard_of_canonical(ip)].0.lock();
        let shard = &mut *shard;
        let map = &mut shard.map;
        if map.len() >= MAX_IPS_PER_SHARD && shard.sweep_after.is_none_or(|at| now >= at) {
            let mut earliest: Option<Instant> = None;
            map.retain(|_, w| {
                let live = now.duration_since(w.start) < self.window;
                if live && earliest.is_none_or(|e| w.start < e) {
                    earliest = Some(w.start);
                }
                live
            });
            shard.sweep_after = earliest.map(|start| start + self.window);
        }
        let Some(w) = map.get_mut(&ip) else {
            if map.len() >= MAX_IPS_PER_SHARD {
                // Still saturated after eviction: allow untracked (fail-open).
                shard.allowed += 1;
                return true;
            }
            map.insert(
                ip,
                Window {
                    start: now,
                    count: 1,
                },
            );
            shard.allowed += 1;
            return true;
        };
        if now.duration_since(w.start) >= self.window {
            *w = Window {
                start: now,
                count: 1,
            };
            shard.allowed += 1;
            return true;
        }
        if w.count >= self.rate {
            if count_rejection {
                shard.rejected += 1;
            }
            return false;
        }
        w.count += 1;
        shard.allowed += 1;
        true
    }

    pub fn rejected_total(&self) -> u64 {
        self.shards.iter().map(|s| s.0.lock().rejected).sum()
    }

    pub fn allowed_total(&self) -> u64 {
        self.shards.iter().map(|s| s.0.lock().allowed).sum()
    }
}

/// Select a shard for an address already normalized by [`IpAddr::to_canonical`].
/// Keeping normalization at the `allow` boundary makes the hash key and map key
/// identical without repeating the IPv4-mapped-IPv6 check on every request.
/// The address a client is counted under. IPv4-mapped IPv6 is folded to IPv4 so one
/// client has one window; a native IPv6 client is counted by its /64, the unit a
/// single subscriber is routed, so cycling through its own addresses buys nothing.
fn throttle_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => {
            let mut octets = v6.octets();
            if let Some(host) = octets.get_mut(8..) {
                host.fill(0);
            }
            IpAddr::V6(std::net::Ipv6Addr::from(octets))
        }
        v4 => v4,
    }
}

fn shard_of_canonical(ip: IpAddr) -> usize {
    let mut h = 0x9e37_79b9_7f4a_7c15u64;
    match ip {
        IpAddr::V4(v4) => {
            for b in v4.octets() {
                h = (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3);
            }
        }
        IpAddr::V6(v6) => {
            for b in v6.octets() {
                h = (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3);
            }
        }
    }
    (h >> 48) as usize % SHARDS
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn throttle(rate: u32) -> ClientThrottle {
        let mut t = ClientThrottle::disabled();
        t.rate = rate;
        t.window = Duration::from_secs(60);
        t
    }

    fn ip(a: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, a))
    }

    #[test]
    fn disabled_throttle_allows_everything() {
        let t = ClientThrottle::disabled();
        assert!(!t.enabled());
        for _ in 0..10_000 {
            assert!(t.allow(ip(1)));
        }
        assert_eq!(t.rejected_total(), 0);
    }

    #[test]
    fn rate_is_enforced_per_ip_and_windows_are_independent() {
        let t = throttle(3);
        assert!(t.enabled());
        for _ in 0..3 {
            assert!(t.allow(ip(1)));
        }
        assert!(!t.allow(ip(1)), "over-rate IP is refused");
        assert!(t.allow(ip(2)), "a different IP is unaffected");
        assert_eq!(t.rejected_total(), 1);
    }

    #[test]
    fn v6_and_v4_are_distinct_clients() {
        let t = throttle(1);
        let v4 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let v6 = IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1));
        assert!(t.allow(v4));
        assert!(t.allow(v6));
        assert!(!t.allow(v4));
    }

    #[test]
    fn v4_and_v4_mapped_v6_share_one_window() {
        let t = throttle(1);
        let v4 = Ipv4Addr::new(192, 0, 2, 7);
        assert!(t.allow(IpAddr::V4(v4)));
        assert!(
            !t.allow(IpAddr::V6(v4.to_ipv6_mapped())),
            "equivalent address representations must not receive separate buckets"
        );
    }

    #[test]
    fn window_rollover_resets_the_count() {
        let mut t = ClientThrottle::disabled();
        t.rate = 1;
        t.window = Duration::ZERO;
        // ZERO window: every check rolls the window over, so nothing is ever denied.
        assert!(t.allow(ip(3)));
        assert!(t.allow(ip(3)));
    }

    #[test]
    fn saturated_shard_fails_open() {
        let mut t = ClientThrottle::disabled();
        t.rate = 1;
        t.window = Duration::from_secs(60);
        // Saturate every shard's tracked capacity with distinct single-use IPs.
        let cap = SHARDS * MAX_IPS_PER_SHARD;
        for i in 0..cap {
            let v = IpAddr::V4(Ipv4Addr::new(172, (i >> 16) as u8, (i >> 8) as u8, i as u8));
            assert!(t.allow(v));
        }
        // Beyond tracked capacity a NEW IP is still admitted (fail-open: an
        // untracked flood degrades fairness, never availability).
        assert!(t.allow(IpAddr::V4(Ipv4Addr::new(173, 0, 0, 1))));
        // An over-rate REPEAT of a tracked IP is still refused.
        let tracked = IpAddr::V4(Ipv4Addr::new(172, 0, 0, 1));
        assert!(!t.allow(tracked));
        assert_eq!(t.rejected_total(), 1);
    }

    /// A full shard is swept once, then not again until its earliest window can have
    /// expired; after that the sweep frees the expired windows as before.
    #[test]
    fn a_full_shard_sweeps_only_once_a_window_can_have_expired() {
        let mut t = ClientThrottle::disabled();
        t.rate = 1;
        t.window = Duration::from_millis(200);
        let target = shard_of_canonical(ip(1));
        let mut filled = 0;
        for i in 0u32.. {
            let v = IpAddr::V4(Ipv4Addr::from(0x0a00_0000 | i));
            if shard_of_canonical(v) == target {
                assert!(t.allow(v));
                filled += 1;
                if filled == MAX_IPS_PER_SHARD {
                    break;
                }
            }
        }
        let newcomer = (0u32..)
            .map(|i| IpAddr::V4(Ipv4Addr::from(0xac10_0000 | i)))
            .find(|v| shard_of_canonical(*v) == target)
            .unwrap();
        assert!(t.allow(newcomer), "a full shard fails open");
        let sweep_after = t.shards[target].0.lock().sweep_after;
        assert!(sweep_after.is_some_and(|at| at > Instant::now()));
        assert!(
            t.allow(newcomer),
            "still untracked: no sweep before the earliest expiry"
        );
        assert_eq!(t.shards[target].0.lock().sweep_after, sweep_after);
        std::thread::sleep(Duration::from_millis(250));
        assert!(t.allow(newcomer), "the sweep freed the expired windows");
        assert!(!t.allow(newcomer), "and the newcomer is now tracked");
        assert_eq!(t.shards[target].0.lock().map.len(), 1);
    }

    #[test]
    fn every_admission_and_one_rejection_per_refused_request_are_counted() {
        // #824: the first request of a window is an admission too, and a fast-path
        // refusal handed to the pipeline (which re-checks) counts once.
        let t = throttle(1);
        assert!(t.allow_deferring_rejection(ip(1)));
        assert_eq!(t.allowed_total(), 1);
        assert!(!t.allow_deferring_rejection(ip(1)));
        assert!(!t.allow(ip(1)));
        assert_eq!(t.rejected_total(), 1);
        assert_eq!(t.allowed_total(), 1);
    }

    #[test]
    fn would_allow_counts_nothing() {
        let t = throttle(1);
        assert!(t.would_allow(ip(1)));
        assert!(t.allow(ip(1)));
        assert!(!t.would_allow(ip(1)));
        assert_eq!((t.allowed_total(), t.rejected_total()), (1, 0));
    }

    #[test]
    fn an_ipv6_client_is_counted_by_its_64() {
        let mut throttle = ClientThrottle::disabled();
        throttle.rate = 2;
        throttle.window = Duration::from_secs(60);
        let from = |host: u16| -> IpAddr { format!("2001:db8:1:2::{host:x}").parse().unwrap() };
        assert!(throttle.allow(from(1)));
        assert!(throttle.allow(from(2)));
        assert!(
            !throttle.allow(from(3)),
            "a third address of the same /64 is the same client"
        );
        assert!(
            throttle.allow("2001:db8:1:3::1".parse().unwrap()),
            "another /64 is another client"
        );
        assert!(throttle.allow("::ffff:192.0.2.1".parse().unwrap()));
        assert!(throttle.allow("192.0.2.1".parse().unwrap()));
        assert!(
            !throttle.allow("192.0.2.1".parse().unwrap()),
            "mapped and plain IPv4 share a window"
        );
    }
}
