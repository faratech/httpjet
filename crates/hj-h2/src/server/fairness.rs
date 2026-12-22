use std::cell::Cell;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

thread_local! {
    // A worker can be serving the bulk response and the short requests
    // on different connections. Each flag is local to its monoio thread.
    static LAST_SHORT: Cell<Option<Instant>>=const { Cell::new(None) };
    static SPACED_HEADS: Cell<u8> = const { Cell::new(0) };
}

#[derive(Clone, Copy)]
pub(super) struct Policy {
    quantum: usize,
    balanced: bool,
    interactive: bool,
    turn: Option<Duration>,
}

impl Policy {
    pub(super) fn configured(staged: bool) -> Self {
        static POLICY: OnceLock<Policy> = OnceLock::new();
        if !staged && !cfg!(feature = "experimental-h2-scheduling") {
            return Self::new(0, 0);
        }
        let policy = *POLICY.get_or_init(|| {
            let setting = std::env::var("HJ_H2_MIXED_QUANTUM_KIB").unwrap_or_default();
            #[cfg(feature = "experimental-h2-scheduling")]
            {
                let turn = std::env::var("HJ_H2_MIXED_TURN_US")
                    .ok()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
                if !setting.is_empty() || turn != 0 {
                    return Self {
                        balanced: setting == "balanced",
                        ..Self::new(setting.parse().unwrap_or(0), turn)
                    };
                }
            }
            let kib = if cfg!(all(target_arch = "x86_64", target_os = "linux")) {
                96
            } else if cfg!(all(target_arch = "aarch64", target_os = "linux")) {
                128
            } else {
                0
            };
            Self::production(kib, &setting)
        });
        if !staged && policy.interactive {
            return Self::new(0, 0);
        }
        policy
    }

    fn production(kib: usize, setting: &str) -> Self {
        // Short turns can help interactive ARM transfers, but reduce
        // throughput on some saturated connections. Keep them opt-in.
        if kib == 0 || setting == "0" || (kib == 128 && setting != "128") {
            return Self::new(0, 0);
        }
        Self {
            interactive: setting != "96",
            ..Self::new(kib, 0)
        }
    }

    fn new(kib: usize, micros: u64) -> Self {
        Self {
            balanced: false,
            interactive: false,
            quantum: match kib {
                16 | 32 | 64 | 96 | 128 => kib * 1024,
                _ => 0,
            },
            turn: (micros > 0).then(|| Duration::from_micros(micros)),
        }
    }

    // Rebalance the remaining bytes across the existing number of batches,
    // avoiding an extra syscall and a very short final write. Keep the same
    // record alignment and never grant more credit than the scheduler did.
    fn split(bulk: usize, available: usize) -> usize {
        const RECORD: usize = 16 * 1024;
        if available < RECORD || bulk <= available {
            return available;
        }
        let batches = bulk.div_ceil(available);
        bulk.div_ceil(batches)
            .next_multiple_of(RECORD)
            .min(available)
    }

    #[inline]
    pub(super) fn enabled(&self) -> bool {
        self.balanced || self.quantum != 0 || self.turn.is_some()
    }

    #[inline]
    pub(super) fn observe_short(&self, at: Instant, heads: usize, wire: usize) {
        if self.observe_busy(heads) {
            return;
        }
        if self.enabled() && heads != 0 && wire > 0 && wire <= heads * 8192 {
            // A busy connection can alternate single heads and full
            // batches. On the eight-record policy, wait for a short run
            // of isolated replies before limiting another bulk transfer.
            if self.interactive
                && self.quantum == 128 * 1024
                && SPACED_HEADS.with(|needed| {
                    let n = needed.get();
                    if n != 0 {
                        needed.set(n - 1);
                    }
                    n > 1
                })
            {
                return;
            }
            LAST_SHORT.with(|s| s.set(Some(at)));
        }
    }

    // Back-to-back bursts benefit from larger sends. Revert to the
    // original DATA budget while a full receive batch is arriving.
    #[inline]
    pub(super) fn observe_busy(&self, heads: usize) -> bool {
        let burst = if self.quantum == 128 * 1024 { 2 } else { 4 };
        if self.interactive && heads >= burst {
            LAST_SHORT.with(|last| last.set(None));
            if self.quantum == 128 * 1024 {
                SPACED_HEADS.with(|needed| needed.set(4));
            }
            true
        } else {
            false
        }
    }

    #[inline]
    pub(super) fn constrain(&self, remaining: &mut Option<usize>, bulk: usize) -> bool {
        if bulk <= 64 * 1024 || !self.enabled() {
            return false;
        }
        let Some(left) = remaining else {
            return false;
        };
        if !LAST_SHORT.with(|s| {
            s.get()
                .is_some_and(|last| last.elapsed() < Duration::from_millis(5))
        }) {
            return false;
        }
        if self.balanced {
            *left = Self::split(bulk, *left);
        } else if self.quantum != 0 {
            *left = (*left).min(self.quantum);
        }
        true
    }

    #[cfg(any(test, feature = "experimental-h2-scheduling"))]
    #[inline]
    pub(super) fn yield_due(&self, since: &mut Option<Instant>, mixed: bool, again: bool) -> bool {
        if !mixed || !again {
            *since = None;
            return false;
        }
        let Some(limit) = self.turn else {
            return true;
        };
        let now = Instant::now();
        let due = now.saturating_duration_since(*since.get_or_insert(now)) >= limit;
        if due {
            *since = None;
        }
        due
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn selective_turns_restore_bulk_credit_on_a_burst() {
        let policy = Policy::production(96, "");
        let mut left = Some(240 * 1024);
        assert!(!Policy::production(0, "").enabled());
        assert!(!Policy::production(96, "0").enabled());
        policy.observe_short(Instant::now(), 1, 1024);
        assert!(policy.constrain(&mut left, 512 * 1024));
        assert_eq!(left, Some(96 * 1024));
        left = Some(240 * 1024);
        assert!(policy.observe_busy(4));
        assert!(!policy.constrain(&mut left, 512 * 1024));
        assert_eq!(left, Some(240 * 1024));
        policy.observe_short(Instant::now(), 8, 8192);
        assert!(!policy.constrain(&mut left, 512 * 1024));
        policy.observe_short(Instant::now(), 2, 2048);
        assert!(!policy.constrain(&mut left, 64 * 1024));
        assert!(!policy.constrain(&mut None, 512 * 1024));
        LAST_SHORT.with(|s| s.set(None));
    }

    #[test]
    fn eight_record_quanta_apply_only_while_short_heads_are_spaced() {
        assert!(!Policy::production(128, "").enabled());
        assert!(!Policy::production(128, "balanced").enabled());
        let policy = Policy::production(128, "128");
        let mut left = Some(240 * 1024);
        policy.observe_short(Instant::now(), 1, 1024);
        assert!(policy.constrain(&mut left, 512 * 1024));
        assert_eq!(left, Some(128 * 1024));
        left = Some(240 * 1024);
        policy.observe_short(Instant::now(), 2, 2048);
        assert!(!policy.constrain(&mut left, 512 * 1024));
        assert_eq!(left, Some(240 * 1024));
        for _ in 0..3 {
            policy.observe_short(Instant::now(), 1, 1024);
            assert!(!policy.constrain(&mut left, 512 * 1024));
        }
        assert!(policy.observe_busy(2));
        for _ in 0..3 {
            policy.observe_short(Instant::now(), 1, 1024);
            assert!(!policy.constrain(&mut left, 512 * 1024));
        }
        policy.observe_short(Instant::now(), 1, 1024);
        assert!(policy.constrain(&mut left, 512 * 1024));
        assert_eq!(left, Some(128 * 1024));
        LAST_SHORT.with(|s| s.set(None));
        assert!(!Policy::production(128, "0").enabled());
        assert!(policy.interactive);
    }

    #[test]
    fn six_record_turn_only_caps_a_competing_transfer() {
        let pol = Policy::new(96, 0);
        LAST_SHORT.with(|seen| seen.set(None));
        let mut remaining = Some(240 * 1024);
        assert!(!pol.constrain(&mut remaining, 512 * 1024));
        assert_eq!(remaining, Some(240 * 1024));
        pol.observe_short(Instant::now(), 1, 1024);
        assert!(pol.constrain(&mut remaining, 512 * 1024));
        assert_eq!(remaining, Some(96 * 1024));
        remaining = Some(8 * 1024);
        assert!(pol.constrain(&mut remaining, 512 * 1024));
        assert_eq!(remaining, Some(8 * 1024));
        LAST_SHORT.with(|seen| seen.set(None));
    }

    #[test]
    fn competing_short_transfers_reduce_only_the_unsent_budget() {
        let pol = Policy::new(32, 0);
        let mut full = Some(240 * 1024);
        assert!(!pol.constrain(&mut full, 512 * 1024));
        pol.observe_short(Instant::now(), 1, 1100);
        assert!(!pol.constrain(&mut full, 64 * 1024));
        assert!(pol.constrain(&mut full, 512 * 1024));
        assert_eq!(full, Some(32768));
        let mut partial = Some(133);
        assert!(pol.constrain(&mut partial, 512 * 1024));
        assert_eq!(partial, Some(133));
        assert!(!Policy::new(0, 0).constrain(&mut full, 512 * 1024));
        pol.observe_short(Instant::now() - Duration::from_secs(1), 1, 128);
        assert!(!pol.constrain(&mut partial, 512 * 1024));
    }

    #[test]
    fn mixed_tls_reserves_framing_once_before_dividing_payload() {
        use super::super::OutQueue;
        for (balanced, expected) in [
            (false, vec![128, 128, 128, 128]),
            (true, vec![176, 176, 160]),
        ] {
            let policy = Policy {
                balanced,
                ..Policy::production(128, "128")
            };
            let mut bytes = 512 * 1024;
            let mut turns = Vec::new();
            SPACED_HEADS.with(|n| n.set(0));
            while bytes > 0 {
                let mut out = OutQueue {
                    data_remaining: Some(256 * 1024),
                    reserve_headroom_on_bulk: true,
                    ..OutQueue::default()
                };
                policy.observe_short(Instant::now(), 1, 1024);
                assert!(out.limit_mixed_data(&policy, bytes));
                let available = out.remaining_data();
                out.reserve_bulk_headroom(16 * 1024);
                assert_eq!(available, out.remaining_data());
                assert!(available > 0 && available <= 255 * 1024);
                turns.push(available.min(bytes) / 1024);
                bytes = bytes.saturating_sub(available);
            }
            assert_eq!(turns, expected);
        }
        let policy = Policy::production(128, "128");
        let mut out = OutQueue {
            data_remaining: Some(9 * 1024),
            reserve_headroom_on_bulk: true,
            ..OutQueue::default()
        };
        LAST_SHORT.with(|s| s.set(None));
        assert!(!out.limit_mixed_data(&policy, 512 * 1024));
        assert!(out.reserve_headroom_on_bulk);
        assert_eq!(out.remaining_data(), 9 * 1024);
        policy.observe_short(Instant::now(), 1, 1024);
        assert!(out.limit_mixed_data(&policy, 512 * 1024));
        assert_eq!(out.remaining_data(), 8 * 1024);
        out.data_remaining = None;
        assert!(!out.limit_mixed_data(&policy, 512 * 1024));
        LAST_SHORT.with(|s| s.set(None));
    }

    #[test]
    fn rebalanced_batches_never_add_a_flush_or_exceed_credit() {
        let mib = 1024 * 1024;
        assert_eq!(Policy::split(mib / 2, 240 * 1024), 176 * 1024);
        for budget in [
            0,
            1,
            8192,
            16384,
            16512,
            128 * 1024,
            192 * 1024,
            240 * 1024,
            256 * 1024,
        ] {
            for length in [
                1,
                4096,
                65535,
                65536,
                65537,
                143222,
                262144,
                524288,
                mib + 1,
                usize::MAX,
            ] {
                let n = Policy::split(length, budget);
                assert!(n <= budget);
                if budget > 0 {
                    assert_eq!(length.div_ceil(n), length.div_ceil(budget));
                }
            }
        }
    }

    #[test]
    fn time_slice_resets_on_a_quiet_or_blocked_connection() {
        let pol = Policy::new(0, 80);
        let mut t = None;
        assert!(!pol.yield_due(&mut t, true, true));
        t = Some(Instant::now() - Duration::from_secs(1));
        assert!(pol.yield_due(&mut t, true, true));
        assert!(t.is_none());
        assert!(!pol.yield_due(&mut t, true, false));
        assert!(!pol.yield_due(&mut t, false, true));
    }
}
