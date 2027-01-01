//! Shorter turns for a bulk DATA transfer while the same worker is also answering short
//! requests over staged TLS. x86-64 Linux only: on ARM they cost throughput on some
//! saturated connections.
use std::cell::Cell;
use std::time::{Duration, Instant};

pub(super) const AVAILABLE: bool = cfg!(all(target_arch = "x86_64", target_os = "linux"));

/// DATA a bulk transfer may send per turn.
const TURN: usize = 96 * 1024;
/// This many request heads in one batch gain more from full-size sends.
const BURST: usize = 4;

thread_local! {
    // A worker can be serving the bulk response and the short requests
    // on different connections.
    static LAST_SHORT: Cell<Option<Instant>> = const { Cell::new(None) };
}

#[inline]
pub(super) fn observe_short(at: Instant, heads: usize, wire: usize) {
    if !observe_busy(heads) && heads != 0 && wire > 0 && wire <= heads * 8192 {
        LAST_SHORT.with(|s| s.set(Some(at)));
    }
}

/// Back-to-back bursts benefit from larger sends. Revert to the
/// original DATA budget while a full receive batch is arriving.
#[inline]
pub(super) fn observe_busy(heads: usize) -> bool {
    let burst = heads >= BURST;
    if burst {
        LAST_SHORT.with(|last| last.set(None));
    }
    burst
}

/// Limit this turn's budget for `bulk` waiting bytes. `true` if it is limited.
#[inline]
pub(super) fn constrain(remaining: &mut usize, bulk: usize) -> bool {
    let limited = bulk > 64 * 1024
        && LAST_SHORT.with(|s| {
            s.get()
                .is_some_and(|last| last.elapsed() < Duration::from_millis(5))
        });
    if limited {
        *remaining = (*remaining).min(TURN);
    }
    limited
}

#[cfg(test)]
mod tests {
    use super::*;

    const BUDGET: usize = 240 * 1024;
    const BULK: usize = 512 * 1024;

    #[test]
    fn a_burst_restores_the_full_bulk_budget() {
        let mut left = BUDGET;
        observe_short(Instant::now(), 1, 1024);
        assert!(constrain(&mut left, BULK));
        assert_eq!(left, TURN);
        left = BUDGET;
        assert!(observe_busy(4));
        assert!(!constrain(&mut left, BULK));
        assert_eq!(left, BUDGET);
        observe_short(Instant::now(), 8, 8192);
        assert!(!constrain(&mut left, BULK));
        observe_short(Instant::now(), 2, 2048);
        assert!(!constrain(&mut left, 64 * 1024));
    }

    #[test]
    fn a_turn_only_caps_a_competing_bulk_transfer() {
        let mut left = BUDGET;
        assert!(!constrain(&mut left, BULK));
        assert_eq!(left, BUDGET);
        observe_short(Instant::now(), 1, 8193);
        assert!(!constrain(&mut left, BULK), "not a short reply");
        observe_short(Instant::now() - Duration::from_secs(1), 1, 128);
        assert!(!constrain(&mut left, BULK), "not a recent one");
        observe_short(Instant::now(), 1, 1024);
        assert!(constrain(&mut left, BULK));
        assert_eq!(left, TURN);
        // What the turn already sent still counts.
        left = 133;
        assert!(constrain(&mut left, BULK));
        assert_eq!(left, 133);
    }

    #[test]
    fn a_bulk_body_next_to_short_replies_leaves_in_six_record_turns() {
        let mut bytes = BULK;
        let mut turns = Vec::new();
        while bytes > 0 {
            observe_short(Instant::now(), 1, 1024);
            let mut left = BUDGET;
            assert_eq!(constrain(&mut left, bytes), bytes > 64 * 1024);
            turns.push(left.min(bytes) / 1024);
            bytes = bytes.saturating_sub(left);
        }
        assert_eq!(turns, [96, 96, 96, 96, 96, 32]);
    }
}
