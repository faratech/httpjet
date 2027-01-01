use crate::time::{
    driver::{TimerHandle, TimerShared},
    error::InsertError,
};

mod level;
use std::ptr::NonNull;

pub(crate) use self::level::Expiration;
use self::level::Level;
use super::EntryList;

/// Timing wheel implementation.
///
/// This type provides the hashed timing wheel implementation that backs `Timer`
/// and `DelayQueue`.
///
/// The structure is generic over `T: Stack`. This allows handling timeout data
/// being stored on the heap or in a slab. In order to support the latter case,
/// the slab must be passed into each function allowing the implementation to
/// lookup timer entries.
///
/// See `Timer` documentation for some implementation notes.
#[derive(Debug)]
pub(crate) struct Wheel {
    /// The number of milliseconds elapsed since the wheel started.
    elapsed: u64,

    /// Timer wheel.
    ///
    /// Levels:
    ///
    /// * 1 ms slots / 64 ms range
    /// * 64 ms slots / ~ 4 sec range
    /// * ~ 4 sec slots / ~ 4 min range
    /// * ~ 4 min slots / ~ 4 hr range
    /// * ~ 4 hr slots / ~ 12 day range
    /// * ~ 12 day slots / ~ 2 yr range
    levels: Box<[Level; NUM_LEVELS]>,

    /// Entries queued for firing
    pending: EntryList,
}

/// Number of levels. Each level has 64 slots. By using 6 levels with 64 slots
/// each, the timer is able to track time up to 2 years into the future with a
/// precision of 1 millisecond.
const NUM_LEVELS: usize = 6;

/// The maximum duration of a `Sleep`
pub(super) const MAX_DURATION: u64 = (1 << (6 * NUM_LEVELS)) - 1;

impl Wheel {
    /// Create a new timing wheel
    pub(crate) fn new() -> Wheel {
        let levels = Box::new([
            Level::new(0),
            Level::new(1),
            Level::new(2),
            Level::new(3),
            Level::new(4),
            Level::new(5),
        ]);

        Wheel {
            elapsed: 0,
            levels,
            pending: EntryList::new(),
        }
    }

    /// Return the number of milliseconds that have elapsed since the timing
    /// wheel's creation.
    pub(crate) fn elapsed(&self) -> u64 {
        self.elapsed
    }

    /// Insert an entry into the timing wheel.
    ///
    /// # Arguments
    ///
    /// * `item`: The item to insert into the wheel.
    ///
    /// # Return
    ///
    /// Returns `Ok` when the item is successfully inserted, `Err` otherwise.
    ///
    /// `Err(Elapsed)` indicates that `when` represents an instant that has
    /// already passed. In this case, the caller should fire the timeout
    /// immediately.
    ///
    /// `Err(Invalid)` indicates an invalid `when` argument as been supplied.
    ///
    /// # Safety
    ///
    /// This function registers item into an intrusive linked list. The caller
    /// must ensure that `item` is pinned and will not be dropped without first
    /// being deregistered.
    pub(crate) unsafe fn insert(
        &mut self,
        item: TimerHandle,
    ) -> Result<u64, (TimerHandle, InsertError)> {
        let when = item.sync_when();

        if when <= self.elapsed {
            return Err((item, InsertError::Elapsed));
        }

        // Get the level at which the entry should be stored
        let level = self.level_for(when);

        unsafe {
            self.levels.get_unchecked_mut(level).add_entry(item);
        }

        debug_assert!({
            unsafe { self.levels.get_unchecked(level) }
                .next_expiration(self.elapsed)
                .map(|e| e.deadline >= self.elapsed)
                .unwrap_or(true)
        });

        Ok(when)
    }

    /// Remove `item` from the timing wheel.
    pub(crate) unsafe fn remove(&mut self, item: NonNull<TimerShared>) {
        unsafe {
            let when = item.as_ref().cached_when();
            if when == u64::MAX {
                self.pending.remove(item);
            } else {
                debug_assert!(
                    self.elapsed <= when,
                    "elapsed={}; when={}",
                    self.elapsed,
                    when
                );

                let level = self.level_for(when);

                self.levels.get_unchecked_mut(level).remove_entry(item);
            }
        }
    }

    /// Advances the timer up to the instant represented by `now`.
    pub(crate) fn poll(&mut self, now: u64) -> Option<TimerHandle> {
        loop {
            if let Some(handle) = self.pending.pop_back() {
                return Some(handle);
            }

            match self.next_expiration() {
                Some(ref expiration) if expiration.deadline <= now => {
                    self.process_expiration(expiration);

                    self.set_elapsed(expiration.deadline);
                }
                _ => {
                    // in this case the poll did not indicate an expiration
                    // _and_ we were not able to find a next expiration in
                    // the current list of timers.  advance to the poll's
                    // current time and do nothing else.
                    self.set_elapsed(now);
                    break;
                }
            }
        }

        self.pending.pop_back()
    }

    /// Returns the instant at which the next timeout expires.
    fn next_expiration(&self) -> Option<Expiration> {
        if !self.pending.is_empty() {
            // Expire immediately as we have things pending firing
            return Some(Expiration {
                level: 0,
                slot: 0,
                deadline: self.elapsed,
            });
        }

        // Check all levels
        for level in 0..NUM_LEVELS {
            if let Some(expiration) = self.levels[level].next_expiration(self.elapsed) {
                // There cannot be any expirations at a higher level that happen
                // before this one.
                debug_assert!(self.no_expirations_before(level + 1, expiration.deadline));

                return Some(expiration);
            }
        }

        None
    }

    /// Returns how long the thread may sleep: the tick at which the earliest timer is due,
    /// or None if there are no timers registered.
    ///
    /// A slot above level 0 has to be cascaded from its start on, which can be long before
    /// any timer in it is due. Waking up for that alone is not needed: every timer in the
    /// first occupied slot is due before every timer in a later slot or on a higher level,
    /// and `poll` cascades all the slots that have passed in one call. The top level also
    /// holds timers beyond its range, whose slot comes round before they are due, so it
    /// keeps the start of the slot.
    pub(super) fn next_expiration_time(&self) -> Option<u64> {
        self.next_expiration().map(|ex| match ex.level {
            0 => ex.deadline,
            level if level == NUM_LEVELS - 1 => ex.deadline,
            level => self.levels[level].earliest(ex.slot),
        })
    }

    /// Used for debug assertions
    fn no_expirations_before(&self, start_level: usize, before: u64) -> bool {
        let mut res = true;

        for l2 in start_level..NUM_LEVELS {
            if let Some(e2) = self.levels[l2].next_expiration(self.elapsed) {
                if e2.deadline < before {
                    res = false;
                }
            }
        }

        res
    }

    /// iteratively find entries that are between the wheel's current
    /// time and the expiration time.  for each in that population either
    /// queue it for notification (in the case of the last level) or tier
    /// it down to the next level (in all other cases).
    pub(crate) fn process_expiration(&mut self, expiration: &Expiration) {
        // Note that we need to take _all_ of the entries off the list before
        // processing any of them. This is important because it's possible that
        // those entries might need to be reinserted into the same slot.
        //
        // This happens only on the highest level, when an entry is inserted
        // more than MAX_DURATION into the future. When this happens, we wrap
        // around, and process some entries a multiple of MAX_DURATION before
        // they actually need to be dropped down a level. We then reinsert them
        // back into the same position; we must make sure we don't then process
        // those entries again or we'll end up in an infinite loop.
        let mut entries = self.take_entries(expiration);

        while let Some(item) = entries.pop_back() {
            if expiration.level == 0 {
                debug_assert_eq!(unsafe { item.cached_when() }, expiration.deadline);
            }

            // Try to expire the entry; this is cheap (doesn't synchronize) if
            // the timer is not expired, and updates cached_when.
            match unsafe { item.mark_pending(expiration.deadline) } {
                Ok(()) => {
                    // Item was expired
                    self.pending.push_front(item);
                }
                Err(expiration_tick) => {
                    let level = level_for(expiration.deadline, expiration_tick);
                    unsafe {
                        self.levels.get_unchecked_mut(level).add_entry(item);
                    }
                }
            }
        }
    }

    fn set_elapsed(&mut self, when: u64) {
        assert!(
            self.elapsed <= when,
            "elapsed={:?}; when={:?}",
            self.elapsed,
            when
        );

        if when > self.elapsed {
            self.elapsed = when;
        }
    }

    /// Obtains the list of entries that need processing for the given
    /// expiration.
    fn take_entries(&mut self, expiration: &Expiration) -> EntryList {
        unsafe { self.levels.get_unchecked_mut(expiration.level) }.take_slot(expiration.slot)
    }

    fn level_for(&self, when: u64) -> usize {
        level_for(self.elapsed, when)
    }
}

fn level_for(elapsed: u64, when: u64) -> usize {
    const SLOT_MASK: u64 = (1 << 6) - 1;

    // Mask in the trailing bits ignored by the level calculation in order to cap
    // the possible leading zeros
    let mut masked = elapsed ^ when | SLOT_MASK;

    if masked >= MAX_DURATION {
        // Fudge the timer into the top level
        masked = MAX_DURATION - 1;
    }

    let leading_zeros = masked.leading_zeros() as usize;
    let significant = 63 - leading_zeros;

    significant / 6
}

#[cfg(all(test, not(loom)))]
mod test {
    use super::*;

    #[test]
    fn test_level_for() {
        for pos in 0..64 {
            assert_eq!(0, level_for(0, pos), "level_for({pos}) -- binary = {pos:b}");
        }

        for level in 1..5 {
            for pos in level..64 {
                let a = pos * 64_usize.pow(level as u32);
                assert_eq!(
                    level,
                    level_for(0, a as u64),
                    "level_for({a}) -- binary = {a:b}"
                );

                if pos > level {
                    let a = a - 1;
                    assert_eq!(
                        level,
                        level_for(0, a as u64),
                        "level_for({a}) -- binary = {a:b}"
                    );
                }

                if pos < 64 {
                    let a = a + 1;
                    assert_eq!(
                        level,
                        level_for(0, a as u64),
                        "level_for({a}) -- binary = {a:b}"
                    );
                }
            }
        }
    }

    /// One turn of the top level, and one of its slots.
    const TURN: u64 = MAX_DURATION + 1;
    const TOP_SLOT: u64 = TURN / 64;
    const YEAR: u64 = 365 * 24 * 3_600_000;

    /// A wheel, its timers and the deadline of each. The clock moves when the thread sleeps
    /// or is busy, and the wheel only hears of it in `advance`.
    struct Model {
        wheel: Wheel,
        now: u64,
        parks: usize,
        timers: Vec<(Box<TimerShared>, u64)>,
    }

    impl Model {
        fn new() -> Self {
            Model {
                wheel: Wheel::new(),
                now: 0,
                parks: 0,
                timers: Vec::new(),
            }
        }

        fn insert(&mut self, when: u64) {
            let timer = Box::new(TimerShared::new());
            unsafe {
                timer.set_expiration(when);
                assert!(self.wheel.insert(timer.handle()).is_ok());
            }
            self.timers.push((timer, when));
        }

        fn cancel(&mut self, at: usize) {
            let (timer, _) = self.timers.swap_remove(at);
            unsafe {
                self.wheel.remove(NonNull::from(&*timer));
                let _ = timer.handle().fire(Ok(()));
            }
        }

        /// What `TimerEntry::reset` does: a later deadline only changes the timer, an
        /// earlier one files it again.
        fn reset(&mut self, at: usize, when: u64) {
            let (timer, deadline) = &mut self.timers[at];
            if timer.extend_expiration(when).is_err() {
                unsafe {
                    self.wheel.remove(NonNull::from(&**timer));
                    timer.set_expiration(when);
                    assert!(self.wheel.insert(timer.handle()).is_ok());
                }
            }
            *deadline = when;
        }

        fn earliest(&self) -> Option<u64> {
            self.timers.iter().map(|(_, when)| *when).min()
        }

        /// Move the clock to `now`. Every timer due by then fires, and no other one.
        fn advance(&mut self, now: u64) {
            self.now = now;
            while let Some(timer) = self.wheel.poll(now) {
                let _ = unsafe { timer.fire(Ok(())) };
            }
            self.timers.retain(|(timer, when)| {
                assert_eq!(
                    timer.might_be_registered(),
                    *when > now,
                    "timer due at {when}, now {now}"
                );
                *when > now
            });
        }

        /// Sleep once, as `TimeDriver::park_internal` does.
        fn park(&mut self) {
            let wake = self.wheel.next_expiration_time().unwrap();
            let due = self.earliest().unwrap();
            assert!(wake <= due, "would wake at {wake}, a timer is due at {due}");
            assert!(
                wake > self.now || self.wheel.elapsed() < self.now,
                "a park that does not sleep"
            );
            self.parks += 1;
            self.advance(wake.max(self.now));
        }
    }

    #[test]
    fn a_lone_timer_costs_one_park() {
        for start in [0, 1, 63, 4_000, 4_095, 262_143, 1_000_003] {
            for after in [1, 63, 64, 250, 2_000, 4_100, 300_000, 20_000_000] {
                let mut model = Model::new();
                model.advance(start);
                model.insert(start + after);
                while !model.timers.is_empty() {
                    model.park();
                }
                assert_eq!(model.now, start + after);
                assert_eq!(model.parks, 1, "{after} ms after {start}");
            }
        }
    }

    #[test]
    fn a_slot_shared_by_timers_wakes_once_for_each_deadline() {
        // All three share the level 1 slot that starts at 1,984, and the last two their tick.
        let mut model = Model::new();
        for when in [2_040, 2_000, 2_040] {
            model.insert(when);
        }
        model.park();
        assert_eq!((model.now, model.timers.len()), (2_000, 2));
        model.park();
        assert_eq!((model.now, model.timers.len()), (2_040, 0));

        // The slot is empty now. What it held before must not count for its next use.
        model.insert(2_040 + 4_096);
        model.insert(2_047 + 4_096);
        model.park();
        assert_eq!(model.now, 2_040 + 4_096);
    }

    #[test]
    fn a_timer_cascades_through_every_level_on_time() {
        // One timer per level, each far enough to be filed there from tick 0.
        let deadlines = [7, 70, 4_200, 262_200, 16_777_300, 1_073_741_900];
        let mut model = Model::new();
        for (level, when) in deadlines.into_iter().enumerate() {
            assert_eq!(level_for(0, when), level);
            model.insert(when);
        }
        for when in &deadlines[..5] {
            model.park();
            assert_eq!(model.now, *when);
        }
        // The top level wakes at the start of its slot first.
        model.park();
        assert_eq!(model.now, 1 << 30);
        model.park();
        assert_eq!(model.now, deadlines[5]);
        assert!(model.timers.is_empty());
    }

    #[test]
    fn a_timer_beyond_the_wheel_fires_on_time() {
        for when in [MAX_DURATION, MAX_DURATION + 12_345, 3 * MAX_DURATION + 7] {
            let mut model = Model::new();
            model.insert(when);
            model.insert(500);
            while !model.timers.is_empty() {
                model.park();
            }
            assert_eq!(model.now, when);
        }
    }

    #[test]
    fn a_timer_a_whole_turn_ahead_does_not_hide_a_nearer_one() {
        // `far` is filed in the top slot the clock is in, `near` in a later one.
        for start in [
            0,
            5,
            TOP_SLOT - 1,
            TOP_SLOT,
            62 * TOP_SLOT,
            TURN - 1,
            90 * TURN + 7,
        ] {
            for turns in [1, 2, 13, 91] {
                let (near, far) = (start + 3 * TOP_SLOT, start + turns * TURN);
                let mut model = Model::new();
                model.advance(start);
                model.insert(far);
                model.insert(near);
                while model.timers.len() == 2 {
                    model.park();
                }
                assert_eq!(model.now, near, "{turns} turns after {start}");
                while !model.timers.is_empty() {
                    model.park();
                }
                assert_eq!(model.now, far, "{turns} turns after {start}");

                // The slot of `near` has come round when it is cancelled, and `near` must be on
                // the level where the wheel then looks for it.
                let mut model = Model::new();
                model.advance(start);
                model.insert(far);
                model.insert(near);
                model.advance(near - 1);
                model.cancel(1);
                model.cancel(0);
                assert_eq!(model.wheel.next_expiration_time(), None);
            }
        }
    }

    #[test]
    fn the_wheel_never_oversleeps_a_timer() {
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        let mut random = move |below: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % below
        };
        for round in 0..200 {
            let mut model = Model::new();
            // Half of the wheels have been running for up to 200 years.
            if round % 2 == 1 {
                model.advance(random(200 * YEAR));
            }
            for _ in 0..400 {
                // Spread over all levels, and up to 200 years ahead. Some are whole turns of the
                // top level later, which files the short ones in the slot the clock is in.
                let span = (1 << random(44)).min(200 * YEAR);
                let mut when = model.now + 1 + random(span);
                if random(4) == 0 {
                    when += random(92) * TURN;
                }
                match random(10) {
                    0..=2 => model.insert(when),
                    3 | 4 if !model.timers.is_empty() => {
                        let at = random(model.timers.len() as u64) as usize;
                        model.reset(at, when);
                    }
                    5 if !model.timers.is_empty() => {
                        let at = random(model.timers.len() as u64) as usize;
                        model.cancel(at);
                    }
                    // Something other than a timer wakes the thread.
                    6 => {
                        let limit = model.earliest().unwrap_or(model.now + span);
                        let now = model.now + random(limit.saturating_sub(model.now) + 1);
                        model.advance(now);
                    }
                    // A task keeps the thread busy, and the clock of the wheel falls behind.
                    7 => model.now += random(20_000),
                    // The thread wakes up late.
                    8 => model.advance(model.now + random(span)),
                    _ if !model.timers.is_empty() => model.park(),
                    _ => assert_eq!(model.wheel.next_expiration_time(), None),
                }
            }
            while !model.timers.is_empty() {
                model.park();
            }
        }
    }
}
