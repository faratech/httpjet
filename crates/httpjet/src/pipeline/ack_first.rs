//! Acknowledge-first POSTs (`--ack-first-paths`): a listed small POST whose response
//! the client never reads (a beacon) is answered `204` as soon as httpjet has handed
//! the whole request to PHP, and the script's own response is read afterwards on the
//! same core. A request PHP has not received, or one over the in-flight cap, is
//! served as it always was.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use hj_pagecache::shared_paths::SharedPathMatcher;

struct Config {
    paths: Vec<SharedPathMatcher>,
    max_inflight: usize,
}

static CONFIG: OnceLock<Config> = OnceLock::new();
static INFLIGHT: AtomicUsize = AtomicUsize::new(0);
thread_local! {
    static LOCAL_INFLIGHT: std::rc::Rc<std::cell::Cell<usize>> = std::rc::Rc::default();
}

/// The matcher list for `--ack-first-paths`; a bare `/` (every POST) is refused.
pub(crate) fn parse(spec: &str) -> Result<Vec<SharedPathMatcher>, String> {
    if spec
        .split(',')
        .map(str::trim)
        .any(|m| m == "/" || m.starts_with("/?"))
    {
        return Err("a matcher of `/` would acknowledge every POST".into());
    }
    hj_pagecache::parse_shared_paths(spec)
}

/// Set once at startup. An empty list leaves the feature inert.
pub(crate) fn configure(paths: Vec<SharedPathMatcher>, max_inflight: usize) {
    if !paths.is_empty() && max_inflight > 0 {
        let _ = CONFIG.set(Config {
            paths,
            max_inflight,
        });
    }
}

/// One acknowledged request's place under the in-flight cap, held until its script's
/// response has been read.
pub(crate) struct Slot(std::rc::Rc<std::cell::Cell<usize>>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.set(self.0.get() - 1);
        INFLIGHT.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Listed requests still in flight: shutdown waits for them like for open connections,
/// since their scripts may still send purges.
pub(crate) fn in_flight() -> usize {
    INFLIGHT.load(Ordering::Acquire)
}

/// A retiring runtime owns only its local acknowledgements. New generations
/// continue taking slots under the same process-wide admission limit.
pub(crate) fn local_in_flight() -> usize {
    LOCAL_INFLIGHT.with(|count| count.get())
}

/// Whether `path?query` is on the list (no slot taken, nothing counted).
pub(crate) fn listed(path: &str, query: &str) -> bool {
    CONFIG
        .get()
        .is_some_and(|cfg| cfg.paths.iter().any(|m| m.matches(path, query)))
}

/// A slot for a request to `path?query` when that path is listed and the cap has room.
pub(crate) fn try_slot(path: &str, query: &str) -> Option<Slot> {
    let cfg = CONFIG.get()?;
    if !cfg.paths.iter().any(|m| m.matches(path, query)) {
        return None;
    }
    try_take(cfg.max_inflight)
}

fn try_take(max: usize) -> Option<Slot> {
    let taken = INFLIGHT
        .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
            (n < max).then_some(n + 1)
        })
        .is_ok();
    if !taken {
        COUNTERS.overflow.fetch_add(1, Ordering::Relaxed);
        return None;
    }
    // Built only once counted: dropping a `Slot` gives its place back.
    Some(LOCAL_INFLIGHT.with(|count| {
        count.set(count.get() + 1);
        Slot(count.clone())
    }))
}

pub(crate) struct Counters {
    /// Answered 204 before PHP's response.
    pub(crate) acked: AtomicU64,
    /// Listed, but the cap (listed requests in flight) was full: served normally.
    pub(crate) overflow: AtomicU64,
    /// Listed, but PHP answered (or the request failed) before it was acknowledged:
    /// the client got PHP's own response.
    pub(crate) not_acked: AtomicU64,
    /// Sent to PHP, but the client was over its rate: answered as any refused request.
    pub(crate) throttled: AtomicU64,
    /// The client went away before it was answered (an HTTP/2 stream reset; HTTP/1.1
    /// finishes the request and writes to the closed connection). Its script may or may not
    /// have been sent.
    pub(crate) unanswered: AtomicU64,
    /// Acknowledged requests PHP dropped unread, sent again (each attempt counted).
    pub(crate) resent: AtomicU64,
    /// After an acknowledgement, the script answered below 400.
    pub(crate) script_ok: AtomicU64,
    /// After an acknowledgement, the script refused the request itself.
    pub(crate) script_4xx: AtomicU64,
    /// After an acknowledgement, the script answered 500 or above.
    pub(crate) script_5xx: AtomicU64,
    /// After an acknowledgement, PHP died, timed out, or never received the request
    /// within the resend window. The cause is logged.
    pub(crate) script_failed: AtomicU64,
}

/// How the script of an acknowledged request ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScriptEnd {
    Ok,
    ClientError,
    ServerError,
    Failed,
}

impl ScriptEnd {
    pub(crate) fn of(status: http::StatusCode) -> Self {
        match status.as_u16() {
            0..400 => Self::Ok,
            400..500 => Self::ClientError,
            _ => Self::ServerError,
        }
    }

    pub(crate) fn count(self) {
        let counter = match self {
            Self::Ok => &COUNTERS.script_ok,
            Self::ClientError => &COUNTERS.script_4xx,
            Self::ServerError => &COUNTERS.script_5xx,
            Self::Failed => &COUNTERS.script_failed,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }
}

pub(crate) static COUNTERS: Counters = Counters {
    acked: AtomicU64::new(0),
    overflow: AtomicU64::new(0),
    not_acked: AtomicU64::new(0),
    throttled: AtomicU64::new(0),
    unanswered: AtomicU64::new(0),
    resent: AtomicU64::new(0),
    script_ok: AtomicU64::new(0),
    script_4xx: AtomicU64::new(0),
    script_5xx: AtomicU64::new(0),
    script_failed: AtomicU64::new(0),
};

impl Counters {
    pub(crate) fn snapshot(&self) -> [(&'static str, u64); 10] {
        [
            ("acked", self.acked.load(Ordering::Relaxed)),
            ("overflow", self.overflow.load(Ordering::Relaxed)),
            ("not_acked", self.not_acked.load(Ordering::Relaxed)),
            ("throttled", self.throttled.load(Ordering::Relaxed)),
            ("unanswered", self.unanswered.load(Ordering::Relaxed)),
            ("resent", self.resent.load(Ordering::Relaxed)),
            ("script_ok", self.script_ok.load(Ordering::Relaxed)),
            ("script_4xx", self.script_4xx.load(Ordering::Relaxed)),
            ("script_5xx", self.script_5xx.load(Ordering::Relaxed)),
            ("script_failed", self.script_failed.load(Ordering::Relaxed)),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_matcher_for_every_post_is_refused() {
        assert!(parse("/").is_err());
        assert!(parse("/sx.php?ack, /").is_err());
        assert!(parse("/?a").is_err());
        assert_eq!(parse("/sx.php?ack,/wv.php").map(|m| m.len()), Ok(2));
    }

    #[test]
    fn the_cap_admits_up_to_its_size_and_frees_on_drop() {
        let base = INFLIGHT.load(Ordering::Acquire);
        let max = base + 2;
        let a = try_take(max).expect("first");
        assert_eq!(local_in_flight(), 1);
        std::thread::spawn(move || {
            assert_eq!(local_in_flight(), 0);
            let other = try_take(max).unwrap();
            assert_eq!(local_in_flight(), 1);
            assert_eq!(in_flight(), max);
            drop(other);
            assert_eq!(local_in_flight(), 0);
        })
        .join()
        .unwrap();
        assert_eq!(local_in_flight(), 1);
        let b = try_take(max).expect("second");
        assert!(try_take(max).is_none(), "cap reached");
        drop(a);
        let c = try_take(max).expect("a freed slot is reusable");
        drop((b, c));
        assert_eq!(local_in_flight(), 0);
        assert_eq!(INFLIGHT.load(Ordering::Acquire), base);
    }
}
