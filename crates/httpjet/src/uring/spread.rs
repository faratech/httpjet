//! New TCP connections for the least busy worker, where the kernel places them by hash.
//!
//! A connection stays on the worker that accepted it, so one bad draw of the `SO_REUSEPORT`
//! hash lasts as long as the connection: 32 connections on 4 workers leave 11 on the fullest
//! one on average, and it sets everybody's p99. A worker that already serves more than another
//! passes the new socket on before it reads from it. Not used with listener CPU steering, which
//! places a connection on the CPU that receives its packets.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// Connections that end this soon, one after another within [`TURNOVER`], are gone before
/// their place matters. Moving each would only add its wakeup.
const BRIEF: Duration = Duration::from_millis(50);
const TURNOVER: u64 = 10_000;
const BRIEF_ROW: usize = 16;

/// A worker keeps this many connections. Two that share a core keep it awake for each other;
/// one on each of two cores wakes its core for every request: PHP over 4 connections cost 12%
/// more CPU and lost 6% of its throughput.
const FEW: usize = 2;

/// Accepted sockets waiting for one worker. A full queue leaves the socket where it is.
const INBOX: usize = 256;

pub(crate) static MOVED: AtomicU64 = AtomicU64::new(0);
/// Sockets taken back from a worker that closed while this worker's own inbox was full.
pub(crate) static DROPPED: AtomicU64 = AtomicU64::new(0);

/// `HJ_ACCEPT_SPREAD=0` leaves every connection on the worker that accepted it.
fn enabled() -> bool {
    static ON: std::sync::LazyLock<bool> =
        std::sync::LazyLock::new(|| std::env::var_os("HJ_ACCEPT_SPREAD").is_none_or(|v| v != "0"));
    *ON
}

#[derive(Clone)]
struct Seat {
    load: Arc<Load>,
    sender: flume::Sender<Moved>,
    inbox: flume::Receiver<Moved>,
}

// A connection holds just its own worker's accounting. Workers no
// longer update one shared reference count on every accept and close.
// A queued socket also cannot keep its own inbox alive.
#[derive(Default)]
#[repr(align(64))]
struct Load {
    live: AtomicUsize,
    /// The worker takes sockets from its inbox. Written and read with `SeqCst`, see [`Place::keep_or_move`].
    open: AtomicBool,
    /// Brief connections that ended here in a row, and when the last one did.
    brief: AtomicUsize,
    brief_at: AtomicU64,
}

impl Load {
    fn ended(&self, since: Instant) {
        self.live.fetch_sub(1, Ordering::Relaxed);
        if since.elapsed() < BRIEF {
            let row = if self.turns_over() {
                self.brief.load(Ordering::Relaxed)
            } else {
                0
            };
            self.brief.store(row.saturating_add(1), Ordering::Relaxed);
            self.brief_at.store(micros(), Ordering::Relaxed);
        }
    }

    fn turns_over(&self) -> bool {
        micros().saturating_sub(self.brief_at.load(Ordering::Relaxed)) < TURNOVER
    }
}

fn micros() -> u64 {
    static START: std::sync::LazyLock<Instant> = std::sync::LazyLock::new(Instant::now);
    START.elapsed().as_micros() as u64 + TURNOVER
}

/// One worker's place among the workers of a listener.
pub(super) struct Place {
    seats: Arc<[Seat]>,
    here: Seat,
}

/// Counts a connection for the worker that serves it until dropped.
pub(super) struct Held {
    load: Arc<Load>,
    since: Instant,
}

impl Drop for Held {
    fn drop(&mut self) {
        self.load.ended(self.since);
    }
}

pub(super) struct Moved {
    pub(super) stream: std::net::TcpStream,
    pub(super) peer: SocketAddr,
    pub(super) held: Held,
}

/// The places of `workers` workers, or none when connections stay where they are accepted.
pub(super) fn places(workers: usize, steered: bool) -> Vec<Option<Place>> {
    if workers < 2 || steered || !enabled() {
        return (0..workers).map(|_| None).collect();
    }
    let seats: Arc<[Seat]> = (0..workers)
        .map(|_| {
            let (sender, inbox) = flume::bounded(INBOX);
            Seat {
                load: Arc::default(),
                sender,
                inbox,
            }
        })
        .collect();
    seats
        .iter()
        .map(|here| {
            Some(Place {
                seats: seats.clone(),
                here: here.clone(),
            })
        })
        .collect()
}

impl Seat {
    fn hold(&self) -> Held {
        self.load.live.fetch_add(1, Ordering::Relaxed);
        Held {
            load: self.load.clone(),
            since: Instant::now(),
        }
    }
}

impl Place {
    /// This worker now receives. Until then, and after [`Place::close`], nobody sends to it.
    pub(super) fn open(&self) {
        self.here.load.open.store(true, Ordering::SeqCst);
    }

    /// Stop receiving. Returns what had already been sent here.
    pub(super) fn close(&self) -> impl Iterator<Item = Moved> + '_ {
        self.here.load.open.store(false, Ordering::SeqCst);
        self.here.inbox.try_iter()
    }

    pub(super) async fn next(&self) -> Moved {
        match self.here.inbox.recv_async().await {
            Ok(moved) => moved,
            Err(_) => std::future::pending().await,
        }
    }

    /// The open seat with the fewest connections, if this worker has clearly more.
    fn better(&self) -> Option<&Seat> {
        let here = &self.here.load;
        let mine = here.live.load(Ordering::Relaxed);
        if mine < FEW {
            return None;
        }
        let brief = here.brief.load(Ordering::Relaxed) >= BRIEF_ROW && here.turns_over();
        self.seats
            .iter()
            .filter(|seat| seat.load.open.load(Ordering::Relaxed))
            .map(|seat| (seat.load.live.load(Ordering::Relaxed), seat))
            .min_by_key(|&(n, _)| n)
            .filter(|(least, _)| mine > least + if brief { least + 4 } else { least / 8 })
            .map(|(_, seat)| seat)
    }

    /// Hand a socket nothing has been read from to a less busy worker, or give it back.
    pub(super) fn keep_or_move(
        &self,
        stream: monoio::net::TcpStream,
        peer: SocketAddr,
    ) -> std::io::Result<Option<(monoio::net::TcpStream, Held)>> {
        use std::os::fd::{FromRawFd, IntoRawFd};
        let Some(seat) = self.better() else {
            return Ok(Some((stream, self.here.hold())));
        };
        // SAFETY: no operation has been issued on this just-accepted socket, and taking its
        // descriptor ends this runtime's ownership of it.
        let stream = unsafe { std::net::TcpStream::from_raw_fd(stream.into_raw_fd()) };
        let moved = Moved {
            stream,
            peer,
            held: seat.hold(),
        };
        match seat.sender.try_send(moved) {
            Ok(()) => {
                MOVED.fetch_add(1, Ordering::Relaxed);
                // A worker that closes first stores `open` and then empties its inbox. Reading
                // `open` after the send means one of the two always sees this socket.
                if !seat.load.open.load(Ordering::SeqCst) {
                    for mut left in seat.inbox.try_iter() {
                        left.held = self.here.hold();
                        let peer = left.peer;
                        if self.here.sender.try_send(left).is_err() {
                            DROPPED.fetch_add(1, Ordering::Relaxed);
                            tracing::warn!(%peer, "closed a connection taken back from a stopping worker: accept inbox full");
                        }
                    }
                }
                Ok(None)
            }
            Err(refused) => {
                let moved = refused.into_inner();
                let stream = monoio::net::TcpStream::from_std(moved.stream)?;
                Ok(Some((stream, self.here.hold())))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn runtime() -> monoio::Runtime<monoio::time::TimeDriver<monoio::IoUringDriver>> {
        monoio::RuntimeBuilder::<monoio::IoUringDriver>::new()
            .enable_timer()
            .build()
            .unwrap()
    }

    async fn accepted() -> (monoio::net::TcpStream, SocketAddr, monoio::net::TcpStream) {
        let listener = monoio::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let client = monoio::net::TcpStream::connect(listener.local_addr().unwrap());
        let (client, served) = monoio::join!(client, listener.accept());
        let (stream, peer) = served.unwrap();
        (stream, peer, client.unwrap())
    }

    fn live(place: &Place) -> Vec<usize> {
        let count = |seat: &Seat| seat.load.live.load(Ordering::Relaxed);
        place.seats.iter().map(count).collect()
    }

    #[test]
    fn a_new_connection_goes_to_the_least_busy_open_worker() {
        let places: Vec<Place> = places(3, false).into_iter().flatten().collect();
        places[0].open();
        places[1].open();
        runtime().block_on(async {
            let mut kept = Vec::new();
            let mut clients = Vec::new();
            for _ in 0..5 {
                let (stream, peer, client) = accepted().await;
                clients.push(client);
                kept.extend(places[0].keep_or_move(stream, peer).unwrap());
            }
            // Worker 2 has not opened: nothing may wait in an inbox nobody reads.
            assert_eq!(live(&places[0]), [3, 2, 0]);
            assert_eq!(kept.len(), 3);

            let moved = places[1].next().await;
            assert_eq!(moved.peer, clients[2].local_addr().unwrap());
            drop(moved);
            assert_eq!(live(&places[0]), [3, 1, 0]);
            drop(kept);
            assert_eq!(live(&places[0]), [0, 1, 0]);
        });
    }

    #[test]
    fn brief_connections_stay_unless_a_worker_has_far_more() {
        let places: Vec<Place> = places(2, false).into_iter().flatten().collect();
        places.iter().for_each(Place::open);
        let here = &places[0].here;
        let to_second = || {
            places[0]
                .better()
                .is_some_and(|seat| Arc::ptr_eq(&seat.load, &places[1].here.load))
        };
        for _ in 0..BRIEF_ROW {
            drop(here.hold());
            here.load.brief_at.store(u64::MAX, Ordering::Relaxed);
        }
        let mut held: Vec<Held> = (0..4).map(|_| here.hold()).collect();
        assert!(places[0].better().is_none());
        held.push(here.hold());
        assert!(to_second());
        held.truncate(2);
        here.load.brief_at.store(u64::MAX, Ordering::Relaxed);
        assert!(places[0].better().is_none());
        here.load.brief_at.store(0, Ordering::Relaxed);
        assert!(to_second());
    }

    #[test]
    fn a_queued_socket_cannot_keep_its_own_inbox_alive() {
        let workers: Vec<Place> = places(2, false).into_iter().flatten().collect();
        workers.iter().for_each(Place::open);
        let second = Arc::downgrade(&workers[1].here.load);
        runtime().block_on(async {
            let _busy = [workers[0].here.hold(), workers[0].here.hold()];
            let (stream, peer, _client) = accepted().await;
            assert!(workers[0].keep_or_move(stream, peer).unwrap().is_none());
            assert_eq!(workers[1].here.inbox.len(), 1);
            drop(workers);
            assert!(second.upgrade().is_none());
        });
    }

    #[test]
    fn a_closing_worker_gives_back_what_was_sent_to_it() {
        let places: Vec<Place> = places(2, false).into_iter().flatten().collect();
        places.iter().for_each(Place::open);
        let _earlier = places[0].here.hold();
        runtime().block_on(async {
            let (stream, peer, _first) = accepted().await;
            let held = places[0].keep_or_move(stream, peer).unwrap();
            let (stream, peer, _second) = accepted().await;
            assert!(places[0].keep_or_move(stream, peer).unwrap().is_none());
            let left: Vec<Moved> = places[1].close().collect();
            assert_eq!(left.len(), 1);
            assert_eq!(left[0].peer, peer);

            let (stream, peer, _third) = accepted().await;
            assert!(places[0].keep_or_move(stream, peer).unwrap().is_some());
            drop(held);
        });
    }

    #[test]
    fn steered_listeners_and_a_single_worker_keep_their_connections() {
        assert!(places(4, true).iter().all(Option::is_none));
        assert!(places(1, false).iter().all(Option::is_none));
    }
}
