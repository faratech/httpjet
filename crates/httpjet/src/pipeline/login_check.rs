//! Checks of HTTP Basic logins: how many run at once, and which requests need one.
//!
//! A password hash is slow on purpose (bcrypt takes 50 ms to a second), and one page makes a
//! browser send the same login dozens of times at once. So:
//!
//! - requests of one client that carry the same login share one check;
//! - a login that was found good is not hashed again for [`KNOWN_FOR`] when the same client
//!   sends it, as long as its user still has the hash it was checked against. Every request
//!   looks that up for itself, so a changed password counts for all that come after the change;
//! - the other checks wait for their turn: one at a time per client, [`PER_VHOST`] per site
//!   and [`WORKERS`] in all. How many requests may wait is limited too ([`WAITING_SHARE`]).
//!
//! A login that needs a check is charged to its client first of all, also when there is no
//! room to wait for one, and only a good one is refunded. A client over its budget is refused
//! whatever it sends. So no guess is answered that was not paid for, and what is remembered
//! tells other clients nothing.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant};

use aws_lc_rs::hmac;
use hj_core::ReqCtx;
use hj_rewrite::auth::AuthFileError;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};

use crate::state::ServerState;
use crate::uring::bridge::{MAX_IN_FLIGHT_REQUESTS, capacity_for_connection_limit};

/// Hashes that run at once.
const WORKERS: usize = 8;
/// Hashes one site may run at once: a tenant with costly hashes (bcrypt cost 14 takes about a
/// second) must leave workers for the rest.
const PER_VHOST: usize = WORKERS / 2;
/// How long a request waits for its login to be checked before it is answered with a 503.
/// Twenty people who open a site with one-second hashes at the same moment all get in.
const WAIT: Duration = Duration::from_secs(5);
const WINDOW: Duration = Duration::from_secs(1);
/// Checks that did not find a good login, plus those not finished, per client and [`WINDOW`].
const ATTEMPTS: u32 = 32;
/// Different logins of one client that may wait or run at once.
const PENDING: u32 = 16;
const CLIENTS: usize = 1024;
/// A request that waits for a check holds a request slot, so few may wait. Of the slots, one
/// in so many (256 of 2,048) is for clients that wait, and twice as many are for additional
/// requests those clients send besides (a browser may ask for the 100 parts of a page at
/// once). A request that finds no room is refused at once:
///
/// - a client's first waiter (globally or on a site), when the clients waiting for that site
///   and those waiting for any site are 256 together. So one site has at most 128 waiting
///   clients, and other sites still find room. Every waiter of a client shares its `first`
///   holds so aborting the first request cannot evade the per-site cap;
/// - a further request of an already-waiting client, when that client already has 128 waiting
///   requests, its site already has 256 further waiters, or all sites together have 512. So
///   one client has at most 128, one site has at most 256 further waiters, and other sites
///   keep room for parallel browser loads.
///
/// Every client with a check waiting stays in the table, bounded by `room <= 256 << CLIENTS`.
const WAITING_SHARE: usize = 8;
const _: () = assert!(3 * MAX_IN_FLIGHT_REQUESTS / WAITING_SHARE <= CLIENTS * 3 / 4);
/// How long a good login is remembered.
const KNOWN_FOR: Duration = Duration::from_secs(60);
const KNOWN_LOGINS: usize = 1024;

/// Where the users of a realm and their hashes come from. `Debug` has to name the place: two
/// sources that print the same are taken for the same.
pub(super) trait Accounts: std::fmt::Debug + Clone + Send + 'static {
    /// The stored hash of `user` that `password` matches. Takes as long for an unknown user.
    fn check(&self, user: &str, password: &str) -> Result<Option<String>, AuthFileError>;
    /// Whether `user` still has `hash`.
    fn has(&self, user: &str, hash: &str) -> bool;
}

/// Why a login was not checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Refusal {
    /// The client has used up its attempts.
    TooMany,
    /// Too many requests wait already, no check was free in time, or there was no descriptor or
    /// memory to read the accounts with.
    Busy,
    /// The accounts cannot be read until somebody repairs them.
    Broken,
}

impl From<&AuthFileError> for Refusal {
    fn from(error: &AuthFileError) -> Self {
        match error {
            AuthFileError::Unreadable { source, .. } if hj_core::is_temporary(source) => {
                Refusal::Busy
            }
            _ => Refusal::Broken,
        }
    }
}

/// A keyed digest of a login and its accounts, so that the table holds no passwords. (The text
/// it is made from is freed, not wiped.)
type Login = [u8; 32];

/// Whether the password was the right one.
type Answer = Result<bool, Refusal>;

pub(crate) struct LoginChecks {
    key: hmac::Key,
    workers: Arc<Semaphore>,
    table: Mutex<Table>,
}

#[derive(Default)]
struct Table {
    clients: HashMap<IpAddr, Client>,
    vhosts: HashMap<String, Vhost>,
    known: HashMap<Login, Known>,
    /// The requests that wait as the first of their client, and the others.
    first: Waiting,
    further: Waiting,
}

/// Counts requests that wait for a check: each of them holds a clone.
type Waiting = Arc<()>;

fn count(waiting: &Waiting) -> usize {
    Arc::strong_count(waiting) - 1
}

/// Shared by every waiting request of one client (or of one client on one site) so aborting
/// the first request never frees its `first` slot while later requests of that client still
/// wait.
type Hold = Arc<Waiting>;

/// What a request holds while it waits: a clone of every count it is part of.
#[allow(dead_code)]
struct Place {
    own: Waiting,
    first: Hold,
    site_first: Hold,
    further: Option<Waiting>,
    site_further: Option<Waiting>,
}

struct Client {
    start: Instant,
    attempts: u32,
    pending: u32,
    /// Login digest last refused with `Busy` in the current window so a browser's parallel
    /// requests carrying the same login during a load-shedding spike do not burn all 32
    /// attempts and lock the client out of remembered logins on other sites.
    last_busy: Option<Login>,
    slot: Arc<Semaphore>,
    /// The logins being checked, and where each answer will appear.
    checking: Vec<(Login, watch::Receiver<Option<Answer>>)>,
    waiting: Waiting,
    first_hold: Weak<Waiting>,
    site_holds: Vec<(String, Weak<Waiting>)>,
}

struct Vhost {
    share: Arc<Semaphore>,
    /// Clients that currently have at least one request waiting for this site.
    first: Waiting,
    /// Additional (beyond first) requests waiting for this site.
    further: Waiting,
}

struct Known {
    hash: String,
    until: Instant,
}

/// What a request does about its login.
enum Turn {
    Refused(Refusal),
    /// The login was good a moment ago, with this stored hash.
    Known(String),
    /// Another request of this client is having the same login checked.
    Wait(watch::Receiver<Option<Answer>>, Place),
    Check {
        slot: Arc<Semaphore>,
        share: Arc<Semaphore>,
        answer: watch::Sender<Option<Answer>>,
        place: Place,
    },
}

/// The address a client is accounted under. An IPv6 host has its whole /64 to send from, so
/// every address in one is the same client: rotating through them must not give it a fresh
/// budget and slot each time.
fn rate_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6((u128::from(v6) & !u128::from(u64::MAX)).into()),
        v4 => v4,
    }
}

impl Table {
    /// `room` is for how many clients a first request may wait, see [`WAITING_SHARE`].
    fn turn(&mut self, ip: IpAddr, vhost: &str, login: &Login, now: Instant, room: usize) -> Turn {
        let ip = rate_key(ip);
        self.clients.retain(|_, client| {
            if now.duration_since(client.start) < WINDOW {
                return true;
            }
            client.start = now;
            client.attempts = client.pending;
            client.last_busy = None;
            client.pending > 0 || count(&client.waiting) > 0
        });
        let client = self.clients.get(&ip);
        if client.is_some_and(|client| client.attempts >= ATTEMPTS) {
            return Turn::Refused(Refusal::TooMany);
        }
        let running = client
            .and_then(|client| client.checking.iter().find(|(known, _)| known == login))
            .map(|(_, answer)| answer.clone());
        if running.is_none()
            && let Some(known) = self.known.get(login)
            && now < known.until
        {
            return Turn::Known(known.hash.clone());
        }
        if client.is_none() && self.clients.len() >= CLIENTS {
            // A full table drops its stalest idle client instead of refusing every client
            // it has not seen yet.
            let idle = self
                .clients
                .iter()
                .filter(|(_, client)| client.pending == 0 && count(&client.waiting) == 0)
                .min_by_key(|(_, client)| client.start)
                .map(|(ip, _)| *ip);
            let Some(idle) = idle else {
                return Turn::Refused(Refusal::Busy);
            };
            self.clients.remove(&idle);
        }
        let client = self.clients.entry(ip).or_insert_with(|| Client {
            start: now,
            attempts: 0,
            pending: 0,
            last_busy: None,
            slot: Arc::new(Semaphore::new(1)),
            checking: Vec::new(),
            waiting: Waiting::default(),
            first_hold: Weak::new(),
            site_holds: Vec::new(),
        });
        let site = self
            .vhosts
            .entry(vhost.to_owned())
            .or_insert_with(|| Vhost {
                share: Arc::new(Semaphore::new(PER_VHOST)),
                first: Waiting::default(),
                further: Waiting::default(),
            });
        client.site_holds.retain(|(_, w)| w.strong_count() > 0);
        let own_waiting = count(&client.waiting);
        let existing_first = client.first_hold.upgrade();
        let existing_site = client
            .site_holds
            .iter()
            .find(|(name, _)| name == vhost)
            .and_then(|(_, w)| w.upgrade());
        let needs_first = existing_first.is_none() || existing_site.is_none();
        let first_blocked = needs_first && count(&site.first) + count(&self.first) >= room;
        let further_blocked = own_waiting > 0
            && (own_waiting >= (room / 2).max(1)
                || count(&site.further) >= room
                || count(&self.further) >= 2 * room);
        if first_blocked || further_blocked {
            // Charge before refusing: a client that keeps its places full could otherwise try
            // unlimited distinct passwords. Repeating the exact same login in a parallel Busy
            // spike charges once per window so remembered logins on other sites stay usable.
            if running.is_none() && client.last_busy != Some(*login) {
                client.attempts += 1;
                client.last_busy = Some(*login);
            }
            return Turn::Refused(Refusal::Busy);
        }
        if running.is_none() {
            client.attempts += 1;
            client.last_busy = None;
        }
        if running.is_none() && client.pending >= PENDING {
            return Turn::Refused(Refusal::TooMany);
        }
        let first = match existing_first {
            Some(hold) => hold,
            None => {
                let hold = Arc::new(self.first.clone());
                client.first_hold = Arc::downgrade(&hold);
                hold
            }
        };
        let site_first = match existing_site {
            Some(hold) => hold,
            None => {
                let hold = Arc::new(site.first.clone());
                client
                    .site_holds
                    .push((vhost.to_owned(), Arc::downgrade(&hold)));
                hold
            }
        };
        let (further, site_further) = if own_waiting > 0 {
            (Some(self.further.clone()), Some(site.further.clone()))
        } else {
            (None, None)
        };
        let place = Place {
            own: client.waiting.clone(),
            first,
            site_first,
            further,
            site_further,
        };
        if let Some(answer) = running {
            return Turn::Wait(answer, place);
        }
        client.pending += 1;
        let (answer, receiver) = watch::channel(None);
        client.checking.push((*login, receiver));
        Turn::Check {
            slot: client.slot.clone(),
            share: site.share.clone(),
            answer,
            place,
        }
    }

    /// Settle a check. `good` is the stored hash of a good login.
    fn finish(&mut self, ip: IpAddr, login: &Login, good: Option<String>, now: Instant) {
        if let Some(client) = self.clients.get_mut(&rate_key(ip)) {
            client.pending = client.pending.saturating_sub(1);
            client.checking.retain(|(checked, _)| checked != login);
            if good.is_some() {
                client.attempts = client.attempts.saturating_sub(1);
            }
        }
        let Some(hash) = good else {
            return;
        };
        if self.known.len() >= KNOWN_LOGINS {
            self.known.retain(|_, known| now < known.until);
        }
        if self.known.len() >= KNOWN_LOGINS
            && let Some(oldest) = self
                .known
                .iter()
                .min_by_key(|(_, known)| known.until)
                .map(|(login, _)| *login)
        {
            self.known.remove(&oldest);
        }
        let until = now + KNOWN_FOR;
        self.known.insert(*login, Known { hash, until });
    }

    fn forget(&mut self, login: &Login, hash: &str) {
        if self
            .known
            .get(login)
            .is_some_and(|known| known.hash == hash)
        {
            self.known.remove(login);
        }
    }
}

/// One check that was charged. However the request ends, dropping it settles the charge:
/// refunded for a good login, kept otherwise.
struct Attempt {
    checks: Arc<LoginChecks>,
    ip: IpAddr,
    login: Login,
    slot: Arc<Semaphore>,
    share: Arc<Semaphore>,
    answer: watch::Sender<Option<Answer>>,
    good: Option<String>,
}

impl Attempt {
    /// A place for the hash: this client's, one of the site's, and a worker.
    async fn permits(&self) -> Option<[OwnedSemaphorePermit; 3]> {
        Some([
            self.slot.clone().acquire_owned().await.ok()?,
            self.share.clone().acquire_owned().await.ok()?,
            self.checks.workers.clone().acquire_owned().await.ok()?,
        ])
    }

    fn settle(mut self, answer: Answer, good: Option<String>) {
        self.good = good;
        let sender = self.answer.clone();
        // First settle, then answer: who asks later finds the login known or not at all.
        drop(self);
        let _ = sender.send(Some(answer));
    }
}

impl Drop for Attempt {
    fn drop(&mut self) {
        let good = self.good.take();
        self.checks
            .table()
            .finish(self.ip, &self.login, good, Instant::now());
    }
}

impl Default for LoginChecks {
    fn default() -> Self {
        let mut secret = [0u8; 32];
        // Without random bytes the digests still tell logins apart. They would only be easier
        // to guess for somebody who can already read this process's memory.
        let _ = aws_lc_rs::rand::fill(&mut secret);
        LoginChecks {
            key: hmac::Key::new(hmac::HMAC_SHA256, &secret),
            workers: Arc::new(Semaphore::new(WORKERS)),
            table: Mutex::default(),
        }
    }
}

impl LoginChecks {
    fn table(&self) -> MutexGuard<'_, Table> {
        self.table.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The client is part of the login, so that nobody finds out from a remembered login that
    /// it is the one of somebody else. `admits` is too, so that only logins that open something
    /// are remembered and a valid password of anybody else costs a check every time, like a
    /// wrong one.
    fn login(
        &self,
        client: IpAddr,
        accounts: &impl Accounts,
        user: &str,
        password: &str,
        admits: bool,
    ) -> Login {
        // `Debug` quotes its parts, so no two different logins print the same.
        let printed = format!("{:?}", (rate_key(client), accounts, user, password, admits));
        let tag = hmac::sign(&self.key, printed.as_bytes());
        let mut login = [0u8; 32];
        for (to, from) in login.iter_mut().zip(tag.as_ref()) {
            *to = *from;
        }
        login
    }
}

/// Whether `password` is the one of `user`. `admits` says whether the realm lets that user in
/// at all: the answer for anybody else costs the same and is charged like a wrong password.
pub(super) async fn check<A: Accounts>(
    state: &ServerState,
    ctx: &ReqCtx,
    accounts: A,
    user: &str,
    password: &str,
    admits: bool,
) -> Result<bool, Refusal> {
    let checks = &state.login_checks;
    let login = checks.login(ctx.client_ip, &accounts, user, password, admits);
    let deadline = tokio::time::Instant::now() + WAIT;
    let slots = capacity_for_connection_limit(state.server.tuning.max_connections);
    let room = slots.div_ceil(WAITING_SHARE);
    loop {
        // A statement of its own: the table's lock must not be held across an await.
        let turn =
            checks
                .table()
                .turn(ctx.client_ip, &ctx.vhost_name, &login, Instant::now(), room);
        match turn {
            Turn::Refused(refusal) => return Err(refusal),
            Turn::Known(hash) => {
                let (accounts, user, known) = (accounts.clone(), user.to_owned(), hash.clone());
                let current = tokio::task::spawn_blocking(move || accounts.has(&user, &known));
                if current.await.unwrap_or(false) {
                    return Ok(true);
                }
                checks.table().forget(&login, &hash);
            }
            Turn::Wait(mut answer, _place) => {
                let answer =
                    tokio::time::timeout_at(deadline, answer.wait_for(Option::is_some)).await;
                if let Ok(Some(found)) = answer.map_err(|_| Refusal::Busy)?.as_deref()
                    && !((*found)? && admits)
                {
                    return Ok(false);
                }
                // A good login is known now. Look it up in the accounts once more: the check
                // may have read them before this request came, and they may have changed since.
                // Without an answer, the request that had it checked went away first: take
                // its place.
            }
            Turn::Check {
                slot,
                share,
                answer,
                place: _place,
            } => {
                let attempt = Attempt {
                    checks: checks.clone(),
                    ip: ctx.client_ip,
                    login,
                    slot,
                    share,
                    answer,
                    good: None,
                };
                let permits = tokio::time::timeout_at(deadline, attempt.permits())
                    .await
                    .ok()
                    .flatten()
                    .ok_or(Refusal::Busy)?;
                let (user, password) = (user.to_owned(), password.to_owned());
                let checked = tokio::task::spawn_blocking(move || {
                    // Held by the hash, not by the request: a client that gives up must not
                    // free its slot while the work it started still runs.
                    let _permits = permits;
                    let found = accounts.check(&user, &password);
                    let answer = found.as_ref().map(Option::is_some).map_err(Refusal::from);
                    let good = found.as_ref().ok().cloned().flatten();
                    attempt.settle(answer, good.filter(|_| admits));
                    found
                });
                return match checked.await {
                    Ok(Ok(found)) => Ok(admits && found.is_some()),
                    Ok(Err(error)) => {
                        tracing::error!(request_id = %ctx.request_id, %error, "Basic auth refused");
                        Err(Refusal::from(&error))
                    }
                    Err(_) => Ok(false),
                };
            }
        }
    }
}

#[cfg(test)]
#[path = "login_check_tests.rs"]
mod tests;
