use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

/// One user, `ann`, whose stored "hash" is her password with a prefix. Every check takes
/// `pause` and is counted. Like the real accounts, it reads the stored hash first.
#[derive(Clone)]
struct Fake {
    password: Arc<Mutex<&'static str>>,
    checks: Arc<AtomicUsize>,
    pause: Duration,
}

impl std::fmt::Debug for Fake {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Fake")
    }
}

impl Fake {
    fn new(pause: Duration) -> Self {
        Fake {
            password: Arc::new(Mutex::new("right")),
            checks: Arc::default(),
            pause,
        }
    }

    fn checks(&self) -> usize {
        self.checks.load(Ordering::SeqCst)
    }

    fn stored(&self) -> String {
        format!("hash of {}", self.password.lock().unwrap())
    }
}

impl Accounts for Fake {
    fn check(&self, user: &str, password: &str) -> Result<Option<String>, AuthFileError> {
        let stored = self.stored();
        self.checks.fetch_add(1, Ordering::SeqCst);
        std::thread::sleep(self.pause);
        Ok((user == "ann" && stored == format!("hash of {password}")).then_some(stored))
    }

    fn has(&self, user: &str, hash: &str) -> bool {
        user == "ann" && hash == self.stored()
    }
}

struct Site {
    state: Arc<ServerState>,
    accounts: Fake,
    root: std::path::PathBuf,
}

impl Site {
    fn new(pause: Duration) -> Self {
        let root = std::env::temp_dir().join(format!("hj-login-{}", hj_core::reqid::next()));
        std::fs::create_dir_all(&root).unwrap();
        Site {
            state: crate::pipeline::e2e::build_state(root.clone()),
            accounts: Fake::new(pause),
            root,
        }
    }

    fn ask(
        &self,
        client: &str,
        vhost: &str,
        password: &str,
        admits: bool,
    ) -> tokio::task::JoinHandle<Result<bool, Refusal>> {
        let (state, accounts) = (self.state.clone(), self.accounts.clone());
        let password = password.to_owned();
        let mut ctx = crate::pipeline::tests::bare_ctx_for_headers();
        ctx.client_ip = ip(client);
        ctx.vhost_name = vhost.into();
        tokio::spawn(async move { check(&state, &ctx, accounts, "ann", &password, admits).await })
    }

    fn attempts(&self, client: &str) -> u32 {
        let table = self.state.login_checks.table();
        table.clients.get(&ip(client)).map_or(0, |c| c.attempts)
    }

    async fn wait_for_checks(&self, count: usize) {
        while self.accounts.checks() < count {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }
}

impl Drop for Site {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

const PAUSE: Duration = Duration::from_millis(20);
/// The room there is on a server with the usual number of slots.
const ROOM: usize = MAX_IN_FLIGHT_REQUESTS / WAITING_SHARE;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_same_login_sent_many_times_at_once_is_checked_once() {
    for (password, good) in [("right", true), ("wrong", false)] {
        let site = Site::new(Duration::from_millis(200));
        let first = site.ask("192.0.2.1", "a", password, true);
        site.wait_for_checks(1).await;
        let more: Vec<_> = (0..100)
            .map(|_| site.ask("192.0.2.1", "a", password, true))
            .collect();
        assert_eq!(first.await.unwrap(), Ok(good));
        for request in more {
            assert_eq!(request.await.unwrap(), Ok(good));
        }
        assert_eq!(site.accounts.checks(), 1, "{password}");
    }
}

/// The budget counts checks: sharing one makes a wrong guess no cheaper, and no dearer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_shared_wrong_login_is_charged_once_and_a_good_one_not_at_all() {
    let site = Site::new(PAUSE);
    // One moment for every step, so that no new window starts in between.
    let now = Instant::now();
    let login = |n: u8| [n; 32];
    let client = ip("192.0.2.1");
    let mut table = site.state.login_checks.table();
    assert!(matches!(
        table.turn(client, "a", &login(1), now, ROOM),
        Turn::Check { .. }
    ));
    for _ in 0..100 {
        assert!(matches!(
            table.turn(client, "a", &login(1), now, ROOM),
            Turn::Wait(..)
        ));
    }
    table.finish(client, &login(1), None, now);
    assert_eq!(table.clients[&client].attempts, 1);
    assert!(matches!(
        table.turn(client, "a", &login(2), now, ROOM),
        Turn::Check { .. }
    ));
    table.finish(client, &login(2), Some("hash".into()), now);
    assert_eq!(table.clients[&client].attempts, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_known_login_is_good_only_while_its_user_keeps_the_hash() {
    let site = Site::new(PAUSE);
    for _ in 0..5 {
        let answer = site.ask("192.0.2.1", "a", "right", true).await.unwrap();
        assert_eq!(answer, Ok(true));
    }
    assert_eq!(site.accounts.checks(), 1);
    // Another client may be somebody who guesses.
    let answer = site.ask("192.0.2.2", "a", "right", true).await.unwrap();
    assert_eq!(answer, Ok(true));
    assert_eq!(site.accounts.checks(), 2);

    *site.accounts.password.lock().unwrap() = "changed";
    let old = site.ask("192.0.2.1", "a", "right", true).await.unwrap();
    assert_eq!(old, Ok(false), "the old password ends at once");
    let new = site.ask("192.0.2.1", "a", "changed", true).await.unwrap();
    assert_eq!(new, Ok(true));
}

/// The running check read the accounts before the change, so its answer is not enough for a
/// request that came after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_that_joins_a_running_check_sees_a_password_changed_since() {
    let site = Site::new(Duration::from_millis(300));
    let first = site.ask("192.0.2.1", "a", "right", true);
    site.wait_for_checks(1).await;
    *site.accounts.password.lock().unwrap() = "changed";
    let late = site.ask("192.0.2.1", "a", "right", true);
    assert_eq!(first.await.unwrap(), Ok(true), "sent before the change");
    assert_eq!(late.await.unwrap(), Ok(false), "sent after it");
}

/// Otherwise somebody without attempts left could go on guessing the passwords of the people
/// who are logged in from the same address.
#[test]
fn a_client_over_its_budget_cannot_ask_for_known_logins() {
    let mut table = Table::default();
    let now = Instant::now();
    let (client, known) = (ip("192.0.2.1"), [255; 32]);
    table.finish(client, &known, Some("hash".into()), now);
    let turn = table.turn(client, "a", &known, now, ROOM);
    assert!(matches!(turn, Turn::Known(_)));
    for n in 0..ATTEMPTS {
        assert!(admit(&mut table, client, n, now));
        fail(&mut table, client, n, now);
    }
    let turn = table.turn(client, "a", &known, now, ROOM);
    assert!(matches!(turn, Turn::Refused(Refusal::TooMany)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_user_the_realm_does_not_admit_is_checked_and_charged_every_time() {
    let site = Site::new(Duration::ZERO);
    assert_eq!(
        site.ask("192.0.2.2", "a", "right", true).await.unwrap(),
        Ok(true)
    );
    for n in 2..=6 {
        let answer = site.ask("192.0.2.1", "a", "right", false).await.unwrap();
        assert_eq!(answer, Ok(false));
        assert_eq!(site.accounts.checks(), n);
    }
    assert!(site.attempts("192.0.2.1") >= 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn when_the_request_that_waits_for_a_check_goes_away_the_next_takes_over() {
    let site = Site::new(PAUSE);
    let workers = site.state.login_checks.workers.clone();
    let held = workers.acquire_many_owned(WORKERS as u32).await.unwrap();
    let first = site.ask("192.0.2.1", "a", "right", true);
    while site.attempts("192.0.2.1") == 0 {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    let second = site.ask("192.0.2.1", "a", "right", true);
    tokio::time::sleep(PAUSE).await;
    first.abort();
    assert!(first.await.unwrap_err().is_cancelled());
    drop(held);
    assert_eq!(second.await.unwrap(), Ok(true));
}

/// A client that gives up must not free its places while the hash it started still runs, or
/// it could keep every worker busy. The answer still goes to whoever waits for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hash_outlives_its_request_and_keeps_its_places() {
    let site = Site::new(Duration::from_millis(300));
    let first = site.ask("192.0.2.1", "a", "right", true);
    site.wait_for_checks(1).await;
    let second = site.ask("192.0.2.1", "a", "right", true);
    tokio::time::sleep(PAUSE).await;
    first.abort();
    assert!(first.await.unwrap_err().is_cancelled());
    let workers = &site.state.login_checks.workers;
    assert_eq!(workers.available_permits(), WORKERS - 1);
    assert_eq!(second.await.unwrap(), Ok(true));
    assert_eq!(site.accounts.checks(), 1);
}

/// Different people log in at the same moment. Each has to wait for a worker, and none is
/// turned away.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn clients_that_log_in_together_wait_for_their_turn() {
    let site = Site::new(Duration::from_millis(60));
    let asked: Vec<_> = (0..40)
        .map(|n| site.ask(&format!("192.0.2.{n}"), "a", "wrong", true))
        .collect();
    for request in asked {
        assert_eq!(request.await.unwrap(), Ok(false));
    }
    assert_eq!(site.accounts.checks(), 40);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_site_leaves_workers_for_the_others() {
    let site = Site::new(Duration::from_millis(400));
    let busy: Vec<_> = (0..WORKERS)
        .map(|n| site.ask(&format!("192.0.2.{n}"), "costly", "wrong", true))
        .collect();
    site.wait_for_checks(PER_VHOST).await;
    let workers = &site.state.login_checks.workers;
    assert_eq!(workers.available_permits(), WORKERS - PER_VHOST);
    let other = site.ask("192.0.2.99", "other", "wrong", true);
    site.wait_for_checks(PER_VHOST + 1).await;
    assert!(workers.available_permits() < WORKERS - PER_VHOST);
    for request in busy.into_iter().chain([other]) {
        assert_eq!(request.await.unwrap(), Ok(false));
    }
}

/// A waiting request holds a request slot, and any number of them can wait for one hash.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_client_cannot_keep_any_number_of_requests_waiting() {
    let site = Site::new(Duration::from_millis(600));
    let mut asked = vec![site.ask("192.0.2.1", "a", "wrong", true)];
    site.wait_for_checks(1).await;
    asked.extend((0..600).map(|_| site.ask("192.0.2.1", "a", "wrong", true)));
    let other = site.ask("192.0.2.2", "a", "right", true).await.unwrap();
    assert_eq!(other, Ok(true), "there is room for somebody else");
    let mut waited = 0;
    for request in asked {
        match request.await.unwrap() {
            Ok(false) => waited += 1,
            refused => assert_eq!(refused, Err(Refusal::Busy)),
        }
    }
    assert!((100..=257).contains(&waited), "{waited} waited");
}

/// A guess that is refused for lack of room has to cost as much as one that is checked.
/// Otherwise a client that keeps its places full could try any number of passwords, and the
/// one that gets in is the one somebody is logged in with.
#[test]
fn a_guess_that_finds_no_room_is_charged() {
    let now = Instant::now();
    let (client, known) = (ip("192.0.2.1"), [255; 32]);
    for places in ["waiting", "pending"] {
        let mut table = Table::default();
        table.finish(client, &known, Some("hash".into()), now);
        let held = match places {
            "waiting" => wait_for_all_there_is(&mut table, "192.0.2.1", "a"),
            _ => (0..PENDING as u8)
                .map(|n| table.turn(client, "a", &[n; 32], now, ROOM))
                .collect(),
        };
        for n in 0..=ATTEMPTS as u8 {
            let guess = table.turn(client, "a", &[100 + n; 32], now, ROOM);
            assert!(matches!(guess, Turn::Refused(_)), "{places}");
        }
        let right = table.turn(client, "a", &known, now, ROOM);
        assert!(
            matches!(right, Turn::Refused(Refusal::TooMany)),
            "{places}: one address shares one budget"
        );
        drop(held);
    }
}

/// The same from another address, which learns nothing about a remembered login at all.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_remembered_login_counts_only_for_the_client_that_sent_it() {
    for different in [1, PENDING] {
        let site = Site::new(PAUSE);
        let good = site.ask("192.0.2.1", "a", "right", true).await.unwrap();
        assert_eq!(good, Ok(true));
        let workers = site.state.login_checks.workers.clone();
        let held = workers.acquire_many_owned(WORKERS as u32).await.unwrap();
        let asked: Vec<_> = (0..600 / different)
            .flat_map(|_| 0..different)
            .map(|n| site.ask("192.0.2.9", "a", &format!("wrong {n}"), true))
            .collect();
        while asked.iter().filter(|a| a.is_finished()).count() < 300 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        let guess = site.ask("192.0.2.9", "a", "right", true).await.unwrap();
        assert!(guess.is_err(), "{different} different logins: {guess:?}");
        // It is still remembered for the client it belongs to.
        let good = site.ask("192.0.2.1", "a", "right", true).await.unwrap();
        assert_eq!(good, Ok(true));
        asked.iter().for_each(|request| request.abort());
        drop(held);
    }
}

/// A page with a hundred parts, while another client takes all the room it can get.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_visitor_gets_a_whole_page_while_another_client_fills_the_room() {
    let site = Site::new(Duration::from_millis(300));
    let greedy: Vec<_> = (0..600)
        .map(|_| site.ask("192.0.2.9", "a", "wrong", true))
        .collect();
    while greedy.iter().filter(|a| a.is_finished()).count() < 300 {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    let page: Vec<_> = (0..100)
        .map(|_| site.ask("192.0.2.1", "a", "right", true))
        .collect();
    for part in page {
        assert_eq!(part.await.unwrap(), Ok(true));
    }
}

/// Sends the same wrong login of `client` until it is refused.
fn wait_for_all_there_is(table: &mut Table, client: &str, vhost: &str) -> Vec<Turn> {
    let now = Instant::now();
    let turns = std::iter::repeat_with(|| table.turn(ip(client), vhost, &[0; 32], now, ROOM));
    turns
        .take_while(|turn| !matches!(turn, Turn::Refused(Refusal::Busy)))
        .collect()
}

#[test]
fn greedy_clients_leave_room_for_new_ones() {
    let mut table = Table::default();
    let alone = wait_for_all_there_is(&mut table, "192.0.2.1", "a");
    assert_eq!(alone.len(), ROOM / 2);
    drop(alone);
    // Two browsers with a hundred parts each on one site, plus two on another.
    let now = Instant::now();
    let mut held = Vec::new();
    for (client, vhost) in [(1, "a"), (2, "a"), (3, "b"), (4, "b")] {
        for _ in 0..100 {
            let client = ip(&format!("192.0.2.{client}"));
            held.push(table.turn(client, vhost, &[0; 32], now, ROOM));
        }
    }
    assert!(!held.iter().any(|turn| matches!(turn, Turn::Refused(_))));
    for client in 5..50 {
        held.extend(wait_for_all_there_is(
            &mut table,
            &format!("192.0.2.{client}"),
            "a",
        ));
    }
    let new = table.turn(ip("192.0.2.99"), "a", &[0; 32], now, ROOM);
    assert!(matches!(new, Turn::Check { .. }));
    drop((held, new));
    assert_eq!(count(&table.first) + count(&table.further), 0);
    assert_eq!(
        count(&table.vhosts["a"].first) + count(&table.vhosts["a"].further),
        0
    );
    assert_eq!(
        count(&table.vhosts["b"].first) + count(&table.vhosts["b"].further),
        0
    );
}

/// Nine greedy clients on one slow site must not fill the global `further` pool and starve a
/// 100-part browser load on an unrelated site (reviews/u-fixes-2.md finding 2, attack A).
#[test]
fn nine_attackers_on_one_site_leave_further_room_for_other_sites() {
    let mut table = Table::default();
    let now = Instant::now();
    let mut held = Vec::new();
    for n in 1..=9 {
        held.extend(wait_for_all_there_is(
            &mut table,
            &format!("192.0.2.{n}"),
            "a.test",
        ));
    }
    assert_eq!(count(&table.vhosts["a.test"].further), ROOM);
    assert_eq!(count(&table.further), ROOM);
    // An unrelated site's browser opens 100 parallel requests and every single one gets in.
    let mut browser = Vec::new();
    for _ in 0..100 {
        let turn = table.turn(ip("198.51.100.7"), "b.test", &[7; 32], now, ROOM);
        assert!(
            !matches!(turn, Turn::Refused(_)),
            "unrelated site must keep full browser headroom"
        );
        browser.push(turn);
    }
    drop((browser, held));
    assert_eq!(count(&table.first) + count(&table.further), 0);
}

/// Aborting each client's first request while keeping a second request parked must not free
/// the client's `first` slot or let one site exceed its per-site client cap (finding 2, attack B).
#[test]
fn dropping_first_request_does_not_bypass_per_site_client_cap() {
    let mut table = Table::default();
    let now = Instant::now();
    let mut kept = Vec::new();
    for n in 1..=(ROOM as u32 * 2) {
        let client = IpAddr::V6(std::net::Ipv6Addr::new(
            0x2001, 0xdb8, 0, n as u16, 0, 0, 0, 1,
        ));
        let first = table.turn(client, "a.test", &[1; 32], now, ROOM);
        if matches!(first, Turn::Refused(_)) {
            continue;
        }
        let second = table.turn(client, "a.test", &[2; 32], now, ROOM);
        drop(first);
        if !matches!(second, Turn::Refused(_)) {
            kept.push(second);
        }
    }
    assert_eq!(count(&table.vhosts["a.test"].first), ROOM / 2);
    assert_eq!(count(&table.first), ROOM / 2);
    assert_eq!(kept.len(), ROOM / 2);
    // Another site still gets its full half of the `first` slots.
    let mut other = Vec::new();
    for n in 1..=40u16 {
        let client = IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 1, n, 0, 0, 0, 1));
        let turn = table.turn(client, "b.test", &[9; 32], now, ROOM);
        assert!(matches!(turn, Turn::Check { .. }));
        other.push(turn);
    }
    drop((other, kept));
    assert_eq!(count(&table.first) + count(&table.further), 0);
    assert_eq!(count(&table.vhosts["a.test"].first), 0);
    assert_eq!(count(&table.vhosts["a.test"].further), 0);
}

/// Parallel requests carrying ONE login during a Busy spike must not burn all 32 attempts and
/// lock the client out of already-remembered logins on unrelated sites (finding 3), while
/// distinct wrong guesses during a Busy spike remain individually charged (Bug 55).
#[test]
fn parallel_busy_burst_of_one_login_keeps_other_sites_remembered_logins_working() {
    let mut table = Table::default();
    let now = Instant::now();
    let alice = ip("192.0.2.50");
    let remembered_b = [42; 32];
    table.finish(alice, &remembered_b, Some("hash-b".into()), now);
    // Fill site A's first waiting room completely with other clients.
    let filled: Vec<_> = (1..=ROOM as u32)
        .map(|n| table.turn(IpAddr::V4(n.into()), "a.test", &[0; 32], now, ROOM))
        .collect();
    // Alice opens a 40-part page on full site A with one uncached login.
    let login_a = [77; 32];
    for _ in 0..40 {
        let turn = table.turn(alice, "a.test", &login_a, now, ROOM);
        assert!(matches!(turn, Turn::Refused(Refusal::Busy)));
    }
    // Alice's already-remembered login on site B still succeeds immediately.
    assert!(matches!(
        table.turn(alice, "b.test", &remembered_b, now, ROOM),
        Turn::Known(_)
    ));
    drop(filled);
}

/// However many clients wait for one site, they fill neither the room of the others nor the
/// table, which has to keep everybody who waits.
#[test]
fn clients_that_wait_for_one_site_do_not_lock_out_those_of_another() {
    let mut table = Table::default();
    let now = Instant::now();
    let mut ask = |client: u32, vhost| {
        let client = IpAddr::V4(client.into());
        table.turn(client, vhost, &[0; 32], now, ROOM)
    };
    let held: Vec<_> = (1..=2 * CLIENTS as u32).map(|n| ask(n, "slow")).collect();
    let waiting = held.iter().filter(|t| matches!(t, Turn::Check { .. }));
    assert_eq!(waiting.count(), ROOM / 2);
    let others: Vec<_> = (1..=40).map(|n| ask(n << 16, "other")).collect();
    assert!(others.iter().all(|t| matches!(t, Turn::Check { .. })));
}

/// Whether `table` would charge `client` for one more login, which then fails.
fn admit(table: &mut Table, client: IpAddr, login: u32, now: Instant) -> bool {
    let mut digest = [0u8; 32];
    digest[..4].copy_from_slice(&login.to_be_bytes());
    matches!(
        table.turn(client, "a", &digest, now, ROOM),
        Turn::Check { .. }
    )
}

fn fail(table: &mut Table, client: IpAddr, login: u32, now: Instant) {
    let mut digest = [0u8; 32];
    digest[..4].copy_from_slice(&login.to_be_bytes());
    table.finish(client, &digest, None, now);
}

#[test]
fn attempts_are_charged_before_the_check_and_refunded_for_a_good_login() {
    let mut table = Table::default();
    let now = Instant::now();
    let client = ip("192.0.2.1");
    for n in 0..PENDING {
        assert!(admit(&mut table, client, n, now));
    }
    assert!(
        !admit(&mut table, client, PENDING, now),
        "logins under check count before any hash completes"
    );
    for n in 0..PENDING {
        fail(&mut table, client, n, now);
    }
    // Failures stay charged, like the one that found no place, and the IPv4-mapped form is
    // the same client.
    let mapped = ip("::ffff:192.0.2.1");
    for n in PENDING + 1..ATTEMPTS {
        assert!(admit(&mut table, mapped, n, now));
        fail(&mut table, mapped, n, now);
    }
    assert!(!admit(&mut table, client, ATTEMPTS, now));
    let user = ip("192.0.2.2");
    for n in 0..4 * ATTEMPTS {
        let login = [200 + (n % 4) as u8; 32];
        assert!(!matches!(
            table.turn(user, "a", &login, now, ROOM),
            Turn::Refused(_)
        ));
        table.finish(user, &login, Some("hash".into()), now);
    }
    assert!(admit(&mut table, client, 0, now + WINDOW));
}

#[test]
fn ipv6_addresses_in_one_slash_64_are_one_client() {
    let mut table = Table::default();
    let now = Instant::now();
    for n in 0..ATTEMPTS {
        let rotated = ip(&format!("2001:db8:1:2::{n:x}"));
        assert!(admit(&mut table, rotated, n, now));
        fail(&mut table, rotated, n, now);
    }
    assert!(
        !admit(&mut table, ip("2001:db8:1:2:ffff::1"), 0, now),
        "a new address in the same /64 is the same client"
    );
    assert_eq!(table.clients.len(), 1);
    assert!(admit(&mut table, ip("2001:db8:1:3::1"), 0, now));
}

#[test]
fn a_full_table_does_not_lock_out_new_clients() {
    let mut table = Table::default();
    let now = Instant::now();
    for n in 1..=CLIENTS as u32 {
        let client = IpAddr::V4(n.into());
        for login in 0..ATTEMPTS {
            assert!(admit(&mut table, client, login, now));
            fail(&mut table, client, login, now);
        }
    }
    assert_eq!(table.clients.len(), CLIENTS);
    assert!(admit(&mut table, ip("198.51.100.1"), 0, now));
    assert!(table.clients.len() <= CLIENTS);
    let tracked = *table
        .clients
        .keys()
        .find(|tracked| **tracked != ip("198.51.100.1"))
        .unwrap();
    assert!(
        !admit(&mut table, tracked, 0, now),
        "a blocked client stays blocked"
    );
}

#[test]
fn different_logins_of_one_client_share_one_place() {
    let mut table = Table::default();
    let now = Instant::now();
    let mut slot =
        |client: &str, login: u8| match table.turn(ip(client), "a", &[login; 32], now, ROOM) {
            Turn::Check { slot, .. } => slot,
            _ => panic!("a new login is checked"),
        };
    let first = slot("192.0.2.1", 1);
    let second = slot("::ffff:192.0.2.1", 2);
    let other = slot("192.0.2.9", 1);
    assert!(Arc::ptr_eq(&first, &second));
    assert!(!Arc::ptr_eq(&first, &other));
    assert_eq!(first.available_permits(), 1);
}

#[test]
fn known_logins_expire_and_make_room() {
    let mut table = Table::default();
    let start = Instant::now();
    let client = ip("192.0.2.1");
    let login = |n: usize| {
        let mut login = [0u8; 32];
        login[..8].copy_from_slice(&n.to_be_bytes());
        login
    };
    for n in 0..=KNOWN_LOGINS {
        let at = start + Duration::from_micros(n as u64);
        table.finish(client, &login(n), Some("hash".into()), at);
    }
    assert_eq!(table.known.len(), KNOWN_LOGINS);
    let end = start + KNOWN_FOR;
    assert!(!table.known.contains_key(&login(0)), "the oldest made room");
    assert!(matches!(
        table.turn(client, "a", &login(1), end, ROOM),
        Turn::Known(_)
    ));
    let after = end + Duration::from_secs(1);
    assert!(matches!(
        table.turn(client, "a", &login(1), after, ROOM),
        Turn::Check { .. }
    ));
    table.finish(client, &login(1), Some("hash".into()), after);
    assert_eq!(table.known.len(), 1, "expired logins are dropped together");
}

#[test]
fn a_login_is_told_apart_by_every_part_of_it() {
    let checks = LoginChecks::default();
    let fake = Fake::new(Duration::ZERO);
    let one = ip("2001:db8:1:2::1");
    let logins = [
        checks.login(one, &fake, "ann", "b", true),
        checks.login(one, &fake, "ann", "b", false),
        checks.login(one, &fake, "an", "nb", true),
        checks.login(one, &fake, "ann\", \"b", "", true),
        checks.login(ip("2001:db8:1:3::1"), &fake, "ann", "b", true),
        LoginChecks::default().login(one, &fake, "ann", "b", true),
    ];
    for (n, login) in logins.iter().enumerate() {
        assert!(!logins[..n].contains(login), "{n}");
    }
    // Any address of a /64 is the same client.
    let same = ip("2001:db8:1:2::ffff");
    assert_eq!(checks.login(same, &fake, "ann", "b", true), logins[0]);
}
