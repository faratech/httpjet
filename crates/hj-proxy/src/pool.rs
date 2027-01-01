//! Per-upstream keep-alive connection pooling.
//!
//! Each [`Upstream`] owns an idle pool of established HTTP/1.1 client
//! connections to a single authority. Connections are checked out for one
//! request, then returned to the pool if they are still reusable and have not
//! exceeded `pc_keep_alive_timeout`. The pool is bounded by `max_conns`.
//!
//! We use `hyper::client::conn::http1` directly (rather than the higher-level
//! pooled `hyper_util` client) so we control the request/response body type
//! ([`hj_core::Body`] outbound, a boxed stream inbound) and so we can stream the
//! response straight through with no read-idle timeout — essential for SSE and
//! long-lived proxied streams.

use std::collections::{HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use hyper::client::conn::http1::SendRequest;
use parking_lot::{Mutex, RwLock};
use rustls::pki_types::ServerName;
use tokio::net::TcpStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_rustls::TlsConnector;

use crate::error::ProxyError;
use crate::target::{ProxyTarget, TargetTransport};
mod balance;
mod health;
pub use balance::{PeerSnapshot, RequestReservation};

type ClientBuilder = rustls::ConfigBuilder<rustls::ClientConfig, rustls::WantsVerifier>;

/// A client configuration on the crypto provider `hj-tls` installed at server startup.
pub fn client_config_builder() -> Result<ClientBuilder, String> {
    let provider = rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()));
    builder_for_provider(provider)
}

fn builder_for_provider(
    provider: Arc<rustls::crypto::CryptoProvider>,
) -> Result<ClientBuilder, String> {
    rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| format!("upstream TLS protocol configuration: {error}"))
}

/// Process-shared rustls client config for upstream TLS, built once on first use: the webpki
/// (Mozilla) root store, server-auth only, no client certificate.
fn client_tls_config(http2: bool) -> Result<Arc<rustls::ClientConfig>, String> {
    type SharedConfig = OnceLock<Result<Arc<rustls::ClientConfig>, String>>;
    static H1_CFG: SharedConfig = OnceLock::new();
    static H2_CFG: SharedConfig = OnceLock::new();
    let slot = if http2 { &H2_CFG } else { &H1_CFG };
    slot.get_or_init(|| {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let config = client_config_builder()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Arc::new(with_upstream_alpn(config, http2)))
    })
    .clone()
}

/// Keep TLS protocol negotiation aligned with the explicitly selected upstream
/// transport. `https://` is the HTTP/1 arm and therefore offers no ALPN; `h2s://`
/// offers only `h2` and is checked again after the handshake before any HTTP bytes
/// are sent.
fn with_upstream_alpn(mut config: rustls::ClientConfig, http2: bool) -> rustls::ClientConfig {
    config.alpn_protocols = if http2 {
        vec![b"h2".to_vec()]
    } else {
        Vec::new()
    };
    config
}

fn require_h2_alpn(authority: &str, negotiated: Option<&[u8]>) -> Result<(), ProxyError> {
    if negotiated == Some(b"h2".as_slice()) {
        Ok(())
    } else {
        Err(ProxyError::Handshake(format!(
            "TLS upstream {authority} negotiated no h2 ALPN"
        )))
    }
}

/// Resolve the explicitly configured upstream TLS trust or client identity.
/// A private trust bundle replaces the shared public roots for this target.
fn upstream_tls_config(
    ca_path: Option<&std::path::Path>,
    cert_path: Option<&std::path::Path>,
    key_path: Option<&std::path::Path>,
    http2: bool,
) -> Result<Arc<rustls::ClientConfig>, String> {
    use rustls::pki_types::pem::PemObject as _;

    if ca_path.is_none() && cert_path.is_none() && key_path.is_none() {
        return client_tls_config(http2);
    }
    if cert_path.is_some() != key_path.is_some() {
        return Err(
            "upstream client TLS authentication requires both clientCertFile and clientKeyFile"
                .into(),
        );
    }
    let roots = upstream_roots(ca_path)
        .map_err(|error| format!("invalid upstream TLS CA bundle: {error}"))?;
    let config = client_config_builder()?.with_root_certificates(roots);
    let config = if let Some((cert_path, key_path)) = cert_path.zip(key_path) {
        let load = || -> Result<_, Box<dyn std::error::Error + Send + Sync>> {
            let certs: Vec<_> =
                rustls::pki_types::CertificateDer::pem_reader_iter(std::fs::File::open(cert_path)?)
                    .collect::<Result<Vec<_>, _>>()?;
            let key =
                rustls::pki_types::PrivateKeyDer::from_pem_reader(std::fs::File::open(key_path)?)?;
            Ok(config.with_client_auth_cert(certs, key)?)
        };
        load().map_err(|error| format!("invalid upstream client TLS certificate/key: {error}"))?
    } else {
        config.with_no_client_auth()
    };
    Ok(Arc::new(with_upstream_alpn(config, http2)))
}

fn upstream_roots(
    ca_path: Option<&std::path::Path>,
) -> Result<rustls::RootCertStore, Box<dyn std::error::Error + Send + Sync>> {
    use rustls::pki_types::{CertificateDer, pem::PemObject as _};
    use std::io::Read as _;

    let mut roots = rustls::RootCertStore::empty();
    let Some(path) = ca_path else {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        return Ok(roots);
    };
    const MAX_BYTES: u64 = 1024 * 1024;
    let metadata = std::fs::metadata(path)?;
    if !metadata.is_file() || metadata.len() > MAX_BYTES {
        return Err("expected a regular PEM file of at most 1 MiB".into());
    }
    let mut pem = Vec::new();
    std::fs::File::open(path)?
        .take(MAX_BYTES + 1)
        .read_to_end(&mut pem)?;
    if pem.len() as u64 > MAX_BYTES {
        return Err("CA bundle exceeds 1 MiB".into());
    }
    for cert in CertificateDer::pem_slice_iter(&pem) {
        roots.add(cert?)?;
    }
    if roots.is_empty() {
        return Err("CA bundle has no certificates".into());
    }
    Ok(roots)
}

/// Consecutive connect failures before the circuit breaker opens.
const CB_THRESHOLD: u32 = 3;
/// How long the breaker stays open before allowing a half-open trial dial.
const CB_HALF_OPEN_AFTER_MS: u64 = 10_000;
/// How long until the next half-open trial when there was no capacity to dial for one. Other
/// peers get the requests in between.
const CB_TRIAL_RETRY_MS: u64 = 1_000;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum BreakerGate {
    Closed,
    Open,
    /// This checkout is the single admitted half-open trial; it must dial
    /// fresh (#628) so its success/failure closes or re-arms the breaker —
    /// idle reuse would consume the trial without ever reporting back.
    /// Carries the `open_until` timestamp this trial armed so a capacity-starved
    /// give-back only shortens its own window.
    HalfOpenTrial(u64),
}
/// Default upstream response-head timeout: how long to wait for the upstream to
/// return response *headers* (the streamed body is unaffected, so SSE / long
/// downloads still flow freely). Bounds a hung backend that accepts the
/// connection then never replies, which would otherwise pin the pool slot.
const DEFAULT_RESPONSE_TIMEOUT: Duration = Duration::from_secs(60);

/// The outbound request body type sent to upstreams.
///
/// This is the workspace `StreamBody` (`BoxBody<Bytes, BoxError>`), i.e. the
/// same type as an inbound request body, so the client request body is
/// forwarded verbatim with no buffering and a real `http_body::Body` impl.
pub(crate) type OutBody = hj_core::StreamBody;

/// (Tier 2) Protocol-agnostic pooled sender. hyper 1.x types the http1 and
/// http2 client senders as DISTINCT types, so the pool (and `forward`) erase
/// the arm behind this enum and delegate the three calls they need.
struct OwnedDriver(tokio::task::AbortHandle);

impl Drop for OwnedDriver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// One call owns this connection so cancellation can stop a flow-blocked upload.
pub(crate) struct DedicatedConnection {
    sender: Mutex<AnySender>,
    _driver: OwnedDriver,
}

impl DedicatedConnection {
    pub(crate) async fn send_request(
        &mut self,
        request: http::Request<OutBody>,
    ) -> Result<hyper::Response<hyper::body::Incoming>, hyper::Error> {
        self.sender.get_mut().send_request(request).await
    }
}

pub(crate) enum AnySender {
    H1(SendRequest<OutBody>),
    H2 {
        id: u64,
        sender: hyper::client::conn::http2::SendRequest<OutBody>,
    },
}

impl AnySender {
    pub(crate) fn is_h2(&self) -> bool {
        matches!(self, AnySender::H2 { .. })
    }

    pub(crate) fn h2_id(&self) -> Option<u64> {
        match self {
            AnySender::H2 { id, .. } => Some(*id),
            AnySender::H1(_) => None,
        }
    }

    pub(crate) fn is_ready(&self) -> bool {
        match self {
            AnySender::H1(s) => s.is_ready(),
            AnySender::H2 { sender, .. } => sender.is_ready(),
        }
    }

    pub(crate) async fn ready(&mut self) -> Result<(), hyper::Error> {
        match self {
            AnySender::H1(s) => s.ready().await,
            AnySender::H2 { sender, .. } => sender.ready().await,
        }
    }

    pub(crate) async fn send_request(
        &mut self,
        req: http::Request<OutBody>,
    ) -> Result<http::Response<hyper::body::Incoming>, hyper::Error> {
        match self {
            AnySender::H1(s) => s.send_request(req).await,
            AnySender::H2 { sender, .. } => sender.send_request(req).await,
        }
    }
}

trait DialHandshake {
    type Output;
    fn finish<IO>(
        self,
        upstream: &Upstream,
        io: IO,
    ) -> impl std::future::Future<Output = Result<Self::Output, ProxyError>> + Send
    where
        IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static;
}

struct ProxyHandshake(Option<tokio::sync::oneshot::Sender<OwnedDriver>>);

impl DialHandshake for ProxyHandshake {
    type Output = AnySender;
    async fn finish<IO>(self, upstream: &Upstream, io: IO) -> Result<Self::Output, ProxyError>
    where
        IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        upstream.http_handshake(io, self.0).await
    }
}

struct GrpcHandshake;

impl DialHandshake for GrpcHandshake {
    type Output = crate::grpc_shared::Session;
    async fn finish<IO>(self, upstream: &Upstream, io: IO) -> Result<Self::Output, ProxyError>
    where
        IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        tokio::time::timeout(
            upstream.dial_timeout(),
            crate::grpc_shared::Session::open(io),
        )
        .await
        .map_err(|_| ProxyError::ConnectTimeout)?
    }
}

struct ActiveH2 {
    id: u64,
    sender: hyper::client::conn::http2::SendRequest<OutBody>,
    last_active_ms: AtomicU64,
}

/// A pooled, ready-to-use upstream connection.
pub(crate) struct PooledConn {
    pub(crate) sender: AnySender,
    /// When this connection was last returned to the pool (for idle expiry).
    idle_since: Instant,
}

/// A single reverse-proxy upstream: an authority plus its idle connection pool.
pub struct Upstream {
    /// `host:port` (or `localhost` for UDS) used for the upstream `Host`
    /// fallback and TCP dial.
    pub authority: String,
    transport: TargetTransport,
    /// (Tier 2) Speak HTTP/2 prior knowledge to this upstream (`h2://`/`h2s://`).
    requires_h2: bool,
    /// SNI / cert-verification name for the TLS handshake (the authority host, no port). When
    /// `requires_tls` is set but this is `None` (unparseable authority), a dial fails closed
    /// rather than silently falling back to plaintext.
    tls_server_name: Option<ServerName<'static>>,
    /// Max simultaneous + idle connections retained.
    max_conns: u32,
    /// Concurrency limiter (LiteSpeed `maxConns`): at most `max_conns` requests may be in
    /// flight to this upstream at once. A permit is held for the whole request+response
    /// lifetime, so this bounds active concurrency — not just idle-pool retention.
    sem: Arc<Semaphore>,
    /// Slots for long-lived relays (WebSocket), half of `max_conns` and at least one.
    relay_sem: Arc<Semaphore>,
    /// Dials in progress to this upstream (shared by request-built `[P]` upstreams).
    /// A dial to a stalled upstream holds a global permit for up to its timeout per
    /// phase; without this one upstream could hold all of them.
    dials: Arc<Semaphore>,
    dial_waiters: Semaphore,
    /// Set for a request-built upstream: the budget all of them share.
    dynamic_dials: Option<Arc<Semaphore>>,
    /// Idle keep-alive lifetime; connections idle longer than this are dropped.
    keep_alive: Duration,
    /// Dial / handshake timeout.
    connect_timeout: Duration,
    /// Max time to wait for upstream response *headers* (not the body).
    response_timeout: Duration,
    idle: Mutex<VecDeque<PooledConn>>,
    rpc_session: std::sync::OnceLock<tokio::sync::Mutex<Option<Arc<crate::grpc_shared::Session>>>>,
    /// Consecutive connect-failure count feeding the circuit breaker. Locked while a dial's
    /// result sets `open_until`, so that the breaker follows the result that came last.
    fail_count: Mutex<u32>,
    /// The circuit breaker: 0 = closed, else the epoch-ms until which it is open. Until then
    /// selection prefers the next peer and checkout fast-fails without dialing, avoiding a
    /// connect-timeout storm against a dead upstream.
    open_until: AtomicU64,
    /// TLS client configuration is built at pool construction. Retaining an
    /// error makes every dial fail before opening a socket until config reload.
    tls_config: Option<Result<Arc<rustls::ClientConfig>, Arc<str>>>,
    /// Lock-free active HTTP/2 multiplexed sender slot: concurrent H2 checkouts
    /// clone `SendRequest` without contending on `self.idle`'s mutex.
    h2_active: arc_swap::ArcSwapOption<ActiveH2>,
    next_h2_id: AtomicU64,
    /// Single-flight guard for cold H2 upstream dials so a concurrent burst
    /// dials one multiplexed connection instead of 16 parallel connections.
    h2_dial_lock: tokio::sync::Mutex<()>,
}

impl Upstream {
    pub(crate) fn transport(&self) -> &TargetTransport {
        &self.transport
    }
    /// Create an upstream from a [`ProxyTarget`] with the given pool limits.
    pub(crate) fn new(
        target: &ProxyTarget,
        max_conns: u32,
        keep_alive: Duration,
        connect_timeout: Duration,
    ) -> Arc<Upstream> {
        Self::new_with_dials(
            target,
            max_conns,
            keep_alive,
            connect_timeout,
            Arc::new(Semaphore::new(MAX_DIALS_PER_UPSTREAM)),
            None,
        )
    }

    /// [`Upstream::new`] drawing its dials from `dials`, which request-built `[P]`
    /// upstreams share so a rule cannot spread dials over many authorities.
    fn new_with_dials(
        target: &ProxyTarget,
        max_conns: u32,
        keep_alive: Duration,
        connect_timeout: Duration,
        dials: Arc<Semaphore>,
        dynamic_dials: Option<Arc<Semaphore>>,
    ) -> Arc<Upstream> {
        let max_conns = max_conns.max(1);
        let requires_tls = target.is_tls();
        let requires_h2 = target.http2;
        let tls_config = requires_tls.then(|| {
            upstream_tls_config(
                target.upstream_ca_file.as_deref(),
                target.client_cert_file.as_deref(),
                target.client_key_file.as_deref(),
                requires_h2,
            )
            .map_err(Arc::<str>::from)
        });
        let tls_server_name = if requires_tls {
            // SNI + cert-verification name = the authority host (port/brackets removed).
            match ServerName::try_from(hj_core::host_without_port(&target.authority)) {
                Ok(name) => Some(name),
                Err(e) => {
                    tracing::warn!(
                        authority = %target.authority, error = %e,
                        "proxy: TLS upstream has an unparseable server name; dials will fail closed"
                    );
                    None
                }
            }
        } else {
            None
        };
        Arc::new(Upstream {
            authority: target.authority.clone(),
            transport: target.transport.clone(),
            requires_h2,
            tls_server_name,
            sem: Arc::new(Semaphore::new(max_conns as usize)),
            relay_sem: Arc::new(Semaphore::new((max_conns as usize / 2).max(1))),
            dials,
            dial_waiters: Semaphore::new(MAX_DIALS_PER_UPSTREAM),
            dynamic_dials,
            max_conns,
            keep_alive,
            connect_timeout: if connect_timeout.is_zero() {
                Duration::from_secs(10)
            } else {
                connect_timeout
            },
            response_timeout: DEFAULT_RESPONSE_TIMEOUT,
            idle: Mutex::new(VecDeque::new()),
            rpc_session: std::sync::OnceLock::new(),
            fail_count: Mutex::new(0),
            open_until: AtomicU64::new(0),
            tls_config,
            h2_active: arc_swap::ArcSwapOption::empty(),
            next_h2_id: AtomicU64::new(1),
            h2_dial_lock: tokio::sync::Mutex::new(()),
        })
    }

    /// Whether any request holds a `maxConns` permit. An h2 response stream keeps
    /// only its permit (not the `Upstream`) alive for the stream's lifetime.
    fn has_requests_in_flight(&self) -> bool {
        self.sem.available_permits() < self.max_conns as usize
    }

    /// Upper bound on how long a request PARKS waiting for a `maxConns` slot.
    /// `connect_timeout` doubles as this wait for extProcessor targets, and prod
    /// configures `initTimeout=600s` there — parking every new request ~10 minutes
    /// while holding bridge admission slots (audit) is worse than shedding. Cap the
    /// QUEUE wait at 10 s. A dial (connect, TLS, h2 SETTINGS) is capped the same way: it
    /// holds one of the process-wide dial permits throughout, so a backend that stops
    /// answering SYNs would otherwise take every permit for the whole `connect_timeout`
    /// and fail new connections to every other upstream (OLS gives a connect ~2 s).
    const MAX_QUEUE_WAIT: Duration = Duration::from_secs(10);

    /// The bound on each phase of a dial (see [`Self::MAX_QUEUE_WAIT`]).
    pub(crate) fn dial_timeout(&self) -> Duration {
        self.connect_timeout.min(Self::MAX_QUEUE_WAIT)
    }

    /// Acquire a concurrency permit (LiteSpeed `maxConns`): at most `max_conns` requests may
    /// be in flight to this upstream concurrently. Waits up to [`Self::MAX_QUEUE_WAIT`] for a
    /// free slot; `None` means the upstream is saturated and the caller should return `503`. The
    /// returned permit is held for the whole request+response lifetime (see [`crate::Proxy::forward`]).
    pub(crate) async fn acquire(&self) -> Option<OwnedSemaphorePermit> {
        let wait = self.connect_timeout.min(Self::MAX_QUEUE_WAIT);
        match tokio::time::timeout(wait, self.sem.clone().acquire_owned()).await {
            Ok(Ok(permit)) => Some(permit),
            _ => None,
        }
    }

    /// [`Self::acquire`] for a relay that keeps its permit as long as the client likes
    /// (a WebSocket): the `maxConns` permit plus one of the relay slots, of which there
    /// are half as many. Relays are counted on their own, so idle sockets opened by one
    /// client cannot take every slot from ordinary requests, and ordinary load cannot
    /// refuse every upgrade. A full relay budget answers at once: `None` = `503`.
    pub(crate) async fn acquire_relay(
        &self,
    ) -> Option<(OwnedSemaphorePermit, OwnedSemaphorePermit)> {
        let relay = self.relay_sem.clone().try_acquire_owned().ok()?;
        Some((self.acquire().await?, relay))
    }

    /// The configured response-head timeout (see [`Proxy::forward`]).
    pub(crate) fn response_timeout(&self) -> Duration {
        self.response_timeout
    }

    /// Leave to dial for a request that cannot use an idle connection. What comes of it goes to
    /// [`Self::account_dial`].
    fn admit_dial(&self) -> Result<BreakerGate, ProxyError> {
        match self.breaker_gate() {
            BreakerGate::Open => Err(ProxyError::CircuitOpen),
            gate => Ok(gate),
        }
    }

    /// The state of the circuit breaker (recent connect failures).
    /// Side effect: once the open window has elapsed it admits ONE half-open trial
    /// dial and re-arms the window, so concurrent checkouts stay fast-failed until
    /// that trial resolves.
    fn breaker_gate(&self) -> BreakerGate {
        let until = self.open_until.load(Ordering::Acquire);
        if until == 0 {
            return BreakerGate::Closed;
        }
        let now = now_epoch_ms();
        if now < until {
            return BreakerGate::Open;
        }
        // Half-open: admit EXACTLY ONE trial dial per window. The winner RE-ARMS the window, so
        // selection and every other checkout see "open" again until the trial reports back.
        // Closing it instead let an entire burst dial a still-dead upstream at once. Re-arming
        // (vs a separate in-flight flag) self-heals: a trial that never reports back simply
        // lets the window elapse again and admit one more probe, never a stuck-open breaker.
        let armed = now + CB_HALF_OPEN_AFTER_MS;
        match self
            .open_until
            .compare_exchange(until, armed, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => BreakerGate::HalfOpenTrial(armed),
            Err(0) => BreakerGate::Closed,
            Err(_) => BreakerGate::Open,
        }
    }

    /// Whether selection may send a new request here: the breaker is closed, or its window has
    /// elapsed and the request can be the half-open trial.
    fn selectable(&self, now_ms: u64) -> bool {
        self.open_until.load(Ordering::Relaxed) <= now_ms
    }

    /// Record a successful dial: reset the failure count and close the breaker.
    pub(crate) fn note_dial_success(&self) {
        let mut failures = self.fail_count.lock();
        *failures = 0;
        self.open_until.store(0, Ordering::Release);
    }

    /// Record a failed dial: open the breaker for one window once the threshold is reached,
    /// so new requests fail over to the next peer instead of fast-failing here.
    pub(crate) fn note_dial_failure(&self) {
        let mut failures = self.fail_count.lock();
        *failures = failures.saturating_add(1);
        if *failures >= CB_THRESHOLD {
            self.open_until
                .store(now_epoch_ms() + CB_HALF_OPEN_AFTER_MS, Ordering::Release);
        }
    }

    /// Number of connections currently idle in the pool (for tests/metrics).
    pub fn idle_count(&self) -> usize {
        let h2 = usize::from(self.h2_active.load().as_ref().is_some_and(|h| {
            let age_ms = now_epoch_ms().saturating_sub(h.last_active_ms.load(Ordering::Relaxed));
            age_ms <= self.keep_alive.as_millis() as u64 && h.sender.is_ready()
        }));
        self.idle.lock().len() + h2
    }

    /// Evict a poisoned/timed-out HTTP/2 session by ID so subsequent requests
    /// do not keep cloning a wedged or blackholed connection.
    pub(crate) fn evict_h2(&self, failed_id: u64) {
        self.h2_active.rcu(|cur| match cur.as_ref() {
            Some(active) if active.id == failed_id => None,
            other => other.cloned(),
        });
    }

    /// Check out a usable connection, reusing a live idle one if available, else
    /// dialing a new connection and driving it on a background task. Returns
    /// `(sender, reused)` so callers only retry stale-connection races on pooled senders.
    pub(crate) async fn checkout(&self) -> Result<(AnySender, bool), ProxyError> {
        // Breaker open: fast-fail (502) instead of dialing a known-dead upstream
        // and eating a full connect timeout. Checked before idle reuse, since idle
        // entries to a dead upstream are stale anyway. The half-open trial must
        // dial fresh (#628): reusing an idle sender would consume the one trial
        // without note_dial_success, leaving the breaker armed forever.
        match self.breaker_gate() {
            BreakerGate::Open => return Err(ProxyError::CircuitOpen),
            gate @ BreakerGate::HalfOpenTrial(_) => {
                let sender = self.dial_tracked(gate, ProxyHandshake(None)).await?;
                if let AnySender::H2 { id, ref sender } = sender {
                    self.h2_active.store(Some(Arc::new(ActiveH2 {
                        id,
                        sender: sender.clone(),
                        last_active_ms: AtomicU64::new(now_epoch_ms()),
                    })));
                }
                return Ok((sender, false));
            }
            BreakerGate::Closed => {}
        }
        if let Some(sender) = self.take_idle() {
            return Ok((sender, true));
        }
        let _h2_guard = if self.requires_h2 {
            // A single cold HTTP/2 connection can serve the other waiters.
            let guard = tokio::time::timeout(self.dial_timeout(), self.h2_dial_lock.lock())
                .await
                .map_err(|_| ProxyError::ConnectTimeout)?;
            if let Some(sender) = self.take_idle() {
                return Ok((sender, true));
            }
            Some(guard)
        } else {
            None
        };
        // A slow origin must not reserve process-wide capacity while its own
        // share is full. One additional wave of ordinary checkouts may wait for as
        // long as a dial may take. A burst past that gets the grace in which a healthy
        // origin turns several rounds of dials over.
        let mut waited = false;
        let local = match self.dials.try_acquire() {
            Ok(permit) => permit,
            Err(_) => {
                let waiting = self.dial_waiters.try_acquire();
                let budget = if self.dynamic_dials.is_some() {
                    self.dial_timeout().min(DIAL_GRACE)
                } else if waiting.is_err() {
                    self.dial_timeout().min(DIAL_OVERFLOW_GRACE)
                } else {
                    self.dial_timeout()
                };
                waited = true;
                match tokio::time::timeout(budget, self.dials.acquire()).await {
                    Ok(permit) => permit.map_err(|_| ProxyError::DialBusy)?,
                    Err(_) => {
                        return self
                            .take_idle()
                            .map(|s| (s, true))
                            .ok_or(ProxyError::DialBusy);
                    }
                }
            }
        };
        let _permit = match dial_budget().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                waited = true;
                wait_for_dial(&DIAL_WAITERS, self.dial_timeout()).await?
            }
        };
        let mut gate = BreakerGate::Closed;
        if waited {
            gate = self.admit_dial()?;
            if gate == BreakerGate::Closed
                && let Some(sender) = self.take_idle()
            {
                return Ok((sender, true));
            }
        }
        let result = self.dial_reserved(ProxyHandshake(None), local).await;
        let sender = self.account_dial(gate, result)?;
        if let AnySender::H2 { id, ref sender } = sender {
            self.h2_active.store(Some(Arc::new(ActiveH2 {
                id,
                sender: sender.clone(),
                last_active_ms: AtomicU64::new(now_epoch_ms()),
            })));
        }
        Ok((sender, false))
    }

    fn take_idle(&self) -> Option<AnySender> {
        // Lock-free HTTP/2 multiplexed fast path: clone a ready H2 sender
        // without contending on `self.idle`'s mutex.
        if let Some(h2) = self.h2_active.load().as_ref() {
            let age_ms = now_epoch_ms().saturating_sub(h2.last_active_ms.load(Ordering::Relaxed));
            if age_ms <= self.keep_alive.as_millis() as u64 && h2.sender.is_ready() {
                return Some(AnySender::H2 {
                    id: h2.id,
                    sender: h2.sender.clone(),
                });
            }
            self.evict_h2(h2.id);
        }
        if self.requires_h2 {
            return None;
        }
        // Try to reuse a non-expired, still-open idle connection.
        loop {
            let candidate = {
                let mut idle = self.idle.lock();
                // Releases append under this same lock, so expiry is ordered even
                // when responses finish concurrently. Only the expired prefix needs work.
                let now = Instant::now();
                while idle
                    .front()
                    .is_some_and(|c| now.duration_since(c.idle_since) > self.keep_alive)
                {
                    idle.pop_front();
                }
                idle.pop_back()
            };
            match candidate {
                Some(c) => {
                    if c.sender.is_ready() {
                        return Some(c.sender);
                    }
                    // Closed/half-broken: drop and try the next idle entry.
                    continue;
                }
                None => return None,
            }
        }
    }

    /// Check out a connection for the one-shot retry in [`crate::Proxy::forward`]: ALWAYS a
    /// fresh dial, never a pooled entry.
    ///
    /// The retry exists because a pooled connection lost the idle-close race in
    /// [`Self::checkout`]'s `is_ready()` gate, and a backend that closed one idle connection
    /// has usually closed the whole batch (a worker recycle — uvicorn defaults to a 5 s
    /// keep-alive against our `pcKeepAliveTimeout` of 600 s). Taking another pooled entry
    /// would lose the same race with no third attempt left. Bounded like [`Self::acquire`]'s
    /// queue wait, because prod sets `initTimeout=600` on ext processors and a retry must not
    /// park for ten minutes.
    pub(crate) async fn checkout_fresh(&self) -> Result<AnySender, ProxyError> {
        let budget = self.dial_timeout();
        match tokio::time::timeout(budget, self.dial_fresh()).await {
            Ok(r) => r,
            Err(_) => {
                // This budget is shorter than `dial`'s own `connect_timeout`, so it is the arm
                // that fires against a black-holed upstream. Cancelling `dial_fresh` skips
                // its bookkeeping, so record the failure here or the breaker never trips.
                self.note_dial_failure();
                Err(ProxyError::ConnectTimeout)
            }
        }
    }

    /// Dial without a look at the pool. WebSocket upgrades use the same transport, TLS
    /// verification, deadlines, and breaker accounting as ordinary requests.
    pub(crate) async fn dial_fresh(&self) -> Result<AnySender, ProxyError> {
        self.dial_tracked(self.admit_dial()?, ProxyHandshake(None))
            .await
    }

    /// Dial, feeding the breaker so a run of connect failures opens it (and a success
    /// closes it).
    async fn dial_tracked<H: DialHandshake>(
        &self,
        gate: BreakerGate,
        handshake: H,
    ) -> Result<H::Output, ProxyError> {
        let result = match dial_permit() {
            Ok(_permit) => self.dial_transport(handshake).await,
            Err(error) => Err(error),
        };
        self.account_dial(gate, result)
    }

    /// Tell the breaker how the dial went that `gate` admitted.
    fn account_dial<T>(
        &self,
        gate: BreakerGate,
        result: Result<T, ProxyError>,
    ) -> Result<T, ProxyError> {
        match &result {
            Ok(_) => self.note_dial_success(),
            Err(ProxyError::DialBusy | ProxyError::DialBudget) => {
                if let BreakerGate::HalfOpenTrial(armed) = gate {
                    let retry_at = now_epoch_ms() + CB_TRIAL_RETRY_MS;
                    if retry_at < armed {
                        let _ = self.open_until.compare_exchange(
                            armed,
                            retry_at,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        );
                    }
                }
            }
            Err(_) => self.note_dial_failure(),
        }
        result
    }

    pub(crate) async fn checkout_dedicated(&self) -> Result<DedicatedConnection, ProxyError> {
        if !self.requires_h2 {
            return Err(ProxyError::Other(
                "dedicated RPC connection requires HTTP/2".into(),
            ));
        }
        let (owner, driver) = tokio::sync::oneshot::channel();
        let handshake = ProxyHandshake(Some(owner));
        let sender = self.dial_tracked(self.admit_dial()?, handshake).await?;
        let driver = driver
            .await
            .map_err(|_| ProxyError::Other("RPC connection driver ownership is missing".into()))?;
        Ok(DedicatedConnection {
            sender: Mutex::new(sender),
            _driver: driver,
        })
    }

    pub(crate) async fn shared_rpc_session(
        &self,
        stale: Option<&Arc<crate::grpc_shared::Session>>,
    ) -> Result<Arc<crate::grpc_shared::Session>, ProxyError> {
        let slot = self.rpc_session.get_or_init(Default::default);
        let mut slot = tokio::time::timeout(self.dial_timeout(), slot.lock())
            .await
            .map_err(|_| ProxyError::ConnectTimeout)?;
        if let Some(current) = slot.as_ref() {
            if stale.is_none_or(|failed| !Arc::ptr_eq(failed, current))
                && current.is_usable(self.dial_timeout()).await
            {
                return Ok(current.clone());
            }
            // Calls that still run on it keep it until they end.
            slot.take();
        }
        let session = self.dial_tracked(self.admit_dial()?, GrpcHandshake).await?;
        let session = Arc::new(session);
        *slot = Some(session.clone());
        Ok(session)
    }

    async fn dial_transport<H: DialHandshake>(
        &self,
        handshake: H,
    ) -> Result<H::Output, ProxyError> {
        let local = match self.dials.try_acquire() {
            Ok(permit) => permit,
            Err(_) => tokio::time::timeout(DIAL_GRACE, self.dials.acquire())
                .await
                .map_err(|_| ProxyError::DialBusy)?
                .map_err(|_| ProxyError::DialBusy)?,
        };
        self.dial_reserved(handshake, local).await
    }

    async fn dial_reserved<H: DialHandshake>(
        &self,
        handshake: H,
        _local: tokio::sync::SemaphorePermit<'_>,
    ) -> Result<H::Output, ProxyError> {
        let _dynamic = match &self.dynamic_dials {
            Some(all) => Some(all.try_acquire().map_err(|_| ProxyError::DialBusy)?),
            None => None,
        };
        match &self.transport {
            TargetTransport::Tcp(hostport) => {
                // Resolve configured TLS credentials before opening a socket. A
                // bad or incomplete identity is deterministic configuration,
                // not a transient backend failure and never falls back to
                // anonymous TLS.
                let tls_cfg = match self.tls_config.as_ref() {
                    Some(Ok(config)) => Some(config.clone()),
                    Some(Err(error)) => return Err(ProxyError::Other(error.to_string())),
                    None => None,
                };
                let connect = TcpStream::connect(hostport.clone());
                let stream = tokio::time::timeout(self.dial_timeout(), connect)
                    .await
                    .map_err(|_| ProxyError::ConnectTimeout)?
                    .map_err(ProxyError::Connect)?;
                let _ = stream.set_nodelay(true);
                crate::set_tcp_keepalive(&stream);
                if let Some(tls_cfg) = tls_cfg {
                    // Complete the TLS handshake before HTTP. Fail closed if the server name
                    // never parsed (so an `https` target is never spoken to in cleartext).
                    let server_name = self.tls_server_name.clone().ok_or_else(|| {
                        ProxyError::Other(format!(
                            "TLS upstream {} has no valid server name",
                            self.authority
                        ))
                    })?;
                    let connector = TlsConnector::from(tls_cfg);
                    let tls = tokio::time::timeout(
                        self.dial_timeout(),
                        connector.connect(server_name, stream),
                    )
                    .await
                    .map_err(|_| ProxyError::ConnectTimeout)?
                    .map_err(ProxyError::Connect)?;
                    if self.requires_h2 {
                        // h2s: the upstream MUST have negotiated h2 via ALPN —
                        // falling back to h1 over the same port would silently
                        // speak the wrong protocol.
                        require_h2_alpn(&self.authority, tls.get_ref().1.alpn_protocol())?;
                    }
                    handshake.finish(self, tls).await
                } else {
                    handshake.finish(self, stream).await
                }
            }
            #[cfg(unix)]
            TargetTransport::Uds(path) => {
                let connect = tokio::net::UnixStream::connect(path.clone());
                let stream = tokio::time::timeout(self.dial_timeout(), connect)
                    .await
                    .map_err(|_| ProxyError::ConnectTimeout)?
                    .map_err(ProxyError::Connect)?;
                handshake.finish(self, stream).await
            }
            #[cfg(not(unix))]
            TargetTransport::Uds(_) => Err(ProxyError::Other(
                "unix sockets unsupported on this platform".into(),
            )),
        }
    }

    /// Complete the HTTP/1.1 client handshake over an already-connected (optionally
    /// TLS-wrapped) stream and spawn its background connection driver, returning the sender.
    async fn h1_handshake<IO>(&self, io: IO) -> Result<AnySender, ProxyError>
    where
        IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let io = hyper_util::rt::TokioIo::new(io);
        let (sender, conn) = hyper::client::conn::http1::handshake(io)
            .await
            .map_err(|e| ProxyError::Handshake(e.to_string()))?;
        tokio::spawn(async move {
            if let Err(e) = conn.with_upgrades().await {
                tracing::debug!(error = %e, "upstream connection closed");
            }
        });
        Ok(AnySender::H1(sender))
    }

    /// Complete the HTTP client handshake appropriate for this upstream —
    /// HTTP/1.1, or HTTP/2 prior knowledge for `h2`/`h2s` targets — over an
    /// already-connected (optionally TLS-wrapped) stream. Both return the same
    /// hyper `SendRequest`, so checkout/release/forward are protocol-agnostic.
    async fn http_handshake<IO>(
        &self,
        io: IO,
        owner: Option<tokio::sync::oneshot::Sender<OwnedDriver>>,
    ) -> Result<AnySender, ProxyError>
    where
        IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        if self.requires_h2 {
            self.h2_handshake_owned(io, owner).await
        } else {
            self.h1_handshake(io).await
        }
    }

    /// HTTP/2 prior-knowledge client handshake. The connection driver is spawned
    /// WITHOUT upgrade relay (h2 has none); one multiplexed connection carries
    /// every concurrent stream, so an `!is_ready()` sender is not unhealthy —
    /// `release` simply lets it drop and the next checkout dials a fresh one.
    #[cfg(test)]
    async fn h2_handshake<IO>(&self, io: IO) -> Result<AnySender, ProxyError>
    where
        IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        self.h2_handshake_owned(io, None).await
    }

    async fn h2_handshake_owned<IO>(
        &self,
        io: IO,
        owner: Option<tokio::sync::oneshot::Sender<OwnedDriver>>,
    ) -> Result<AnySender, ProxyError>
    where
        IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        // (#579) Bound the SETTINGS exchange like the health-check probe
        // does: a silent upstream must not pin the global dial permit (held
        // by dial_tracked across this call) or the upstream maxConns permit
        // forever. Capped at MAX_QUEUE_WAIT for the same reason as
        // checkout_fresh — prod connect_timeout can be 600 s.
        let budget = self.dial_timeout();
        tokio::time::timeout(budget, self.h2_handshake_inner(io, owner))
            .await
            .map_err(|_| ProxyError::ConnectTimeout)?
    }

    async fn h2_handshake_inner<IO>(
        &self,
        io: IO,
        owner: Option<tokio::sync::oneshot::Sender<OwnedDriver>>,
    ) -> Result<AnySender, ProxyError>
    where
        IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let io = hyper_util::rt::TokioIo::new(io);
        // Every request to an h2 upstream shares one connection (`take_idle`), and a
        // response's credit is returned only as its client reads. With hyper's 5 MiB
        // connection window three clients that stop reading 2 MiB responses stalled
        // the upstream for everyone; 16 stream windows' worth (32 MiB of buffering at
        // most) makes that 16.
        let (sender, conn): (hyper::client::conn::http2::SendRequest<OutBody>, _) =
            hyper::client::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
                .initial_stream_window_size(H2_UPSTREAM_STREAM_WINDOW)
                .initial_connection_window_size(H2_UPSTREAM_STREAM_WINDOW * 16)
                .handshake(io)
                .await
                .map_err(|e| ProxyError::Handshake(e.to_string()))?;
        let task = tokio::spawn(async move {
            if let Err(e) = conn.await {
                tracing::debug!(error = %e, "upstream h2 connection closed");
            }
        });
        if let Some(owner) = owner {
            // A cancelled handshake drops the receiver and its guard, aborting this task.
            let _ = owner.send(OwnedDriver(task.abort_handle()));
        }
        // Unlike h1, an h2 sender rejects send_request until the preface +
        // SETTINGS exchange completes — await it under the dial, not per request
        // (a send on a not-yet-ready h2 sender fails with hyper's Canceled).
        let mut sender = sender;
        sender
            .ready()
            .await
            .map_err(|e| ProxyError::Handshake(e.to_string()))?;
        let id = self.next_h2_id.fetch_add(1, Ordering::Relaxed);
        Ok(AnySender::H2 { id, sender })
    }

    /// Return a connection to the idle pool after a completed request, if it is
    /// still healthy and the pool has room.
    pub(crate) fn release(&self, sender: AnySender) {
        if !sender.is_ready() {
            return;
        }
        if let AnySender::H2 { id, sender } = sender {
            let now_ms = now_epoch_ms();
            if let Some(cur) = self.h2_active.load().as_ref()
                && cur.id == id
            {
                cur.last_active_ms.store(now_ms, Ordering::Relaxed);
                return;
            }
            if self.h2_active.load().is_none() {
                self.h2_active.store(Some(Arc::new(ActiveH2 {
                    id,
                    sender,
                    last_active_ms: AtomicU64::new(now_ms),
                })));
            }
            return;
        }
        let now = Instant::now();
        let mut idle = self.idle.lock();
        if idle.len() >= self.max_conns as usize {
            return; // pool full: let this connection drop & close
        }
        idle.push_back(PooledConn {
            sender,
            idle_since: now,
        });
    }
}

/// A registry of upstreams keyed by `PoolKey`. Lets the proxy
/// reuse pools across requests for both configured ext-processors and ad-hoc
/// rewrite targets.
#[derive(Default)]
pub struct UpstreamPool {
    dynamic: Arc<Mutex<DynamicRegistry>>,
    identity_epoch: u64,
    health_tasks: Mutex<Vec<tokio::task::AbortHandle>>,
    published_groups: Arc<Mutex<Option<Vec<Arc<balance::Group>>>>>,
    groups: Mutex<hashbrown::HashMap<balance::GroupKey, Arc<balance::Group>>>,
    /// The pools of named peers. The warm path takes one read lock and allocates nothing.
    pools: RwLock<hashbrown::HashMap<PoolKey, Arc<Upstream>>>,
    /// (Tier 1.2) Requests served by a failover peer because the primary was marked.
    failovers: Arc<AtomicU64>,
}

const MAX_DYNAMIC_POOLS: usize = 256;
const DYNAMIC_POOL_TTL: Duration = Duration::from_secs(60);
const DYNAMIC_PRUNE_INTERVAL: Duration = Duration::from_secs(1);
static NEXT_IDENTITY_EPOCH: AtomicU64 = AtomicU64::new(1);
/// hyper's default h2 client stream window, kept explicit beside the connection window.
const H2_UPSTREAM_STREAM_WINDOW: u32 = 2 * 1024 * 1024;
const MAX_DIALS: usize = 64;
/// Concurrent dials one configured upstream may hold out of [`MAX_DIALS`].
const MAX_DIALS_PER_UPSTREAM: usize = MAX_DIALS / 4;
/// Concurrent dials all request-built `[P]` upstreams together may hold.
static DYNAMIC_DIALS: std::sync::LazyLock<Arc<Semaphore>> =
    std::sync::LazyLock::new(|| Arc::new(Semaphore::new(MAX_DIALS / 2)));
/// Request-built pools one vhost may keep out of [`MAX_DYNAMIC_POOLS`].
const MAX_DYNAMIC_POOLS_PER_SCOPE: usize = MAX_DYNAMIC_POOLS / 4;
static GLOBAL_DIALS: std::sync::LazyLock<Arc<Semaphore>> =
    std::sync::LazyLock::new(|| Arc::new(Semaphore::new(MAX_DIALS)));
// Only ordinary HTTP pool misses can wait, at most one extra batch.
// Retries, half-open probes, upgrades and RPCs retain immediate admission.
static DIAL_WAITERS: Semaphore = Semaphore::const_new(MAX_DIALS);
const DIAL_GRACE: Duration = Duration::from_millis(2);
/// The wait of a configured upstream's checkouts past its waiting wave: room for a few
/// rounds of TLS dials to another host, while an origin that hangs parks them only briefly.
const DIAL_OVERFLOW_GRACE: Duration = Duration::from_millis(250);
/// Concurrent dials one vhost's request-built `[P]` upstreams may hold.
const DYNAMIC_DIALS_PER_SCOPE: usize = MAX_DIALS_PER_UPSTREAM / 2;
static SCOPED_DYNAMIC_DIALS: std::sync::LazyLock<
    Mutex<hashbrown::HashMap<String, Arc<Semaphore>>>,
> = std::sync::LazyLock::new(|| Mutex::new(hashbrown::HashMap::new()));

/// The dial share of the vhost (`scope`) a request-built upstream serves. Without a
/// scope such upstreams share one.
fn dynamic_dial_share(scope: Option<&str>) -> Arc<Semaphore> {
    let scope = scope.unwrap_or("");
    let mut shares = SCOPED_DYNAMIC_DIALS.lock();
    if let Some(share) = shares.get(scope) {
        return share.clone();
    }
    if shares.len() >= 4096 {
        shares.retain(|_, share| Arc::strong_count(share) > 1);
    }
    let share = Arc::new(Semaphore::new(DYNAMIC_DIALS_PER_SCOPE));
    shares.insert(scope.to_owned(), share.clone());
    share
}
#[cfg(test)]
tokio::task_local! {
    pub(crate) static TEST_DIAL_BUDGET: Arc<Semaphore>;
}
fn dial_budget() -> Arc<Semaphore> {
    let budget = GLOBAL_DIALS.clone();
    #[cfg(test)]
    let budget = TEST_DIAL_BUDGET.try_with(Arc::clone).unwrap_or(budget);
    budget
}

pub(crate) fn dial_permit() -> Result<OwnedSemaphorePermit, ProxyError> {
    dial_budget()
        .try_acquire_owned()
        .map_err(|_| ProxyError::DialBudget)
}

async fn wait_for_dial(
    waiters: &Semaphore,
    budget: Duration,
) -> Result<OwnedSemaphorePermit, ProxyError> {
    let _waiting = waiters.try_acquire().map_err(|_| ProxyError::DialBudget)?;
    tokio::time::timeout(budget.min(DIAL_GRACE), dial_budget().acquire_owned())
        .await
        .map_err(|_| ProxyError::DialBudget)?
        .map_err(|_| ProxyError::DialBudget)
}

struct DynamicPool {
    upstream: Arc<Upstream>,
    last_used: Instant,
}

#[derive(Default)]
struct DynamicRegistry {
    pools: hashbrown::HashMap<PoolKey, DynamicPool>,
    last_prune: Option<Instant>,
}

impl DynamicRegistry {
    fn prune(&mut self, now: Instant) {
        if self
            .last_prune
            .is_none_or(|at| now.duration_since(at) >= DYNAMIC_PRUNE_INTERVAL)
        {
            self.pools.retain(|_, pool| {
                now.duration_since(pool.last_used) < DYNAMIC_POOL_TTL || pool.upstream_in_use()
            });
            self.last_prune = Some(now);
        }
    }
}

impl DynamicPool {
    // Busy pools cannot be evicted: recreating their semaphore would bypass the
    // per-upstream limit.
    fn upstream_in_use(&self) -> bool {
        Arc::strong_count(&self.upstream) > 1 || self.upstream.has_requests_in_flight()
    }
}

fn now_epoch_ms() -> u64 {
    static EPOCH: std::sync::LazyLock<Instant> = std::sync::LazyLock::new(Instant::now);
    // Offset by +1 ms so `0` always means a closed breaker in `Upstream::open_until`.
    (EPOCH.elapsed().as_millis() as u64).saturating_add(1)
}

/// What makes requests share one [`Upstream`]: the peer, its credentials and its limits.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PoolKey {
    identity_epoch: u64,
    scope: Option<String>,
    name: Option<String>,
    /// In lower case.
    scheme: String,
    authority: String,
    transport: TargetTransport,
    client_cert_file: Option<std::path::PathBuf>,
    client_key_file: Option<std::path::PathBuf>,
    upstream_ca_file: Option<std::path::PathBuf>,
    max_conns: u32,
    keep_alive: Duration,
    connect_timeout: Duration,
}

impl PoolKey {
    fn borrowed(&self) -> PoolKeyRef<'_> {
        PoolKeyRef {
            identity_epoch: self.identity_epoch,
            scope: self.scope.as_deref(),
            name: self.name.as_deref(),
            scheme: &self.scheme,
            authority: &self.authority,
            transport: &self.transport,
            client_cert_file: self.client_cert_file.as_deref(),
            client_key_file: self.client_key_file.as_deref(),
            upstream_ca_file: self.upstream_ca_file.as_deref(),
            max_conns: self.max_conns,
            keep_alive: self.keep_alive,
            connect_timeout: self.connect_timeout,
        }
    }

    fn has_configured_tls_files(&self) -> bool {
        self.client_cert_file.is_some()
            || self.client_key_file.is_some()
            || self.upstream_ca_file.is_some()
    }
}

impl std::hash::Hash for PoolKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.borrowed().hash(state);
    }
}

/// A [`PoolKey`] borrowed from a target: a lookup copies no strings or paths.
#[derive(Clone, Copy)]
struct PoolKeyRef<'a> {
    identity_epoch: u64,
    scope: Option<&'a str>,
    name: Option<&'a str>,
    scheme: &'a str,
    authority: &'a str,
    transport: &'a TargetTransport,
    client_cert_file: Option<&'a std::path::Path>,
    client_key_file: Option<&'a std::path::Path>,
    upstream_ca_file: Option<&'a std::path::Path>,
    max_conns: u32,
    keep_alive: Duration,
    connect_timeout: Duration,
}

impl std::hash::Hash for PoolKeyRef<'_> {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.identity_epoch.hash(state);
        self.scope.hash(state);
        self.name.hash(state);
        for b in self.scheme.bytes() {
            b.to_ascii_lowercase().hash(state);
        }
        self.authority.hash(state);
        self.transport.hash(state);
        self.client_cert_file.hash(state);
        self.client_key_file.hash(state);
        self.upstream_ca_file.hash(state);
        self.max_conns.hash(state);
        self.keep_alive.hash(state);
        self.connect_timeout.hash(state);
    }
}

impl hashbrown::Equivalent<PoolKey> for PoolKeyRef<'_> {
    fn equivalent(&self, key: &PoolKey) -> bool {
        key.identity_epoch == self.identity_epoch
            && key.scope.as_deref() == self.scope
            && key.name.as_deref() == self.name
            && key.scheme.eq_ignore_ascii_case(self.scheme)
            && key.authority == self.authority
            && &key.transport == self.transport
            && key.client_cert_file.as_deref() == self.client_cert_file
            && key.client_key_file.as_deref() == self.client_key_file
            && key.upstream_ca_file.as_deref() == self.upstream_ca_file
            && key.max_conns == self.max_conns
            && key.keep_alive == self.keep_alive
            && key.connect_timeout == self.connect_timeout
    }
}

impl<'a> PoolKeyRef<'a> {
    /// `identity_epoch` counts only for a target with TLS files: they can change in place, so
    /// each generation reads them again.
    fn new(
        target: &'a ProxyTarget,
        identity_epoch: u64,
        max_conns: u32,
        keep_alive: Duration,
        connect_timeout: Duration,
    ) -> Self {
        let has_tls_files = target.client_cert_file.is_some()
            || target.client_key_file.is_some()
            || target.upstream_ca_file.is_some();
        PoolKeyRef {
            identity_epoch: if has_tls_files { identity_epoch } else { 0 },
            scope: target.scope.as_deref(),
            name: target.name.as_deref(),
            scheme: &target.scheme,
            authority: &target.authority,
            transport: &target.transport,
            client_cert_file: target.client_cert_file.as_deref(),
            client_key_file: target.client_key_file.as_deref(),
            upstream_ca_file: target.upstream_ca_file.as_deref(),
            max_conns: max_conns.max(1),
            keep_alive,
            connect_timeout: if connect_timeout.is_zero() {
                Duration::from_secs(10)
            } else {
                connect_timeout
            },
        }
    }

    /// The key of every peer of `target`, in the order of [`ProxyTarget::peers`] but without
    /// its copies.
    fn peers(
        target: &'a ProxyTarget,
        identity_epoch: u64,
        max_conns: u32,
        keep_alive: Duration,
        connect_timeout: Duration,
    ) -> impl Iterator<Item = PoolKeyRef<'a>> {
        let primary = Self::new(
            target,
            identity_epoch,
            max_conns,
            keep_alive,
            connect_timeout,
        );
        let failover = target.failover.iter().map(move |transport| PoolKeyRef {
            transport,
            authority: match transport {
                TargetTransport::Tcp(address) => address,
                TargetTransport::Uds(_) => "localhost",
            },
            ..primary
        });
        std::iter::once(primary).chain(failover)
    }

    fn to_key(self) -> PoolKey {
        PoolKey {
            identity_epoch: self.identity_epoch,
            scope: self.scope.map(str::to_owned),
            name: self.name.map(str::to_owned),
            scheme: self.scheme.to_ascii_lowercase(),
            authority: self.authority.to_owned(),
            transport: self.transport.clone(),
            client_cert_file: self.client_cert_file.map(Into::into),
            client_key_file: self.client_key_file.map(Into::into),
            upstream_ca_file: self.upstream_ca_file.map(Into::into),
            max_conns: self.max_conns,
            keep_alive: self.keep_alive,
            connect_timeout: self.connect_timeout,
        }
    }
}

impl UpstreamPool {
    pub fn new() -> Self {
        UpstreamPool {
            dynamic: Arc::new(Mutex::new(DynamicRegistry::default())),
            identity_epoch: NEXT_IDENTITY_EPOCH.fetch_add(1, Ordering::Relaxed),
            health_tasks: Mutex::new(Vec::new()),
            published_groups: Arc::new(Mutex::new(None)),
            groups: Mutex::new(hashbrown::HashMap::new()),
            pools: RwLock::new(hashbrown::HashMap::new()),
            failovers: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Get (or lazily create) the [`Upstream`] for `target`, applying the given
    /// limits the first time it is seen.
    ///
    /// (Tier 1.2) When the target carries failover peers, a peer whose breaker
    /// tripped recently (marked bad for one half-open window by its own dial
    /// failures) is skipped in favor of the next peer; the primary is retried once
    /// its mark expires, so recovery is automatic and needs no active probing.
    pub fn get_or_create(
        &self,
        target: &ProxyTarget,
        max_conns: u32,
        keep_alive: Duration,
        connect_timeout: Duration,
    ) -> Result<Arc<Upstream>, hj_core::HandlerError> {
        if target.name.is_none() {
            return self.dynamic_pool(target, max_conns, keep_alive, connect_timeout);
        }
        let keys = || PoolKeyRef::peers(target, 0, max_conns, keep_alive, connect_timeout);
        // With no other peer to prefer, an open breaker does not change the choice.
        let usable =
            |upstream: &Upstream| target.failover.is_empty() || upstream.selectable(now_epoch_ms());
        let chosen = |index: usize, upstream: &Arc<Upstream>| {
            if index > 0 {
                self.failovers.fetch_add(1, Ordering::Relaxed);
            }
            Ok(Arc::clone(upstream))
        };
        {
            let pools = self.pools.read();
            for (index, key) in keys().enumerate() {
                match pools.get(&key) {
                    Some(upstream) if usable(upstream) => return chosen(index, upstream),
                    Some(_) => {}
                    // The first request for this peer: create its pool below.
                    None => break,
                }
            }
        }
        // Cold path: a peer without a pool, or all peers marked bad.
        let mut pools = self.pools.write();
        for (index, (key, peer)) in keys().zip(target.peers()).enumerate() {
            match pools.get(&key) {
                Some(upstream) if usable(upstream) => return chosen(index, upstream),
                Some(_) => {}
                None => {
                    let upstream = Upstream::new(&peer, max_conns, keep_alive, connect_timeout);
                    pools.insert(key.to_key(), Arc::clone(&upstream));
                    return chosen(index, &upstream);
                }
            }
        }
        // Every peer marked bad: serve from the primary (its breaker half-open
        // window decides fast-fail vs trial dial) rather than refusing outright.
        keys()
            .next()
            .and_then(|primary| pools.get(&primary).cloned())
            .ok_or(hj_core::HandlerError::ServiceUnavailable)
    }

    fn dynamic_pool(
        &self,
        target: &ProxyTarget,
        max: u32,
        keep: Duration,
        connect: Duration,
    ) -> Result<Arc<Upstream>, hj_core::HandlerError> {
        let now = Instant::now();
        let mut registry = self.dynamic.lock();
        // Failure/backoff state lives in the same entry as the semaphore.
        registry.prune(now);
        let registry = &mut registry.pools;
        let now_ms = now_epoch_ms();
        let keys = || PoolKeyRef::peers(target, self.identity_epoch, max, keep, connect);
        let Some((index, key)) = keys()
            .enumerate()
            .find(|(_, key)| {
                let Some(pool) = registry.get(key) else {
                    return true;
                };
                if now.duration_since(pool.last_used) >= DYNAMIC_POOL_TTL && !pool.upstream_in_use()
                {
                    // The selected key still observes its exact TTL between broad sweeps.
                    registry.remove(key);
                    return true;
                }
                pool.upstream.selectable(now_ms)
            })
            .or_else(|| keys().enumerate().next())
        else {
            return Err(hj_core::HandlerError::ServiceUnavailable);
        };
        if index > 0 {
            self.failovers.fetch_add(1, Ordering::Relaxed);
        }
        if let Some(pool) = registry.get_mut(&key) {
            pool.last_used = now;
            return Ok(pool.upstream.clone());
        }
        // One vhost's rules cannot fill the registry for the others.
        let in_scope = |k: &PoolKey| k.scope.as_deref() == key.scope;
        if key.scope.is_some()
            && registry.keys().filter(|k| in_scope(k)).count() >= MAX_DYNAMIC_POOLS_PER_SCOPE
        {
            let oldest = registry
                .iter()
                .filter(|(k, p)| in_scope(k) && !p.upstream_in_use())
                .min_by_key(|(_, p)| p.last_used)
                .map(|(k, _)| k.clone());
            match oldest {
                Some(old) => {
                    registry.remove(&old);
                }
                None => return Err(hj_core::HandlerError::ServiceUnavailable),
            }
        }
        if registry.len() >= MAX_DYNAMIC_POOLS {
            let oldest = registry
                .iter()
                .filter(|(_, p)| !p.upstream_in_use())
                .min_by_key(|(_, p)| p.last_used)
                .map(|(k, _)| k.clone());
            if let Some(old) = oldest {
                registry.remove(&old);
            } else {
                return Err(hj_core::HandlerError::ServiceUnavailable);
            }
        }
        let upstream = Upstream::new_with_dials(
            &target.peers().swap_remove(index),
            max,
            keep,
            connect,
            dynamic_dial_share(key.scope),
            Some(DYNAMIC_DIALS.clone()),
        );
        registry.insert(
            key.to_key(),
            DynamicPool {
                upstream: upstream.clone(),
                last_used: now,
            },
        );
        Ok(upstream)
    }

    /// Requests served by a failover peer (Tier 1.2, for metrics).
    pub fn failovers_total(&self) -> u64 {
        self.failovers.load(Ordering::Relaxed)
    }

    /// Number of distinct upstream pools (for tests/metrics).
    pub fn len(&self) -> usize {
        self.pools.read().len() + self.dynamic.lock().pools.len()
    }

    pub fn is_empty(&self) -> bool {
        self.pools.read().is_empty() && self.dynamic.lock().pools.is_empty()
    }

    pub(crate) fn retained_generation(
        &self,
        named_targets: impl IntoIterator<Item = ProxyTarget>,
        default_max_conns: u32,
        default_keep_alive: Duration,
        default_connect_timeout: Duration,
    ) -> Self {
        let named_targets: Vec<_> = named_targets.into_iter().collect();
        let retained_groups: HashSet<_> = named_targets
            .iter()
            .map(|t| {
                balance::GroupKey::new(
                    t,
                    default_max_conns,
                    default_keep_alive,
                    default_connect_timeout,
                )
            })
            .collect();
        let groups = self
            .groups
            .lock()
            .iter()
            .filter(|(k, _)| retained_groups.contains(*k) && !k.authenticated())
            .map(|(k, g)| (k.clone(), g.clone()))
            .collect();
        let retained_named: HashSet<PoolKey> = named_targets
            .iter()
            .flat_map(|target| {
                PoolKeyRef::peers(
                    target,
                    0,
                    target.max_conns.unwrap_or(default_max_conns),
                    target.keep_alive.unwrap_or(default_keep_alive),
                    target.connect_timeout.unwrap_or(default_connect_timeout),
                )
            })
            .map(PoolKeyRef::to_key)
            .collect();
        // TLS files can rotate in place without changing their paths. Rebuild any
        // explicitly authenticated TLS upstream for the new generation so it re-reads the
        // identity (or retains a new load error) while the old generation's in-flight handles
        // drain naturally. (#584) The breaker is part of the upstream, so it is carried along.
        let pools = self
            .pools
            .read()
            .iter()
            .filter(|(key, _)| !key.has_configured_tls_files() && retained_named.contains(*key))
            .map(|(key, upstream)| (key.clone(), Arc::clone(upstream)))
            .collect();
        UpstreamPool {
            dynamic: self.dynamic.clone(),
            identity_epoch: NEXT_IDENTITY_EPOCH.fetch_add(1, Ordering::Relaxed),
            pools: RwLock::new(pools),
            health_tasks: Mutex::new(Vec::new()),
            published_groups: self.published_groups.clone(),
            groups: Mutex::new(groups),
            // Workers using the older generation can still select a fallback.
            failovers: Arc::clone(&self.failovers),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Proxy;

    async fn accept_shared_rpc(listener: Arc<tokio::net::TcpListener>) {
        let (socket, _) = listener.accept().await.unwrap();
        let mut connection = h2::server::handshake(socket).await.unwrap();
        // PING establishes readiness without opening an RPC.
        if let Some(Ok(_)) = connection.accept().await {
            panic!("a connection check opened an RPC");
        }
    }

    #[tokio::test]
    async fn shared_rpc_requires_a_peer_before_success_and_fails_over() {
        use tokio::io::AsyncReadExt;
        tokio::time::timeout(Duration::from_secs(5), async {
            let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let healthy = Arc::new(tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap());
            let mut target =
                ProxyTarget::parse_url(&format!("h2://{}", silent.local_addr().unwrap())).unwrap();
            target.name = Some("rpc".into());
            target.failover.push(TargetTransport::Tcp(
                healthy.local_addr().unwrap().to_string(),
            ));
            let pool = UpstreamPool::new();
            let select = || {
                pool.get_or_create(
                    &target,
                    4,
                    Duration::from_secs(3),
                    Duration::from_millis(180),
                )
                .unwrap()
            };
            let primary = select();
            for attempt in 1..=CB_THRESHOLD {
                let peer = async {
                    let (mut socket, _) = silent.accept().await.unwrap();
                    if attempt == 2 {
                        return;
                    }
                    let mut received = Vec::new();
                    socket.read_to_end(&mut received).await.unwrap();
                    assert!(received.starts_with(b"PRI * HTTP/2.0"));
                };
                let (result, ()) = tokio::join!(primary.shared_rpc_session(None), peer);
                if attempt == 2 {
                    assert!(result.is_err());
                } else {
                    assert!(matches!(result, Err(ProxyError::ConnectTimeout)));
                }
                assert_eq!(*primary.fail_count.lock(), attempt);
                assert!(primary.rpc_session.get().unwrap().lock().await.is_none());
            }
            assert_eq!(primary.breaker_gate(), BreakerGate::Open);
            let peer = tokio::spawn(accept_shared_rpc(healthy.clone()));
            let fallback = select();
            assert_eq!(
                fallback.authority,
                healthy.local_addr().unwrap().to_string()
            );
            let session = fallback.shared_rpc_session(None).await.unwrap();
            assert!(!session.is_closed());
            assert_eq!(pool.failovers_total(), 1);
            drop(session);
            drop(fallback);
            drop(pool);
            peer.await.unwrap();
        })
        .await
        .expect("readiness and driver cleanup must be bounded");
    }

    #[tokio::test]
    async fn shared_rpc_cancellation_closes_the_unpublished_driver() {
        use tokio::io::AsyncReadExt;
        tokio::time::timeout(Duration::from_secs(3), async {
            let (client, mut server) = tokio::io::duplex(4096);
            let opening = tokio::spawn(crate::grpc_shared::Session::open(client));
            let mut preface = [0u8; 24];
            server.read_exact(&mut preface).await.unwrap();
            // Wait for the first PING so the client driver is running.
            loop {
                let mut frame = [0u8; 9];
                server.read_exact(&mut frame).await.unwrap();
                let length = u32::from_be_bytes([0, frame[0], frame[1], frame[2]]) as usize;
                server.read_exact(&mut vec![0; length]).await.unwrap();
                if frame[3] == 6 {
                    break;
                }
            }
            opening.abort();
            assert!(opening.await.is_err_and(|e| e.is_cancelled()));
            server.read_to_end(&mut Vec::new()).await.unwrap();
        })
        .await
        .expect("no detached driver after the caller leaves");
    }

    #[tokio::test]
    async fn late_rpc_failure_cannot_replace_the_current_session() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let listener = Arc::new(tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap());
            let target =
                ProxyTarget::parse_url(&format!("h2://{}", listener.local_addr().unwrap()))
                    .unwrap();
            let pool = UpstreamPool::new();
            let upstream = pool
                .get_or_create(&target, 4, Duration::from_secs(5), Duration::from_secs(1))
                .unwrap();
            let peer = tokio::spawn(accept_shared_rpc(listener.clone()));
            let old = upstream.shared_rpc_session(None).await.unwrap();
            peer.abort();
            let _ = peer.await;
            while !old.is_closed() {
                tokio::task::yield_now().await;
            }
            let peer = tokio::spawn(accept_shared_rpc(listener));
            let current = upstream.shared_rpc_session(None).await.unwrap();
            assert!(!Arc::ptr_eq(&old, &current));
            let again = upstream.shared_rpc_session(Some(&old)).await.unwrap();
            assert!(Arc::ptr_eq(&current, &again));
            drop((upstream, pool, current, again));
            peer.await.unwrap();
        })
        .await
        .expect("lost RPC session should be replaced once");
    }

    /// Request-built upstreams draw their dials from their vhost's share: one
    /// vhost holding all of its own leaves another's untouched.
    #[test]
    fn request_built_upstreams_dial_from_their_vhosts_share() {
        let a = dynamic_dial_share(Some("dial-share-a.test"));
        let held: Vec<_> = (0..DYNAMIC_DIALS_PER_SCOPE)
            .map(|_| a.clone().try_acquire_owned().unwrap())
            .collect();
        assert!(
            dynamic_dial_share(Some("dial-share-a.test"))
                .try_acquire()
                .is_err(),
            "one vhost past its share"
        );
        assert!(
            dynamic_dial_share(Some("dial-share-b.test"))
                .try_acquire()
                .is_ok(),
            "another vhost is not affected"
        );
        drop(held);
        assert!(
            DYNAMIC_DIALS_PER_SCOPE * 2 <= DYNAMIC_DIALS.available_permits()
                && DYNAMIC_DIALS.available_permits() < MAX_DIALS,
            "all request-built upstreams together stay under the global budget"
        );
    }

    /// A stalled upstream holds at most its own share of dials: the rest of the
    /// global budget stays available to other upstreams.
    #[tokio::test]
    async fn one_stalled_upstream_cannot_hold_every_dial() {
        // Accepts TCP and never answers the TLS ClientHello.
        let stalled = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stalled_addr = stalled.local_addr().unwrap();
        let _accept = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((s, _)) = stalled.accept().await {
                held.push(s);
            }
        });
        let target = ProxyTarget::parse_url(&format!("https://{stalled_addr}")).unwrap();
        let upstream = Upstream::new(
            &target,
            1000,
            Duration::from_secs(5),
            Duration::from_secs(30),
        );
        // Its own budget: tests that run at the same time dial too.
        let budget = Arc::new(Semaphore::new(MAX_DIALS));
        let mut dials = Vec::new();
        for _ in 0..MAX_DIALS_PER_UPSTREAM {
            let up = upstream.clone();
            dials.push(tokio::spawn(TEST_DIAL_BUDGET.scope(
                budget.clone(),
                async move { up.dial_fresh().await.is_ok() },
            )));
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        let started = std::time::Instant::now();
        for _ in 0..CB_THRESHOLD + 1 {
            assert!(
                matches!(
                    TEST_DIAL_BUDGET
                        .scope(budget.clone(), upstream.dial_fresh())
                        .await,
                    Err(ProxyError::DialBusy)
                ),
                "past its share the upstream is refused at once"
            );
        }
        assert!(started.elapsed() < Duration::from_secs(1));
        assert!(
            matches!(upstream.breaker_gate(), BreakerGate::Closed),
            "a busy dial share says nothing about the upstream's health"
        );
        assert_eq!(
            budget.available_permits(),
            MAX_DIALS - MAX_DIALS_PER_UPSTREAM,
            "the rest of the global budget is free"
        );
        for d in dials {
            d.abort();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn dial_wait_is_bounded_cancellable_and_only_uses_returned_capacity() {
        let budget = Arc::new(Semaphore::new(1));
        TEST_DIAL_BUDGET
            .scope(budget.clone(), async {
                let waiters = Semaphore::new(1);
                let busy = dial_permit().unwrap();
                let start = tokio::time::Instant::now();
                {
                    let waiting = wait_for_dial(&waiters, DIAL_GRACE);
                    tokio::pin!(waiting);
                    tokio::select! {
                        biased;
                        _ = &mut waiting => panic!("no dial slot available"),
                        () = std::future::ready(()) => {}
                    }
                    assert_eq!(waiters.available_permits(), 0);
                    assert!(wait_for_dial(&waiters, DIAL_GRACE).await.is_err());
                    assert_eq!(tokio::time::Instant::now(), start);
                }
                assert_eq!(waiters.available_permits(), 1);
                assert!(
                    wait_for_dial(&waiters, Duration::from_secs(600))
                        .await
                        .is_err()
                );
                assert!(start.elapsed() <= DIAL_GRACE + Duration::from_millis(1));
                assert_eq!(waiters.available_permits(), 1);
                assert_eq!(budget.available_permits(), 0);

                let waiting = wait_for_dial(&waiters, DIAL_GRACE);
                tokio::pin!(waiting);
                tokio::select! {
                    biased;
                    _ = &mut waiting => panic!("no dial slot available"),
                    () = std::future::ready(()) => {}
                }
                drop(busy);
                let admitted = waiting.await.unwrap();
                assert!(dial_permit().is_err());
                assert_eq!(waiters.available_permits(), 1);
                drop(admitted);
                assert_eq!(budget.available_permits(), 1);
            })
            .await;
    }

    #[tokio::test(start_paused = true)]
    async fn configured_dial_burst_waits_locally_and_respects_the_breaker() {
        let target = ProxyTarget::parse_url("http://127.0.0.1:1").unwrap();
        let up = Upstream::new(&target, 64, Duration::from_secs(2), Duration::from_secs(1));
        let budget = Arc::new(Semaphore::new(1));
        TEST_DIAL_BUDGET
            .scope(budget.clone(), async {
                let first = up
                    .dials
                    .try_acquire_many(MAX_DIALS_PER_UPSTREAM as u32)
                    .unwrap();
                let mut next = Box::pin(up.checkout());
                tokio::select! {
                    biased;
                    _ = &mut next => panic!("ordinary miss must queue locally"),
                    () = tokio::time::sleep(DIAL_GRACE * 4) => {}
                }
                assert_eq!(budget.available_permits(), 1);
                assert_eq!(
                    up.dial_waiters.available_permits(),
                    MAX_DIALS_PER_UPSTREAM - 1
                );
                let rest = up
                    .dial_waiters
                    .try_acquire_many((MAX_DIALS_PER_UPSTREAM - 1) as u32)
                    .unwrap();
                let at = tokio::time::Instant::now();
                assert!(matches!(up.checkout().await, Err(ProxyError::DialBusy)));
                assert!((DIAL_OVERFLOW_GRACE..DIAL_OVERFLOW_GRACE * 2).contains(&at.elapsed()));
                drop(rest);
                for _ in 0..CB_THRESHOLD {
                    up.note_dial_failure();
                }
                drop(first);
                assert!(matches!(next.await, Err(ProxyError::CircuitOpen)));
                assert_eq!(budget.available_permits(), 1);
                assert_eq!(up.dials.available_permits(), MAX_DIALS_PER_UPSTREAM);
                assert_eq!(up.dial_waiters.available_permits(), MAX_DIALS_PER_UPSTREAM);
            })
            .await;
    }

    /// `maxConns` admits more requests than may dial or queue at once. When the pool is
    /// empty the rest used to be answered 503 on the spot, even by an idle origin.
    #[tokio::test(start_paused = true)]
    async fn a_cold_burst_past_the_waiting_wave_is_not_refused_at_once() {
        let target = ProxyTarget::parse_url("http://127.0.0.1:1").unwrap();
        let up = Upstream::new(&target, 64, Duration::from_secs(2), Duration::from_secs(1));
        let dialing = up
            .dials
            .try_acquire_many(MAX_DIALS_PER_UPSTREAM as u32)
            .unwrap();
        let wave = up
            .dial_waiters
            .try_acquire_many(MAX_DIALS_PER_UPSTREAM as u32)
            .unwrap();
        let mut late = Box::pin(up.checkout());
        tokio::select! {
            biased;
            _ = &mut late => panic!("refused while dials were turning over"),
            () = tokio::time::sleep(Duration::from_millis(40)) => {}
        }
        drop(dialing);
        drop(wave);
        let dialed = late.await;
        assert!(
            matches!(
                dialed,
                Err(ProxyError::Connect(_) | ProxyError::ConnectTimeout)
            ),
            "the late request got a dial of its own (nothing listens there)"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn local_dial_wait_times_out_or_cancels_without_a_global_slot() {
        let target = ProxyTarget::parse_url("http://127.0.0.1:1").unwrap();
        let up = Upstream::new(
            &target,
            64,
            Duration::from_secs(2),
            Duration::from_millis(50),
        );
        let _all = up
            .dials
            .try_acquire_many(MAX_DIALS_PER_UPSTREAM as u32)
            .unwrap();
        let mut queued = Box::pin(up.checkout());
        tokio::select! {
            biased;
            _ = &mut queued => panic!("no local slots"),
            () = std::future::ready(()) => {}
        }
        assert_eq!(
            up.dial_waiters.available_permits(),
            MAX_DIALS_PER_UPSTREAM - 1
        );
        drop(queued);
        assert_eq!(up.dial_waiters.available_permits(), MAX_DIALS_PER_UPSTREAM);
        let at = tokio::time::Instant::now();
        assert!(matches!(up.checkout().await, Err(ProxyError::DialBusy)));
        assert!(at.elapsed() >= up.dial_timeout());
        assert_eq!(up.dial_waiters.available_permits(), MAX_DIALS_PER_UPSTREAM);
        assert!(matches!(up.breaker_gate(), BreakerGate::Closed));
    }

    #[tokio::test(start_paused = true)]
    async fn queued_checkout_observes_a_newly_open_breaker() {
        let target = ProxyTarget::parse_url("http://127.0.0.1:1").unwrap();
        let upstream = Upstream::new(&target, 4, Duration::from_secs(2), Duration::from_secs(1));
        let budget = Arc::new(Semaphore::new(1));
        TEST_DIAL_BUDGET
            .scope(budget.clone(), async {
                let busy = dial_permit().unwrap();
                let checkout = upstream.checkout();
                tokio::pin!(checkout);
                tokio::select! {
                    biased;
                    _ = &mut checkout => panic!("ordinary checkout must briefly wait for a slot"),
                    () = std::future::ready(()) => {}
                }
                for _ in 0..CB_THRESHOLD {
                    upstream.note_dial_failure();
                }
                drop(busy);
                assert!(matches!(checkout.await, Err(ProxyError::CircuitOpen)));
                assert_eq!(budget.available_permits(), 1);
            })
            .await;
    }

    #[test]
    fn dynamic_registry_is_bounded_and_busy_pools_are_not_replaced() {
        let pool = UpstreamPool::new();
        let mut held = Vec::new();
        for port in 1..=MAX_DYNAMIC_POOLS {
            let target = ProxyTarget::parse_url(&format!("http://192.0.2.1:{port}")).unwrap();
            held.push(
                pool.get_or_create(&target, 1, Duration::from_secs(1), Duration::from_secs(1))
                    .unwrap(),
            );
        }
        let extra = ProxyTarget::parse_url("http://192.0.2.2:1").unwrap();
        assert!(
            pool.get_or_create(&extra, 1, Duration::from_secs(1), Duration::from_secs(1))
                .is_err()
        );
        assert_eq!(pool.len(), MAX_DYNAMIC_POOLS);
        assert!(pool.pools.read().is_empty());
        drop(held);
        assert!(
            pool.get_or_create(&extra, 1, Duration::from_secs(1), Duration::from_secs(1))
                .is_ok()
        );
        assert_eq!(pool.len(), MAX_DYNAMIC_POOLS);
        {
            let mut registry = pool.dynamic.lock();
            for value in registry.pools.values_mut() {
                value.last_used -= DYNAMIC_POOL_TTL;
            }
            registry.last_prune = Some(Instant::now() - DYNAMIC_PRUNE_INTERVAL);
        }
        assert!(
            pool.get_or_create(&extra, 1, Duration::from_secs(1), Duration::from_secs(1))
                .is_ok()
        );
        assert_eq!(pool.len(), 1);
    }

    /// One vhost's request-built pools stop at its part of the registry.
    #[test]
    fn one_vhost_keeps_a_bounded_part_of_the_dynamic_registry() {
        let pool = UpstreamPool::new();
        let get = |scope: &str, port: usize| {
            let target = ProxyTarget::parse_url(&format!("http://192.0.2.9:{port}"))
                .unwrap()
                .in_scope(scope);
            pool.get_or_create(&target, 1, Duration::from_secs(1), Duration::from_secs(1))
        };
        let held: Vec<_> = (1..=MAX_DYNAMIC_POOLS_PER_SCOPE)
            .map(|port| get("a.test", port).unwrap())
            .collect();
        assert!(get("a.test", 9000).is_err(), "all of its pools are in use");
        assert!(get("b.test", 9000).is_ok(), "another vhost still has room");
        drop(held);
        assert!(
            get("a.test", 9000).is_ok(),
            "an idle pool of its own gives way"
        );
    }

    #[tokio::test]
    async fn dynamic_pool_holding_only_a_permit_is_not_evicted() {
        let pool = UpstreamPool::new();
        let busy = ProxyTarget::parse_url("h2://192.0.2.3:1").unwrap();
        let other = ProxyTarget::parse_url("http://192.0.2.4:1").unwrap();
        let first = pool
            .get_or_create(&busy, 1, Duration::from_secs(1), Duration::from_secs(1))
            .unwrap();
        let permit = first.acquire().await.expect("free slot");
        drop(first);
        {
            let mut registry = pool.dynamic.lock();
            for value in registry.pools.values_mut() {
                value.last_used -= DYNAMIC_POOL_TTL;
            }
            registry.last_prune = Some(Instant::now() - DYNAMIC_PRUNE_INTERVAL);
        }
        pool.get_or_create(&other, 1, Duration::from_secs(1), Duration::from_secs(1))
            .unwrap();
        let again = pool
            .get_or_create(&busy, 1, Duration::from_secs(1), Duration::from_secs(1))
            .unwrap();
        assert_eq!(
            again.sem.available_permits(),
            0,
            "an in-flight stream's pool must survive TTL eviction"
        );
        drop(permit);
        assert_eq!(again.sem.available_permits(), 1);
    }

    #[test]
    fn selected_dynamic_pool_expires_between_registry_sweeps() {
        let pool = UpstreamPool::new();
        let target = ProxyTarget::parse_url("http://192.0.2.9:80/").unwrap();
        let first = pool
            .get_or_create(&target, 4, Duration::from_secs(5), Duration::from_secs(1))
            .unwrap();
        let old = Arc::downgrade(&first);
        drop(first);
        {
            let mut registry = pool.dynamic.lock();
            for entry in registry.pools.values_mut() {
                entry.last_used -= DYNAMIC_POOL_TTL;
            }
            registry.last_prune = Some(Instant::now());
        }
        let replacement = pool
            .get_or_create(&target, 4, Duration::from_secs(5), Duration::from_secs(1))
            .unwrap();
        assert!(old.upgrade().is_none());
        assert_eq!(replacement.sem.available_permits(), 4);
        assert_eq!(pool.len(), 1);
    }

    #[test]
    fn expired_unselected_dynamic_pool_is_reaped_on_bounded_sweep() {
        let pool = UpstreamPool::new();
        let stale = ProxyTarget::parse_url("http://192.0.2.10:80/").unwrap();
        let fresh = ProxyTarget::parse_url("http://192.0.2.11:80/").unwrap();
        let first = pool
            .get_or_create(&stale, 4, Duration::from_secs(5), Duration::from_secs(1))
            .unwrap();
        let old = Arc::downgrade(&first);
        drop(first);
        {
            let mut registry = pool.dynamic.lock();
            for entry in registry.pools.values_mut() {
                entry.last_used -= DYNAMIC_POOL_TTL;
            }
            registry.last_prune = Some(Instant::now());
        }
        pool.get_or_create(&fresh, 4, Duration::from_secs(5), Duration::from_secs(1))
            .unwrap();
        assert!(old.upgrade().is_some());
        pool.dynamic.lock().last_prune = Some(Instant::now() - DYNAMIC_PRUNE_INTERVAL);
        pool.get_or_create(&fresh, 4, Duration::from_secs(5), Duration::from_secs(1))
            .unwrap();
        assert!(old.upgrade().is_none());
        assert_eq!(pool.len(), 1);
    }

    /// The path does not decide which pool an ad-hoc target uses; the address and the
    /// upstream protocol do.
    #[test]
    fn ad_hoc_targets_share_a_pool_by_address_and_protocol() {
        let pool = UpstreamPool::new();
        let upstream = |url: &str| {
            let target = ProxyTarget::parse_url(url).unwrap();
            pool.get_or_create(&target, 10, Duration::from_secs(5), Duration::from_secs(1))
                .unwrap()
        };
        let first = upstream("http://127.0.0.1:29011/a");
        assert!(Arc::ptr_eq(&first, &upstream("http://127.0.0.1:29011/b")));
        assert!(!Arc::ptr_eq(&first, &upstream("http://127.0.0.1:29012/a")));
        assert!(!Arc::ptr_eq(&first, &upstream("h2://127.0.0.1:29011/a")));
    }

    #[test]
    fn equally_named_vhost_processors_have_distinct_pools() {
        let mut a = ProxyTarget::parse_url("http://127.0.0.1:29001")
            .unwrap()
            .in_scope("vhost:a");
        a.name = Some("backend".into());
        let b = a.clone().in_scope("vhost:b");
        let pool = UpstreamPool::new();
        let ua = pool
            .get_or_create(&a, 10, Duration::from_secs(5), Duration::from_secs(1))
            .unwrap();
        let ub = pool
            .get_or_create(&b, 10, Duration::from_secs(5), Duration::from_secs(1))
            .unwrap();
        assert!(!Arc::ptr_eq(&ua, &ub));
    }

    fn ensure_crypto_provider() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    }

    // (Tier 1.2) A target with failover peers hands out the primary until its
    // breaker trips, then the next peer; the primary is retried once its
    // failover mark (one half-open window) expires.
    #[test]
    fn failover_peers_skips_marked_primary_then_recovers() {
        use hj_core::config::{ExtAddress, ExtKind, ExtProcessor};

        let ep = ExtProcessor {
            load_balance: Default::default(),
            name: "lb".into(),
            kind: ExtKind::Proxy,
            address: ExtAddress::Tcp("127.0.0.1:29001".parse().unwrap()),
            extra_addresses: vec![ExtAddress::Tcp("127.0.0.1:29002".parse().unwrap())],
            max_conns: 10,
            init_timeout: Duration::from_secs(1),
            retry_timeout: Duration::from_secs(0),
            pc_keep_alive_timeout: Duration::from_secs(5),
            resp_buffer: false,
            env: vec![],
            auto_start: 0,
            path: None,
            backlog: 0,
            client_cert_file: None,
            client_key_file: None,
            instances: 1,
            run_on_startup: 0,
        };
        let target = ProxyTarget::from_ext_processor(&ep);
        let pool = UpstreamPool::new();

        let primary = pool
            .get_or_create(&target, 10, Duration::from_secs(5), Duration::from_secs(1))
            .unwrap();
        assert_eq!(primary.authority, "127.0.0.1:29001");

        // Trip the primary's breaker (CB_THRESHOLD consecutive dial failures) —
        // selection reads the same word, so the peer is skipped at once.
        for _ in 0..3 {
            primary.note_dial_failure();
        }

        let next = pool
            .get_or_create(&target, 10, Duration::from_secs(5), Duration::from_secs(1))
            .unwrap();
        assert_eq!(
            next.authority, "127.0.0.1:29002",
            "over-rate primary must be skipped in favor of the failover peer"
        );
        assert_eq!(pool.failovers_total(), 1);
        let reused = pool
            .get_or_create(&target, 10, Duration::from_secs(5), Duration::from_secs(1))
            .unwrap();
        assert!(
            Arc::ptr_eq(&next, &reused),
            "warm failover must reuse its pool"
        );
        assert_eq!(pool.failovers_total(), 2);
        for _ in 0..3 {
            next.note_dial_failure();
        }
        let all_bad = pool
            .get_or_create(&target, 10, Duration::from_secs(5), Duration::from_secs(1))
            .unwrap();
        assert!(
            Arc::ptr_eq(&primary, &all_bad),
            "all-bad fallback remains primary"
        );

        // The primary recovers once its window has elapsed.
        primary.open_until.store(1, Ordering::Release);
        let recovered = pool
            .get_or_create(&target, 10, Duration::from_secs(5), Duration::from_secs(1))
            .unwrap();
        assert_eq!(recovered.authority, "127.0.0.1:29001");
    }

    /// The half-open trial to a primary that drops packets takes as long as the connect
    /// timeout. Selection and the breaker used to keep separate marks: the trial renewed only
    /// the breaker's, so every other request was sent to the primary and refused (502).
    #[test]
    fn requests_use_the_failover_peer_while_a_half_open_trial_is_dialing() {
        for grouped in [false, true] {
            let mut target = ProxyTarget::parse_url("http://127.0.0.1:29001").unwrap();
            target.name = Some("lb".into());
            target
                .failover
                .push(TargetTransport::Tcp("127.0.0.1:29002".into()));
            if grouped {
                // Anything but the default configuration selects through a group.
                target.load_balance.weights = vec![2, 1];
            }
            let pool = UpstreamPool::new();
            let (keep, connect) = (Duration::from_secs(5), Duration::from_secs(1));
            let select = || pool.select(&target, 10, keep, connect, None).unwrap().0;
            let primary = select();
            for _ in 0..CB_THRESHOLD {
                primary.note_dial_failure();
            }
            assert_eq!(select().authority, "127.0.0.1:29002");
            primary.open_until.store(1, Ordering::Release);
            assert!(Arc::ptr_eq(&select(), &primary), "grouped={grouped}");
            assert!(matches!(
                primary.breaker_gate(),
                BreakerGate::HalfOpenTrial(_)
            ));
            assert_eq!(select().authority, "127.0.0.1:29002", "grouped={grouped}");
            primary.note_dial_success();
            assert!(Arc::ptr_eq(&select(), &primary), "grouped={grouped}");
        }
    }

    /// Regression (#584): failover must survive a config reload — the new
    /// generation retains the upstreams AND their breakers, and a
    /// failure recorded after the reload reaches the new pool's check.
    #[test]
    fn failover_survives_retained_generation() {
        use hj_core::config::{ExtAddress, ExtKind, ExtProcessor};

        let ep = ExtProcessor {
            load_balance: Default::default(),
            name: "lb".into(),
            kind: ExtKind::Proxy,
            address: ExtAddress::Tcp("127.0.0.1:29001".parse().unwrap()),
            extra_addresses: vec![ExtAddress::Tcp("127.0.0.1:29002".parse().unwrap())],
            max_conns: 10,
            init_timeout: Duration::from_secs(1),
            retry_timeout: Duration::from_secs(0),
            pc_keep_alive_timeout: Duration::from_secs(5),
            resp_buffer: false,
            env: vec![],
            auto_start: 0,
            path: None,
            backlog: 0,
            client_cert_file: None,
            client_key_file: None,
            instances: 1,
            run_on_startup: 0,
        };
        let target = ProxyTarget::from_ext_processor(&ep);
        let pool = UpstreamPool::new();
        let primary = pool
            .get_or_create(&target, 10, Duration::from_secs(5), Duration::from_secs(1))
            .unwrap();
        for _ in 0..3 {
            primary.note_dial_failure();
        }
        let select = |p: &UpstreamPool| {
            p.get_or_create(&target, 10, Duration::from_secs(5), Duration::from_secs(1))
                .unwrap()
        };
        assert_eq!(select(&pool).authority, "127.0.0.1:29002");
        assert_eq!(pool.failovers_total(), 1);
        // Reload: retain the named target into a new generation.
        let next = pool.retained_generation(
            [target.clone()],
            10,
            Duration::from_secs(5),
            Duration::from_secs(1),
        );
        assert_eq!(next.failovers_total(), 1);
        let abandoned =
            pool.retained_generation([], 10, Duration::from_secs(5), Duration::from_secs(1));
        drop(abandoned);
        assert_eq!(select(&pool).authority, "127.0.0.1:29002");
        assert_eq!(next.failovers_total(), 2);
        let selected = next
            .get_or_create(&target, 10, Duration::from_secs(5), Duration::from_secs(1))
            .unwrap();
        assert_eq!(
            selected.authority, "127.0.0.1:29002",
            "marked primary must stay skipped after reload"
        );
        // And a failure recorded AFTER the reload (on the retained primary
        // Arc, rebound to the new generation's handle) fails over too.
        primary.note_dial_success();
        let primary2 = next
            .get_or_create(&target, 10, Duration::from_secs(5), Duration::from_secs(1))
            .unwrap();
        assert!(Arc::ptr_eq(&primary, &primary2));
        for _ in 0..3 {
            primary2.note_dial_failure();
        }
        let selected2 = next
            .get_or_create(&target, 10, Duration::from_secs(5), Duration::from_secs(1))
            .unwrap();
        assert_eq!(selected2.authority, "127.0.0.1:29002");
        assert_eq!(next.failovers_total(), 4);
        assert_eq!(select(&pool).authority, "127.0.0.1:29002");
        assert_eq!(next.failovers_total(), 5);
        assert_eq!(pool.failovers_total(), 5);
    }

    #[test]
    fn pool_dedups_by_key() {
        let pool = UpstreamPool::new();
        let t1 = ProxyTarget::parse_url("http://127.0.0.1:8002/a").unwrap();
        let t2 = ProxyTarget::parse_url("http://127.0.0.1:8002/b").unwrap();
        let u1 = pool
            .get_or_create(&t1, 10, Duration::from_secs(60), Duration::from_secs(5))
            .unwrap();
        let u2 = pool
            .get_or_create(&t2, 10, Duration::from_secs(60), Duration::from_secs(5))
            .unwrap();
        assert!(Arc::ptr_eq(&u1, &u2), "same authority => same pool");
        assert_eq!(pool.len(), 1);

        let t3 = ProxyTarget::parse_url("http://127.0.0.1:8003/a").unwrap();
        let _u3 = pool
            .get_or_create(&t3, 10, Duration::from_secs(60), Duration::from_secs(5))
            .unwrap();
        assert_eq!(pool.len(), 2);
    }

    #[test]
    fn unnamed_credential_pools_refresh_without_losing_the_shared_bound() {
        ensure_crypto_provider();
        let pool = UpstreamPool::new();
        let plain = ProxyTarget::parse_url("http://127.0.0.1:8002/").unwrap();
        let mut authenticated = ProxyTarget::parse_url("https://127.0.0.1:8003/").unwrap();
        authenticated.client_cert_file = Some("/missing/test-client-cert.pem".into());
        authenticated.client_key_file = Some("/missing/test-client-key.pem".into());
        let get = |p: &UpstreamPool, t: &ProxyTarget| {
            p.get_or_create(t, 1, Duration::from_secs(5), Duration::from_secs(1))
                .unwrap()
        };
        let old_plain = get(&pool, &plain);
        let old_authenticated = get(&pool, &authenticated);
        let next = pool.retained_generation([], 1, Duration::from_secs(5), Duration::from_secs(1));
        assert!(Arc::ptr_eq(&old_plain, &get(&next, &plain)));
        assert!(!Arc::ptr_eq(
            &old_authenticated,
            &get(&next, &authenticated)
        ));
        assert!(
            Arc::ptr_eq(&old_authenticated, &get(&pool, &authenticated)),
            "old in-flight generation must keep its original credential state"
        );
        assert!(
            Arc::ptr_eq(&pool.dynamic, &next.dynamic),
            "all generations count toward one cardinality bound"
        );
    }

    #[test]
    fn configured_pool_identity_includes_endpoint_and_limits() {
        let pool = UpstreamPool::new();
        let mut a = ProxyTarget::parse_url("http://127.0.0.1:8002/").unwrap();
        a.name = Some("api".into());
        let mut b = ProxyTarget::parse_url("http://127.0.0.1:8003/").unwrap();
        b.name = Some("api".into());

        let ua = pool
            .get_or_create(&a, 10, Duration::from_secs(60), Duration::from_secs(5))
            .unwrap();
        let ub = pool
            .get_or_create(&b, 10, Duration::from_secs(60), Duration::from_secs(5))
            .unwrap();
        assert!(!Arc::ptr_eq(&ua, &ub));
        assert_eq!(ua.authority, "127.0.0.1:8002");
        assert_eq!(ub.authority, "127.0.0.1:8003");

        let changed_limits = pool
            .get_or_create(&a, 20, Duration::from_secs(30), Duration::from_secs(7))
            .unwrap();
        assert!(!Arc::ptr_eq(&ua, &changed_limits));
        assert_eq!(pool.len(), 3);

        let unchanged = pool
            .get_or_create(&a, 10, Duration::from_secs(60), Duration::from_secs(5))
            .unwrap();
        assert!(Arc::ptr_eq(&ua, &unchanged));
        assert_eq!(pool.len(), 3);
    }

    fn named_target(url: &str) -> ProxyTarget {
        let mut target = ProxyTarget::parse_url(url).unwrap();
        target.name = Some("api".into());
        target
    }

    #[test]
    fn reload_generation_does_not_accumulate_replaced_named_upstreams() {
        let limits = (10, Duration::from_secs(60), Duration::from_secs(5));
        let a = named_target("http://127.0.0.1:8002/");
        let b = named_target("http://127.0.0.1:8003/");
        let mut generation = UpstreamPool::new();
        generation
            .get_or_create(&a, limits.0, limits.1, limits.2)
            .unwrap();

        for target in [&b, &a, &b, &a, &b] {
            generation =
                generation.retained_generation([target.clone()], limits.0, limits.1, limits.2);
            assert_eq!(generation.len(), 0, "obsolete named pool must be dropped");
            generation
                .get_or_create(target, limits.0, limits.1, limits.2)
                .unwrap();
            assert_eq!(generation.len(), 1, "one active definition, one pool");
        }
    }

    #[test]
    fn reload_generation_retains_same_name_multi_endpoint_upstreams() {
        let limits = (10, Duration::from_secs(60), Duration::from_secs(5));
        let a = named_target("http://127.0.0.1:8002/");
        let b = named_target("http://127.0.0.1:8003/");
        let old = UpstreamPool::new();
        let ua = old.get_or_create(&a, limits.0, limits.1, limits.2).unwrap();
        let ub = old.get_or_create(&b, limits.0, limits.1, limits.2).unwrap();

        let both = old.retained_generation([a.clone(), b.clone()], limits.0, limits.1, limits.2);
        assert_eq!(both.len(), 2);
        assert!(Arc::ptr_eq(
            &ua,
            &both
                .get_or_create(&a, limits.0, limits.1, limits.2)
                .unwrap()
        ));
        assert!(Arc::ptr_eq(
            &ub,
            &both
                .get_or_create(&b, limits.0, limits.1, limits.2)
                .unwrap()
        ));

        let only_b = both.retained_generation([b.clone()], limits.0, limits.1, limits.2);
        assert_eq!(only_b.len(), 1);
        assert!(Arc::ptr_eq(
            &ub,
            &only_b
                .get_or_create(&b, limits.0, limits.1, limits.2)
                .unwrap()
        ));
    }

    #[test]
    fn reload_generation_keeps_unnamed_ad_hoc_upstreams() {
        let limits = (10, Duration::from_secs(60), Duration::from_secs(5));
        let target = ProxyTarget::parse_url("http://127.0.0.1:9000/").unwrap();
        let old = UpstreamPool::new();
        let upstream = old
            .get_or_create(&target, limits.0, limits.1, limits.2)
            .unwrap();
        let next = old.retained_generation([], limits.0, limits.1, limits.2);
        assert_eq!(next.len(), 1);
        assert!(Arc::ptr_eq(
            &upstream,
            &next
                .get_or_create(&target, limits.0, limits.1, limits.2)
                .unwrap()
        ));
    }

    /// Regression (#579): an h2 upstream whose transport stalls (never reads,
    /// so the client preface write blocks) must fail the handshake within the
    /// connect budget, not pin the dial permit forever. Note hyper's
    /// handshake/ready resolve optimistically against a merely SETTINGS-silent
    /// peer, so the stall has to be at the IO layer to reproduce the pin.
    #[tokio::test]
    async fn relays_and_ordinary_requests_do_not_starve_each_other() {
        let t = ProxyTarget::parse_url("http://192.0.2.9:1").unwrap();
        let u = Upstream::new(&t, 4, Duration::from_secs(30), Duration::from_millis(100));
        let first = u.acquire_relay().await;
        let second = u.acquire_relay().await;
        assert!(first.is_some() && second.is_some());
        assert!(
            u.acquire_relay().await.is_none(),
            "relays hold at most half"
        );
        // The other half still serves ordinary requests.
        let a = u.acquire().await;
        let b = u.acquire().await;
        assert!(a.is_some() && b.is_some());
        drop(first);
        drop((a, b));
        assert!(
            u.acquire_relay().await.is_some(),
            "a closed relay frees its place"
        );
        drop(second);

        // Ordinary load alone does not refuse an upgrade while a slot is free.
        let u = Upstream::new(&t, 4, Duration::from_secs(30), Duration::from_millis(100));
        let busy = (u.acquire().await, u.acquire().await, u.acquire().await);
        assert!(u.acquire_relay().await.is_some());
        drop(busy);

        // A single-slot upstream can still relay.
        let one = Upstream::new(&t, 1, Duration::from_secs(30), Duration::from_millis(100));
        assert!(one.acquire_relay().await.is_some());
    }

    #[tokio::test]
    async fn h2_handshake_times_out_on_stalled_peer() {
        let t = ProxyTarget::parse_url("h2://127.0.0.1:8002/").unwrap();
        let u = Upstream::new(&t, 4, Duration::from_secs(30), Duration::from_millis(200));
        // 8-byte duplex, never read: the preface write fills it and pends.
        let (client_io, _stalled_peer) = tokio::io::duplex(8);
        let start = std::time::Instant::now();
        let err = match u.h2_handshake(client_io).await {
            Ok(_) => panic!("stalled peer must time out"),
            Err(e) => e,
        };
        assert!(matches!(err, ProxyError::ConnectTimeout), "{err:?}");
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn upstream_starts_with_empty_idle() {
        let t = ProxyTarget::parse_url("http://127.0.0.1:8002/").unwrap();
        let u = Upstream::new(&t, 4, Duration::from_secs(30), Duration::from_secs(5));
        assert_eq!(u.idle_count(), 0);
        assert_eq!(u.authority, "127.0.0.1:8002");
    }

    /// Build a ready-to-use `SendRequest<OutBody>` over an in-memory duplex, returning the
    /// kept peer end so the connection stays open (and `is_ready()`). Dropping the returned
    /// peer closes the connection.
    async fn live_sender() -> (SendRequest<OutBody>, tokio::io::DuplexStream) {
        let (client_io, server_io) = tokio::io::duplex(1024);
        let io = hyper_util::rt::TokioIo::new(client_io);
        let (mut sender, conn) = hyper::client::conn::http1::handshake::<_, OutBody>(io)
            .await
            .expect("handshake over duplex");
        tokio::spawn(async move {
            let _ = conn.await;
        });
        // Drive the connection until the sender reports ready, so is_ready() is true and the
        // entry is reusable (the peer end is held open, so it never goes not-ready).
        sender.ready().await.expect("sender becomes ready");
        (sender, server_io)
    }

    #[tokio::test]
    async fn checkout_prunes_expired_from_front_not_just_back() {
        // (#27) `release` pushes fresh entries to the back, so the oldest live entries sit at
        // the front. The expiry pass must drop an expired FRONT entry, not only the back.
        let t = ProxyTarget::parse_url("http://127.0.0.1:8002/").unwrap();
        let u = Upstream::new(&t, 8, Duration::from_secs(30), Duration::from_secs(5));

        let (s_old, _peer_old) = live_sender().await;
        let (s_fresh1, _peer_f1) = live_sender().await;
        let (s_fresh2, _peer_f2) = live_sender().await;

        {
            let mut idle = u.idle.lock();
            // Front: expired (idle longer than keep_alive). Back: two fresh entries.
            idle.push_back(PooledConn {
                sender: AnySender::H1(s_old),
                idle_since: Instant::now() - Duration::from_secs(120),
            });
            idle.push_back(PooledConn {
                sender: AnySender::H1(s_fresh1),
                idle_since: Instant::now(),
            });
            idle.push_back(PooledConn {
                sender: AnySender::H1(s_fresh2),
                idle_since: Instant::now(),
            });
        }
        assert_eq!(u.idle_count(), 3);

        // The expired prefix is removed before selecting the newest live entry.
        let (reused, was_reused) = u
            .checkout()
            .await
            .expect("a fresh idle connection is reusable");
        assert!(was_reused, "idle checkout must report reused=true");
        assert!(reused.is_ready(), "the reused connection is live");

        // Only the two fresh entries existed after pruning; one was consumed, one remains.
        assert_eq!(
            u.idle_count(),
            1,
            "expired front entry pruned; one fresh consumed, one fresh left"
        );
    }

    #[tokio::test]
    async fn idle_expiry_preserves_fresh_entries_across_pool_sizes() {
        for count in [1, 16, 256, 1024] {
            let target = ProxyTarget::parse_url("http://127.0.0.1:8002/").unwrap();
            let upstream = Upstream::new(
                &target,
                count as u32,
                Duration::from_secs(300),
                Duration::from_secs(5),
            );
            let mut peers = Vec::new();
            for index in 0..count {
                let (sender, peer) = live_sender().await;
                peers.push(peer);
                upstream.idle.lock().push_back(PooledConn {
                    sender: AnySender::H1(sender),
                    idle_since: if index < count / 2 {
                        Instant::now() - Duration::from_secs(600)
                    } else {
                        Instant::now()
                    },
                });
            }
            let fresh = count - count / 2;
            for remaining in (0..fresh).rev() {
                let (sender, was_reused) = upstream.checkout().await.unwrap();
                assert!(was_reused);
                assert!(sender.is_ready());
                assert_eq!(upstream.idle_count(), remaining);
            }
        }
    }

    #[test]
    fn https_target_enables_upstream_tls_with_authority_server_name() {
        let t = ProxyTarget::parse_url("https://backend.internal/api").unwrap();
        let u = Upstream::new(&t, 4, Duration::from_secs(30), Duration::from_secs(5));
        assert!(u.tls_config.is_some(), "https target dials TLS");
        assert!(
            u.tls_server_name.is_some(),
            "TLS upstream resolves an SNI server name"
        );

        // Plain http stays cleartext.
        let t2 = ProxyTarget::parse_url("http://127.0.0.1:8002/").unwrap();
        let u2 = Upstream::new(&t2, 4, Duration::from_secs(30), Duration::from_secs(5));
        assert!(u2.tls_config.is_none());
        assert!(u2.tls_server_name.is_none());
    }

    #[test]
    fn an_unusable_provider_returns_a_configuration_error() {
        // Local fixture only. Never replace the process-wide provider in a test.
        let mut empty = rustls::crypto::aws_lc_rs::default_provider();
        empty.cipher_suites.clear();
        assert!(builder_for_provider(Arc::new(empty)).is_err());
    }

    #[test]
    fn tls_client_configs_offer_only_the_selected_protocol() {
        ensure_crypto_provider();
        assert!(
            client_tls_config(false).unwrap().alpn_protocols.is_empty(),
            "the explicit https:// HTTP/1 arm must not negotiate h2"
        );
        assert_eq!(
            client_tls_config(true).unwrap().alpn_protocols,
            [b"h2".to_vec()],
            "h2s:// must offer exactly h2"
        );
        assert!(require_h2_alpn("backend.test", Some(b"h2")).is_ok());
        assert!(require_h2_alpn("backend.test", None).is_err());
        assert!(require_h2_alpn("backend.test", Some(b"http/1.1")).is_err());
    }

    #[test]
    fn mtls_h2_config_keeps_client_certificate_and_h2_alpn() {
        ensure_crypto_provider();
        let generated = rcgen::generate_simple_self_signed(vec!["client.test".to_string()])
            .expect("client certificate");
        let unique = format!(
            "hj-proxy-mtls-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let cert_path = std::env::temp_dir().join(format!("{unique}.cert.pem"));
        let key_path = std::env::temp_dir().join(format!("{unique}.key.pem"));
        std::fs::write(&cert_path, generated.cert.pem()).expect("write client cert");
        std::fs::write(&key_path, generated.signing_key.serialize_pem()).expect("write client key");

        let config = upstream_tls_config(None, Some(&cert_path), Some(&key_path), true)
            .expect("build mTLS h2 config");
        assert_eq!(config.alpn_protocols, [b"h2".to_vec()]);
        assert!(
            config.client_auth_cert_resolver.has_certs(),
            "adding h2 ALPN must retain the configured client certificate"
        );

        std::fs::remove_file(cert_path).expect("remove client cert");
        std::fs::remove_file(key_path).expect("remove client key");
    }

    #[test]
    fn configured_mtls_never_falls_back_to_anonymous_tls() {
        ensure_crypto_provider();
        let unique = format!(
            "hj-proxy-mtls-invalid-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let missing_cert = std::env::temp_dir().join(format!("{unique}.missing-cert.pem"));
        let missing_key = std::env::temp_dir().join(format!("{unique}.missing-key.pem"));
        assert!(
            upstream_tls_config(None, Some(&missing_cert), Some(&missing_key), false).is_err(),
            "missing configured credentials must fail instead of selecting anonymous HTTPS"
        );
        assert!(
            upstream_tls_config(None, Some(&missing_cert), None, false).is_err(),
            "a one-sided HTTPS identity must fail closed"
        );
        assert!(
            upstream_tls_config(None, None, Some(&missing_key), true).is_err(),
            "a one-sided h2s identity must fail closed"
        );
        let mut target = ProxyTarget::parse_url("https://127.0.0.1:9/").unwrap();
        target.client_cert_file = Some(missing_cert.clone());
        let upstream = Upstream::new(&target, 1, Duration::from_secs(1), Duration::from_secs(1));
        assert!(
            upstream.tls_config.as_ref().is_some_and(Result::is_err),
            "the pool must retain the credential error for every dial"
        );

        let bad_cert = std::env::temp_dir().join(format!("{unique}.bad-cert.pem"));
        let bad_key = std::env::temp_dir().join(format!("{unique}.bad-key.pem"));
        std::fs::write(&bad_cert, b"not a certificate").unwrap();
        std::fs::write(&bad_key, b"not a private key").unwrap();
        assert!(
            upstream_tls_config(None, Some(&bad_cert), Some(&bad_key), false).is_err(),
            "malformed HTTPS credentials must fail closed"
        );
        assert!(
            upstream_tls_config(None, Some(&bad_cert), Some(&bad_key), true).is_err(),
            "malformed h2s credentials must fail closed"
        );
        std::fs::remove_file(bad_cert).unwrap();
        std::fs::remove_file(bad_key).unwrap();

        assert!(
            upstream_tls_config(None, None, None, false).is_ok(),
            "HTTPS without configured credentials remains anonymous"
        );
        assert!(
            upstream_tls_config(None, None, None, true).is_ok(),
            "h2s without configured credentials remains anonymous"
        );
    }

    fn named_mtls_target(cert: std::path::PathBuf, key: std::path::PathBuf) -> ProxyTarget {
        let mut target = ProxyTarget::parse_url("https://127.0.0.1:9443/").unwrap();
        target.name = Some("named-mtls".into());
        target.max_conns = Some(4);
        target.keep_alive = Some(Duration::from_secs(30));
        target.connect_timeout = Some(Duration::from_secs(5));
        target.client_cert_file = Some(cert);
        target.client_key_file = Some(key);
        target
    }

    fn target_upstream(proxy: &Proxy, target: &ProxyTarget) -> Arc<Upstream> {
        proxy
            .pool()
            .get_or_create(
                target,
                target.max_conns.unwrap(),
                target.keep_alive.unwrap(),
                target.connect_timeout.unwrap(),
            )
            .unwrap()
    }

    #[test]
    fn credential_paths_are_part_of_pool_identity() {
        ensure_crypto_provider();
        let first = named_mtls_target(
            "/tmp/hj-proxy-first-client.pem".into(),
            "/tmp/hj-proxy-first-key.pem".into(),
        );
        let second = named_mtls_target(
            "/tmp/hj-proxy-second-client.pem".into(),
            "/tmp/hj-proxy-second-key.pem".into(),
        );
        let proxy = Proxy::new();
        let first_upstream = target_upstream(&proxy, &first);
        let second_upstream = target_upstream(&proxy, &second);
        assert!(!Arc::ptr_eq(&first_upstream, &second_upstream));
        assert_eq!(proxy.pool().len(), 2);
    }

    #[test]
    fn configured_identity_is_reloaded_each_generation_at_the_same_paths() {
        ensure_crypto_provider();
        let generated = rcgen::generate_simple_self_signed(vec!["client.test".to_string()])
            .expect("client certificate");
        let unique = format!(
            "hj-proxy-mtls-reload-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let cert_path = std::env::temp_dir().join(format!("{unique}.cert.pem"));
        let key_path = std::env::temp_dir().join(format!("{unique}.key.pem"));
        let write_valid = || {
            std::fs::write(&cert_path, generated.cert.pem()).unwrap();
            std::fs::write(&key_path, generated.signing_key.serialize_pem()).unwrap();
        };
        write_valid();

        let target = named_mtls_target(cert_path.clone(), key_path.clone());
        let first_proxy = Proxy::new();
        let valid = target_upstream(&first_proxy, &target);
        assert!(valid.tls_config.as_ref().is_some_and(Result::is_ok));

        std::fs::write(&cert_path, b"invalid rotated certificate").unwrap();
        std::fs::write(&key_path, b"invalid rotated key").unwrap();
        let invalid_proxy = first_proxy.next_generation([target.clone()]);
        let invalid = target_upstream(&invalid_proxy, &target);
        assert!(
            !Arc::ptr_eq(&valid, &invalid),
            "configured identities must not retain a stale upstream across reload"
        );
        assert!(invalid.tls_config.as_ref().is_some_and(Result::is_err));

        write_valid();
        let recovered_proxy = invalid_proxy.next_generation([target.clone()]);
        let recovered = target_upstream(&recovered_proxy, &target);
        assert!(!Arc::ptr_eq(&invalid, &recovered));
        assert!(recovered.tls_config.as_ref().is_some_and(Result::is_ok));

        std::fs::remove_file(cert_path).unwrap();
        std::fs::remove_file(key_path).unwrap();
    }

    #[test]
    fn anonymous_tls_pool_is_retained_across_generation() {
        let mut target = ProxyTarget::parse_url("https://127.0.0.1:9443/").unwrap();
        target.name = Some("anonymous-tls".into());
        target.max_conns = Some(4);
        target.keep_alive = Some(Duration::from_secs(30));
        target.connect_timeout = Some(Duration::from_secs(5));
        let proxy = Proxy::new();
        let before = target_upstream(&proxy, &target);
        let next = proxy.next_generation([target.clone()]);
        let after = target_upstream(&next, &target);
        assert!(Arc::ptr_eq(&before, &after));
    }

    #[test]
    fn valid_mtls_identity_builds_for_https_and_h2s() {
        ensure_crypto_provider();
        let generated = rcgen::generate_simple_self_signed(vec!["client.test".to_string()])
            .expect("client certificate");
        let unique = format!(
            "hj-proxy-mtls-valid-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let cert_path = std::env::temp_dir().join(format!("{unique}.cert.pem"));
        let key_path = std::env::temp_dir().join(format!("{unique}.key.pem"));
        std::fs::write(&cert_path, generated.cert.pem()).unwrap();
        std::fs::write(&key_path, generated.signing_key.serialize_pem()).unwrap();

        let https = upstream_tls_config(None, Some(&cert_path), Some(&key_path), false).unwrap();
        assert!(https.alpn_protocols.is_empty());
        assert!(https.client_auth_cert_resolver.has_certs());
        let h2s = upstream_tls_config(None, Some(&cert_path), Some(&key_path), true).unwrap();
        assert_eq!(h2s.alpn_protocols, [b"h2".to_vec()]);
        assert!(h2s.client_auth_cert_resolver.has_certs());

        std::fs::remove_file(cert_path).unwrap();
        std::fs::remove_file(key_path).unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn trusted_local_tls_fixture_negotiates_and_speaks_h2() {
        use http_body_util::{BodyExt, Empty, Full};
        use hyper_util::rt::{TokioExecutor, TokioIo};
        use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

        ensure_crypto_provider();
        let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("server certificate");
        let cert_der = generated.cert.der().clone();
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            generated.signing_key.serialize_der(),
        ));

        let mut server_config = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key_der)
        .expect("server TLS config");
        server_config.alpn_protocols = vec![b"h2".to_vec()];

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind TLS fixture");
        let addr = listener.local_addr().expect("fixture address");
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.expect("fixture accept");
            let tls = tokio_rustls::TlsAcceptor::from(Arc::new(server_config))
                .accept(tcp)
                .await
                .expect("server TLS handshake");
            let service = hyper::service::service_fn(|_req| async move {
                Ok::<_, std::convert::Infallible>(http::Response::new(Full::new(
                    bytes::Bytes::from_static(b"h2s-ok"),
                )))
            });
            let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(tls), service)
                .await;
        });

        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der).expect("trust fixture certificate");
        let client_config = with_upstream_alpn(
            rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
            true,
        );
        let tcp = tokio::net::TcpStream::connect(addr)
            .await
            .expect("connect TLS fixture");
        let tls = tokio_rustls::TlsConnector::from(Arc::new(client_config))
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .expect("verified TLS handshake");
        require_h2_alpn("localhost", tls.get_ref().1.alpn_protocol())
            .expect("fixture must negotiate h2");

        let target = ProxyTarget::parse_url(&format!("h2://{addr}")).unwrap();
        let upstream = Upstream::new(&target, 1, Duration::from_secs(5), Duration::from_secs(2));
        let mut sender = upstream.h2_handshake(tls).await.expect("h2 handshake");
        let body: OutBody = Empty::<bytes::Bytes>::new().map_err(|e| match e {}).boxed();
        let request = http::Request::builder()
            .method(http::Method::GET)
            .version(http::Version::HTTP_2)
            .uri("https://localhost/probe")
            .header(http::header::HOST, "localhost")
            .body(body)
            .unwrap();
        let response = sender.send_request(request).await.expect("h2 request");
        assert_eq!(
            response.into_body().collect().await.unwrap().to_bytes(),
            "h2s-ok"
        );

        drop(sender);
        server.abort();
        let _ = server.await;
    }

    #[tokio::test]
    async fn max_conns_semaphore_caps_concurrent_checkouts() {
        let t = ProxyTarget::parse_url("http://127.0.0.1:8002/").unwrap();
        // max_conns = 2, short acquire budget so the over-cap wait fails fast.
        let u = Upstream::new(&t, 2, Duration::from_secs(30), Duration::from_millis(50));
        let p1 = u.acquire().await;
        let p2 = u.acquire().await;
        assert!(
            p1.is_some() && p2.is_some(),
            "first max_conns permits acquire"
        );
        assert!(
            u.acquire().await.is_none(),
            "an over-cap acquire is refused (caller 503s)"
        );
        drop(p1);
        assert!(
            u.acquire().await.is_some(),
            "a freed slot can be re-acquired"
        );
        drop(p2);
    }

    #[test]
    fn circuit_breaker_trips_at_threshold_and_resets_on_success() {
        let t = ProxyTarget::parse_url("http://127.0.0.1:8002/").unwrap();
        let u = Upstream::new(&t, 4, Duration::from_secs(30), Duration::from_secs(5));
        assert_eq!(
            u.breaker_gate(),
            BreakerGate::Closed,
            "breaker starts closed"
        );
        // Failures below the threshold keep it closed.
        for _ in 0..CB_THRESHOLD - 1 {
            u.note_dial_failure();
        }
        assert_eq!(
            u.breaker_gate(),
            BreakerGate::Closed,
            "stays closed below threshold"
        );
        // Reaching the threshold opens it (fast-fail without dialing).
        u.note_dial_failure();
        assert_eq!(
            u.breaker_gate(),
            BreakerGate::Open,
            "opens at the failure threshold"
        );
        // A successful dial closes it and clears the counter.
        u.note_dial_success();
        assert_eq!(
            u.breaker_gate(),
            BreakerGate::Closed,
            "success closes the breaker"
        );
        assert_eq!(*u.fail_count.lock(), 0);
    }

    #[test]
    fn circuit_breaker_half_open_admits_exactly_one_trial() {
        let t = ProxyTarget::parse_url("http://127.0.0.1:8002/").unwrap();
        let u = Upstream::new(&t, 4, Duration::from_secs(30), Duration::from_secs(5));
        for _ in 0..CB_THRESHOLD {
            u.note_dial_failure();
        }
        assert_eq!(u.breaker_gate(), BreakerGate::Open, "tripped");
        // Simulate the open window having elapsed (without sleeping).
        u.open_until.store(1, Ordering::Release);
        // The first checkout after the window is the single half-open trial (reads closed)...
        assert!(
            matches!(u.breaker_gate(), BreakerGate::HalfOpenTrial(_)),
            "half-open admits exactly one trial dial"
        );
        // ...and the window is RE-ARMED, so concurrent/subsequent checkouts stay fast-failed
        // instead of a herd all dialing the still-dead upstream.
        assert_eq!(
            u.breaker_gate(),
            BreakerGate::Open,
            "subsequent checkouts stay open until the trial resolves"
        );
        assert_eq!(u.breaker_gate(), BreakerGate::Open, "still open");
        // A successful trial closes the breaker.
        u.note_dial_success();
        assert_eq!(
            u.breaker_gate(),
            BreakerGate::Closed,
            "trial success closes the breaker"
        );
    }

    #[test]
    fn breaker_gate_marks_the_half_open_trial_for_fresh_dial() {
        // #628: checkout() must distinguish the trial from a closed breaker
        // so it dials fresh instead of consuming the trial on idle reuse.
        let t = ProxyTarget::parse_url("http://127.0.0.1:8002/").unwrap();
        let u = Upstream::new(&t, 4, Duration::from_secs(30), Duration::from_secs(5));
        assert_eq!(u.breaker_gate(), BreakerGate::Closed);
        for _ in 0..CB_THRESHOLD {
            u.note_dial_failure();
        }
        assert_eq!(u.breaker_gate(), BreakerGate::Open);
        u.open_until.store(1, Ordering::Release);
        assert!(matches!(u.breaker_gate(), BreakerGate::HalfOpenTrial(_)));
        assert_eq!(u.breaker_gate(), BreakerGate::Open);
    }

    /// When a dial fails while another succeeds, either may count second. The breaker must not
    /// stay open without a failure on record.
    #[test]
    fn a_success_during_the_last_failure_cannot_leave_the_breaker_open() {
        use std::sync::atomic::AtomicUsize;
        let t = ProxyTarget::parse_url("http://127.0.0.1:8002/").unwrap();
        let u = Upstream::new(&t, 4, Duration::from_secs(30), Duration::from_secs(5));
        let (round, done) = (AtomicUsize::new(0), AtomicUsize::new(0));
        let wait_for = |counter: &AtomicUsize, value| {
            while counter.load(Ordering::Acquire) < value {
                std::thread::yield_now();
            }
        };
        std::thread::scope(|scope| {
            scope.spawn(|| {
                for i in 1.. {
                    wait_for(&round, i);
                    if round.load(Ordering::Acquire) == usize::MAX {
                        return;
                    }
                    u.note_dial_success();
                    done.store(i, Ordering::Release);
                }
            });
            let start = Instant::now();
            let mut stuck = 0;
            for i in 1.. {
                if start.elapsed() > Duration::from_millis(200) {
                    break;
                }
                for _ in 1..CB_THRESHOLD {
                    u.note_dial_failure();
                }
                round.store(i, Ordering::Release);
                for _ in 0..i % 64 {
                    std::hint::spin_loop();
                }
                u.note_dial_failure();
                wait_for(&done, i);
                let open = u.breaker_gate() != BreakerGate::Closed;
                stuck += usize::from(open && *u.fail_count.lock() == 0);
                u.note_dial_success();
            }
            round.store(usize::MAX, Ordering::Release);
            assert_eq!(stuck, 0, "open without a failure on record");
        });
    }

    /// A trial says nothing when there was no capacity to dial. The next one must not have to
    /// wait for the whole window.
    #[tokio::test]
    async fn a_half_open_trial_that_could_not_dial_is_repeated_soon() {
        let mut target = ProxyTarget::parse_url("h2://127.0.0.1:1").unwrap();
        target.name = Some("app".into());
        for path in ["ordinary", "retry", "dedicated", "shared", "websocket"] {
            for own_share in [false, true] {
                let proxy = Proxy::new();
                let mut target = target.clone();
                target.http2 = path != "websocket";
                target.max_conns = Some(4);
                target.keep_alive = Some(Duration::from_secs(5));
                target.connect_timeout = Some(Duration::from_secs(5));
                let (up, _) = proxy
                    .pool()
                    .select(
                        &target,
                        4,
                        Duration::from_secs(5),
                        Duration::from_secs(5),
                        None,
                    )
                    .unwrap();
                for _ in 0..CB_THRESHOLD {
                    up.note_dial_failure();
                }
                up.open_until.store(1, Ordering::Release);
                let held = own_share.then(|| {
                    let all = MAX_DIALS_PER_UPSTREAM as u32;
                    up.dials.try_acquire_many(all).unwrap()
                });
                let budget = Arc::new(Semaphore::new(usize::from(own_share)));
                let before = now_epoch_ms();
                let refused = TEST_DIAL_BUDGET
                    .scope(budget, async {
                        match path {
                            "ordinary" => up.checkout().await.is_err(),
                            "retry" => up.checkout_fresh().await.is_err(),
                            "dedicated" => up.checkout_dedicated().await.is_err(),
                            "shared" => up.shared_rpc_session(None).await.is_err(),
                            _ => {
                                let ctx = crate::tests::ctx("192.0.2.1", false);
                                let request = http::Request::get("/socket")
                                    .header("connection", "upgrade")
                                    .header("upgrade", "websocket")
                                    .body(hj_core::empty_incoming())
                                    .unwrap();
                                let upgrade = proxy.proxy_websocket(&ctx, request, &target);
                                upgrade.await.is_err()
                            }
                        }
                    })
                    .await;
                drop(held);
                assert!(refused);
                let until = up.open_until.load(Ordering::Relaxed) - CB_TRIAL_RETRY_MS;
                assert!(
                    (before..=now_epoch_ms()).contains(&until),
                    "{path}, own share {own_share}: {until}, {before}"
                );
            }
        }
    }

    /// The window of a trial is shorter than a dial may take. That is on purpose: a trial that
    /// hangs must not keep the next one from finding the upstream back.
    #[tokio::test]
    async fn a_hanging_half_open_trial_does_not_hold_up_the_next() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let target = ProxyTarget::parse_url(&format!("h2://{address}")).unwrap();
        let up = Upstream::new(&target, 4, Duration::from_secs(30), Duration::from_secs(5));
        for _ in 0..CB_THRESHOLD {
            up.note_dial_failure();
        }
        up.open_until.store(1, Ordering::Release);
        let hanging = tokio::spawn({
            let up = up.clone();
            async move { up.shared_rpc_session(None).await.is_ok() }
        });
        let _silent = listener.accept().await.unwrap();
        assert!(matches!(up.checkout().await, Err(ProxyError::CircuitOpen)));
        up.open_until.store(1, Ordering::Release);
        assert!(up.checkout().await.is_ok());
        assert!(!hanging.is_finished());
        assert_eq!(up.breaker_gate(), BreakerGate::Closed);
        hanging.abort();
    }

    /// Giving back a capacity-starved half-open trial must only shorten the window armed by that
    /// trial, not trim a fresher open window set by an overlapping real failure or a newer trial.
    #[test]
    fn half_open_trial_giveback_does_not_trim_overlapping_failure() {
        let target = ProxyTarget::parse_url("http://127.0.0.1:8002/").unwrap();
        let up = Upstream::new(&target, 4, Duration::from_secs(30), Duration::from_secs(5));
        for _ in 0..CB_THRESHOLD {
            up.note_dial_failure();
        }
        up.open_until.store(1, Ordering::Release);
        let gate = up.breaker_gate();
        assert!(matches!(gate, BreakerGate::HalfOpenTrial(_)));
        // An overlapping real dial fails and pushes open_until forward (simulated +15 s).
        let fresher = now_epoch_ms() + CB_HALF_OPEN_AFTER_MS + 5_000;
        up.open_until.store(fresher, Ordering::Release);
        let _: Result<(), ProxyError> = up.account_dial(gate, Err(ProxyError::DialBusy));
        assert_eq!(
            up.open_until.load(Ordering::Acquire),
            fresher,
            "stale give-back must not shorten a fresher open window"
        );
    }

    #[test]
    fn upstream_has_response_head_timeout() {
        let t = ProxyTarget::parse_url("http://127.0.0.1:8002/").unwrap();
        let u = Upstream::new(&t, 4, Duration::from_secs(30), Duration::from_secs(5));
        // SEC3: a non-zero response-head timeout bounds a hung upstream.
        assert!(u.response_timeout() >= Duration::from_secs(1));
    }
}

#[cfg(test)]
#[path = "websocket_transport_tests.rs"]
mod websocket_transport_tests;
