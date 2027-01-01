//! Kernel-TLS (kTLS) for the monoio io_uring TLS path, **with TLS 1.3 KeyUpdate
//! handling** so it survives a mid-stream rekey instead of dropping the connection.
//! Compiled only with `--features ktls`; runtime policy is `--ktls=auto|on|off`.
//!
//! Flow: a per-connection [`hj_tls`] `KeyLog` captures this connection's raw TLS 1.3
//! traffic secrets during the handshake (rustls only surfaces them via `KeyLog`, and
//! `dangerous_extract_secrets` — which the previous draft used — both consumes the
//! connection AND yields key+iv only, not the secret needed to derive the next
//! generation). After the handshake we derive the AEAD key/iv from each secret
//! (HKDF-Expand-Label, RFC 8446 §7.1, via aws-lc-rs — already the rustls provider),
//! program the kernel socket (`TCP_ULP=tls` + `TLS_TX`/`TLS_RX`), and serve H1/H2 as
//! plaintext over the raw fd (kernel encrypt/decrypt). H1 file bodies additionally use
//! `sendfile(2)`, so a NIC with TLS TX offload can consume the pinned page-cache/static
//! file range without copying it through userspace. The drained post-handshake
//! plaintext is handed to the serve loop as a prefix, so the kernel RX resumes at the
//! correct record sequence.
//!
//! **KeyUpdate:** the kernel surfaces a post-handshake non-application-data record as a
//! `recvmsg` control message that a plain read returns as `EIO`. [`KtlsStream`] catches
//! that, reads the record type, and: on an Alert/close_notify closes; on a Handshake
//! KeyUpdate derives the next RX traffic secret (`HKDF-Expand-Label(secret,"traffic
//! upd")`) and re-programs `TLS_RX` (sequence resets to 0). If the peer set
//! `update_requested`, we reply with our own KeyUpdate (a handshake record sent via
//! `sendmsg` + `TLS_SET_RECORD_TYPE`) and re-key `TLS_TX`. This is the per-RFC behaviour,
//! so a rekey no longer terminates the connection.
//!
//! Only TLS 1.3 is kTLS-upgraded; a TLS 1.2 connection (no KeyUpdate, different key
//! schedule) falls back to the userspace path in `handle_tls_bridged`.

use std::io;
use std::os::fd::{AsRawFd, RawFd};
use std::rc::Rc;
use std::sync::Mutex;

use aws_lc_rs::hkdf::{Algorithm, HKDF_SHA256, HKDF_SHA384, KeyType, Prk};
use ktls_sys::bindings as kb;
use monoio::BufResult;
use monoio::buf::{IoBuf, IoBufMut, IoVecBuf, IoVecBufMut};
use monoio::io::{AsyncReadRent, AsyncWriteRent, Splitable};
use rustls::{CipherSuite, KeyLog, SupportedCipherSuite};

// ── setsockopt / cmsg constants ───────────────────────────────────────────────
const SOL_TCP: libc::c_int = 6;
const TCP_ULP: libc::c_int = 31;
const SOL_TLS: libc::c_int = 282;
const TLS_TX: libc::c_int = 1;
const TLS_RX: libc::c_int = 2;
/// SOL_TLS cmsg type for `sendmsg` to set the emitted record's content type.
const TLS_SET_RECORD_TYPE: libc::c_int = 1;

/// TLS record content types.
const CONTENT_ALERT: u8 = 21;
const CONTENT_HANDSHAKE: u8 = 22;
/// TLS 1.3 `close_notify` alert payload: warning (1), close_notify (0) (RFC 8446 §6.1).
const CLOSE_NOTIFY_ALERT: [u8; 2] = [1, 0];
/// Maximum time kTLS `shutdown()` waits for TX send-buffer space to emit `close_notify`.
/// Matches H1's `LINGER_TIME` and H2's `FINAL_FLUSH_TIMEOUT` so a slow reader draining a
/// large response still gets a clean `close_notify`, while a stalled 0-window peer cannot
/// hang connection teardown indefinitely.
const CLOSE_NOTIFY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
/// TLS 1.3 post-handshake handshake message type for KeyUpdate.
const HS_KEY_UPDATE: u8 = 24;
/// KeyUpdate.request_update value.
const UPDATE_NOT_REQUESTED: u8 = 0;
const UPDATE_REQUESTED: u8 = 1;

/// TLS 1.3 version number for the kernel `tls_crypto_info` (major 3, minor 4).
const TLS_1_3_VERSION: u16 = 0x0304;

// ── per-connection secret capture ─────────────────────────────────────────────

/// rustls `KeyLog` that captures THIS connection's TLS 1.3 application traffic secrets
/// (`CLIENT_TRAFFIC_SECRET_0` = our RX, `SERVER_TRAFFIC_SECRET_0` = our TX). One instance
/// per connection (installed on a per-connection `ServerConfig`), so there is no
/// cross-connection race and no need to correlate by client_random.
#[derive(Debug, Default)]
pub(crate) struct ConnKeyLog {
    inner: Mutex<KeyLogState>,
}

#[derive(Debug, Default)]
struct KeyLogState {
    rx: Option<Vec<u8>>,
    tx: Option<Vec<u8>>,
}

impl ConnKeyLog {
    /// The captured (rx_secret, tx_secret) once the handshake has logged both.
    pub(crate) fn secrets(&self) -> Option<(Vec<u8>, Vec<u8>)> {
        let g = self.inner.lock().unwrap();
        Some((g.rx.clone()?, g.tx.clone()?))
    }
}

impl KeyLog for ConnKeyLog {
    fn will_log(&self, label: &str) -> bool {
        label == "CLIENT_TRAFFIC_SECRET_0" || label == "SERVER_TRAFFIC_SECRET_0"
    }
    fn log(&self, label: &str, _client_random: &[u8], secret: &[u8]) {
        let mut g = self.inner.lock().unwrap();
        match label {
            "CLIENT_TRAFFIC_SECRET_0" => g.rx = Some(secret.to_vec()),
            "SERVER_TRAFFIC_SECRET_0" => g.tx = Some(secret.to_vec()),
            _ => {}
        }
    }
}

// ── cipher suite parameters ───────────────────────────────────────────────────

#[derive(Clone, Copy)]
enum SuiteKind {
    Aes128Gcm,
    Aes256Gcm,
    Chacha20Poly1305,
}

impl SuiteKind {
    fn from_suite(s: SupportedCipherSuite) -> Option<Self> {
        match s.suite() {
            CipherSuite::TLS13_AES_128_GCM_SHA256 => Some(Self::Aes128Gcm),
            CipherSuite::TLS13_AES_256_GCM_SHA384 => Some(Self::Aes256Gcm),
            CipherSuite::TLS13_CHACHA20_POLY1305_SHA256 => Some(Self::Chacha20Poly1305),
            _ => None, // TLS 1.2 or unknown: caller falls back to userspace TLS
        }
    }
    fn hkdf_alg(self) -> Algorithm {
        match self {
            Self::Aes256Gcm => HKDF_SHA384,
            Self::Aes128Gcm | Self::Chacha20Poly1305 => HKDF_SHA256,
        }
    }
    fn hash_len(self) -> usize {
        match self {
            Self::Aes256Gcm => 48,
            _ => 32,
        }
    }
    fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::Chacha20Poly1305 => 32,
        }
    }
}

// ── HKDF-Expand-Label (RFC 8446 §7.1) ─────────────────────────────────────────

struct OkmLen(usize);
impl KeyType for OkmLen {
    fn len(&self) -> usize {
        self.0
    }
}

fn hkdf_expand_label(alg: Algorithm, secret: &[u8], label: &[u8], out_len: usize) -> Vec<u8> {
    let prk = Prk::new_less_safe(alg, secret);
    // struct HkdfLabel { uint16 length; opaque label<7..255>; opaque context<0..255>; }
    // label is "tls13 " + `label`; context is empty for key/iv/"traffic upd".
    let mut full = Vec::with_capacity(6 + label.len());
    full.extend_from_slice(b"tls13 ");
    full.extend_from_slice(label);
    let mut info = Vec::with_capacity(3 + full.len() + 1);
    info.extend_from_slice(&(out_len as u16).to_be_bytes());
    info.push(full.len() as u8);
    info.extend_from_slice(&full);
    info.push(0); // empty context
    let mut out = vec![0u8; out_len];
    prk.expand(&[info.as_slice()], OkmLen(out_len))
        .and_then(|okm| okm.fill(&mut out))
        .expect("HKDF-Expand-Label");
    out
}

/// Next-generation application traffic secret: `HKDF-Expand-Label(secret,"traffic upd","",Hash.length)`.
fn next_traffic_secret(kind: SuiteKind, secret: &[u8]) -> Vec<u8> {
    hkdf_expand_label(kind.hkdf_alg(), secret, b"traffic upd", kind.hash_len())
}

// ── program a kernel TLS key from a traffic secret ────────────────────────────

fn setsockopt(
    fd: RawFd,
    level: libc::c_int,
    name: libc::c_int,
    val: *const libc::c_void,
    len: libc::socklen_t,
) -> io::Result<()> {
    // SAFETY: `val`/`len` describe a fully-initialized C struct on the caller's stack for
    // the duration of the (synchronous) call; the kernel copies it in.
    let rc = unsafe { libc::setsockopt(fd, level, name, val, len) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn crypto_info_header(cipher_type: u32) -> kb::tls_crypto_info {
    kb::tls_crypto_info {
        version: TLS_1_3_VERSION,
        cipher_type: cipher_type as u16,
    }
}

/// Whether `suite` is a TLS 1.3 cipher suite supported by our Linux kTLS upgrade path.
pub(crate) fn supports_suite(suite: SupportedCipherSuite) -> bool {
    SuiteKind::from_suite(suite).is_some()
}

/// Whether `secret` (a key-log traffic secret) derives exactly `key`/`iv`, the keys
/// rustls is CURRENTLY using. A TLS 1.3 KeyUpdate that rustls processed during the
/// handshake rotates its keys past the logged secret; programming the kernel from the
/// stale secret would then fail every following record.
pub(crate) fn secret_derives(
    suite: SupportedCipherSuite,
    secret: &[u8],
    key: &[u8],
    iv: &[u8],
) -> bool {
    let Some(kind) = SuiteKind::from_suite(suite) else {
        return false;
    };
    let alg = kind.hkdf_alg();
    hkdf_expand_label(alg, secret, b"key", kind.key_len()) == key
        && hkdf_expand_label(alg, secret, b"iv", 12) == iv
}

/// The AEAD key and IV of an extracted rustls traffic secret.
pub(crate) fn traffic_key_iv(s: &rustls::ConnectionTrafficSecrets) -> Option<(&[u8], &[u8])> {
    use rustls::ConnectionTrafficSecrets as T;
    match s {
        T::Aes128Gcm { key, iv } | T::Aes256Gcm { key, iv } | T::Chacha20Poly1305 { key, iv } => {
            Some((key.as_ref(), iv.as_ref()))
        }
        _ => None,
    }
}

/// Derive key+iv from `secret` for `kind` and install it on `fd` for `direction`
/// (`TLS_TX`/`TLS_RX`) at record sequence `seq` (0 after a handshake or a KeyUpdate).
fn set_tls_key(
    fd: RawFd,
    direction: libc::c_int,
    kind: SuiteKind,
    secret: &[u8],
    seq: u64,
) -> io::Result<()> {
    let alg = kind.hkdf_alg();
    let key = hkdf_expand_label(alg, secret, b"key", kind.key_len());
    let iv = hkdf_expand_label(alg, secret, b"iv", 12); // TLS 1.3 nonce length
    let rec_seq = seq.to_be_bytes();
    match kind {
        SuiteKind::Aes128Gcm => {
            let ci = kb::tls12_crypto_info_aes_gcm_128 {
                info: crypto_info_header(kb::TLS_CIPHER_AES_GCM_128),
                iv: iv[4..12].try_into().unwrap(),
                key: key[..16].try_into().unwrap(),
                salt: iv[0..4].try_into().unwrap(),
                rec_seq,
            };
            setsockopt(
                fd,
                SOL_TLS,
                direction,
                &ci as *const _ as *const _,
                std::mem::size_of_val(&ci) as _,
            )
        }
        SuiteKind::Aes256Gcm => {
            let ci = kb::tls12_crypto_info_aes_gcm_256 {
                info: crypto_info_header(kb::TLS_CIPHER_AES_GCM_256),
                iv: iv[4..12].try_into().unwrap(),
                key: key[..32].try_into().unwrap(),
                salt: iv[0..4].try_into().unwrap(),
                rec_seq,
            };
            setsockopt(
                fd,
                SOL_TLS,
                direction,
                &ci as *const _ as *const _,
                std::mem::size_of_val(&ci) as _,
            )
        }
        SuiteKind::Chacha20Poly1305 => {
            let ci = kb::tls12_crypto_info_chacha20_poly1305 {
                info: crypto_info_header(kb::TLS_CIPHER_CHACHA20_POLY1305),
                iv: iv[..12].try_into().unwrap(), // full 12-byte nonce, no salt
                key: key[..32].try_into().unwrap(),
                salt: kb::__IncompleteArrayField::new(),
                rec_seq,
            };
            setsockopt(
                fd,
                SOL_TLS,
                direction,
                &ci as *const _ as *const _,
                std::mem::size_of_val(&ci) as _,
            )
        }
    }
}

// ── sending a non-application-data record (our KeyUpdate reply) ────────────────

// cmsg components are aligned to libc::c_long.
#[cfg_attr(target_pointer_width = "32", repr(C, align(4)))]
#[cfg_attr(target_pointer_width = "64", repr(C, align(8)))]
struct Cmsg<const N: usize> {
    hdr: libc::cmsghdr,
    data: [u8; N],
}

/// Attempt to emit `payload` as one atomic TLS record of `content_type` over the kTLS
/// socket `fd` (`sendmsg` with a `TLS_SET_RECORD_TYPE` control message), retrying only
/// `EINTR`. The kernel AEAD-encrypts it with the current TX key.
/// Returns `WouldBlock` immediately on `EAGAIN` so callers can either fail fast (KeyUpdate
/// under `LocalRekeyLock`) or drop the lock and await writability (`close_notify`).
fn try_send_record(fd: RawFd, content_type: u8, payload: &[u8]) -> io::Result<()> {
    let mut cmsg = Cmsg::<1> {
        hdr: libc::cmsghdr {
            cmsg_len: (std::mem::offset_of!(Cmsg::<1>, data) + 1) as _,
            cmsg_level: SOL_TLS,
            cmsg_type: TLS_SET_RECORD_TYPE,
        },
        data: [content_type],
    };
    let mut iov = libc::iovec {
        iov_base: payload.as_ptr() as *mut _,
        iov_len: payload.len(),
    };
    let msg = libc::msghdr {
        msg_name: std::ptr::null_mut(),
        msg_namelen: 0,
        msg_iov: &mut iov,
        msg_iovlen: 1,
        msg_control: &mut cmsg as *mut _ as *mut _,
        msg_controllen: cmsg.hdr.cmsg_len as _,
        msg_flags: 0,
    };
    retry_record_send_sync(payload.len(), || {
        // SAFETY: msg/iov/cmsg are valid for the synchronous sendmsg; payload outlives the call.
        let rc = unsafe { libc::sendmsg(fd, &msg, libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT) };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(rc as usize)
        }
    })
}

/// Emit `payload` as a TLS record of `content_type` over the kTLS socket `fd`, failing fast
/// on `EAGAIN` (used by `KeyUpdate` inside `KtlsReadHalf`, which holds `LocalRekeyLock`).
async fn send_record(fd: RawFd, content_type: u8, payload: &[u8]) -> io::Result<()> {
    try_send_record(fd, content_type, payload)
}

fn retry_record_send_sync(
    expected: usize,
    mut send: impl FnMut() -> io::Result<usize>,
) -> io::Result<()> {
    loop {
        match send() {
            Ok(n) if n == expected => return Ok(()),
            Ok(_) => {
                // Control records are atomic. Replaying a short record could
                // duplicate a handshake prefix under the old traffic key.
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "short kTLS control-record send",
                ));
            }
            Err(error) => {
                if error.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                if error.raw_os_error() == Some(libc::EAGAIN) {
                    // Never sleep across `.await` while holding the per-connection
                    // `rekey` mutex: on a split single-task HTTP/2 connection,
                    // `KtlsWriteHalf` awaits `rekey` outside `select!` while
                    // `KtlsReadHalf` is suspended, which would permanently deadlock
                    // the connection. Close cleanly on TX backpressure instead.
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "kTLS control record blocked by TX backpressure",
                    ));
                }
                return Err(error);
            }
        }
    }
}

#[cfg(test)]
async fn retry_record_send(
    expected: usize,
    send: impl FnMut() -> io::Result<usize>,
) -> io::Result<()> {
    retry_record_send_sync(expected, send)
}

/// Tracks bounded writability waits while flushing kTLS `close_notify` after a full
/// send buffer (`EAGAIN`). Uses `monoio::buf_ring::poll_writable_fd` (which handles Linux
/// io_uring `EPOLLRDHUP` via `epoll(EPOLLOUT)` fallback) and guards against tight spinning
/// if `POLLOUT` fires immediately while kTLS still needs space for a full TLS record.
struct CloseNotifyWait {
    deadline: std::time::Instant,
    immediate_polls: std::cell::Cell<u32>,
    backoff: std::cell::Cell<std::time::Duration>,
}

impl CloseNotifyWait {
    fn new(timeout: std::time::Duration) -> Self {
        Self {
            deadline: std::time::Instant::now() + timeout,
            immediate_polls: std::cell::Cell::new(0),
            backoff: std::cell::Cell::new(std::time::Duration::from_millis(1)),
        }
    }

    async fn wait(&self, fd: RawFd) -> io::Result<()> {
        let remaining = self
            .deadline
            .saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "kTLS close_notify timed out waiting for TX space",
            ));
        }
        let started = std::time::Instant::now();
        match monoio::time::timeout(remaining, monoio::buf_ring::poll_writable_fd(fd)).await {
            Ok(Ok(())) => {
                if started.elapsed() < std::time::Duration::from_micros(50) {
                    let polls = self.immediate_polls.get().saturating_add(1);
                    self.immediate_polls.set(polls);
                    if polls > 1 {
                        let left = self
                            .deadline
                            .saturating_duration_since(std::time::Instant::now());
                        if left.is_zero() {
                            return Err(io::Error::new(
                                io::ErrorKind::TimedOut,
                                "kTLS close_notify timed out waiting for TX space",
                            ));
                        }
                        let delay = self.backoff.get();
                        monoio::time::sleep(delay.min(left)).await;
                        self.backoff
                            .set((delay * 2).min(std::time::Duration::from_millis(10)));
                    }
                } else {
                    self.immediate_polls.set(0);
                    self.backoff.set(std::time::Duration::from_millis(1));
                }
                Ok(())
            }
            Ok(Err(_)) => {
                let left = self
                    .deadline
                    .saturating_duration_since(std::time::Instant::now());
                if left.is_zero() {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "kTLS close_notify timed out waiting for TX space",
                    ));
                }
                let delay = self.backoff.get();
                monoio::time::sleep(delay.min(left)).await;
                self.backoff
                    .set((delay * 2).min(std::time::Duration::from_millis(10)));
                Ok(())
            }
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "kTLS close_notify timed out waiting for TX space",
            )),
        }
    }
}

async fn send_close_notify_with<S, W, Fut>(mut try_send: S, mut wait_writable: W) -> io::Result<()>
where
    S: FnMut() -> io::Result<()>,
    W: FnMut() -> Fut,
    Fut: std::future::Future<Output = io::Result<()>>,
{
    loop {
        match try_send() {
            Ok(()) => return Ok(()),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
            Err(err) => return Err(err),
        }
        wait_writable().await?;
    }
}

async fn send_close_notify_locked<S, W, Fut>(
    rekey_lock: &LocalRekeyLock,
    mut try_send: S,
    mut wait_writable: W,
) -> io::Result<()>
where
    S: FnMut(RawFd) -> io::Result<()>,
    W: FnMut(RawFd) -> Fut,
    Fut: std::future::Future<Output = io::Result<()>>,
{
    loop {
        let fd = {
            let mut rekey = rekey_lock.lock().await;
            if rekey.close_notify_sent {
                return Ok(());
            }
            match try_send(rekey.fd) {
                Ok(()) => {
                    rekey.close_notify_sent = true;
                    return Ok(());
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => rekey.fd,
                Err(err) => return Err(err),
            }
            // Drop `LocalRekeyLock` before awaiting socket writability so `KtlsReadHalf`
            // can process inbound KeyUpdate / Alert records without deadlocking.
        };
        wait_writable(fd).await?;
    }
}

// ── per-connection rekey state ────────────────────────────────────────────────

/// Live kTLS key state for one connection. The current RX/TX traffic secrets are kept so a
/// KeyUpdate can derive the next generation. `fd` is the (kTLS-upgraded) socket.
struct RekeyState {
    fd: RawFd,
    kind: SuiteKind,
    rx_secret: Vec<u8>,
    tx_secret: Vec<u8>,
    key_updates: u32,
    close_notify_sent: bool,
    rx_closed: bool,
}

/// Cap per-connection TLS 1.3 KeyUpdate messages on kTLS to prevent unbounded
/// HKDF / setsockopt CPU floods (#1312).
const MAX_KTLS_KEY_UPDATES: u32 = 32;

impl RekeyState {
    /// Peer sent KeyUpdate: advance our RX secret and re-program `TLS_RX` (seq → 0).
    fn rekey_rx(&mut self) -> io::Result<()> {
        self.rx_secret = next_traffic_secret(self.kind, &self.rx_secret);
        set_tls_key(self.fd, TLS_RX, self.kind, &self.rx_secret, 0)
    }
    /// Advance our TX secret and re-program `TLS_TX` (seq → 0). Used when the peer's
    /// KeyUpdate requested we update in turn.
    fn rekey_tx(&mut self) -> io::Result<()> {
        self.tx_secret = next_traffic_secret(self.kind, &self.tx_secret);
        set_tls_key(self.fd, TLS_TX, self.kind, &self.tx_secret, 0)
    }
    /// Send our own KeyUpdate (request_update = not_requested) as a handshake record.
    async fn send_key_update(&self) -> io::Result<()> {
        // handshake: msg_type(24) + uint24 length(1) + body: request_update(1 byte)
        let body = [HS_KEY_UPDATE, 0, 0, 1, UPDATE_NOT_REQUESTED];
        send_record(self.fd, CONTENT_HANDSHAKE, &body).await
    }
}

/// Attach the Linux kernel `tls` ULP to `fd` before consuming the userspace rustls
/// session. Call this prior to `Stream::into_parts()` so non-`TCP_ESTABLISHED` sockets
/// (e.g. `TCP_CLOSE_WAIT` after a pipelined client `SHUT_WR`, which Linux rejects with
/// `ENOTCONN`) or unavailable kernel `tls` ULP can fall back losslessly to userspace TLS.
pub(crate) fn enable_tcp_ulp(fd: RawFd) -> io::Result<()> {
    setsockopt(fd, SOL_TCP, TCP_ULP, c"tls".as_ptr() as *const _, 3)
}

/// Upgrade `fd` (which already has `TCP_ULP = "tls"` attached via [`enable_tcp_ulp`])
/// to a kTLS socket (TX + RX) from the captured TLS 1.3 traffic secrets and return the
/// live [`RekeyState`]. `suite` must be a kTLS-supported TLS 1.3 suite.
///
/// `tx_seq`/`rx_seq` are the record sequence numbers the connection has reached for each
/// direction (from `dangerous_extract_secrets`) — non-zero on TX when rustls has already
/// emitted post-handshake records (e.g. NewSessionTickets) under the app key, and on RX when
/// the peer pipelined application data we drained. Programming the kernel at the true
/// sequence is what lets us keep session tickets enabled (vs. forcing them off to pin seq 0).
fn upgrade_server(
    fd: RawFd,
    kind: SuiteKind,
    rx_secret: Vec<u8>,
    rx_seq: u64,
    tx_secret: Vec<u8>,
    tx_seq: u64,
    peer_closed: bool,
) -> io::Result<RekeyState> {
    set_tls_key(fd, TLS_TX, kind, &tx_secret, tx_seq)?;
    set_tls_key(fd, TLS_RX, kind, &rx_secret, rx_seq)?;
    // Ensure the fd is non-blocking so the direct-write fast path (KtlsStream::write) can fall
    // back to the io_uring write on EAGAIN instead of blocking the core. Skip F_SETFL when the
    // accepted socket already has O_NONBLOCK.
    // SAFETY: plain fcntl on our owned socket fd.
    unsafe {
        let fl = libc::fcntl(fd, libc::F_GETFL);
        if fl >= 0 && (fl & libc::O_NONBLOCK) == 0 {
            let _ = libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK);
        }
    }
    Ok(RekeyState {
        fd,
        kind,
        rx_secret,
        tx_secret,
        key_updates: 0,
        close_notify_sent: false,
        rx_closed: peer_closed,
    })
}

// ── RX control-message handling ───────────────────────────────────────────────

enum RxControl {
    /// Control record consumed; the caller should retry the read.
    Continue,
    /// Peer sent an alert/close_notify; the connection is closed.
    Closed,
}

/// A plain read on a kTLS socket returned EIO because the next record is a non-application
/// record. Consume it via `recvmsg` (the record type is in a control message) and act on it.
async fn handle_rx_control(state: &mut RekeyState) -> io::Result<RxControl> {
    use nix::sys::socket::{
        ControlMessageOwned, MsgFlags, SockaddrStorage, TlsGetRecordType, recvmsg,
    };
    use std::io::IoSliceMut;

    let mut data = [0u8; 64]; // KeyUpdate is 5 bytes decrypted; alerts 2
    let mut iov = [IoSliceMut::new(&mut data)];
    let mut cmsg_space = nix::cmsg_space!(u8);
    let msg = loop {
        match recvmsg::<SockaddrStorage>(
            state.fd,
            &mut iov,
            Some(&mut cmsg_space),
            MsgFlags::empty(),
        ) {
            Ok(msg) => break msg,
            Err(nix::errno::Errno::EINTR) => continue,
            Err(err) => return Err(io::Error::from(err)),
        }
    };
    let n = msg.bytes;
    let record_type = msg.cmsgs().ok().and_then(|mut c| {
        c.find_map(|m| match m {
            ControlMessageOwned::TlsGetRecordType(t) => Some(t),
            _ => None,
        })
    });

    match record_type {
        Some(TlsGetRecordType::Alert) => {
            state.rx_closed = true;
            Ok(RxControl::Closed)
        }
        Some(TlsGetRecordType::Handshake) => {
            // Post-handshake handshake record: validate exact TLS 1.3 KeyUpdate
            // framing (RFC 8446 §4.6.3) and enforce per-connection cap (#1312).
            if n == 5
                && data[0] == HS_KEY_UPDATE
                && data[1..4] == [0, 0, 1]
                && matches!(data[4], UPDATE_NOT_REQUESTED | UPDATE_REQUESTED)
            {
                state.key_updates = state.key_updates.saturating_add(1);
                if state.key_updates > MAX_KTLS_KEY_UPDATES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "excessive TLS 1.3 KeyUpdate records",
                    ));
                }
                state.rekey_rx()?;
                if data[4] == UPDATE_REQUESTED && !state.close_notify_sent {
                    // RFC 8446 §4.6.3: we MUST send our own KeyUpdate (not_requested) before
                    // our next application data, then our TX key advances. Skip if we already
                    // sent close_notify (RFC 8446 §6.1 forbids records after close_notify).
                    state.send_key_update().await?;
                    state.rekey_tx()?;
                }
                Ok(RxControl::Continue)
            } else {
                Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "malformed or unexpected post-handshake TLS record",
                ))
            }
        }
        // ChangeCipherSpec (middlebox compat) / unknown: ignore and retry.
        _ => Ok(RxControl::Continue),
    }
}

// ── KtlsStream: a monoio stream over the kTLS-upgraded fd ──────────────────────

/// Wraps the raw monoio stream after the kTLS upgrade. Writes go straight to the kernel
/// (which encrypts); reads transparently consume + act on RX control records (KeyUpdate /
/// alert) so the H1/H2 serve loop only ever sees plaintext application data.
pub(crate) struct KtlsStream<S> {
    inner: S,
    rekey: RekeyState,
}

/// Zero-atomic single-threaded async lock for [`RekeyState`] on a monoio worker.
/// Uncontended writes acquire and release with a single `Cell<bool>` flip instead
/// of `tokio::sync::Mutex`'s atomic semaphore CAS.
struct LocalRekeyLock {
    locked: std::cell::Cell<bool>,
    waiter: std::cell::RefCell<Option<std::task::Waker>>,
    state: std::cell::RefCell<RekeyState>,
}

struct LocalRekeyGuard<'a> {
    lock: &'a LocalRekeyLock,
    guard: std::mem::ManuallyDrop<std::cell::RefMut<'a, RekeyState>>,
}

impl std::ops::Deref for LocalRekeyGuard<'_> {
    type Target = RekeyState;
    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl std::ops::DerefMut for LocalRekeyGuard<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guard
    }
}

impl Drop for LocalRekeyGuard<'_> {
    fn drop(&mut self) {
        // SAFETY: `guard` is dropped exactly once here before releasing `locked`.
        unsafe {
            std::mem::ManuallyDrop::drop(&mut self.guard);
        }
        self.lock.locked.set(false);
        if let Some(waker) = self.lock.waiter.borrow_mut().take() {
            waker.wake();
        }
    }
}

impl LocalRekeyLock {
    fn new(state: RekeyState) -> Self {
        Self {
            locked: std::cell::Cell::new(false),
            waiter: std::cell::RefCell::new(None),
            state: std::cell::RefCell::new(state),
        }
    }

    fn lock(&self) -> LocalRekeyLockFuture<'_> {
        LocalRekeyLockFuture {
            lock: self,
            queued: false,
        }
    }
}

struct LocalRekeyLockFuture<'a> {
    lock: &'a LocalRekeyLock,
    queued: bool,
}

impl<'a> std::future::Future for LocalRekeyLockFuture<'a> {
    type Output = LocalRekeyGuard<'a>;

    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        if !self.lock.locked.get() {
            if self.queued {
                self.queued = false;
                let _ = self.lock.waiter.borrow_mut().take();
            }
            self.lock.locked.set(true);
            let guard = std::mem::ManuallyDrop::new(self.lock.state.borrow_mut());
            std::task::Poll::Ready(LocalRekeyGuard {
                lock: self.lock,
                guard,
            })
        } else {
            // Only one waiter is kept: sound because the read and write halves are the
            // lock's only two holders, so at most one of them can ever be queued. Re-polling
            // the same queued future (e.g. inside `select!`/`join!`) updates its waker in place.
            if !self.queued {
                debug_assert!(
                    self.lock.waiter.borrow().is_none(),
                    "LocalRekeyLock has a third concurrent holder"
                );
                self.queued = true;
            }
            *self.lock.waiter.borrow_mut() = Some(cx.waker().clone());
            std::task::Poll::Pending
        }
    }
}

impl Drop for LocalRekeyLockFuture<'_> {
    fn drop(&mut self) {
        if self.queued {
            let _ = self.lock.waiter.borrow_mut().take();
        }
    }
}

/// Structurally split kTLS read half. The raw socket read half is independent;
/// the rekey gate serializes receive-side KeyUpdate processing with every TX
/// operation performed by [`KtlsWriteHalf`].
pub(crate) struct KtlsReadHalf<R> {
    inner: R,
    rekey: Rc<LocalRekeyLock>,
    rx_closed: bool,
}

/// Structurally split kTLS write half. Holding the rekey gate until a write
/// completes prevents a peer KeyUpdate from replacing TLS_TX while application
/// data is still being submitted with the previous generation.
pub(crate) struct KtlsWriteHalf<W> {
    inner: W,
    rekey: Rc<LocalRekeyLock>,
}

impl<S: AsRawFd> KtlsStream<S> {
    fn fd(&self) -> RawFd {
        self.inner.as_raw_fd()
    }
}

/// Build the kTLS stream: upgrade the fd (at the connection's current `rx_seq`/`tx_seq`) and
/// wrap `inner`. On upgrade error the caller must close (the fd was consumed into `inner`).
pub(crate) fn into_ktls_stream<S: AsRawFd>(
    inner: S,
    suite: SupportedCipherSuite,
    rx_secret: Vec<u8>,
    rx_seq: u64,
    tx_secret: Vec<u8>,
    tx_seq: u64,
    peer_closed: bool,
) -> io::Result<KtlsStream<S>> {
    let kind = SuiteKind::from_suite(suite)
        .ok_or_else(|| io::Error::new(io::ErrorKind::Other, "kTLS: unsupported cipher suite"))?;
    let fd = inner.as_raw_fd();
    let rekey = upgrade_server(fd, kind, rx_secret, rx_seq, tx_secret, tx_seq, peer_closed)?;
    Ok(KtlsStream { inner, rekey })
}

impl<S: AsyncReadRent + AsRawFd> AsyncReadRent for KtlsStream<S> {
    fn read<T: IoBufMut>(
        &mut self,
        buf: T,
    ) -> impl std::future::Future<Output = BufResult<usize, T>> {
        async move {
            if self.rekey.rx_closed {
                return (Ok(0), buf);
            }
            let mut buf = buf;
            loop {
                let (res, b) = self.inner.read(buf).await;
                buf = b;
                match res {
                    Ok(n) => return (Ok(n), buf),
                    Err(e) => {
                        if e.raw_os_error() == Some(libc::EIO) {
                            match handle_rx_control(&mut self.rekey).await {
                                Ok(RxControl::Continue) => continue,
                                Ok(RxControl::Closed) => {
                                    self.rekey.rx_closed = true;
                                    return (Ok(0), buf);
                                }
                                Err(e2) => return (Err(e2), buf),
                            }
                        }
                        return (Err(e), buf);
                    }
                }
            }
        }
    }

    fn readv<T: IoVecBufMut>(
        &mut self,
        buf: T,
    ) -> impl std::future::Future<Output = BufResult<usize, T>> {
        // Mirror scalar `read`: a kTLS post-handshake control record (TLS-1.3 KeyUpdate / alert)
        // surfaces as EIO on a plain readv too; consume + act on it (re-key / clean close) and
        // retry, so the serve loop only ever sees plaintext — rather than dropping the connection
        // on a legitimate RFC 8446 §4.6.3 KeyUpdate (#43). Same ownership rebind as `read`
        // (readv also consumes the buffer by value).
        async move {
            if self.rekey.rx_closed {
                return (Ok(0), buf);
            }
            let mut buf = buf;
            loop {
                let (res, b) = self.inner.readv(buf).await;
                buf = b;
                match res {
                    Ok(n) => return (Ok(n), buf),
                    Err(e) => {
                        if e.raw_os_error() == Some(libc::EIO) {
                            match handle_rx_control(&mut self.rekey).await {
                                Ok(RxControl::Continue) => continue,
                                Ok(RxControl::Closed) => {
                                    self.rekey.rx_closed = true;
                                    return (Ok(0), buf);
                                }
                                Err(e2) => return (Err(e2), buf),
                            }
                        }
                        return (Err(e), buf);
                    }
                }
            }
        }
    }
}

impl<S: AsyncWriteRent> AsyncWriteRent for KtlsStream<S> {
    /// On a kTLS socket the app writes PLAINTEXT (the kernel encrypts), so we can use a
    /// plain `write(2)` syscall — exactly what tokio does — instead of an io_uring write op.
    /// On loopback bulk transfer the syscall is faster than io_uring's submit→reap round-trip
    /// (io_uring's edge is hiding *blocking* I/O; a loopback write never blocks). The fd is
    /// O_NONBLOCK, so a full socket buffer returns EAGAIN and we fall back to the io_uring
    /// write (which waits via the ring without blocking the core).
    fn write<T: IoBuf>(
        &mut self,
        buf: T,
    ) -> impl std::future::Future<Output = BufResult<usize, T>> {
        async move {
            let fd = self.rekey.fd;
            let len = buf.bytes_init();
            if len == 0 {
                return (Ok(0), buf);
            }
            loop {
                // SAFETY: `buf` owns `len` initialized bytes at `read_ptr()` for this call.
                let n = unsafe { libc::write(fd, buf.read_ptr() as *const libc::c_void, len) };
                if n >= 0 {
                    return (Ok(n as usize), buf);
                }
                let err = io::Error::last_os_error();
                match err.raw_os_error() {
                    Some(libc::EINTR) => continue,
                    // On Linux EAGAIN == EWOULDBLOCK (same errno), so one arm covers both.
                    Some(libc::EAGAIN) => return self.inner.write(buf).await,
                    _ => return (Err(err), buf),
                }
            }
        }
    }
    fn writev<T: IoVecBuf>(
        &mut self,
        buf_vec: T,
    ) -> impl std::future::Future<Output = BufResult<usize, T>> {
        async move {
            let fd = self.rekey.fd;
            let iov_len = buf_vec.read_iovec_len();
            if iov_len == 0 {
                return (Ok(0), buf_vec);
            }
            let count = iov_len.min(1024) as libc::c_int;
            loop {
                // SAFETY: `buf_vec` owns `iov_len` valid `libc::iovec` descriptors for this call.
                let n = unsafe { libc::writev(fd, buf_vec.read_iovec_ptr(), count) };
                if n >= 0 {
                    return (Ok(n as usize), buf_vec);
                }
                let err = io::Error::last_os_error();
                match err.raw_os_error() {
                    Some(libc::EINTR) => continue,
                    Some(libc::EAGAIN) => return self.inner.writev(buf_vec).await,
                    _ => return (Err(err), buf_vec),
                }
            }
        }
    }
    fn flush(&mut self) -> impl std::future::Future<Output = io::Result<()>> {
        self.inner.flush()
    }
    fn shutdown(&mut self) -> impl std::future::Future<Output = io::Result<()>> {
        async move {
            if !self.rekey.close_notify_sent {
                let fd = self.rekey.fd;
                let wait = CloseNotifyWait::new(CLOSE_NOTIFY_TIMEOUT);
                send_close_notify_with(
                    || try_send_record(fd, CONTENT_ALERT, &CLOSE_NOTIFY_ALERT),
                    || wait.wait(fd),
                )
                .await?;
                self.rekey.close_notify_sent = true;
            }
            self.inner.shutdown().await
        }
    }
    fn shutdown_transport(&mut self) -> impl std::future::Future<Output = io::Result<()>> {
        self.inner.shutdown()
    }
}

impl<S: AsRawFd> AsRawFd for KtlsStream<S> {
    fn as_raw_fd(&self) -> RawFd {
        self.fd()
    }
}

impl<S: Splitable> Splitable for KtlsStream<S> {
    type OwnedRead = KtlsReadHalf<S::OwnedRead>;
    type OwnedWrite = KtlsWriteHalf<S::OwnedWrite>;

    fn into_split(self) -> (Self::OwnedRead, Self::OwnedWrite) {
        let (read, write) = self.inner.into_split();
        let rx_closed = self.rekey.rx_closed;
        let rekey = Rc::new(LocalRekeyLock::new(self.rekey));
        (
            KtlsReadHalf {
                inner: read,
                rekey: Rc::clone(&rekey),
                rx_closed,
            },
            KtlsWriteHalf {
                inner: write,
                rekey,
            },
        )
    }
}

impl<R: AsyncReadRent> AsyncReadRent for KtlsReadHalf<R> {
    fn read<T: IoBufMut>(
        &mut self,
        buf: T,
    ) -> impl std::future::Future<Output = BufResult<usize, T>> {
        async move {
            if self.rx_closed {
                return (Ok(0), buf);
            }
            let mut buf = buf;
            loop {
                let (result, returned) = self.inner.read(buf).await;
                buf = returned;
                match result {
                    Ok(n) => return (Ok(n), buf),
                    Err(error) if error.raw_os_error() == Some(libc::EIO) => {
                        let mut rekey = self.rekey.lock().await;
                        match handle_rx_control(&mut rekey).await {
                            Ok(RxControl::Continue) => continue,
                            Ok(RxControl::Closed) => {
                                self.rx_closed = true;
                                return (Ok(0), buf);
                            }
                            Err(control_error) => return (Err(control_error), buf),
                        }
                    }
                    Err(error) => return (Err(error), buf),
                }
            }
        }
    }

    fn readv<T: IoVecBufMut>(
        &mut self,
        buf: T,
    ) -> impl std::future::Future<Output = BufResult<usize, T>> {
        async move {
            if self.rx_closed {
                return (Ok(0), buf);
            }
            let mut buf = buf;
            loop {
                let (result, returned) = self.inner.readv(buf).await;
                buf = returned;
                match result {
                    Ok(n) => return (Ok(n), buf),
                    Err(error) if error.raw_os_error() == Some(libc::EIO) => {
                        let mut rekey = self.rekey.lock().await;
                        match handle_rx_control(&mut rekey).await {
                            Ok(RxControl::Continue) => continue,
                            Ok(RxControl::Closed) => {
                                self.rx_closed = true;
                                return (Ok(0), buf);
                            }
                            Err(control_error) => return (Err(control_error), buf),
                        }
                    }
                    Err(error) => return (Err(error), buf),
                }
            }
        }
    }
}

impl<W: AsyncWriteRent> AsyncWriteRent for KtlsWriteHalf<W> {
    fn write<T: IoBuf>(
        &mut self,
        buf: T,
    ) -> impl std::future::Future<Output = BufResult<usize, T>> {
        async move {
            let rekey = self.rekey.lock().await;
            let len = buf.bytes_init();
            if len == 0 {
                drop(rekey);
                return (Ok(0), buf);
            }
            loop {
                // SAFETY: `buf` owns `len` initialized bytes for this synchronous call.
                let n =
                    unsafe { libc::write(rekey.fd, buf.read_ptr() as *const libc::c_void, len) };
                if n >= 0 {
                    drop(rekey);
                    return (Ok(n as usize), buf);
                }
                let error = io::Error::last_os_error();
                match error.raw_os_error() {
                    Some(libc::EINTR) => continue,
                    Some(libc::EAGAIN) => break,
                    _ => {
                        drop(rekey);
                        return (Err(error), buf);
                    }
                }
            }
            let result = self.inner.write(buf).await;
            drop(rekey);
            result
        }
    }

    fn writev<T: IoVecBuf>(
        &mut self,
        buf: T,
    ) -> impl std::future::Future<Output = BufResult<usize, T>> {
        async move {
            let rekey = self.rekey.lock().await;
            let iov_len = buf.read_iovec_len();
            if iov_len == 0 {
                drop(rekey);
                return (Ok(0), buf);
            }
            let count = iov_len.min(1024) as libc::c_int;
            loop {
                // SAFETY: `buf` owns `iov_len` valid `libc::iovec` descriptors for this call.
                let n = unsafe { libc::writev(rekey.fd, buf.read_iovec_ptr(), count) };
                if n >= 0 {
                    drop(rekey);
                    return (Ok(n as usize), buf);
                }
                let error = io::Error::last_os_error();
                match error.raw_os_error() {
                    Some(libc::EINTR) => continue,
                    Some(libc::EAGAIN) => break,
                    _ => {
                        drop(rekey);
                        return (Err(error), buf);
                    }
                }
            }
            let result = self.inner.writev(buf).await;
            drop(rekey);
            result
        }
    }

    fn flush(&mut self) -> impl std::future::Future<Output = io::Result<()>> {
        async move {
            let rekey = self.rekey.lock().await;
            let result = self.inner.flush().await;
            drop(rekey);
            result
        }
    }

    fn shutdown(&mut self) -> impl std::future::Future<Output = io::Result<()>> {
        async move {
            let wait = CloseNotifyWait::new(CLOSE_NOTIFY_TIMEOUT);
            send_close_notify_locked(
                &self.rekey,
                |fd| try_send_record(fd, CONTENT_ALERT, &CLOSE_NOTIFY_ALERT),
                |fd| wait.wait(fd),
            )
            .await?;
            let rekey = self.rekey.lock().await;
            let result = self.inner.shutdown().await;
            drop(rekey);
            result
        }
    }

    fn shutdown_transport(&mut self) -> impl std::future::Future<Output = io::Result<()>> {
        async move {
            let rekey = self.rekey.lock().await;
            let result = self.inner.shutdown().await;
            drop(rekey);
            result
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn rotated_traffic_secret_is_detected_before_kernel_handoff() {
        let suite = rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256;
        let kind = super::SuiteKind::Aes128Gcm;
        let logged = vec![7u8; 32];
        let key = super::hkdf_expand_label(kind.hkdf_alg(), &logged, b"key", kind.key_len());
        let iv = super::hkdf_expand_label(kind.hkdf_alg(), &logged, b"iv", 12);
        assert!(super::secret_derives(suite, &logged, &key, &iv));
        // A KeyUpdate moves rustls one "traffic upd" generation past the logged secret.
        let next = super::next_traffic_secret(kind, &logged);
        let key1 = super::hkdf_expand_label(kind.hkdf_alg(), &next, b"key", kind.key_len());
        let iv1 = super::hkdf_expand_label(kind.hkdf_alg(), &next, b"iv", 12);
        assert!(!super::secret_derives(suite, &logged, &key1, &iv1));
    }
    use super::*;

    #[test]
    fn control_record_retries_eintr_and_fails_fast_on_eagain() {
        let mut runtime = crate::uring::build_core_runtime().unwrap();
        runtime.block_on(async {
            let mut attempts = 0;
            retry_record_send(5, || {
                attempts += 1;
                match attempts {
                    1 => Err(io::Error::from_raw_os_error(libc::EINTR)),
                    _ => Ok(5),
                }
            })
            .await
            .unwrap();
            assert_eq!(attempts, 2);
            assert_eq!(
                retry_record_send(5, || Err(io::Error::from_raw_os_error(libc::EAGAIN)))
                    .await
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::WouldBlock
            );
            assert_eq!(
                retry_record_send(5, || Ok(2)).await.unwrap_err().kind(),
                io::ErrorKind::WriteZero
            );
            assert_eq!(
                retry_record_send(5, || Err(io::Error::from_raw_os_error(libc::EPIPE)))
                    .await
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::BrokenPipe
            );
        });
    }

    #[test]
    fn close_notify_retries_eagain_drops_rekey_lock_and_sends_once() {
        let mut runtime = crate::uring::build_core_runtime().unwrap();
        runtime.block_on(async {
            let lock = Rc::new(LocalRekeyLock::new(RekeyState {
                fd: -1,
                kind: SuiteKind::Aes128Gcm,
                rx_secret: vec![1u8; 32],
                tx_secret: vec![2u8; 32],
                key_updates: 0,
                close_notify_sent: false,
                rx_closed: false,
            }));

            let sends = std::cell::Cell::new(0u32);
            let waits = std::cell::Cell::new(0u32);
            let lock_in_wait = Rc::clone(&lock);
            send_close_notify_locked(
                &lock,
                |_fd| {
                    let n = sends.get() + 1;
                    sends.set(n);
                    if n <= 2 {
                        Err(io::Error::new(io::ErrorKind::WouldBlock, "tx full"))
                    } else {
                        Ok(())
                    }
                },
                |_fd| {
                    let waits = &waits;
                    let lock_in_wait = Rc::clone(&lock_in_wait);
                    async move {
                        waits.set(waits.get() + 1);
                        // Must succeed without deadlocking: `LocalRekeyLock` is released
                        // while awaiting socket writability so `KtlsReadHalf` stays unblocked.
                        let guard = lock_in_wait.lock().await;
                        assert!(!guard.close_notify_sent);
                        drop(guard);
                        Ok(())
                    }
                },
            )
            .await
            .unwrap();
            assert_eq!(sends.get(), 3);
            assert_eq!(waits.get(), 2);
            assert!(lock.lock().await.close_notify_sent);

            // Second shutdown must be a no-op (never emit a duplicate close_notify).
            send_close_notify_locked(
                &lock,
                |_fd| panic!("close_notify must not be sent twice"),
                |_fd| async { Ok(()) },
            )
            .await
            .unwrap();
        });
    }

    #[test]
    fn local_rekey_lock_allows_repoll_and_cancellation() {
        use std::future::Future;
        use std::task::{Context, Poll, Waker};

        let lock = LocalRekeyLock::new(RekeyState {
            fd: -1,
            kind: SuiteKind::Aes128Gcm,
            rx_secret: vec![1u8; 32],
            tx_secret: vec![2u8; 32],
            key_updates: 0,
            close_notify_sent: false,
            rx_closed: false,
        });

        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);

        let guard = {
            let mut f = std::pin::pin!(lock.lock());
            match f.as_mut().poll(&mut cx) {
                Poll::Ready(g) => g,
                Poll::Pending => panic!("uncontended lock must be ready"),
            }
        };

        // Re-polling the same queued waiter (as happens inside `select!`/`join!`) must
        // update its waker cleanly without tripping the third-holder assertion, and dropping
        // it must clear the waiter slot so a subsequent waiter can queue.
        {
            let mut waiter = std::pin::pin!(lock.lock());
            assert!(waiter.as_mut().poll(&mut cx).is_pending());
            assert!(waiter.as_mut().poll(&mut cx).is_pending());
        }
        assert!(lock.waiter.borrow().is_none());

        let mut waiter2 = std::pin::pin!(lock.lock());
        assert!(waiter2.as_mut().poll(&mut cx).is_pending());
        drop(guard);
        assert!(waiter2.as_mut().poll(&mut cx).is_ready());
    }
}
