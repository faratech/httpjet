//! The [`Lsapi`] [`Handler`]: dispatch an HTTP request to lsphp over LSAPI and
//! stream the response back without buffering (`respBuffer = 0`).
//!
//! Flow per request:
//! 1. Resolve `SCRIPT_FILENAME` (caller-supplied) and build the CGI env.
//! 2. Enforce `max_body` from the declared `Content-Length` BEFORE acquiring a
//!    connection (early 413 with no pool churn).
//! 3. Acquire a pooled UDS connection and send a BEGIN_REQUEST packet whose
//!    `m_reqBodyLen` carries a CONCRETE length, then STREAM the raw body bytes
//!    after it (we do not buffer the whole body in RAM).
//!    - Content-Length present: split the conn and run a body-writer task and the
//!      response-reader task concurrently (full duplex; never await the writer
//!      before reading the first response packet — lsphp may reply before it has
//!      drained the body, and its write buffer can fill while we push).
//!    - No Content-Length (chunked): buffer-to-cap to learn the length, send it as
//!      a concrete `m_reqBodyLen` plus a synthetic `Content-Length` header, then
//!      write the buffered bytes.
//! 4. Read RESP_HEADER -> build `http::Response`. Then stream RESP_STREAM packets
//!    into a `Body::Stream` and terminate on RESP_END. STDERR_STREAM packets are
//!    routed to `tracing` (the error log).
//! 5. If the client disconnects mid-stream, the body exceeds the declared length
//!    mid-stream, or the body errors, the connection is ABANDONED: we shut down
//!    the write half (closing the socket write direction so lsphp's body read
//!    returns short and the request fails fast) and poison the guard so the
//!    socket is never re-pooled. We do NOT write an ABORT_REQUEST control frame
//!    into the raw body byte stream — lsphp reads the bytes after BEGIN_REQUEST
//!    as RAW body content (see `LSAPI_ReadReqBody_r` in vendor/lsapilib.c, which
//!    reads exactly `m_reqBodyLen` bytes straight off the fd) and has NO
//!    ABORT_REQUEST consumer, so such a frame would only splice 8 garbage bytes
//!    into the body PHP receives.
//!
//! ## Body-length contract (verified against vendor/lsapilib.c)
//! BEGIN_REQUEST declares a CONCRETE `m_reqBodyLen` and lsphp reads EXACTLY that
//! many raw bytes off the socket. The streaming pump therefore MUST write exactly
//! `body_len` bytes:
//!   - fewer (under-delivery): lsphp blocks on the missing bytes; we never finish
//!     the body cleanly, so we poison + shut the write half.
//!   - more (over-delivery): lsphp reads only `body_len` and treats the surplus as
//!     the next LSAPI packet -> protocol desync on a reused socket. We stop at
//!     `body_len` and poison.
//!
//! Only an exact match deposits the write half, and even then a connection that
//! carried body bytes is closed rather than re-pooled after RESP_END (#833): a
//! body tail the script left unread is parsed by lsphp as a new request, whose
//! response would otherwise reach the next request on the socket. Any body PHP
//! is not known to read whole is written through `ScannedBodyWriter`, and one
//! that holds a request lsphp could run is refused with 400 before that request
//! is sent.
//!
//! ## Retry contract
//! [`Lsapi::handle`] reports a request as non-replayable once any byte has been
//! committed to the wire (BEGIN_REQUEST flushed or any body byte sent). Failures
//! *before* the first flush (pool-acquire timeout, connect error, BEGIN_REQUEST
//! write/flush error) are REPLAYABLE: with a [`Monitor`] attached the handler
//! nudges a restart, briefly awaits recovery, clears the pool, and retries ONCE.
//! If the supervisor is in `Bad` (backoff) the handler fails fast with
//! [`HandlerError::ServiceUnavailable`] (503). Post-flush failures surface as a
//! poisoned connection + aborted body stream and are NEVER replayed.
//!
//! ## Hung-request handling (Tier 1)
//! When a `max_process_time` is configured, the response read enforces it as a
//! TOTAL wall-clock deadline (in addition to the per-read idle `read_timeout`).
//! On expiry the connection is poisoned, our side is closed, and a 504 is
//! returned; lsphp notices on its next socket write. The monitor provides Tier 2
//! (SIGTERM→SIGKILL + master restart) for a worker wedged past the grace window.

use std::borrow::Cow;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::Bytes;
use hj_core::channel::{Channel, Sender};
use http_body_util::combinators::BoxBody;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};

use hj_core::{Body, BoxError, Handler, HandlerError, Recycled, ReqCtx, Request, Response};

use crate::body_writer::{BodyWriteError, ScannedBodyWriter};
use crate::cgi::CgiEnvBuilder;
use crate::monitor::{InFlightGuard, Monitor};
use crate::pool::{DialAdmission, LsapiPool, ResponseBodyPath, ReturnGuard, TrialGuard};
#[cfg(test)]
use crate::proto::WireHeader;
use crate::proto::{
    ENDIAN_BIT, HOST_LSAPI_ENDIAN, LsapiFrame, PACKET_HEADER_LEN, PacketType, RespHeader,
    SpecialEnvType, VERSION_B0, VERSION_B1,
};
use crate::supervisor::WorkerState;

/// Cap on how long the handler waits for the worker to recover before retrying a
/// pre-flush failure (min of this and the pool's init timeout is used).
const RECOVERY_WAIT_CAP: Duration = Duration::from_secs(2);

/// How many times an idempotent request is retried on a pre-response reset (a
/// recycling worker). 2 retries = up to 3 dispatches; bounded so a sustained
/// backend struggle can't amplify load unboundedly.
const IDEMPOTENT_RETRY_MAX: u32 = 2;

/// Largest PHP/LSAPI response body the read path will collect INLINE (into a
/// `Body::Full`) from packets already buffered after the header read, instead of
/// spawning the streaming pump. Bounds the inline buffering; anything larger (or
/// not fully buffered yet) falls back to the streaming channel. 64 KiB covers the
/// vast majority of dynamic pages while keeping a hard ceiling on inline memory.
// (#317a) Buffered-only inline ceiling: a response FULLY buffered after the header
// read returns Body::Full with no Channel + spawned pump. 256 KiB covers real page
// renders (the old 64 KiB streamed every large render despite it being entirely in
// the reader buffer). Memory stays bounded because draining never waits (try_parse
// plus at most INLINE_FILL_READS non-blocking reads) — dispatch NEVER awaits
// un-buffered body bytes (see the D1 barrier contract) — and
// declared-length truncation/over-delivery enforcement applies to the inlined body
// exactly as before.
const INLINE_BODY_CAP: usize = 256 * 1024;

/// Non-blocking socket reads the inline drain may add to complete a buffered
/// response body (#987): each takes up to a 64 KiB read buffer's spare room, so
/// six cover INLINE_BODY_CAP behind the header read plus a trailing RESP_END.
const INLINE_FILL_READS: u32 = 6;

/// Largest single-chunk inline body copied out of its read buffer. A small copy
/// lands in a densely used size class and frees the pooled read buffer at once; a
/// larger body stays a zero-copy slice whose buffer returns to the pool when the
/// response is done (the page cache copies any body it keeps in RAM).
const INLINE_COPY_MAX: usize = 8 * 1024;

/// The first `len` bytes of `chunks` (`len` <= their total) as one `Bytes`.
fn inline_body(chunks: Vec<Bytes>, len: usize) -> Bytes {
    let mut chunks = chunks.into_iter();
    let Some(mut first) = chunks.next() else {
        return Bytes::new();
    };
    if first.len() >= len || chunks.as_slice().is_empty() {
        first.truncate(len);
        return if first.len() <= INLINE_COPY_MAX {
            Bytes::copy_from_slice(&first)
        } else {
            first
        };
    }
    let mut body = hj_core::recycle::take_sized_body(len);
    body.extend_from_slice(&first);
    for chunk in chunks {
        let take = (len - body.len()).min(chunk.len());
        body.extend_from_slice(chunk.get(..take).unwrap_or_default());
        if body.len() == len {
            break;
        }
    }
    hj_core::BODY_BUFS.freeze(body, hj_core::BODY_BUF_CAP)
}

/// Headers the pipeline typically adds to a PHP response after it is read.
const RESPONSE_HEADER_SLACK: usize = 12;

/// Short backoff before each idempotent-reset retry. During a recycle BURST the
/// first retry's fresh dial can ALSO re-hit a pool still mid-respawn; a brief pause
/// lets the recycle resolve / a fresh worker become available. Worst case
/// ~2×25ms = 50ms of added latency on a failing request.
const IDEMPOTENT_RETRY_BACKOFF: Duration = Duration::from_millis(25);
/// Largest POST body whose connection may be reused (#833): far below any sane
/// post_max_size, so PHP has always read it in full before the script runs.
const PREREAD_POST_MAX: i32 = 64 * 1024;

/// Largest POST body the on-core path sends itself. Well inside the default
/// AF_UNIX send buffer, so the body goes out in one write behind `BEGIN_REQUEST`
/// without lsphp having to read first.
pub const ONCORE_POST_MAX: usize = 16 * 1024;

/// Whether PHP reads a POST of this Content-Type in full at request start: any
/// non-empty media type except `multipart/*`, whose rfc1867 handler reads lazily
/// and may stop early. The media type is cut where PHP's sapi_activate cuts it
/// (`;`, `,`, space), plus tab, so both sides see the same type.
fn php_preread_content_type(value: &[u8]) -> bool {
    let value = value.trim_ascii_start();
    let end = value
        .iter()
        .position(|&b| matches!(b, b';' | b',' | b' ' | b'\t'))
        .unwrap_or(value.len());
    let (media, _) = value.split_at(end);
    !media.is_empty()
        && !media
            .get(..10)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"multipart/"))
}

/// Whether PHP reads this POST's `body_len`-byte body in full before the script runs
/// (the form handlers, or php_default_post_reader for any other type) while
/// enable_post_data_reading is on and the body is under post_max_size, so no unread
/// tail can follow RESP_END and the socket may be reused. Any other bodied request
/// closes its connection: lsphp would parse an unread tail as a new request (#833).
/// PHP pre-reads only a POST that carries a Content-Type (sapi_activate), and only
/// through sapi_read_standard_form_data: multipart is consumed lazily by rfc1867,
/// which reads nothing on an early exit (no boundary, too many parts), so it never
/// qualifies (#835). An operator .user.ini/php.ini turning enable_post_data_reading
/// off is not visible here and must not be deployed alongside this rule.
fn php_prereads_post(
    req: &Request,
    body_len: u64,
    special_env: &[(SpecialEnvType, String, String)],
) -> bool {
    req.method() == http::Method::POST
        && body_len <= PREREAD_POST_MAX as u64
        && single_header(req.headers(), http::header::CONTENT_TYPE)
            .is_some_and(|v| php_preread_content_type(v.as_bytes()))
        && !special_env.iter().any(|(_, name, _)| {
            name.eq_ignore_ascii_case("enable_post_data_reading")
                || name.eq_ignore_ascii_case("post_max_size")
        })
}

/// The header's value when it occurs exactly once: a repeated field could make
/// this gate and the value lsphp receives disagree.
fn single_header(
    headers: &http::HeaderMap,
    name: http::header::HeaderName,
) -> Option<&http::HeaderValue> {
    let mut values = headers.get_all(name).iter();
    let first = values.next()?;
    values.next().is_none().then_some(first)
}

#[cfg(test)]
mod preread_tests {
    #[test]
    fn multipart_post_is_never_assumed_preread() {
        // #835: rfc1867 reads lazily and stops early without a boundary.
        assert!(super::php_preread_content_type(
            b"application/x-www-form-urlencoded"
        ));
        assert!(super::php_preread_content_type(b"text/plain;charset=UTF-8"));
        assert!(!super::php_preread_content_type(b"multipart/form-data"));
        assert!(!super::php_preread_content_type(
            b" Multipart/Form-Data ; boundary=zz"
        ));
        assert!(!super::php_preread_content_type(b"  "));
        assert!(!super::php_preread_content_type(b";x=1"));
        // PHP cuts the media type at `,` and space too.
        assert!(!super::php_preread_content_type(b"multipart/form-data, x"));
        assert!(!super::php_preread_content_type(
            b"multipart/form-data boundary=zz"
        ));
        assert!(!super::php_preread_content_type(b"MULTIPART/mixed"));
    }

    #[test]
    fn repeated_content_type_is_not_trusted() {
        let mut headers = http::HeaderMap::new();
        headers.append(http::header::CONTENT_TYPE, "text/plain".parse().unwrap());
        assert!(super::single_header(&headers, http::header::CONTENT_TYPE).is_some());
        headers.append(
            http::header::CONTENT_TYPE,
            "multipart/form-data".parse().unwrap(),
        );
        assert!(super::single_header(&headers, http::header::CONTENT_TYPE).is_none());
    }
}

/// Per-request LSAPI timing breakdown, attached to the response's extensions so
/// the caller (telemetry) can split "waiting for a worker" from "actual render".
/// Distinguishes pool/worker CONTENTION (acquire, ttfb) — which more lsphp
/// workers would fix — from genuine PHP render time.
#[derive(Clone, Copy, Debug)]
pub struct LsapiTiming {
    /// Time spent acquiring a pooled lsphp connection (`pool.acquire`). A fat
    /// tail here = httpjet's connection pool is the bottleneck (raise the cap).
    pub acquire: Duration,
    /// Time from the request being committed (BEGIN_REQUEST flushed) to the first
    /// response byte (RESP_HEADER): lsphp worker pickup + render-to-first-byte. A
    /// fat tail with a SMALL `acquire` = lsphp workers are saturated (more workers).
    pub ttfb: Duration,
    /// Set when the on-core path had already sent the request: how long the backend
    /// took from then until this handler had the response head. The pipeline uses it
    /// in place of the time it measured around its own call.
    pub resumed: Option<Duration>,
}

/// Attached to the response when the dispatch was RETRIED, so the pipeline's
/// php-slow log can attribute a slow TTFB to a retry (vs a first-attempt render).
/// Absent ⇒ first attempt succeeded. `kind` is `"preflush"` / `"idempotent_reset"`.
#[derive(Clone, Copy, Debug)]
pub struct LsapiRetryInfo {
    pub kind: &'static str,
}

/// Why a `Retry` was produced — selects the recovery action before each retry.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum RetryKind {
    /// Failure BEFORE the request was flushed (acquire / write / flush begin). The
    /// worker may be down, so recover (nudge a restart + clear stale sockets) first.
    PreFlush,
    /// A post-flush reset or close BEFORE any packet from lsphp, on an IDEMPOTENT
    /// request the client has seen nothing of. Covers both the stale-keep-alive race (a
    /// reused socket lsphp recycled) AND a fresh dial that reset during a recycle burst
    /// (the pool mid-respawn). Safe to replay on a fresh dial (NO restart); retried
    /// up to `IDEMPOTENT_RETRY_MAX` times with a short backoff so a burst can
    /// resolve, bounded so a real outage can't amplify load.
    IdempotentReset,
    /// A reset BEFORE any response packet on a request of any method that is bodiless
    /// or whose body PHP reads in full before the script runs (and is still in hand),
    /// or the worker closing before it took the whole of such a body.
    /// On a unix socket a reset means the worker closed with our bytes unread: lsphp's
    /// accept loop drops the next request of a worker its master marked to retire
    /// (excess idle children) without reading it, so the script never started. A
    /// worker that read the request and then died yields EOF instead, which stays
    /// terminal. CONN_CLOSE as the first packet on a reused connection says the same.
    /// Replayed like `IdempotentReset` (OLS `ExtConn::connError` resends any
    /// method in this state too).
    UnreadReset,
    /// BEGIN_REQUEST could not be written to a REUSED idle socket on a bodiless
    /// idempotent request: lsphp closed that keep-alive (idle/max-requests exit)
    /// and nothing was delivered. The backend is not implicated, so retry on a
    /// fresh dial at once — no restart nudge, no pool flush, no backoff.
    StaleReuse,
}

fn begin_failure_kind(bodiless_idempotent: bool, reused: bool) -> RetryKind {
    if bodiless_idempotent && reused {
        RetryKind::StaleReuse
    } else {
        RetryKind::PreFlush
    }
}

impl RetryKind {
    /// A post-flush reset replayed on a fresh dial after a short backoff.
    fn is_reset_replay(self) -> bool {
        matches!(self, RetryKind::IdempotentReset | RetryKind::UnreadReset)
    }

    /// Stable label for the php-slow log's retry column (#133).
    fn as_log_str(self) -> &'static str {
        match self {
            RetryKind::PreFlush => "preflush",
            RetryKind::IdempotentReset => "idempotent_reset",
            RetryKind::UnreadReset => "unread_reset",
            RetryKind::StaleReuse => "stale_reuse",
        }
    }
}

/// If the dispatch succeeded AFTER one or more retries, stamp the response with
/// [`LsapiRetryInfo`] so the pipeline's php-slow log can attribute the TTFB to a
/// retry rather than a first-attempt render (#133). A first-attempt success or any
/// error is passed through unchanged.
fn tag_retry(
    r: Result<Response, HandlerError>,
    last_retry: Option<RetryKind>,
) -> Result<Response, HandlerError> {
    match (r, last_retry) {
        (Ok(mut resp), Some(kind)) => {
            resp.extensions_mut().insert(LsapiRetryInfo {
                kind: kind.as_log_str(),
            });
            Ok(resp)
        }
        (other, _) => other,
    }
}

/// Outcome of a single dispatch attempt. A `Retry` carries the replayable inputs
/// (env/headers/body) back out so the handler can retry on a fresh connection.
enum Attempt<B> {
    /// Response produced (or a terminal, non-replayable error inside it).
    Done(Result<Response, HandlerError>),
    /// Replayable failure: retry with the returned body. The pre-encoded
    /// BEGIN_REQUEST packet is owned by the `_retrying` loop and re-passed by
    /// reference, so only the body is carried back. `reason` is the error to
    /// surface if exhausted/blocked; `kind` selects the recovery action.
    Retry {
        body: B,
        reason: HandlerError,
        kind: RetryKind,
    },
}

/// A response-read failure tagged with whether it is safely retryable: a
/// connection death (reset / EOF) BEFORE any response byte, where the client has
/// seen nothing — so for an idempotent, bodyless request on a REUSED socket the
/// request can be replayed on a fresh dial. Everything else (a parse / internal /
/// build error, or a timeout — a hung worker a retry would only hang against
/// again) is terminal.
struct ReadFail {
    err: HandlerError,
    retryable: bool,
    /// A reset before any packet arrived: the worker never read the request
    /// (see [`RetryKind::UnreadReset`]).
    unread: bool,
}

/// The peer closed before any response head. Replayable only when it had sent nothing:
/// lsphp answers as soon as it has taken a request (its PID on a new connection, a
/// REQ_RECEIVED acknowledgement on a reused one) and only then starts the script, so a
/// close after a packet may have interrupted a script that already ran.
fn closed_before_headers(saw_packet: bool) -> ReadFail {
    let mut fail = ReadFail::retryable(HandlerError::BadGateway(
        "lsapi closed before headers".into(),
    ));
    fail.retryable = !saw_packet;
    fail
}

/// RESP_END or CONN_CLOSE before any response head. `unread`: CONN_CLOSE as the first
/// packet on a reused connection. lsapilib sends that between two requests, when more
/// workers are busy than it allows, so it has not read the one just sent.
fn ended_before_headers(unread: bool) -> ReadFail {
    let mut fail = ReadFail::terminal(HandlerError::BadGateway(
        "lsapi response ended before headers".into(),
    ));
    fail.retryable = unread;
    fail.unread = unread;
    fail
}

impl ReadFail {
    fn terminal(err: HandlerError) -> Self {
        ReadFail {
            err,
            retryable: false,
            unread: false,
        }
    }
    fn retryable(err: HandlerError) -> Self {
        ReadFail {
            err,
            retryable: true,
            unread: false,
        }
    }

    /// The replay this failure allows, if any. `bodiless` = nothing follows
    /// BEGIN_REQUEST; `preread_body` = a body PHP reads whole before the script runs,
    /// retained for the replay.
    fn replay(&self, idempotent: bool, bodiless: bool, preread_body: bool) -> Option<RetryKind> {
        if !self.retryable {
            None
        } else if idempotent && bodiless {
            Some(RetryKind::IdempotentReset)
        } else if self.unread && (bodiless || preread_body) {
            Some(RetryKind::UnreadReset)
        } else {
            None
        }
    }
}

/// A fresh empty request body for replaying a bodyless (GET/HEAD) request on a
/// stale-reuse retry — the original `IncomingBody` was moved into the first
/// attempt's body pump, and a bodyless request has nothing to replay anyway.
fn empty_incoming_body() -> hj_core::IncomingBody {
    use http_body_util::{BodyExt, Empty};
    Empty::<Bytes>::new()
        .map_err(|e| -> BoxError { match e {} })
        .boxed()
}

/// `lease` rides inside the body so the buffered-body reservation lasts as long as
/// the detached pump still holds the bytes.
fn full_incoming_body(body: Bytes, lease: Option<Arc<BodyBufferLease>>) -> hj_core::IncomingBody {
    use http_body_util::{BodyExt, Full};
    Full::new(body)
        .map_frame(move |frame| {
            let _held = &lease;
            frame
        })
        .map_err(|e| -> BoxError { match e {} })
        .boxed()
}

/// A buffered body up to this size is written inline before the response is read: it
/// fits the default AF_UNIX send buffer, so the write completes without lsphp reading
/// it. A larger one goes through the full-duplex streaming path (#806).
const BUFFERED_INLINE_WRITE_MAX: usize = 64 * 1024;

/// Request extension the pipeline inserts to pin an already-resolved
/// `SCRIPT_FILENAME` (e.g. a directory's `index.php`), so `REQUEST_URI` keeps
/// the original request path while `SCRIPT_FILENAME` points at the real script.
#[derive(Debug, Clone)]
pub struct LsapiScript {
    pub script: PathBuf,
    pub script_name: Option<String>,
    pub path_info: Option<String>,
    /// php.ini overrides from `.htaccess` (`php_value`/`php_admin_value`/`php_flag`/
    /// `php_admin_flag`), already resolved across the directory chain. These travel
    /// in the LSAPI **special-env** section (NOT the CGI env table) — lsphp's
    /// `alter_ini` is the only consumer, and it reads only special-env. `User`
    /// (`\x01\x02`) is applied PHP_INI_PERDIR (PHP rejects SYSTEM-level settings);
    /// `Admin` (`\x01\x04`) is PHP_INI_SYSTEM. See [`SpecialEnvType`].
    pub special_env: Vec<(SpecialEnvType, String, String)>,
}

/// The outcome of an on-core LSAPI attempt whose BEGIN_REQUEST was sent in full. The
/// script has run for that request, so the pipeline finishes from here and the request
/// is never sent again.
pub enum LsapiOutcome {
    /// Head and body were read on-core; `elapsed` is how long the backend took.
    Done {
        response: Response,
        elapsed: Duration,
        acquire: Duration,
    },
    /// The head was read; body bytes are still arriving on the socket.
    Live(LiveResume),
    /// The backend failed after the request was sent.
    Failed {
        err: HandlerError,
        elapsed: Duration,
    },
}

/// Request extension carrying an [`LsapiOutcome`] to the handler. The outcome owns a
/// socket or a response, so it cannot be cloned; the first [`Self::take`] gets it and
/// later callers find nothing.
#[derive(Clone)]
pub struct LsapiResume(Arc<parking_lot::Mutex<Option<Recycled<LsapiOutcome>>>>);

impl LsapiResume {
    pub fn new(outcome: LsapiOutcome) -> Self {
        Self(Arc::new(parking_lot::Mutex::new(Some(Recycled::new(
            outcome,
        )))))
    }

    pub fn take(&self) -> Option<LsapiOutcome> {
        let outcome = self.0.lock().take()?;
        Some(outcome.into_inner())
    }

    /// Whether the script is done and its whole response is here.
    pub fn is_whole(&self) -> bool {
        matches!(self.0.lock().as_deref(), Some(LsapiOutcome::Done { .. }))
    }
}

pub struct LiveResume {
    pub socket: std::os::unix::net::UnixStream,
    /// The pool slot held since the request was sent.
    pub permit: crate::pool::PoolPermit,
    /// Pool generation snapshotted when the request was sent.
    pub generation: u64,
    pub is_head: bool,
    /// When BEGIN_REQUEST reached the backend: the total processing deadline counts from here.
    pub sent_at: Instant,
    pub acquire: Duration,
    pub ttfb: Duration,
    /// Bytes from the start of the RESP_HEADER packet: that packet, then every later
    /// byte read from the socket and not parsed yet.
    pub from_head: Bytes,
    /// RESP_STREAM payload already parsed off the socket.
    pub consumed_body: Bytes,
    /// A request body was written on this socket: it is closed when the response
    /// ends, never pooled again.
    pub carried_body: bool,
    /// Worker retirement + `\0PID` hint carried from the on-core socket.
    pub worker: crate::pool::MonoioWorker,
}

struct PreencodedEnvTail {
    bytes: Box<[u8]>,
    count: usize,
}

fn build_preencoded_env_tails(
    base_env: &[(String, String)],
    full_header_env: bool,
) -> Option<[PreencodedEnvTail; 8]> {
    if full_header_env {
        return None;
    }
    // Only pre-encode when `base_env` has no duplicate keys and does not collide
    // with any prefix CGI var (so appending `base_env` after the prefix is
    // strictly equivalent to `upsert`).
    const PREFIX_VARS: &[&str] = &[
        "GATEWAY_INTERFACE",
        "REQUEST_METHOD",
        "SCRIPT_FILENAME",
        "SCRIPT_NAME",
        "QUERY_STRING",
        "REQUEST_URI",
        "PATH_INFO",
        "DOCUMENT_ROOT",
        "PATH_TRANSLATED",
        "REMOTE_ADDR",
        "REMOTE_PORT",
        "SERVER_NAME",
        "SERVER_SOFTWARE",
        "SERVER_ADDR",
        "SERVER_PORT",
        "REQUEST_TIME",
        "REQUEST_TIME_FLOAT",
        "CONTENT_TYPE",
        "CONTENT_LENGTH",
        "HTTP_HOST",
        "HTTP_X_PURPOSE",
        "HTTP_ACCEPT_ENCODING",
    ];
    for (i, (k, _)) in base_env.iter().enumerate() {
        if k.starts_with("SSL_")
            || k.starts_with("HTTP_")
            || PREFIX_VARS.contains(&k.as_str())
            || base_env[..i].iter().any(|(prev, _)| prev == k)
        {
            return None;
        }
    }
    let protos = [
        hj_core::Proto::Http10,
        hj_core::Proto::Http1,
        hj_core::Proto::Http2,
        hj_core::Proto::Http3,
    ];
    let mut out = Vec::with_capacity(8);
    for proto in protos {
        for is_tls in [false, true] {
            let mut entries: Vec<(&str, &str)> = Vec::with_capacity(base_env.len() + 5);
            entries.push(("HTTP_ACCEPT_ENCODING", "identity"));
            let mut has_proto = false;
            let mut has_https = false;
            let mut has_scheme = false;
            let mut has_redirect = false;
            for (k, v) in base_env {
                match k.as_str() {
                    "SERVER_PROTOCOL" => has_proto = true,
                    "HTTPS" => has_https = true,
                    "REQUEST_SCHEME" => has_scheme = true,
                    "REDIRECT_STATUS" => has_redirect = true,
                    _ => {}
                }
                entries.push((k.as_str(), v.as_str()));
            }
            if !has_proto {
                entries.push(("SERVER_PROTOCOL", proto.as_str()));
            }
            if is_tls {
                if !has_https {
                    entries.push(("HTTPS", "on"));
                }
                if !has_scheme {
                    entries.push(("REQUEST_SCHEME", "https"));
                }
            } else if !has_scheme {
                entries.push(("REQUEST_SCHEME", "http"));
            }
            if !has_redirect {
                entries.push(("REDIRECT_STATUS", "200"));
            }
            let bytes = crate::proto::encode_env_tail_bytes(&entries).ok()?;
            out.push(PreencodedEnvTail {
                bytes,
                count: entries.len(),
            });
        }
    }
    out.try_into().ok()
}

/// LSAPI terminal handler. Construct one per lsphp socket (shared via `Arc`).
pub struct Lsapi {
    pool: Arc<LsapiPool>,
    /// How an incoming request URI path maps to a `SCRIPT_FILENAME` on disk.
    /// If `None`, `<doc_root><uri-path>` is used.
    script_root: Option<PathBuf>,
    /// Max request body to read into memory before sending (bytes).
    max_body: u64,
    /// Idle read timeout while waiting for lsphp output.
    read_timeout: Duration,
    /// Extra env appended to every request (PHP_VALUE/PHP_ADMIN_VALUE, ext env).
    base_env: Vec<(String, String)>,
    /// Resilience monitor: the single restart authority + in-flight tracker. When
    /// present the handler nudges restarts, retries pre-flush failures once, and
    /// brackets each request in the Tier 2 in-flight tracker.
    monitor: Option<Arc<Monitor>>,
    /// Retry a pre-flush failure once (only meaningful with a [`Monitor`]).
    retry: bool,
    /// Tier 1 total processing-time deadline across the response read. `None`
    /// disables it (only the per-read idle `read_timeout` applies).
    max_process_time: Option<Duration>,
    /// Server-wide cap on heap currently held by buffered (chunked / no-CL)
    /// request bodies (#236). Shared by every handler built from the registry.
    body_budget: Arc<BodyBufferBudget>,
    /// Send every header's `HTTP_*` copy in the env table too, not only the ones
    /// lsphp cannot take from the header block ([`CgiEnvBuilder::header_block`]).
    full_header_env: bool,
    /// Pre-encoded static CGI env wire tails for the 8 `(Proto × is_tls)` slots.
    preencoded_tails: std::sync::OnceLock<Option<[PreencodedEnvTail; 8]>>,
}

/// `HJ_LSAPI_FULL_HEADER_ENV=1` restores every header's `HTTP_*` env copy: the kill
/// switch for leaving out the copies lsphp already registers from the header block.
fn full_header_env_from_env() -> bool {
    static FULL: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *FULL.get_or_init(|| {
        let full = std::env::var("HJ_LSAPI_FULL_HEADER_ENV").is_ok_and(|v| v == "1");
        if full {
            tracing::info!(
                "lsapi: sending every header's HTTP_* env copy (HJ_LSAPI_FULL_HEADER_ENV=1)"
            );
        }
        full
    })
}

/// Server-wide byte budget for request bodies that must be fully buffered into
/// heap before pool admission. Lives in hj-core so the io_uring transports share
/// the ONE instance (they commit body bytes before this handler ever runs); see
/// `hj_core::budget`.
pub use hj_core::budget::{BodyBufferBudget, BodyBufferLease, DEFAULT_BODY_BUFFER_MEM};

impl Lsapi {
    /// Create a handler over an existing pool.
    pub fn new(pool: Arc<LsapiPool>) -> Self {
        Lsapi {
            pool,
            script_root: None,
            max_body: 16 * 1024 * 1024,
            read_timeout: Duration::from_secs(60),
            base_env: Vec::new(),
            monitor: None,
            retry: true,
            max_process_time: None,
            body_budget: Arc::new(BodyBufferBudget::new(DEFAULT_BODY_BUFFER_MEM)),
            full_header_env: full_header_env_from_env(),
            preencoded_tails: std::sync::OnceLock::new(),
        }
    }

    #[inline]
    fn preencoded_tail(&self, proto: hj_core::Proto, is_tls: bool) -> Option<&PreencodedEnvTail> {
        let tails = self
            .preencoded_tails
            .get_or_init(|| build_preencoded_env_tails(&self.base_env, self.full_header_env))
            .as_ref()?;
        let proto_idx = match proto {
            hj_core::Proto::Http10 => 0,
            hj_core::Proto::Http1 => 1,
            hj_core::Proto::Http2 => 2,
            hj_core::Proto::Http3 => 3,
        };
        tails.get(proto_idx * 2 + usize::from(is_tls))
    }

    /// Override the `HJ_LSAPI_FULL_HEADER_ENV` kill switch for this handler.
    pub fn full_header_env(mut self, full: bool) -> Self {
        self.full_header_env = full;
        self
    }

    /// Share a server-wide buffered-body [`BodyBufferBudget`] (the registry wires
    /// one instance so every pool's handlers draw from the same cap).
    pub fn body_buffer_budget(mut self, budget: Arc<BodyBufferBudget>) -> Self {
        self.body_budget = budget;
        self
    }

    /// Attach the resilience [`Monitor`]. Enables pre-flush retry, fast-503 on a
    /// `Bad` supervisor, and Tier 2 in-flight tracking. The Tier 1
    /// `max_process_time` is also taken from the monitor unless overridden.
    pub fn monitor(mut self, monitor: Arc<Monitor>) -> Self {
        if self.max_process_time.is_none() {
            self.max_process_time = monitor.max_process_time();
        }
        self.monitor = Some(monitor);
        self
    }

    /// Enable/disable single retry of a pre-flush failure (default on).
    pub fn retry(mut self, enable: bool) -> Self {
        self.retry = enable;
        self
    }

    /// Override the Tier 1 total processing-time deadline.
    pub fn max_process_time(mut self, d: Option<Duration>) -> Self {
        self.max_process_time = d;
        self
    }

    /// Override the filesystem root used to resolve `SCRIPT_FILENAME` (otherwise
    /// the per-request vhost `doc_root` is used).
    pub fn script_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.script_root = Some(root.into());
        self
    }

    pub fn max_body(mut self, bytes: u64) -> Self {
        self.max_body = bytes;
        self
    }

    pub fn read_timeout(mut self, d: Duration) -> Self {
        self.read_timeout = d;
        self
    }

    /// Add env passed on every request (e.g. `PHP_ADMIN_VALUE` directives, or the
    /// ext-processor's configured `env`).
    pub fn base_env(mut self, env: impl IntoIterator<Item = (String, String)>) -> Self {
        self.base_env.extend(env);
        self
    }

    /// Resolve the absolute script path for a request. A pipeline-supplied
    /// [`LsapiScript`] extension (e.g. a resolved directory index) wins; else
    /// `<script_root|doc_root><uri-path>`.
    fn script_filename(&self, ctx: &ReqCtx, req: &Request) -> PathBuf {
        if let Some(ls) = req.extensions().get::<LsapiScript>() {
            return ls.script.clone();
        }
        let root = self
            .script_root
            .clone()
            .unwrap_or_else(|| ctx.vhost.doc_root.clone());
        let rel = req.uri().path().trim_start_matches('/');
        // Collapse `.`/`..` so this fallback (used only when no LsapiScript is attached) can
        // never escape `root` via `..`. The production pipeline normalizes the path AND always
        // attaches a resolved LsapiScript, so this is defensive — but a direct caller must not
        // be able to traverse out of the doc root.
        root.join(collapse_rel(rel))
    }
}

/// Collapse a relative URI path's empty/`.`/`..` segments into a root-confined relative
/// path: a `..` pops the last kept segment and a leading `..` is simply dropped, so
/// `root.join()` of the result can never escape `root`.
fn collapse_rel(rel: &str) -> PathBuf {
    let mut out = PathBuf::new();
    for seg in rel.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            s => out.push(s),
        }
    }
    out
}

/// Largest inline body collected by the on-core monoio LSAPI fast path.
pub const MONOIO_INLINE_BODY_CAP: usize = INLINE_BODY_CAP;

/// Log an LSAPI STDERR_STREAM payload identically to the Tokio handler.
pub fn log_lsapi_stderr(body: &[u8]) {
    log_stderr(body);
}

const RESP_HDR_SLAB_CAP: usize = 8192;
const RESP_HDR_SLAB_MAX: usize = 4096;

thread_local! {
    /// Rotating 8 KiB slab for LSAPI `RESP_HEADER` payloads so all 15–25 response
    /// `HeaderValue`s share one compact allocation via `Bytes::slice_ref` instead
    /// of pinning a 64 KiB `PACKET_BUFS` buffer or allocating one heap block per header.
    static RESP_HDR_SLAB: std::cell::RefCell<bytes::BytesMut> =
        std::cell::RefCell::new(bytes::BytesMut::new());
}

/// Copy a raw LSAPI `RESP_HEADER` payload into a compact 8 KiB rotating slab
/// (or a dedicated `Bytes` if larger than 4 KiB) so parsed `HeaderValue`s can
/// slice it zero-copy via `HeaderValue::from_maybe_shared`.
pub fn carve_resp_header_bytes(raw: &[u8]) -> Bytes {
    if raw.is_empty() {
        return Bytes::new();
    }
    if raw.len() > RESP_HDR_SLAB_MAX {
        return Bytes::copy_from_slice(raw);
    }
    RESP_HDR_SLAB
        .try_with(|cell| {
            let Ok(mut slab) = cell.try_borrow_mut() else {
                return Bytes::copy_from_slice(raw);
            };
            if slab.capacity() - slab.len() < raw.len() {
                *slab = bytes::BytesMut::with_capacity(RESP_HDR_SLAB_CAP);
            }
            slab.extend_from_slice(raw);
            slab.split().freeze()
        })
        .unwrap_or_else(|_| Bytes::copy_from_slice(raw))
}

/// Single-pass parser from an owned compact `RESP_HEADER` [`Bytes`] slab straight
/// into an `http::Response` head + `(enforced_content_length, unbuffered_flag)`,
/// slicing every `HeaderValue` zero-copy out of `body` via `from_maybe_shared`.
pub fn parse_inline_response_head_bytes(
    body: Bytes,
    little_endian: bool,
    is_head: bool,
    timing: Option<(Duration, Duration)>,
) -> Result<(Response, Option<u64>, bool), HandlerError> {
    let hdr_cnt_hint = body
        .get(..4)
        .and_then(|b| <[u8; 4]>::try_from(b).ok())
        .map(|arr| {
            let n = if little_endian {
                i32::from_le_bytes(arr)
            } else {
                i32::from_be_bytes(arr)
            };
            if (0..=64).contains(&n) {
                (n as usize) + 2 + RESPONSE_HEADER_SLACK
            } else {
                16 + RESPONSE_HEADER_SLACK
            }
        })
        .unwrap_or(16 + RESPONSE_HEADER_SLACK);
    let mut head = http::HeaderMap::with_capacity(hdr_cnt_hint);
    let mut has_status_header = None;
    let mut declared_len: Option<u64> = None;
    let mut cl_err: Option<&'static str> = None;
    let (raw_status, _) =
        crate::proto::parse_resp_header_raw_into(&body, little_endian, |name, value| {
            if name.eq_ignore_ascii_case(b"status") {
                if let Some(code) = std::str::from_utf8(value)
                    .ok()
                    .and_then(|v| v.split_whitespace().next())
                    .and_then(|c| c.parse::<u16>().ok())
                    .and_then(|c| http::StatusCode::from_u16(c).ok())
                {
                    has_status_header = Some(code);
                }
                return Ok(());
            }
            if name.eq_ignore_ascii_case(b"content-length") {
                match parse_single_content_length_bytes(value, &mut declared_len) {
                    Ok(()) => return Ok(()),
                    Err(reason) => {
                        cl_err = Some(reason);
                        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, reason));
                    }
                }
            }
            let sliced = if value.is_empty() {
                Bytes::new()
            } else {
                body.slice_ref(value)
            };
            if let (Ok(hn), Ok(hv)) = (
                http::header::HeaderName::from_bytes(name),
                http::header::HeaderValue::from_maybe_shared(sliced),
            ) {
                head.try_append(hn, hv).map_err(|e| {
                    std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string())
                })?;
            }
            Ok(())
        })
        .map_err(|e| {
            if let Some(reason) = cl_err {
                HandlerError::BadGateway(format!("invalid lsapi Content-Length: {reason}"))
            } else {
                HandlerError::BadGateway(format!("invalid lsapi RESP_HEADER: {e}"))
            }
        })?;
    if let Some(len) = declared_len {
        head.try_append(http::header::CONTENT_LENGTH, len.into())
            .map_err(|e| HandlerError::Other(format!("build response: {e}")))?;
    }
    let status = has_status_header
        .unwrap_or_else(|| http::StatusCode::from_u16(raw_status).unwrap_or(http::StatusCode::OK));
    if status.is_informational() {
        return Err(HandlerError::BadGateway(format!(
            "lsapi final status {} is informational",
            status.as_u16()
        )));
    }
    let enforced_len = if hj_core::response_body_forbidden(is_head, status) {
        None
    } else {
        declared_len
    };
    let unbuffered = accel_buffering_off(&head);
    let mut response = Response::new(Body::Empty);
    *response.status_mut() = status;
    *response.headers_mut() = head;
    hj_core::handler::UpstreamServerError::Lsapi(status).attach(response.extensions_mut());
    if let Some((acquire, ttfb)) = timing {
        response.extensions_mut().insert(LsapiTiming {
            acquire,
            ttfb,
            resumed: None,
        });
    }
    Ok((response, enforced_len, unbuffered))
}

/// Single-pass parser from raw LSAPI `RESP_HEADER` bytes straight into an
/// `http::Response` head + `(enforced_content_length, unbuffered_flag)`,
/// carving the header block once from the 8 KiB rotating slab so every
/// `HeaderValue` is sliced zero-copy out of one allocation.
pub fn parse_inline_response_head_raw(
    body: &[u8],
    little_endian: bool,
    is_head: bool,
    timing: Option<(Duration, Duration)>,
) -> Result<(Response, Option<u64>, bool), HandlerError> {
    parse_inline_response_head_bytes(
        carve_resp_header_bytes(body),
        little_endian,
        is_head,
        timing,
    )
}

fn parse_single_content_length_bytes(
    value: &[u8],
    declared: &mut Option<u64>,
) -> Result<(), &'static str> {
    if value.iter().any(|&b| (b < 0x20 && b != b'\t') || b == 0x7f) {
        return Err("invalid Content-Length bytes");
    }
    let raw = std::str::from_utf8(value).map_err(|_| "non-ascii Content-Length")?;
    let mut saw_part = false;
    for part in raw.split(',') {
        saw_part = true;
        let trimmed = part.trim();
        if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
            return Err("non-numeric Content-Length");
        }
        let parsed = trimmed
            .parse::<u64>()
            .map_err(|_| "overflowing Content-Length")?;
        if let Some(prev) = *declared {
            if prev != parsed {
                return Err("conflicting Content-Length values");
            }
        } else {
            *declared = Some(parsed);
        }
    }
    if !saw_part {
        return Err("empty Content-Length");
    }
    Ok(())
}

impl Lsapi {
    /// Fast non-blocking health check for the on-core monoio LSAPI path.
    pub fn is_admitted_fast(&self) -> bool {
        !self.supervisor_is_bad()
    }

    /// Idle read timeout configured for this LSAPI handler.
    pub fn read_timeout_duration(&self) -> Duration {
        self.read_timeout
    }

    /// Optional total processing-time deadline configured for this LSAPI handler.
    pub fn max_process_time_duration(&self) -> Option<Duration> {
        self.max_process_time
    }

    /// Encode a framed `BEGIN_REQUEST` packet for a bodyless GET/HEAD request
    /// directly into `out`, using the exact same CGI env and wire-header logic
    /// as [`Self::handle_retaining_head`].
    pub fn encode_bodyless_begin_request(
        &self,
        req: &Request,
        ctx: &ReqCtx,
        ls: &LsapiScript,
        out: &mut bytes::BytesMut,
    ) -> Result<(), HandlerError> {
        let mut builder = CgiEnvBuilder::new(&ls.script)
            .extra_ref(&self.base_env)
            .header_block(!self.full_header_env);
        if let Some(sn) = &ls.script_name {
            builder = builder.script_name(sn.as_str());
        }
        if let Some(pi) = &ls.path_info {
            builder = builder.path_info(pi.as_str());
        }
        let mut scratch = crate::cgi::CgiStackScratch::new();
        let tail = self.preencoded_tail(ctx.protocol, ctx.is_tls);
        with_tls_begin_scratch(|env, headers| {
            let used_tail = if tail.is_some() {
                builder.build_prefix_for_preencoded_tail_into(req, ctx, None, &mut scratch, env)
            } else {
                builder.build_with_content_length_scratch_into(req, ctx, None, &mut scratch, env);
                false
            };
            collect_wire_headers_into(req, None, ctx.forwarding_trusted, headers);
            if used_tail && let Some(tail) = tail {
                crate::proto::try_build_begin_request_framed_with_tail_into(
                    out,
                    env,
                    &tail.bytes,
                    tail.count,
                    &ls.special_env,
                    headers,
                    0,
                )
            } else {
                crate::proto::try_build_begin_request_framed_into(
                    out,
                    env,
                    &ls.special_env,
                    headers,
                    0,
                )
            }
            .map_err(|_| HandlerError::RequestHeaderFieldsTooLarge)
        })
    }

    /// Encode `BEGIN_REQUEST` for a small POST the on-core path may send itself:
    /// `Ok(false)` when the request is not one of those, and the pooled path must
    /// take it. The body is one PHP reads whole before the script starts
    /// ([`php_prereads_post`]), so no tail can be left unread on the socket and a
    /// reset before any response byte means the script never ran. It must be
    /// exactly `body_len` bytes, declared once by `Content-Length`, with no
    /// transfer coding, and at most [`ONCORE_POST_MAX`] bytes.
    pub fn encode_preread_post_begin_request(
        &self,
        req: &Request,
        ctx: &ReqCtx,
        ls: &LsapiScript,
        body_len: usize,
        out: &mut bytes::BytesMut,
    ) -> Result<bool, HandlerError> {
        let declared = single_header(req.headers(), http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok());
        if req.method() != http::Method::POST
            || body_len == 0
            || body_len > ONCORE_POST_MAX
            || body_len as u64 > self.max_body
            || declared != Some(body_len as u64)
            || req.headers().contains_key(http::header::TRANSFER_ENCODING)
            || !php_prereads_post(req, body_len as u64, &ls.special_env)
        {
            return Ok(false);
        }
        let mut builder = CgiEnvBuilder::new(&ls.script)
            .extra_ref(&self.base_env)
            .header_block(!self.full_header_env);
        if let Some(sn) = &ls.script_name {
            builder = builder.script_name(sn.as_str());
        }
        if let Some(pi) = &ls.path_info {
            builder = builder.path_info(pi.as_str());
        }
        let mut len_buf = [0u8; 20];
        let mut len_i = len_buf.len();
        let mut rem = body_len;
        loop {
            len_i -= 1;
            len_buf[len_i] = b'0' + (rem % 10) as u8;
            rem /= 10;
            if rem == 0 {
                break;
            }
        }
        let length = std::str::from_utf8(&len_buf[len_i..]).unwrap_or("0");
        let mut scratch = crate::cgi::CgiStackScratch::new();
        let tail = self.preencoded_tail(ctx.protocol, ctx.is_tls);
        with_tls_begin_scratch(|env, headers| {
            let used_tail = if tail.is_some() {
                builder.build_prefix_for_preencoded_tail_into(
                    req,
                    ctx,
                    Some(length),
                    &mut scratch,
                    env,
                )
            } else {
                builder.build_with_content_length_scratch_into(
                    req,
                    ctx,
                    Some(length),
                    &mut scratch,
                    env,
                );
                false
            };
            collect_wire_headers_into(req, Some(length), ctx.forwarding_trusted, headers);
            if used_tail && let Some(tail) = tail {
                crate::proto::try_build_begin_request_framed_with_tail_into(
                    out,
                    env,
                    &tail.bytes,
                    tail.count,
                    &ls.special_env,
                    headers,
                    body_len as i32,
                )
            } else {
                crate::proto::try_build_begin_request_framed_into(
                    out,
                    env,
                    &ls.special_env,
                    headers,
                    body_len as i32,
                )
            }
            .map_err(|_| HandlerError::RequestHeaderFieldsTooLarge)
        })?;
        Ok(true)
    }

    /// Dispatch while returning the consumed request's head to the caller. The
    /// server pipeline needs the original headers only if post-dispatch target
    /// auth or ErrorDocument policy runs. Consuming the request lets the
    /// Content-Length path move its body into the LSAPI pump without allocating
    /// an empty boxed replacement, while still avoiding an unconditional
    /// HeaderMap clone on every successful PHP request.
    pub async fn handle_retaining_head(
        &self,
        ctx: &mut ReqCtx,
        mut req: Request,
    ) -> (Result<Response, HandlerError>, http::request::Parts) {
        if let Some(outcome) = req
            .extensions()
            .get::<LsapiResume>()
            .and_then(LsapiResume::take)
        {
            let (parts, body) = req.into_parts();
            drop(body);
            return (self.finish_resumed(outcome).await, parts);
        }

        // Whether a post-flush reset on a REUSED socket is safe to replay: only
        // idempotent, bodyless methods (GET/HEAD). A POST etc. is never retried
        // post-flush (the backend may have begun processing it).
        let idempotent = matches!(*req.method(), http::Method::GET | http::Method::HEAD);
        let is_head = req.method() == http::Method::HEAD;

        // Two body paths: a known Content-Length STREAMS the body; chunked is
        // buffered to cap NOW (we must learn the length to give lsphp a concrete
        // m_reqBodyLen). The chunked collection takes a MUTABLE borrow of `req`, so
        // it must precede building the CGI env / wire headers, which take a SHARED
        // borrow of `req` (they hold `Cow::Borrowed` slices into it — the alloc win).
        let declared_len = req
            .headers()
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok());
        let prereads_declared = declared_len.is_some_and(|len| {
            let special = req
                .extensions()
                .get::<LsapiScript>()
                .map_or(&[][..], |ls| ls.special_env.as_slice());
            php_prereads_post(&req, len, special)
        });
        // (#236) The lease lives to the end of `handle` so the reservation tracks
        // the buffered body's lifetime, not just the collection loop. Never read —
        // held purely for its Drop.
        // Held to the END of this fn: the RAII lease keeps the server-wide
        // buffered-body reservation alive while the buffer is handed to lsphp. A
        // concurrent body pump holds a clone until it finishes writing (#806).
        // A declared body PHP reads whole before the script runs is small; it is
        // collected too, so a reset the worker left unread can replay it (UnreadReset).
        let body_lease: Option<Arc<BodyBufferLease>>;
        let buffered: Option<Bytes> = match declared_len {
            Some(_) if !prereads_declared => {
                body_lease = None;
                None
            }
            None if hj_core::body::is_empty_incoming(req.body()) => {
                body_lease = None;
                Some(Bytes::new())
            }
            _ => {
                let (b, lease) = match collect_to_cap(
                    req.body_mut(),
                    self.max_body,
                    declared_len,
                    &self.body_budget,
                )
                .await
                {
                    Ok(collected) => collected,
                    Err(error) => {
                        let (parts, _) = req.into_parts();
                        return (Err(error), parts);
                    }
                };
                if declared_len.is_some_and(|len| len != b.len() as u64) {
                    let (parts, _) = req.into_parts();
                    return (Err(HandlerError::BadRequest), parts);
                }
                body_lease = Some(Arc::new(lease));
                Some(b)
            }
        };
        // A bodyless GET/HEAD/... carries no Content-Length on the wire; inventing
        // `Content-Length: 0` would surface in getallheaders()/$_SERVER, unlike LSWS.
        let method_has_body = matches!(
            *req.method(),
            http::Method::POST | http::Method::PUT | http::Method::PATCH
        );
        let mut len_buf = [0u8; 24];
        let buffered_len: Option<&str> = buffered
            .as_ref()
            .filter(|body| !body.is_empty() || method_has_body)
            .map(|body| fmt_usize_stack(body.len(), &mut len_buf));

        let body_len: i32 = match (declared_len, &buffered) {
            (Some(len), _) => len as i32,
            (None, Some(b)) => b.len() as i32,
            (None, None) => 0,
        };

        // Borrow `LsapiScript` directly from `req.extensions()` without cloning
        // `PathBuf`, `script_name`, `path_info`, or `special_env`, and encode
        // `BEGIN_REQUEST` using `CgiStackScratch` + `with_tls_begin_scratch` so
        // bridged H3/H1/H2 PHP requests allocate zero intermediate Strings/Vecs.
        let mut begin = take_begin_buf();
        let body_preread = {
            let ls = req.extensions().get::<LsapiScript>();
            let fallback_script = if ls.is_none() {
                Some(self.script_filename(ctx, &req))
            } else {
                None
            };
            let script_path = match (&ls, &fallback_script) {
                (Some(ls), _) => ls.script.as_path(),
                (None, Some(p)) => p.as_path(),
                (None, None) => unreachable!(),
            };
            let mut builder = CgiEnvBuilder::new(script_path)
                .extra_ref(&self.base_env)
                .header_block(!self.full_header_env);
            let special_env: &[(SpecialEnvType, String, String)] = if let Some(ls) = ls {
                if let Some(sn) = &ls.script_name {
                    builder = builder.script_name(sn.as_str());
                }
                if let Some(pi) = &ls.path_info {
                    builder = builder.path_info(pi.as_str());
                }
                ls.special_env.as_slice()
            } else {
                &[]
            };

            let mut scratch = crate::cgi::CgiStackScratch::new();
            let tail = self.preencoded_tail(ctx.protocol, ctx.is_tls);
            let encode_res = with_tls_begin_scratch(|env, headers| {
                let used_tail = if tail.is_some() {
                    builder.build_prefix_for_preencoded_tail_into(
                        &req,
                        ctx,
                        buffered_len,
                        &mut scratch,
                        env,
                    )
                } else {
                    builder.build_with_content_length_scratch_into(
                        &req,
                        ctx,
                        buffered_len,
                        &mut scratch,
                        env,
                    );
                    false
                };
                collect_wire_headers_into(&req, buffered_len, ctx.forwarding_trusted, headers);
                // EARLY 413: if the client DECLARED a Content-Length over the cap, reject
                // it before touching the pool. (u16 field limits are checked inline inside
                // `try_build_begin_request_framed_*_into`.)
                if let Some(len) = declared_len
                    && (len > self.max_body || len > i32::MAX as u64)
                {
                    return Err(HandlerError::PayloadTooLarge);
                }
                if used_tail && let Some(tail) = tail {
                    crate::proto::try_build_begin_request_framed_with_tail_into(
                        &mut begin,
                        env,
                        &tail.bytes,
                        tail.count,
                        special_env,
                        headers,
                        body_len,
                    )
                } else {
                    crate::proto::try_build_begin_request_framed_into(
                        &mut begin,
                        env,
                        special_env,
                        headers,
                        body_len,
                    )
                }
                .map_err(|_| HandlerError::RequestHeaderFieldsTooLarge)
            });
            if let Err(err) = encode_res {
                return_begin_buf(begin);
                let (parts, _) = req.into_parts();
                return (Err(err), parts);
            }
            body_len >= 0 && php_prereads_post(&req, body_len as u64, special_env)
        };
        let (parts, body) = req.into_parts();
        // Any other body may be left partly unread, and lsphp runs an unread tail
        // as its next request: refuse a body that holds one before dispatch. A
        // streamed body is checked by the pump as it arrives.
        if !body_preread
            && buffered
                .as_ref()
                .is_some_and(|b| !b.is_empty() && crate::proto::body_embeds_begin_request(b))
        {
            self.pool.note_embedded_begin();
            return_begin_buf(begin);
            return (Err(HandlerError::BadRequest), parts);
        }

        // `begin` is owned here and only borrowed (`&[u8]`) by the dispatch/retry
        // path, so it can be recycled to the per-thread freelist once dispatch
        // returns (the packet is invariant across retries and no longer needed once
        // the response is read).
        // Tier 2 in-flight tracking: held until THIS fn returns (response head ready —
        // the streaming body pump is a detached task, so a slow client download never
        // counts as PHP time). The guard is begun INSIDE dispatch, AFTER the pool is
        // acquired and BEGIN_REQUEST is flushed (the request-send boundary), so a
        // pool-acquire/queue backlog is NOT counted as worker processing time and cannot
        // make the monitor SIGTERM a healthy worker (#47). Dropped here at head-ready.
        let mut inflight: Option<InFlightGuard> = None;
        let result = match buffered {
            Some(buffered) => {
                drop(body);
                self.dispatch_buffered_retrying(
                    idempotent,
                    is_head,
                    body_preread,
                    &begin,
                    buffered,
                    body_lease.as_ref(),
                    &mut inflight,
                )
                .await
            }
            None => {
                self.dispatch_streaming_retrying(
                    idempotent,
                    is_head,
                    body_preread,
                    &begin,
                    body_len,
                    body,
                    &mut inflight,
                )
                .await
            }
        };
        return_begin_buf(begin);
        drop(inflight);
        (result, parts)
    }

    /// Finish a request the on-core path already sent. Nothing here sends to the
    /// backend, so a failure is final: replaying would run the script a second time.
    async fn finish_resumed(&self, outcome: LsapiOutcome) -> Result<Response, HandlerError> {
        let live = match outcome {
            LsapiOutcome::Done {
                mut response,
                elapsed,
                acquire,
            } => {
                response.extensions_mut().insert(LsapiTiming {
                    acquire,
                    ttfb: elapsed,
                    resumed: Some(elapsed),
                });
                return Ok(response);
            }
            LsapiOutcome::Failed { err, .. } => return Err(err),
            LsapiOutcome::Live(live) => live,
        };
        let sent_at = live.sent_at;
        let acquire = live.acquire;
        let ttfb = live.ttfb;
        let conn =
            match self
                .pool
                .adopt_monoio(live.socket, live.permit, live.generation, live.worker)
            {
                Ok(conn) => conn,
                Err(e) => return Err(HandlerError::BadGateway(format!("lsapi adopt: {e}"))),
            };
        let inflight = self.monitor.as_ref().map(|m| m.inflight().begin());
        let read = self
            .read_response_unsplit(
                conn,
                false,
                live.carried_body,
                acquire,
                sent_at,
                live.is_head,
                Some((live.from_head, live.consumed_body)),
            )
            .await;
        drop(inflight);
        match read {
            Ok(mut response) => {
                response.extensions_mut().insert(LsapiTiming {
                    acquire,
                    ttfb,
                    resumed: Some(sent_at.elapsed()),
                });
                Ok(response)
            }
            // The request was already sent once: a failure here is final, never a replay.
            Err(fail) => Err(fail.err),
        }
    }
}

#[async_trait]
impl Handler for Lsapi {
    async fn handle(&self, ctx: &mut ReqCtx, req: Request) -> Result<Response, HandlerError> {
        self.handle_retaining_head(ctx, req).await.0
    }
}

// Recycled BEGIN_REQUEST encode buffers. Reused across requests so the framed
// packet encode does not allocate (and page-fault) a fresh ~1-2 KB buffer every
// PHP request. `build_begin_request_framed_into` clears it before each encode, so
// a recycled buffer leaks nothing of the prior request. Capacity is bounded on
// return so one giant-header request can't bloat the cached buffer permanently.
thread_local! {
    static BEGIN_LOCAL: std::cell::RefCell<Vec<bytes::BytesMut>> =
        const { std::cell::RefCell::new(Vec::new()) };
}
static BEGIN_BUFS: hj_core::TieredPool<bytes::BytesMut> =
    hj_core::TieredPool::new(&BEGIN_LOCAL, BUF_POOL_LOCAL, BUF_POOL_SHARED);

/// Largest recycled begin-buffer capacity we keep between requests (a request that
/// grew it past this is encoded then the oversized buffer is dropped, not cached).
const BEGIN_BUF_KEEP_CAP: usize = 16 * 1024;

// (#280) Spare `PacketReader` read buffers. A fresh `BytesMut::with_capacity(64 KiB)`
// per dispatch zeroed 64 KiB on every PHP render's TTFB path; recycling via Drop
// hands the allocation to the next reader instead. Several PHP requests are in
// flight per runtime thread and a reader often drops on another thread than it
// started on (a migrated task, the tail drain), so a single per-thread spare left
// most readers allocating, and with prod's immediate mimalloc purge faulting in,
// a fresh 64 KiB.
thread_local! {
    static PACKET_LOCAL: std::cell::RefCell<Vec<Vec<u8>>> =
        const { std::cell::RefCell::new(Vec::new()) };
}
static PACKET_BUFS: hj_core::TieredPool<Vec<u8>> =
    hj_core::TieredPool::new(&PACKET_LOCAL, BUF_POOL_LOCAL, BUF_POOL_SHARED);

/// Spare buffers one thread keeps in each pool above, and the shared overflow.
const BUF_POOL_LOCAL: usize = 8;
const BUF_POOL_SHARED: usize = 32;

/// Take a pooled begin buffer (or a fresh one). The borrow is synchronous
/// (never held across an `.await`), so it cannot conflict with another task that
/// the runtime parks onto this thread.
fn take_begin_buf() -> bytes::BytesMut {
    BEGIN_BUFS.take().unwrap_or_default()
}

/// Return the begin buffer for reuse, dropping it if it grew oversized.
fn return_begin_buf(buf: bytes::BytesMut) {
    if buf.capacity() <= BEGIN_BUF_KEEP_CAP {
        BEGIN_BUFS.give(buf);
    }
}

#[inline]
fn fmt_usize_stack(mut val: usize, out: &mut [u8; 24]) -> &str {
    let mut idx = out.len();
    loop {
        idx -= 1;
        out[idx] = b'0' + (val % 10) as u8;
        val /= 10;
        if val == 0 {
            break;
        }
    }
    // SAFETY: `out[idx..]` contains only ASCII digits `'0'..='9'`.
    unsafe { std::str::from_utf8_unchecked(&out[idx..]) }
}

/// Fast-path `BEGIN_REQUEST` write: tries a synchronous nonblocking `try_write`
/// directly on the UDS (zero `.await` / Waker / poll overhead when the ~600 B
/// frame fits in the kernel socket buffer), falling back to async `write_all` +
/// `flush` only on partial write or `WouldBlock`.
async fn write_and_flush_begin(
    stream: &mut tokio::net::UnixStream,
    begin: &[u8],
) -> Result<(), (&'static str, std::io::Error)> {
    match stream.try_write(begin) {
        Ok(n) if n == begin.len() => return Ok(()),
        Ok(n) => {
            stream
                .write_all(&begin[n..])
                .await
                .map_err(|e| ("write", e))?;
        }
        Err(ref e)
            if e.kind() == std::io::ErrorKind::WouldBlock
                || e.kind() == std::io::ErrorKind::Interrupted =>
        {
            stream.write_all(begin).await.map_err(|e| ("write", e))?;
        }
        Err(e) => return Err(("write", e)),
    }
    stream.flush().await.map_err(|e| ("flush", e))
}

impl Lsapi {
    /// If a monitor is attached, fast-fail with 503 when the supervisor is in the
    /// `Bad` (backoff) state — no point dialing a worker that just failed to
    /// start. Returns `true` if the caller should bail with `ServiceUnavailable`.
    /// For external mode (no monitor), checks the circuit breaker instead.
    fn supervisor_is_bad(&self) -> bool {
        if let Some(m) = &self.monitor {
            return m.supervisor().state() == WorkerState::Bad;
        }
        self.pool.is_circuit_open()
    }

    /// Upfront gate; call ONCE per request to check if we should even attempt to
    /// acquire/dial. Returns `None` if we should fail fast (503). In owned mode this
    /// is a pure read of the monitor state; in external mode it may claim the single
    /// half-open trial slot if the breaker is open — the returned `TrialGuard` MUST
    /// be held for the whole dispatch so the slot is released on every exit path
    /// (success, failure, timeout, cancellation), never leaked (#125).
    fn admitted(&self) -> Option<Option<TrialGuard>> {
        if self.monitor.is_some() {
            return if self.supervisor_is_bad() {
                None
            } else {
                Some(None)
            };
        }
        match self.pool.admit_dial() {
            DialAdmission::Proceed => Some(None),
            DialAdmission::Trial(guard) => Some(Some(guard)),
            DialAdmission::Reject => None,
        }
    }

    /// Drive recovery for a replayable (pre-flush) failure: nudge the monitor,
    /// briefly await readiness up to `min(init_timeout, RECOVERY_WAIT_CAP)`, and
    /// clear the pool so the retry dials a fresh socket. In external mode (no monitor),
    /// just clear the pool and retry once. Returns `false` (do not retry) if the
    /// supervisor is `Bad` or the breaker is open in external mode.
    async fn recover_before_retry(&self) -> bool {
        let monitor = match &self.monitor {
            Some(m) => m,
            None => {
                // External mode: no supervisor to nudge. Just clear stale sockets
                // and retry if the breaker isn't currently open.
                if !self.pool.has_circuit_breaker() {
                    return false; // No breaker either; legacy behavior
                }
                if self.pool.is_circuit_open() {
                    return false; // Breaker open; don't retry
                }
                self.pool.clear();
                return true;
            }
        };
        // A Bad supervisor is in backoff; retrying now just races the backoff.
        if monitor.supervisor().state() == WorkerState::Bad {
            return false;
        }
        monitor.request_restart();
        // Briefly await a transition to Good (the monitor publishes state).
        let wait = self.pool_init_timeout().min(RECOVERY_WAIT_CAP);
        let mut rx = monitor.subscribe();
        let recovered = tokio::time::timeout(wait, async {
            loop {
                if *rx.borrow() == WorkerState::Good {
                    return;
                }
                if rx.changed().await.is_err() {
                    return;
                }
            }
        })
        .await;
        // (item 7) The wait result was previously discarded; record (at debug) when
        // the worker did NOT recover in the window, so a wedged monitor is diagnosable
        // rather than invisible. The retry proceeds regardless (a still-dead worker
        // just fails the retry too).
        if recovered.is_err() {
            tracing::debug!(target: "hj_lsapi", ?wait, "lsphp did not return to Good within the recovery window; retrying anyway");
        }
        // Whether or not it recovered in time, drop stale idle sockets so the
        // retry dials fresh; a still-dead worker simply fails the retry too.
        self.pool.clear();
        true
    }

    /// The pool's effective init timeout (used to bound the recovery wait). We do
    /// not expose it on the pool, so mirror the handler's read timeout as a sane
    /// upper bound; the `RECOVERY_WAIT_CAP` is the real ceiling.
    fn pool_init_timeout(&self) -> Duration {
        RECOVERY_WAIT_CAP
    }

    /// Decide whether to proceed with a retry given the failure kind and how many
    /// retries have already happened, performing any recovery the kind requires.
    ///
    /// - `PreFlush` (the worker may be down): retry only on the FIRST failure, gated
    ///   on the monitor-driven `retry` flag, after `recover_before_retry()` nudges a
    ///   restart + clears stale sockets (which itself waits up to `RECOVERY_WAIT_CAP`).
    /// - `IdempotentReset` (a pre-response reset on an idempotent request; worker is
    ///   fine, request is replayable): retry up to `IDEMPOTENT_RETRY_MAX` times on a
    ///   fresh dial — no restart, just a short backoff so a recycle BURST can resolve.
    ///   Bail if the supervisor went `Bad` mid-burst, so a real outage 503s fast
    ///   instead of every request amplifying load by the retry budget.
    ///
    /// `attempt` is the number of failures so far (1 = the first dispatch failed).
    async fn proceed_with_retry(&self, kind: RetryKind, attempt: u32) -> bool {
        match kind {
            RetryKind::IdempotentReset | RetryKind::UnreadReset => {
                attempt <= IDEMPOTENT_RETRY_MAX && !self.supervisor_is_bad()
            }
            RetryKind::StaleReuse => {
                // Single recycled idle socket failed on BEGIN_REQUEST write:
                // retry on a fresh dial without flushing healthy sibling sockets
                // across the pool or nudging the supervisor.
                attempt <= IDEMPOTENT_RETRY_MAX && !self.supervisor_is_bad()
            }
            RetryKind::PreFlush => attempt == 1 && self.retry && self.recover_before_retry().await,
        }
    }

    /// Content-length path with a bounded retry loop (pre-flush recovery or
    /// stale-reused re-dial with backoff). `begin` is the pre-encoded
    /// BEGIN_REQUEST packet (owned here, re-written by reference each attempt);
    /// only the body is replayed.
    async fn dispatch_streaming_retrying(
        &self,
        idempotent: bool,
        is_head: bool,
        body_preread: bool,
        begin: &[u8],
        body_len: i32,
        body: hj_core::IncomingBody,
        inflight: &mut Option<InFlightGuard>,
    ) -> Result<Response, HandlerError> {
        // Held for the whole dispatch: on drop (any exit path) it releases the
        // breaker's half-open trial slot so recovery can be re-probed (#125).
        let _trial = match self.admitted() {
            Some(guard) => guard,
            None => return Err(HandlerError::ServiceUnavailable),
        };
        let mut body = body;
        let mut attempt: u32 = 0;
        let mut last_retry: Option<RetryKind> = None;
        let mut fresh = false;
        loop {
            match self
                .dispatch_streaming(
                    idempotent,
                    is_head,
                    body_preread,
                    begin,
                    body_len,
                    body,
                    &mut *inflight,
                    fresh,
                )
                .await
            {
                Attempt::Done(r) => return tag_retry(r, last_retry),
                Attempt::Retry {
                    body: b,
                    reason,
                    kind,
                } => {
                    attempt += 1;
                    let proceed = self.proceed_with_retry(kind, attempt).await;
                    if kind.is_reset_replay() {
                        self.pool.note_reset_replay(!proceed);
                    }
                    if !proceed {
                        // Exhausted/blocked: 503 if the worker is bad, else the reason.
                        return Err(self.retry_exhausted(reason));
                    }
                    if kind.is_reset_replay() {
                        tokio::time::sleep(IDEMPOTENT_RETRY_BACKOFF).await;
                        fresh = true;
                    } else if matches!(kind, RetryKind::StaleReuse) {
                        fresh = true;
                    }
                    last_retry = Some(kind);
                    body = b; // replay the body for the next attempt
                }
            }
        }
    }

    /// Buffered (chunked) path with a bounded retry loop (pre-flush recovery or
    /// stale-reused re-dial with backoff). `begin` is the pre-encoded
    /// BEGIN_REQUEST packet (owned here, re-written by reference each attempt).
    async fn dispatch_buffered_retrying(
        &self,
        idempotent: bool,
        is_head: bool,
        body_preread: bool,
        begin: &[u8],
        body: Bytes,
        lease: Option<&Arc<BodyBufferLease>>,
        inflight: &mut Option<InFlightGuard>,
    ) -> Result<Response, HandlerError> {
        // Held for the whole dispatch: on drop (any exit path) it releases the
        // breaker's half-open trial slot so recovery can be re-probed (#125).
        let _trial = match self.admitted() {
            Some(guard) => guard,
            None => return Err(HandlerError::ServiceUnavailable),
        };
        let mut body = body;
        let mut attempt: u32 = 0;
        let mut last_retry: Option<RetryKind> = None;
        let mut fresh = false;
        loop {
            match self
                .dispatch_buffered(
                    idempotent,
                    is_head,
                    body_preread,
                    begin,
                    body,
                    lease,
                    &mut *inflight,
                    fresh,
                )
                .await
            {
                Attempt::Done(r) => return tag_retry(r, last_retry),
                Attempt::Retry {
                    body: b,
                    reason,
                    kind,
                } => {
                    attempt += 1;
                    let proceed = self.proceed_with_retry(kind, attempt).await;
                    if kind.is_reset_replay() {
                        self.pool.note_reset_replay(!proceed);
                    }
                    if !proceed {
                        return Err(self.retry_exhausted(reason));
                    }
                    if kind.is_reset_replay() {
                        tokio::time::sleep(IDEMPOTENT_RETRY_BACKOFF).await;
                        fresh = true;
                    } else if matches!(kind, RetryKind::StaleReuse) {
                        fresh = true;
                    }
                    last_retry = Some(kind);
                    body = b;
                }
            }
        }
    }

    /// Map a final, still-replayable failure to a status: a `Bad` supervisor means
    /// the worker is down (503); otherwise surface the original bad-gateway reason.
    fn retry_exhausted(&self, reason: HandlerError) -> HandlerError {
        if self.supervisor_is_bad() {
            HandlerError::ServiceUnavailable
        } else {
            reason
        }
    }
}

impl Lsapi {
    /// CONTENT-LENGTH PATH: send BEGIN_REQUEST with the concrete length and then
    /// stream the raw body bytes on a separate owned write half while the response
    /// is read on the owned read half — concurrently, never awaiting the writer
    /// before the first response packet (lsphp may answer before draining body).
    async fn dispatch_streaming(
        &self,
        idempotent: bool,
        is_head: bool,
        body_preread: bool,
        begin: &[u8],
        body_len: i32,
        body: hj_core::IncomingBody,
        inflight: &mut Option<InFlightGuard>,
        fresh: bool,
    ) -> Attempt<hj_core::IncomingBody> {
        // PRE-FLUSH (replayable): pool acquire. On failure, hand the (untouched)
        // body back so the caller can retry on a fresh connection.
        let acq_start = Instant::now();
        // (#315) GET/HEAD with no body: skip the pool's reuse probe — the
        // IdempotentReset replay below covers a dead reuse, on a fresh dial.
        let mut conn = match if fresh {
            self.pool.acquire_fresh().await
        } else if idempotent && body_len == 0 {
            self.pool.acquire_unprobed().await
        } else {
            self.pool.acquire().await
        } {
            Ok(c) => c,
            Err(e) => match &e {
                // Capacity (semaphore timed out) / pool closed / breaker open. Retrying
                // would just re-wait the full init_timeout on the same exhausted
                // semaphore — doubling time-to-503 under overload — or re-hit an open
                // breaker. Fail fast with a terminal 503, no retry (#132).
                crate::pool::PoolError::Timeout(_)
                | crate::pool::PoolError::Closed
                | crate::pool::PoolError::CircuitOpen => {
                    return Attempt::Done(Err(HandlerError::ServiceUnavailable));
                }
                // Connection refused: the backend is down (lsphp restart window). Hand the
                // untouched body back so the caller can replay on a fresh connection.
                crate::pool::PoolError::Connect(_) => {
                    return Attempt::Retry {
                        body,
                        reason: HandlerError::BadGateway(format!("lsapi connect: {e}")),
                        kind: RetryKind::PreFlush,
                    };
                }
            },
        };
        let acquire = acq_start.elapsed();

        // Write the pre-encoded BEGIN_REQUEST on the (still un-split) conn so a
        // pre-flush failure is cleanly distinguishable (request is REPLAYABLE until
        // this flushes). The request body is NOT touched until after the flush
        // below, so a failure here is still safely replayable.
        let begin_fail_kind = begin_failure_kind(idempotent && body_len == 0, conn.is_reused());
        conn.begin_request();
        if let Err((op, e)) = write_and_flush_begin(conn.stream_mut(), begin).await {
            conn.poison();
            return Attempt::Retry {
                body,
                reason: HandlerError::BadGateway(format!("lsapi {op} begin: {e}")),
                kind: begin_fail_kind,
            };
        }
        // === COMMITTED: from here the request is non-replayable. ===

        // Tier 2 in-flight clock starts HERE — request committed to lsphp (BEGIN_REQUEST
        // flushed), so the pool acquire above is excluded (#47). On an idempotent-reset
        // retry this replaces the prior attempt's guard.
        // A bodied request starts the clock when its upload finishes instead (#660): the
        // Tier-2 kill must not fire on a slow but progressing upload (read_response).
        *inflight = if body_len > 0 {
            None
        } else {
            self.monitor.as_ref().map(|m| m.inflight().begin())
        };

        let (read_half, mut write_half, guard) = conn.into_split();
        let guard = Arc::new(guard);
        let scanned_body = (body_len > 0 && !body_preread).then(|| guard.clone());

        // Cancellation shared between the two halves. The response side notifies
        // it when it finishes (clean RESP_END, error, client disconnect, timeout)
        // so a body pump still blocked on a slow/stalled/abandoned upload unblocks
        // and drops its Arc<ReturnGuard> — releasing the semaphore permit and the
        // write-half fd instead of leaking them.
        let cancel = Arc::new(tokio::sync::Notify::new());
        let mut body_done = None;

        // (a) BODY-PUMP TASK: pull hyper frames -> write half, writing EXACTLY the
        //     declared `body_len` bytes. On a clean exact-length finish it deposits
        //     the write half so the socket can be re-pooled. On under/over-delivery,
        //     cap-exceed, IO error, body error, OR a cancel signal it shuts the
        //     write half down (closing the write direction so lsphp's body read
        //     returns short) and poisons the guard so the socket is never reused.
        let body_guard = guard.clone();
        let body_cancel = cancel.clone();
        let max_body = self.max_body;
        // Bound for an idle/stalled writer: if neither a body frame nor a socket
        // write makes progress for this long, abandon the upload (free the permit).
        let write_timeout = self.read_timeout;
        if body_len == 0 {
            // (#281) ZERO-LENGTH BODY (every GET/HEAD): the spawned pump would
            // immediately observe end-of-body and take the Complete path — flush +
            // deposit. Do it inline: one task spawn + Notify Arc pair + a scheduler
            // round-trip per PHP GET removed. No frame can arrive (the request has
            // no body to stream), so there is nothing the task would have raced;
            // the response side never waits on this task, and a later
            // `cancel.notify_*` with no listener is a harmless stored permit.
            if write_half.flush().await.is_err() {
                guard.poison();
            } else {
                guard.deposit_write(write_half);
            }
        } else {
            if body_preread {
                guard.mark_preread_body();
            } else {
                guard.mark_carried_body();
            }
            let done = Arc::new(tokio::sync::Notify::new());
            let pump_done = done.clone();
            body_done = Some(done);
            tokio::spawn(async move {
                pump_request_body(PumpArgs {
                    body,
                    write_half,
                    guard: body_guard,
                    cancel: body_cancel,
                    body_len: body_len as i64,
                    max_body,
                    idle_timeout: write_timeout,
                    scan: !body_preread,
                })
                .await;
                pump_done.notify_one();
            });
        }

        // (b) RESPONSE TASK is THIS function continuing on the read half. We read
        //     the first response packet immediately (no await on the writer), then
        //     hand the read half + guard to the streaming body pump. The body pump
        //     observes `cancel` once the response side is done.
        let sent_at = Instant::now();
        let response = self
            .read_response(
                read_half, guard, cancel, body_done, inflight, acquire, sent_at, is_head,
            )
            .await;
        // The pump flags the guard before it shuts the socket down, so a response
        // or read failure caused by that shutdown already sees the flag.
        if scanned_body.is_some_and(|guard| guard.embedded_begin_blocked()) {
            return Attempt::Done(Err(HandlerError::BadRequest));
        }
        match response {
            Ok(resp) => Attempt::Done(Ok(resp)),
            Err(fail) => {
                // RESET RETRY: a connection reset/closed before any response byte, with
                // NO body to replay (body_len == 0): an idempotent request, or an unread
                // one of any method. The client has seen nothing; replay on a fresh dial
                // (the first attempt's empty pump finishes on its own). Covers both a
                // stale reused socket and a fresh dial that reset during a recycle
                // burst — the retry loop bounds + backs off either way. A body streamed
                // from the client is gone, so it is never replayed here.
                match fail.replay(idempotent, body_len == 0, false) {
                    Some(kind) => Attempt::Retry {
                        body: empty_incoming_body(),
                        reason: fail.err,
                        kind,
                    },
                    None => Attempt::Done(Err(fail.err)),
                }
            }
        }
    }

    /// CHUNKED PATH: the body is already buffered (bounded to cap). Send
    /// BEGIN_REQUEST with the concrete buffered length, FLUSH it alone (the
    /// pre-flush replay boundary), then write the buffered body bytes, and read the
    /// response on the same connection (no split needed). BEGIN_REQUEST is flushed
    /// separately from the body so a partial write cannot deliver the whole packet
    /// (starting the PHP script) before a failure that would otherwise be replayed
    /// — see the inline comment below.
    async fn dispatch_buffered(
        &self,
        idempotent: bool,
        is_head: bool,
        body_preread: bool,
        begin: &[u8],
        body: Bytes,
        lease: Option<&Arc<BodyBufferLease>>,
        inflight: &mut Option<InFlightGuard>,
        fresh: bool,
    ) -> Attempt<Bytes> {
        // A large buffered body written in full before any response read deadlocks
        // against a script that writes a large response before draining its input
        // (#806). Stream it concurrently with the response instead; the BEGIN packet
        // already carries the buffered length, and the streaming path hands back an
        // untouched body only for a pre-flush failure, so replaying the retained
        // bytes there is exactly as safe as replaying them here.
        if body.len() > BUFFERED_INLINE_WRITE_MAX {
            // collect_to_cap bounds a buffered body to i32::MAX.
            let body_len = body.len() as i32;
            return match self
                .dispatch_streaming(
                    idempotent,
                    is_head,
                    body_preread,
                    begin,
                    body_len,
                    full_incoming_body(body.clone(), lease.cloned()),
                    inflight,
                    fresh,
                )
                .await
            {
                Attempt::Done(r) => Attempt::Done(r),
                Attempt::Retry { reason, kind, .. } => Attempt::Retry { body, reason, kind },
            };
        }
        // PRE-FLUSH (replayable): pool acquire. Hand the buffered body back on a
        // failure so the caller can replay it on a fresh connection.
        let acq_start = Instant::now();
        // (#315) Same skip as dispatch_streaming for a BUFFERED empty body.
        let mut conn = match if fresh {
            self.pool.acquire_fresh().await
        } else if idempotent && body.is_empty() {
            self.pool.acquire_unprobed().await
        } else {
            self.pool.acquire().await
        } {
            Ok(c) => c,
            Err(e) => match &e {
                // Capacity (semaphore timed out) / pool closed / breaker open. Retrying
                // would just re-wait the full init_timeout on the same exhausted
                // semaphore — doubling time-to-503 under overload — or re-hit an open
                // breaker. Fail fast with a terminal 503, no retry (#132).
                crate::pool::PoolError::Timeout(_)
                | crate::pool::PoolError::Closed
                | crate::pool::PoolError::CircuitOpen => {
                    return Attempt::Done(Err(HandlerError::ServiceUnavailable));
                }
                // Connection refused: the backend is down (lsphp restart window). Hand the
                // untouched body back so the caller can replay on a fresh connection.
                crate::pool::PoolError::Connect(_) => {
                    return Attempt::Retry {
                        body,
                        reason: HandlerError::BadGateway(format!("lsapi connect: {e}")),
                        kind: RetryKind::PreFlush,
                    };
                }
            },
        };
        let acquire = acq_start.elapsed();

        // Write BEGIN_REQUEST ALONE first, then flush, BEFORE any body byte — the
        // same pre-flush boundary the streaming path uses. This is required for
        // replay safety: `write_all` loops over multiple `write()` syscalls, so if
        // we coalesced BEGIN_REQUEST + body into one buffer, a partial write could
        // deliver the COMPLETE BEGIN_REQUEST packet (plus some body) into lsphp's
        // socket buffer before erroring. lsphp's `readReq` (vendor/lsapilib.c:1361)
        // parses the whole BEGIN_REQUEST packet, then `LSAPI_Accept_r` returns and
        // the PHP script BEGINS EXECUTING (the body is pulled lazily later by
        // `LSAPI_ReadReqBody_r`, :1788). Replaying after that double-executes the
        // script — including its side effects. By writing BEGIN_REQUEST alone, a
        // partial/failed write of it leaves lsphp blocked inside `readReq` (the
        // packet is incomplete, Accept never returns, the script never starts), so
        // it is genuinely replayable.
        let begin_fail_kind = begin_failure_kind(idempotent && body.is_empty(), conn.is_reused());
        conn.begin_request();
        if let Err((op, e)) = write_and_flush_begin(conn.stream_mut(), begin).await {
            conn.poison();
            return Attempt::Retry {
                body,
                reason: HandlerError::BadGateway(format!("lsapi {op} begin: {e}")),
                kind: begin_fail_kind,
            };
        }
        // === COMMITTED: the BEGIN_REQUEST packet is on the wire; lsphp's readReq
        // can now return and the script can start. Everything past here is
        // NON-REPLAYABLE — a body write failure poisons the conn and surfaces a
        // terminal BadGateway, NEVER an Attempt::Retry (replaying would run the
        // script a second time). ===

        // Tier 2 in-flight clock starts HERE — request committed to lsphp (BEGIN_REQUEST
        // flushed), so the pool acquire above is excluded (#47). On an idempotent-reset
        // retry this replaces the prior attempt's guard.
        *inflight = self.monitor.as_ref().map(|m| m.inflight().begin());
        if !body.is_empty() {
            // Bound the buffered-body write the same way the streaming pump bounds its writes
            // (`write_timeout = self.read_timeout`). A worker wedged before/while reading the body
            // backpressures the UDS; without a deadline `write_all`/`flush` block indefinitely while
            // HOLDING the pool permit, so one stuck worker can pin pool slots (availability DoS).
            // Post-flush this is NON-REPLAYABLE, so on expiry poison + terminal 502.
            let write_body = async {
                let s = conn.stream_mut();
                if body_preread {
                    s.write_all(&body).await.map_err(BodyWriteError::Io)?;
                } else {
                    ScannedBodyWriter::new(body.len() as u64)
                        .push(s, body.clone())
                        .await?;
                }
                s.flush().await.map_err(BodyWriteError::Io)
            };
            match tokio::time::timeout(self.read_timeout, write_body).await {
                Ok(Ok(())) => {}
                Ok(Err(BodyWriteError::EmbeddedBegin)) => {
                    conn.poison();
                    self.pool.note_embedded_begin();
                    return Attempt::Done(Err(HandlerError::BadRequest));
                }
                Ok(Err(BodyWriteError::Io(e))) => {
                    conn.poison();
                    let reason = HandlerError::BadGateway(format!("lsapi write body: {e}"));
                    // The worker closed before taking a body PHP reads whole before the
                    // script runs, so the script never started (a retiring worker drops
                    // the request as soon as its first bytes arrive).
                    if body_preread
                        && matches!(
                            e.kind(),
                            std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
                        )
                    {
                        return Attempt::Retry {
                            body,
                            reason,
                            kind: RetryKind::UnreadReset,
                        };
                    }
                    return Attempt::Done(Err(reason));
                }
                Err(_) => {
                    conn.poison();
                    return Attempt::Done(Err(HandlerError::BadGateway(
                        "lsapi write body: timeout".to_string(),
                    )));
                }
            }
        }

        let sent_at = Instant::now();
        let read_result = if body.is_empty() {
            self.read_response_unsplit(conn, body_preread, false, acquire, sent_at, is_head, None)
                .await
        } else {
            let (read_half, write_half, guard) = conn.into_split();
            if body_preread {
                guard.mark_preread_body();
            } else {
                guard.mark_carried_body();
            }
            guard.deposit_write(write_half);
            let guard = Arc::new(guard);
            let cancel = Arc::new(tokio::sync::Notify::new());
            self.read_response(
                read_half, guard, cancel, None, inflight, acquire, sent_at, is_head,
            )
            .await
        };
        match read_result {
            Ok(resp) => Attempt::Done(Ok(resp)),
            Err(fail) => {
                // RESET RETRY: a connection reset/closed before any response byte, for
                // an idempotent request with no body, or a reset the worker left unread.
                // After BEGIN+body are flushed the worker may already have acted on a
                // body, so a bodied replay needs both the unread reset and a body PHP
                // reads whole before the script starts.
                match fail.replay(idempotent, body.is_empty(), body_preread) {
                    Some(kind) => Attempt::Retry {
                        body,
                        reason: fail.err,
                        kind,
                    },
                    None => Attempt::Done(Err(fail.err)),
                }
            }
        }
    }

    /// Fast-path response reader for buffered requests (`dispatch_buffered`): reads
    /// directly off the unsplit [`PooledConn`] without `into_split()`, `ReturnGuard`,
    /// `Arc<Notify>`, `Mutex` locks, or `reunite()`. Only splits the socket if the
    /// response requires async streaming or a post-body `RESP_END` drain task.
    #[allow(clippy::too_many_arguments)]
    async fn read_response_unsplit(
        &self,
        mut conn: crate::pool::PooledConn,
        body_preread: bool,
        carried_body: bool,
        acquire: Duration,
        sent_at: Instant,
        is_head: bool,
        resumed: Option<(Bytes, Bytes)>,
    ) -> Result<Response, ReadFail> {
        let deadline = self.max_process_time.map(|d| sent_at + d);
        let mut reader = PacketReader::with_deadline(self.read_timeout, deadline);
        // A resumed read starts at bytes the on-core path already holds: the raw
        // RESP_HEADER packet onward, plus the body payload it parsed before handing over.
        let mut prelude: Vec<Bytes> = Vec::new();
        if let Some((from_head, consumed_body)) = resumed {
            reader.push_prefetched(&from_head);
            if !consumed_body.is_empty() {
                prelude.push(consumed_body);
            }
        }
        let mut accept_worker_pid = true;
        let mut saw_packet = false;
        let (mut response, enforced_len, unbuffered) = loop {
            let next = reader.next(conn.stream_mut()).await;
            let first_packet = !saw_packet;
            if matches!(next, Ok(Some(_))) {
                saw_packet = true;
            }
            match next {
                Ok(Some(frame)) => match frame.ptype {
                    PacketType::RespHeader => {
                        let ttfb = sent_at.elapsed();
                        let little_endian = (frame.flag & ENDIAN_BIT) == HOST_LSAPI_ENDIAN;
                        match parse_inline_response_head_bytes(
                            frame.body,
                            little_endian,
                            is_head,
                            Some((acquire, ttfb)),
                        ) {
                            Ok(parsed) => break parsed,
                            Err(e) => {
                                conn.poison();
                                return Err(ReadFail::terminal(e));
                            }
                        }
                    }
                    PacketType::StderrStream => {
                        if accept_worker_pid {
                            if let Some(pid) = lsapi_worker_pid(&frame.body) {
                                conn.record_worker_pid(pid);
                            } else {
                                log_stderr(&frame.body);
                            }
                            accept_worker_pid = false;
                        } else {
                            log_stderr(&frame.body);
                        }
                    }
                    PacketType::ReqReceived => {
                        accept_worker_pid = false;
                    }
                    ptype @ (PacketType::RespEnd | PacketType::ConnClose) => {
                        conn.poison();
                        return Err(ended_before_headers(
                            ptype == PacketType::ConnClose && first_packet && conn.is_reused(),
                        ));
                    }
                    PacketType::InternalError => {
                        conn.poison();
                        return Err(ReadFail::terminal(HandlerError::BadGateway(
                            "lsapi internal error".into(),
                        )));
                    }
                    PacketType::RespStream
                    | PacketType::BeginRequest
                    | PacketType::AbortRequest => {
                        conn.poison();
                        return Err(ReadFail::terminal(HandlerError::BadGateway(
                            "lsapi response packet before headers".into(),
                        )));
                    }
                },
                Ok(None) => {
                    conn.poison();
                    return Err(closed_before_headers(saw_packet));
                }
                Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
                    conn.poison();
                    return Err(ReadFail::terminal(HandlerError::GatewayTimeout));
                }
                Err(e) => {
                    conn.poison();
                    let transport_drop = matches!(
                        e.kind(),
                        std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::BrokenPipe
                            | std::io::ErrorKind::ConnectionAborted
                    );
                    if !saw_packet && reader.unparsed().is_empty() && transport_drop {
                        let mut fail = ReadFail::retryable(HandlerError::BadGateway(format!(
                            "lsapi read: {e}"
                        )));
                        fail.unread = e.kind() == std::io::ErrorKind::ConnectionReset;
                        return Err(fail);
                    }
                    return Err(ReadFail::terminal(HandlerError::BadGateway(format!(
                        "lsapi read: {e}"
                    ))));
                }
            }
        };

        let complete_at = enforced_len.filter(|&len| len <= INLINE_BODY_CAP as u64 && !unbuffered);
        // The initial drain can consume a quarter MiB before it decides
        // to stream. Track those read buffers too, not just the final one.
        let slabs = (enforced_len.is_none() && crate::slabs::tracking())
            .then(|| reader.track_buffers(&mut prelude));
        let mut prelude_len: usize = prelude.iter().map(Bytes::len).sum();
        let mut fills = 0;
        enum InlineEnd {
            Repool,
            Poison,
            Tail,
        }
        let inline_end: Option<InlineEnd> = loop {
            match reader.try_parse() {
                Ok(Some(frame)) => match frame.ptype {
                    PacketType::RespStream => {
                        prelude_len += frame.body.len();
                        if !frame.body.is_empty() {
                            prelude.push(frame.body);
                        }
                        if prelude_len > INLINE_BODY_CAP {
                            break None;
                        }
                    }
                    PacketType::StderrStream => log_stderr(&frame.body),
                    PacketType::ReqReceived => {}
                    PacketType::RespEnd => break Some(InlineEnd::Repool),
                    PacketType::ConnClose => break Some(InlineEnd::Poison),
                    PacketType::InternalError => {
                        conn.poison();
                        return Err(ReadFail::terminal(HandlerError::BadGateway(
                            "lsapi internal error".into(),
                        )));
                    }
                    _ => {}
                },
                Ok(None) => {
                    if let Some(len) = complete_at {
                        if prelude_len as u64 >= len {
                            reader.expect_body(0);
                            if fills < INLINE_FILL_READS
                                && reader.try_fill_stream(conn.stream_mut())
                            {
                                fills += 1;
                                continue;
                            }
                            break Some(InlineEnd::Tail);
                        }
                        reader.expect_body((len - prelude_len as u64) as usize);
                        if fills < INLINE_FILL_READS && reader.try_fill_stream(conn.stream_mut()) {
                            fills += 1;
                            continue;
                        }
                    } else if enforced_len.is_none()
                        && !unbuffered
                        && prelude_len <= INLINE_BODY_CAP
                        && fills < INLINE_FILL_READS
                    {
                        // Unframed PHP responses (omitted Content-Length) often sit
                        // completely in the UDS kernel buffer behind the initial header
                        // read. Drain only what is already readable (non-blocking) up to
                        // INLINE_BODY_CAP; if EAGAIN hits before RESP_END, fall through
                        // immediately to the streaming pump without waiting.
                        let budget = (INLINE_BODY_CAP - prelude_len).min(PacketReader::READ_CHUNK);
                        reader.expect_body(budget);
                        if reader.try_fill_stream(conn.stream_mut()) {
                            fills += 1;
                            continue;
                        }
                    }
                    break None;
                }
                Err(e) => {
                    conn.poison();
                    return Err(ReadFail::terminal(HandlerError::BadGateway(format!(
                        "lsapi resp parse: {e}"
                    ))));
                }
            }
        };

        reader.expect_body(0);
        if let Some(end) = inline_end {
            if matches!(end, InlineEnd::Poison) && enforced_len.is_none() {
                conn.poison();
                return Err(ReadFail::terminal(HandlerError::BadGateway(
                    "lsapi connection closed before RESP_END".into(),
                )));
            }
            if let Some(len) = enforced_len
                && (prelude_len as u64) < len
            {
                conn.poison();
                return Err(ReadFail::terminal(HandlerError::BadGateway(format!(
                    "lsapi response body truncated: declared {len} bytes, received {prelude_len}"
                ))));
            }
            let over_delivered = enforced_len.is_some_and(|len| prelude_len as u64 > len);
            let body = inline_body(
                prelude,
                enforced_len.map_or(prelude_len, |len| len as usize),
            );
            let path = match end {
                InlineEnd::Repool
                    if !over_delivered
                        && !reader.has_buffered()
                        && (!carried_body || body_preread) =>
                {
                    // Clean inline completion: dropping `conn` returns the unsplit
                    // UnixStream straight to the idle pool — zero split/Arc/Mutex.
                    conn.request_complete();
                    drop(conn);
                    ResponseBodyPath::Inline
                }
                InlineEnd::Repool | InlineEnd::Poison => {
                    if carried_body
                        && !body_preread
                        && !over_delivered
                        && !reader.has_buffered()
                        && matches!(end, InlineEnd::Repool)
                    {
                        self.pool.note_body_conn_close();
                    }
                    conn.poison();
                    drop(conn);
                    ResponseBodyPath::Inline
                }
                InlineEnd::Tail => {
                    tokio::spawn(drain_unsplit_tail(
                        conn,
                        reader,
                        Arc::clone(&self.pool),
                        over_delivered,
                        carried_body,
                        body_preread,
                    ));
                    ResponseBodyPath::InlineTail
                }
            };
            self.pool.note_response_body(path);
            response
                .extensions_mut()
                .insert(hj_core::FreshBody::of(&body));
            *response.body_mut() = Body::Full(body);
            return Ok(response);
        }

        // Slow path: response needs async streaming — split `conn` now and hand off
        // to the existing streaming body pump.
        let (read_half, write_half, guard) = conn.into_split();
        if carried_body {
            if body_preread {
                guard.mark_preread_body();
            } else {
                guard.mark_carried_body();
            }
        }
        guard.deposit_write(write_half);
        let guard = Arc::new(guard);
        let cancel = Arc::new(tokio::sync::Notify::new());
        let (tx, body) = Channel::new(8);
        if let Some(slabs) = slabs {
            response
                .extensions_mut()
                .insert(slabs.with_read_ahead(prelude_len));
        }
        tokio::spawn(pump_body(
            ResponseTail {
                read_half,
                reader,
                guard,
                cancel,
                declared_len: enforced_len,
            },
            Some(tx),
            prelude,
            0,
            false,
        ));
        self.pool.note_response_body(ResponseBodyPath::Streamed);
        if unbuffered {
            response.extensions_mut().insert(hj_core::ProxiedBody);
        }
        *response.body_mut() = Body::Stream(BoxBody::new(body));
        Ok(response)
    }

    /// Read RESP_HEADER off `read_half`, build the response head, and spawn the
    /// streaming body pump (RESP_STREAM -> channel) over the rest of the read half.
    /// `guard` re-pools the socket once BOTH the read completed cleanly here AND
    /// the write side deposited its half.
    #[allow(clippy::too_many_arguments)]
    async fn read_response(
        &self,
        mut read_half: OwnedReadHalf,
        guard: Arc<ReturnGuard>,
        cancel: Arc<tokio::sync::Notify>,
        mut body_done: Option<Arc<tokio::sync::Notify>>,
        inflight: &mut Option<InFlightGuard>,
        acquire: Duration,
        sent_at: Instant,
        is_head: bool,
    ) -> Result<Response, ReadFail> {
        // Any early return from header-reading means the response side is done;
        // wake a body pump that may still be blocked so it stops and frees its
        // permit + write-half fd. We use `notify_one` (not `notify_waiters`) so the
        // signal is STORED as a permit if the body pump is momentarily not parked
        // on `cancel.notified()` — closing the lost-wakeup window. (The body pump's
        // idle_timeout is a further backstop, so a leak can never be permanent.)
        let fail = |guard: &Arc<ReturnGuard>, cancel: &Arc<tokio::sync::Notify>| {
            guard.poison();
            cancel.notify_one();
        };
        // Tier 1 TOTAL processing deadline (in addition to the per-read idle
        // timeout). Spans BOTH the header read here and the streaming body below.
        // While a request-body pump is still delivering, neither the idle timeout
        // nor the deadline runs (LSWS: the extapp timeout starts once the body is
        // fully sent); the pump's own idle timer bounds a stalled upload, and its
        // end (complete OR abort) arms both clocks.
        let deadline = || self.max_process_time.map(|d| Instant::now() + d);
        let mut reader = PacketReader::with_deadline(
            self.read_timeout,
            if body_done.is_none() {
                deadline()
            } else {
                None
            },
        );
        let mut accept_worker_pid = true;
        let mut saw_packet = false;
        let resp_header = loop {
            let next = match &body_done {
                None => reader.next(&mut read_half).await,
                Some(done) => tokio::select! {
                    biased;
                    r = reader.next_untimed(&mut read_half) => r,
                    _ = done.notified() => {
                        body_done = None;
                        reader.deadline = deadline();
                        *inflight = self.monitor.as_ref().map(|m| m.inflight().begin());
                        continue;
                    }
                },
            };
            let first_packet = !saw_packet;
            if matches!(next, Ok(Some(_))) {
                saw_packet = true;
            }
            match next {
                Ok(Some(frame)) => match frame.ptype {
                    PacketType::RespHeader => {
                        match RespHeader::parse_flagged(&frame.body, frame.flag) {
                            Ok(h) => break h,
                            Err(e) => {
                                fail(&guard, &cancel);
                                return Err(ReadFail::terminal(HandlerError::BadGateway(format!(
                                    "lsapi resp header: {e}"
                                ))));
                            }
                        }
                    }
                    PacketType::StderrStream => {
                        if accept_worker_pid {
                            if let Some(pid) = lsapi_worker_pid(&frame.body) {
                                guard.record_worker_pid(pid);
                            } else {
                                log_stderr(&frame.body);
                            }
                            accept_worker_pid = false;
                        } else {
                            log_stderr(&frame.body);
                        }
                    }
                    PacketType::ReqReceived => {
                        accept_worker_pid = false;
                    }
                    ptype @ (PacketType::RespEnd | PacketType::ConnClose) => {
                        fail(&guard, &cancel);
                        return Err(ended_before_headers(
                            ptype == PacketType::ConnClose && first_packet && guard.is_reused(),
                        ));
                    }
                    PacketType::InternalError => {
                        fail(&guard, &cancel);
                        return Err(ReadFail::terminal(HandlerError::BadGateway(
                            "lsapi internal error".into(),
                        )));
                    }
                    // Body bytes or a request-side packet ahead of the header mean the
                    // peer is out of step. Skipping the frame delivered a clean 200
                    // missing its first chunk; the worker already ran the request, so
                    // this is terminal rather than replayable.
                    PacketType::RespStream
                    | PacketType::BeginRequest
                    | PacketType::AbortRequest => {
                        fail(&guard, &cancel);
                        return Err(ReadFail::terminal(HandlerError::BadGateway(
                            "lsapi response packet before headers".into(),
                        )));
                    }
                },
                Ok(None) => {
                    // EOF before any response head: replayable only when lsphp sent
                    // nothing, i.e. a reused keep-alive socket it had already closed.
                    fail(&guard, &cancel);
                    return Err(closed_before_headers(saw_packet));
                }
                Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
                    // A hung worker, not a stale socket — a retry would just hang
                    // again, so this is terminal (504).
                    fail(&guard, &cancel);
                    return Err(ReadFail::terminal(HandlerError::GatewayTimeout));
                }
                Err(e) => {
                    // Only a transport drop BEFORE any packet/partial bytes (e.g.
                    // ECONNRESET/EPIPE on a stale keep-alive socket) is retryable.
                    // Protocol parse errors (InvalidData) or mid-packet EOF are
                    // terminal.
                    fail(&guard, &cancel);
                    let transport_drop = matches!(
                        e.kind(),
                        std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::BrokenPipe
                            | std::io::ErrorKind::ConnectionAborted
                    );
                    if !saw_packet && reader.unparsed().is_empty() && transport_drop {
                        let mut fail = ReadFail::retryable(HandlerError::BadGateway(format!(
                            "lsapi read: {e}"
                        )));
                        fail.unread = e.kind() == std::io::ErrorKind::ConnectionReset;
                        return Err(fail);
                    }
                    return Err(ReadFail::terminal(HandlerError::BadGateway(format!(
                        "lsapi read: {e}"
                    ))));
                }
            }
        };
        // First response byte (RESP_HEADER) received — this is the TTFB boundary.
        let ttfb = sent_at.elapsed();
        if body_done.is_some() {
            reader.deadline = deadline();
            *inflight = self.monitor.as_ref().map(|m| m.inflight().begin());
        }

        let declared_len = match parse_response_content_length(&resp_header.headers) {
            Ok(len) => len,
            Err(reason) => {
                fail(&guard, &cancel);
                return Err(ReadFail::terminal(HandlerError::BadGateway(format!(
                    "invalid lsapi Content-Length: {reason}"
                ))));
            }
        };

        // Build the response head straight into a pre-sized map, consuming the
        // parsed header list (no per-field clone). The slack covers the fields the
        // response transforms add (Date, `.htaccess` Header ops, Content-Encoding,
        // Vary, cache status), which otherwise regrew an exactly sized map.
        let status = http::StatusCode::from_u16(resp_header.status).unwrap_or(http::StatusCode::OK);
        let mut head = http::HeaderMap::with_capacity(
            resp_header.headers.len() + usize::from(declared_len.is_some()) + RESPONSE_HEADER_SLACK,
        );
        let mut has_status_header = None;
        for (name, value) in resp_header.headers {
            // PHP may emit a "Status: 404 Not Found" header.
            if name.as_str().eq_ignore_ascii_case("status") {
                if let Some(code) = value
                    .to_str()
                    .ok()
                    .and_then(|v| v.split_whitespace().next())
                    .and_then(|c| c.parse::<u16>().ok())
                    .and_then(|c| http::StatusCode::from_u16(c).ok())
                {
                    has_status_header = Some(code);
                }
                continue;
            }
            // Parsed and normalized once above. Re-emitting every upstream field
            // would preserve ambiguous duplicates in the downstream HeaderMap.
            if name == http::header::CONTENT_LENGTH {
                continue;
            }
            if let Err(e) = head.try_append(name, value) {
                fail(&guard, &cancel);
                return Err(ReadFail::terminal(HandlerError::Other(format!(
                    "build response: {e}"
                ))));
            }
        }
        if let Some(len) = declared_len
            && let Err(e) = head.try_append(http::header::CONTENT_LENGTH, len.into())
        {
            fail(&guard, &cancel);
            return Err(ReadFail::terminal(HandlerError::Other(format!(
                "build response: {e}"
            ))));
        }
        let status = has_status_header.unwrap_or(status);
        // A 1xx is never a final response: forwarded, an H1 client waits forever for the
        // real one and H2/H3 frame a malformed stream (#668).
        if status.is_informational() {
            fail(&guard, &cancel);
            return Err(ReadFail::terminal(HandlerError::BadGateway(format!(
                "lsapi final status {} is informational",
                status.as_u16()
            ))));
        }
        let enforced_len = if hj_core::response_body_forbidden(is_head, status) {
            None
        } else {
            declared_len
        };
        // (#949) A script that opts out of buffering (`X-Accel-Buffering: no`, then
        // `flush()`) is feeding a client that consumes it as it arrives: it keeps the
        // streaming path and its unbuffered-feed marker.
        let unbuffered = accel_buffering_off(&head);
        let mut response = Response::new(Body::Empty);
        *response.status_mut() = status;
        *response.headers_mut() = head;
        hj_core::handler::UpstreamServerError::Lsapi(status).attach(response.extensions_mut());
        response.extensions_mut().insert(LsapiTiming {
            acquire,
            ttfb,
            resumed: None,
        });

        // FAST PATH (the common PHP response): lsphp usually delivers the whole
        // response (RESP_HEADER + RESP_STREAM + RESP_END) in one socket write, so the
        // body packets are ALREADY in the reader's buffer after the header read. Drain
        // them with the SYNC `try_parse` and, if the whole body is in hand, return a
        // `Body::Full` — skipping the per-request response Channel + a spawned pump
        // task (a real cross-core hop between the LSAPI read and the h2/h1 send).
        //
        // (D1, #987) A declared Content-Length within the inline cap completes the
        // body once that many bytes are in hand: lsphp sends RESP_END only after the
        // app's post-flush deferred work (~100ms on XenForo pages). A few NON-BLOCKING
        // reads take in what the socket already holds; nothing un-buffered is ever
        // awaited here. RESP_END still decides re-pooling: when it is not buffered
        // yet, a tail task drains to it under the streaming pump's rules.
        //
        // The moment more bytes would have to be awaited, or the body exceeds
        // INLINE_BODY_CAP, fall back to the streaming pump, handing it the chunks
        // already collected as a `prelude` so none are lost.
        let complete_at = enforced_len.filter(|&len| len <= INLINE_BODY_CAP as u64 && !unbuffered);
        let mut prelude: Vec<Bytes> = Vec::new();
        let slabs = (enforced_len.is_none() && crate::slabs::tracking())
            .then(|| reader.track_buffers(&mut prelude));
        let mut prelude_len: usize = 0;
        let mut fills = 0;
        enum InlineEnd {
            Repool,    // clean RESP_END: deposit the read half so the socket re-pools
            Poison,    // ConnClose before RESP_END: complete only with a satisfied Content-Length
            Tail(u64), // declared length in hand before RESP_END: a task drains to it
        }
        let inline_end: Option<InlineEnd> = loop {
            match reader.try_parse() {
                Ok(Some(frame)) => match frame.ptype {
                    PacketType::RespStream => {
                        prelude_len += frame.body.len();
                        if !frame.body.is_empty() {
                            prelude.push(frame.body);
                        }
                        if prelude_len > INLINE_BODY_CAP {
                            break None; // too big to inline -> stream the remainder
                        }
                    }
                    PacketType::StderrStream => log_stderr(&frame.body),
                    PacketType::ReqReceived => {}
                    PacketType::RespEnd => break Some(InlineEnd::Repool),
                    PacketType::ConnClose => break Some(InlineEnd::Poison),
                    PacketType::InternalError => {
                        fail(&guard, &cancel);
                        return Err(ReadFail::terminal(HandlerError::BadGateway(
                            "lsapi internal error".into(),
                        )));
                    }
                    _ => {}
                },
                // No more COMPLETE packet is buffered.
                Ok(None) => {
                    if let Some(len) = complete_at {
                        if prelude_len as u64 >= len {
                            reader.expect_body(0);
                            if fills < INLINE_FILL_READS && reader.try_fill(&read_half) {
                                fills += 1;
                                continue;
                            }
                            break Some(InlineEnd::Tail(len));
                        }
                        reader.expect_body((len - prelude_len as u64) as usize);
                        if fills < INLINE_FILL_READS && reader.try_fill(&read_half) {
                            fills += 1;
                            continue;
                        }
                    } else if enforced_len.is_none()
                        && !unbuffered
                        && prelude_len <= INLINE_BODY_CAP
                        && fills < INLINE_FILL_READS
                    {
                        let budget = (INLINE_BODY_CAP - prelude_len).min(PacketReader::READ_CHUNK);
                        reader.expect_body(budget);
                        if reader.try_fill(&read_half) {
                            fills += 1;
                            continue;
                        }
                    }
                    // A socket read would have to wait: hand off to the async
                    // streaming pump (with the prelude).
                    break None;
                }
                Err(e) => {
                    fail(&guard, &cancel);
                    return Err(ReadFail::terminal(HandlerError::BadGateway(format!(
                        "lsapi resp parse: {e}"
                    ))));
                }
            }
        };

        reader.expect_body(0);
        if let Some(end) = inline_end {
            if matches!(end, InlineEnd::Poison) && enforced_len.is_none() {
                fail(&guard, &cancel);
                return Err(ReadFail::terminal(HandlerError::BadGateway(
                    "lsapi connection closed before RESP_END".into(),
                )));
            }
            if let Some(len) = enforced_len
                && (prelude_len as u64) < len
            {
                fail(&guard, &cancel);
                return Err(ReadFail::terminal(HandlerError::BadGateway(format!(
                    "lsapi response body truncated: declared {len} bytes, received {prelude_len}"
                ))));
            }
            let over_delivered = enforced_len.is_some_and(|len| prelude_len as u64 > len);
            let body = inline_body(
                prelude,
                enforced_len.map_or(prelude_len, |len| len as usize),
            );
            let path = match end {
                // Only a response that ended cleanly and honored its declared
                // length may return the LSAPI socket to the pool.
                // Bytes buffered past RESP_END (litespeed_finish_request's trailing
                // CONN_CLOSE) mean lsphp is closing this socket, or the stream is
                // out of sync; either way it must not be reused.
                InlineEnd::Repool if !over_delivered && !reader.has_buffered() => {
                    guard.deposit_read(read_half);
                    cancel.notify_one();
                    ResponseBodyPath::Inline
                }
                InlineEnd::Repool | InlineEnd::Poison => {
                    fail(&guard, &cancel);
                    ResponseBodyPath::Inline
                }
                // The consumer's body is already complete, so the tail only drains,
                // exactly as the streaming pump does once it has forwarded the
                // declared length.
                InlineEnd::Tail(len) => {
                    tokio::spawn(pump_body(
                        ResponseTail {
                            read_half,
                            reader,
                            guard,
                            cancel,
                            declared_len: enforced_len,
                        },
                        None,
                        Vec::new(),
                        len,
                        over_delivered,
                    ));
                    ResponseBodyPath::InlineTail
                }
            };
            self.pool.note_response_body(path);
            response
                .extensions_mut()
                .insert(hj_core::FreshBody::of(&body));
            *response.body_mut() = Body::Full(body);
            return Ok(response);
        }

        // STREAMING PATH: spawn a task that pumps RESP_STREAM -> channel body,
        // emitting the already-collected `prelude` chunks first so nothing buffered
        // during the header/inline phase is lost.
        //
        // (D1) The declared Content-Length lets the pump END the consumer's body the
        // moment that many bytes have been forwarded: lsphp holds the stream open past
        // the last content byte while the app runs post-flush deferred work (XenForo
        // jobs/session/stats — ~100ms on real pages) before RESP_END, and without the
        // declared length every store/collect/egress path waits that out on the
        // client's clock.
        let (tx, channel) = Channel::new(8);
        if let Some(slabs) = slabs {
            response
                .extensions_mut()
                .insert(slabs.with_read_ahead(prelude_len));
        }
        tokio::spawn(pump_body(
            ResponseTail {
                read_half,
                reader,
                guard,
                cancel,
                declared_len: enforced_len,
            },
            Some(tx),
            prelude,
            0,
            false,
        ));
        self.pool.note_response_body(ResponseBodyPath::Streamed);

        let boxed: BoxBody<Bytes, BoxError> = BoxBody::new(channel);
        *response.body_mut() = Body::Stream(boxed);
        // (#949) The transport streams a body so marked instead of holding it to
        // the buffering threshold; other PHP output keeps the buffered path.
        if unbuffered {
            response.extensions_mut().insert(hj_core::ProxiedBody);
        }
        Ok(response)
    }
}

fn accel_buffering_off(headers: &http::HeaderMap) -> bool {
    headers
        .get_all("x-accel-buffering")
        .iter()
        .any(|v| v.as_bytes().trim_ascii().eq_ignore_ascii_case(b"no"))
}

/// Arguments to [`pump_request_body`] (grouped to keep the spawn call readable).
struct PumpArgs {
    body: hj_core::IncomingBody,
    write_half: OwnedWriteHalf,
    guard: Arc<ReturnGuard>,
    /// Woken by the response side when it is done; lets a stalled writer bail.
    cancel: Arc<tokio::sync::Notify>,
    /// The CONCRETE `m_reqBodyLen` declared in BEGIN_REQUEST. lsphp will read
    /// exactly this many raw bytes off the socket, so the pump must write exactly
    /// this many for the socket to stay framed/re-poolable.
    body_len: i64,
    /// Hard ceiling (defense-in-depth); the per-request `body_len` is the precise
    /// cap and is normally hit first.
    max_body: u64,
    /// Idle ceiling: if no body frame arrives / no write completes within this
    /// window, abandon the upload so the permit + fd are not leaked.
    idle_timeout: Duration,
    /// PHP may leave the body partly unread: write it through a
    /// `ScannedBodyWriter`.
    scan: bool,
}

/// Why the body pump stopped, deciding whether the write half is re-poolable.
enum PumpEnd {
    /// Wrote exactly `body_len` bytes and the body ended cleanly: depositable.
    Complete,
    /// Anything else (short body, over-delivery, cap, IO/body error, cancel,
    /// idle timeout): the socket is desynced/dead and must NOT be re-pooled.
    Abort,
    /// The body holds bytes lsphp could run as a new request; they were not
    /// written and the request must fail.
    EmbeddedBegin,
}

/// Pump the REQUEST body to lsphp on the owned write half.
///
/// Pulls hyper `IncomingBody` frames (`BodyExt::frame`) and writes their data to
/// the write half, requiring the total to equal the declared `body_len` (the
/// concrete `m_reqBodyLen` lsphp will read). On an exact, clean finish it flushes
/// (but does NOT shut the half down — the conn is pooled and lsphp keys off
/// `m_reqBodyLen`, not EOF) and deposits the write half so the socket can be
/// re-pooled once the response is also fully read.
///
/// On ANY other outcome — under-delivery (`written < body_len`), over-delivery
/// (`written > body_len`), `max_body` exceeded, IO error, body error, a cancel
/// signal from the response side, or an idle timeout — it ABANDONS the upload:
/// it shuts the write half DOWN (closing the socket's write direction so lsphp's
/// `lsapi_read` on the body returns short and the request fails fast) and poisons
/// the guard so the socket is never reused. It does NOT write an ABORT_REQUEST
/// control frame: lsphp reads post-BEGIN_REQUEST bytes as RAW body, not as LSAPI
/// packets, and has no ABORT_REQUEST consumer (vendor/lsapilib.c), so an ABORT
/// frame would only corrupt the body PHP receives.
async fn pump_request_body(args: PumpArgs) {
    use http_body_util::BodyExt;
    let PumpArgs {
        mut body,
        mut write_half,
        guard,
        cancel,
        body_len,
        max_body,
        idle_timeout,
        scan,
    } = args;
    let cap = (max_body as i64).min(body_len.max(0));
    let mut scanned = scan.then(|| ScannedBodyWriter::new(body_len.max(0) as u64));
    let mut written: i64 = 0;

    // (LST1) One pinned idle timer, reused (reset per use) for both the frame-read
    // and the write waits below, instead of allocating a fresh `tokio::time::timeout`
    // (a new `Sleep`) on every frame. Cancellation behaviour is unchanged: the timer
    // arm aborts the upload exactly as the old `timeout(...)` did.
    let timer = tokio::time::sleep(idle_timeout);
    tokio::pin!(timer);
    let end = loop {
        // Race the next body frame against (a) the response side cancelling and
        // (b) an idle timeout. Either of the latter abandons the upload.
        timer.as_mut().reset(tokio::time::Instant::from_std(
            Instant::now() + idle_timeout,
        ));
        let frame = tokio::select! {
            // Same priority as the old `cancel` vs `timeout(frame)`: cancel, then
            // the frame, then the idle timer.
            biased;
            _ = cancel.notified() => break PumpEnd::Abort,
            f = body.frame() => f,
            _ = timer.as_mut() => break PumpEnd::Abort, // idle timeout
        };
        match frame {
            Some(Ok(frame)) => {
                if let Some(data) = frame.data_ref() {
                    if data.is_empty() {
                        continue;
                    }
                    written += data.len() as i64;
                    // Precise per-request cap: never write past the declared
                    // length (over-delivery would desync the next pooled request)
                    // and never past the hard ceiling.
                    if written > cap {
                        break PumpEnd::Abort;
                    }
                    let data = frame.into_data().expect("checked data_ref");
                    // Bound the write itself so a stalled lsphp reader (backpressure)
                    // cannot block us forever and leak the permit. Reuse the pinned
                    // timer, reset to a fresh idle window.
                    timer.as_mut().reset(tokio::time::Instant::from_std(
                        Instant::now() + idle_timeout,
                    ));
                    let wrote = tokio::select! {
                        biased;
                        _ = cancel.notified() => break PumpEnd::Abort,
                        w = write_body_data(&mut write_half, scanned.as_mut(), data) => w,
                        _ = timer.as_mut() => break PumpEnd::Abort, // write idle timeout
                    };
                    match wrote {
                        Ok(()) => {}
                        Err(BodyWriteError::EmbeddedBegin) => break PumpEnd::EmbeddedBegin,
                        // (item 7) Surface a broken-pipe/closed-socket write to lsphp
                        // instead of silently aborting the upload with no trace.
                        Err(BodyWriteError::Io(e)) => {
                            tracing::warn!(target: "hj_lsapi", error = %e, "lsphp request-body write failed; aborting upload");
                            break PumpEnd::Abort;
                        }
                    }
                    // lsphp reads exactly `body_len` bytes; once we have written
                    // them all we are DONE — do not await the body's final `None`
                    // (which may never come, or may race the response side's
                    // cancel and wrongly abort a complete upload).
                    if written == body_len {
                        break PumpEnd::Complete;
                    }
                }
                // Trailer frames carry no request body bytes for LSAPI; ignore.
            }
            Some(Err(_e)) => break PumpEnd::Abort, // client body errored
            None => {
                // End of body. Only an EXACT match is depositable; a short body
                // leaves lsphp waiting for the missing bytes.
                break if written == body_len {
                    PumpEnd::Complete
                } else {
                    PumpEnd::Abort
                };
            }
        }
    };

    match end {
        PumpEnd::Complete => {
            // Flush (but do NOT shut down — that would close the write direction
            // and break keep-alive). Deposit so the guard can reunite + re-pool
            // once the response is fully read.
            if write_half.flush().await.is_err() {
                guard.poison();
                return;
            }
            guard.deposit_write(write_half);
        }
        PumpEnd::Abort => {
            // Shut the write direction down so lsphp's raw body read returns short
            // (the only thing that actually stops it — there is no ABORT consumer)
            // and poison so the socket is dropped, never re-pooled. The response
            // side does not wait on `cancel`; it unblocks via its socket read
            // erroring on this shutdown or via its own read timeout, so we do not
            // need to notify here. Dropping this task's Arc<ReturnGuard> next is
            // what releases the semaphore permit.
            let _ = write_half.shutdown().await;
            guard.poison();
        }
        PumpEnd::EmbeddedBegin => {
            guard.block_embedded_begin();
            // Both directions: lsphp's body read ends at what was already written,
            // and its response writes fail, so the response side ends promptly.
            let _ = rustix::net::shutdown(write_half.as_ref(), rustix::net::Shutdown::Both);
        }
    }
}

async fn write_body_data(
    write_half: &mut OwnedWriteHalf,
    scanned: Option<&mut ScannedBodyWriter>,
    data: Bytes,
) -> Result<(), BodyWriteError> {
    match scanned {
        Some(writer) => writer.push(write_half, data).await,
        None => write_half
            .write_all(&data)
            .await
            .map_err(BodyWriteError::Io),
    }
}

/// The read side of an LSAPI response once its head is built: what the body pump
/// needs to finish the body and then settle the socket.
struct ResponseTail {
    read_half: OwnedReadHalf,
    reader: PacketReader,
    guard: Arc<ReturnGuard>,
    cancel: Arc<tokio::sync::Notify>,
    declared_len: Option<u64>,
}

/// Drain post-body LSAPI frames (`STDERR_STREAM`, trailing `RESP_STREAM`
/// over-delivery, and `RESP_END`) on an unsplit [`crate::pool::PooledConn`]
/// after an inline response has already delivered its declared `Content-Length`.
///
/// Avoids `UnixStream::into_split`, `ReturnGuard`, `Arc<Mutex>`, and `Arc<Notify>`
/// for bodyless/preread responses whose body finishes before `RESP_END`.
async fn drain_unsplit_tail(
    mut conn: crate::pool::PooledConn,
    mut reader: PacketReader,
    pool: Arc<LsapiPool>,
    mut over_delivered: bool,
    carried_body: bool,
    body_preread: bool,
) {
    loop {
        match reader.next(conn.stream_mut()).await {
            Ok(Some(frame)) => match frame.ptype {
                PacketType::RespStream => {
                    if !frame.body.is_empty() {
                        over_delivered = true;
                    }
                }
                PacketType::StderrStream => log_stderr(&frame.body),
                PacketType::ReqReceived => {}
                PacketType::RespEnd => break,
                PacketType::ConnClose | PacketType::InternalError => {
                    conn.poison();
                    return;
                }
                _ => {}
            },
            Ok(None) | Err(_) => {
                conn.poison();
                return;
            }
        }
    }
    if !over_delivered && !reader.has_buffered() && (!carried_body || body_preread) {
        conn.request_complete();
    } else {
        if carried_body && !body_preread && !over_delivered && !reader.has_buffered() {
            pool.note_body_conn_close();
        }
        conn.poison();
    }
}

/// Pump RESP_STREAM packets into the channel body, ending on RESP_END/close.
/// STDERR goes to tracing. On any error path (including the client receiver going
/// away mid-stream) we poison the guard so the connection is not reused; on a
/// clean RESP_END we deposit the read half so the guard can re-pool the socket
/// (only succeeds if the body writer also deposited its half).
///
/// `tx = None` with `sent` at the declared length is the inline tail: the consumer
/// already holds the whole body, so this only drains to RESP_END. `over_delivered`
/// carries bytes the inline drain already saw past the declared length.
async fn pump_body(
    tail: ResponseTail,
    tx: Option<Sender>,
    prelude: Vec<Bytes>,
    mut sent: u64,
    mut over_delivered: bool,
) {
    let ResponseTail {
        mut read_half,
        mut reader,
        guard,
        cancel,
        declared_len,
    } = tail;
    // Whatever happens, when this task ends it wakes the body pump (the only task
    // that waits on `cancel`) in case it is still blocked on a slow/stalled/
    // abandoned upload, so it stops and drops its Arc<ReturnGuard> (freeing the
    // semaphore permit + write-half fd). On a clean RESP_END the body pump should
    // already have finished (it stops as soon as it has written `body_len` bytes);
    // on any error/disconnect this is the mechanism that prevents the permit/fd
    // leak. `notify_one` stores a permit if the pump is not currently parked, so
    // the wakeup is never lost.
    // (D1) `tx = None` means the consumer's body is COMPLETE (the declared
    // Content-Length was reached): from then on this task only DRAINS to RESP_END so
    // the socket can re-pool — the client/store/egress side is no longer waiting.
    // Over-delivery past the declared length is truncated for downstream framing
    // and poisons the LSAPI socket; under-delivery aborts the consumer body as a
    // truncated upstream response. Without Content-Length, RESP_END is the only
    // completion signal: lsphp always writes it (LSAPI_Finish_r), so CONN_CLOSE or
    // EOF before it means the worker died mid-response and the consumer body is
    // aborted, never ended cleanly (a clean end would let the page cache store the
    // truncated page).
    let mut tx = tx;
    if declared_len == Some(0) {
        tx = None;
    }
    // First emit any RESP_STREAM chunks the inline fast-path already parsed off the
    // buffer before deciding the response was too large / incomplete to inline.
    for chunk in prelude {
        match feed_chunk(&mut tx, &mut sent, declared_len, &mut over_delivered, chunk).await {
            FeedOutcome::Forwarded => {}
            FeedOutcome::ReceiverGone => {
                guard.poison();
                cancel.notify_one();
                return;
            }
        }
    }
    loop {
        match reader.next(&mut read_half).await {
            Ok(Some(frame)) => match frame.ptype {
                PacketType::RespStream => {
                    match feed_chunk(
                        &mut tx,
                        &mut sent,
                        declared_len,
                        &mut over_delivered,
                        frame.body,
                    )
                    .await
                    {
                        FeedOutcome::Forwarded => {}
                        FeedOutcome::ReceiverGone => {
                            // Receiver (client) went away. We only own the read half
                            // here, so we cannot write ABORT from this task; poison so
                            // the socket is dropped, not reused, and wake the writer.
                            guard.poison();
                            cancel.notify_one();
                            return;
                        }
                    }
                }
                PacketType::StderrStream => log_stderr(&frame.body),
                PacketType::RespEnd => {
                    if guard.embedded_begin_blocked() {
                        if let Some(tx) = tx.take() {
                            tx.abort("request body held an LSAPI request".into());
                        }
                        guard.poison();
                        cancel.notify_one();
                        return;
                    }
                    if declared_len.is_some_and(|total| sent < total) {
                        if let Some(tx) = tx.take() {
                            tx.abort("lsapi response body ended before Content-Length".into());
                        }
                        guard.poison();
                        cancel.notify_one();
                        return;
                    }
                    break;
                }
                PacketType::ConnClose => {
                    if let Some(tx) = tx.take() {
                        tx.abort("lsapi connection closed before RESP_END".into());
                    }
                    guard.poison();
                    cancel.notify_one();
                    return;
                }
                PacketType::InternalError => {
                    if let Some(tx) = tx.take() {
                        tx.abort("lsapi internal error".into());
                    }
                    guard.poison();
                    cancel.notify_one();
                    return;
                }
                _ => {}
            },
            Ok(None) => {
                if let Some(tx) = tx.take() {
                    tx.abort("lsapi response EOF before RESP_END".into());
                }
                guard.poison();
                cancel.notify_one();
                return;
            }
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
                if let Some(tx) = tx.take() {
                    tx.abort("lsapi upstream timeout".into());
                }
                guard.poison();
                cancel.notify_one();
                return;
            }
            Err(e) => {
                if let Some(tx) = tx.take() {
                    tx.abort(Box::new(e) as BoxError);
                }
                guard.poison();
                cancel.notify_one();
                return;
            }
        }
    }
    // Dropping `tx` ends the body cleanly (a no-op if the declared length already did).
    drop(tx);
    // Wake the body pump in case it is still blocked (e.g. lsphp answered before
    // draining the whole body). This is harmless if it already finished.
    cancel.notify_one();
    if !over_delivered && !reader.has_buffered() {
        // Deposit the read half so the guard can reunite + re-pool — this only
        // re-pools if the body writer also deposited its write half cleanly.
        guard.deposit_read(read_half);
    } else {
        guard.poison();
    }
}

enum FeedOutcome {
    /// Chunk forwarded (or discarded post-completion / truncated at the declared
    /// length) — keep pumping.
    Forwarded,
    /// The response consumer dropped mid-body — poison and stop.
    ReceiverGone,
}

/// Forward one RESP_STREAM chunk to the consumer, ending the consumer's body
/// (dropping the sender) the moment the declared Content-Length is reached.
async fn feed_chunk(
    tx: &mut Option<Sender>,
    sent: &mut u64,
    declared_len: Option<u64>,
    over_delivered: &mut bool,
    mut chunk: Bytes,
) -> FeedOutcome {
    if let Some(total) = declared_len {
        let remaining = total.saturating_sub(*sent);
        if chunk.len() as u64 > remaining {
            *over_delivered = true;
            chunk.truncate(remaining as usize);
        }
    }
    let Some(sender) = tx.as_mut() else {
        return FeedOutcome::Forwarded; // body already complete: drain-only
    };
    if !chunk.is_empty() {
        let len = chunk.len() as u64;
        if sender.send_data(chunk).await.is_err() {
            return FeedOutcome::ReceiverGone;
        }
        *sent += len;
    }
    if declared_len.is_some_and(|total| *sent >= total) {
        *tx = None;
    }
    FeedOutcome::Forwarded
}

fn parse_response_content_length(
    headers: &[(http::HeaderName, http::HeaderValue)],
) -> Result<Option<u64>, &'static str> {
    let mut declared = None;
    for (_, raw_value) in headers
        .iter()
        .filter(|(name, _)| name.as_str().eq_ignore_ascii_case("content-length"))
    {
        let Ok(value_str) = raw_value.to_str() else {
            return Err("malformed value");
        };
        for raw in value_str.split(',') {
            let value = raw.trim();
            if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err("malformed value");
            }
            let value = value.parse::<u64>().map_err(|_| "value overflow")?;
            match declared {
                Some(previous) if previous != value => return Err("conflicting values"),
                Some(_) => {}
                None => declared = Some(value),
            }
        }
    }
    Ok(declared)
}

/// Collect a body fully into memory, enforcing `max_body` AS FRAMES ARRIVE
/// (returns `PayloadTooLarge` the moment the accumulated size exceeds the cap, so
/// a runaway chunked body cannot OOM us). Used for the chunked (no Content-Length)
/// path where we must learn the length before sending a concrete `m_reqBodyLen`.
///
/// (#236) Every frame also reserves against the server-wide [`BodyBufferBudget`]
/// before it enters heap, so aggregate buffered memory across concurrent chunked
/// uploads is bounded by the budget rather than `connections x max_body`. Returns
/// the buffer plus its [`BodyBufferLease`] — keep the lease alive alongside the
/// buffer and exhaustion maps to 503 (server capacity), not 413.
async fn collect_to_cap(
    body: &mut hj_core::IncomingBody,
    max_body: u64,
    declared: Option<u64>,
    budget: &Arc<BodyBufferBudget>,
) -> Result<(Bytes, BodyBufferLease), HandlerError> {
    use http_body_util::BodyExt;
    let mut lease = BodyBufferLease::new(Arc::clone(budget));
    // The body is copied out frame by frame: a transport frame carries its own lease on
    // the same budget, so keeping it would charge the body twice for the whole request.
    // (L8) The buffer is sized once from the declared length, else an 8 KiB floor that
    // covers the common small chunked POST, bounded by `max_body`; it is allocated on the
    // first data frame (#317b: this path also runs for bodyless GET/HEAD).
    let mut buf = bytes::BytesMut::new();
    while let Some(frame) = body.frame().await {
        let frame =
            frame.map_err(|e| HandlerError::BadGateway(format!("read request body: {e}")))?;
        if let Some(data) = frame.data_ref() {
            if buf.is_empty() && !data.is_empty() {
                let want = declared.unwrap_or(8 * 1024).max(data.len() as u64);
                buf.reserve(want.min(max_body.max(1)) as usize);
            }
            if (buf.len() as u64) + (data.len() as u64) > max_body {
                return Err(HandlerError::PayloadTooLarge);
            }
            if !lease.reserve(data.len() as u64) {
                return Err(HandlerError::ServiceUnavailable);
            }
            buf.extend_from_slice(data);
        }
    }
    if buf.len() > i32::MAX as usize {
        return Err(HandlerError::PayloadTooLarge);
    }
    Ok((buf.freeze(), lease))
}

/// (#3) The BEGIN_REQUEST frame length-prefixes every env key/value (and every
/// known header's value) with a big-endian u16 that INCLUDES the trailing NUL.
/// A field byte-length of `u16::MAX` (65535) or more would make `len + 1` (the
/// NUL-inclusive prefix) wrap, silently truncating the prefix while the full
#[cfg(test)]
const LSAPI_MAX_FIELD_LEN: usize = (u16::MAX as usize) - 1;

#[cfg(test)]
fn lsapi_fields_overflow_u16<F: WireHeader>(fields: &[F]) -> bool {
    fields
        .iter()
        .any(|f| f.name().len() > LSAPI_MAX_FIELD_LEN || f.value().len() > LSAPI_MAX_FIELD_LEN)
}

/// Collect the request headers in wire order for lsphp's LSAPI header index
/// (the source of `getallheaders()` / `$_SERVER` HTTP_* on the SAPI side).
///
/// lsphp maps every header-block name to `HTTP_*` too, so the block is filtered by
/// the same [`crate::cgi::header_forwardable`] rule as the env table.
///
/// Non-UTF-8 header values (obs-text per RFC 7230) are accepted via lossy conversion.
#[cfg(test)]
fn collect_wire_headers<'r>(
    req: &'r Request,
    content_length: Option<&'r str>,
    forwarding_trusted: bool,
) -> Vec<WireField<'r>> {
    let mut headers =
        Vec::with_capacity(req.headers().len() + usize::from(content_length.is_some()));
    collect_wire_headers_into(req, content_length, forwarding_trusted, &mut headers);
    headers
}

fn collect_wire_headers_into<'r>(
    req: &'r Request,
    content_length: Option<&'r str>,
    forwarding_trusted: bool,
    headers: &mut Vec<WireField<'r>>,
) {
    headers.clear();
    for (name, value) in req.headers() {
        if !crate::cgi::header_forwardable(name.as_str(), forwarding_trusted)
            || (content_length.is_some() && *name == http::header::CONTENT_LENGTH)
        {
            continue;
        }
        let value = value
            .to_str()
            .map(Cow::Borrowed)
            .unwrap_or_else(|_| Cow::Owned(String::from_utf8_lossy(value.as_bytes()).into_owned()));
        let known = crate::proto::known_header_index(name.as_str());
        headers.push(WireField {
            name: Cow::Borrowed(name.as_str()),
            value,
            known,
        });
    }
    if let Some(length) = content_length {
        headers.push(WireField {
            name: Cow::Borrowed("content-length"),
            value: Cow::Borrowed(length),
            known: crate::proto::known_header_index("content-length"),
        });
    }
}

/// Reuse thread-local empty `env` and `headers` `Vec` backing allocations across
/// bodyless `BEGIN_REQUEST` encodes. Both vectors are guaranteed empty whenever
/// stored in TLS and are cleared on exit (including unwind) before lifetime `'r`
/// ends.
fn with_tls_begin_scratch<'r, R>(
    f: impl FnOnce(&mut Vec<(Cow<'r, str>, Cow<'r, str>)>, &mut Vec<WireField<'r>>) -> R,
) -> R {
    struct TlsBeginScratch {
        env: Vec<(Cow<'static, str>, Cow<'static, str>)>,
        headers: Vec<WireField<'static>>,
    }
    thread_local! {
        static SCRATCH: std::cell::RefCell<TlsBeginScratch> = const {
            std::cell::RefCell::new(TlsBeginScratch {
                env: Vec::new(),
                headers: Vec::new(),
            })
        };
    }
    struct Guard<'r> {
        env: Vec<(Cow<'r, str>, Cow<'r, str>)>,
        headers: Vec<WireField<'r>>,
    }
    impl Drop for Guard<'_> {
        fn drop(&mut self) {
            self.env.clear();
            self.headers.clear();
            let env = std::mem::take(&mut self.env);
            let headers = std::mem::take(&mut self.headers);
            // SAFETY: Both Vecs are empty; no `'r` references exist in them.
            let env_static: Vec<(Cow<'static, str>, Cow<'static, str>)> =
                unsafe { std::mem::transmute(env) };
            let headers_static: Vec<WireField<'static>> = unsafe { std::mem::transmute(headers) };
            let _ = SCRATCH.try_with(|cell| {
                if let Ok(mut s) = cell.try_borrow_mut() {
                    if env_static.capacity() <= 256 {
                        s.env = env_static;
                    }
                    if headers_static.capacity() <= 256 {
                        s.headers = headers_static;
                    }
                }
            });
        }
    }
    let (env_static, headers_static) = SCRATCH
        .try_with(|cell| {
            cell.try_borrow_mut()
                .map(|mut s| (std::mem::take(&mut s.env), std::mem::take(&mut s.headers)))
                .unwrap_or_else(|_| (Vec::new(), Vec::new()))
        })
        .unwrap_or_else(|_| (Vec::new(), Vec::new()));
    debug_assert!(env_static.is_empty() && headers_static.is_empty());
    // SAFETY: Both Vecs are empty; changing the phantom lifetime parameter is a no-op.
    let mut guard = Guard {
        env: unsafe { std::mem::transmute(env_static) },
        headers: unsafe { std::mem::transmute(headers_static) },
    };
    f(&mut guard.env, &mut guard.headers)
}

use crate::cgi::WireField;

fn log_stderr(body: &[u8]) {
    let text = String::from_utf8_lossy(body);
    for line in text.lines() {
        if !line.trim().is_empty() {
            tracing::error!(target: "lsphp.stderr", "{line}");
        }
    }
}

pub fn lsapi_worker_pid(body: &[u8]) -> Option<u32> {
    if body.len() != 8 || &body[..4] != b"\0PID" {
        return None;
    }
    let pid = i32::from_ne_bytes(body[4..8].try_into().expect("four-byte PID frame"));
    u32::try_from(pid).ok().filter(|pid| *pid > 0)
}

/// Incremental LSAPI packet reader over an `AsyncRead` with a per-read idle
/// timeout AND an optional absolute (total) processing deadline (Tier 1).
///
/// Reads land in a pooled buffer that stays writable until the first response-body
/// frame is taken from it. Taking one freezes the buffer: body frames are zero-copy
/// slices of it, and its memory returns to [`PACKET_BUFS`] when the last slice
/// drops, on whichever thread that happens. Control frames are copied out, so they
/// never freeze a buffer, and the next read moves the unparsed tail into a fresh
/// pooled buffer once.
/// Kill switch for [`read_now`]: env `HJ_LSAPI_READ_NOW=0` reads with `try_read_buf`, which
/// leaves tokio's read readiness set after a short read.
fn read_now_enabled() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| {
        std::env::var_os("HJ_LSAPI_READ_NOW").as_deref() != Some(std::ffi::OsStr::new("0"))
    })
}

/// Kill switch for sizing refills to the declared body: env `HJ_LSAPI_SIZED_REFILL=0`.
fn sized_refill_enabled() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| {
        std::env::var_os("HJ_LSAPI_SIZED_REFILL").as_deref() != Some(std::ffi::OsStr::new("0"))
    })
}

/// Read what the socket already holds into `buf`'s spare room, without waiting. A read
/// that comes back short has drained the socket: like tokio's own `poll_read`, it clears
/// the stream's read readiness, taken before the read so an event that arrives during
/// it is kept. `try_read_buf` clears readiness only on EAGAIN, so after a short read the
/// next read on this socket would be a syscall that returns EAGAIN: one wasted `recvfrom`
/// per buffered response.
fn read_now(s: &tokio::net::UnixStream, buf: &mut Vec<u8>) -> std::io::Result<usize> {
    use std::os::fd::AsRawFd;
    let mut got = 0usize;
    let res = s.try_io(tokio::io::Interest::READABLE, || {
        let spare = buf.spare_capacity_mut();
        let want = spare.len();
        // SAFETY: `recv` writes at most `want` bytes into the spare capacity of a Vec this
        // function borrows mutably; nothing else aliases it.
        let n = unsafe {
            libc::recv(
                s.as_raw_fd(),
                spare.as_mut_ptr().cast(),
                want,
                libc::MSG_DONTWAIT,
            )
        };
        if n < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let n = n as usize;
        // SAFETY: the kernel initialised the first `n` bytes of the spare capacity.
        unsafe { buf.set_len(buf.len() + n) };
        got = n;
        if n > 0 && n < want {
            Err(std::io::ErrorKind::WouldBlock.into())
        } else {
            Ok(())
        }
    });
    match res {
        Ok(()) => Ok(got),
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && got > 0 => Ok(got),
        Err(e) => Err(e),
    }
}

struct PacketReader {
    /// Writable read buffer; the unparsed bytes are `buf[start..]`. Empty while
    /// `frozen` holds the current buffer.
    buf: Vec<u8>,
    start: usize,
    /// The current buffer once a response head or body frame was sliced from it; the
    /// unparsed bytes are then `frozen[start..]`.
    frozen: Option<Bytes>,
    frozen_capacity: usize,
    tracked: Option<crate::slabs::StreamSlabs>,
    /// Per-read idle ceiling: no progress within this window -> `TimedOut`.
    timeout: Duration,
    /// Absolute total-processing deadline; reads also fail `TimedOut` once it
    /// passes. `None` disables it (only the idle `timeout` applies).
    deadline: Option<Instant>,
    /// A socket error a non-blocking [`Self::try_fill`] hit, returned by the next
    /// read that would otherwise have reached the socket (and seen it there).
    parked: Option<std::io::Error>,
    /// Body bytes the response has declared and not yet delivered (0 = unknown). A refill
    /// is then sized for the rest of the response, so it arrives in one read instead of
    /// 64 KiB at a time (lsphp flushes 65,568 bytes, so every fixed refill stopped inside
    /// a packet and copied its tail again).
    expect: usize,
}

impl PacketReader {
    /// Per-read target and pooled buffer size: lsphp delivers a whole response in
    /// one socket write on the fast path, so reading up to 64 KiB per syscall lets
    /// the sync inline-drain fast path cover bodies up to `INLINE_BODY_CAP` without
    /// falling back to the streaming pump.
    const READ_CHUNK: usize = 64 * 1024;

    /// Spare room below which a read first makes more.
    const MIN_READ_ROOM: usize = 16 * 1024;

    fn with_deadline(timeout: Duration, deadline: Option<Instant>) -> Self {
        PacketReader {
            buf: PACKET_BUFS.take_buf(0, Self::READ_CHUNK),
            start: 0,
            frozen: None,
            frozen_capacity: 0,
            tracked: None,
            timeout,
            deadline,
            parked: None,
            expect: 0,
        }
    }

    fn track_buffers(&mut self, prelude: &mut [Bytes]) -> crate::slabs::StreamSlabs {
        let book = crate::slabs::StreamSlabs::default();
        if let Some(b) = self.frozen.as_mut() {
            book.wrap_prelude(b, self.frozen_capacity, prelude);
        }
        self.tracked = Some(book.clone());
        book
    }

    /// The response's remaining declared body bytes, for sizing the next refill.
    fn expect_body(&mut self, remaining: usize) {
        self.expect = if sized_refill_enabled() { remaining } else { 0 };
    }

    /// The pool a buffer of this capacity returns to, and that pool's keep limit.
    fn pool_for(capacity: usize) -> (&'static hj_core::recycle::TieredPool<Vec<u8>>, usize) {
        if capacity > Self::READ_CHUNK {
            (&hj_core::BODY_BUFS, hj_core::BODY_BUF_CAP)
        } else {
            (&PACKET_BUFS, Self::READ_CHUNK)
        }
    }

    /// Start already holding `bytes` of the response, read by another path.
    fn push_prefetched(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    fn unparsed(&self) -> &[u8] {
        let all: &[u8] = match &self.frozen {
            Some(frozen) => frozen,
            None => &self.buf,
        };
        all.get(self.start..).unwrap_or_default()
    }

    /// The full length of the packet at the head of the unparsed bytes, once its
    /// header is buffered (`try_parse` rejects an implausible one first).
    fn pending_packet_len(&self) -> usize {
        match self.header() {
            Some(header) => Self::packet_len(&header).min(crate::proto::MAX_PACKET_LEN),
            None => 0,
        }
    }

    fn header(&self) -> Option<[u8; PACKET_HEADER_LEN]> {
        self.unparsed().get(..PACKET_HEADER_LEN)?.try_into().ok()
    }

    /// The length field of a packet header, in the sender's byte order: this host's
    /// LSAPI_ENDIAN (BIG on aarch64), swapped only on a real cross-endian mismatch.
    /// See HOST_LSAPI_ENDIAN in proto.rs.
    fn packet_len(header: &[u8; PACKET_HEADER_LEN]) -> usize {
        let lb = [header[4], header[5], header[6], header[7]];
        (if header[3] & ENDIAN_BIT == HOST_LSAPI_ENDIAN {
            u32::from_le_bytes(lb)
        } else {
            u32::from_be_bytes(lb)
        }) as usize
    }

    /// Make `buf` writable with room for the next read, and for the rest of a
    /// partial packet whose header is already buffered (so a large packet is
    /// gathered in one buffer instead of being re-copied on every read).
    fn ensure_read_room(&mut self) {
        let unparsed = self.unparsed().len();
        let mut need = Self::MIN_READ_ROOM.max(self.pending_packet_len().saturating_sub(unparsed));
        if self.expect > 0 {
            // Body + an 8-byte header per 16 KiB packet + RESP_END, less what is buffered.
            let wire = self.expect + 8 * (self.expect / 16_384 + 2);
            need = need.max(wire.saturating_sub(unparsed));
        }
        if let Some(frozen) = self.frozen.take() {
            let tail_len = frozen.len().saturating_sub(self.start);
            if tail_len == 0 {
                // Release single-owner buffer back to its pool BEFORE `take_buf`
                // so the very next read reuses the exact same warm allocation.
                drop(frozen);
                let want = need.min(hj_core::BODY_BUF_CAP);
                let (pool, keep) = Self::pool_for(want);
                self.buf = pool.take_buf(want.max(Self::MIN_READ_ROOM), keep);
                self.start = 0;
                return;
            }
            let tail = frozen.get(self.start..).unwrap_or_default();
            let want = (tail.len() + need).min(hj_core::BODY_BUF_CAP);
            let (pool, keep) = Self::pool_for(want);
            let mut buf = pool.take_buf(want.max(tail.len() + Self::MIN_READ_ROOM), keep);
            buf.extend_from_slice(tail);
            self.buf = buf;
            self.start = 0;
            return;
        }
        if self.buf.capacity() - self.buf.len() < need {
            if self.start > 0 {
                self.buf.drain(..self.start);
                self.start = 0;
            }
            self.buf.reserve(need);
        }
    }

    /// Append whatever the socket already holds, WITHOUT waiting; true if bytes
    /// were appended. An error is parked for the next read rather than lost; EOF
    /// recurs on that read by itself.
    fn try_fill(&mut self, r: &OwnedReadHalf) -> bool {
        self.try_fill_stream(r.as_ref())
    }

    fn try_fill_stream(&mut self, r: &tokio::net::UnixStream) -> bool {
        if self.parked.is_some() {
            return false;
        }
        self.ensure_read_room();
        let read = if read_now_enabled() {
            read_now(r, &mut self.buf)
        } else {
            r.try_read_buf(&mut self.buf)
        };
        match read {
            Ok(n) => n > 0,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                ) =>
            {
                false
            }
            Err(e) => {
                self.parked = Some(e);
                false
            }
        }
    }

    /// Read the next complete LSAPI packet. Returns `Ok(None)` on clean EOF.
    async fn next<R>(&mut self, r: &mut R) -> std::io::Result<Option<LsapiFrame>>
    where
        R: AsyncReadExt + Unpin,
    {
        self.next_inner(r, true).await
    }

    /// [`Self::next`] without the idle timeout or deadline; the caller bounds the
    /// wait. Cancel-safe: buffered bytes stay buffered.
    async fn next_untimed<R>(&mut self, r: &mut R) -> std::io::Result<Option<LsapiFrame>>
    where
        R: AsyncReadExt + Unpin,
    {
        self.next_inner(r, false).await
    }

    async fn next_inner<R>(&mut self, r: &mut R, timed: bool) -> std::io::Result<Option<LsapiFrame>>
    where
        R: AsyncReadExt + Unpin,
    {
        // Fast path: if a complete LSAPI frame is already buffered in `self.buf`
        // (common when StderrStream + RespHeader + RespStream + RespEnd arrive in
        // one socket read), return it without constructing a Tokio `Sleep` timer.
        if let Some(frame) = self.try_parse()? {
            return Ok(Some(frame));
        }
        // (LST1) Reuse ONE pinned timer across every read in this call instead of
        // allocating a fresh `tokio::time::timeout` (hence a new `Sleep`) per loop
        // iteration — a PHP response arriving in N TCP segments otherwise churns N
        // timer registrations. Reset it to the effective wake before each read.
        // Semantics are unchanged: the idle timeout restarts each read, the optional
        // total deadline is fixed, and the wait is the nearer of the two.
        let timer = tokio::time::sleep(self.timeout);
        tokio::pin!(timer);
        loop {
            if let Some(frame) = self.try_parse()? {
                return Ok(Some(frame));
            }
            let now = Instant::now();
            // If the total processing deadline already passed, fail TimedOut now.
            if let Some(dl) = self.deadline.filter(|_| timed) {
                if dl <= now {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "lsapi total processing deadline exceeded",
                    ));
                }
            }
            // Effective wake = min(now + idle timeout, total deadline).
            let idle_deadline = now + self.timeout;
            let effective = match self.deadline {
                Some(dl) => dl.min(idle_deadline),
                None => idle_deadline,
            };
            if let Some(e) = self.parked.take() {
                return Err(e);
            }
            timer
                .as_mut()
                .reset(tokio::time::Instant::from_std(effective));
            // Read straight into `buf`'s spare capacity — one copy, no tmp-then-
            // extend memcpy of every byte. `read_buf` is cancel-safe (a timer win
            // means nothing was appended), and 0 means EOF since there is spare room.
            self.ensure_read_room();
            let n = tokio::select! {
                // Prefer making read progress over firing the timer (matches the
                // old `timeout(wait, read)`, which polled the read first).
                biased;
                res = r.read_buf(&mut self.buf) => match res {
                    Ok(n) => n,
                    Err(e) => return Err(e),
                },
                _ = timer.as_mut(), if timed => {
                    // Distinguish a true deadline expiry from an idle gap only in
                    // the message; both map to GatewayTimeout/abort (504) upstream.
                    let msg = match self.deadline {
                        Some(dl) if dl <= Instant::now() => {
                            "lsapi total processing deadline exceeded"
                        }
                        _ => "lsapi read timeout",
                    };
                    return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, msg));
                }
            };
            if n == 0 {
                // EOF. If we have a partial packet it's an error, else clean end.
                if !self.has_buffered() {
                    return Ok(None);
                }
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "lsapi truncated packet",
                ));
            }
        }
    }

    fn has_buffered(&self) -> bool {
        !self.unparsed().is_empty()
    }

    fn try_parse(&mut self) -> std::io::Result<Option<LsapiFrame>> {
        let Some(header) = self.header() else {
            return Ok(None);
        };
        if header[0] != VERSION_B0 || header[1] != VERSION_B1 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "lsapi bad magic",
            ));
        }
        let flag = header[3];
        let total = Self::packet_len(&header);
        if !(PACKET_HEADER_LEN..=crate::proto::MAX_PACKET_LEN).contains(&total) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "lsapi implausible packet length",
            ));
        }
        if self.unparsed().len() < total {
            return Ok(None);
        }
        let ptype = PacketType::from_u8(header[2]).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "lsapi unknown packet type")
        })?;
        // Only `RespStream` freezes `self.buf` (zero-copy body chunks). `RespHeader`
        // carves into the compact 8 KiB rotating header slab so parsed `HeaderValue`s
        // never pin a 64 KiB `PACKET_BUFS` allocation; small control/stderr frames copy.
        let body = if ptype == PacketType::RespStream && total > PACKET_HEADER_LEN {
            let body_at = self.start + PACKET_HEADER_LEN..self.start + total;
            let buf = &mut self.buf;
            self.frozen
                .get_or_insert_with(|| {
                    let (pool, keep) = Self::pool_for(buf.capacity());
                    self.frozen_capacity = buf.capacity();
                    let bytes = pool.freeze(std::mem::take(buf), keep);
                    match &self.tracked {
                        Some(book) => book.wrap(bytes, self.frozen_capacity),
                        None => bytes,
                    }
                })
                .slice(body_at)
        } else if ptype == PacketType::RespHeader && total > PACKET_HEADER_LEN {
            carve_resp_header_bytes(
                self.unparsed()
                    .get(PACKET_HEADER_LEN..total)
                    .unwrap_or_default(),
            )
        } else {
            Bytes::copy_from_slice(
                self.unparsed()
                    .get(PACKET_HEADER_LEN..total)
                    .unwrap_or_default(),
            )
        };
        self.start += total;
        if self.frozen.is_none() && self.start == self.buf.len() {
            self.buf.clear();
            self.start = 0;
        }
        Ok(Some(LsapiFrame { ptype, body, flag }))
    }
}

impl Drop for PacketReader {
    /// Park a writable buffer for the next reader, cleared so no byte of this
    /// response survives into it. A frozen buffer returns by itself once its last
    /// body slice drops.
    fn drop(&mut self) {
        if self.frozen.is_none() {
            let (pool, keep) = Self::pool_for(self.buf.capacity());
            pool.give_buf(std::mem::take(&mut self.buf), keep);
        }
    }
}

/// Fuzzing seam (cargo-fuzz compiles with `--cfg fuzzing`): run the production packet
/// reader over `chunks`, each delivered as one socket read, and return every packet it
/// yields as `(type, flag, body)` with whether the stream ended in an error.
#[cfg(fuzzing)]
#[doc(hidden)]
pub async fn fuzz_read_packets(chunks: Vec<Vec<u8>>) -> (Vec<(u8, u8, Vec<u8>)>, bool) {
    struct Chunks(std::collections::VecDeque<Vec<u8>>);
    impl tokio::io::AsyncRead for Chunks {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            if let Some(mut chunk) = self.0.pop_front() {
                let taken = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..taken]);
                if taken < chunk.len() {
                    chunk.drain(..taken);
                    self.0.push_front(chunk);
                }
            }
            std::task::Poll::Ready(Ok(()))
        }
    }
    let mut source = Chunks(chunks.into_iter().filter(|c| !c.is_empty()).collect());
    let mut reader = PacketReader::with_deadline(Duration::from_secs(5), None);
    let mut packets = Vec::new();
    loop {
        match reader.next(&mut source).await {
            Ok(Some(frame)) => packets.push((frame.ptype as u8, frame.flag, frame.body.to_vec())),
            Ok(None) => return (packets, false),
            Err(_) => return (packets, true),
        }
    }
}

#[cfg(test)]
mod inline_body_tests {
    use std::time::Duration;

    use bytes::Bytes;
    use tokio::io::AsyncWriteExt;

    use super::{BUF_POOL_LOCAL, INLINE_COPY_MAX, PACKET_LOCAL, PacketReader, inline_body};
    use crate::proto::{HOST_LSAPI_ENDIAN, PACKET_HEADER_LEN, PacketType, VERSION_B0, VERSION_B1};

    fn packet(ptype: PacketType, body: &[u8]) -> Vec<u8> {
        let mut out = vec![VERSION_B0, VERSION_B1, ptype as u8, HOST_LSAPI_ENDIAN];
        out.extend_from_slice(&((PACKET_HEADER_LEN + body.len()) as u32).to_le_bytes());
        out.extend_from_slice(body);
        out
    }

    fn stream_packet(body: &[u8]) -> Vec<u8> {
        packet(PacketType::RespStream, body)
    }

    fn pooled_len() -> usize {
        PACKET_LOCAL.with(|pool| pool.borrow().len())
    }

    fn pooled_contains(addr: *const u8) -> bool {
        PACKET_LOCAL.with(|pool| pool.borrow().iter().any(|b| b.as_ptr() == addr))
    }

    #[test]
    fn joins_and_cuts_chunks_at_the_declared_length() {
        let chunks = |parts: &[&'static [u8]]| -> Vec<Bytes> {
            parts.iter().map(|p| Bytes::from_static(p)).collect()
        };
        assert!(inline_body(Vec::new(), 0).is_empty());
        assert_eq!(
            &inline_body(chunks(&[b"abc", b"def", b"ghi"]), 9)[..],
            b"abcdefghi"
        );
        assert_eq!(
            &inline_body(chunks(&[b"abc", b"def", b"ghi"]), 7)[..],
            b"abcdefg"
        );
        assert_eq!(&inline_body(chunks(&[b"abcdef", b"xyz"]), 4)[..], b"abcd");
        assert_eq!(&inline_body(chunks(&[b"abcdef"]), 3)[..], b"abc");
        assert!(inline_body(chunks(&[b"abc"]), 0).is_empty());
    }

    // A small single chunk is copied (freeing its read buffer at once); a larger
    // one stays a slice.
    #[test]
    fn copies_small_single_chunks_and_slices_large_ones() {
        let small = Bytes::from(vec![7u8; INLINE_COPY_MAX]);
        let body = inline_body(vec![small.clone()], small.len());
        assert!(body.is_unique());
        assert_ne!(body.as_ptr(), small.as_ptr());

        let large = Bytes::from(vec![7u8; INLINE_COPY_MAX + 1]);
        let body = inline_body(vec![large.clone()], large.len());
        assert_eq!(body.as_ptr(), large.as_ptr());
    }

    // A body frame is a zero-copy slice of the read buffer, and that buffer goes
    // back to the pool only once the last such slice drops.
    #[test]
    fn a_frozen_buffer_returns_to_the_pool_after_its_last_body_slice() {
        PACKET_LOCAL.with(|pool| pool.borrow_mut().clear());
        let mut reader = PacketReader::with_deadline(Duration::from_secs(1), None);
        let base = reader.buf.as_ptr();
        reader.buf.extend_from_slice(&stream_packet(&[1u8; 128]));
        reader.buf.extend_from_slice(&stream_packet(&[2u8; 64]));
        let first = reader.try_parse().unwrap().unwrap();
        let second = reader.try_parse().unwrap().unwrap();
        assert_eq!(
            first.body.as_ptr() as usize,
            base as usize + PACKET_HEADER_LEN
        );
        assert_eq!(&second.body[..], &[2u8; 64][..]);
        drop(reader);
        drop(first);
        assert!(!pooled_contains(base), "returned while a body slice lived");
        drop(second);
        assert!(pooled_contains(base));
    }

    // Control frames are copied out, so they never freeze the buffer: it is reused
    // in place for the next read.
    #[test]
    fn control_frames_leave_the_buffer_writable() {
        let mut reader = PacketReader::with_deadline(Duration::from_secs(1), None);
        let base = reader.buf.as_ptr();
        reader
            .buf
            .extend_from_slice(&packet(PacketType::StderrStream, b"warn"));
        reader
            .buf
            .extend_from_slice(&packet(PacketType::RespEnd, b""));
        let stderr = reader.try_parse().unwrap().unwrap();
        assert_eq!(&stderr.body[..], b"warn");
        let end = reader.try_parse().unwrap().unwrap();
        assert_eq!(end.ptype, PacketType::RespEnd);
        assert!(reader.frozen.is_none());
        assert!(!reader.has_buffered());
        assert_eq!(reader.start, 0);
        reader.ensure_read_room();
        assert_eq!(reader.buf.as_ptr(), base);
    }

    // A packet cut by the end of a frozen buffer moves into a fresh buffer sized
    // for the whole packet, and completes there.
    #[test]
    fn a_packet_split_across_reads_reassembles_in_one_buffer() {
        let mut reader = PacketReader::with_deadline(Duration::from_secs(1), None);
        let big: Vec<u8> = (0..200_000u32).map(|i| i as u8).collect();
        let tail = stream_packet(&big);
        reader.buf.extend_from_slice(&stream_packet(b"head"));
        reader.buf.extend_from_slice(&tail[..10_000]);
        let head = reader.try_parse().unwrap().unwrap();
        assert_eq!(&head.body[..], b"head");
        assert!(reader.try_parse().unwrap().is_none());
        reader.ensure_read_room();
        assert!(reader.frozen.is_none());
        assert!(reader.buf.capacity() >= tail.len());
        let room = reader.buf.as_ptr();
        reader.buf.extend_from_slice(&tail[10_000..150_000]);
        reader.ensure_read_room();
        assert_eq!(reader.buf.as_ptr(), room, "a partial packet was re-copied");
        reader.buf.extend_from_slice(&tail[150_000..]);
        let body = reader.try_parse().unwrap().unwrap();
        assert_eq!(&body.body[..], &big[..]);
        assert!(!reader.has_buffered());
    }

    #[test]
    fn malformed_headers_are_refused() {
        for bytes in [
            vec![b'X', b'S', 7, HOST_LSAPI_ENDIAN, 8, 0, 0, 0],
            vec![VERSION_B0, VERSION_B1, 7, HOST_LSAPI_ENDIAN, 4, 0, 0, 0],
            vec![VERSION_B0, VERSION_B1, 0xEE, HOST_LSAPI_ENDIAN, 8, 0, 0, 0],
            {
                let mut v = vec![VERSION_B0, VERSION_B1, 7, HOST_LSAPI_ENDIAN];
                v.extend_from_slice(&((crate::proto::MAX_PACKET_LEN + 1) as u32).to_le_bytes());
                v
            },
        ] {
            let mut reader = PacketReader::with_deadline(Duration::from_secs(1), None);
            reader.buf.extend_from_slice(&bytes);
            assert!(reader.try_parse().is_err(), "accepted {bytes:?}");
        }
    }

    // Concurrent readers on one thread each park their buffer, so the next wave
    // reuses all of them instead of allocating (and faulting in) fresh ones.
    #[test]
    fn concurrent_readers_recycle_every_buffer_up_to_the_pool_size() {
        PACKET_LOCAL.with(|pool| pool.borrow_mut().clear());
        let readers: Vec<_> = (0..BUF_POOL_LOCAL)
            .map(|_| PacketReader::with_deadline(Duration::from_secs(1), None))
            .collect();
        let mut bases: Vec<_> = readers.iter().map(|r| r.buf.as_ptr()).collect();
        drop(readers);
        assert_eq!(pooled_len(), BUF_POOL_LOCAL);

        let again: Vec<_> = (0..BUF_POOL_LOCAL)
            .map(|_| PacketReader::with_deadline(Duration::from_secs(1), None))
            .collect();
        for reader in &again {
            let at = bases.iter().position(|&b| b == reader.buf.as_ptr());
            assert!(
                at.is_some(),
                "a reader allocated instead of reusing a parked buffer"
            );
            bases.swap_remove(at.unwrap());
        }
    }

    // A read with buffered bytes and room to spare reads into that room instead of
    // growing the buffer past the recyclable size.
    #[test]
    fn a_read_with_room_left_does_not_grow_the_buffer() {
        let mut reader = PacketReader::with_deadline(Duration::from_secs(1), None);
        let base = reader.buf.as_ptr();
        reader.buf.extend_from_slice(&[0u8; 20 * 1024]);
        reader.ensure_read_room();
        assert_eq!(reader.buf.as_ptr(), base);
        assert_eq!(reader.buf.capacity(), PacketReader::READ_CHUNK);
    }

    #[tokio::test]
    async fn try_fill_takes_only_what_the_socket_already_holds() {
        let (ours, mut peer) = tokio::net::UnixStream::pair().unwrap();
        let (mut read_half, _write_half) = ours.into_split();
        let mut reader = PacketReader::with_deadline(Duration::from_secs(1), None);

        peer.write_all(&stream_packet(b"queued")).await.unwrap();
        read_half.readable().await.unwrap();
        assert!(reader.try_fill(&read_half));
        let frame = reader.try_parse().unwrap().unwrap();
        assert_eq!(&frame.body[..], b"queued");
        assert!(
            !reader.try_fill(&read_half),
            "nothing queued: must not wait"
        );

        drop(peer);
        read_half.readable().await.unwrap();
        assert!(!reader.try_fill(&read_half));
        assert!(reader.next(&mut read_half).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn next_reads_body_frames_across_socket_writes() {
        let (ours, mut peer) = tokio::net::UnixStream::pair().unwrap();
        let (mut read_half, _write_half) = ours.into_split();
        let mut reader = PacketReader::with_deadline(Duration::from_secs(5), None);
        let body: Vec<u8> = (0..150_000u32).map(|i| (i * 7) as u8).collect();
        let wire = [stream_packet(&body), packet(PacketType::RespEnd, b"")].concat();
        let writer = tokio::spawn(async move {
            for part in wire.chunks(9_973) {
                peer.write_all(part).await.unwrap();
            }
            peer
        });
        let frame = reader.next(&mut read_half).await.unwrap().unwrap();
        assert_eq!(frame.ptype, PacketType::RespStream);
        assert_eq!(&frame.body[..], &body[..]);
        let end = reader.next(&mut read_half).await.unwrap().unwrap();
        assert_eq!(end.ptype, PacketType::RespEnd);
        drop(writer.await.unwrap());
        assert!(reader.next(&mut read_half).await.unwrap().is_none());
    }
}

#[cfg(test)]
mod overflow_tests {
    use super::{LSAPI_MAX_FIELD_LEN, lsapi_fields_overflow_u16};

    #[test]
    fn fields_within_u16_are_ok() {
        let fields = vec![
            ("HTTP_X_PAD".to_string(), "A".repeat(LSAPI_MAX_FIELD_LEN)),
            ("REQUEST_METHOD".to_string(), "GET".to_string()),
        ];
        assert!(!lsapi_fields_overflow_u16(&fields));
    }

    #[test]
    fn value_one_past_limit_overflows() {
        // 65535 bytes -> prefix `len + 1` = 65536 wraps to 0: must be rejected.
        let fields = vec![(
            "HTTP_X_PAD".to_string(),
            "A".repeat(LSAPI_MAX_FIELD_LEN + 1),
        )];
        assert!(lsapi_fields_overflow_u16(&fields));
    }

    #[test]
    fn oversized_value_like_70k_header_overflows() {
        // The audit's concrete case: `X-Pad: <70000 'A'>` mirrored to HTTP_X_PAD.
        let fields = vec![("HTTP_X_PAD".to_string(), "A".repeat(70000))];
        assert!(lsapi_fields_overflow_u16(&fields));
    }

    #[test]
    fn oversized_key_overflows() {
        let fields = vec![("X".repeat(70000), "v".to_string())];
        assert!(lsapi_fields_overflow_u16(&fields));
    }
}

#[cfg(test)]
mod body_budget_tests {
    use std::sync::Arc;

    use bytes::Bytes;
    use hj_core::{HandlerError, IncomingBody};
    use http_body_util::BodyExt;

    use super::{BodyBufferBudget, collect_to_cap};

    /// A single-frame body of `len` bytes (one data frame => one budget acquire).
    fn body_of(len: usize) -> IncomingBody {
        http_body_util::Full::<Bytes>::new(vec![0u8; len].into())
            .map_err(|e| -> hj_core::BoxError { match e {} })
            .boxed()
    }

    /// A transport frame carries its own lease on the same budget; the collected copy
    /// must not keep it alive, or the body is charged twice for the whole request.
    #[tokio::test]
    async fn a_lease_backed_body_is_charged_once() {
        let budget = Arc::new(BodyBufferBudget::new(1 << 20));
        let mut transport = hj_core::budget::BodyBufferLease::new(budget.clone());
        assert!(transport.reserve(4096));
        let frame = transport.into_bytes(vec![7u8; 4096]);
        let mut body: IncomingBody = http_body_util::Full::<Bytes>::new(frame)
            .map_err(|e| -> hj_core::BoxError { match e {} })
            .boxed();
        let (collected, lease) = collect_to_cap(&mut body, 1 << 20, Some(4096), &budget)
            .await
            .unwrap();
        drop(body);
        assert_eq!(collected.len(), 4096);
        assert_eq!(
            budget.in_flight(),
            4096,
            "charged once, by the collect lease"
        );
        drop(lease);
        assert_eq!(budget.in_flight(), 0);
    }

    // (#236) Concurrent chunked uploads must be bounded by the server-wide
    // budget, not by connections x max_body.
    #[tokio::test]
    async fn concurrent_bodies_respect_global_budget() {
        let budget = Arc::new(BodyBufferBudget::new(1024 * 1024)); // 1 MiB total
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let b = budget.clone();
            tasks.push(tokio::spawn(async move {
                // Each upload wants 512 KiB against a 1 MiB shared budget: at
                // most two can ever be resident at once.
                collect_to_cap(&mut body_of(512 * 1024), 16 * 1024 * 1024, None, &b).await
            }));
        }
        let (mut ok, mut unavailable) = (0usize, 0usize);
        let mut leases = Vec::new();
        for t in tasks {
            match t.await.unwrap() {
                Ok((_, lease)) => {
                    ok += 1;
                    leases.push(lease);
                }
                Err(HandlerError::ServiceUnavailable) => unavailable += 1,
                Err(e) => panic!("unexpected error: {e}"),
            }
        }
        assert_eq!(ok + unavailable, 8);
        assert!(unavailable >= 1, "budget must reject when exhausted");
        assert!(ok >= 1, "budget must still admit under the cap");
        drop(leases);
        assert_eq!(budget.in_flight(), 0, "leases must release exactly once");
    }

    #[tokio::test]
    async fn small_body_admits_and_releases() {
        let budget = Arc::new(BodyBufferBudget::new(64 * 1024));
        let (buf, lease) = collect_to_cap(&mut body_of(16 * 1024), 1024 * 1024, None, &budget)
            .await
            .unwrap();
        assert_eq!(buf.len(), 16 * 1024);
        assert_eq!(budget.in_flight(), 16 * 1024);
        drop(lease);
        assert_eq!(budget.in_flight(), 0);
    }

    #[tokio::test]
    async fn per_request_cap_still_wins_over_budget() {
        let budget = Arc::new(BodyBufferBudget::new(u64::MAX));
        let err = collect_to_cap(&mut body_of(2 * 1024 * 1024), 1024 * 1024, None, &budget)
            .await
            .unwrap_err();
        assert!(matches!(err, HandlerError::PayloadTooLarge));
    }

    #[test]
    fn zero_budget_disables_accounting() {
        let budget = BodyBufferBudget::new(0);
        assert!(budget.try_acquire(u64::MAX / 2));
        assert_eq!(budget.in_flight(), 0);
    }
}

#[cfg(test)]
mod wire_header_tests {
    use super::{collect_wire_headers, empty_incoming_body};

    /// `$_SERVER` as lsphp registers it (lsapi_main.c `sapi_lsapi_register_variables`):
    /// the header block first, well-known slots in index order with the last value per
    /// slot and Transfer-Encoding skipped, then each other header in order as
    /// `HTTP_<NAME>` with the name capped at 250 bytes; then the env table. Writing an
    /// existing key keeps its position.
    fn lsphp_server_vars(
        headers: &[super::WireField<'_>],
        env: &[(std::borrow::Cow<'_, str>, std::borrow::Cow<'_, str>)],
    ) -> Vec<(String, String)> {
        use crate::proto::{KNOWN_HEADER_COUNT, KNOWN_HEADER_NAMES};
        let mut vars: Vec<(String, String)> = Vec::new();
        let mut set = |key: String, value: &str| match vars.iter_mut().find(|(k, _)| *k == key) {
            Some(entry) => entry.1 = value.to_string(),
            None => vars.push((key, value.to_string())),
        };
        let cgi = |name: &str| format!("HTTP_{}", name.to_ascii_uppercase().replace('-', "_"));
        let mut slots: [Option<&str>; KNOWN_HEADER_COUNT] = [None; KNOWN_HEADER_COUNT];
        for header in headers {
            if let Some(i) = header.known {
                slots[i] = Some(&header.value);
            }
        }
        for (name, value) in KNOWN_HEADER_NAMES.iter().zip(slots) {
            let Some(value) = value else { continue };
            match *name {
                "transfer-encoding" => {}
                "content-type" => set("CONTENT_TYPE".into(), value),
                "content-length" => set("CONTENT_LENGTH".into(), value),
                name => set(cgi(name), value),
            }
        }
        for header in headers.iter().filter(|h| h.known.is_none()) {
            let name: String = header.name.chars().take(250).collect();
            set(cgi(&name), &header.value);
        }
        for (key, value) in env {
            set(key.to_string(), value);
        }
        vars
    }

    #[test]
    fn leaving_out_block_registered_copies_keeps_server_vars_identical() {
        let long_name = format!("x-{}", "a".repeat(255));
        let cases: Vec<(&str, Vec<(&str, &[u8])>, bool, Option<&str>)> = vec![
            (
                "typical CF GET",
                vec![
                    ("host", b"forum.example:443"),
                    ("user-agent", b"Mozilla/5.0"),
                    ("accept", b"text/html"),
                    ("accept-language", b"en-US,en;q=0.9"),
                    ("accept-encoding", b"gzip, br, zstd"),
                    ("cookie", b"xf_csrf=a; xf_session=b"),
                    ("referer", b"https://www.google.com/"),
                    ("cf-ray", b"8d6f2e9a-ORD"),
                    ("cf-connecting-ip", b"203.0.113.9"),
                    ("x-forwarded-for", b"203.0.113.9"),
                    ("cf-ipcountry", b"US"),
                    ("cdn-loop", b"cloudflare"),
                    ("sec-ch-ua", b"\"Chromium\";v=\"131\""),
                    ("if-none-match", b"\"abc\""),
                ],
                true,
                None,
            ),
            (
                "alias Host with the default port",
                vec![
                    ("host", b"www.forum.example:443"),
                    ("user-agent", b"curl/8"),
                ],
                true,
                None,
            ),
            (
                "repeated known and unknown headers",
                vec![
                    ("host", b"forum.example"),
                    ("accept", b"text/html"),
                    ("accept", b"*/*"),
                    ("x-dup", b"one"),
                    ("x-dup", b"two"),
                    ("cookie", b"a=1"),
                    ("cookie", b"b=2"),
                ],
                false,
                None,
            ),
            (
                "POST body headers and transfer coding",
                vec![
                    ("host", b"forum.example"),
                    ("content-type", b"application/x-www-form-urlencoded"),
                    ("content-length", b"11"),
                    ("transfer-encoding", b"chunked"),
                    ("x-requested-with", b"XMLHttpRequest"),
                ],
                true,
                None,
            ),
            (
                "synthesized length for a buffered body",
                vec![
                    ("host", b"forum.example"),
                    ("content-type", b"text/plain"),
                    ("transfer-encoding", b"chunked"),
                ],
                true,
                Some("3"),
            ),
            (
                "no Host (h2 authority only) and a prefetch",
                vec![
                    ("sec-purpose", b"prefetch;prerender"),
                    ("user-agent", b"Chrome"),
                ],
                true,
                None,
            ),
            (
                "dropped names, long name, non-UTF-8 and empty values",
                vec![
                    ("host", b"forum.example"),
                    ("proxy", b"http://evil/"),
                    ("x_under", b"v"),
                    (long_name.as_str(), b"long"),
                    ("x-latin1", b"caf\xe9"),
                    ("x-empty", b""),
                    ("authorization", b"Basic YWxhZGRpbjpvcGVuc2VzYW1l"),
                    ("range", b"bytes=0-1"),
                    ("cache-control", b"no-cache"),
                    ("pragma", b"no-cache"),
                    ("via", b"1.1 cf"),
                    ("keep-alive", b"300"),
                    ("connection", b"keep-alive"),
                    ("cookie2", b"$Version=1"),
                    ("accept-charset", b"utf-8"),
                    ("if-modified-since", b"Sun, 25 Oct 2026 00:00:00 GMT"),
                    ("if-match", b"\"x\""),
                    ("if-range", b"\"x\""),
                    ("if-unmodified-since", b"Sun, 25 Oct 2026 00:00:00 GMT"),
                ],
                true,
                None,
            ),
        ];
        for (label, headers, tls, buffered_len) in cases {
            for (trusted, uri) in [
                (true, "https://forum.example/x.php?a=1"),
                (false, "https://forum.example/x.php?a=1"),
                (true, "/x.php?a=1"),
            ] {
                let mut builder = http::Request::builder().method("POST").uri(uri);
                for (name, value) in &headers {
                    builder = builder.header(*name, http::HeaderValue::from_bytes(value).unwrap());
                }
                let req = builder.body(empty_incoming_body()).unwrap();
                let mut ctx = crate::cgi::tests::ctx(tls);
                ctx.forwarding_trusted = trusted;
                ctx.env = vec![
                    ("HTTP_X_FROM_REWRITE".into(), "rw".into()),
                    ("HTTP_USER_AGENT".into(), "rewritten-ua".into()),
                ];
                let script = std::path::Path::new("/web/public_html/x.php");
                let wire = collect_wire_headers(&req, buffered_len, trusted);
                let full = crate::cgi::CgiEnvBuilder::new(script).build_with_content_length(
                    &req,
                    &ctx,
                    buffered_len,
                );
                let lean = crate::cgi::CgiEnvBuilder::new(script)
                    .header_block(true)
                    .build_with_content_length(&req, &ctx, buffered_len);
                assert_eq!(
                    lsphp_server_vars(&wire, &lean),
                    lsphp_server_vars(&wire, &full),
                    "{label} (forwarding trusted: {trusted}, uri {uri})"
                );
                assert!(lean.len() <= full.len(), "{label}");
            }
        }
    }

    /// Cost of the env table and BEGIN_REQUEST encode for a Cloudflare-shaped GET,
    /// with and without the header copies the block already carries.
    ///   cargo test --release -p hj-lsapi --lib begin_request_cost -- --ignored --nocapture
    #[test]
    #[ignore = "timing measurement, not a check"]
    fn begin_request_cost_with_and_without_block_registered_copies() {
        let mut builder = http::Request::builder()
            .uri("/threads/windows-11-24h2-update-fails.345678/page-3")
            .header("host", "windowsforum.com");
        for (name, value) in [
            (
                "user-agent",
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
            ),
            (
                "accept",
                "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
            ),
            ("accept-language", "en-US,en;q=0.9"),
            ("accept-encoding", "gzip, br, zstd"),
            (
                "cookie",
                "xf_csrf=Qm3pX9aL2bT7vK1c; cf_clearance=Zx8Y.3kLmN0pQrStUvWxYz-1729812345-1.2.1.1-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789",
            ),
            ("referer", "https://www.google.com/"),
            ("cf-ray", "8d6f2e9a1b3c4d5e-ORD"),
            ("cf-connecting-ip", "203.0.113.42"),
            ("x-forwarded-for", "203.0.113.42"),
            ("x-forwarded-proto", "https"),
            ("cf-ipcountry", "US"),
            ("cf-visitor", "{\"scheme\":\"https\"}"),
            ("cdn-loop", "cloudflare; loops=1"),
            (
                "sec-ch-ua",
                "\"Chromium\";v=\"131\", \"Not_A Brand\";v=\"24\"",
            ),
            ("sec-ch-ua-mobile", "?0"),
            ("sec-ch-ua-platform", "\"Windows\""),
            ("sec-fetch-dest", "document"),
            ("sec-fetch-mode", "navigate"),
            ("sec-fetch-site", "cross-site"),
            ("upgrade-insecure-requests", "1"),
            ("priority", "u=0, i"),
        ] {
            builder = builder.header(name, value);
        }
        let req = builder.body(empty_incoming_body()).unwrap();
        let ctx = crate::cgi::tests::ctx(true);
        let script = std::path::Path::new("/web/public_html/index.php");
        let mut out = bytes::BytesMut::new();
        for lean in [false, true, false, true] {
            let n = 200_000;
            let started = std::time::Instant::now();
            let mut size = 0;
            let mut pairs = 0;
            for _ in 0..n {
                let env = crate::cgi::CgiEnvBuilder::new(script)
                    .header_block(lean)
                    .build(&req, &ctx);
                let headers = collect_wire_headers(&req, None, true);
                crate::proto::build_begin_request_framed_into(&mut out, &env, &[], &headers, 0);
                size = out.len();
                pairs = env.len();
                std::hint::black_box(&out);
            }
            let per = started.elapsed().as_nanos() as f64 / n as f64;
            eprintln!(
                "lean={lean}: {per:.0} ns/request, {pairs} env pairs, BEGIN_REQUEST {size} B"
            );
        }
    }

    #[test]
    fn typical_request_env_drops_its_block_registered_copies() {
        let req = http::Request::builder()
            .uri("/index.php")
            .header("Host", "forum.example:443")
            .header("User-Agent", "Mozilla/5.0")
            .header("Accept", "text/html")
            .header("Cookie", "a=1")
            .header("Content-Type", "text/plain")
            .header("X-Dup", "1")
            .header("X-Dup", "2")
            .body(empty_incoming_body())
            .unwrap();
        let ctx = crate::cgi::tests::ctx(true);
        let env = crate::cgi::CgiEnvBuilder::new(std::path::Path::new("/web/x.php"))
            .header_block(true)
            .build(&req, &ctx);
        let has = |k: &str| env.iter().any(|(key, _)| key == k);
        for kept in [
            "HTTP_HOST",
            "HTTP_CONTENT_TYPE",
            "HTTP_X_DUP",
            "HTTP_ACCEPT_ENCODING",
        ] {
            assert!(has(kept), "{kept} must stay in the env table");
        }
        for dropped in ["HTTP_USER_AGENT", "HTTP_ACCEPT", "HTTP_COOKIE"] {
            assert!(!has(dropped), "{dropped} comes from the header block");
        }
    }

    // (#8 httpoxy / CVE-2016-5385) The client `Proxy` header must never reach
    // lsphp's wire header index, where it would become HTTP_PROXY in $_SERVER.
    #[test]
    fn collect_wire_headers_drops_proxy() {
        let req = http::Request::builder()
            .uri("/index.php")
            .header("Host", "forum.example")
            .header("Proxy", "http://evil/")
            .header("User-Agent", "curl/8")
            .body(empty_incoming_body())
            .unwrap();
        let headers = collect_wire_headers(&req, None, true);
        assert!(
            !headers.iter().any(|h| h.name.eq_ignore_ascii_case("proxy")),
            "Proxy header must be stripped from the LSAPI wire header index"
        );
        // Benign headers still pass through.
        assert!(
            headers
                .iter()
                .any(|h| h.name.eq_ignore_ascii_case("user-agent"))
        );
        assert!(headers.iter().any(|h| h.name.eq_ignore_ascii_case("host")));
    }

    #[test]
    fn collect_wire_headers_drops_underscore_names_and_untrusted_forwarding() {
        let req = http::Request::builder()
            .uri("/index.php")
            .header("Host", "forum.example")
            .header("User-Agent", "curl/8")
            .header("X_Real_Ip", "127.0.0.1")
            .header("X_Forwarded_For", "127.0.0.1")
            .header("CF-Connecting-IP", "198.51.100.9")
            .body(empty_incoming_body())
            .unwrap();
        let has = |headers: &[super::WireField<'_>], name: &str| {
            headers.iter().any(|h| h.name.eq_ignore_ascii_case(name))
        };
        for trusted in [false, true] {
            let headers = collect_wire_headers(&req, None, trusted);
            assert!(!has(&headers, "x_real_ip"), "trusted={trusted}");
            assert!(!has(&headers, "x_forwarded_for"), "trusted={trusted}");
            assert!(has(&headers, "user-agent"));
            assert_eq!(has(&headers, "cf-connecting-ip"), trusted);
        }
    }

    // (#990) Carrying each header's slot resolved once encodes the same packet as
    // resolving it in the builder.
    #[test]
    fn cached_header_slots_encode_identically() {
        let req = http::Request::builder()
            .uri("/index.php")
            .header("Host", "forum.example")
            .header("User-Agent", "curl/8")
            .header("x-hub-signature-256", "sha256=abc")
            .header("Cookie", "a=1")
            .header("dnt", "1")
            .header("Accept-Encoding", "zstd")
            .body(empty_incoming_body())
            .unwrap();
        let fields = collect_wire_headers(&req, Some("3"), true);
        let title = |name: &str| {
            name.split('-')
                .map(|part| {
                    let mut part = part.to_ascii_lowercase();
                    if let Some(first) = part.get_mut(..1) {
                        first.make_ascii_uppercase();
                    }
                    part
                })
                .collect::<Vec<_>>()
                .join("-")
        };
        let tuples: Vec<(String, String)> = fields
            .iter()
            .map(|h| {
                let name = if h.known.is_none() {
                    title(&h.name)
                } else {
                    h.name.to_string()
                };
                (name, h.value.to_string())
            })
            .collect();
        let env = [("REQUEST_METHOD", "POST"), ("SCRIPT_NAME", "/index.php")];
        assert_eq!(
            crate::proto::build_begin_request_framed(&env, &[], &fields, 3),
            crate::proto::build_begin_request_framed(&env, &[], &tuples, 3)
        );
    }

    #[test]
    fn concrete_body_length_does_not_mutate_the_request_head() {
        let req = http::Request::builder()
            .uri("/index.php")
            .header("Content-Length", "malformed")
            .body(empty_incoming_body())
            .unwrap();
        let headers = collect_wire_headers(&req, Some("3"), true);
        let lengths: Vec<_> = headers
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case("content-length"))
            .map(|h| (h.value.as_ref(), h.known))
            .collect();
        assert_eq!(
            lengths,
            [("3", crate::proto::known_header_index("content-length"))]
        );
        assert_eq!(req.headers()[http::header::CONTENT_LENGTH], "malformed");
    }
}

#[cfg(test)]
mod response_length_tests {
    use super::parse_response_content_length;

    fn headers(values: &[&str]) -> Vec<(http::HeaderName, http::HeaderValue)> {
        values
            .iter()
            .map(|value| {
                (
                    http::header::HeaderName::from_static("content-length"),
                    http::HeaderValue::from_str(value).unwrap(),
                )
            })
            .collect()
    }

    #[test]
    fn accepts_and_coalesces_identical_values() {
        assert_eq!(parse_response_content_length(&[]).unwrap(), None);
        assert_eq!(
            parse_response_content_length(&headers(&["003", "3", "3, 3"])).unwrap(),
            Some(3)
        );
    }

    #[test]
    fn rejects_conflicting_malformed_and_overflow_values() {
        assert!(parse_response_content_length(&headers(&["3", "4"])).is_err());
        assert!(parse_response_content_length(&headers(&["3, 4"])).is_err());
        for malformed in ["", "+3", "-1", "3x", "3,,3", "18446744073709551616"] {
            assert!(
                parse_response_content_length(&headers(&[malformed])).is_err(),
                "accepted malformed value {malformed:?}"
            );
        }
    }
}

#[cfg(test)]
mod collapse_rel_tests {
    use super::collapse_rel;
    use std::path::PathBuf;

    #[test]
    fn collapses_dot_dot_and_confines_to_root() {
        // `..` can never escape: a leading `..` is dropped, an interior one pops.
        assert_eq!(
            collapse_rel("../../etc/passwd"),
            PathBuf::from("etc/passwd")
        );
        assert_eq!(collapse_rel("a/../b"), PathBuf::from("b"));
        assert_eq!(collapse_rel("a/./b/c.php"), PathBuf::from("a/b/c.php"));
        assert_eq!(collapse_rel("a/b/../../../../x"), PathBuf::from("x"));
        // A clean path is unchanged; empty stays empty (root).
        assert_eq!(
            collapse_rel("dir/index.php"),
            PathBuf::from("dir/index.php")
        );
        assert_eq!(collapse_rel(""), PathBuf::from(""));
        // `root.join(collapsed)` therefore stays under root.
        let root = PathBuf::from("/var/www");
        assert!(
            root.join(collapse_rel("../../etc/passwd"))
                .starts_with(&root)
        );
    }
}

#[cfg(test)]
mod retry_tag_tests {
    use super::*;

    #[test]
    fn tag_retry_stamps_only_on_success_after_retry() {
        // #133: a first-attempt success carries no retry marker; a success AFTER a
        // retry is tagged with the retry kind; an error is passed through untagged.
        let ok = || {
            http::Response::builder()
                .status(200)
                .body(hj_core::Body::Empty)
                .unwrap()
        };

        // First attempt (no retry): no marker.
        let r = tag_retry(Ok(ok()), None).unwrap();
        assert!(r.extensions().get::<LsapiRetryInfo>().is_none());

        // Success after a PreFlush retry: marker present with the right label.
        let r = tag_retry(Ok(ok()), Some(RetryKind::PreFlush)).unwrap();
        assert_eq!(
            r.extensions().get::<LsapiRetryInfo>().unwrap().kind,
            "preflush"
        );

        // Success after an IdempotentReset retry.
        let r = tag_retry(Ok(ok()), Some(RetryKind::IdempotentReset)).unwrap();
        assert_eq!(
            r.extensions().get::<LsapiRetryInfo>().unwrap().kind,
            "idempotent_reset"
        );

        // An error is passed through unchanged even if a retry happened.
        let e = tag_retry(
            Err(HandlerError::ServiceUnavailable),
            Some(RetryKind::PreFlush),
        );
        assert!(matches!(e, Err(HandlerError::ServiceUnavailable)));
    }

    #[test]
    fn only_upstream_server_errors_retain_the_accepted_status_without_timing() {
        use hj_core::handler::UpstreamServerError;
        for status in [200, 404, 502, 503] {
            let body = [0i32.to_le_bytes(), i32::to_le_bytes(status)].concat();
            let (r, _, _) = parse_inline_response_head_raw(&body, true, false, None).unwrap();
            assert_eq!(r.status().as_u16(), status as u16);
            if status >= 500 {
                assert_eq!(
                    r.extensions().get::<UpstreamServerError>(),
                    Some(&UpstreamServerError::Lsapi(r.status()))
                );
            } else {
                assert!(r.extensions().is_empty());
            }
        }
    }

    #[test]
    fn parse_inline_response_head_raw_rejects_invalid_content_length_bytes() {
        // Build a minimal little-endian LSAPI RESP_HEADER body:
        // cnt=1 (i32), status=200 (i32), len[0] (u16 including trailing NUL),
        // then "Content-Length: 5\x01\0" (0x01 is invalid in HTTP HeaderValue).
        let line = b"Content-Length: 5\x01\0";
        let mut body = Vec::new();
        body.extend_from_slice(&1i32.to_le_bytes());
        body.extend_from_slice(&200i32.to_le_bytes());
        body.extend_from_slice(&(line.len() as u16).to_le_bytes());
        body.extend_from_slice(line);
        let err = match parse_inline_response_head_raw(&body, true, false, None) {
            Err(e) => e,
            Ok(_) => panic!("expected BadGateway for invalid Content-Length bytes"),
        };
        assert!(
            matches!(err, HandlerError::BadGateway(ref msg) if msg.contains("Content-Length")),
            "expected BadGateway for invalid Content-Length bytes, got {err:?}"
        );
    }
}

#[cfg(test)]
mod worker_pid_tests {
    use super::lsapi_worker_pid;

    #[test]
    fn accepts_only_exact_positive_native_pid_frames() {
        let mut frame = [0u8; 8];
        frame[..4].copy_from_slice(b"\0PID");
        frame[4..].copy_from_slice(&1234i32.to_ne_bytes());
        assert_eq!(lsapi_worker_pid(&frame), Some(1234));

        frame[4..].copy_from_slice(&0i32.to_ne_bytes());
        assert_eq!(lsapi_worker_pid(&frame), None);
        frame[4..].copy_from_slice(&(-1i32).to_ne_bytes());
        assert_eq!(lsapi_worker_pid(&frame), None);
        assert_eq!(lsapi_worker_pid(b"\0PIDshort"), None);
        assert_eq!(lsapi_worker_pid(b"stderr!"), None);
    }

    #[test]
    fn preencoded_env_tail_matches_full_begin_request_byte_for_byte() {
        use super::*;
        let pool = Arc::new(LsapiPool::new(
            "/tmp/unused-lsapi-tail-test.sock",
            4,
            Duration::from_secs(5),
        ));
        let handler = Lsapi::new(pool).full_header_env(false).base_env([
            (
                "PATH".to_string(),
                "/usr/local/bin:/usr/bin:/bin".to_string(),
            ),
            ("LSAPI_CHILDREN".to_string(), "16".to_string()),
        ]);
        let ls = LsapiScript {
            script: PathBuf::from("/var/www/index.php"),
            script_name: Some("/index.php".to_string()),
            path_info: None,
            special_env: vec![(
                SpecialEnvType::User,
                "memory_limit".to_string(),
                "256M".to_string(),
            )],
        };
        let server = Arc::new(hj_core::config::ServerConfig::default());
        let vhost = Arc::new(hj_core::config::VHostConfig::default());

        for proto in [
            hj_core::Proto::Http10,
            hj_core::Proto::Http1,
            hj_core::Proto::Http2,
            hj_core::Proto::Http3,
        ] {
            for is_tls in [false, true] {
                for (extra_ctx_env, dup_ae) in [(false, false), (true, false), (false, true)] {
                    let mut req = http::Request::builder()
                        .method("GET")
                        .uri("/index.php?a=1&b=2")
                        .header("host", "example.com")
                        .header("accept-encoding", "gzip, br, zstd")
                        .header("cookie", "xf_session=abc")
                        .body(empty_incoming_body())
                        .unwrap();
                    if dup_ae {
                        req.headers_mut().append(
                            http::header::ACCEPT_ENCODING,
                            http::HeaderValue::from_static("deflate"),
                        );
                    }
                    let mut ctx = ReqCtx {
                        server: Arc::clone(&server),
                        vhost_name: "example.com".to_string(),
                        vhost: Arc::clone(&vhost),
                        peer_ip: "127.0.0.1".parse().unwrap(),
                        client_ip: "127.0.0.1".parse().unwrap(),
                        is_tls,
                        protocol: proto,
                        trusted_proxy: false,
                        forwarding_trusted: false,
                        env: Vec::new(),
                        local_addr: "127.0.0.1:443".parse().unwrap(),
                        peer_port: 54321,
                        request_time: std::time::SystemTime::now(),
                        request_id: hj_core::reqid::next(),
                        tls: None,
                        peer_unix: false,
                        redirect_guard: None,
                    };
                    if extra_ctx_env {
                        ctx.env
                            .push(("CUSTOM_REWRITE_VAR".to_string(), "yes".to_string()));
                    }

                    let mut fast_out = bytes::BytesMut::new();
                    handler
                        .encode_bodyless_begin_request(&req, &ctx, &ls, &mut fast_out)
                        .unwrap();

                    let mut full_out = bytes::BytesMut::new();
                    let mut builder = CgiEnvBuilder::new(&ls.script)
                        .extra_ref(&handler.base_env)
                        .header_block(true);
                    if let Some(sn) = &ls.script_name {
                        builder = builder.script_name(sn.as_str());
                    }
                    let mut scratch = crate::cgi::CgiStackScratch::new();
                    let mut env = Vec::new();
                    let mut wire_headers = Vec::new();
                    builder.build_with_content_length_scratch_into(
                        &req,
                        &ctx,
                        None,
                        &mut scratch,
                        &mut env,
                    );
                    collect_wire_headers_into(
                        &req,
                        None,
                        ctx.forwarding_trusted,
                        &mut wire_headers,
                    );
                    crate::proto::try_build_begin_request_framed_into(
                        &mut full_out,
                        &env,
                        &ls.special_env,
                        &wire_headers,
                        0,
                    )
                    .unwrap();

                    assert_eq!(
                        &fast_out[..],
                        &full_out[..],
                        "mismatch for proto={proto:?} is_tls={is_tls} extra_ctx_env={extra_ctx_env} dup_ae={dup_ae}"
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod wave5_inline_tests {
    use super::*;
    use bytes::BufMut;
    use tokio::net::UnixListener;

    fn tmp_sock(tag: &str) -> PathBuf {
        let n = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("hj-lsapi-w5-{tag}-{}-{n}.sock", std::process::id()))
    }

    fn put_packet(dst: &mut bytes::BytesMut, ptype: PacketType, body: &[u8]) {
        let total = (PACKET_HEADER_LEN + body.len()) as u32;
        dst.put_u8(VERSION_B0);
        dst.put_u8(VERSION_B1);
        dst.put_u8(ptype as u8);
        dst.put_u8(HOST_LSAPI_ENDIAN);
        dst.put_slice(&total.to_ne_bytes());
        dst.put_slice(body);
    }

    fn resp_header_packet(status: u32, raw_headers: &[&str]) -> bytes::BytesMut {
        let mut hlen_buf = bytes::BytesMut::new();
        let mut hbytes = bytes::BytesMut::new();
        for h in raw_headers {
            let b = h.as_bytes();
            let len_with_nul = (b.len() + 1) as i16;
            hlen_buf.put_slice(&len_with_nul.to_ne_bytes());
            hbytes.put_slice(b);
            hbytes.put_u8(0);
        }
        let mut payload = bytes::BytesMut::new();
        payload.put_slice(&(raw_headers.len() as i32).to_ne_bytes());
        payload.put_slice(&(status as i32).to_ne_bytes());
        payload.put_slice(&hlen_buf);
        payload.put_slice(&hbytes);
        let mut out = bytes::BytesMut::new();
        put_packet(&mut out, PacketType::RespHeader, &payload);
        out
    }

    async fn read_one_packet(s: &mut tokio::net::UnixStream) -> u8 {
        let mut hdr = [0u8; PACKET_HEADER_LEN];
        s.read_exact(&mut hdr).await.unwrap();
        let len = u32::from_ne_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
        let mut rest = vec![0u8; len.saturating_sub(PACKET_HEADER_LEN)];
        s.read_exact(&mut rest).await.unwrap();
        hdr[2]
    }

    /// Pillar 1: an unframed (no Content-Length) 48 KiB response already buffered
    /// on the UDS socket completes inline as Body::Full and repools unsplit.
    #[tokio::test]
    async fn unframed_buffered_48k_completes_inline_and_repools() {
        let path = tmp_sock("unframed-48k");
        let listener = UnixListener::bind(&path).unwrap();
        let body: Vec<u8> = (0..48 * 1024).map(|i| (i % 251) as u8).collect();
        let expected = body.clone();

        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let ptype = read_one_packet(&mut s).await;
            assert_eq!(ptype, PacketType::BeginRequest as u8);
            let mut out = resp_header_packet(200, &["Content-Type: text/html; charset=utf-8"]);
            for chunk in body.chunks(16 * 1024) {
                put_packet(&mut out, PacketType::RespStream, chunk);
            }
            put_packet(&mut out, PacketType::RespEnd, b"");
            s.write_all(&out).await.unwrap();
            tokio::time::sleep(Duration::from_millis(150)).await;
        });

        let pool = Arc::new(LsapiPool::new(&path, 4, Duration::from_secs(2)));
        let handler = Lsapi::new(pool.clone()).read_timeout(Duration::from_secs(5));
        let mut conn = pool.acquire().await.unwrap();
        let mut begin = bytes::BytesMut::new();
        put_packet(&mut begin, PacketType::BeginRequest, &[0u8; 24]);
        conn.stream_mut().write_all(&begin).await.unwrap();
        conn.stream_mut().flush().await.unwrap();

        let resp = handler
            .read_response_unsplit(
                conn,
                false,
                false,
                Duration::ZERO,
                Instant::now(),
                false,
                None,
            )
            .await
            .ok()
            .expect("unframed 48 KiB read_response_unsplit failed");
        let hj_core::Body::Full(bytes) = resp.into_body() else {
            panic!("buffered unframed 48 KiB response should inline into Body::Full");
        };
        assert_eq!(&bytes[..], &expected[..]);
        assert_eq!(pool.idle_count(), 1, "unsplit socket should repool cleanly");
        let stats = pool.stats();
        assert_eq!((stats.inline_bodies, stats.streamed_bodies), (1, 0));

        server.await.unwrap();
        let _ = std::fs::remove_file(&path);
    }

    /// Pillar 1 guardrail: X-Accel-Buffering: no bypasses unframed inline draining
    /// and stays on Body::Stream even when bytes are already buffered.
    #[tokio::test]
    async fn unframed_accel_buffering_no_stays_streamed() {
        let path = tmp_sock("accel-no");
        let listener = UnixListener::bind(&path).unwrap();

        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let ptype = read_one_packet(&mut s).await;
            assert_eq!(ptype, PacketType::BeginRequest as u8);
            let mut out = resp_header_packet(
                200,
                &["Content-Type: text/event-stream", "X-Accel-Buffering: no"],
            );
            // Send first 12 KiB chunk (> 8 KiB initial header read) and hold RESP_END
            // until after the first chunk is queued, simulating progressive streaming.
            put_packet(&mut out, PacketType::RespStream, &vec![b'a'; 12 * 1024]);
            s.write_all(&out).await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
            let mut tail = bytes::BytesMut::new();
            put_packet(&mut tail, PacketType::RespEnd, b"");
            s.write_all(&tail).await.unwrap();
        });

        let pool = Arc::new(LsapiPool::new(&path, 4, Duration::from_secs(2)));
        let handler = Lsapi::new(pool.clone()).read_timeout(Duration::from_secs(5));
        let mut conn = pool.acquire().await.unwrap();
        let mut begin = bytes::BytesMut::new();
        put_packet(&mut begin, PacketType::BeginRequest, &[0u8; 24]);
        conn.stream_mut().write_all(&begin).await.unwrap();
        conn.stream_mut().flush().await.unwrap();

        let resp = handler
            .read_response_unsplit(
                conn,
                false,
                false,
                Duration::ZERO,
                Instant::now(),
                false,
                None,
            )
            .await
            .ok()
            .expect("accel-buffering:no read_response_unsplit failed");
        let hj_core::Body::Stream(stream) = resp.into_body() else {
            panic!("X-Accel-Buffering: no must stay streamed");
        };
        let stats = pool.stats();
        assert_eq!((stats.inline_bodies, stats.streamed_bodies), (0, 1));

        let collected = http_body_util::BodyExt::collect(stream)
            .await
            .unwrap()
            .to_bytes();
        assert_eq!(collected.len(), 12 * 1024);
        server.await.unwrap();
        let _ = std::fs::remove_file(&path);
    }

    /// Pillar 2: deferred RESP_END after declared Content-Length uses drain_unsplit_tail
    /// and returns the unsplit connection cleanly to the idle pool once RESP_END arrives.
    #[tokio::test]
    async fn deferred_resp_end_uses_drain_unsplit_tail_and_repools() {
        let path = tmp_sock("unsplit-tail");
        let listener = UnixListener::bind(&path).unwrap();
        let (end_tx, end_rx) = tokio::sync::oneshot::channel::<()>();

        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let ptype = read_one_packet(&mut s).await;
            assert_eq!(ptype, PacketType::BeginRequest as u8);
            let mut out = resp_header_packet(200, &["Content-Length: 5"]);
            put_packet(&mut out, PacketType::RespStream, b"hello");
            s.write_all(&out).await.unwrap();
            end_rx.await.unwrap();
            let mut tail = bytes::BytesMut::new();
            put_packet(&mut tail, PacketType::StderrStream, b"post-flush log");
            put_packet(&mut tail, PacketType::RespEnd, b"");
            s.write_all(&tail).await.unwrap();
            tokio::time::sleep(Duration::from_millis(150)).await;
        });

        let pool = Arc::new(LsapiPool::new(&path, 4, Duration::from_secs(2)));
        let handler = Lsapi::new(pool.clone()).read_timeout(Duration::from_secs(5));
        let mut conn = pool.acquire().await.unwrap();
        let mut begin = bytes::BytesMut::new();
        put_packet(&mut begin, PacketType::BeginRequest, &[0u8; 24]);
        conn.stream_mut().write_all(&begin).await.unwrap();
        conn.stream_mut().flush().await.unwrap();

        let resp = handler
            .read_response_unsplit(
                conn,
                false,
                false,
                Duration::ZERO,
                Instant::now(),
                false,
                None,
            )
            .await
            .ok()
            .expect("deferred tail read_response_unsplit failed");
        let hj_core::Body::Full(bytes) = resp.into_body() else {
            panic!("declared-length buffered response should return Body::Full");
        };
        assert_eq!(&bytes[..], b"hello");
        assert_eq!(pool.idle_count(), 0, "still draining until RESP_END");
        assert_eq!(pool.stats().inline_tail_drains, 1);

        end_tx.send(()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while pool.idle_count() < 1 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(
            pool.idle_count(),
            1,
            "drain_unsplit_tail must repool socket"
        );

        server.await.unwrap();
        let _ = std::fs::remove_file(&path);
    }
}
