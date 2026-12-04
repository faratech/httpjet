//! Request and response connector for the ModSecurity v3 C API.

use std::{
    ffi::{CStr, CString, c_char, c_int, c_void},
    os::unix::ffi::OsStrExt,
    path::Path,
    pin::Pin,
    ptr::{NonNull, null, null_mut},
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use bytes::Bytes;
use hj_core::{
    Body, BoxError, ReqCtx, Request, Response, ResponseCompletion, StreamBody,
    budget::{BodyBufferBudget, BodyBufferLease},
};
use http::StatusCode;
use http_body::Frame;
use http_body_util::BodyExt;
use tokio::sync::Semaphore;

use super::{FailurePolicy, InspectError, RequestDecision, Verdict};

#[repr(C)]
struct Intervention {
    status: c_int,
    pause: c_int,
    url: *mut c_char,
    log: *mut c_char,
    disruptive: c_int,
}

type Ptr = *mut c_void;
type Phase = unsafe extern "C" fn(Ptr) -> c_int;

struct Library(NonNull<c_void>);

impl Library {
    fn open(path: &Path) -> anyhow::Result<Self> {
        anyhow::ensure!(
            path.is_absolute(),
            "the ModSecurity library path must be absolute"
        );
        let path = CString::new(path.as_os_str().as_bytes())?;
        // SAFETY: path is NUL terminated; the returned handle is owned here.
        let raw = unsafe { libc::dlopen(path.as_ptr(), libc::RTLD_LOCAL | libc::RTLD_NOW) };
        if let Some(handle) = NonNull::new(raw) {
            return Ok(Self(handle));
        }
        // SAFETY: dlerror returns a valid thread-local C string until the next call.
        let error = unsafe {
            let error = libc::dlerror();
            if error.is_null() {
                "loader returned no detail".into()
            } else {
                CStr::from_ptr(error).to_string_lossy().into_owned()
            }
        };
        anyhow::bail!("could not load ModSecurity: {error}")
    }

    fn symbol(&self, name: &CStr) -> anyhow::Result<NonNull<c_void>> {
        // SAFETY: the library is live and name is NUL terminated.
        NonNull::new(unsafe { libc::dlsym(self.0.as_ptr(), name.as_ptr()) }).ok_or_else(|| {
            anyhow::anyhow!(
                "ModSecurity lacks required symbol {}",
                name.to_string_lossy()
            )
        })
    }
}

impl Drop for Library {
    fn drop(&mut self) {
        // SAFETY: this is our live handle, with no remaining users of its symbols.
        unsafe { libc::dlclose(self.0.as_ptr()) };
    }
}

struct Api {
    _library: Library,
    msc_init: unsafe extern "C" fn() -> Ptr,
    msc_cleanup: unsafe extern "C" fn(Ptr),
    msc_set_log_cb: unsafe extern "C" fn(Ptr, extern "C" fn(Ptr, *const c_void)),
    msc_create_rules_set: unsafe extern "C" fn() -> Ptr,
    msc_rules_add_file: unsafe extern "C" fn(Ptr, *const c_char, *mut *const c_char) -> c_int,
    msc_rules_error_cleanup: unsafe extern "C" fn(*const c_char),
    msc_rules_cleanup: Phase,
    msc_new_transaction: unsafe extern "C" fn(Ptr, Ptr, Ptr) -> Ptr,
    msc_transaction_cleanup: unsafe extern "C" fn(Ptr),
    msc_process_connection:
        unsafe extern "C" fn(Ptr, *const c_char, c_int, *const c_char, c_int) -> c_int,
    msc_process_uri:
        unsafe extern "C" fn(Ptr, *const c_char, *const c_char, *const c_char) -> c_int,
    msc_add_n_request_header:
        unsafe extern "C" fn(Ptr, *const u8, usize, *const u8, usize) -> c_int,
    msc_process_request_headers: Phase,
    msc_append_request_body: unsafe extern "C" fn(Ptr, *const u8, usize) -> c_int,
    msc_process_request_body: Phase,
    msc_add_n_response_header:
        unsafe extern "C" fn(Ptr, *const u8, usize, *const u8, usize) -> c_int,
    msc_process_response_headers: unsafe extern "C" fn(Ptr, c_int, *const c_char) -> c_int,
    msc_append_response_body: unsafe extern "C" fn(Ptr, *const u8, usize) -> c_int,
    msc_process_response_body: Phase,
    msc_intervention: unsafe extern "C" fn(Ptr, *mut Intervention) -> c_int,
    msc_intervention_cleanup: unsafe extern "C" fn(*mut Intervention),
    msc_update_status_code: unsafe extern "C" fn(Ptr, c_int) -> c_int,
    msc_process_logging: Phase,
}

impl Api {
    fn load(path: &Path) -> anyhow::Result<Self> {
        let library = Library::open(path)?;
        macro_rules! symbols {
            ($($name:ident),+ $(,)?) => {{
                $(
                    let address = library.symbol(CStr::from_bytes_with_nul(
                        concat!(stringify!($name), "\0").as_bytes(),
                    ).expect("symbol name is static"))?;
                    // SAFETY: each field uses the corresponding declared
                    // ModSecurity v3 C signature. The library stays owned by Api.
                    let $name = unsafe { std::mem::transmute(address.as_ptr()) };
                )+
                Ok(Self { _library: library, $($name),+ })
            }};
        }
        symbols!(
            msc_init,
            msc_cleanup,
            msc_set_log_cb,
            msc_create_rules_set,
            msc_rules_add_file,
            msc_rules_error_cleanup,
            msc_rules_cleanup,
            msc_new_transaction,
            msc_transaction_cleanup,
            msc_process_connection,
            msc_process_uri,
            msc_add_n_request_header,
            msc_process_request_headers,
            msc_append_request_body,
            msc_process_request_body,
            msc_add_n_response_header,
            msc_process_response_headers,
            msc_append_response_body,
            msc_process_response_body,
            msc_intervention,
            msc_intervention_cleanup,
            msc_update_status_code,
            msc_process_logging,
        )
    }
}

struct Engine {
    api: Api,
    engine: NonNull<c_void>,
    rules: NonNull<c_void>,
}

// SAFETY: the engine and compiled rules are immutable after startup. The v3
// connector API uses them concurrently with separate per-request transactions.
unsafe impl Send for Engine {}
// SAFETY: no transaction is shared; the last Arc drops only after all work ends.
unsafe impl Sync for Engine {}

extern "C" fn discard_connector_log(_: Ptr, _: *const c_void) {}

impl Engine {
    fn open(library: &Path, rules: &Path) -> anyhow::Result<Self> {
        anyhow::ensure!(
            rules.is_absolute(),
            "the ModSecurity rules path must be absolute"
        );
        let path = CString::new(rules.as_os_str().as_bytes())?;
        let api = Api::load(library)?;
        // SAFETY: these constructors require no arguments.
        let engine = NonNull::new(unsafe { (api.msc_init)() })
            .ok_or_else(|| anyhow::anyhow!("ModSecurity engine initialization failed"))?;
        let Some(rules) = NonNull::new(unsafe { (api.msc_create_rules_set)() }) else {
            // SAFETY: engine was just initialized, with no rules or transactions.
            unsafe { (api.msc_cleanup)(engine.as_ptr()) };
            anyhow::bail!("ModSecurity rule set initialization failed");
        };
        let this = Self { api, engine, rules };
        // SAFETY: engine is live and the callback is valid for its entire lifetime.
        unsafe { (this.api.msc_set_log_cb)(engine.as_ptr(), discard_connector_log) };
        let mut error = null();
        // SAFETY: rules is live, path is nul-terminated and error is writable.
        let count =
            unsafe { (this.api.msc_rules_add_file)(rules.as_ptr(), path.as_ptr(), &mut error) };
        if count < 0 {
            let detail = if error.is_null() {
                "rule loader supplied no detail".into()
            } else {
                // SAFETY: the C API supplies an allocated, NUL-terminated error
                // string on failure. Its matching destructor is called once.
                unsafe {
                    let detail = CStr::from_ptr(error).to_string_lossy().into_owned();
                    (this.api.msc_rules_error_cleanup)(error);
                    detail
                }
            };
            anyhow::bail!("ModSecurity rules failed to load: {detail}");
        }
        tracing::info!(rules = count, "embedded ModSecurity inspection ready");
        Ok(this)
    }

    fn inspect(
        self: &Arc<Self>,
        request: &Inspection,
        inspect_body: bool,
    ) -> Result<Result<Transaction, StatusCode>, InspectError> {
        // SAFETY: both owners are live; the per-transaction callback context is unused.
        let transaction = NonNull::new(unsafe {
            (self.api.msc_new_transaction)(self.engine.as_ptr(), self.rules.as_ptr(), null_mut())
        })
        .ok_or(InspectError::Engine)?;
        let transaction = Transaction {
            engine: self.clone(),
            transaction,
        };
        if let Some(status) = transaction.inspect_request(request, inspect_body)? {
            transaction.audit(status.as_u16());
            Ok(Err(status))
        } else {
            Ok(Ok(transaction))
        }
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        // SAFETY: all transactions held an Arc while running. The library
        // outlives the rules and engine destructors.
        unsafe {
            (self.api.msc_rules_cleanup)(self.rules.as_ptr());
            (self.api.msc_cleanup)(self.engine.as_ptr());
        }
    }
}

struct Transaction {
    engine: Arc<Engine>,
    transaction: NonNull<c_void>,
}

// SAFETY: the native transaction owns its data, is accessed exclusively and has
// no connector or thread-local context. Its engine and rules remain Arc-backed.
unsafe impl Send for Transaction {}

impl Transaction {
    fn inspect_request(
        &self,
        request: &Inspection,
        inspect_body: bool,
    ) -> Result<Option<StatusCode>, InspectError> {
        let api = &self.engine.api;
        let tx = self.transaction.as_ptr();
        // SAFETY: tx is unique to this call; the strings and byte slices stay
        // live for each synchronous call and their lengths match the allocations.
        unsafe {
            if let Some(status) = self.step((api.msc_process_connection)(
                tx,
                request.client.as_ptr(),
                request.client_port,
                request.server.as_ptr(),
                request.server_port,
            ))? {
                return Ok(Some(status));
            }
            if let Some(status) = self.step((api.msc_process_uri)(
                tx,
                request.uri.as_ptr(),
                request.method.as_ptr(),
                request.version.as_ptr(),
            ))? {
                return Ok(Some(status));
            }
            for (name, value) in &request.headers {
                if (api.msc_add_n_request_header)(
                    tx,
                    name.as_str().as_ptr(),
                    name.as_str().len(),
                    value.as_bytes().as_ptr(),
                    value.as_bytes().len(),
                ) != 1
                {
                    return Err(InspectError::Engine);
                }
            }
            if let Some(status) = self.step((api.msc_process_request_headers)(tx))? {
                return Ok(Some(status));
            }
            if !inspect_body {
                return Err(InspectError::UninspectableBody);
            }
            if !request.body.is_empty()
                && let Some(status) = self.append_result((api.msc_append_request_body)(
                    tx,
                    request.body.as_ptr(),
                    request.body.len(),
                ))?
            {
                return Ok(Some(status));
            }
            if let Some(status) = self.step((api.msc_process_request_body)(tx))? {
                return Ok(Some(status));
            }
        }
        Ok(None)
    }

    fn inspect_response_headers(
        &self,
        status: u16,
        version: &CStr,
        headers: &http::HeaderMap,
    ) -> Result<Verdict, InspectError> {
        let api = &self.engine.api;
        let tx = self.transaction.as_ptr();
        // SAFETY: the transaction is exclusive, and all inputs live through
        // their synchronous calls with lengths taken from the original slices.
        unsafe {
            for (name, value) in headers {
                if (api.msc_add_n_response_header)(
                    tx,
                    name.as_str().as_ptr(),
                    name.as_str().len(),
                    value.as_bytes().as_ptr(),
                    value.as_bytes().len(),
                ) != 1
                {
                    return Err(InspectError::Engine);
                }
            }
            let denied = self.step((api.msc_process_response_headers)(
                tx,
                status.into(),
                version.as_ptr(),
            ))?;
            Ok(denied.map_or(Verdict::Allow, Verdict::Block))
        }
    }

    fn inspect_response_body(&self, body: &[u8]) -> Result<Verdict, InspectError> {
        let api = &self.engine.api;
        let tx = self.transaction.as_ptr();
        // SAFETY: the transaction is exclusive and the slice lives through both calls.
        unsafe {
            if !body.is_empty()
                && let Some(status) = self.append_result((api.msc_append_response_body)(
                    tx,
                    body.as_ptr(),
                    body.len(),
                ))?
            {
                return Ok(Verdict::Block(status));
            }
            let denied = self.step((api.msc_process_response_body)(tx))?;
            Ok(denied.map_or(Verdict::Allow, Verdict::Block))
        }
    }

    fn append_result(&self, result: c_int) -> Result<Option<StatusCode>, InspectError> {
        // The v3 in-memory append APIs return 0 when ProcessPartial has
        // retained a prefix. Still check interventions and run the next phase.
        self.step(if result == 0 { 1 } else { result })
    }

    fn audit(&self, status: u16) {
        let api = &self.engine.api;
        let tx = self.transaction.as_ptr();
        // SAFETY: this is an exclusive live transaction. The caller invokes
        // logging once with the final downstream status.
        unsafe {
            (api.msc_update_status_code)(tx, status.into());
            (api.msc_process_logging)(tx);
        }
    }

    fn step(&self, result: c_int) -> Result<Option<StatusCode>, InspectError> {
        let mut intervention = Intervention {
            status: 200,
            pause: 0,
            url: null_mut(),
            log: null_mut(),
            disruptive: 0,
        };
        // SAFETY: unique live transaction, initialized writable result, and
        // the matching v3 destructor for any returned intervention strings.
        let (issued, disruptive, status) = unsafe {
            let issued =
                (self.engine.api.msc_intervention)(self.transaction.as_ptr(), &mut intervention);
            let decision = (issued, intervention.disruptive, intervention.status);
            (self.engine.api.msc_intervention_cleanup)(&mut intervention);
            decision
        };
        if issued == 1 && disruptive != 0 {
            let status = u16::try_from(status)
                .ok()
                .and_then(|status| StatusCode::from_u16(status).ok())
                .filter(|status| status.is_client_error() || status.is_server_error())
                .unwrap_or(StatusCode::FORBIDDEN);
            return Ok(Some(status));
        }
        if result != 1 || !(0..=1).contains(&issued) {
            return Err(InspectError::Engine);
        }
        Ok(None)
    }
}

impl Drop for Transaction {
    fn drop(&mut self) {
        // SAFETY: self owns the transaction and has not cleaned it before.
        unsafe { (self.engine.api.msc_transaction_cleanup)(self.transaction.as_ptr()) };
    }
}

struct Inspection {
    method: CString,
    uri: CString,
    client: CString,
    client_port: c_int,
    server: CString,
    server_port: c_int,
    version: &'static CStr,
    headers: http::HeaderMap,
    body: Bytes,
}

pub(crate) struct Embedded {
    engine: Arc<Engine>,
    timeout: Duration,
    body_max: u64,
    response_body_max: Option<u64>,
    policy: FailurePolicy,
    concurrency: Arc<Semaphore>,
}

impl Embedded {
    pub(super) fn new(
        library: &Path,
        rules: &Path,
        timeout: Duration,
        body_max: u64,
        response_body_max: Option<u64>,
        concurrency: usize,
        policy: FailurePolicy,
    ) -> anyhow::Result<Self> {
        anyhow::ensure!(
            !timeout.is_zero()
                && timeout <= super::MAX_TIMEOUT
                && (1..=super::MAX_CONCURRENCY).contains(&concurrency)
                && body_max <= super::MAX_INSPECT_BODY
                && response_body_max.is_none_or(|max| max <= super::MAX_INSPECT_BODY),
            "ModSecurity timeout, concurrency or body bound is out of range"
        );
        Ok(Self {
            engine: Arc::new(Engine::open(library, rules)?),
            timeout,
            body_max,
            response_body_max,
            policy,
            concurrency: Arc::new(Semaphore::new(concurrency)),
        })
    }

    pub(super) fn policy(&self) -> FailurePolicy {
        self.policy
    }

    pub(super) fn response_limits(&self) -> Option<(u64, Duration)> {
        self.response_body_max.map(|max| (max, self.timeout))
    }

    pub(super) fn body_max(&self) -> u64 {
        self.body_max
    }

    pub(super) async fn inspect(
        &self,
        ctx: &ReqCtx,
        req: &mut Request,
        normalized_path: &str,
        include_body: bool,
    ) -> Result<RequestDecision, InspectError> {
        let charge = super::serialization_charge(ctx, req, normalized_path, include_body)?;
        let charge = charge
            + self
                .response_body_max
                .map_or(0, |max| (max * 6) as u32 + RESPONSE_HEADER_MAX * 4);
        if charge as usize > super::SERIALIZATION_BUDGET {
            return Err(InspectError::Capacity);
        }
        let deadline = tokio::time::Instant::now() + self.timeout;
        // Acquire memory first. A request waiting for memory must leave a
        // native worker available for the response and audit that will free it.
        let memory = tokio::time::timeout_at(
            deadline,
            super::process_serialization_budget().acquire_many_owned(charge),
        )
        .await
        .map_err(|_| InspectError::Timeout)?
        .map_err(|_| InspectError::Capacity)?;
        let (body, inspect_body) = if include_body {
            let body = super::collect_inspection_body(req).await?;
            if body.len() as u64 > self.body_max {
                (bytes::Bytes::new(), false)
            } else {
                (body, true)
            }
        } else {
            (bytes::Bytes::new(), false)
        };
        let uri = req
            .uri()
            .path_and_query()
            .ok_or(InspectError::Engine)?
            .as_str();
        let cstring = |value: &str| CString::new(value).map_err(|_| InspectError::Engine);
        let inspection = Inspection {
            method: cstring(req.method().as_str())?,
            uri: cstring(uri)?,
            client: cstring(&ctx.client_ip.to_string())?,
            client_port: ctx.peer_port.into(),
            server: cstring(&ctx.local_addr.ip().to_string())?,
            server_port: ctx.local_addr.port().into(),
            version: match ctx.protocol {
                hj_core::Proto::Http10 => c"1.0",
                hj_core::Proto::Http1 => c"1.1",
                hj_core::Proto::Http2 => c"2.0",
                hj_core::Proto::Http3 => c"3.0",
            },
            headers: req.headers().clone(),
            body,
        };
        let engine = self.engine.clone();
        let version = match ctx.protocol {
            hj_core::Proto::Http10 => c"HTTP/1.0",
            hj_core::Proto::Http1 => c"HTTP/1.1",
            hj_core::Proto::Http2 => c"HTTP/2.0",
            hj_core::Proto::Http3 => c"HTTP/3.0",
        };
        let head = req.method() == http::Method::HEAD;
        let response_body_max = self.response_body_max;
        let timeout = self.timeout;
        let concurrency = self.concurrency.clone();
        let permit = tokio::time::timeout_at(deadline, concurrency.clone().acquire_owned())
            .await
            .map_err(|_| InspectError::Timeout)?
            .map_err(|_| InspectError::Capacity)?;
        let mut task = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            // A timed-out request cannot release capacity while C is still executing.
            Ok(match engine.inspect(&inspection, inspect_body)? {
                Ok(transaction) => RequestDecision::Allow(Some(Box::new(ResponseCheck {
                    session: Some(Session {
                        transaction,
                        _memory: memory,
                    }),
                    body_max: response_body_max,
                    concurrency,
                    version,
                    head,
                    timeout,
                }))),
                Err(status) => RequestDecision::Block(status),
            })
        });
        match tokio::time::timeout_at(deadline, &mut task).await {
            Ok(result) => result.map_err(|_| InspectError::Engine)?,
            Err(_) => {
                task.abort(); // Stops queued work; running native calls retain their permits.
                Err(InspectError::Timeout)
            }
        }
    }
}

const RESPONSE_HEADER_MAX: u32 = 128 * 1024;

struct Session {
    transaction: Transaction,
    _memory: tokio::sync::OwnedSemaphorePermit,
}

pub(crate) struct ResponseCheck {
    session: Option<Session>,
    body_max: Option<u64>,
    concurrency: Arc<Semaphore>,
    version: &'static CStr,
    head: bool,
    timeout: Duration,
}

impl ResponseCheck {
    pub(crate) async fn inspect(
        &mut self,
        resp: &mut Response,
        budget: &Arc<BodyBufferBudget>,
    ) -> Result<Verdict, InspectError> {
        let Some(limit) = self.body_max else {
            return Ok(Verdict::Allow);
        };
        let status = resp.status();
        let size = resp
            .headers()
            .iter()
            .try_fold(0usize, |total, (name, value)| {
                total.checked_add(name.as_str().len() + value.as_bytes().len() + 64)
            });
        if size.is_none_or(|size| size > RESPONSE_HEADER_MAX as usize) {
            return Err(InspectError::UninspectableResponse);
        }
        let headers = resp.headers().clone();
        let version = self.version;
        let verdict = self
            .evaluate(move |tx| tx.inspect_response_headers(status.as_u16(), version, &headers))
            .await?;
        if matches!(verdict, Verdict::Block(_)) {
            return Ok(verdict);
        }
        if let Some(incomplete) = resp.extensions_mut().remove::<super::IncompleteResponse>() {
            return Err(incomplete.0);
        }
        let body = if self.head
            || status == http::StatusCode::NO_CONTENT
            || status == http::StatusCode::RESET_CONTENT
            || status == http::StatusCode::NOT_MODIFIED
        {
            Bytes::new()
        } else {
            if status.is_informational()
                || resp
                    .extensions()
                    .get::<hj_core::websocket::TunnelResponse>()
                    .is_some()
                || crate::uring::bridge::is_event_stream(resp.headers())
                || resp
                    .headers()
                    .get_all(http::header::CONTENT_ENCODING)
                    .iter()
                    .any(|value| !value.as_bytes().eq_ignore_ascii_case(b"identity"))
            {
                return Err(InspectError::UninspectableResponse);
            }
            let length = resp.body().content_length().or_else(|| {
                resp.headers()
                    .get(http::header::CONTENT_LENGTH)?
                    .to_str()
                    .ok()?
                    .parse()
                    .ok()
            });
            if length.is_some_and(|size| size > limit) {
                return Err(InspectError::UninspectableResponse);
            }
            if matches!(resp.body(), Body::Stream(_)) {
                // Keep the stream in the response on timeout, overflow, or
                // memory pressure. Fail-open can then send the original bytes.
                let Body::Stream(stream) = std::mem::replace(resp.body_mut(), Body::Empty) else {
                    unreachable!("checked stream response")
                };
                buffer_inspection_stream(
                    stream,
                    resp.body_mut(),
                    length,
                    limit,
                    self.timeout,
                    budget,
                )
                .await?
            } else {
                let body = std::mem::replace(resp.body_mut(), Body::Empty);
                match tokio::time::timeout(
                    self.timeout,
                    crate::lscache::bounded_response_body(body, limit as usize, budget),
                )
                .await
                {
                    Ok(Ok(bytes)) => {
                        if Some(bytes.len() as u64) != length {
                            return Err(InspectError::ResponseLost);
                        }
                        *resp.body_mut() = Body::Full(bytes.clone());
                        bytes
                    }
                    Ok(Err(Some(body))) => {
                        *resp.body_mut() = body;
                        return Err(InspectError::UninspectableResponse);
                    }
                    Ok(Err(None)) | Err(_) => return Err(InspectError::ResponseLost),
                }
            }
        };
        self.evaluate(move |tx| tx.inspect_response_body(&body))
            .await
    }

    async fn evaluate(
        &mut self,
        phase: impl FnOnce(&Transaction) -> Result<Verdict, InspectError> + Send + 'static,
    ) -> Result<Verdict, InspectError> {
        let deadline = tokio::time::Instant::now() + self.timeout;
        let permit = tokio::time::timeout_at(deadline, self.concurrency.clone().acquire_owned())
            .await
            .map_err(|_| InspectError::Timeout)?
            .map_err(|_| InspectError::Capacity)?;
        let session = self.session.take().ok_or(InspectError::Engine)?;
        let mut task = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let verdict = phase(&session.transaction);
            (session, verdict)
        });
        match tokio::time::timeout_at(deadline, &mut task).await {
            Ok(result) => {
                let (session, verdict) = result.map_err(|_| InspectError::Engine)?;
                self.session = Some(session);
                verdict
            }
            Err(_) => {
                task.abort();
                Err(InspectError::Timeout)
            }
        }
    }

    pub(crate) fn attach(self, resp: &mut Response) {
        if let Some(session) = self.session {
            let status = resp.status().as_u16();
            let runtime = tokio::runtime::Handle::current();
            let concurrency = self.concurrency;
            ResponseCompletion::new(move |_| {
                runtime.spawn(async move {
                    if let Ok(permit) = concurrency.acquire_owned().await {
                        tokio::task::spawn_blocking(move || {
                            let _permit = permit;
                            session.transaction.audit(status);
                            drop(session);
                        });
                    }
                });
            })
            .attach(resp.extensions_mut());
        }
    }
}

/// An inspected prefix followed by the original crossing frame or trailers,
/// then any unread frames. Used only for opted-in response inspection.
struct InspectionReplay {
    prefix: Option<Bytes>,
    next: Option<Frame<Bytes>>,
    rest: Option<StreamBody>,
}

impl http_body::Body for InspectionReplay {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = self.get_mut();
        if let Some(bytes) = this.prefix.take() {
            return Poll::Ready(Some(Ok(Frame::data(bytes))));
        }
        if let Some(frame) = this.next.take() {
            return Poll::Ready(Some(Ok(frame)));
        }
        match &mut this.rest {
            Some(body) => Pin::new(body).poll_frame(cx),
            None => Poll::Ready(None),
        }
    }
}

fn replay_body(bytes: Bytes, next: Option<Frame<Bytes>>, rest: Option<StreamBody>) -> Body {
    Body::Stream(
        InspectionReplay {
            prefix: (!bytes.is_empty()).then_some(bytes),
            next,
            rest,
        }
        .boxed(),
    )
}

pub(crate) async fn buffer_inspection_stream(
    mut stream: StreamBody,
    output: &mut Body,
    length: Option<u64>,
    limit: u64,
    timeout: Duration,
    budget: &Arc<BodyBufferBudget>,
) -> Result<Bytes, InspectError> {
    let capacity = length.unwrap_or(limit);
    let mut lease = BodyBufferLease::new(budget.clone());
    if !lease.reserve(capacity) {
        *output = Body::Stream(stream);
        return Err(InspectError::Capacity);
    }
    let mut bytes = Vec::with_capacity(capacity as usize);
    let deadline = tokio::time::Instant::now() + timeout;
    let trailers = loop {
        // timeout_at polls the body first, which may always be ready.
        let frame = if tokio::time::Instant::now() >= deadline {
            None
        } else {
            tokio::time::timeout_at(deadline, stream.frame()).await.ok()
        };
        let Some(frame) = frame else {
            *output = replay_body(lease.into_bytes(bytes), None, Some(stream));
            return Err(InspectError::Timeout);
        };
        let Some(frame) = frame else {
            break None;
        };
        let frame = frame.map_err(|_| InspectError::ResponseLost)?;
        match frame.into_data() {
            Ok(chunk) => {
                if chunk.len() > capacity as usize - bytes.len() {
                    if length.is_some() {
                        return Err(InspectError::ResponseLost);
                    }
                    *output = replay_body(
                        lease.into_bytes(bytes),
                        Some(Frame::data(chunk)),
                        Some(stream),
                    );
                    return Err(InspectError::UninspectableResponse);
                }
                bytes.extend_from_slice(&chunk);
            }
            Err(trailers) => {
                let headers = trailers.trailers_ref().ok_or(InspectError::ResponseLost)?;
                hj_core::trailers::validate_trailers(headers, 64 * 1024)
                    .map_err(|_| InspectError::ResponseLost)?;
                break Some(trailers);
            }
        }
        tokio::task::consume_budget().await;
    };
    if length.is_some_and(|expected| expected != bytes.len() as u64) {
        return Err(InspectError::ResponseLost);
    }
    let bytes = lease.into_bytes(bytes);
    *output = if trailers.is_some() {
        replay_body(bytes.clone(), trailers, None)
    } else {
        Body::Full(bytes.clone())
    };
    Ok(bytes)
}
