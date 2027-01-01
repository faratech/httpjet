//! HTTP/2 gRPC forwarding with one lifetime shared by upload and response.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body::{Body as HttpBody, Frame, SizeHint};
use http_body_util::BodyExt;

use crate::{
    Body, BoxError, HandlerError, Proxy, ProxyTarget, ReqCtx, Request, Response, StreamBody,
};

/// How far the clock of a backend that keeps the deadline too may be ahead of ours.
const DEADLINE_MARGIN: Duration = Duration::from_millis(5);

/// Whether a call that ends now has missed its deadline.
fn is_over(deadline: Option<Instant>) -> bool {
    deadline.is_some_and(|deadline| deadline <= Instant::now() + DEADLINE_MARGIN)
}

/// Whether the call was cancelled. That is how grpc-go, and our upload, end one at its deadline.
fn is_cancelled(error: &(dyn std::error::Error + 'static)) -> bool {
    std::iter::successors(Some(error), |error| error.source())
        .filter_map(|error| error.downcast_ref::<h2::Error>())
        .any(|error| error.reason() == Some(h2::Reason::CANCEL))
}

/// The error of a call that got no response head.
pub(super) fn request_error(
    error: &(dyn std::error::Error + 'static),
    deadline: Option<Instant>,
) -> HandlerError {
    if is_cancelled(error) && is_over(deadline) {
        HandlerError::GatewayTimeout
    } else {
        crate::ProxyError::Request(error.to_string()).into()
    }
}

/// The status of a call that missed its deadline. An HTTP error would reach the client as
/// UNAVAILABLE, and a reset as INTERNAL or CANCELLED.
fn deadline_exceeded() -> http::HeaderMap {
    let mut status = http::HeaderMap::new();
    status.insert("grpc-status", http::HeaderValue::from_static("4"));
    status.insert(
        "grpc-message",
        http::HeaderValue::from_static("Deadline Exceeded"),
    );
    status
}

/// Keep caches and transformations away from a gRPC response.
fn mark(mut response: Response) -> Response {
    response
        .extensions_mut()
        .insert(hj_core::grpc::GrpcResponse);
    response.headers_mut().insert(
        http::header::CACHE_CONTROL,
        http::HeaderValue::from_static("no-store, no-transform"),
    );
    response
}

fn deadline_exceeded_response() -> Response {
    let mut response = Response::new(Body::Empty);
    *response.headers_mut() = deadline_exceeded();
    response.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/grpc"),
    );
    mark(response)
}

struct RpcLifetime {
    _permit: tokio::sync::OwnedSemaphorePermit,
    reservation: parking_lot::Mutex<Option<crate::pool::RequestReservation>>,
}

// Hyper may keep an upload task parked on upstream flow control after the
// response head. Own the inbound body in our cancellable task instead, so a
// response drop releases it even when Hyper never polls its body again.
struct UploadOwner(tokio::task::AbortHandle);
impl Drop for UploadOwner {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct UploadBody(tokio::sync::mpsc::Receiver<Result<Frame<Bytes>, BoxError>>);
impl HttpBody for UploadBody {
    type Data = Bytes;
    type Error = BoxError;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        self.0.poll_recv(cx)
    }
}

fn own_upload(mut body: StreamBody) -> (StreamBody, UploadOwner) {
    let (sender, receiver) = tokio::sync::mpsc::channel(1);
    let task = tokio::spawn(async move {
        while let Some(frame) = body.frame().await {
            let failed = frame.is_err();
            if sender.send(frame).await.is_err() || failed {
                break;
            }
        }
    });
    (
        UploadBody(receiver).boxed(),
        UploadOwner(task.abort_handle()),
    )
}

enum Call {
    Dedicated {
        _connection: crate::pool::DedicatedConnection,
        _upload: UploadOwner,
    },
    Shared {
        _call: crate::grpc_shared::Call,
    },
}

struct RpcBody {
    inner: StreamBody,
    lifetime: Option<Arc<RpcLifetime>>,
    deadline: Option<Pin<Box<tokio::time::Sleep>>>,
    require_status: bool,
    terminal: bool,
    call: Option<Call>,
}

impl RpcBody {
    fn new(
        inner: StreamBody,
        lifetime: Arc<RpcLifetime>,
        deadline: Option<Instant>,
        require_status: bool,
    ) -> Self {
        Self {
            inner,
            lifetime: Some(lifetime),
            deadline: deadline.map(|deadline| Box::pin(tokio::time::sleep_until(deadline.into()))),
            require_status,
            terminal: false,
            call: None,
        }
    }

    fn finish(&mut self) {
        self.terminal = true;
        self.call.take();
        self.lifetime.take();
        self.inner = crate::empty_stream_body();
    }

    /// End the call at its deadline: a response with the status, an upload with a reset.
    fn miss_deadline(&mut self) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        self.finish();
        Poll::Ready(Some(if self.require_status {
            Ok(Frame::trailers(deadline_exceeded()))
        } else {
            Err(h2::Error::from(h2::Reason::CANCEL).into())
        }))
    }

    fn is_over(&self) -> bool {
        let deadline = self.deadline.as_ref().map(|sleep| sleep.deadline());
        is_over(deadline.map(tokio::time::Instant::into_std))
    }
}

fn valid_status(headers: &http::HeaderMap) -> bool {
    let mut values = headers.get_all("grpc-status").iter();
    let Some(value) = values.next() else {
        return false;
    };
    values.next().is_none()
        && value.to_str().ok().is_some_and(|value| {
            !value.is_empty()
                && value.bytes().all(|byte| byte.is_ascii_digit())
                && value.parse::<u32>().is_ok_and(|status| status <= 16)
        })
}

impl HttpBody for RpcBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        if self.terminal {
            return Poll::Ready(None);
        }
        if self
            .deadline
            .as_mut()
            .is_some_and(|deadline| deadline.as_mut().poll(cx).is_ready())
        {
            return self.miss_deadline();
        }
        match Pin::new(&mut self.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(trailers) = frame.trailers_ref() {
                    if self.require_status && !valid_status(trailers)
                        || hj_core::trailers::validate_trailers(trailers, 64 * 1024).is_err()
                    {
                        self.finish();
                        return Poll::Ready(Some(Err("invalid gRPC status trailers".into())));
                    }
                    self.finish();
                } else if !self.require_status && self.inner.is_end_stream() {
                    self.lifetime.take();
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(None) => {
                let missing_status = self.require_status;
                if missing_status && self.is_over() {
                    return self.miss_deadline();
                }
                self.finish();
                if missing_status {
                    Poll::Ready(Some(Err(
                        "gRPC response ended without status trailers".into()
                    )))
                } else {
                    Poll::Ready(None)
                }
            }
            Poll::Ready(Some(Err(error))) => {
                if self.require_status && is_cancelled(&*error) && self.is_over() {
                    return self.miss_deadline();
                }
                self.finish();
                Poll::Ready(Some(Err(error)))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.terminal || (!self.require_status && self.inner.is_end_stream())
    }
    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

impl Proxy {
    // Construct the RPC future only inside this cold helper. Boxing an async
    // fn at its call site still reserves its construction temporary in the
    // ordinary HTTP caller's debug stack frame, even for non-RPC requests.
    #[inline(never)]
    pub(crate) fn forward_grpc<'a>(
        &'a self,
        ctx: &'a ReqCtx,
        req: Request,
        target: &'a ProxyTarget,
        timeout_override: Option<u64>,
    ) -> Pin<Box<dyn Future<Output = Result<Response, HandlerError>> + Send + 'a>> {
        Box::pin(async move {
            if ctx.protocol != hj_core::Proto::Http2 || req.method() != http::Method::POST {
                return Err(HandlerError::BadRequest);
            }
            if !target.http2 {
                return Err(HandlerError::BadGateway(
                    "gRPC requires an h2:// or h2s:// upstream".into(),
                ));
            }
            let timeout =
                hj_core::grpc::timeout(req.headers()).map_err(|_| HandlerError::BadRequest)?;
            let deadline = req
                .extensions()
                .get::<hj_core::grpc::Deadline>()
                .map(|deadline| deadline.0)
                .or_else(|| timeout.and_then(|duration| Instant::now().checked_add(duration)));
            if deadline.is_some_and(|deadline| deadline <= Instant::now()) {
                return Ok(deadline_exceeded_response());
            }
            let forward_head = async {
                let (upstream, reservation) = self.pool.select(
                    target,
                    target.max_conns.unwrap_or(self.default_max_conns),
                    target.keep_alive.unwrap_or(self.default_keep_alive),
                    target
                        .connect_timeout
                        .unwrap_or(self.default_connect_timeout),
                    Some((ctx.client_ip, req.headers())),
                )?;
                let head_timeout = timeout_override
                    .map(Duration::from_secs)
                    .unwrap_or_else(|| upstream.response_timeout());
                let permit = upstream
                    .acquire()
                    .await
                    .ok_or(HandlerError::ServiceUnavailable)?;
                let lifetime = Arc::new(RpcLifetime {
                    _permit: permit,
                    reservation: parking_lot::Mutex::new(reservation),
                });
                let mut outbound =
                    crate::build_forward_request(ctx, req, target, &upstream.authority)?;
                // `build_forward_request` strips hop-by-hop headers including `te`;
                // gRPC over HTTP/2 requires `te: trailers` (RFC 9113 §8.2.2).
                outbound
                    .headers_mut()
                    .insert(http::header::TE, http::HeaderValue::from_static("trailers"));
                let (parts, upload) = outbound.into_parts();
                let upload = RpcBody::new(upload, lifetime.clone(), deadline, false).boxed();
                let mut outbound = http::Request::from_parts(parts, upload);
                let (response, call) = if self.shared_grpc {
                    let (response, call) =
                        crate::grpc_shared::send(&upstream, outbound, head_timeout, deadline)
                            .await?;
                    (shared_response(response), Call::Shared { _call: call })
                } else {
                    let mut connection = upstream.checkout_dedicated().await?;
                    set_upstream_deadline(&mut outbound, deadline)?;
                    let (parts, upload) = outbound.into_parts();
                    let (upload, upload_owner) = own_upload(upload);
                    let (outbound, eof, progress) = crate::wrap_body_inactivity_timeout(
                        http::Request::from_parts(parts, upload),
                        crate::BODY_INACTIVITY_TIMEOUT,
                    );
                    let response = tokio::select! {
                        biased;
                        response = connection.send_request(outbound) => response.map_err(|error| request_error(&error, deadline))?,
                        _ = async { let _ = eof.await; tokio::time::sleep(head_timeout).await; } => return Err(HandlerError::GatewayTimeout),
                        _ = progress.stalled_for(crate::BODY_INACTIVITY_TIMEOUT.max(head_timeout)) => return Err(HandlerError::GatewayTimeout),
                    };
                    progress.lift_limit();
                    (
                        crate::into_streaming_response(response, None),
                        Call::Dedicated {
                            _connection: connection,
                            _upload: upload_owner,
                        },
                    )
                };
                if let Some(reservation) = lifetime.reservation.lock().as_mut() {
                    reservation.response_received();
                }
                Ok::<_, HandlerError>((response, lifetime, call))
            };
            let forwarded = match deadline {
                Some(deadline) => tokio::time::timeout_at(deadline.into(), forward_head)
                    .await
                    .unwrap_or(Err(HandlerError::GatewayTimeout)),
                None => forward_head.await,
            };
            let (mut response, lifetime, call) = match forwarded {
                Err(HandlerError::GatewayTimeout) if is_over(deadline) => {
                    return Ok(deadline_exceeded_response());
                }
                forwarded => forwarded?,
            };
            let grpc_response = response.status() == http::StatusCode::OK;
            if grpc_response && !hj_core::grpc::is_grpc(response.headers()) {
                return Err(HandlerError::BadGateway(
                    "gRPC upstream returned an invalid content type".into(),
                ));
            }
            let trailers_only = response.headers().contains_key("grpc-status");
            if grpc_response
                && trailers_only
                && (!valid_status(response.headers()) || !matches!(response.body(), Body::Empty))
            {
                return Err(HandlerError::BadGateway(
                    "invalid gRPC trailers-only response".into(),
                ));
            }
            if grpc_response && !trailers_only && matches!(response.body(), Body::Empty) {
                if is_over(deadline) {
                    return Ok(deadline_exceeded_response());
                }
                return Err(HandlerError::BadGateway(
                    "gRPC response ended without status trailers".into(),
                ));
            }
            if let Body::Stream(body) = std::mem::replace(response.body_mut(), Body::Empty) {
                let mut body =
                    RpcBody::new(body, lifetime, deadline, grpc_response && !trailers_only);
                body.call = Some(call);
                *response.body_mut() = Body::Stream(body.boxed());
            }
            Ok(mark(response))
        })
    }
}

fn shared_response(resp: http::Response<StreamBody>) -> Response {
    let (mut parts, body) = resp.into_parts();
    hj_core::handler::UpstreamServerError::Proxy(parts.status).attach(&mut parts.extensions);
    if !parts.headers.contains_key(http::header::CONTENT_LENGTH)
        || parts
            .headers
            .get_all("x-accel-buffering")
            .iter()
            .any(|value| value.as_bytes().trim_ascii().eq_ignore_ascii_case(b"no"))
    {
        parts.extensions.insert(hj_core::ProxiedBody);
    }
    parts.extensions.insert(hj_core::trailers::ForwardTrailers);
    crate::headers::sanitize_response_headers(&mut parts.headers, false);
    let body = if body.is_end_stream() {
        Body::Empty
    } else {
        Body::Stream(body)
    };
    http::Response::from_parts(parts, body)
}

pub(super) fn set_upstream_deadline(
    outbound: &mut http::Request<StreamBody>,
    deadline: Option<Instant>,
) -> Result<(), HandlerError> {
    if let Some(deadline) = deadline {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or(HandlerError::GatewayTimeout)?;
        outbound.headers_mut().insert(
            "grpc-timeout",
            hj_core::grpc::format_timeout(remaining)
                .parse()
                .map_err(|_| HandlerError::BadRequest)?,
        );
    }
    Ok(())
}
