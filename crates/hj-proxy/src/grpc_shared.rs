//! A shared HTTP/2 session with explicit, per-RPC stream cancellation.

use std::future::poll_fn;
use std::pin::Pin;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::task::{Context, Poll, ready};

use bytes::Bytes;
use h2::{Reason, RecvStream, SendStream, client};
use http_body::{Body as HttpBody, Frame};
use http_body_util::BodyExt;
use parking_lot::Mutex;

use crate::{BoxError, HandlerError, ProxyError, StreamBody, pool::Upstream};

pub(crate) struct Session {
    sender: client::SendRequest<Bytes>,
    driver: tokio::task::AbortHandle,
}

impl Session {
    pub(crate) async fn open<IO>(io: IO) -> Result<Self, ProxyError>
    where
        IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let (sender, mut driver) = client::Builder::new()
            .enable_push(false)
            .initial_max_send_streams(0)
            .initial_connection_window_size(4 * 1024 * 1024)
            .max_header_list_size(64 * 1024)
            .handshake(io)
            .await
            .map_err(|error| ProxyError::Handshake(error.to_string()))?;
        // The client handshake can finish after just writing the local preface.
        // A cloned sender can also be ready before the peer has answered.
        let mut peer = driver
            .ping_pong()
            .ok_or_else(|| ProxyError::Handshake("HTTP/2 ping unavailable".into()))?;
        let task = tokio::spawn(async move {
            if let Err(error) = driver.await {
                tracing::debug!(%error, "shared gRPC upstream connection closed");
            }
        });
        // Own the driver before awaiting the peer. Cancellation or expiry of
        // the enclosing dial timeout must stop an unpublished connection too.
        let session = Self {
            sender,
            driver: task.abort_handle(),
        };
        peer.ping(h2::Ping::opaque())
            .await
            .map_err(|error| ProxyError::Handshake(error.to_string()))?;
        Ok(session)
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.driver.is_finished()
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

struct Upload {
    stream: SendStream<Bytes>,
    finished: bool,
}

pub(crate) struct Call {
    _session: Arc<Session>,
    upload: Arc<Mutex<Upload>>,
    task: tokio::task::AbortHandle,
    response_finished: Arc<AtomicBool>,
}

impl Drop for Call {
    fn drop(&mut self) {
        self.task.abort();
        let mut upload = self.upload.lock();
        if !upload.finished || !self.response_finished.load(Ordering::Relaxed) {
            upload.stream.send_reset(Reason::CANCEL);
        }
    }
}

async fn ready_sender(
    upstream: &Upstream,
    session: &Session,
) -> Result<client::SendRequest<Bytes>, HandlerError> {
    tokio::time::timeout(upstream.dial_timeout(), session.sender.clone().ready())
        .await
        .map_err(|_| HandlerError::GatewayTimeout)?
        .map_err(|error| ProxyError::Request(error.to_string()).into())
}

pub(crate) async fn send(
    upstream: &Upstream,
    mut request: http::Request<StreamBody>,
    head_timeout: std::time::Duration,
    deadline: Option<std::time::Instant>,
) -> Result<(http::Response<StreamBody>, Call), HandlerError> {
    let mut session = upstream.shared_rpc_session(None).await?;
    let mut sender = match ready_sender(upstream, &session).await {
        Ok(sender) => sender,
        Err(HandlerError::GatewayTimeout) => return Err(HandlerError::GatewayTimeout),
        Err(_) => {
            // No request has been committed. Replace an unusable session once;
            // other active RPCs keep their original ownership until they finish.
            session = upstream.shared_rpc_session(Some(&session)).await?;
            ready_sender(upstream, &session).await?
        }
    };

    crate::grpc::set_upstream_deadline(&mut request, deadline)?;
    let (request, eof, progress) =
        crate::wrap_body_inactivity_timeout(request, crate::BODY_INACTIVITY_TIMEOUT);
    let (parts, body) = request.into_parts();
    let (response, stream) = sender
        .send_request(http::Request::from_parts(parts, ()), false)
        .map_err(|error| ProxyError::Request(error.to_string()))?;
    let upload = Arc::new(Mutex::new(Upload {
        stream,
        finished: false,
    }));
    let task = tokio::spawn({
        let upload = upload.clone();
        async move {
            if let Err(error) = send_body(body, &upload).await {
                tracing::debug!(%error, "shared gRPC upload cancelled");
                upload.lock().stream.send_reset(Reason::CANCEL);
            }
        }
    });
    let response_finished = Arc::new(AtomicBool::new(false));
    let call = Call {
        _session: session,
        upload,
        task: task.abort_handle(),
        response_finished: response_finished.clone(),
    };
    let (parts, body) = tokio::select! {
        biased;
        result = response => result.map_err(|error| ProxyError::Request(error.to_string()))?.into_parts(),
        _ = async { let _ = eof.await; tokio::time::sleep(head_timeout).await; } => return Err(HandlerError::GatewayTimeout),
        _ = progress.stalled_for(crate::BODY_INACTIVITY_TIMEOUT.max(head_timeout)) => return Err(HandlerError::GatewayTimeout),
    };
    progress.lift_limit();
    response_finished.store(body.is_end_stream(), Ordering::Relaxed);
    let body = Incoming {
        body,
        response_finished,
        credit: 0,
    }
    .boxed();
    Ok((http::Response::from_parts(parts, body), call))
}

async fn send_body(mut body: StreamBody, upload: &Mutex<Upload>) -> Result<(), BoxError> {
    while let Some(frame) = body.frame().await {
        match frame?.into_data() {
            Ok(mut data) => {
                while !data.is_empty() {
                    let wanted = data.len().min(16 * 1024);
                    poll_fn(|cx| -> Poll<Result<(), BoxError>> {
                        let mut upload = upload.lock();
                        while upload.stream.capacity() == 0 {
                            upload.stream.reserve_capacity(wanted);
                            if upload.stream.capacity() > 0 {
                                break;
                            }
                            match ready!(upload.stream.poll_capacity(cx)) {
                                Some(Ok(0)) => continue,
                                Some(Ok(_)) => break,
                                Some(Err(error)) => return Poll::Ready(Err(error.into())),
                                None => {
                                    return Poll::Ready(Err(
                                        "gRPC upstream send stream ended".into()
                                    ));
                                }
                            }
                        }
                        let count = wanted.min(upload.stream.capacity());
                        Poll::Ready(
                            upload
                                .stream
                                .send_data(data.split_to(count), false)
                                .map_err(Into::into),
                        )
                    })
                    .await?;
                }
            }
            Err(frame) => {
                if let Ok(trailers) = frame.into_trailers() {
                    let mut upload = upload.lock();
                    upload.stream.send_trailers(trailers)?;
                    upload.finished = true;
                    return Ok(());
                }
            }
        }
    }
    let mut upload = upload.lock();
    upload.stream.send_data(Bytes::new(), true)?;
    upload.finished = true;
    Ok(())
}

struct Incoming {
    body: RecvStream,
    response_finished: Arc<AtomicBool>,
    credit: usize,
}

impl Incoming {
    fn return_credit(&mut self) -> Result<(), h2::Error> {
        if self.credit != 0 {
            self.body
                .flow_control()
                .release_capacity(std::mem::take(&mut self.credit))?;
        }
        Ok(())
    }
}

impl Drop for Incoming {
    fn drop(&mut self) {
        let _ = self.return_credit();
    }
}

impl HttpBody for Incoming {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        self.return_credit()?;
        if let Some(data) = ready!(self.body.poll_data(cx)) {
            let data = data?;
            // Return credit when the caller polls again or drops the body.
            self.credit = data.len();
            return Poll::Ready(Some(Ok(Frame::data(data))));
        }
        let trailers = ready!(self.body.poll_trailers(cx))?;
        self.response_finished.store(true, Ordering::Relaxed);
        Poll::Ready(trailers.map(|fields| Ok(Frame::trailers(fields))))
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }
}
