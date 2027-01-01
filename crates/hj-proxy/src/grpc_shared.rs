//! A shared HTTP/2 session with explicit, per-RPC stream cancellation.

use std::future::poll_fn;
use std::pin::Pin;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::task::{Context, Poll, Waker, ready};
use std::time::Duration;

use bytes::Bytes;
use h2::{Reason, RecvStream, SendStream, client};
use http_body::{Body as HttpBody, Frame};
use http_body_util::BodyExt;
use parking_lot::Mutex;
use tokio::time::Instant;

use crate::{BoxError, HandlerError, ProxyError, StreamBody, pool::Upstream};

pub(crate) struct Session {
    sender: client::SendRequest<Bytes>,
    driver: tokio::task::AbortHandle,
    ping: Mutex<h2::PingPong>,
    peer: Arc<Mutex<Peer>>,
}

/// How long a peer in doubt may stay silent: after a PING or, when it may not be sent one,
/// since anything arrived from it.
const MAX_SILENCE: Duration = Duration::from_secs(1);

/// What is known about the other end. Arrivals are noted as they are read from the connection:
/// a caller may take its own frames much later.
struct Peer {
    /// When anything last arrived.
    heard: Instant,
    /// When the last PING was sent. It is unanswered as long as nothing arrived since.
    asked: Instant,
    /// Whether another PING may be sent. gRPC servers close a connection after a few PINGs
    /// without a HEADERS or DATA frame of theirs between them, and a stream reset does not
    /// count. The first PING of a connection is free.
    may_ask: bool,
    /// When the latest of the calls that have ended was sent.
    ended_call_sent: Instant,
    /// The first bytes of the current frame, its length and type, and how many were read.
    head: u32,
    head_len: u8,
    /// How much of the current frame follows them.
    rest: usize,
}

impl Peer {
    fn new() -> Self {
        let now = Instant::now();
        Self {
            heard: now,
            asked: now,
            may_ask: true,
            ended_call_sent: now,
            head: 0,
            head_len: 0,
            rest: 0,
        }
    }

    fn note_arrival(&mut self, mut bytes: &[u8]) {
        if !bytes.is_empty() {
            self.heard = Instant::now();
        }
        loop {
            let (skipped, unread) = bytes.split_at(self.rest.min(bytes.len()));
            self.rest -= skipped.len();
            let Some((&byte, unread)) = unread.split_first() else {
                return;
            };
            bytes = unread;
            self.head = self.head << 8 | u32::from(byte);
            self.head_len += 1;
            if self.head_len == 4 {
                const DATA: u32 = 0;
                const HEADERS: u32 = 1;
                self.may_ask |= matches!(self.head & 0xff, DATA | HEADERS);
                // The flags and the stream id, then the payload.
                self.rest = 5 + (self.head >> 8) as usize;
                self.head_len = 0;
            }
        }
    }
}

impl Session {
    pub(crate) async fn open<IO>(io: IO) -> Result<Self, ProxyError>
    where
        IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let peer = Arc::new(Mutex::new(Peer::new()));
        let io = tokio_util::io::InspectReader::new(io, {
            let peer = peer.clone();
            move |bytes: &[u8]| peer.lock().note_arrival(bytes)
        });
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
        let ping = driver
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
            ping: Mutex::new(ping),
            peer,
        };
        let sent = session.ping.lock().send_ping(h2::Ping::opaque());
        sent.and(session.pong().await)
            .map_err(|error| ProxyError::Handshake(error.to_string()))?;
        Ok(session)
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.driver.is_finished()
    }

    async fn pong(&self) -> Result<(), h2::Error> {
        poll_fn(|cx| self.ping.lock().poll_pong(cx)).await.map(drop)
    }

    /// Whether a new call may use the session. When a call has ended and nothing at all has
    /// arrived since it was sent, the call was slow or the peer is gone, and only the answer to
    /// a PING tells which. A peer that may not be sent one has answered the last, so it is
    /// trusted until it has been silent for `MAX_SILENCE`.
    ///
    /// For one caller at a time. If it leaves while it waits, the next one goes on waiting for
    /// the same answer.
    pub(crate) async fn is_usable(&self, dial_timeout: Duration) -> bool {
        if self.is_closed() {
            return false;
        }
        let asked = {
            let mut peer = self.peer.lock();
            if peer.heard >= peer.ended_call_sent {
                return true;
            }
            if peer.heard > peer.asked {
                if !peer.may_ask {
                    return peer.heard.elapsed() < MAX_SILENCE;
                }
                peer.may_ask = false;
                peer.asked = Instant::now();
                let mut ping = self.ping.lock();
                // Take an answer that a caller who left did not wait for. An error means that
                // one is still to come, or that the session is closed: the wait covers both.
                let _ = ping.poll_pong(&mut Context::from_waker(Waker::noop()));
                let _ = ping.send_ping(h2::Ping::opaque());
            }
            peer.asked
        };
        // Others wait for this check within the same dial timeout.
        let until = asked + MAX_SILENCE.min(dial_timeout / 2);
        let _ = tokio::time::timeout_at(until, self.pong()).await;
        self.peer.lock().heard > asked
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
    session: Arc<Session>,
    sent: Instant,
    upload: Arc<Mutex<Upload>>,
    task: tokio::task::AbortHandle,
    response_finished: Arc<AtomicBool>,
}

impl Drop for Call {
    fn drop(&mut self) {
        {
            let mut peer = self.session.peer.lock();
            peer.ended_call_sent = peer.ended_call_sent.max(self.sent);
        }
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
    let sent = Instant::now();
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
        session,
        sent,
        upload,
        task: task.abort_handle(),
        response_finished: response_finished.clone(),
    };
    let (parts, body) = tokio::select! {
        biased;
        result = response => result.map_err(|error| crate::grpc::request_error(&error, deadline))?.into_parts(),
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Frames arrive in pieces of any size, and a payload can look like a frame.
    #[test]
    fn only_head_and_data_frames_allow_another_ping() {
        let frame = |kind: u8, payload: &[u8]| {
            let mut frame = vec![0, 0, payload.len() as u8, kind, 0, 0, 0, 0, 1];
            frame.extend_from_slice(payload);
            frame
        };
        let (data, headers, reset) = (0, 1, 3);
        let noise = [
            frame(4, &[]),
            frame(reset, &[0; 4]),
            frame(6, &[0, 0, 0, 1, 0, 0, 0, 0]),
            frame(7, &[1; 200]),
        ]
        .concat();
        for (kind, allows) in [(data, true), (headers, true), (reset, false)] {
            let bytes = [noise.clone(), frame(kind, &[9; 30]), noise.clone()].concat();
            for size in [1, 2, 3, 7, 10, 64, bytes.len()] {
                let mut peer = Peer::new();
                peer.may_ask = false;
                for piece in bytes.chunks(size) {
                    peer.note_arrival(piece);
                }
                assert_eq!(
                    peer.may_ask, allows,
                    "frame type {kind}, {size} bytes at a time"
                );
                assert_eq!((peer.rest, peer.head_len), (0, 0));
            }
        }
    }
}
