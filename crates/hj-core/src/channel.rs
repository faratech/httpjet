//! A response body fed by a task on another thread.
//!
//! `http_body_util::channel::Channel` (0.1.5) looks at its queue and then at a second
//! channel that says the sender is gone. A last frame sent between those two looks was
//! dropped and the body ended cleanly without it: a PHP page cut at 64 KiB, answered and
//! stored as complete. Here the end is only looked for once the queue is closed AND empty.

use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use http_body::{Body, Frame};
use tokio::sync::{mpsc, oneshot};

use crate::BoxError;

/// The reading half: a body that yields what [`Sender`] sends, then its end or its error.
#[derive(Debug)]
pub struct Channel {
    frames: mpsc::Receiver<Frame<Bytes>>,
    error: Option<oneshot::Receiver<BoxError>>,
}

/// The sending half. Dropping it ends the body cleanly.
#[derive(Debug)]
pub struct Sender {
    // Dropped in this order: once `frames` reads as closed, an error was already sent.
    frames: mpsc::Sender<Frame<Bytes>>,
    error: oneshot::Sender<BoxError>,
}

/// The body's consumer is gone.
#[derive(Debug, thiserror::Error)]
#[error("the body's reader is gone")]
pub struct Closed;

impl Channel {
    /// A body that holds at most `frames` unread frames.
    pub fn new(frames: usize) -> (Sender, Self) {
        let (tx_frames, rx_frames) = mpsc::channel(frames);
        let (tx_error, rx_error) = oneshot::channel();
        (
            Sender {
                frames: tx_frames,
                error: tx_error,
            },
            Self {
                frames: rx_frames,
                error: Some(rx_error),
            },
        )
    }
}

impl Sender {
    /// Queue `data`, waiting for room.
    pub async fn send_data(&mut self, data: Bytes) -> Result<(), Closed> {
        self.frames
            .send(Frame::data(data))
            .await
            .map_err(|_| Closed)
    }

    /// End the body with `error`, after the frames already queued.
    pub fn abort(self, error: BoxError) {
        let _ = self.error.send(error);
    }
}

impl Body for Channel {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        if let Some(frame) = std::task::ready!(self.frames.poll_recv(cx)) {
            return Poll::Ready(Some(Ok(frame)));
        }
        let Some(error) = self.error.as_mut() else {
            return Poll::Ready(None);
        };
        let end = std::task::ready!(Pin::new(error).poll(cx));
        self.error = None;
        Poll::Ready(end.ok().map(Err))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;

    #[tokio::test]
    async fn frames_come_before_the_end_or_the_error() {
        let (mut tx, mut body) = Channel::new(4);
        tx.send_data(Bytes::from_static(b"one")).await.unwrap();
        tx.send_data(Bytes::from_static(b"two")).await.unwrap();
        drop(tx);
        assert_eq!(
            body.frame().await.unwrap().unwrap().into_data().unwrap(),
            "one"
        );
        assert_eq!(
            body.frame().await.unwrap().unwrap().into_data().unwrap(),
            "two"
        );
        assert!(body.frame().await.is_none());
        assert!(body.frame().await.is_none());

        let (mut tx, mut body) = Channel::new(4);
        tx.send_data(Bytes::from_static(b"one")).await.unwrap();
        tx.abort("cut".into());
        assert_eq!(
            body.frame().await.unwrap().unwrap().into_data().unwrap(),
            "one"
        );
        assert_eq!(body.frame().await.unwrap().unwrap_err().to_string(), "cut");
        assert!(body.frame().await.is_none());
    }

    #[tokio::test]
    async fn a_waiting_reader_sees_an_abort_and_a_sender_sees_the_reader_go() {
        let (tx, mut body) = Channel::new(1);
        let reader = tokio::spawn(async move { body.frame().await });
        tokio::task::yield_now().await;
        tx.abort("cut".into());
        assert!(reader.await.unwrap().unwrap().is_err());

        let (mut tx, body) = Channel::new(1);
        drop(body);
        assert!(tx.send_data(Bytes::from_static(b"x")).await.is_err());
    }

    /// The last frame and the end arrive while the reader is polling.
    #[test]
    fn a_last_frame_racing_the_end_is_delivered() {
        const ROUNDS: usize = 200_000;
        let (hand, bodies) = std::sync::mpsc::sync_channel::<Channel>(0);
        let writer = std::thread::spawn(move || {
            for round in 0..ROUNDS {
                let (tx, body) = Channel::new(8);
                hand.send(body).unwrap();
                for _ in 0..round % 64 {
                    std::hint::spin_loop();
                }
                tx.frames
                    .try_send(Frame::data(Bytes::from_static(b"last")))
                    .unwrap();
                drop(tx);
            }
        });
        let mut cx = Context::from_waker(std::task::Waker::noop());
        for (round, mut body) in bodies.into_iter().enumerate() {
            let first = loop {
                if let Poll::Ready(first) = Pin::new(&mut body).poll_frame(&mut cx) {
                    break first;
                }
            };
            let data = first.and_then(Result::ok).and_then(|f| f.into_data().ok());
            assert_eq!(data.as_deref(), Some(&b"last"[..]), "round {round}");
        }
        writer.join().unwrap();
    }
}
