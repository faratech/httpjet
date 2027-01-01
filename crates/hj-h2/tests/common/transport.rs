//! Runs the production (monoio) HTTP/2 loop from a tokio test. The test keeps an in-memory
//! `tokio::io::duplex` client and the server half becomes a monoio transport, so a small
//! duplex buffer still means back-pressure and a dropped client is still an EOF. Nothing
//! here names the crate under test: its unit tests and the fuzz target include this file.

use std::future::{Future, poll_fn};
use std::io::{self, IoSlice};
use std::mem::MaybeUninit;
use std::pin::Pin;

use monoio::BufResult;
use monoio::buf::{IoBuf, IoBufMut, IoVecBuf, IoVecBufMut};
use monoio::io::{AsyncReadRent, AsyncWriteRent, Splitable};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf, ReadHalf, WriteHalf};
use tokio_util::sync::CancellationToken;

/// Runs the connection `start` returns on a monoio runtime in a thread of its own, and waits
/// for its result. The thread enters the caller's tokio runtime, so a handler can sleep and
/// spawn there. Dropping this future, as `JoinHandle::abort` does, drops the connection too.
pub async fn on_monoio<C, F>(start: C) -> F::Output
where
    C: FnOnce() -> F + Send + 'static,
    F: Future,
    F::Output: Send + 'static,
{
    let tokio = tokio::runtime::Handle::current();
    let (done, result) = tokio::sync::oneshot::channel();
    let dropped = CancellationToken::new();
    let _drop_with_us = dropped.clone().drop_guard();
    std::thread::spawn(move || {
        let _tokio = tokio.enter();
        let mut runtime = monoio::RuntimeBuilder::<monoio::IoUringDriver>::new()
            .enable_timer()
            .build()
            .expect("an io_uring runtime");
        runtime.block_on(async move {
            monoio::select! {
                output = start() => {
                    let _ = done.send(output);
                }
                _ = dropped.cancelled() => {}
            }
        });
    });
    result.await.expect("the connection panicked")
}

/// A tokio stream, or one half of it, as a monoio transport.
pub struct Transport<T>(pub T);

impl<T: AsyncRead + AsyncWrite> Splitable for Transport<T> {
    type OwnedRead = Transport<ReadHalf<T>>;
    type OwnedWrite = Transport<WriteHalf<T>>;

    fn into_split(self) -> (Self::OwnedRead, Self::OwnedWrite) {
        let (read, write) = tokio::io::split(self.0);
        (Transport(read), Transport(write))
    }
}

impl<T: AsyncRead + Unpin> AsyncReadRent for Transport<T> {
    async fn read<B: IoBufMut>(&mut self, mut buf: B) -> BufResult<usize, B> {
        let space = buf.write_ptr().cast::<MaybeUninit<u8>>();
        let len = buf.bytes_total();
        // SAFETY: an `IoBufMut` has `bytes_total` writable bytes at `write_ptr`, `buf` is
        // neither moved nor used while `space` lives, and `MaybeUninit` claims nothing about
        // the contents.
        let mut space = ReadBuf::uninit(unsafe { std::slice::from_raw_parts_mut(space, len) });
        let result = poll_fn(|cx| Pin::new(&mut self.0).poll_read(cx, &mut space)).await;
        let filled = space.filled().len();
        if let Err(error) = result {
            return (Err(error), buf);
        }
        // SAFETY: the stream has just filled the first `filled` bytes.
        unsafe { buf.set_init(filled) };
        (Ok(filled), buf)
    }

    async fn readv<B: IoVecBufMut>(&mut self, buf: B) -> BufResult<usize, B> {
        (Err(io::ErrorKind::Unsupported.into()), buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWriteRent for Transport<T> {
    async fn write<B: IoBuf>(&mut self, buf: B) -> BufResult<usize, B> {
        // SAFETY: an `IoBuf` has `bytes_init` initialized bytes at `read_ptr`, and `buf` is
        // not moved before the last use of `bytes`.
        let bytes = unsafe { std::slice::from_raw_parts(buf.read_ptr(), buf.bytes_init()) };
        let result = poll_fn(|cx| Pin::new(&mut self.0).poll_write(cx, bytes)).await;
        (result, buf)
    }

    async fn writev<B: IoVecBuf>(&mut self, buf: B) -> BufResult<usize, B> {
        // SAFETY: an `IoVecBuf` has `read_iovec_len` descriptors of initialized bytes at
        // `read_iovec_ptr`, `IoSlice` has the layout of `iovec`, and `buf` is not moved
        // before the last use of `slices`.
        let slices = unsafe {
            std::slice::from_raw_parts(
                buf.read_iovec_ptr().cast::<IoSlice<'_>>(),
                buf.read_iovec_len(),
            )
        };
        let result = poll_fn(|cx| Pin::new(&mut self.0).poll_write_vectored(cx, slices)).await;
        (result, buf)
    }

    async fn flush(&mut self) -> io::Result<()> {
        poll_fn(|cx| Pin::new(&mut self.0).poll_flush(cx)).await
    }

    async fn shutdown(&mut self) -> io::Result<()> {
        poll_fn(|cx| Pin::new(&mut self.0).poll_shutdown(cx)).await
    }
}
