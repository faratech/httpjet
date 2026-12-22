//! Send progress is visible below TLS, including partial ciphertext writes.
//! Plain streams can count completed write and writev calls directly.
use monoio::BufResult;
use monoio::buf::{IoBuf, IoVecBuf};
use monoio::io::AsyncWriteRent;
use std::cell::Cell;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

/// Shared by one connection's transport writer and its stall monitor.
#[derive(Clone, Debug, Default)]
pub struct WireProgress(Arc<AtomicU64>);

impl WireProgress {
    /// Called only by the single writer, after the transport accepted bytes.
    #[inline]
    pub fn wrote(&self, bytes: usize) {
        self.0
            .store(self.read().wrapping_add(bytes as u64), Relaxed);
    }

    #[inline]
    pub(super) fn read(&self) -> u64 {
        self.0.load(Relaxed)
    }
}

/// Bytes a TCP peer has acknowledged so far; `None` for any other socket.
///
/// A blocked write reports nothing until about a third of the send buffer has drained,
/// which for a buffer grown to megabytes can take a slow reader minutes. This moves with
/// every ACK.
pub fn bytes_acked(fd: std::os::fd::RawFd) -> Option<u64> {
    // SAFETY: tcp_info is plain old data, for which all-zero is a valid value.
    let mut info: libc::tcp_info = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::tcp_info>() as libc::socklen_t;
    // SAFETY: `info` and `len` are live locals and `len` is the size of `info`, which bounds
    // what the kernel writes. A stale descriptor only makes the call fail or answer for
    // another socket.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            std::ptr::from_mut(&mut info).cast(),
            &mut len,
        )
    };
    let end = std::mem::offset_of!(libc::tcp_info, tcpi_bytes_acked) + size_of::<u64>();
    (rc == 0 && len as usize >= end).then_some(info.tcpi_bytes_acked)
}

pub(super) struct CountWrites<'a, W> {
    pub(super) inner: &'a mut W,
    pub(super) count: &'a Cell<u64>,
    pub(super) staged: u64,
}

impl<W: AsyncWriteRent> AsyncWriteRent for CountWrites<'_, W> {
    async fn write<T: IoBuf>(&mut self, buf: T) -> BufResult<usize, T> {
        let (result, buf) = self.inner.write(buf).await;
        if let Ok(n) = result {
            self.count.set(self.count.get().wrapping_add(n as u64));
        }
        (result, buf)
    }

    async fn writev<T: IoVecBuf>(&mut self, buf: T) -> BufResult<usize, T> {
        let (result, buf) = self.inner.writev(buf).await;
        if let Ok(n) = result {
            self.count.set(self.count.get().wrapping_add(n as u64));
        }
        (result, buf)
    }

    fn stages_borrowed_slices(&self) -> bool {
        self.inner.stages_borrowed_slices()
    }

    fn stage_borrowed_slices(&mut self, slices: &[io::IoSlice<'_>]) -> io::Result<usize> {
        let n = self.inner.stage_borrowed_slices(slices)?;
        self.staged = self.staged.saturating_add(n as u64);
        Ok(n)
    }

    async fn flush_staged(&mut self) -> io::Result<()> {
        self.inner.flush_staged().await?;
        self.count.set(
            self.count
                .get()
                .wrapping_add(std::mem::take(&mut self.staged)),
        );
        Ok(())
    }

    async fn flush(&mut self) -> io::Result<()> {
        self.inner.flush().await
    }

    async fn shutdown(&mut self) -> io::Result<()> {
        self.inner.shutdown().await
    }
}
