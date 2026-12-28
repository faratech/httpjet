use std::{
    collections::VecDeque,
    net::SocketAddr,
    path::PathBuf,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Endpoint {
    Tcp(SocketAddr),
    TcpHost(String),
    Unix(PathBuf),
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PoolError {
    #[error("FastCGI connection acquisition timed out")]
    Timeout,
    #[error("FastCGI connection failed")]
    Connect,
}

enum Stream {
    Tcp(tokio::net::TcpStream),
    Unix(tokio::net::UnixStream),
}

impl Stream {
    /// #629: an idle pooled socket whose peer already closed reads EOF (or
    /// errors / has unexpected bytes); a live one reports WouldBlock.
    /// Probes the kernel socket directly with `MSG_PEEK | MSG_DONTWAIT` so we
    /// never skip the syscall when Tokio's cached `READABLE` readiness bit is clear.
    fn is_healthy(&self) -> bool {
        use std::os::unix::io::AsRawFd;
        let fd = match self {
            Self::Tcp(s) => s.as_raw_fd(),
            Self::Unix(s) => s.as_raw_fd(),
        };
        let mut probe = [0u8; 1];
        // SAFETY: `fd` is owned by `self` for the duration of this call and `probe` is a 1-byte buffer.
        let n = unsafe {
            libc::recv(
                fd,
                probe.as_mut_ptr().cast::<libc::c_void>(),
                1,
                libc::MSG_PEEK | libc::MSG_DONTWAIT,
            )
        };
        n < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::WouldBlock
    }
}

/// #627: releases the reserved `open` slot if the connect future is dropped
/// (acquire timeout / caller cancellation) before a PooledConnection exists.
struct SlotGuard {
    inner: Arc<Inner>,
    armed: bool,
}
impl Drop for SlotGuard {
    fn drop(&mut self) {
        if self.armed {
            self.inner.release_open();
        }
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_read(cx, buf),
            Self::Unix(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, std::io::Error>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_write(cx, buf),
            Self::Unix(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), std::io::Error>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_flush(cx),
            Self::Unix(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::Unix(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

struct Idle {
    stream: Stream,
    since: Instant,
}

struct State {
    open: usize,
    idle: VecDeque<Idle>,
}

struct Inner {
    endpoint: Endpoint,
    max_open: usize,
    acquire_timeout: Duration,
    idle_timeout: Duration,
    state: Mutex<State>,
    changed: tokio::sync::Notify,
    #[cfg(test)]
    yield_before_wait: std::sync::atomic::AtomicBool,
}

#[derive(Clone)]
pub struct FastCgiPool(Arc<Inner>);

impl FastCgiPool {
    pub fn new(
        endpoint: Endpoint,
        max_open: usize,
        acquire_timeout: Duration,
        idle_timeout: Duration,
    ) -> Result<Self, PoolError> {
        if max_open == 0 {
            return Err(PoolError::Connect);
        }
        Ok(Self(Arc::new(Inner {
            endpoint,
            max_open,
            acquire_timeout,
            idle_timeout,
            state: Mutex::new(State {
                open: 0,
                idle: VecDeque::new(),
            }),
            changed: tokio::sync::Notify::new(),
            #[cfg(test)]
            yield_before_wait: std::sync::atomic::AtomicBool::new(false),
        })))
    }

    pub async fn acquire(&self) -> Result<PooledConnection, PoolError> {
        tokio::time::timeout(self.0.acquire_timeout, self.acquire_inner(true))
            .await
            .map_err(|_| PoolError::Timeout)?
    }

    /// A newly dialed connection, never an idle one: the replay of a request that a
    /// reused connection dropped unanswered must not land on another stale socket.
    pub(crate) async fn acquire_fresh(&self) -> Result<PooledConnection, PoolError> {
        tokio::time::timeout(self.0.acquire_timeout, self.acquire_inner(false))
            .await
            .map_err(|_| PoolError::Timeout)?
    }

    async fn acquire_inner(&self, reuse_idle: bool) -> Result<PooledConnection, PoolError> {
        loop {
            let notified = self.0.changed.notified();
            tokio::pin!(notified);
            // Register before the state check. A `Notified` that has not been polled is
            // not a waiter yet, and `notify_one` keeps a single permit: two releases
            // landing between two callers' checks and their first polls woke only one.
            notified.as_mut().enable();
            let reserve = {
                let mut state = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
                let now = Instant::now();
                while state
                    .idle
                    .front()
                    .is_some_and(|idle| now.duration_since(idle.since) >= self.0.idle_timeout)
                {
                    state.idle.pop_front();
                    state.open -= 1;
                }
                let candidate = if reuse_idle {
                    state.idle.pop_back()
                } else {
                    None
                };
                if let Some(idle) = candidate {
                    drop(state);
                    if idle.stream.is_healthy() {
                        return Ok(PooledConnection {
                            inner: self.0.clone(),
                            stream: Some(idle.stream),
                            reusable: false,
                            reused: true,
                        });
                    }
                    // #629: peer closed while idle — drop lock-free, decrement open, retry loop.
                    drop(idle);
                    let mut state = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
                    state.open -= 1;
                    continue;
                }
                // A fresh dial at the cap gives up the oldest idle connection for its slot.
                if !reuse_idle && state.open >= self.0.max_open && state.idle.pop_front().is_some()
                {
                    state.open -= 1;
                }
                if state.open < self.0.max_open {
                    state.open += 1;
                    true
                } else {
                    false
                }
            };
            if reserve {
                let mut guard = SlotGuard {
                    inner: self.0.clone(),
                    armed: true,
                };
                let stream = match &self.0.endpoint {
                    Endpoint::Tcp(address) => {
                        tokio::net::TcpStream::connect(address).await.map(|s| {
                            let _ = s.set_nodelay(true);
                            Stream::Tcp(s)
                        })
                    }
                    Endpoint::TcpHost(address) => {
                        tokio::net::TcpStream::connect(address).await.map(|s| {
                            let _ = s.set_nodelay(true);
                            Stream::Tcp(s)
                        })
                    }
                    Endpoint::Unix(path) => tokio::net::UnixStream::connect(path)
                        .await
                        .map(Stream::Unix),
                };
                return match stream {
                    Ok(stream) => {
                        guard.armed = false;
                        Ok(PooledConnection {
                            inner: self.0.clone(),
                            stream: Some(stream),
                            reusable: false,
                            reused: false,
                        })
                    }
                    Err(_) => Err(PoolError::Connect),
                };
            }
            #[cfg(test)]
            if self
                .0
                .yield_before_wait
                .load(std::sync::atomic::Ordering::Relaxed)
            {
                tokio::task::yield_now().await;
            }
            notified.await;
        }
    }

    #[cfg(test)]
    fn counts(&self) -> (usize, usize) {
        let state = self.0.state.lock().unwrap();
        (state.open, state.idle.len())
    }
}

impl Inner {
    fn release_open(&self) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.open -= 1;
        drop(state);
        self.changed.notify_one();
    }
}

pub struct PooledConnection {
    inner: Arc<Inner>,
    stream: Option<Stream>,
    reusable: bool,
    /// Taken from the idle list rather than dialed for this request.
    reused: bool,
}

impl PooledConnection {
    /// Mark this connection reusable only after a matching clean END_REQUEST.
    pub(crate) fn mark_reusable(&mut self) {
        self.reusable = true;
    }

    pub(crate) fn was_reused(&self) -> bool {
        self.reused
    }
}

impl AsyncRead for PooledConnection {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let Some(stream) = self.stream.as_mut() else {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "connection stream missing",
            )));
        };
        Pin::new(stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for PooledConnection {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, std::io::Error>> {
        let Some(stream) = self.stream.as_mut() else {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "connection stream missing",
            )));
        };
        Pin::new(stream).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        let Some(stream) = self.stream.as_mut() else {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "connection stream missing",
            )));
        };
        Pin::new(stream).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        let Some(stream) = self.stream.as_mut() else {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "connection stream missing",
            )));
        };
        Pin::new(stream).poll_shutdown(cx)
    }
}

impl Drop for PooledConnection {
    fn drop(&mut self) {
        let Some(stream) = self.stream.take() else {
            return;
        };
        if self.reusable {
            let mut state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            state.idle.push_back(Idle {
                stream,
                since: Instant::now(),
            });
            drop(state);
            self.inner.changed.notify_one();
        } else {
            drop(stream);
            self.inner.release_open();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn total_open_cap_includes_idle_and_clean_connections_reuse() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = accepted.clone();
        let server = tokio::spawn(async move {
            // Hold accepted streams open: dropping each at loop end would make
            // the pooled socket dead on reuse (#629 probe would redial).
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                held.push(stream);
            }
        });
        let pool = FastCgiPool::new(
            Endpoint::Tcp(address),
            1,
            Duration::from_millis(30),
            Duration::from_secs(30),
        )
        .unwrap();
        let first = pool.acquire().await.unwrap();
        assert!(matches!(pool.acquire().await, Err(PoolError::Timeout)));
        let mut first = first;
        first.mark_reusable();
        drop(first);
        assert_eq!(pool.counts(), (1, 1));
        let second = pool.acquire().await.unwrap();
        assert_eq!(pool.counts(), (1, 0));
        drop(second);
        assert_eq!(pool.counts(), (0, 0));
        tokio::task::yield_now().await;
        assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 1);
        server.abort();
    }

    #[tokio::test]
    async fn two_releases_wake_two_callers_that_have_not_started_waiting() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        });
        let pool = FastCgiPool::new(
            Endpoint::Tcp(address),
            2,
            Duration::from_millis(300),
            Duration::from_secs(30),
        )
        .unwrap();
        let first = pool.acquire().await.unwrap();
        let second = pool.acquire().await.unwrap();
        // Both callers find the pool full, then give way before they wait.
        pool.0
            .yield_before_wait
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let callers = [
            tokio::spawn({
                let pool = pool.clone();
                async move { pool.acquire().await }
            }),
            tokio::spawn({
                let pool = pool.clone();
                async move { pool.acquire().await }
            }),
        ];
        tokio::task::yield_now().await;
        drop(first);
        drop(second);
        // Each caller keeps its connection, so neither frees a slot for the other.
        let mut held = Vec::new();
        for caller in callers {
            held.push(
                caller
                    .await
                    .unwrap()
                    .expect("each freed slot must reach a waiting caller"),
            );
        }
        server.abort();
    }

    #[tokio::test]
    async fn slot_guard_releases_reservation_on_drop() {
        // #627: a cancelled mid-connect acquire drops the guard, freeing open.
        let pool = FastCgiPool::new(
            Endpoint::Tcp("127.0.0.1:1".parse().unwrap()),
            1,
            Duration::from_secs(1),
            Duration::from_secs(30),
        )
        .unwrap();
        pool.0.state.lock().unwrap().open = 1;
        let guard = SlotGuard {
            inner: pool.0.clone(),
            armed: true,
        };
        drop(guard);
        assert_eq!(pool.counts(), (0, 0));
    }

    #[tokio::test]
    async fn dead_idle_connection_is_discarded_for_fresh_dial() {
        // #629: server closes the first conn while it sits idle; the next
        // acquire must not hand out the dead socket.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (first, _) = listener.accept().await.unwrap();
            drop(first);
            let (_second, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
        });
        let pool = FastCgiPool::new(
            Endpoint::Tcp(address),
            1,
            Duration::from_secs(2),
            Duration::from_secs(30),
        )
        .unwrap();
        let mut first = pool.acquire().await.unwrap();
        first.mark_reusable();
        drop(first);
        // Let the server-side close reach the pooled socket.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let second = pool.acquire().await.unwrap();
        assert_eq!(pool.counts(), (1, 0));
        drop(second);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn poisoned_connection_releases_capacity_for_a_fresh_dial() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _first = listener.accept().await.unwrap();
            let _second = listener.accept().await.unwrap();
        });
        let pool = FastCgiPool::new(
            Endpoint::Tcp(address),
            1,
            Duration::from_secs(1),
            Duration::from_secs(30),
        )
        .unwrap();
        drop(pool.acquire().await.unwrap());
        drop(pool.acquire().await.unwrap());
        server.await.unwrap();
        assert_eq!(pool.counts(), (0, 0));
    }
}
