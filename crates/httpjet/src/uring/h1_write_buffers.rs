//! Connection-local H1 scratch, transferred into every submitted write.

use std::io;
use std::sync::{Arc, Weak};

use bytes::Bytes;

// Retain ordinary response heads (including responses with 103 Early Hints +
// Link preload headers, which commonly run 3-8 KiB) without pinning a giant
// backend header block for the remaining keep-alive lifetime.
const RETAIN_HEAD_CAPACITY: usize = 16384;
const POOLED_RESP_BUFS_MAX: usize = 32;

/// Locate the 29-byte IMF-fixdate value inside a serialized HTTP/1.1 response head
/// (`\r\ndate: <29 bytes>\r\n`, case-insensitive header name).
fn find_h1_date_value_offset(head: &[u8]) -> Option<usize> {
    const PREFIX: &[u8] = b"\r\ndate: ";
    let mut i = 0;
    while i + PREFIX.len() + 29 + 2 <= head.len() {
        if head
            .get(i..i + PREFIX.len())
            .is_some_and(|s| s.eq_ignore_ascii_case(PREFIX))
        {
            let val_start = i + PREFIX.len();
            if head.get(val_start + 29..val_start + 31) == Some(b"\r\n") {
                return Some(val_start);
            }
        }
        i += 1;
    }
    None
}

/// Most bytes a pipelined batch holds, and how many such buffers a thread keeps. A batch
/// buffer belongs to the write in progress, so idle connections hold none.
pub(super) const BATCH_CAPACITY: usize = 57_344;
const POOLED_BATCHES_MAX: usize = 4;

thread_local! {
    static POOLED_BATCHES: std::cell::RefCell<Vec<Vec<u8>>> =
        const { std::cell::RefCell::new(Vec::new()) };
    static POOLED_RESP_BUFS: std::cell::RefCell<Vec<ResponseBuffers>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// Drop pooled H1 response buffers (and any `shared_wire` `Bytes` they retain)
/// on the calling worker thread during mimalloc OS-trim collection.
pub(crate) fn clear_pooled_response_buffers() {
    POOLED_BATCHES.with(|cell| cell.borrow_mut().clear());
    POOLED_RESP_BUFS.with(|cell| {
        if let Ok(mut pool) = cell.try_borrow_mut() {
            pool.clear();
        }
    });
}

/// An empty buffer for one batch of pipelined responses. It is not `ResponseBuffers::head`:
/// taking that one drops the cached response the batch is copied from.
pub(super) fn take_batch() -> Vec<u8> {
    POOLED_BATCHES
        .with(|cell| cell.borrow_mut().pop())
        .unwrap_or_default()
}

pub(super) fn recycle_batch(mut batch: Vec<u8>) {
    if batch.capacity() == 0 || batch.capacity() > 2 * BATCH_CAPACITY {
        return;
    }
    batch.clear();
    POOLED_BATCHES.with(|cell| {
        let mut pool = cell.borrow_mut();
        if pool.len() < POOLED_BATCHES_MAX {
            pool.push(batch);
        }
    });
}

#[derive(Default)]
pub(super) struct ResponseBuffers {
    head: Vec<u8>,
    // Valid only for a rendered HTTP/1.1 keep-alive 200 GET header ending in `\r\n\r\n`.
    shared_head: Option<(Weak<http::HeaderMap>, usize)>,
    // Complete pre-assembled `[head][body]` wire buffer for repeated small responses
    // whose shared `HeaderMap` and `Bytes` body backing both match. The body is held,
    // not just its address: a freed body's allocation can come back for a different
    // response of the same length under the same shared headers.
    wire: Vec<u8>,
    shared_wire: Option<(Weak<http::HeaderMap>, Bytes)>,
    date_offset: Option<usize>,
    /// True once `head`/`wire`'s 29-byte `Date:` value was patched in place via
    /// `date_override` (so a subsequent caller with `date_override == None`
    /// restores `headers[DATE]` instead of serving a desynced timestamp).
    date_patched: bool,
    iovecs: Option<Box<[libc::iovec; 2]>>,
    pub(super) send_slot: super::write_watch::Slot,
}

impl ResponseBuffers {
    /// Take a warm `ResponseBuffers` from this monoio core's thread-local freelist
    /// (zero allocations on short-lived/cold-TLS connections).
    pub(super) fn take_pooled() -> Self {
        POOLED_RESP_BUFS
            .with(|cell| cell.borrow_mut().pop())
            .unwrap_or_default()
    }

    /// Return `self` to this monoio core's thread-local freelist, retaining warm
    /// `head`/`wire`/`iovecs` backing and small pre-formatted `shared_head`/`shared_wire`
    /// templates so the next connection can hit on Request #1 without re-serializing.
    pub(super) fn return_to_pool(mut self) {
        self.send_slot.disarm();
        self.send_slot.tcp_fd = None;
        if self.head.capacity() > RETAIN_HEAD_CAPACITY {
            self.head = Vec::new();
            self.shared_head = None;
        } else if self.shared_head.is_none() {
            self.head.clear();
        }
        if self.wire.capacity() > RETAIN_HEAD_CAPACITY {
            self.wire = Vec::new();
            self.shared_wire = None;
        } else if self.shared_wire.is_none() {
            self.wire.clear();
        }
        if self.shared_head.is_none() && self.shared_wire.is_none() {
            self.date_offset = None;
            self.date_patched = false;
        }
        POOLED_RESP_BUFS.with(|cell| {
            let mut pool = cell.borrow_mut();
            if pool.len() < POOLED_RESP_BUFS_MAX {
                pool.push(self);
            }
        });
    }

    // Non-replayable responses may use an idle allocation but must leave a
    // shared response and its date patch intact on alternating requests.
    fn spare_head(&mut self) -> Option<&mut Vec<u8>> {
        if self.shared_head.is_none() {
            Some(&mut self.head)
        } else if self.shared_wire.is_none() {
            Some(&mut self.wire)
        } else {
            None
        }
    }

    pub(super) fn take_stream_head(&mut self) -> Vec<u8> {
        let mut head = self.spare_head().map(std::mem::take).unwrap_or_default();
        head.clear();
        head
    }

    // Only called with the owned allocation returned by a completed write.
    pub(super) fn recycle_stream_head(&mut self, mut head: Vec<u8>) {
        if head.capacity() <= RETAIN_HEAD_CAPACITY
            && let Some(slot) = self.spare_head()
        {
            head.clear();
            *slot = head;
        }
    }

    pub(super) fn take_head(&mut self) -> Vec<u8> {
        self.shared_head = None;
        self.shared_wire = None;
        self.date_offset = None;
        self.date_patched = false;
        let mut head = std::mem::take(&mut self.head);
        head.clear();
        head
    }

    /// Return a complete pre-assembled `[head][body]` wire buffer when both the
    /// shared `HeaderMap` pointer and the `Bytes` body backing `(ptr, len)` match.
    /// When `date_override` is `Some` (1-second `Date` tick on a warm H1 hint),
    /// patches the 29-byte IMF-fixdate value in place without re-serializing.
    pub(super) fn take_shared_wire_with_date(
        &mut self,
        headers: &Arc<http::HeaderMap>,
        body: &Bytes,
        date_override: Option<&[u8]>,
    ) -> Option<Vec<u8>> {
        let (owner, held) = self.shared_wire.as_ref()?;
        if held.len() == body.len()
            && held.as_ptr() == body.as_ptr()
            && owner.as_ptr() == Arc::as_ptr(headers)
            && !self.wire.is_empty()
        {
            if let Some(new_date) = date_override {
                let off = self.date_offset?;
                if new_date.len() != 29 {
                    return None;
                }
                let slot = self.wire.get_mut(off..off.saturating_add(29))?;
                if slot != new_date {
                    slot.copy_from_slice(new_date);
                    self.date_patched = true;
                }
            } else if self.date_patched {
                let off = self.date_offset?;
                let orig = headers.get(http::header::DATE)?.as_bytes();
                if orig.len() != 29 {
                    return None;
                }
                let slot = self.wire.get_mut(off..off.saturating_add(29))?;
                if slot != orig {
                    slot.copy_from_slice(orig);
                }
                self.date_patched = false;
            }
            Some(std::mem::take(&mut self.wire))
        } else {
            None
        }
    }

    pub(super) fn take_shared_wire(
        &mut self,
        headers: &Arc<http::HeaderMap>,
        body: &Bytes,
    ) -> Option<Vec<u8>> {
        self.take_shared_wire_with_date(headers, body, None)
    }

    /// Borrow the pre-assembled `[head][body]` slice in place without moving `Vec<u8>`
    /// out of `ResponseBuffers` (used when `stream.stages_borrowed_slices()` encrypts
    /// synchronously into TLS records before `.await`).
    pub(super) fn borrow_shared_wire_with_date(
        &mut self,
        headers: &Arc<http::HeaderMap>,
        body: &Bytes,
        date_override: Option<&[u8]>,
    ) -> Option<&[u8]> {
        let (owner, held) = self.shared_wire.as_ref()?;
        if held.len() == body.len()
            && held.as_ptr() == body.as_ptr()
            && owner.as_ptr() == Arc::as_ptr(headers)
            && !self.wire.is_empty()
        {
            if let Some(new_date) = date_override {
                let off = self.date_offset?;
                if new_date.len() != 29 {
                    return None;
                }
                let slot = self.wire.get_mut(off..off.saturating_add(29))?;
                if slot != new_date {
                    slot.copy_from_slice(new_date);
                    self.date_patched = true;
                }
            } else if self.date_patched {
                let off = self.date_offset?;
                let orig = headers.get(http::header::DATE)?.as_bytes();
                if orig.len() != 29 {
                    return None;
                }
                let slot = self.wire.get_mut(off..off.saturating_add(29))?;
                if slot != orig {
                    slot.copy_from_slice(orig);
                }
                self.date_patched = false;
            }
            Some(&self.wire)
        } else {
            None
        }
    }

    /// Borrow the serialized HTTP/1.1 200 header slice in place without moving `Vec<u8>`
    /// out of `ResponseBuffers`.
    pub(super) fn borrow_shared_head_with_date(
        &mut self,
        headers: &Arc<http::HeaderMap>,
        body_len: usize,
        date_override: Option<&[u8]>,
    ) -> Option<&[u8]> {
        let (owner, previous_len) = self.shared_head.as_ref()?;
        if *previous_len == body_len
            && owner.as_ptr() == Arc::as_ptr(headers)
            && !self.head.is_empty()
        {
            if let Some(new_date) = date_override {
                let off = self.date_offset?;
                if new_date.len() != 29 {
                    return None;
                }
                let slot = self.head.get_mut(off..off.saturating_add(29))?;
                if slot != new_date {
                    slot.copy_from_slice(new_date);
                    self.date_patched = true;
                }
            } else if self.date_patched {
                let off = self.date_offset?;
                let orig = headers.get(http::header::DATE)?.as_bytes();
                if orig.len() != 29 {
                    return None;
                }
                let slot = self.head.get_mut(off..off.saturating_add(29))?;
                if slot != orig {
                    slot.copy_from_slice(orig);
                }
                self.date_patched = false;
            }
            Some(&self.head)
        } else {
            None
        }
    }

    pub(super) fn take_shared_head_with_date(
        &mut self,
        headers: &Arc<http::HeaderMap>,
        body_len: usize,
        date_override: Option<&[u8]>,
    ) -> Option<Vec<u8>> {
        self.shared_wire = None;
        let (owner, previous_len) = self.shared_head.as_ref()?;
        if *previous_len == body_len
            && owner.as_ptr() == Arc::as_ptr(headers)
            && !self.head.is_empty()
        {
            if let Some(new_date) = date_override {
                let off = self.date_offset?;
                if new_date.len() != 29 {
                    return None;
                }
                let slot = self.head.get_mut(off..off.saturating_add(29))?;
                if slot != new_date {
                    slot.copy_from_slice(new_date);
                    self.date_patched = true;
                }
            } else if self.date_patched {
                let off = self.date_offset?;
                let orig = headers.get(http::header::DATE)?.as_bytes();
                if orig.len() != 29 {
                    return None;
                }
                let slot = self.head.get_mut(off..off.saturating_add(29))?;
                if slot != orig {
                    slot.copy_from_slice(orig);
                }
                self.date_patched = false;
            }
            Some(std::mem::take(&mut self.head))
        } else {
            None
        }
    }

    pub(super) fn take_shared_head(
        &mut self,
        headers: &Arc<http::HeaderMap>,
        body_len: usize,
    ) -> Option<Vec<u8>> {
        self.take_shared_head_with_date(headers, body_len, None)
    }

    pub(super) fn invalidate_after_wire_error(&mut self) {
        self.shared_head = None;
        self.shared_wire = None;
        self.head = Vec::new();
        self.wire = Vec::new();
    }

    /// Fast-path recycle after a `take_shared_wire` hit: `shared_head` and
    /// `shared_wire` already hold the matching `Weak`s, avoiding 4 atomic ops.
    pub(super) fn recycle_shared_wire_fast(&mut self, wire: Vec<u8>) {
        self.wire = wire;
    }

    pub(super) fn recycle_shared_wire(
        &mut self,
        wire: Vec<u8>,
        head_len: usize,
        headers: &Arc<http::HeaderMap>,
        body: &Bytes,
    ) {
        if wire.capacity() > RETAIN_HEAD_CAPACITY {
            self.shared_head = None;
            self.shared_wire = None;
            return;
        }
        if self.head.is_empty()
            && let Some(h) = wire.get(..head_len)
        {
            self.head.extend_from_slice(h);
        }
        self.date_offset = wire.get(..head_len).and_then(find_h1_date_value_offset);
        self.shared_head = Some((Arc::downgrade(headers), body.len()));
        self.shared_wire = Some((Arc::downgrade(headers), body.clone()));
        self.wire = wire;
    }

    pub(super) fn recycle_shared_head(
        &mut self,
        mut wire: Vec<u8>,
        head_len: usize,
        headers: &Arc<http::HeaderMap>,
        body_len: usize,
    ) {
        if wire.capacity() > RETAIN_HEAD_CAPACITY {
            self.shared_head = None;
            self.shared_wire = None;
            self.date_offset = None;
            return;
        }
        // The next response always appends its own body. The Weak protects the
        // header map's identity across eviction and copy-on-write Date updates.
        wire.truncate(head_len);
        self.date_offset = find_h1_date_value_offset(&wire);
        self.shared_head = Some((Arc::downgrade(headers), body_len));
        self.shared_wire = None;
        self.head = wire;
    }

    pub(super) fn recycle_head(&mut self, mut head: Vec<u8>) {
        self.shared_head = None;
        self.shared_wire = None;
        if head.capacity() <= RETAIN_HEAD_CAPACITY {
            head.clear();
            self.head = head;
        }
    }

    pub(super) fn full(&mut self, head: Vec<u8>, body: Bytes) -> io::Result<FullResponse> {
        let remaining = head.len().checked_add(body.len()).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "H1 vectored payload too large")
        })?;
        let mut iovecs = self.iovecs.take().unwrap_or_else(|| {
            Box::new(
                [libc::iovec {
                    iov_base: std::ptr::null_mut(),
                    iov_len: 0,
                }; 2],
            )
        });
        *iovecs = [
            libc::iovec {
                iov_base: head.as_ptr().cast_mut().cast(),
                iov_len: head.len(),
            },
            libc::iovec {
                iov_base: body.as_ptr().cast_mut().cast(),
                iov_len: body.len(),
            },
        ];
        Ok(FullResponse {
            head,
            body,
            iovecs,
            first: 0,
            remaining,
        })
    }

    /// Only a successfully completed write returns this value to the connection.
    pub(super) fn recycle_full(&mut self, mut returned: FullResponse) {
        debug_assert_eq!(returned.remaining, 0);
        returned.iovecs.fill(libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 0,
        });
        self.iovecs = Some(returned.iovecs);
        self.recycle_head(returned.head);
        // The body is intentionally released instead of entering scratch storage.
        drop(returned.body);
    }

    /// Fast-path recycle after a `take_shared_head` hit: `shared_head` already
    /// holds the matching `Weak`, avoiding `Arc::downgrade` + `Weak::drop` atomics.
    pub(super) fn recycle_full_shared_head_fast(&mut self, mut returned: FullResponse) {
        debug_assert_eq!(returned.remaining, 0);
        returned.iovecs.fill(libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 0,
        });
        self.iovecs = Some(returned.iovecs);
        self.head = returned.head;
        drop(returned.body);
    }

    /// Recycle a completed vectored `FullResponse` while keeping its serialized
    /// response head cached in `shared_head` for repeated >4 KiB keep-alive hits.
    pub(super) fn recycle_full_shared_head(
        &mut self,
        mut returned: FullResponse,
        headers: &Arc<http::HeaderMap>,
        body_len: usize,
    ) {
        debug_assert_eq!(returned.remaining, 0);
        returned.iovecs.fill(libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 0,
        });
        self.iovecs = Some(returned.iovecs);
        let head = returned.head;
        let head_len = head.len();
        self.recycle_shared_head(head, head_len, headers, body_len);
        drop(returned.body);
    }
}

/// Owns the head, body, and heap-stable iovec array until io_uring gives them back.
/// Cancellation never returns these allocations to `ResponseBuffers`.
pub(super) struct FullResponse {
    head: Vec<u8>,
    body: Bytes,
    iovecs: Box<[libc::iovec; 2]>,
    first: usize,
    remaining: usize,
}

impl FullResponse {
    pub(super) fn remaining(&self) -> usize {
        self.remaining
    }

    pub(super) fn consume(&mut self, mut written: usize) -> io::Result<()> {
        if written > self.remaining {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "H1 vectored write exceeded queued bytes",
            ));
        }
        self.remaining -= written;
        while written > 0 {
            let iovec = self
                .iovecs
                .get_mut(self.first)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing H1 iovec"))?;
            let consumed = written.min(iovec.iov_len);
            // SAFETY: the descriptor starts within its owned head/body allocation.
            // Advancing by at most iov_len stays within or one past that allocation.
            iovec.iov_base = unsafe { (iovec.iov_base as *mut u8).add(consumed) }.cast();
            iovec.iov_len -= consumed;
            written -= consumed;
            if iovec.iov_len == 0 {
                self.first += 1;
            }
        }
        Ok(())
    }
}

// SAFETY: both descriptors are in a Box, so moving FullResponse cannot move the
// kernel-visible metadata. The head Vec and body Bytes own stable allocations.
// No descriptor, head, or body is mutated while a submitted write owns this
// value. consume/recycle_full run only after the write returns it. Dropping a
// submitted future lets Monoio retain this entire value until CQ completion.
unsafe impl monoio::buf::IoVecBuf for FullResponse {
    fn read_iovec_ptr(&self) -> *const libc::iovec {
        // SAFETY: first advances at most to two, where this is one-past the array.
        unsafe { self.iovecs.as_ptr().add(self.first) }
    }

    fn read_iovec_len(&self) -> usize {
        self.iovecs.len() - self.first
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use monoio::buf::{IoBuf, IoVecBuf};
    use monoio::io::AsyncWriteRent;
    use std::os::fd::AsRawFd;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    fn bytes(buffer: &impl IoVecBuf) -> Vec<u8> {
        let mut out = Vec::new();
        for i in 0..buffer.read_iovec_len() {
            // SAFETY: the live IoVecBuf owns this metadata and initialized data.
            unsafe {
                let part = &*buffer.read_iovec_ptr().add(i);
                out.extend_from_slice(std::slice::from_raw_parts(
                    part.iov_base.cast::<u8>(),
                    part.iov_len,
                ));
            }
        }
        out
    }

    #[test]
    fn partial_completion_keeps_exact_suffix_and_stable_metadata() {
        let mut cache = ResponseBuffers::default();
        let mut owned = cache
            .full(b"head".to_vec(), Bytes::from_static(b"body"))
            .unwrap();
        let metadata = owned.read_iovec_ptr();
        owned.consume(3).unwrap();
        assert_eq!(bytes(&owned), b"dbody");
        let mut moved = Box::new(owned);
        assert_eq!(moved.read_iovec_ptr(), metadata);
        moved.consume(3).unwrap();
        assert_eq!(bytes(&*moved), b"dy");
        moved.consume(2).unwrap();
        assert_eq!(moved.remaining(), 0);
        assert!(moved.consume(1).is_err());
        assert_eq!(moved.remaining(), 0);
    }

    #[test]
    fn oversized_heads_are_not_retained() {
        let mut cache = ResponseBuffers::default();
        let mut head = Vec::with_capacity(RETAIN_HEAD_CAPACITY + 1);
        head.extend_from_slice(b"head");
        let mut owned = cache.full(head, Bytes::from_static(b"body")).unwrap();
        owned.consume(owned.remaining()).unwrap();
        cache.recycle_full(owned);
        assert_eq!(cache.head.capacity(), 0);
        assert!(cache.iovecs.is_some());
    }

    #[derive(Default)]
    struct PartialWriter {
        wire: Vec<u8>,
        interrupt: bool,
        fail: bool,
    }

    impl AsyncWriteRent for PartialWriter {
        async fn write<T: IoBuf>(&mut self, buf: T) -> monoio::BufResult<usize, T> {
            if self.fail {
                return (Err(io::ErrorKind::BrokenPipe.into()), buf);
            }
            let n = buf.bytes_init().min(5);
            // SAFETY: the owned IoBuf guarantees n initialized bytes.
            self.wire
                .extend_from_slice(unsafe { std::slice::from_raw_parts(buf.read_ptr(), n) });
            (Ok(n), buf)
        }

        async fn writev<T: IoVecBuf>(&mut self, buf: T) -> monoio::BufResult<usize, T> {
            if self.fail {
                return (Err(io::ErrorKind::BrokenPipe.into()), buf);
            }
            if std::mem::take(&mut self.interrupt) {
                return (Err(io::ErrorKind::Interrupted.into()), buf);
            }
            let all = bytes(&buf);
            let n = all.len().min(5);
            self.wire.extend_from_slice(&all[..n]);
            (Ok(n), buf)
        }

        async fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
        async fn shutdown(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn response(
        body: &'static [u8],
        status: http::StatusCode,
        value: &'static str,
        events: Arc<Mutex<Vec<hj_core::ResponseEnd>>>,
    ) -> super::super::bridge::BridgeResp {
        let mut headers = http::HeaderMap::new();
        headers.insert("x-test", http::HeaderValue::from_static(value));
        super::super::bridge::BridgeResp {
            suppress_h2_hints: false,
            completion: Some(hj_core::ResponseCompletion::new(move |end| {
                events.lock().unwrap().push(end)
            })),
            status,
            headers,
            shared_headers: None,
            body: super::super::bridge::BridgeBody::Full(Bytes::from_static(body)),
            bw_rate: None,
        }
    }

    #[test]
    fn partial_and_interrupted_writes_reuse_head_and_metadata() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let mut runtime = super::super::build_core_runtime().unwrap();
        runtime.block_on(async {
            let mut cache = ResponseBuffers::default();
            let mut writer = PartialWriter { interrupt: true, ..Default::default() };
            let mut throttle = None;
            let shutdown = tokio_util::sync::CancellationToken::new();
            // Small bodies coalesce into `head` without allocating `iovecs`.
            let small = super::super::write_h1_response_reusing(
                &mut writer, response(b"body", http::StatusCode::OK, "one", events.clone()),
                false, true, false, &mut throttle, None, None, &shutdown, &mut cache,
            ).await;
            assert!(!small.failed && !small.close);
            assert_eq!(writer.wire, b"HTTP/1.1 200 OK\r\nx-test: one\r\ncontent-length: 4\r\nconnection: keep-alive\r\n\r\nbody");
            assert!(cache.iovecs.is_none(), "small body coalesces into head");
            let head = cache.head.as_ptr();

            // Larger bodies (> 15 KiB combined) use vectored `iovecs` and reuse both allocations.
            static BODY1: [u8; 16384] = [b'a'; 16384];
            static BODY2: [u8; 16388] = [b'b'; 16388];
            writer.wire.clear();
            let first = super::super::write_h1_response_reusing(
                &mut writer, response(&BODY1, http::StatusCode::OK, "one", events.clone()),
                false, true, false, &mut throttle, None, None, &shutdown, &mut cache,
            ).await;
            assert!(!first.failed && !first.close);
            assert!(writer.wire.starts_with(b"HTTP/1.1 200 OK\r\nx-test: one\r\ncontent-length: 16384\r\nconnection: keep-alive\r\n\r\n"));
            assert!(writer.wire.ends_with(&BODY1));
            assert_eq!(cache.head.as_ptr(), head);
            let metadata = cache.iovecs.as_ref().unwrap().as_ptr();
            writer.wire.clear();
            let second = super::super::write_h1_response_reusing(
                &mut writer, response(&BODY2, http::StatusCode::NOT_FOUND, "two", events.clone()),
                false, true, false, &mut throttle, None, None, &shutdown, &mut cache,
            ).await;
            assert!(!second.failed && !second.close);
            assert!(writer.wire.starts_with(b"HTTP/1.1 404 Not Found\r\nx-test: two\r\ncontent-length: 16388\r\nconnection: keep-alive\r\n\r\n"));
            assert!(writer.wire.ends_with(&BODY2));
            assert_eq!(cache.head.as_ptr(), head);
            assert_eq!(cache.iovecs.as_ref().unwrap().as_ptr(), metadata);
        });
        assert_eq!(*events.lock().unwrap(), [hj_core::ResponseEnd::Complete; 3]);
    }

    #[test]
    fn repeated_shared_headers_reuse_only_framing_and_send_the_current_body() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let mut runtime = super::super::build_core_runtime().unwrap();
        runtime.block_on(async {
            let mut cache = ResponseBuffers::default();
            let mut headers = Arc::new(http::HeaderMap::new());
            Arc::make_mut(&mut headers).insert("x-test", http::HeaderValue::from_static("first"));
            Arc::make_mut(&mut headers).insert(
                http::header::LINK,
                http::HeaderValue::from_static("</style.css>; rel=preload"),
            );
            static LARGE: [u8; 4097] = [b'x'; 4097];
            for (index, (body, status, head_only, keep, http10)) in [
                (&b"one"[..], 200, false, true, false),
                (&b"two"[..], 200, false, true, false),
                (&b"different length"[..], 200, false, true, false),
                (&b"different length"[..], 200, false, true, false),
                (&b"head"[..], 200, true, true, false),
                (&b"old"[..], 200, false, true, true),
                (&b"err"[..], 404, false, true, false),
                (&LARGE[..], 200, false, true, false),
                (&b"end"[..], 200, false, false, false),
            ]
            .into_iter()
            .enumerate()
            {
                if index == 3 {
                    Arc::make_mut(&mut headers)
                        .insert("x-test", http::HeaderValue::from_static("second"));
                }
                let status = http::StatusCode::from_u16(status).unwrap();
                let mut shared = response(body, status, "ignored", events.clone());
                shared.shared_headers = Some(headers.clone());
                let mut ordinary = response(body, status, "ignored", events.clone());
                ordinary.headers = (*headers).clone();
                let shutdown = tokio_util::sync::CancellationToken::new();
                let mut got = PartialWriter::default();
                let mut want = PartialWriter::default();
                let result = super::super::write_h1_response_reusing(
                    &mut got, shared, head_only, keep, http10, &mut None, None, None, &shutdown,
                    &mut cache,
                )
                .await;
                let reference = super::super::write_h1_response_reusing(
                    &mut want,
                    ordinary,
                    head_only,
                    keep,
                    http10,
                    &mut None,
                    None,
                    None,
                    &shutdown,
                    &mut ResponseBuffers::default(),
                )
                .await;
                assert!(!result.failed && !reference.failed);
                assert_eq!(got.wire, want.wire);
                if index <= 3 || index == 7 {
                    assert!(cache.shared_head.is_some());
                    assert!(cache.head.ends_with(b"\r\n\r\n"));
                } else {
                    assert!(cache.shared_head.is_none());
                }
            }
        });
    }

    #[test]
    fn failed_warmed_shared_head_rebuilds_the_next_response() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let mut runtime = super::super::build_core_runtime().unwrap();
        runtime.block_on(async {
            let mut cache = ResponseBuffers::default();
            let mut headers = http::HeaderMap::new();
            headers.insert("x-test", http::HeaderValue::from_static("shared"));
            let headers = Arc::new(headers);
            let shutdown = tokio_util::sync::CancellationToken::new();
            for (body, fail) in [
                (&b"old"[..], false),
                (&b"bad"[..], true),
                (&b"rebuilt"[..], false),
            ] {
                if fail {
                    assert!(cache.shared_head.is_some());
                    assert!(!cache.head.is_empty());
                }
                let mut resp = response(body, http::StatusCode::OK, "ignored", events.clone());
                resp.shared_headers = Some(headers.clone());
                let mut writer = PartialWriter {
                    fail,
                    ..Default::default()
                };
                let outcome = super::super::write_h1_response_reusing(
                    &mut writer,
                    resp,
                    false,
                    true,
                    false,
                    &mut None,
                    None,
                    None,
                    &shutdown,
                    &mut cache,
                )
                .await;
                if fail {
                    assert!(outcome.failed && outcome.close);
                    assert_eq!(cache.head.capacity(), 0);
                    assert!(cache.take_shared_head(&headers, body.len()).is_none());
                    assert!(writer.wire.is_empty());
                } else {
                    assert!(!outcome.failed && !outcome.close);
                    let mut expected = super::super::serialize_h1_response_head(
                        http::StatusCode::OK,
                        &headers,
                        body.len(),
                        false,
                        true,
                    );
                    expected.extend_from_slice(body);
                    assert_eq!(writer.wire, expected);
                    assert_eq!(cache.shared_head.as_ref().unwrap().1, body.len());
                    assert!(cache.head.ends_with(b"\r\n\r\n"));
                }
            }
        });
        assert_eq!(
            *events.lock().unwrap(),
            [
                hj_core::ResponseEnd::Complete,
                hj_core::ResponseEnd::Error,
                hj_core::ResponseEnd::Complete,
            ]
        );
    }

    #[test]
    fn stream_writes_only_reuse_completed_heads_and_keep_early_hints_separate() {
        let events = Arc::new(Mutex::new(Vec::new()));
        super::super::build_core_runtime().unwrap().block_on(async {
            let mut cache = ResponseBuffers {
                head: Vec::with_capacity(2048),
                ..Default::default()
            };
            let ptr = cache.head.as_ptr();
            for (name, early, fail) in [
                ("first", true, false),
                ("next", false, false),
                ("fail", false, true),
            ] {
                let mut resp = response(b"", http::StatusCode::OK, name, events.clone());
                let (tx, rx) = tokio::sync::mpsc::channel(1);
                tx.try_send(super::super::bridge::StreamItem::Data("test".into()))
                    .unwrap();
                drop(tx);
                resp.body = super::super::bridge::BridgeBody::Stream {
                    rx,
                    len: None,
                    trailers: false,
                };
                if early {
                    resp.headers.insert(
                        http::header::LINK,
                        http::HeaderValue::from_static("</style.css>; rel=preload"),
                    );
                }
                let mut writer = PartialWriter {
                    fail,
                    ..Default::default()
                };
                let outcome = super::super::write_h1_response_reusing(
                    &mut writer,
                    resp,
                    false,
                    true,
                    false,
                    &mut None,
                    None,
                    None,
                    &tokio_util::sync::CancellationToken::new(),
                    &mut cache,
                )
                .await;
                assert_eq!(outcome.failed, fail);
                if fail {
                    assert_eq!(cache.head.capacity(), 0);
                } else {
                    assert_eq!(cache.head.as_ptr(), ptr);
                    assert!(cache.head.is_empty());
                    let wire = std::str::from_utf8(&writer.wire).unwrap();
                    assert_eq!(wire.starts_with("HTTP/1.1 103 Early Hints\r\n"), early);
                    assert_eq!(wire.matches("HTTP/1.1 200 OK\r\n").count(), 1);
                    assert!(wire.contains(&format!("x-test: {name}\r\n")));
                    assert!(wire.ends_with("\r\n\r\n4\r\ntest\r\n0\r\n\r\n"));
                }
            }
        });
        assert_eq!(
            *events.lock().unwrap(),
            [
                hj_core::ResponseEnd::Complete,
                hj_core::ResponseEnd::Complete,
                hj_core::ResponseEnd::Error
            ]
        );
    }

    #[test]
    fn stream_scratch_preserves_shared_wire_and_discards_oversize_storage() {
        let mut cache = ResponseBuffers::default();
        let headers = Arc::new(http::HeaderMap::new());
        let body = Bytes::from_static(b"body");
        cache.recycle_shared_wire(b"headbody".to_vec(), 4, &headers, &body);
        let mut head = cache.take_stream_head();
        head.extend_from_slice(b"other");
        cache.recycle_stream_head(head);
        assert_eq!(
            cache.take_shared_wire(&headers, &body).unwrap(),
            b"headbody"
        );
        cache.invalidate_after_wire_error();
        cache.recycle_shared_head(b"head".to_vec(), 4, &headers, body.len());
        let mut head = cache.take_stream_head();
        head.extend_from_slice(b"another");
        cache.recycle_stream_head(head);
        assert_eq!(
            cache.take_shared_head(&headers, body.len()).unwrap(),
            b"head"
        );
        cache.invalidate_after_wire_error();
        cache.recycle_stream_head(Vec::with_capacity(RETAIN_HEAD_CAPACITY + 1));
        assert_eq!(cache.head.capacity(), 0);
    }

    #[test]
    fn write_error_does_not_recycle_buffers_or_complete_successfully() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let mut runtime = super::super::build_core_runtime().unwrap();
        runtime.block_on(async {
            let mut cache = ResponseBuffers::default();
            let mut writer = PartialWriter {
                fail: true,
                ..Default::default()
            };
            let outcome = super::super::write_h1_response_reusing(
                &mut writer,
                response(b"body", http::StatusCode::OK, "one", events.clone()),
                false,
                true,
                false,
                &mut None,
                None,
                None,
                &tokio_util::sync::CancellationToken::new(),
                &mut cache,
            )
            .await;
            assert!(outcome.failed && outcome.close);
            assert_eq!(cache.head.capacity(), 0);
            assert!(cache.iovecs.is_none());
        });
        assert_eq!(*events.lock().unwrap(), [hj_core::ResponseEnd::Error]);
    }

    struct PendingWriter;
    impl AsyncWriteRent for PendingWriter {
        async fn write<T: IoBuf>(&mut self, buf: T) -> monoio::BufResult<usize, T> {
            let result = std::future::pending::<io::Result<usize>>().await;
            (result, buf)
        }
        async fn writev<T: IoVecBuf>(&mut self, buf: T) -> monoio::BufResult<usize, T> {
            let result = std::future::pending::<io::Result<usize>>().await;
            (result, buf)
        }
        async fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
        async fn shutdown(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn cancelling_response_notifies_once_and_recycles_nothing() {
        use std::future::Future;
        let events = Arc::new(Mutex::new(Vec::new()));
        let mut cache = ResponseBuffers::default();
        let mut writer = PendingWriter;
        let mut throttle = None;
        let shutdown = tokio_util::sync::CancellationToken::new();
        let mut future = Box::pin(super::super::write_h1_response_reusing(
            &mut writer,
            response(b"body", http::StatusCode::OK, "one", events.clone()),
            false,
            true,
            false,
            &mut throttle,
            None,
            None,
            &shutdown,
            &mut cache,
        ));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(future.as_mut().poll(&mut cx).is_pending());
        drop(future);
        assert_eq!(cache.head.capacity(), 0);
        assert!(cache.iovecs.is_none());
        assert_eq!(*events.lock().unwrap(), [hj_core::ResponseEnd::Cancelled]);
    }

    #[test]
    fn timed_out_write_does_not_recycle_buffers() {
        // write_watch is deliberately one-runtime-per-thread; use an owned
        // thread so its sweeper cannot carry over to another test's runtime.
        std::thread::spawn(|| {
            let events = Arc::new(Mutex::new(Vec::new()));
            let mut runtime = super::super::build_core_runtime().unwrap();
            runtime.block_on(async {
                let mut cache = ResponseBuffers::default();
                let outcome = super::super::write_h1_response_reusing(
                    &mut PendingWriter,
                    response(b"body", http::StatusCode::OK, "one", events.clone()),
                    false,
                    true,
                    false,
                    &mut None,
                    None,
                    Some(std::time::Duration::from_millis(1)),
                    &tokio_util::sync::CancellationToken::new(),
                    &mut cache,
                )
                .await;
                assert!(outcome.failed && outcome.close);
                assert_eq!(cache.head.capacity(), 0);
                assert!(cache.iovecs.is_none());
            });
            assert_eq!(*events.lock().unwrap(), [hj_core::ResponseEnd::Error]);
        })
        .join()
        .unwrap();
    }

    struct Payload {
        data: Vec<u8>,
        dropped: Arc<AtomicBool>,
    }
    impl AsRef<[u8]> for Payload {
        fn as_ref(&self) -> &[u8] {
            &self.data
        }
    }
    impl Drop for Payload {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::Release);
        }
    }

    #[test]
    fn cancelled_submitted_write_keeps_all_owned_storage_until_reaped() {
        let dropped = Arc::new(AtomicBool::new(false));
        let observed = dropped.clone();
        let mut runtime = super::super::build_core_runtime().unwrap();
        runtime.block_on(async move {
            let (mut writer, _reader) = monoio::net::UnixStream::pair().unwrap();
            let fill = [0u8; 16 * 1024];
            loop {
                // SAFETY: this live socket and initialized buffer belong to the test.
                let n = unsafe {
                    libc::send(
                        writer.as_raw_fd(),
                        fill.as_ptr().cast(),
                        fill.len(),
                        libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
                    )
                };
                if n < 0 {
                    assert_eq!(io::Error::last_os_error().kind(), io::ErrorKind::WouldBlock);
                    break;
                }
            }
            let mut cache = ResponseBuffers::default();
            let body = Bytes::from_owner(Payload {
                data: vec![7; 4096],
                dropped: dropped.clone(),
            });
            let owned = cache.full(b"head".to_vec(), body).unwrap();
            let write = writer.writev(owned);
            drop(write);
            assert!(!dropped.load(Ordering::Acquire));
            assert!(
                cache.iovecs.is_none(),
                "cancelled I/O must not return metadata to the cache"
            );
            assert_eq!(cache.head.capacity(), 0);
        });
        drop(runtime);
        assert!(observed.load(Ordering::Acquire));
    }

    #[test]
    fn shared_wire_patches_date_in_place() {
        let mut cache = ResponseBuffers::default();
        let headers = Arc::new(http::HeaderMap::new());
        let body = Bytes::from_static(b"hello");
        let head =
            b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\ndate: Sun, 06 Nov 1994 08:49:37 GMT\r\n\r\n";
        let mut wire = head.to_vec();
        wire.extend_from_slice(&body);
        cache.recycle_shared_wire(wire, head.len(), &headers, &body);

        let next_date = b"Sun, 06 Nov 1994 08:49:38 GMT";
        let patched = cache
            .take_shared_wire_with_date(&headers, &body, Some(next_date))
            .expect("shared wire should hit and patch Date in place");
        let expected =
            b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\ndate: Sun, 06 Nov 1994 08:49:38 GMT\r\n\r\nhello";
        assert_eq!(patched.as_slice(), expected);
        cache.recycle_shared_wire_fast(patched);

        // Malformed date length must decline the fast wire rather than corrupting framing.
        assert!(
            cache
                .take_shared_wire_with_date(&headers, &body, Some(b"short"))
                .is_none()
        );
    }

    #[test]
    fn shared_wire_never_replays_a_freed_body_at_a_reused_address() {
        let mut cache = ResponseBuffers::default();
        let headers = Arc::new(http::HeaderMap::new());
        let head = b"HTTP/1.1 200 OK\r\ncontent-length: 3000\r\n\r\n";
        let first = Bytes::from(vec![b'a'; 3000]);
        let mut wire = head.to_vec();
        wire.extend_from_slice(&first);
        cache.recycle_shared_wire(wire, head.len(), &headers, &first);

        // A later response with the same shared headers and an equal-length body.
        // With the first body freed, its allocation can come back for the second.
        let mut reuse = Vec::from(first);
        reuse.fill(b'b');
        let second = Bytes::from(reuse);
        match cache.take_shared_wire(&headers, &second) {
            Some(wire) => assert!(wire[head.len()..] == second[..], "stale body replayed"),
            None => {}
        }
    }

    #[test]
    fn shared_head_patches_date_in_place() {
        let mut cache = ResponseBuffers::default();
        let headers = Arc::new(http::HeaderMap::new());
        let head =
            b"HTTP/1.1 200 OK\r\ncontent-length: 65536\r\ndate: Sun, 06 Nov 1994 08:49:37 GMT\r\n\r\n";
        cache.recycle_shared_head(head.to_vec(), head.len(), &headers, 65536);

        let next_date = b"Sun, 06 Nov 1994 08:49:38 GMT";
        let patched = cache
            .take_shared_head_with_date(&headers, 65536, Some(next_date))
            .expect("shared head should hit and patch Date in place for >15 KiB responses");
        let expected =
            b"HTTP/1.1 200 OK\r\ncontent-length: 65536\r\ndate: Sun, 06 Nov 1994 08:49:38 GMT\r\n\r\n";
        assert_eq!(patched.as_slice(), expected);
        let full = cache.full(patched, Bytes::from(vec![b'a'; 65536])).unwrap();
        let mut done = full;
        done.consume(expected.len() + 65536).unwrap();
        cache.recycle_full_shared_head_fast(done);

        assert!(
            cache
                .take_shared_head_with_date(&headers, 65536, Some(b"short"))
                .is_none()
        );
    }

    #[test]
    fn shared_head_restores_original_date_when_override_clears() {
        let mut cache = ResponseBuffers::default();
        let orig_date = "Sun, 06 Nov 1994 08:49:37 GMT";
        let mut headers = http::HeaderMap::new();
        headers.insert(
            http::header::DATE,
            http::HeaderValue::from_static(orig_date),
        );
        let headers = Arc::new(headers);
        let head =
            b"HTTP/1.1 200 OK\r\ncontent-length: 65536\r\ndate: Sun, 06 Nov 1994 08:49:37 GMT\r\n\r\n";
        cache.recycle_shared_head(head.to_vec(), head.len(), &headers, 65536);

        let next_date = b"Sun, 06 Nov 1994 08:49:38 GMT";
        let patched = cache
            .take_shared_head_with_date(&headers, 65536, Some(next_date))
            .expect("patched hit");
        let expected_patched =
            b"HTTP/1.1 200 OK\r\ncontent-length: 65536\r\ndate: Sun, 06 Nov 1994 08:49:38 GMT\r\n\r\n";
        assert_eq!(patched.as_slice(), expected_patched);
        let mut full = cache.full(patched, Bytes::from(vec![b'a'; 65536])).unwrap();
        full.consume(expected_patched.len() + 65536).unwrap();
        cache.recycle_full_shared_head_fast(full);

        let restored = cache
            .take_shared_head_with_date(&headers, 65536, None)
            .expect("restored hit");
        assert_eq!(restored.as_slice(), head);
    }
}
