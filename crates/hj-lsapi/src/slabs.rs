//! Size proofs for short-lived slices of transport read buffers.
//! No additional reference to the actual allocation lives in the index.
//! A stale proof fails closed, including when an address is reused.
use bytes::Bytes;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex, OnceLock, Weak};

const MAX_READS: usize = 16;
#[derive(Clone, Copy)]
enum Capture {
    Off,
    First,
    Predict,
}

fn capture() -> Capture {
    static MODE: OnceLock<Capture> = OnceLock::new();
    *MODE.get_or_init(|| match std::env::var("HJ_FILL_CHUNKS").as_deref() {
        Ok("predict") => Capture::Predict,
        Ok("1") => Capture::First,
        Err(_) if cfg!(target_arch = "aarch64") => Capture::Predict,
        _ => Capture::Off,
    })
}

#[inline]
pub fn enabled() -> bool {
    !matches!(capture(), Capture::Off)
}

/// Let the caller choose deferred copies for recurring oversize streams.
pub fn predictive() -> bool {
    matches!(capture(), Capture::Predict)
}

tokio::task_local! {
    static TRACK_READS:bool;
}

/// Limit allocation tracking to the individual response selected by the
/// cache policy. The receiver still has to recheck the response itself.
pub fn scoped<F: Future>(track: bool, read: F) -> impl Future<Output = F::Output> {
    TRACK_READS.scope(track, read)
}

pub(crate) fn tracking() -> bool {
    TRACK_READS.try_with(|track| *track).unwrap_or(false)
}

#[derive(Clone, Default)]
pub struct StreamSlabs(Arc<Mutex<VecDeque<Weak<ReadBuffer>>>>, usize);
struct ReadBuffer {
    data: Bytes,
    capacity: usize,
}
struct Owner(Arc<ReadBuffer>);
impl AsRef<[u8]> for Owner {
    fn as_ref(&self) -> &[u8] {
        self.0.data.as_ref()
    }
}

/// Use only for the lifetime of a retained slice. A holder of the slice
/// keeps this allocation alive, so subsequent frames can share its charge.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Backing {
    base: usize,
    initialized: usize,
    pub capacity: usize,
}

impl Backing {
    /// Used only while an earlier slice of this exact read is held.
    pub fn contains(self, part: &Bytes) -> bool {
        (part.as_ptr() as usize)
            .checked_sub(self.base)
            .and_then(|start| start.checked_add(part.len()))
            .is_some_and(|end| end <= self.initialized)
    }
    /// A full read often contains many successive packets. The allocation
    /// is charged once, even when the first frame covers only a fraction.
    pub fn dense(self, part: usize) -> bool {
        part >= 8192
            && self.initialized >= self.capacity / 4
            && self.capacity <= part.saturating_mul(64)
    }
}

fn offset(parent: &Bytes, data: &Bytes) -> Option<usize> {
    let from = (data.as_ptr() as usize).checked_sub(parent.as_ptr() as usize)?;
    (from.checked_add(data.len())? <= parent.len()).then_some(from)
}

impl StreamSlabs {
    pub(crate) fn with_read_ahead(mut self, bytes: usize) -> Self {
        self.1 = bytes;
        self
    }
    pub fn read_ahead(&self) -> usize {
        self.1
    }
    pub(crate) fn wrap(&self, data: Bytes, capacity: usize) -> Bytes {
        let read = Arc::new(ReadBuffer { data, capacity });
        let mut known = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if known.len() >= MAX_READS {
            known.pop_front();
        }
        known.push_back(Arc::downgrade(&read));
        Bytes::from_owner(Owner(read))
    }

    pub fn backing(&self, part: &Bytes) -> Option<Backing> {
        if part.is_empty() {
            return None;
        }
        let known = self.0.lock().unwrap_or_else(|e| e.into_inner());
        for weak in known.iter().rev() {
            let Some(read) = weak.upgrade() else { continue };
            if offset(&read.data, part).is_some() {
                return Some(Backing {
                    base: read.data.as_ptr() as usize,
                    initialized: read.data.len(),
                    capacity: read.capacity,
                });
            }
        }
        None
    }

    pub(crate) fn wrap_prelude(&self, buffer: &mut Bytes, capacity: usize, prelude: &mut [Bytes]) {
        let tracked = self.wrap(std::mem::take(buffer), capacity);
        for part in prelude {
            if let Some(i) = offset(&tracked, part) {
                *part = tracked.slice(i..i + part.len());
            }
        }
        *buffer = tracked;
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn interleaved_readers_cannot_inherit_each_others_tracking() {
        assert!(!tracking());
        for observed in [false, true] {
            let check = |flag| {
                scoped(flag, async move {
                    tokio::task::yield_now().await;
                    assert_eq!(tracking(), flag);
                    scoped(!flag, async {
                        assert_ne!(tracking(), flag);
                    })
                    .await;
                    assert_eq!(tracking(), flag);
                })
            };
            tokio::join!(check(observed), check(!observed));
            assert!(!tracking());
        }
    }
    #[test]
    fn slab_proof_does_not_extend_the_life_of_pooled_memory() {
        let book = StreamSlabs::default();
        let mut data = Bytes::from(vec![0; 65536]);
        let mut parts = [
            data.slice(4..8196),
            data.slice(8200..16392),
            Bytes::from_static(b"x"),
        ];
        book.wrap_prelude(&mut data, 65536, &mut parts);
        let Some(one) = book.backing(&parts[0]) else {
            panic!("missing allocation");
        };
        assert_eq!(one.capacity, 65536);
        assert!(one.contains(&parts[1]));
        assert!(!one.contains(&parts[2]));
        assert!(one.dense(8192));
        assert!(!one.dense(100));
        assert!(book.backing(&parts[1]) == Some(one));
        assert!(book.backing(&parts[2]).is_none());
        drop(data);
        assert!(book.backing(&parts[0]).is_some());
        drop(parts);
        let guard = book.0.lock().unwrap();
        assert!(guard.front().unwrap().upgrade().is_none());
    }
    #[test]
    fn bounded_history_falls_back_for_old_but_still_valid_slices() {
        let book = StreamSlabs::default();
        let first = book.wrap(Bytes::from(vec![1; 8192]), 8192);
        for _ in 0..MAX_READS {
            drop(book.wrap(Bytes::from(vec![0; 16]), 16));
        }
        assert!(book.backing(&first).is_none());
        assert_eq!(book.0.lock().unwrap().len(), MAX_READS);
    }
}
