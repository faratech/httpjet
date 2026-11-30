//! Optional response-lifetime notification, independent of any telemetry SDK.
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResponseEnd {
    Complete,
    Error,
    Cancelled,
}

/// `sent` is `None` when no transport counted for this response.
type Callback = Box<dyn FnOnce(ResponseEnd, Option<u64>) + Send + 'static>;
/// Value of the counter while no transport has reported anything.
const NOT_COUNTED: u64 = u64::MAX;
struct Inner {
    callback: Mutex<Option<Callback>>,
    sent: AtomicU64,
}
impl Inner {
    fn sent(&self) -> Option<u64> {
        let sent = self.sent.load(Ordering::Relaxed);
        (sent != NOT_COUNTED).then_some(sent)
    }
}
impl Drop for Inner {
    fn drop(&mut self) {
        let sent = self.sent();
        if let Some(callback) = self.callback.get_mut().unwrap().take() {
            callback(ResponseEnd::Cancelled, sent);
        }
    }
}

/// An optional response extension. Transport ownership lasts through the final
/// write/flush, not merely body collection. Clones share exactly one notification;
/// dropping the last unfinished clone reports cancellation. Callbacks must be
/// nonblocking and must not panic. No allocation occurs unless explicitly created.
#[derive(Clone)]
pub struct ResponseCompletion(Arc<Inner>);
impl ResponseCompletion {
    pub fn new(callback: impl FnOnce(ResponseEnd) + Send + 'static) -> Self {
        Self::counting(move |end, _| callback(end))
    }
    /// Like [`Self::new`], and the callback also learns how many bytes the transport
    /// wrote for the response before it ended: `None` when the transport that carried
    /// it does not count.
    pub fn counting(callback: impl FnOnce(ResponseEnd, Option<u64>) + Send + 'static) -> Self {
        Self(Arc::new(Inner {
            callback: Mutex::new(Some(Box::new(callback))),
            sent: AtomicU64::new(NOT_COUNTED),
        }))
    }
    /// A transport reports `bytes` more written for this response. One writer at a
    /// time (the connection that owns the response), so a load and a store suffice.
    pub fn add_sent(&self, bytes: u64) {
        let sent = self.0.sent.load(Ordering::Relaxed);
        let next = if sent == NOT_COUNTED {
            bytes
        } else {
            sent.saturating_add(bytes)
        };
        self.0
            .sent
            .store(next.min(NOT_COUNTED - 1), Ordering::Relaxed);
    }
    /// Put this completion on `response`, keeping one that is already there: both are
    /// notified of the same end, and both learn what the transport counted. Inserting
    /// over an existing completion would drop it, which reports a cancellation early.
    pub fn attach(self, extensions: &mut http::Extensions) {
        let combined = match extensions.remove::<ResponseCompletion>() {
            None => self,
            Some(earlier) => Self::counting(move |end, sent| {
                if let Some(sent) = sent {
                    earlier.add_sent(sent);
                    self.add_sent(sent);
                }
                earlier.finish(end);
                self.finish(end);
            }),
        };
        extensions.insert(combined);
    }
    pub fn finish(self, end: ResponseEnd) {
        let sent = self.0.sent();
        let callback = self.0.callback.lock().unwrap().take();
        if let Some(callback) = callback {
            callback(end, sent);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn clones_notify_exactly_once_and_last_drop_cancels() {
        for explicit in [false, true] {
            let events = Arc::new(Mutex::new(Vec::new()));
            let copy = events.clone();
            let completion = ResponseCompletion::new(move |end| copy.lock().unwrap().push(end));
            let other = completion.clone();
            if explicit {
                completion.finish(ResponseEnd::Complete);
            } else {
                drop(completion);
                assert!(events.lock().unwrap().is_empty());
            }
            drop(other);
            assert_eq!(
                *events.lock().unwrap(),
                vec![if explicit {
                    ResponseEnd::Complete
                } else {
                    ResponseEnd::Cancelled
                }]
            );
        }
    }

    #[test]
    fn attaching_over_an_earlier_completion_keeps_both() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (a, b) = (seen.clone(), seen.clone());
        let mut extensions = http::Extensions::new();
        ResponseCompletion::counting(move |end, sent| a.lock().unwrap().push(("log", end, sent)))
            .attach(&mut extensions);
        ResponseCompletion::new(move |end| b.lock().unwrap().push(("trace", end, None)))
            .attach(&mut extensions);
        assert!(seen.lock().unwrap().is_empty(), "nothing fires at attach");
        let combined = extensions.remove::<ResponseCompletion>().unwrap();
        combined.add_sent(4096);
        combined.finish(ResponseEnd::Error);
        assert_eq!(
            *seen.lock().unwrap(),
            vec![
                ("log", ResponseEnd::Error, Some(4096)),
                ("trace", ResponseEnd::Error, None)
            ]
        );
    }

    #[test]
    fn the_callback_learns_what_the_transport_counted() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let copy = seen.clone();
        let uncounted =
            ResponseCompletion::counting(move |end, sent| copy.lock().unwrap().push((end, sent)));
        uncounted.finish(ResponseEnd::Complete);
        let copy = seen.clone();
        let counted =
            ResponseCompletion::counting(move |end, sent| copy.lock().unwrap().push((end, sent)));
        counted.add_sent(0);
        counted.add_sent(700);
        counted.clone().add_sent(300);
        drop(counted);
        assert_eq!(
            *seen.lock().unwrap(),
            vec![
                (ResponseEnd::Complete, None),
                (ResponseEnd::Cancelled, Some(1000))
            ]
        );
    }
}
