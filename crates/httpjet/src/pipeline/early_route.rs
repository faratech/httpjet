//! Single-use route hint on an early HTTP/2 decline. It carries no ACL,
//! authentication, rewrite, cache or client-IP verdict.
use super::{FastBridge, Proto, Request, ServerState};
use hj_core::{ResolvedVhost, RouteMatch, Router};
use http::{
    HeaderValue,
    header::HOST,
    uri::{Authority, Scheme},
};
use std::{
    fmt::Write as _,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Off,
    Verify,
    Use,
}
fn mode() -> Mode {
    static CHOICE: OnceLock<Mode> = OnceLock::new();
    *CHOICE.get_or_init(|| match std::env::var("HJ_EARLY_ROUTE").as_deref() {
        Ok("verify") => Mode::Verify,
        Ok("1") => Mode::Use,
        _ => Mode::Off,
    })
}
static OFFERED: AtomicU64 = AtomicU64::new(0);
static USED: AtomicU64 = AtomicU64::new(0);
static CHECKED: AtomicU64 = AtomicU64::new(0);
static CHANGED: AtomicU64 = AtomicU64::new(0);
static MISMATCH: AtomicU64 = AtomicU64::new(0);
pub(crate) fn render(out: &mut String) {
    for (key, counter) in [
        ("offered", &OFFERED),
        ("used", &USED),
        ("verified", &CHECKED),
        ("changed", &CHANGED),
        ("mismatch", &MISMATCH),
    ] {
        let _ = writeln!(
            out,
            "# TYPE httpjet_route_{key}_total counter\nhttpjet_route_{key}_total {}",
            counter.load(Relaxed)
        );
    }
}

#[derive(Clone)]
struct AuthorityKey {
    host: Option<HeaderValue>,
    authority: Option<Authority>,
    scheme: Option<Scheme>,
}
impl AuthorityKey {
    fn capture(req: &Request) -> Option<Self> {
        if req.method() != http::Method::GET || req.headers().get_all(HOST).iter().nth(1).is_some()
        {
            return None;
        }
        let host = req.headers().get(HOST).cloned();
        let authority = req.uri().authority().cloned();
        if host.is_none() && authority.is_none() {
            return None;
        }
        if host
            .as_ref()
            .is_some_and(|h| h.to_str().is_err() || h.as_bytes().contains(&b'@'))
            || authority.as_ref().is_some_and(|v| v.as_str().contains('@'))
        {
            return None;
        }
        Some(Self {
            host,
            authority,
            scheme: req.uri().scheme().cloned(),
        })
    }
    fn matches(&self, req: &Request) -> bool {
        req.method() == http::Method::GET
            && req.headers().get_all(HOST).iter().nth(1).is_none()
            && self.host.as_ref() == req.headers().get(HOST)
            && self.authority.as_ref().map(Authority::as_str)
                == req.uri().authority().map(Authority::as_str)
            && self.scheme.as_ref() == req.uri().scheme()
    }
    fn key(&self) -> Option<&str> {
        self.host
            .as_ref()
            .and_then(|h| h.to_str().ok())
            .or_else(|| self.authority.as_ref().map(Authority::host))
    }
}

#[derive(Clone)]
pub(crate) struct EarlyRoute {
    generation: u64,
    router: Arc<Router>,
    listener: String,
    binding: AuthorityKey,
    transport_tls: bool,
    route: (ResolvedVhost, RouteMatch),
}

impl EarlyRoute {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn capture(
        state: &ServerState,
        listener: &str,
        proto: Proto,
        is_tls: bool,
        req: &Request,
        why: FastBridge,
        lookup: Option<&str>,
        name: &str,
        vhost: &Arc<hj_core::config::VHostConfig>,
        kind: RouteMatch,
    ) -> Option<Self> {
        if proto != Proto::Http2
            || !matches!(why, FastBridge::EarlyCacheAbsent | FastBridge::EarlyNoCache)
            || mode() == Mode::Off
        {
            return None;
        }
        let binding = AuthorityKey::capture(req)?;
        if binding.key() != lookup {
            return None;
        }
        OFFERED.fetch_add(1, Relaxed);
        Some(Self {
            generation: state.generation,
            router: state.router.clone(),
            listener: listener.to_owned(),
            binding,
            transport_tls: is_tls,
            route: (
                ResolvedVhost {
                    name: name.to_owned(),
                    config: vhost.clone(),
                },
                kind,
            ),
        })
    }
    pub(super) fn resolve(
        self,
        state: &ServerState,
        listener: &str,
        proto: Proto,
        is_tls: bool,
        req: &Request,
        key: Option<&str>,
    ) -> Option<(ResolvedVhost, RouteMatch)> {
        if self.generation != state.generation
            || !Arc::ptr_eq(&self.router, &state.router)
            || listener != self.listener
            || proto != Proto::Http2
            || is_tls != self.transport_tls
            || !self.binding.matches(req)
            || self.binding.key() != key
        {
            CHANGED.fetch_add(1, Relaxed);
            return state.router.resolve_with_match(listener, key);
        }
        if mode() != Mode::Use {
            let resolved = state.router.resolve_with_match(listener, key);
            if resolved.as_ref().is_some_and(|(v, k)| {
                *k == self.route.1
                    && v.name == self.route.0.name
                    && Arc::ptr_eq(&v.config, &self.route.0.config)
            }) {
                CHECKED.fetch_add(1, Relaxed);
            } else {
                MISMATCH.fetch_add(1, Relaxed);
            }
            return resolved;
        }
        USED.fetch_add(1, Relaxed);
        Some(self.route)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn changed_generation_listener_authority_and_transport_force_resolution() {
        let state = crate::pipeline::e2e::build_state(std::env::temp_dir());
        let mut request = get("https://canon.test/file");
        request
            .headers_mut()
            .insert(HOST, HeaderValue::from_static("canon.test"));
        let resolved = state
            .router
            .resolve_with_match("http", Some("canon.test"))
            .unwrap();
        let make = || EarlyRoute {
            generation: state.generation,
            router: state.router.clone(),
            listener: "http".into(),
            binding: AuthorityKey::capture(&request).unwrap(),
            transport_tls: true,
            route: (
                ResolvedVhost {
                    name: "must-not-be-used".into(),
                    config: resolved.0.config.clone(),
                },
                resolved.1,
            ),
        };
        let mut changed = make();
        changed.generation = changed.generation.wrapping_add(1);
        let mut router = make();
        router.router = Arc::new(Router::build(state.server.clone()));
        let other = get("https://other.test/file");
        for (route, listener, proto, tls, r) in [
            (changed, "http", Proto::Http2, true, &request),
            (router, "http", Proto::Http2, true, &request),
            (make(), "other", Proto::Http2, true, &request),
            (make(), "http", Proto::Http1, true, &request),
            (make(), "http", Proto::Http2, false, &request),
            (make(), "http", Proto::Http2, true, &other),
        ] {
            let key = super::super::request_route_key_ref(r, None);
            let expected = state.router.resolve_with_match(listener, key);
            let actual = route.resolve(&state, listener, proto, tls, r, key);
            assert_eq!(
                expected.as_ref().map(|(v, k)| (&v.name, k)),
                actual.as_ref().map(|(v, k)| (&v.name, k))
            );
            if let (Some((a, _)), Some((b, _))) = (expected, actual) {
                assert!(Arc::ptr_eq(&a.config, &b.config));
            }
        }
    }
    fn get(url: &str) -> Request {
        http::Request::builder()
            .uri(url)
            .body(hj_core::body::empty_incoming())
            .unwrap()
    }
    #[test]
    fn authority_is_bound_to_a_single_request_but_no_credentials_are_replayed() {
        let mut a = get("https://one.test/p");
        a.headers_mut()
            .insert(HOST, HeaderValue::from_static("alias.test:443"));
        let h = AuthorityKey::capture(&a).unwrap();
        assert_eq!(h.key(), Some("alias.test:443"));
        a.headers_mut()
            .insert(http::header::COOKIE, HeaderValue::from_static("one=1"));
        // Authorization and cookies are always read from the current request.
        assert!(h.matches(&a));
        *a.uri_mut() = "http://one.test/p".parse().unwrap();
        assert!(!h.matches(&a));
        *a.uri_mut() = "https://other.test/p".parse().unwrap();
        assert!(!h.matches(&a));
        *a.uri_mut() = "https://one.test/p".parse().unwrap();
        a.headers_mut()
            .append(HOST, HeaderValue::from_static("alias.test:443"));
        assert!(!h.matches(&a));
        assert!(AuthorityKey::capture(&a).is_none());
        a.headers_mut().remove(HOST);
        assert_eq!(AuthorityKey::capture(&a).unwrap().key(), Some("one.test"));
        assert!(!h.matches(&a));
        assert!(AuthorityKey::capture(&get("/relative")).is_none());
        assert!(AuthorityKey::capture(&get("https://name@one.test/p")).is_none());
    }
}
