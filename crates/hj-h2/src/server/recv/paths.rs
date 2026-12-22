//! One set of repeated GETs with at most two verified header lists. The key
//! is the complete HPACK block at the parent's decoder revision. A digest
//! may start a measurement but cannot identify a replay.
use super::{RequestHeadTemplate, StreamState, next_template_id};
use rustc_hash::FxHashMap;

const PATHS: usize = 64;
const VARIABLE_BYTES: usize = 8 * 1024;
// The low six bits select one of at most 64 distinct request entries.
const SECOND: u8 = 1 << 7;

struct Entry {
    id: u64,
    path: http::Uri,
}

struct Group {
    head: RequestHeadTemplate,
    negotiated: Option<Box<RequestHeadTemplate>>,
    index: FxHashMap<Box<[u8]>, u8>,
    entries: Vec<Entry>,
    available: usize,
    last_miss: u32,
    consecutive: u8,
    first_missing: u64,
}

impl Group {
    fn template(st: &StreamState) -> Option<RequestHeadTemplate> {
        let mut head = RequestHeadTemplate {
            template_id: next_template_id(),
            method: http::Method::GET,
            path: st.path.clone()?,
            authority: st.authority.clone(),
            headers: st.headers.clone(),
            borrowed_headers: None,
            borrowed_prepared: false,
        };
        head.prepare_borrowed_headers();
        head.borrowed_headers.as_ref()?;
        Some(head)
    }

    fn new(st: &StreamState) -> Option<Self> {
        Some(Self {
            head: Self::template(st)?,
            negotiated: None,
            index: FxHashMap::default(),
            entries: Vec::new(),
            available: VARIABLE_BYTES,
            last_miss: 0,
            consecutive: 0,
            first_missing: 0,
        })
    }

    fn charge(head: &RequestHeadTemplate) -> usize {
        let slots = (head.headers.len() + 1).max(6);
        head.retained_raw_bytes()
            + RequestHeadTemplate::retained_map_heap(slots, slots, 0)
            + 2 * std::mem::size_of::<usize>()
    }

    /// Only the small negotiation fields on the existing allowlist can
    /// differ. Do not mix authorities, user agents or header names.
    fn select(&mut self, st: &StreamState, allow_second: bool) -> Option<u8> {
        if self.head.authority != st.authority {
            return None;
        }
        let first = &self.head.headers;
        if first.iter().eq(st.headers.iter()) {
            return Some(0);
        }
        if !allow_second
            || first.get(http::header::USER_AGENT) != st.headers.get(http::header::USER_AGENT)
            || !first.keys().eq(st.headers.keys())
        {
            return None;
        }
        if let Some(second) = self.negotiated.as_ref() {
            return second
                .headers
                .iter()
                .eq(st.headers.iter())
                .then_some(SECOND);
        }
        let second = Self::template(st)?;
        self.available = self.available.checked_sub(Self::charge(&second))?;
        self.negotiated = Some(Box::new(second));
        Some(SECOND)
    }

    fn add(
        &mut self,
        st: &StreamState,
        wire: &[u8],
        sid: u32,
        hold: bool,
        adapt: Option<u64>,
        allow_second: bool,
    ) -> bool {
        let Some(path) = st.path.as_ref() else {
            return false;
        };
        let Some(which) = self.select(st, allow_second) else {
            return false;
        };
        // In addition to the bounded index and entry arrays, count
        // the key, URI text and slack for two allocation headers.
        let cost = wire.len() + path.path().len() + 8 * std::mem::size_of::<usize>();
        if self.entries.len() >= PATHS || cost > self.available {
            if !hold {
                return false;
            }
            // A longer rotation can still reuse the existing bounded set.
            // Missing keys always use the ordinary validated request. Give
            // the short templates another chance after a scan. The stream
            // sequence only decides retirement, never lookup eligibility.
            if self.last_miss.checked_add(2) != Some(sid) {
                self.consecutive = 0;
                self.first_missing = adapt.unwrap_or(0);
            }
            self.last_miss = sid;
            if self.consecutive < (2 * super::STABLE_HEAD_SLOTS) as u8
                || adapt != Some(self.first_missing)
            {
                self.consecutive = self.consecutive.saturating_add(1);
                return self.consecutive != u8::MAX;
            }
            // A repeat among consecutive misses suggests a new working set.
            // Replace only after decoding and validating this request. A
            // conflicting fingerprint can retire entries but cannot select
            // a cached response. No previous identity may name the new URI.
            self.index.clear();
            self.entries.clear();
            self.available = VARIABLE_BYTES - self.negotiated.as_deref().map_or(0, Self::charge);
            if cost > self.available {
                return false;
            }
            self.head.template_id = next_template_id();
            self.head.path = path.clone();
            self.consecutive = 0;
            self.last_miss = 0;
        }
        let n = self.entries.len() as u8;
        self.entries.push(Entry {
            id: if n == 0 {
                self.head.template_id
            } else {
                next_template_id()
            },
            path: path.clone(),
        });
        self.index.insert(wire.into(), n | which);
        self.available -= cost;
        true
    }

    fn find(&self, wire: &[u8]) -> Option<(&RequestHeadTemplate, &Entry)> {
        let slot = *self.index.get(wire)?;
        let entry = self.entries.get(usize::from(slot & !SECOND))?;
        let head = if slot & SECOND == 0 {
            &self.head
        } else {
            self.negotiated.as_deref()?
        };
        Some((head, entry))
    }
}

pub(super) struct Paths {
    window: u8,
    adaptive: bool,
    negotiated: bool,
    watch: u64,
    misses: u8,
    group: Option<Box<Group>>,
}

impl Default for Paths {
    fn default() -> Self {
        static WINDOW: std::sync::OnceLock<(u8, bool)> = std::sync::OnceLock::new();
        let (window, adaptive) =
            *WINDOW.get_or_init(|| match std::env::var("HJ_H2_SHARED_GETS").as_deref() {
                Ok("1") => (PATHS as u8, false),
                Ok("wide") => (u8::MAX, false),
                Ok("0") => (0, false),
                _ => (u8::MAX, true),
            });
        static NEGOTIATE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        Self {
            adaptive,
            negotiated: *NEGOTIATE
                .get_or_init(|| std::env::var_os("HJ_H2_NEGOTIATED").is_none_or(|v| v != "0")),
            ..Self::new(window)
        }
    }
}

impl Paths {
    fn new(window: u8) -> Self {
        Self {
            window,
            adaptive: false,
            negotiated: false,
            watch: 0,
            misses: 0,
            group: None,
        }
    }

    pub(super) fn reset(&mut self) {
        self.group = None;
        self.watch = 0;
        self.misses = 0;
    }

    pub(super) fn active(&self) -> bool {
        self.group.is_some()
    }

    pub(super) fn borrowed(
        &self,
        wire: &[u8],
    ) -> Option<(super::super::BorrowedRequestHead<'_>, usize)> {
        let g = self.group.as_ref()?;
        let (template, e) = g.find(wire)?;
        let (mut head, count) = template.borrowed()?;
        head.template_id = e.id;
        head.uri = &e.path;
        Some((head, count))
    }

    pub(super) fn restore(&self, wire: &[u8], st: &mut StreamState) -> bool {
        let Some(g) = &self.group else { return false };
        let Some((template, e)) = g.find(wire) else {
            return false;
        };
        st.method = Some(template.method.clone());
        st.authority = template.authority.clone();
        st.path = Some(e.path.clone());
        st.headers = template.headers.clone();
        st.headers_done = true;
        true
    }

    // A repeat beyond the small template window justifies sharing. Unique
    // request streams and the ordinary single-path case allocate nothing.
    pub(super) fn observe(
        &mut self,
        st: &StreamState,
        wire: &[u8],
        hash: u64,
        recent: bool,
        sid: u32,
    ) -> bool {
        if self.window == 0 {
            return false;
        }
        if self.group.is_none() {
            if recent {
                return false;
            }
            if self.watch != hash || self.misses < super::STABLE_HEAD_SLOTS as u8 {
                if self.watch == 0 || self.misses >= self.window {
                    self.watch = hash;
                    self.misses = 0;
                }
                self.misses += 1;
                return false;
            }
        }
        if Self::eligible(st, wire) {
            if self.group.is_none() {
                self.group = Group::new(st).map(Box::new);
            }
            if self.group.as_mut().is_some_and(|g| {
                g.add(
                    st,
                    wire,
                    sid,
                    self.window > PATHS as u8,
                    self.adaptive.then_some(hash),
                    self.negotiated,
                )
            }) {
                return true;
            }
        }
        // A changing or over-budget family goes back to the normal path.
        // Never rebuild a group repeatedly on a scan.
        *self = Self::new(0);
        false
    }

    fn eligible(st: &StreamState, wire: &[u8]) -> bool {
        !wire.is_empty()
            && wire.len() <= 96
            && st.method == Some(http::Method::GET)
            && st
                .path
                .as_ref()
                .is_some_and(|p| p.query().is_none() && p.path().len() <= 128)
            && st.authority.as_ref().is_some_and(|a| a.len() <= 128)
            && st.content_length.is_none()
            && st.headers.len() <= 4
            && super::pending_header_charge(st) <= super::TEMPLATE_HEADER_CHARGE_MAX
            && st.headers.len() == st.headers.keys().count()
            && st.headers.iter().all(|(k, v)| {
                v.len() <= 256
                    && !v.is_sensitive()
                    && matches!(
                        k.as_str(),
                        "accept" | "accept-encoding" | "accept-language" | "user-agent"
                    )
            })
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Decoded, Decoder, StableRequestHead, decode_block_from};
    use super::*;

    // Non-indexed literals so that these blocks keep the same HPACK revision.
    fn literal(wire: &mut Vec<u8>, name: &[u8], value: &[u8]) {
        assert!(name.len() < 127 && value.len() < 127);
        wire.extend_from_slice(&[0, name.len() as u8]);
        wire.extend_from_slice(name);
        wire.push(value.len() as u8);
        wire.extend_from_slice(value);
    }

    fn wire(path: &str) -> Vec<u8> {
        let mut w = b"\x82\x87\x01\x06a.test\x04".to_vec();
        assert!(path.len() < 127);
        w.push(path.len() as u8);
        w.extend_from_slice(path.as_bytes());
        literal(&mut w, b"user-agent", b"fixture");
        w
    }

    fn decode(cache: &mut StableRequestHead, dec: &mut Decoder, wire: &[u8]) -> StreamState {
        let mut st = StreamState {
            end_stream: true,
            ..StreamState::default()
        };
        assert!(matches!(
            cache.decode(dec, &mut st, wire, 3, 11),
            Decoded::Ok
        ));
        cache.prepare_borrowed_latest();
        st
    }

    fn warm(n: usize) -> (StableRequestHead, Decoder, Vec<Vec<u8>>) {
        let mut cache = StableRequestHead {
            paths: Paths::new(PATHS as u8),
            ..StableRequestHead::default()
        };
        let mut dec = Decoder::new(4096, 64 * 1024);
        let blocks: Vec<_> = (0..n).map(|i| wire(&format!("/i{i}.css"))).collect();
        for b in &blocks {
            decode(&mut cache, &mut dec, b);
        }
        assert!(!cache.paths.active());
        for b in &blocks {
            decode(&mut cache, &mut dec, b);
        }
        (cache, dec, blocks)
    }

    #[test]
    fn a_changed_working_set_cannot_inherit_an_earlier_response_identity() {
        let (mut cache, mut decoder, blocks) = warm(PATHS);
        let mut seen = std::collections::HashSet::new();
        for block in &blocks {
            assert!(seen.insert(cache.borrowed(&decoder, block).unwrap().0.template_id));
        }
        cache.paths.window = u8::MAX;
        cache.paths.adaptive = true;
        let mut sid = 555;
        for phase in 0..6 {
            for i in 0..(PATHS * 2) {
                let path = format!("/{phase}-{}.css", i % PATHS);
                let wire = wire(&path);
                let mut st = StreamState {
                    end_stream: true,
                    ..StreamState::default()
                };
                assert!(matches!(
                    cache.decode(&mut decoder, &mut st, &wire, 4, sid),
                    Decoded::Ok
                ));
                sid += 2;
                assert_eq!(st.path.unwrap().path(), path);
                if i >= PATHS {
                    let view = cache.borrowed(&decoder, &wire).unwrap().0;
                    assert!(seen.insert(view.template_id));
                    assert_eq!(view.uri.path(), path);
                    assert!(cache.borrowed(&decoder, &blocks[0]).is_none());
                }
            }
            assert_eq!(cache.paths.group.as_ref().unwrap().entries.len(), PATHS);
        }
    }

    #[test]
    fn a_long_rotation_reuses_a_bounded_subset_and_a_scan_releases_it() {
        let mut cache = StableRequestHead {
            paths: Paths::new(u8::MAX),
            ..StableRequestHead::default()
        };
        let mut dec = Decoder::new(4096, 65536);
        let mut sid = 5;
        let mut request = |cache: &mut StableRequestHead, dec: &mut Decoder, path: &str| {
            let block = wire(path);
            let mut st = StreamState {
                end_stream: true,
                ..StreamState::default()
            };
            assert!(matches!(
                cache.decode(dec, &mut st, &block, 4, sid),
                Decoded::Ok
            ));
            assert_eq!(st.path.as_ref().unwrap().path(), path);
            sid += 2;
        };
        for round in 0..6 {
            for i in 0..192 {
                let path = format!("/i{i}.css");
                request(&mut cache, &mut dec, &path);
                if round > 0 {
                    let matched = cache.borrowed(&dec, &wire(&path));
                    assert_eq!(matched.is_some(), i < PATHS);
                    if let Some((head, _)) = matched {
                        assert_eq!(head.uri.path(), path);
                    }
                }
            }
        }
        let group = cache.paths.group.as_ref().unwrap();
        assert_eq!(group.entries.len(), PATHS);
        assert_eq!(group.index.len(), PATHS);
        for i in 0..256 {
            request(&mut cache, &mut dec, &format!("/new{i}.css"));
        }
        assert!(!cache.paths.active());
    }

    #[test]
    fn changing_headers_cannot_replay_a_full_group() {
        let (mut cache, mut dec, blocks) = warm(PATHS);
        cache.paths.window = u8::MAX;
        let mut w = wire("/overflow.css");
        literal(&mut w, b"cookie", b"fixture=value");
        let st = decode(&mut cache, &mut dec, &w);
        assert_eq!(st.headers["cookie"], "fixture=value");
        assert!(!cache.paths.active());
        assert!(cache.borrowed(&dec, &blocks[0]).is_none());
    }

    #[test]
    fn only_repeated_paths_beyond_the_short_window_allocate_a_group() {
        for n in [1, 2, 3, 4, 65, 128] {
            let (cache, _, _) = warm(n);
            assert!(!cache.paths.active());
        }
    }

    #[test]
    fn related_gets_match_the_decoder_and_reuse_only_the_common_headers() {
        let (mut cache, mut decoder, blocks) = warm(PATHS);
        let group = cache.paths.group.as_ref().unwrap();
        assert_eq!(group.entries.len(), PATHS);
        assert_eq!(group.index.len(), PATHS);
        assert!(group.available < VARIABLE_BYTES);
        assert!(cache.slots.iter().all(Option::is_none));
        let mut ids = std::collections::HashSet::new();
        for b in blocks.iter().rev() {
            let mut oracle = Decoder::new(4096, 65536);
            let mut full = StreamState::default();
            assert!(matches!(
                decode_block_from(&mut oracle, &mut full, b),
                Decoded::Ok
            ));
            let (view, count) = cache.borrowed(&decoder, b).unwrap();
            assert!(ids.insert(view.template_id));
            assert_eq!(Some(view.uri), full.path.as_ref());
            assert_eq!(view.headers[http::header::HOST], "a.test");
            assert_eq!(view.headers[http::header::USER_AGENT], "fixture");
            assert_eq!(count, 2);
            let saved = view.template_id;
            let replay = decode(&mut cache, &mut decoder, b);
            assert_eq!(replay.headers, full.headers);
            assert_eq!(replay.authority, full.authority);
            assert_eq!(replay.path, full.path);
            assert_eq!(cache.borrowed(&decoder, b).unwrap().0.template_id, saved);
        }
        let unknown = wire("/unseen.js");
        assert!(cache.borrowed(&decoder, &unknown).is_none());
        decode(&mut cache, &mut decoder, &unknown);
        assert!(!cache.paths.active());
    }

    #[test]
    fn changed_authority_private_fields_and_revised_tables_leave_the_group() {
        let (mut cache, mut dec, blocks) = warm(8);
        assert!(cache.paths.active());
        dec.decode_octets(b"\x41\x06b.test", |_, _| {}).unwrap();
        assert!(cache.borrowed(&dec, &blocks[0]).is_none());
        decode(&mut cache, &mut dec, &blocks[0]);
        assert!(!cache.paths.active());

        for field in [
            "cookie",
            "authorization",
            "user-agent",
            "new-header",
            ":path",
            ":authority",
            "agent-value",
        ] {
            let (mut cache, mut dec, blocks) = warm(8);
            let mut different = wire("/asset");
            match field {
                ":path" => different = wire("/asset?arg=1"),
                ":authority" => different[4] = b'b',
                "agent-value" => *different.last_mut().unwrap() = b'X',
                _ => literal(&mut different, field.as_bytes(), b"value"),
            }
            assert!(cache.borrowed(&dec, &different).is_none());
            let complete = decode(&mut cache, &mut dec, &different);
            assert!(!cache.paths.active(), "{field}");
            assert!(cache.borrowed(&dec, &blocks[0]).is_none());
            if matches!(field, "cookie" | "authorization") {
                assert_eq!(complete.headers[field], "value");
            }
        }
    }

    #[test]
    fn negotiated_lists_keep_both_uri_and_fields_on_exact_match() {
        let mut cache = StableRequestHead {
            paths: Paths::new(u8::MAX),
            ..Default::default()
        };
        cache.paths.negotiated = true;
        let mut decoder = Decoder::new(4096, 65536);
        let mut cases = Vec::new();
        for i in 0..16 {
            let mut w = wire(&format!("/item{}.css", i / 2));
            let lang = if i % 2 == 0 { "en" } else { "fr" };
            literal(&mut w, b"accept-language", lang.as_bytes());
            cases.push((w, lang));
        }
        for _ in 0..2 {
            for (block, _) in &cases {
                decode(&mut cache, &mut decoder, block);
            }
        }
        let g = cache.paths.group.as_ref().unwrap();
        let text: usize = g
            .entries
            .iter()
            .map(|e| e.path.path().len() + 8 * std::mem::size_of::<usize>())
            .sum();
        let keys: usize = g.index.keys().map(|v| v.len()).sum();
        assert_eq!(
            g.available + text + keys + Group::charge(g.negotiated.as_ref().unwrap()),
            VARIABLE_BYTES
        );
        let mut seen = std::collections::HashSet::new();
        for (i, (block, lang)) in cases.iter().enumerate().rev() {
            let (view, _) = cache.borrowed(&decoder, block).unwrap();
            assert!(seen.insert(view.template_id));
            assert_eq!(view.uri.path(), format!("/item{}.css", i / 2));
            assert_eq!(view.headers[http::header::ACCEPT_LANGUAGE], *lang);
            let st = decode(&mut cache, &mut decoder, block);
            assert_eq!(st.headers[http::header::ACCEPT_LANGUAGE], *lang);
            assert_eq!(st.path.unwrap().path(), format!("/item{}.css", i / 2));
        }
        let mut third = wire("/item0.css");
        literal(&mut third, b"accept-language", b"de");
        assert!(cache.borrowed(&decoder, &third).is_none());
        let st = decode(&mut cache, &mut decoder, &third);
        assert_eq!(st.headers[http::header::ACCEPT_LANGUAGE], "de");
        assert!(!cache.paths.active());
    }

    #[test]
    fn long_paths_exhaust_the_text_budget_before_the_entry_limit() {
        let (mut cache, mut dec, _) = warm(8);
        assert!(cache.paths.active());
        let mut stopped = None;
        for i in 0..56 {
            let path = wire(&format!("/{i}-{}.svg", "z".repeat(49)));
            assert!(path.len() <= 96);
            decode(&mut cache, &mut dec, &path);
            if !cache.paths.active() {
                stopped = Some(i);
                break;
            }
        }
        assert!(stopped.is_some_and(|n| n > 0 && n < 55));
    }
}
