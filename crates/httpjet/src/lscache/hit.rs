//! Cache-hit response construction for the origin page cache: pick a
//! precompressed variant, build the `200`/`304` response from a stored entry,
//! and the precompress/ETag helpers the store path uses to fill an entry.

use std::time::Instant;

use bytes::Bytes;
use http::header::{
    AGE, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, ETAG, VARY,
};
use http::{HeaderMap, HeaderValue, StatusCode};

use hj_compress::{
    AcceptEncoding, Compress, Encoding, Levels, MAX_DECODE, PageDict, decode_bytes_bounded,
    decode_bytes_transient, encode_bytes, encode_compact_zstd_short_search, encoded_etag,
};
use hj_core::{Body, FileBody, Response};
use hj_pagecache::CachedResponse;

use crate::state::ServerState;

use super::{CachePrecondition, HDR_CACHE_STATUS};

/// Marker attached by `build_hit_response` for status-200 GET page-cache hits so
/// `fast_serve_inner` can promote the finalized `HeaderMap` into a thread-local
/// `hj_core::SharedHeaders` cache, enabling `hj-h2` HPACK + 103 Early Hints wire replay.
///
/// `entry` is set by the caller that holds the entry's `Arc`; without it the headers
/// are not shared. The thread-local cache keeps the `Weak`, which keeps the
/// allocation, so no other entry can be allocated at an address it is keyed on.
#[derive(Clone)]
pub(crate) struct PageHitSharedKey {
    pub(crate) entry: Option<std::sync::Weak<CachedResponse>>,
    pub(crate) age_sec: u64,
}

/// (PC1) Pick a precompressed variant the client accepts, in the compress
/// transform's own priority (its enabled codecs, zstd > brotli > gzip), so a hit
/// serves what a miss would. Returns the (Content-Encoding token, body) or `None`
/// to serve the identity body (and let the per-serve compress transform run).
/// Only ever returns a variant that exists in the entry, that the client's
/// `Accept-Encoding` accepts, and that the transform could produce for this
/// entry (`encodable`: compression on, compressible type, no `no-transform`) —
/// a variant of a since-disabled codec is never served.
fn pick_variant<'e>(
    entry: &'e CachedResponse,
    accept_encoding: AcceptEncoding,
    compress: &Compress,
    encodable: bool,
) -> Option<(Encoding, &'e Bytes)> {
    if entry.variants.is_empty() || !encodable {
        return None;
    }
    compress.priority().iter().copied().find_map(|enc| {
        accept_encoding.accepts(enc).then_some(())?;
        entry
            .variants
            .iter()
            .find(|(tok, _)| tok == enc.token())
            .map(|(_, body)| (enc, body))
    })
}

enum HitBody {
    Bytes(Bytes),
    /// Decoded for this response alone.
    Fresh(Bytes),
    File(FileBody),
}

impl HitBody {
    fn len(&self) -> usize {
        match self {
            HitBody::Bytes(b) | HitBody::Fresh(b) => b.len(),
            HitBody::File(f) => usize::try_from(file_body_len(f)).unwrap_or(usize::MAX),
        }
    }

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn into_body(self) -> Body {
        match self {
            HitBody::Bytes(b) | HitBody::Fresh(b) => Body::Full(b),
            HitBody::File(f) => Body::File(f),
        }
    }
}

fn file_body_len(f: &FileBody) -> u64 {
    match f.range {
        Some((s, e)) => e.saturating_sub(s) + 1,
        None => f.len,
    }
}

/// Reconstruct an HTTP response from a cached entry, serving a precompressed
/// variant (PC1) when the client accepts one. For a HEAD request the same
/// representation a GET would get is selected (so Content-Length / Content-Encoding
/// match), but the body is empty (RFC 9110 §9.3.2).
///
/// **Fail closed:** returns `None` (so the caller degrades the lookup to a MISS and re-renders)
/// rather than ever serving an empty-bodied success response. That happens when a dict-compressed
/// body can't be decoded (`identity_body` → `None`) or when the resulting body is empty for a
/// status that must carry one (a 200 — an empty one would blank the page, and Cloudflare would
/// cache the blank). Redirects / 204 / 304 legitimately have no body and are returned as `Some`.
pub(super) fn build_hit_response(
    entry: &CachedResponse,
    now: Instant,
    accept_encoding: AcceptEncoding,
    compress: &Compress,
    is_head: bool,
    dict: Option<&PageDict>,
    store: Option<&hj_pagecache::PageStore>,
    stored: impl FnOnce() -> Option<Bytes>,
    stored_file: impl FnOnce() -> Option<FileBody>,
) -> Option<Response> {
    // The stored-body resolvers are only invoked when no precompressed variant
    // matches. Plain file-tier identity hits prefer `stored_file` so the
    // transport can stream the immutable HJPC payload range from tmpfs without
    // allocating the body on the heap; dict/derived/fallback paths use `stored`
    // bytes and still fail closed on a missing/corrupt file.
    let encodable = match &entry.prebuilt_headers {
        Some(pb) => pb.stored_encodable_or(|| compress.stored_encodable(&entry.headers)),
        None => compress.stored_encodable(&entry.headers),
    };
    // A body stored as plain zstd (`--page-cache-egress-at-rest-vhosts`) is served as it is to
    // a client that would get zstd and has no zstd variant (a cold entry), with no decode.
    let picked = pick_variant(entry, accept_encoding, compress, encodable);
    let at_rest_zstd = picked.is_none()
        && encodable
        && entry.dict_gen == hj_compress::PLAIN_GENERATION
        && compress
            .priority()
            .iter()
            .copied()
            .find(|enc| accept_encoding.accepts(*enc))
            == Some(Encoding::Zstd);
    let (body, encoding) = match picked {
        Some((encoding, body)) => (HitBody::Bytes(body.clone()), Some(encoding.token())),
        None if at_rest_zstd => (HitBody::Bytes(stored()?), Some(Encoding::Zstd.token())),
        None => {
            // The compress transform skips a ranged File body, so a request it could
            // encode (every Cloudflare request) gets bytes; only a response the
            // transform leaves identity streams the payload range straight from tmpfs.
            let prefer_file = !encodable
                || !compress
                    .priority()
                    .iter()
                    .any(|enc| accept_encoding.accepts(*enc));
            (
                resolve_identity(entry, dict, store, prefer_file, stored, stored_file)?,
                None,
            )
        }
    };
    if body.is_empty() && body_required(entry.status) {
        tracing::error!(
            status = entry.status,
            "page-cache: empty body on hit for a body-required status — failing closed (miss)"
        );
        return None;
    }
    let content_len = body.len();
    // A stored status outside the valid HTTP range can only come from a corrupt persisted/scanned
    // entry; fail CLOSED (degrade to a miss) like every other guard in this function — NOT serve a
    // blank 200 (the discarded real body) that Cloudflare would then pin at its edge. Construct the
    // Response directly (not via the builder) so the header map can be pre-sized — the builder
    // offers no `with_capacity`, so appending ~40 stored headers otherwise reallocates the map
    // several times per hit (the dominant prod path).
    let status = match StatusCode::from_u16(entry.status) {
        Ok(s) => s,
        Err(_) => return None,
    };
    let fresh = match &body {
        HitBody::Fresh(b) if !is_head => Some(hj_core::FreshBody::of(b)),
        _ => None,
    };
    let out_body = if is_head {
        Body::Empty
    } else {
        body.into_body()
    };
    let mut resp = Response::new(out_body);
    if let Some(fresh) = fresh {
        resp.extensions_mut().insert(fresh);
    }
    *resp.status_mut() = status;
    if is_head && encoding.is_none() {
        // The GET's identity body is encoded by the compress transform; this marker
        // lets its bodyless path stamp the same Content-Encoding / ETag / Vary.
        resp.extensions_mut()
            .insert(hj_compress::StaticIdentityLength(content_len as u64));
    }
    let age_sec = entry.age_secs(now);
    let enc_slot = encoding.and_then(|tok| match tok {
        "zstd" => Some((0usize, HeaderValue::from_static("zstd"), Encoding::Zstd)),
        "br" => Some((1usize, HeaderValue::from_static("br"), Encoding::Brotli)),
        "gzip" => Some((2usize, HeaderValue::from_static("gzip"), Encoding::Gzip)),
        _ => None,
    });
    if let (Some(prebuilt), Some((slot, tok_val, enc))) = (&entry.prebuilt_headers, enc_slot) {
        let cached = prebuilt.encoded_map_or(slot, |base| {
            let mut m = base.clone();
            m.insert(HDR_CACHE_STATUS, HeaderValue::from_static("hit"));
            m.insert(CONTENT_ENCODING, tok_val);
            merge_vary_accept_encoding(&mut m);
            let mut tmp = Response::new(Body::Empty);
            *tmp.headers_mut() = m;
            hj_compress::tag_etag_variant(&mut tmp, enc);
            tmp.into_parts().0.headers
        });
        let h = resp.headers_mut();
        *h = cached.clone();
        h.insert(CONTENT_LENGTH, HeaderValue::from(content_len));
        h.insert(AGE, HeaderValue::from(age_sec));
    } else {
        let h = resp.headers_mut();
        if let Some(prebuilt) = &entry.prebuilt_headers {
            *h = prebuilt.map.clone();
        } else {
            // entry.headers + CONTENT_LENGTH/HDR_CACHE_STATUS/AGE (+ optional CONTENT_ENCODING/VARY).
            h.reserve(entry.headers.len() + 5);
            for (k, v) in &entry.headers {
                h.append(k.clone(), v.clone());
            }
        }
        h.insert(CONTENT_LENGTH, HeaderValue::from(content_len));
        h.insert(HDR_CACHE_STATUS, HeaderValue::from_static("hit"));
        h.insert(AGE, HeaderValue::from(age_sec));
        // For a precompressed hit, label the encoding and Vary so the downstream
        // compress transform skips it (it no-ops when Content-Encoding is set) and
        // CF/clients key their own cache per encoding. MERGE into any backend `Vary`
        // (e.g. `Vary: Cookie`) rather than replacing it.
        if let Some(tok) = encoding {
            // The stored tokens are the fixed negotiation set, so the common case needs no
            // per-hit allocation or revalidation.
            let v = match tok {
                "zstd" => Some(HeaderValue::from_static("zstd")),
                "br" => Some(HeaderValue::from_static("br")),
                "gzip" => Some(HeaderValue::from_static("gzip")),
                other => HeaderValue::from_str(other).ok(),
            };
            if let Some(v) = v {
                h.insert(CONTENT_ENCODING, v);
            }
            merge_vary_accept_encoding(h);
            // The stored ETag validates the identity body; the encoded representation needs
            // its own, exactly as the miss path's compress transform labels it (#659).
            let enc = match tok {
                "zstd" => Some(Encoding::Zstd),
                "br" => Some(Encoding::Brotli),
                "gzip" => Some(Encoding::Gzip),
                _ => None,
            };
            match enc {
                Some(enc) => hj_compress::tag_etag_variant(&mut resp, enc),
                None => {
                    resp.headers_mut().remove(ETAG);
                }
            }
        }
    }
    if status == StatusCode::OK && !is_head {
        resp.extensions_mut()
            .insert(super::PageHitMeta::from_shared_key(PageHitSharedKey {
                entry: None,
                age_sec,
            }));
    }
    Some(resp)
}

/// Whether a cached response of this status MUST carry a non-empty body. A 200 must (an empty one
/// would blank the page — either a dict-decode failure or a mis-stored empty render); redirects
/// (3xx) and the bodyless 204 / 205 / 304 legitimately have none. Drives the fail-closed guard so
/// we never serve an empty 200, and the store-path guard so we never cache one.
pub(super) fn body_required(status: u16) -> bool {
    !(status == 204 || status == 205 || status == 304 || (300..=399).contains(&status))
}

/// (dedup) The entry's IDENTITY bytes — decoding the dict-compressed body when `dict_gen != 0`.
/// Returns `None` when a dict-compressed body cannot be decoded (a changed/absent dict, or a
/// corrupt body): the caller then FAILS CLOSED (degrades to a miss) rather than serving the empty
/// bytes as a 200. cache_lookup's generation guard normally catches a gen mismatch first, so this
/// is the belt-and-suspenders layer that guarantees dict-compressed bytes are never served raw.
/// The entry's IDENTITY bytes for an AE-mismatch serve (no stored variant the client
/// accepts). A variant-primary entry ([`CachedResponse::is_derived`]) has NO stored
/// identity — reconstruct it by decoding a stored variant (a standard codec, decodable
/// without the page dict). Otherwise resolve the stored-form body and dict-decode it.
/// `None` ⇒ fail closed (degrade to a miss), never serve empty.
fn resolve_identity(
    entry: &CachedResponse,
    dict: Option<&PageDict>,
    store: Option<&hj_pagecache::PageStore>,
    prefer_file: bool,
    stored: impl FnOnce() -> Option<Bytes>,
    stored_file: impl FnOnce() -> Option<FileBody>,
) -> Option<HitBody> {
    let decode_limit = store
        .map(|store| store.config().max_obj_bytes)
        .unwrap_or(MAX_DECODE);
    if entry.is_derived() {
        return entry
            .variants
            .iter()
            .find_map(|(tok, b)| {
                Encoding::from_token(tok)
                    .and_then(|e| decode_bytes_transient(e, b, decode_limit, entry.body.len()))
            })
            .map(HitBody::Fresh);
    }
    if entry.dict_gen == 0
        && prefer_file
        && let Some(file) = stored_file()
    {
        return Some(HitBody::File(file));
    }
    identity_body(entry, stored, dict, store)
}

/// Whether this body was decoded before, as far as the last 1,024 decodes tell. Most are
/// decoded once, for a client that takes no encoding: their identity goes into a pooled
/// buffer, and only one that is asked for again earns a place in the hot tier.
fn decoded_before(body_id: u64) -> bool {
    use std::sync::atomic::{AtomicU64, Ordering};
    static LAST: [AtomicU64; 1024] = [const { AtomicU64::new(0) }; 1024];
    let slot = body_id.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 54;
    LAST.get(slot as usize)
        .is_some_and(|last| last.swap(body_id, Ordering::Relaxed) == body_id)
}

fn identity_body(
    entry: &CachedResponse,
    stored: impl FnOnce() -> Option<Bytes>,
    dict: Option<&PageDict>,
    store: Option<&hj_pagecache::PageStore>,
) -> Option<HitBody> {
    if entry.dict_gen == 0 {
        return stored().map(HitBody::Bytes);
    }
    // (#311) Decode a body that is asked for again into the tagged hot tier: without this,
    // every AE-mismatch identity serve ran a full-page zstd-dict decode (~50-150us
    // for a large page) on the serving thread.
    let body_id = match &entry.body {
        hj_pagecache::PageBody::File { body_id, .. } => Some(*body_id),
        _ => None,
    };
    if let (Some(id), Some(store)) = (body_id, store) {
        if let Some(warm) = store.hot_identity_get(id) {
            return Some(HitBody::Bytes(warm));
        }
    }
    // Fetched only now: a warm decoded identity above needs no compressed bytes at all.
    let stored = stored()?;
    let decode_limit = store
        .map(|store| store.config().max_obj_bytes)
        .unwrap_or(MAX_DECODE);
    let decode_limit = usize::try_from(decode_limit).unwrap_or(usize::MAX);
    let keep = body_id
        .zip(store)
        .filter(|(body_id, _)| decoded_before(*body_id));
    let decoded = dict.and_then(|d| match keep {
        Some((id, store)) => {
            let identity = Bytes::from(d.decode(stored.as_ref(), decode_limit)?);
            store.hot_identity_put(id, identity.clone());
            Some(HitBody::Bytes(identity))
        }
        None => d
            .decode_transient(stored.as_ref(), decode_limit)
            .map(HitBody::Fresh),
    });
    match decoded {
        Some(identity) => Some(identity),
        None => {
            tracing::error!(
                dict_gen = entry.dict_gen,
                "page-cache: dict decode failed on serve — failing closed (degrade to miss)"
            );
            None
        }
    }
}

/// Add `Accept-Encoding` to the response `Vary`, merging with any existing value rather than
/// clobbering it — mirrors the compress transform so a backend `Vary: Cookie` survives a
/// precompressed cache hit (replacing it would let a shared cache serve the wrong variant).
fn merge_vary_accept_encoding(headers: &mut HeaderMap) {
    // Single pass over the (typically 0–2) Vary lines: detect Accept-Encoding presence and
    // count the lines at once, rather than two separate `get_all().iter()` traversals.
    let mut already = false;
    let mut count = 0usize;
    for v in headers.get_all(VARY).iter() {
        count += 1;
        if v.to_str()
            .map(|s| {
                s.split(',')
                    .any(|t| t.trim().eq_ignore_ascii_case("accept-encoding"))
            })
            .unwrap_or(false)
        {
            already = true;
        }
    }
    if already {
        return;
    }
    // One existing line → fold into it; 0 or 2+ → append a fresh line (multiple `Vary` lines
    // are valid and combine per RFC 9110), since `insert` would drop the others.
    if count == 1 {
        if let Some(existing) = headers.get(VARY).and_then(|v| v.to_str().ok()) {
            const SUFFIX: &[u8] = b", Accept-Encoding";
            let eb = existing.as_bytes();
            let merged_len = eb.len().saturating_add(SUFFIX.len());
            if merged_len <= 256 {
                let mut buf = [0u8; 256];
                if let Some((head, rest)) = buf.split_at_mut_checked(eb.len())
                    && let Some(tail) = rest.get_mut(..SUFFIX.len())
                {
                    head.copy_from_slice(eb);
                    tail.copy_from_slice(SUFFIX);
                    if let Some(slice) = buf.get(..merged_len)
                        && let Ok(hv) = HeaderValue::from_bytes(slice)
                    {
                        headers.insert(VARY, hv);
                        return;
                    }
                }
            } else {
                let mut merged = Vec::with_capacity(merged_len);
                merged.extend_from_slice(eb);
                merged.extend_from_slice(SUFFIX);
                if let Ok(hv) = HeaderValue::from_bytes(&merged) {
                    headers.insert(VARY, hv);
                    return;
                }
            }
        }
    }
    headers.append(VARY, HeaderValue::from_static("Accept-Encoding"));
}

/// Read a zstd frame header without decompressing the cache object.
fn frame_identity_len(
    entry: &CachedResponse,
    store: Option<&hj_pagecache::PageStore>,
) -> Option<u64> {
    let len = |frame: &[u8]| {
        zstd::zstd_safe::get_frame_content_size(frame)
            .ok()
            .flatten()
    };
    if let Some(frame) = entry.body.in_mem() {
        return len(&frame);
    }
    // Zstandard's complete frame header fits in 18 bytes. Read it from the
    // same immutable, validated file the hit would use without loading the body.
    use std::os::unix::fs::FileExt;
    let stored = store?.body_file(entry)?;
    let mut header = [0; 18];
    let bytes = &mut header[..(stored.body_len as usize).min(18)];
    stored.file.read_exact_at(bytes, stored.body_start).ok()?;
    len(bytes)
}

fn selected_coding(
    entry: &CachedResponse,
    accept_encoding: AcceptEncoding,
    compress: &Compress,
    store: Option<&hj_pagecache::PageStore>,
    directory_deflate: impl FnOnce() -> bool,
) -> Option<Option<Encoding>> {
    let wanted = accept_encoding.negotiate(compress.priority());
    let Some(wanted) = wanted else {
        return Some(None);
    };
    let encodable = match &entry.prebuilt_headers {
        Some(pb) => pb.stored_encodable_or(|| compress.stored_encodable(&entry.headers)),
        None => compress.stored_encodable(&entry.headers),
    };
    if encodable {
        if let Some((encoding, _)) = pick_variant(entry, accept_encoding, compress, true) {
            return Some(Some(encoding));
        }
        if entry.dict_gen == hj_compress::PLAIN_GENERATION && wanted == Encoding::Zstd {
            return Some(Some(Encoding::Zstd));
        }
    } else {
        if !directory_deflate()
            || !compress.stored_encodable_with_directory_filter(&entry.headers, true)
        {
            return Some(None);
        }
        // A plain file-tier body prefers the uncompressed ranged file if it
        // opens, but may fall back to buffered bytes. The conditional lookup
        // cannot determine the actual egress coding without resolving it.
        if entry.dict_gen == 0 && matches!(entry.body, hj_pagecache::PageBody::File { .. }) {
            return None;
        }
    }
    if matches!(entry.status, 204 | 206) {
        return Some(None);
    }
    let identity_len = if entry.dict_gen == 0 || entry.is_derived() {
        entry.body.len() as u64
    } else if let Some(head) = &entry.prebuilt_headers {
        head.frame_content_len_or(|| frame_identity_len(entry, store))?
    } else {
        frame_identity_len(entry, store)?
    };
    Some((identity_len >= compress.min_size()).then_some(wanted))
}

/// Evaluate the precondition against the same validator as the selected 2xx
/// hit. An encoded response to a foreign strong ETag has no validator, but
/// the wildcard still matches an existing representation.
pub(super) fn not_modified(
    entry: &CachedResponse,
    now: Instant,
    condition: CachePrecondition<'_>,
    request_path: &str,
    accept_encoding: AcceptEncoding,
    compress: &Compress,
    store: Option<&hj_pagecache::PageStore>,
) -> Option<Response> {
    if !(200..300).contains(&entry.status) || (entry.body.is_empty() && body_required(entry.status))
    {
        return None;
    }
    let coding = selected_coding(entry, accept_encoding, compress, store, || {
        let chain = condition.response_chain;
        if !chain.iter().any(|file| file.has_deflate_filters()) {
            return false;
        }
        let rel = condition.response_rel;
        let basename = rel.rsplit('/').next().unwrap_or("");
        entry
            .headers
            .iter()
            .find_map(|(name, value)| {
                (name == CONTENT_TYPE)
                    .then_some(value)
                    .and_then(|value| value.to_str().ok())
            })
            .is_some_and(|ty| {
                hj_rewrite::Htaccess::deflate_filter_matches(
                    chain.iter().map(std::sync::Arc::as_ref),
                    rel,
                    request_path,
                    basename,
                    ty,
                )
            })
    })?;
    let etag = entry
        .headers
        .iter()
        .find_map(|(name, value)| (name == ETAG).then_some(value));
    let tag = match (etag, coding) {
        (Some(tag), Some(coding)) => encoded_etag(tag, coding),
        (Some(tag), None) => Some(std::borrow::Cow::Borrowed(tag)),
        _ => None,
    };
    let selected_tag = tag.as_deref().and_then(|tag| tag.to_str().ok());
    if !condition
        .headers
        .get_all(http::header::IF_NONE_MATCH)
        .iter()
        .any(|value| {
            value.to_str().is_ok_and(|value| {
                value.trim() == "*"
                    || selected_tag.is_some_and(|tag| hj_core::if_none_match_matches(value, tag))
            })
        })
    {
        return None;
    }

    let mut response = Response::new(Body::Empty);
    *response.status_mut() = StatusCode::NOT_MODIFIED;
    let headers = response.headers_mut();
    for (k, v) in &entry.headers {
        if k == CACHE_CONTROL
            || k == VARY
            || matches!(
                k.as_str(),
                "cloudflare-cdn-cache-control"
                    | "cdn-cache-control"
                    | "cache-tag"
                    | "last-modified"
                    | "expires"
            )
        {
            headers.append(k.clone(), v.clone());
        }
    }
    if let Some(tag) = tag {
        headers.insert(ETAG, tag.into_owned());
    }
    if coding.is_some() {
        merge_vary_accept_encoding(headers);
    }
    headers.insert(AGE, HeaderValue::from(entry.age_secs(now)));
    headers.insert(HDR_CACHE_STATUS, HeaderValue::from_static("hit"));
    Some(response)
}

/// A WEAK ETag derived from the identity body (FNV-1a 64). Weak (`W/`) because the same
/// page is served in multiple encodings (identity / br / gzip), which are
/// semantically-equivalent representations under RFC 7232. Fast + deterministic + changes
/// with content; computed once per cache fill, never per hit.
pub(super) fn weak_etag(bytes: &[u8]) -> String {
    // FNV-1a over 8-byte words: one serial multiply per word instead of per byte. The byte
    // loop ran over every stored body (100+ KiB pages) and showed up in the store's CPU.
    // Multiplying by the odd prime is a bijection, so any single-word change still changes h.
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut words = bytes.chunks_exact(8);
    for word in &mut words {
        h ^= u64::from_le_bytes(word.try_into().expect("chunks_exact(8)"));
        h = h.wrapping_mul(PRIME);
    }
    for &b in words.remainder() {
        h ^= b as u64;
        h = h.wrapping_mul(PRIME);
    }
    format!("W/\"pc{h:016x}\"")
}

/// (PC2) Precompute the variant(s) a hit will serve (see [`fill_encodings`]),
/// so cache hits skip recompression. Only for
/// compressible content types above the compress min size, and kept only if it is
/// actually smaller than the identity body.
///
/// Previously this compressed BOTH brotli AND gzip on every store. Because a hit
/// serves the single variant the requester accepts (brotli first), the other
/// encoding was computed-but-rarely-served — pure wasted CPU + RAM, which a CPU
/// flamegraph showed dominating on a store-heavy (stores ≫ hits) workload. Compute
/// only the one that will be served; a client whose `Accept-Encoding` doesn't match
/// the stored variant still gets correct output via the per-serve compress fallback
/// on the identity body. An empty AE (e.g. an internal SWR refresh that dropped the
/// header) defaults to brotli — accepted by Cloudflare and all modern browsers.
/// The single encoding to precompress+store for a request's `Accept-Encoding`:
/// the server's top priority among what the client accepts, in `DEFAULT_PRIORITY`
/// order (zstd > brotli > gzip). zstd is preferred where accepted — it compresses far
/// faster than brotli at comparable ratio, so it directly cuts the store-path CPU that
/// dominated the flamegraph, and matches what the on-serve path already negotiates.
/// An absent AE (an internal SWR refresh that dropped the header) defaults to brotli:
/// every modern client that accepts zstd also accepts br, so a brotli refresh entry
/// serves the widest set of hit clients without a per-serve fallback. `None` ⇒ the
/// client accepts none of zstd/br/gzip ⇒ store no variant (serve identity).
/// Only the compress transform's enabled codecs are candidates; with brotli
/// disabled the absent-AE default is the top enabled codec instead.
fn store_encoding(accept_encoding: AcceptEncoding, priority: &[Encoding]) -> Option<Encoding> {
    // (#275) An absent/blank header takes the brotli default (the pre-#275
    // check was on the RAW string, so a whitespace-only AE — a shape no real
    // client sends — now also lands here instead of storing nothing; the
    // variant is still only ever SERVED to a client whose AE accepts it).
    if accept_encoding.is_empty() {
        return if priority.contains(&Encoding::Brotli) {
            Some(Encoding::Brotli)
        } else {
            priority.first().copied()
        };
    }
    accept_encoding.negotiate(priority)
}

/// The encodings a variant fill should compute: the first hitter's preferred
/// coding plus — when zstd egress to Cloudflare is forced — zstd. Without the
/// union, a non-zstd first hitter (a deploy-gate curl, a gzip-only monitor)
/// pins the entry's single variant to its own coding, and every subsequent CF
/// hit pays a dict-decode + full recompress for the entry's whole TTL. Under
/// forced zstd egress an internal refresh (no Accept-Encoding, e.g. the tag
/// cache warmer) takes zstd alone: its brotli default could only ever serve a
/// direct client, and each fill zero-filled brotli's ~32 MiB quality-9 hasher.
fn add_encoding_once(encs: &mut Vec<Encoding>, enc: Encoding) {
    if !encs.contains(&enc) {
        encs.push(enc);
    }
}

fn fill_encodings(
    cf_zstd_egress: bool,
    accept_encoding: AcceptEncoding,
    capsule_shell: bool,
    priority: &[Encoding],
    at_rest_zstd: bool,
) -> Vec<Encoding> {
    let mut encs = Vec::with_capacity(if capsule_shell { 3 } else { 2 });
    let internal_refresh = accept_encoding.is_empty();
    if !(cf_zstd_egress && internal_refresh && priority.contains(&Encoding::Zstd))
        && let Some(e) = store_encoding(accept_encoding, priority)
    {
        add_encoding_once(&mut encs, e);
    }
    if cf_zstd_egress && priority.contains(&Encoding::Zstd) {
        add_encoding_once(&mut encs, Encoding::Zstd);
    }
    // Capsule shells also keep a gzip copy for direct gzip-only clients — unless every trusted
    // (Cloudflare) request is forced to zstd, in which case nothing can ever select it.
    if capsule_shell && !cf_zstd_egress && priority.contains(&Encoding::Gzip) {
        add_encoding_once(&mut encs, Encoding::Gzip);
    }
    // A body stored as plain zstd already is the zstd variant (see `build_hit_response`).
    if at_rest_zstd {
        encs.retain(|e| *e != Encoding::Zstd);
    }
    encs
}

/// Levels for the once-per-entry variant fill: a variant is compressed ONCE off
/// the client path and served for the entry's whole TTL, so spend more CPU per
/// byte than the on-the-fly defaults (the same compress-once principle as the
/// dictionary storage, which runs at the configured dict level — default 12,
/// production 6/3 — bounded so a fill burst can't monopolize the capped fill pool).
const FILL_LEVELS: Levels = Levels {
    gzip: 9,
    zstd: 9,
    brotli_q: 9,
    brotli_lgwin: 19,
};

/// Try the denser variant only for normal page-sized public bodies. A strong
/// origin validator may identify exact encoded bytes and keeps its old path.
fn compact_zstd_eligible(headers: &[(http::HeaderName, HeaderValue)], len: usize) -> bool {
    (16 * 1024..=256 * 1024).contains(&len)
        && headers
            .iter()
            .all(|(name, value)| *name != ETAG || value.as_bytes().starts_with(b"W/\""))
}

fn encode_compact_variant(body: &[u8], initial_len: usize) -> Option<Vec<u8>> {
    // Spend less search effort on documents that level 9 compresses less.
    let encoded = if initial_len.saturating_mul(3) >= body.len() {
        encode_compact_zstd_short_search(body)?
    } else {
        encode_bytes(
            Encoding::Zstd,
            body,
            &Levels {
                zstd: 15,
                ..FILL_LEVELS
            },
        )?
    };
    (encoded.len() < initial_len).then_some(encoded)
}

#[derive(Clone, Copy, PartialEq)]
enum ZstdCompaction {
    Off,
    HotPublic,
    Full,
}

fn zstd_compaction() -> ZstdCompaction {
    static COMPACT: std::sync::OnceLock<ZstdCompaction> = std::sync::OnceLock::new();
    *COMPACT.get_or_init(
        || match std::env::var_os("HJ_PAGECACHE_ZSTD_COMPACT_VARIANTS") {
            Some(value) if value == "1" => ZstdCompaction::Full,
            None if cfg!(target_arch = "x86_64") => ZstdCompaction::HotPublic,
            _ => ZstdCompaction::Off,
        },
    )
}

pub(super) fn compact_zstd_enabled() -> bool {
    zstd_compaction() != ZstdCompaction::Off
}

pub(super) fn compact_stored_zstd(
    headers: &[(http::HeaderName, HeaderValue)],
    frame: &[u8],
) -> Option<Bytes> {
    let body = decode_bytes_bounded(Encoding::Zstd, frame, 256 * 1024)?;
    if !compact_zstd_eligible(headers, body.len()) {
        return None;
    }
    let mut encoded = encode_compact_variant(&body, frame.len())?;
    encoded.shrink_to_fit();
    Some(Bytes::from(encoded))
}

fn encode_fill_variant(enc: Encoding, body: &[u8], compact_zstd: bool) -> Option<Vec<u8>> {
    let baseline = encode_bytes(enc, body, &FILL_LEVELS)?;
    if compact_zstd
        && enc == Encoding::Zstd
        && let Some(encoded) = encode_compact_variant(body, baseline.len())
    {
        return Some(encoded);
    }
    Some(baseline)
}

/// (PC2-lazy) Cheap predicate — could this body plausibly yield a useful precompressed variant
/// for `accept_encoding`? Mirrors [`precompress_variants`]'s early-outs WITHOUT compressing, so
/// the on-first-hit variant fill is spawned only when a variant could actually help (never for a
/// too-small, incompressible-type, already-encoded, or non-compressing-AE request). The body may
/// still turn out not to shrink under compression — the fill marks the entry filled either way,
/// so it runs at most once. Single-sources the gate `precompress_variants` applies.
pub(super) fn eligible_for_variants(
    state: &ServerState,
    headers: &[(http::HeaderName, HeaderValue)],
    body_len: usize,
    accept_encoding: AcceptEncoding,
    capsule_shell: bool,
    at_rest_zstd: bool,
) -> bool {
    if (body_len as u64) < state.compress.min_size() {
        return false;
    }
    // The transform's own gate: compression on, a compressible type, no `no-transform`, and
    // (#C) no Content-Encoding still on the stored body (cache_store strips it) — compressing
    // an already-compressed body produces gzip-of-gzip junk.
    if !state.compress.stored_encodable(headers) {
        return false;
    }
    !fill_encodings(
        state.compress.cf_send_zstd(),
        accept_encoding,
        capsule_shell,
        state.compress.priority(),
        at_rest_zstd,
    )
    .is_empty()
}

pub(super) fn precompress_variants(
    state: &ServerState,
    headers: &[(http::HeaderName, HeaderValue)],
    body: &Bytes,
    accept_encoding: AcceptEncoding,
    capsule_shell: bool,
    at_rest_zstd: bool,
    compact_now: bool,
) -> Vec<(String, Bytes)> {
    if !eligible_for_variants(
        state,
        headers,
        body.len(),
        accept_encoding,
        capsule_shell,
        at_rest_zstd,
    ) {
        return Vec::new();
    }
    let compact_zstd = !capsule_shell
        && compact_zstd_eligible(headers, body.len())
        && zstd_compaction() == ZstdCompaction::Full
        && compact_now;
    fill_encodings(
        state.compress.cf_send_zstd(),
        accept_encoding,
        capsule_shell,
        state.compress.priority(),
        at_rest_zstd,
    )
    .into_iter()
    .filter_map(|enc| match encode_fill_variant(enc, body, compact_zstd) {
        Some(mut encoded) if encoded.len() < body.len() => {
            // Stored for the entry's whole TTL: exact-size it, or the encoder's
            // growth/compress-bound capacity pins an identity-scale block per variant
            // (the dict.rs::encode shrink note — same cold-block swap mechanism).
            encoded.shrink_to_fit();
            Some((enc.token().to_string(), Bytes::from(encoded)))
        }
        _ => None,
    })
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use hj_compress::DEFAULT_PRIORITY;
    use hj_pagecache::{PageBody, PageScope, PageStore, StoreConfig};
    use http::header::CONTENT_TYPE;
    use std::time::Duration;

    #[test]
    fn compact_zstd_variant_preserves_identity_and_never_grows() {
        let source = b"<p>Example cached article with repeated sections</p>".repeat(1024);
        let old = encode_fill_variant(Encoding::Zstd, &source, false).unwrap();
        let new = encode_fill_variant(Encoding::Zstd, &source, true).unwrap();
        assert!(new.len() <= old.len());
        assert_eq!(
            hj_compress::decode_bytes(Encoding::Zstd, &new).unwrap(),
            source
        );
        assert!(compact_zstd_eligible(&[], source.len()));
        assert!(compact_zstd_eligible(
            &[(ETAG, HeaderValue::from_static("W/\"page\""))],
            source.len()
        ));
        assert!(!compact_zstd_eligible(
            &[(ETAG, HeaderValue::from_static("\"page\""))],
            source.len()
        ));
        assert!(!compact_zstd_eligible(&[], 256 * 1024 + 1));
    }

    // F16: the single-pass rewrite must keep the original fold/append semantics — never clobber
    // an existing Vary, and combine multiple Vary lines per RFC 9110.
    #[test]
    fn merge_vary_accept_encoding_semantics() {
        // No Vary → appends a fresh Accept-Encoding line.
        let mut h = HeaderMap::new();
        merge_vary_accept_encoding(&mut h);
        let vals: Vec<_> = h.get_all(VARY).iter().collect();
        assert_eq!(vals.len(), 1);
        assert_eq!(vals[0].to_str().unwrap(), "Accept-Encoding");

        // One existing line → fold into it (Cookie survives).
        let mut h = HeaderMap::new();
        h.insert(VARY, HeaderValue::from_static("Cookie"));
        merge_vary_accept_encoding(&mut h);
        let vals: Vec<_> = h.get_all(VARY).iter().collect();
        assert_eq!(vals.len(), 1);
        assert_eq!(vals[0].to_str().unwrap(), "Cookie, Accept-Encoding");

        // Already present (case-insensitive) → no change, no duplicate.
        let mut h = HeaderMap::new();
        h.insert(VARY, HeaderValue::from_static("cookie, accept-encoding"));
        merge_vary_accept_encoding(&mut h);
        assert_eq!(h.get_all(VARY).iter().count(), 1);

        // 2+ existing lines, AE absent → append a new line, keep the others.
        let mut h = HeaderMap::new();
        h.append(VARY, HeaderValue::from_static("Cookie"));
        h.append(VARY, HeaderValue::from_static("User-Agent"));
        merge_vary_accept_encoding(&mut h);
        let vals: Vec<String> = h
            .get_all(VARY)
            .iter()
            .map(|v| v.to_str().unwrap().to_string())
            .collect();
        assert_eq!(vals, vec!["Cookie", "User-Agent", "Accept-Encoding"]);
    }

    fn entry_with_variants(body: &[u8], variants: &[(&str, &[u8])]) -> CachedResponse {
        CachedResponse {
            status: 200,
            identity: "id".into(),
            headers: vec![(CONTENT_TYPE, HeaderValue::from_static("text/html"))],
            prebuilt_headers: None,
            body: PageBody::InMem(Bytes::copy_from_slice(body)),
            variants: variants
                .iter()
                .map(|(t, b)| (t.to_string(), Bytes::copy_from_slice(b)))
                .collect(),
            variants_filled: !variants.is_empty(),
            dict_gen: 0,
            tags: vec![],
            vary_cookie_name: String::new(),
            vary_value: String::new(),
            scope: PageScope::Public,
            stored_at: Instant::now(),
            ttl: Duration::from_secs(60),
            swr: Duration::ZERO,
            sie: Duration::ZERO,
        }
    }

    /// (--page-cache-egress-at-rest-vhosts) A plain-zstd body serves a zstd client as stored and
    /// any other client its decoded identity; no zstd variant is ever filled for it.
    #[test]
    fn a_plain_zstd_body_serves_zstd_as_stored_and_decodes_for_others() {
        let identity = b"<p>at rest as plain zstd</p>".repeat(300);
        let zstd = zstd::bulk::compress(&identity, 3).unwrap();
        let mut e = entry_with_variants(&zstd, &[]);
        e.dict_gen = hj_compress::PLAIN_GENERATION;
        let plain = hj_compress::PageDict::plain(3);
        let now = Instant::now();
        let stored = Bytes::from(zstd.clone());

        let r = build_hit_response(
            &e,
            now,
            AcceptEncoding::parse("gzip, br, zstd"),
            &Compress::default(),
            false,
            Some(&plain),
            None,
            || Some(stored.clone()),
            || None,
        )
        .expect("zstd hit");
        assert_eq!(r.headers().get(CONTENT_ENCODING).unwrap(), "zstd");
        assert_eq!(
            r.headers().get(CONTENT_LENGTH).unwrap(),
            zstd.len().to_string().as_str()
        );
        match r.body() {
            Body::Full(b) => assert_eq!(b.as_ptr(), stored.as_ptr(), "the stored bytes, no copy"),
            _ => panic!("expected a full body"),
        }

        for ae in ["gzip", "br", ""] {
            let r = build_hit_response(
                &e,
                now,
                AcceptEncoding::parse(ae),
                &Compress::default(),
                false,
                Some(&plain),
                None,
                || Some(stored.clone()),
                || None,
            )
            .expect("identity hit");
            assert!(r.headers().get(CONTENT_ENCODING).is_none(), "{ae}");
            match r.body() {
                Body::Full(b) => assert_eq!(b.as_ref(), identity.as_slice(), "{ae}"),
                _ => panic!("expected a full body"),
            }
        }

        // Once a hot entry has its in-RAM zstd variant, that variant wins.
        let mut hot = e.clone();
        hot.variants = vec![("zstd".into(), Bytes::from_static(b"filled variant"))];
        let r = build_hit_response(
            &hot,
            now,
            AcceptEncoding::parse("zstd"),
            &Compress::default(),
            false,
            Some(&plain),
            None,
            || panic!("the stored body is not read when a variant serves"),
            || None,
        )
        .expect("variant hit");
        match r.body() {
            Body::Full(b) => assert_eq!(b.as_ref(), b"filled variant"),
            _ => panic!("expected a full body"),
        }

        assert!(
            fill_encodings(
                true,
                AcceptEncoding::parse("zstd"),
                false,
                DEFAULT_PRIORITY,
                true
            )
            .is_empty(),
            "a Cloudflare hit on a cold entry needs no fill"
        );
        assert_eq!(
            fill_encodings(
                false,
                AcceptEncoding::parse("br"),
                false,
                DEFAULT_PRIORITY,
                true
            ),
            vec![Encoding::Brotli]
        );
    }

    #[test]
    fn pick_variant_honours_server_priority_and_client_accept() {
        let e = entry_with_variants(b"identity-body", &[("br", b"BR"), ("gzip", b"GZ")]);
        assert_eq!(
            pick_variant(
                &e,
                AcceptEncoding::parse("br, gzip"),
                &Compress::default(),
                true
            )
            .unwrap()
            .0
            .token(),
            "br"
        ); // brotli preferred
        assert_eq!(
            pick_variant(
                &e,
                AcceptEncoding::parse("gzip"),
                &Compress::default(),
                true
            )
            .unwrap()
            .0
            .token(),
            "gzip"
        ); // only gzip accepted
        assert!(pick_variant(&e, AcceptEncoding::parse(""), &Compress::default(), true).is_none()); // identity request
        assert!(
            pick_variant(
                &e,
                AcceptEncoding::parse("identity"),
                &Compress::default(),
                true
            )
            .is_none()
        );
        // No variants stored ⇒ always identity.
        assert!(
            pick_variant(
                &entry_with_variants(b"x", &[]),
                AcceptEncoding::parse("br, gzip"),
                &Compress::default(),
                true,
            )
            .is_none()
        );
    }

    #[test]
    fn fill_encodings_unions_first_hitter_with_cf_zstd() {
        // A gzip-only first hitter must not pin the entry's only variant to gzip
        // when zstd egress to CF is forced — later CF hits would recompress every
        // serve for the whole TTL.
        assert_eq!(
            fill_encodings(
                true,
                AcceptEncoding::parse("gzip"),
                false,
                DEFAULT_PRIORITY,
                false
            ),
            vec![Encoding::Gzip, Encoding::Zstd]
        );
        // Already-zstd hitter: no duplicate.
        assert_eq!(
            fill_encodings(
                true,
                AcceptEncoding::parse("zstd, br, gzip"),
                false,
                DEFAULT_PRIORITY,
                false
            ),
            vec![Encoding::Zstd]
        );
        // Empty AE (internal refresh, e.g. the tag cache warmer) under CF egress fills
        // zstd alone: a brotli variant could only serve a direct client.
        assert_eq!(
            fill_encodings(
                true,
                AcceptEncoding::parse(""),
                false,
                DEFAULT_PRIORITY,
                false
            ),
            vec![Encoding::Zstd]
        );
        assert_eq!(
            fill_encodings(
                true,
                AcceptEncoding::parse(""),
                true,
                DEFAULT_PRIORITY,
                false
            ),
            vec![Encoding::Zstd]
        );
        // Without CF egress an internal refresh keeps the brotli default.
        assert_eq!(
            fill_encodings(
                false,
                AcceptEncoding::parse(""),
                false,
                DEFAULT_PRIORITY,
                false
            ),
            vec![Encoding::Brotli]
        );
        // identity-only client alone yields nothing — but CF egress still fills zstd.
        assert_eq!(
            fill_encodings(
                true,
                AcceptEncoding::parse("identity"),
                false,
                DEFAULT_PRIORITY,
                false
            ),
            vec![Encoding::Zstd]
        );
        // Without CF zstd egress: first hitter's coding only, as before.
        assert_eq!(
            fill_encodings(
                false,
                AcceptEncoding::parse("gzip"),
                false,
                DEFAULT_PRIORITY,
                false
            ),
            vec![Encoding::Gzip]
        );
        assert_eq!(
            fill_encodings(
                false,
                AcceptEncoding::parse("identity"),
                false,
                DEFAULT_PRIORITY,
                false
            ),
            Vec::<Encoding>::new()
        );
    }

    #[test]
    fn fill_encodings_adds_gzip_for_capsule_shells_unless_cf_forces_zstd() {
        assert_eq!(
            fill_encodings(
                true,
                AcceptEncoding::parse("zstd, br, gzip"),
                true,
                DEFAULT_PRIORITY,
                false
            ),
            vec![Encoding::Zstd],
            "with forced zstd egress no request can select a gzip variant"
        );
        assert_eq!(
            fill_encodings(
                false,
                AcceptEncoding::parse("br, gzip"),
                true,
                DEFAULT_PRIORITY,
                false
            ),
            vec![Encoding::Brotli, Encoding::Gzip]
        );
        assert_eq!(
            fill_encodings(
                false,
                AcceptEncoding::parse("identity"),
                true,
                DEFAULT_PRIORITY,
                false
            ),
            vec![Encoding::Gzip]
        );
    }

    #[test]
    fn store_encoding_picks_one_by_server_priority() {
        // zstd wins when accepted (top server priority, regardless of client order) —
        // cheapest to compress, so it cuts the store-path CPU the most.
        assert_eq!(
            store_encoding(AcceptEncoding::parse("zstd, br, gzip"), DEFAULT_PRIORITY),
            Some(Encoding::Zstd)
        );
        assert_eq!(
            store_encoding(AcceptEncoding::parse("gzip, br, zstd"), DEFAULT_PRIORITY),
            Some(Encoding::Zstd)
        );
        assert_eq!(
            store_encoding(AcceptEncoding::parse("zstd"), DEFAULT_PRIORITY),
            Some(Encoding::Zstd)
        );
        // No zstd: brotli preferred over gzip (server priority, not client order).
        assert_eq!(
            store_encoding(AcceptEncoding::parse("br, gzip"), DEFAULT_PRIORITY),
            Some(Encoding::Brotli)
        );
        assert_eq!(
            store_encoding(AcceptEncoding::parse("gzip, br"), DEFAULT_PRIORITY),
            Some(Encoding::Brotli)
        );
        assert_eq!(
            store_encoding(AcceptEncoding::parse("gzip, deflate, br"), DEFAULT_PRIORITY),
            Some(Encoding::Brotli)
        );
        // gzip-only client -> gzip (the one variant that will actually be served).
        assert_eq!(
            store_encoding(AcceptEncoding::parse("gzip"), DEFAULT_PRIORITY),
            Some(Encoding::Gzip)
        );
        assert_eq!(
            store_encoding(AcceptEncoding::parse("gzip, deflate"), DEFAULT_PRIORITY),
            Some(Encoding::Gzip)
        );
        // Empty AE (SWR refresh dropped the header) -> brotli (widest modern coverage).
        assert_eq!(
            store_encoding(AcceptEncoding::parse(""), DEFAULT_PRIORITY),
            Some(Encoding::Brotli)
        );
        // Accepts none of zstd/br/gzip -> no variant (serve identity).
        assert_eq!(
            store_encoding(AcceptEncoding::parse("identity"), DEFAULT_PRIORITY),
            None
        );
        assert_eq!(
            store_encoding(AcceptEncoding::parse("deflate"), DEFAULT_PRIORITY),
            None
        );
    }

    #[test]
    fn pick_variant_never_invents_a_missing_encoding() {
        // Only gzip stored: a br-only client must NOT be handed br — it falls back.
        let e = entry_with_variants(b"identity-body", &[("gzip", b"GZ")]);
        assert!(
            pick_variant(&e, AcceptEncoding::parse("br"), &Compress::default(), true).is_none(),
            "must not serve a non-existent br variant"
        );
        assert_eq!(
            pick_variant(
                &e,
                AcceptEncoding::parse("br, gzip"),
                &Compress::default(),
                true
            )
            .unwrap()
            .0
            .token(),
            "gzip"
        );
    }

    #[test]
    fn variant_hit_relabels_strong_etag_like_the_miss_path() {
        // #659: the stored strong ETag validates the identity body only.
        let hit = |etag: &'static str, ae: &str| {
            let mut e = entry_with_variants(b"identity-body", &[("zstd", b"ZS")]);
            e.headers.push((ETAG, HeaderValue::from_static(etag)));
            build_hit_response(
                &e,
                Instant::now(),
                AcceptEncoding::parse(ae),
                &Compress::default(),
                false,
                None,
                None,
                || e.body.in_mem(),
                || None,
            )
            .unwrap()
        };
        assert_eq!(hit("\"1-2-3;;;\"", "zstd").headers()[ETAG], "\"1-2-3;zs\"");
        assert!(!hit("\"abc\"", "zstd").headers().contains_key(ETAG));
        assert_eq!(hit("W/\"pc1\"", "zstd").headers()[ETAG], "W/\"pc1\"");
        assert_eq!(hit("\"1-2-3;;;\"", "").headers()[ETAG], "\"1-2-3;;;\"");
    }

    #[test]
    fn build_hit_labels_variant_and_falls_back_to_identity() {
        let e = entry_with_variants(b"identity-body", &[("br", b"BR-bytes")]);
        let now = Instant::now();
        // Brotli client: serve the br variant, labeled, with Vary.
        let r = build_hit_response(
            &e,
            now,
            AcceptEncoding::parse("br"),
            &Compress::default(),
            false,
            None,
            None,
            || e.body.in_mem(),
            || None,
        )
        .unwrap();
        assert_eq!(r.headers().get(CONTENT_ENCODING).unwrap(), "br");
        assert!(r.headers().get(VARY).is_some());
        assert_eq!(r.headers().get(CONTENT_LENGTH).unwrap(), "8"); // "BR-bytes"
        // Identity client: no encoding, identity body length.
        let r2 = build_hit_response(
            &e,
            now,
            AcceptEncoding::parse(""),
            &Compress::default(),
            false,
            None,
            None,
            || e.body.in_mem(),
            || None,
        )
        .unwrap();
        assert!(r2.headers().get(CONTENT_ENCODING).is_none());
        assert_eq!(r2.headers().get(CONTENT_LENGTH).unwrap(), "13"); // "identity-body"
    }

    #[test]
    fn derived_entry_reconstructs_identity_losslessly_from_variant() {
        // VARIANT-PRIMARY: an entry whose identity body was dropped serves the stored
        // variant directly when the client accepts it, and reconstructs the EXACT identity
        // from that variant for an AE-mismatch client — never consulting a stored-form body
        // (the closure returns None, as it would for a real derived entry).
        let identity: &[u8] =
            b"<html><body>variant-primary lossless body; repeated repeated repeated repeated</body></html>";
        let zstd = encode_bytes(Encoding::Zstd, identity, &Levels::default()).expect("zstd encode");
        let mut e = entry_with_variants(identity, &[("zstd", zstd.as_slice())]);
        e.body = PageBody::Derived {
            identity_len: identity.len() as u32,
        };
        e.dict_gen = 0;
        assert!(e.is_derived());
        let now = Instant::now();

        // (a) zstd client: the stored variant is served directly (no reconstruction).
        let r = build_hit_response(
            &e,
            now,
            AcceptEncoding::parse("zstd"),
            &Compress::default(),
            false,
            None,
            None,
            || None,
            || None,
        )
        .expect("zstd hit");
        assert_eq!(r.headers().get(CONTENT_ENCODING).unwrap(), "zstd");
        match r.body() {
            Body::Full(b) => assert_eq!(
                b.as_ref(),
                zstd.as_slice(),
                "serves the stored zstd variant"
            ),
            _ => panic!("expected a full body"),
        }

        // (b) gzip client, only a zstd variant stored: reconstruct the identity from the
        // zstd variant — byte-for-byte, no Content-Encoding.
        let r2 = build_hit_response(
            &e,
            now,
            AcceptEncoding::parse("gzip"),
            &Compress::default(),
            false,
            None,
            None,
            || None,
            || None,
        )
        .expect("identity hit");
        assert!(r2.headers().get(CONTENT_ENCODING).is_none());
        assert_eq!(
            r2.headers().get(CONTENT_LENGTH).unwrap(),
            identity.len().to_string().as_str()
        );
        match r2.body() {
            Body::Full(b) => assert_eq!(b.as_ref(), identity, "identity reconstructed losslessly"),
            _ => panic!("expected a full body"),
        }
    }

    #[test]
    fn dict_hit_uses_the_page_cache_object_cap() {
        let identity = vec![b'x'; (MAX_DECODE + 1) as usize];
        let dict = PageDict::new(b"repeated html body dictionary ".repeat(32), 1)
            .expect("non-empty dictionary");
        let compressed = dict.encode(&identity).expect("dict encode");
        assert!(
            dict.decode(&compressed, MAX_DECODE as usize).is_none(),
            "the generic decoder ceiling reproduces the old failed-hit path"
        );

        let store = PageStore::new(StoreConfig {
            max_obj_bytes: identity.len() as u64,
            ..StoreConfig::default()
        });
        let mut entry = entry_with_variants(&identity, &[]);
        entry.body = PageBody::InMem(Bytes::from(compressed.clone()));
        entry.dict_gen = dict.generation();

        let response = build_hit_response(
            &entry,
            Instant::now(),
            AcceptEncoding::parse(""),
            &Compress::default(),
            false,
            Some(&dict),
            Some(&store),
            || Some(Bytes::from(compressed)),
            || None,
        )
        .expect("a configured-valid large cache object remains a hit");
        assert_eq!(
            response.headers().get(CONTENT_LENGTH).unwrap(),
            identity.len().to_string().as_str()
        );
        match response.body() {
            Body::Full(body) => assert_eq!(body.as_ref(), identity),
            _ => panic!("expected a decoded full body"),
        }
    }

    #[test]
    fn build_hit_head_keeps_length_but_empties_body() {
        let e = entry_with_variants(b"identity-body", &[("br", b"BR-bytes")]);
        let now = Instant::now();
        // HEAD selects the same (br) representation a GET would — Content-Length / encoding
        // match — but the body is empty.
        let r = build_hit_response(
            &e,
            now,
            AcceptEncoding::parse("br"),
            &Compress::default(),
            true,
            None,
            None,
            || e.body.in_mem(),
            || None,
        )
        .unwrap();
        assert_eq!(r.headers().get(CONTENT_ENCODING).unwrap(), "br");
        assert_eq!(r.headers().get(CONTENT_LENGTH).unwrap(), "8");
        assert!(
            matches!(r.body(), Body::Empty),
            "HEAD hit must have an empty body"
        );
        // Identity HEAD: identity length, empty body.
        let r2 = build_hit_response(
            &e,
            now,
            AcceptEncoding::parse(""),
            &Compress::default(),
            true,
            None,
            None,
            || e.body.in_mem(),
            || None,
        )
        .unwrap();
        assert_eq!(r2.headers().get(CONTENT_LENGTH).unwrap(), "13");
        assert!(matches!(r2.body(), Body::Empty));
    }

    #[test]
    fn identity_hit_can_use_file_body_without_materializing_bytes() {
        let e = entry_with_variants(b"identity-body", &[]);
        let r = build_hit_response(
            &e,
            Instant::now(),
            AcceptEncoding::parse(""),
            &Compress::default(),
            false,
            None,
            None,
            || -> Option<Bytes> { panic!("identity bytes should not be materialized") },
            || {
                Some(FileBody {
                    path: "/tmp/hjpc-test.pc".into(),
                    file: None,
                    len: 4096,
                    range: Some((128, 140)),
                    cached: None,
                })
            },
        )
        .unwrap();

        assert_eq!(r.headers().get(CONTENT_LENGTH).unwrap(), "13");
        match r.body() {
            Body::File(f) => {
                assert_eq!(f.path, std::path::PathBuf::from("/tmp/hjpc-test.pc"));
                assert_eq!(f.len, 4096);
                assert_eq!(f.range, Some((128, 140)));
                assert!(f.cached.is_none());
            }
            _ => panic!("identity hit should stay file-backed"),
        }
    }

    /// #495: the compress transform skips a ranged File body, so a client that accepts
    /// compression must get identity BYTES when no stored variant matches, not the file range
    /// (which used to reach Cloudflare uncompressed on the first hit of an identity-file entry).
    #[test]
    fn compressing_client_gets_identity_bytes_not_a_file_range() {
        let e = entry_with_variants(b"identity-body", &[]);
        let r = build_hit_response(
            &e,
            Instant::now(),
            AcceptEncoding::parse("zstd, gzip"),
            &Compress::default(),
            false,
            None,
            None,
            || Some(Bytes::from_static(b"identity-body")),
            || -> Option<FileBody> { panic!("a compressing client must not get the file range") },
        )
        .unwrap();
        assert!(matches!(r.body(), Body::Full(b) if b.as_ref() == b"identity-body"));
        assert!(r.headers().get(CONTENT_ENCODING).is_none());
    }

    #[test]
    fn precompressed_hit_merges_into_backend_vary() {
        // The stored entry carries a backend `Vary: Cookie`; a precompressed hit must KEEP it
        // and add Accept-Encoding, not clobber it (clobbering would let a shared cache serve
        // the wrong cookie variant).
        let mut e = entry_with_variants(b"identity-body", &[("br", b"BR-bytes")]);
        e.headers.push((VARY, HeaderValue::from_static("Cookie")));
        let r = build_hit_response(
            &e,
            Instant::now(),
            AcceptEncoding::parse("br"),
            &Compress::default(),
            false,
            None,
            None,
            || e.body.in_mem(),
            || None,
        )
        .unwrap();
        let varies: Vec<String> = r
            .headers()
            .get_all(VARY)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|s| s.split(',').map(|t| t.trim().to_ascii_lowercase()))
            .collect();
        assert!(
            varies.iter().any(|t| t == "cookie"),
            "backend Vary: Cookie must survive"
        );
        assert!(
            varies.iter().any(|t| t == "accept-encoding"),
            "Accept-Encoding must be added"
        );
    }

    #[test]
    fn invalid_stored_status_fails_closed() {
        // Regression (#5): a stored status outside the valid HTTP range (only reachable via a
        // corrupt persisted/scanned entry) must degrade to a MISS, not serve a blank 200 with the
        // real body discarded — which Cloudflare would then pin at its edge for the TTL.
        let mut e = entry_with_variants(b"real-body-bytes", &[]);
        e.status = 1000; // StatusCode::from_u16 rejects values > 999
        let got = build_hit_response(
            &e,
            Instant::now(),
            AcceptEncoding::parse(""),
            &Compress::default(),
            false,
            None,
            None,
            || e.body.in_mem(),
            || None,
        );
        assert!(
            got.is_none(),
            "an unparseable stored status must fail closed (miss), not an empty 200"
        );
    }

    #[test]
    fn build_hit_fails_closed_on_dict_decode_failure() {
        // A dict-compressed entry whose dict can't decode it (here: no dict supplied) must NOT
        // serve empty bytes as a 200 — build_hit_response returns None so the caller re-renders.
        let mut e = entry_with_variants(b"unused-raw-dict-bytes", &[]);
        e.dict_gen = 42; // tagged dict-compressed
        assert!(
            build_hit_response(
                &e,
                Instant::now(),
                AcceptEncoding::parse(""),
                &Compress::default(),
                false,
                None,
                None,
                || e.body.in_mem(),
                || None,
            )
            .is_none(),
            "dict decode failure must fail closed (None), never serve an empty 200"
        );
    }

    /// A warm decoded identity must be served without reading the stored (dict-compressed)
    /// form at all: that read is a hot-tier promotion or a tmpfs read the serve never needs.
    #[test]
    fn warm_decoded_identity_skips_the_stored_body() {
        let dir = std::env::temp_dir().join(format!(
            "hj-hit-identity-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut cfg = hj_pagecache::StoreConfig::default();
        cfg.store_path = Some(dir.clone());
        cfg.hot_mem_bytes = 1 << 20;
        let store = hj_pagecache::PageStore::new(cfg);
        let mut e = entry_with_variants(b"unused", &[]);
        e.dict_gen = 42;
        e.body = PageBody::File {
            path: std::sync::Arc::from(dir.join("unused").as_path()),
            len: 6,
            disk_total: 6,
            body_id: 7,
        };
        store.hot_identity_put(7, Bytes::from_static(b"identity"));
        let identity = identity_body(
            &e,
            || panic!("the stored body was fetched although the decoded identity was warm"),
            None,
            Some(&store),
        );
        assert!(matches!(identity, Some(HitBody::Bytes(b)) if b == "identity"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_decoded_identity_is_kept_only_when_it_is_asked_for_again() {
        let dir = std::env::temp_dir().join(format!("hj-identity-twice-{}", std::process::id()));
        let mut cfg = hj_pagecache::StoreConfig::default();
        cfg.store_path = Some(dir.clone());
        cfg.hot_mem_bytes = 1 << 20;
        let store = hj_pagecache::PageStore::new(cfg);
        let identity = b"<p>decoded for one client</p>".repeat(200);
        let dict = PageDict::new(b"<p>decoded for ".repeat(32), 1).unwrap();
        let stored = Bytes::from(dict.encode(&identity).unwrap());
        // No other test decodes this body id.
        let body_id = 0x5EED_0001;
        let mut e = entry_with_variants(b"unused", &[]);
        e.dict_gen = dict.generation();
        e.body = PageBody::File {
            path: std::sync::Arc::from(dir.join("unused").as_path()),
            len: stored.len() as u32,
            disk_total: stored.len() as u32,
            body_id,
        };
        let decode = || identity_body(&e, || Some(stored.clone()), Some(&dict), Some(&store));

        assert!(matches!(decode(), Some(HitBody::Fresh(b)) if b == identity));
        assert!(store.hot_identity_get(body_id).is_none());
        assert!(matches!(decode(), Some(HitBody::Bytes(b)) if b == identity));
        assert!(
            store
                .hot_identity_get(body_id)
                .is_some_and(|b| b == identity)
        );

        // The response budget has to be charged for a body made for one response.
        let respond = |is_head| {
            build_hit_response(
                &e,
                Instant::now(),
                AcceptEncoding::parse(""),
                &Compress::default(),
                is_head,
                Some(&dict),
                None,
                || Some(stored.clone()),
                || None,
            )
            .unwrap()
        };
        let get = respond(false);
        let mark = get.extensions().get::<hj_core::FreshBody>().copied();
        let Body::Full(body) = get.into_body() else {
            panic!("an identity body is sent whole");
        };
        assert!(mark.is_some_and(|mark| mark.names(&body)));
        assert!(
            respond(true)
                .extensions()
                .get::<hj_core::FreshBody>()
                .is_none()
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn build_hit_fails_closed_on_empty_200() {
        // An empty-bodied 200 (a mis-stored render) must never be served — it would blank the page.
        let e = entry_with_variants(b"", &[]);
        assert!(
            build_hit_response(
                &e,
                Instant::now(),
                AcceptEncoding::parse(""),
                &Compress::default(),
                false,
                None,
                None,
                || e.body.in_mem(),
                || None,
            )
            .is_none(),
            "empty 200 must fail closed"
        );
    }

    #[test]
    fn build_hit_allows_empty_redirect_body() {
        // A 301 legitimately has no body — it must still be served (Location carries the redirect).
        let mut e = entry_with_variants(b"", &[]);
        e.status = 301;
        e.headers = vec![(
            http::header::LOCATION,
            HeaderValue::from_static("https://x/"),
        )];
        let r = build_hit_response(
            &e,
            Instant::now(),
            AcceptEncoding::parse(""),
            &Compress::default(),
            false,
            None,
            None,
            || e.body.in_mem(),
            || None,
        );
        assert!(
            r.is_some(),
            "an empty-bodied 301 is legitimate and must be served"
        );
        assert_eq!(r.unwrap().status(), 301);
    }

    #[test]
    fn body_required_only_for_content_statuses() {
        assert!(body_required(200));
        assert!(!body_required(301));
        assert!(!body_required(304));
        assert!(!body_required(204));
        assert!(!body_required(205)); // Reset Content — bodyless per RFC 9110 §15.3.6
    }

    #[test]
    fn weak_etag_is_deterministic_and_content_sensitive() {
        assert_eq!(weak_etag(b"hello world"), weak_etag(b"hello world"));
        assert_ne!(weak_etag(b"hello world"), weak_etag(b"hello worle"));
        assert!(weak_etag(b"x").starts_with("W/\"pc"));
        // Every byte position (word bodies and the tail) and every bit must reach the tag.
        let base = b"0123456789abcdefXYZ".to_vec();
        let tag = weak_etag(&base);
        for i in 0..base.len() {
            for bit in 0..8 {
                let mut changed = base.clone();
                changed[i] ^= 1 << bit;
                assert_ne!(weak_etag(&changed), tag, "byte {i} bit {bit}");
            }
        }
    }

    #[test]
    fn not_modified_carries_validators_not_body() {
        let mut e = entry_with_variants(b"<html>...</html>", &[]);
        e.headers = vec![
            (ETAG, HeaderValue::from_static("W/\"pcabc\"")),
            (
                CACHE_CONTROL,
                HeaderValue::from_static("public, s-maxage=600"),
            ),
            (CONTENT_TYPE, HeaderValue::from_static("text/html")),
            (
                http::HeaderName::from_static("cache-tag"),
                HeaderValue::from_static("thread-123"),
            ),
            (
                http::HeaderName::from_static("cdn-cache-control"),
                HeaderValue::from_static("public, max-age=600"),
            ),
            (
                http::header::LAST_MODIFIED,
                HeaderValue::from_static("Sun, 29 Nov 2026 10:00:00 GMT"),
            ),
        ];
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::IF_NONE_MATCH,
            HeaderValue::from_static("W/\"pcabc\""),
        );
        let r = not_modified(
            &e,
            Instant::now(),
            CachePrecondition {
                headers: &headers,
                response_chain: &[],
                response_rel: "",
            },
            "/",
            AcceptEncoding::parse(""),
            &Compress::default(),
            None,
        )
        .unwrap();
        assert_eq!(r.status(), StatusCode::NOT_MODIFIED);
        assert!(matches!(r.body(), Body::Empty)); // 304 has no body
        assert_eq!(r.headers().get(ETAG).unwrap(), "W/\"pcabc\"");
        assert_eq!(r.headers()["cache-tag"], "thread-123");
        assert!(r.headers().contains_key("cdn-cache-control"));
        assert!(r.headers().contains_key(http::header::LAST_MODIFIED));
        assert!(r.headers().contains_key(CACHE_CONTROL)); // freshness directive retained
        assert!(!r.headers().contains_key(CONTENT_TYPE)); // entity headers omitted (RFC 7232 §4.1)
        // Identity client: the 200 would not be encoded, so no Vary.
        assert!(!r.headers().contains_key(VARY));
    }

    fn compress_without(br: bool, gzip: bool, zstd: bool) -> Compress {
        let tuning = hj_core::config::Tuning {
            enable_brotli: br,
            enable_gzip: gzip,
            enable_zstd: zstd,
            ..Default::default()
        };
        Compress::from_tuning(&tuning)
    }

    // #796: the hit negotiates with the transform's enabled codecs only.
    #[test]
    fn disabled_codec_variant_is_never_served() {
        let e = entry_with_variants(b"identity-body", &[("br", b"BR"), ("gzip", b"GZ")]);
        let no_br = compress_without(false, true, true);
        let ae = AcceptEncoding::parse("br, gzip");
        assert_eq!(
            pick_variant(&e, ae, &no_br, true).unwrap().0.token(),
            "gzip"
        );
        let only_br = entry_with_variants(b"identity-body", &[("br", b"BR")]);
        let r = build_hit_response(
            &only_br,
            Instant::now(),
            ae,
            &no_br,
            false,
            None,
            None,
            || only_br.body.in_mem(),
            || None,
        )
        .unwrap();
        assert!(r.headers().get(CONTENT_ENCODING).is_none());
        // Everything off: identity, served straight from the file tier.
        let off = compress_without(false, false, false);
        assert!(!off.is_enabled());
        assert!(pick_variant(&e, ae, &off, off.stored_encodable(&e.headers)).is_none());
        assert_eq!(
            fill_encodings(true, AcceptEncoding::parse(""), true, off.priority(), false),
            Vec::<Encoding>::new()
        );
    }

    #[test]
    fn fill_encodings_use_only_enabled_codecs() {
        let no_br = compress_without(false, true, true);
        assert_eq!(
            fill_encodings(
                false,
                AcceptEncoding::parse("br, gzip"),
                false,
                no_br.priority(),
                false
            ),
            vec![Encoding::Gzip]
        );
        // Absent AE falls back to the top enabled codec when brotli is off.
        assert_eq!(
            fill_encodings(
                false,
                AcceptEncoding::parse(""),
                false,
                no_br.priority(),
                false
            ),
            vec![Encoding::Zstd]
        );
        let no_zstd = compress_without(true, true, false);
        assert_eq!(
            fill_encodings(
                true,
                AcceptEncoding::parse("gzip"),
                false,
                no_zstd.priority(),
                false
            ),
            vec![Encoding::Gzip]
        );
        let no_gzip = compress_without(true, false, true);
        assert_eq!(
            fill_encodings(
                false,
                AcceptEncoding::parse("br"),
                true,
                no_gzip.priority(),
                false
            ),
            vec![Encoding::Brotli]
        );
    }

    #[test]
    fn no_transform_entry_serves_identity() {
        let mut e = entry_with_variants(b"identity-body", &[("br", b"BR")]);
        e.headers.push((
            CACHE_CONTROL,
            HeaderValue::from_static("public, no-transform"),
        ));
        let c = Compress::default();
        let r = build_hit_response(
            &e,
            Instant::now(),
            AcceptEncoding::parse("br"),
            &c,
            false,
            None,
            None,
            || e.body.in_mem(),
            || None,
        )
        .unwrap();
        assert!(r.headers().get(CONTENT_ENCODING).is_none());
        assert_eq!(
            selected_coding(&e, AcceptEncoding::parse("br"), &c, None, || false),
            Some(None)
        );
    }

    // #797: an identity HEAD hit carries the marker the bodyless compress path keys on;
    // a variant HEAD hit is already labeled and needs none.
    #[test]
    fn identity_head_hit_is_marked_for_bodyless_compress() {
        let e = entry_with_variants(b"identity-body", &[("gzip", b"GZ")]);
        let c = Compress::default();
        let head = |ae: &str| {
            build_hit_response(
                &e,
                Instant::now(),
                AcceptEncoding::parse(ae),
                &c,
                true,
                None,
                None,
                || e.body.in_mem(),
                || None,
            )
            .unwrap()
        };
        let r = head("br");
        assert_eq!(
            r.extensions()
                .get::<hj_compress::StaticIdentityLength>()
                .map(|l| l.0),
            Some(13)
        );
        assert!(
            head("gzip")
                .extensions()
                .get::<hj_compress::StaticIdentityLength>()
                .is_none()
        );
    }

    #[test]
    fn not_modified_uses_the_zstd_frame_identity_length() {
        let c = Compress::default();
        for size in [15, 4096] {
            let mut entry = entry_with_variants(&[], &[]);
            entry.dict_gen = hj_compress::PLAIN_GENERATION;
            let encoded = zstd::bulk::compress(&vec![b'x'; size], 1).unwrap();
            entry.body = hj_pagecache::PageBody::InMem(Bytes::from(encoded));
            let selected =
                selected_coding(&entry, AcceptEncoding::parse("gzip"), &c, None, || false);
            assert_eq!(selected, Some((size == 4096).then_some(Encoding::Gzip)));
            assert_eq!(
                selected_coding(&entry, AcceptEncoding::parse("zstd"), &c, None, || false),
                Some(Some(Encoding::Zstd)),
            );
        }
    }

    #[test]
    fn not_modified_matches_the_selected_representation_only() {
        let mut e = entry_with_variants(&[b'x'; 4096], &[("gzip", b"GZ")]);
        e.headers
            .push((ETAG, HeaderValue::from_static("\"1-2-3;;;\"")));
        let c = Compress::default();
        let check = |entry: &CachedResponse, ae, inm: &'static str, compress: &Compress| {
            let mut headers = HeaderMap::new();
            headers.insert(http::header::IF_NONE_MATCH, HeaderValue::from_static(inm));
            not_modified(
                entry,
                Instant::now(),
                CachePrecondition {
                    headers: &headers,
                    response_chain: &[],
                    response_rel: "",
                },
                "/",
                AcceptEncoding::parse(ae),
                compress,
                None,
            )
        };
        for (ae, tag) in [
            ("gzip", "\"1-2-3;gz\""),
            ("br", "\"1-2-3;br\""),
            ("br, gzip", "\"1-2-3;gz\""), // the stored coding wins
        ] {
            let r = check(&e, ae, tag, &c).unwrap();
            assert_eq!(r.headers()[ETAG], tag);
            assert_eq!(r.headers()[VARY], "Accept-Encoding");
            assert!(check(&e, ae, "\"1-2-3;;;\"", &c).is_none());
            assert!(check(&e, "identity", tag, &c).is_none());
        }
        let r = check(
            &e,
            "gzip",
            "\"1-2-3;;;\"",
            &compress_without(false, false, false),
        )
        .unwrap();
        assert!(!r.headers().contains_key(VARY));
        let (_, tag) = e.headers.iter_mut().find(|(k, _)| k == ETAG).unwrap();
        *tag = HeaderValue::from_static("\"foreign-strong\"");
        assert!(check(&e, "gzip", "\"foreign-strong\"", &c).is_none());
        let r = check(&e, "gzip", "*", &c).unwrap();
        assert!(!r.headers().contains_key(ETAG));
        assert_eq!(r.headers()[VARY], "Accept-Encoding");
        let r = check(&e, "identity", "\"foreign-strong\"", &c).unwrap();
        assert_eq!(r.headers()[ETAG], "\"foreign-strong\"");
    }
}
