//! Shared-dictionary zstd compression for the origin page cache's **internal** storage.
//!
//! CMS pages (XenForo here) share a large amount of boilerplate — head, nav, footer, repeated
//! CSS-class names, common inline strings — but it is **position-shifted** by per-page tokens
//! (CSRF, titles, ids), so it does NOT deduplicate at fixed byte offsets. A zstd **dictionary**
//! trained on a page sample captures it: each body compressed *against* the dictionary references
//! the shared chrome instead of re-storing it, so stored bodies shrink dramatically (measured
//! ~63% cross-page redundancy on real threads) and far more pages fit in the same cache RAM.
//!
//! IMPORTANT — internal use only: dictionary-compressed output is **not decodable without the same
//! dictionary**, and browsers / Cloudflare don't hold ours (Compression-Dictionary-Transport is
//! not deployable here). So this only shrinks what the cache STORES; whatever is SERVED stays
//! standard zstd/br/gzip. The cache stores the body dict-compressed and [`PageDict::decode`]s it
//! with the dictionary when it needs the identity (to serve a non-precompressed encoding, or to
//! (re)build a precompressed variant).

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};

use zstd::bulk::Compressor;
use zstd::dict::DecoderDictionary;
use zstd::zstd_safe::{CParameter, DCtx, DParameter};

/// Default zstd level for dict-compressing a stored body. Level 12 is the last level on zstd's
/// row-based lazy matcher; 13-15 switch to the binary-tree btlazy2 search, which was ~55% of all
/// httpjet CPU in a live `perf` profile (`ZSTD_DUBT_findBestMatch`). Measured with the prod
/// per-vhost dictionaries on real pages (2026-09-22): windowsforum 44 pages / 7.3 MiB took
/// 411 ms at 15 vs 152 ms at 12 for 960 vs 979 KiB out (+2%); moontimenow 25 pages / 2.8 MiB
/// took 112 ms vs 38 ms for 199 vs 201 KiB (+1%). The cross-page size win comes from the
/// dictionary, not the level. The store-path compress runs on the tokio worker pool, so its CPU
/// competes with request serving. zstd *decompression* speed is independent of the level, so
/// the cache-HIT serve path is unaffected, and the level is NOT part of `dict_gen` (that hashes
/// the dict bytes), so changing it does not invalidate already-stored bodies — they keep
/// decoding, new bodies just store at the new level.
pub const DEFAULT_DICT_LEVEL: i32 = 12;

/// Hash-table size for the pooled encode contexts. zstd sizes a CDict's tables for a small
/// assumed source, and the 256 KiB dictionaries push that onto a 4 MiB hash + 1 MiB row-tag
/// table which, above lazy2's 32 KB attach cutoff (every real page), is COPIED into the
/// context on every frame. Loading the dictionary into a context configured with HashLog 18
/// shrinks what each frame copies. Measured 2026-09-22 on real pages with the prod
/// dictionaries: windowsforum −20% time for +0.6% size, moontimenow −32% for +0%.
const DICT_HASH_LOG: u32 = 18;

/// Encode contexts kept per dictionary. Matches the page cache's dict-fill concurrency, so
/// steady state never builds a context; it is a global pool (not thread-local) because the
/// encode runs on tokio's blocking pool, whose threads come and go.
const ENCODE_POOL_CAP: usize = 4;

/// Generation id of the dictionary-less codec ([`PageDict::plain`]): a stored body carrying it is
/// standard zstd, decodable without any dictionary. Real dictionaries never take this id.
pub const PLAIN_GENERATION: u32 = u32::MAX;

/// A prepared shared dictionary for page-cache internal storage. Holds the raw dictionary bytes, a
/// non-zero **generation id** (so a cached body can be tied to the exact dictionary that decodes
/// it — a different dictionary ⇒ the entry is undecodable and must degrade to a miss), a small
/// pool of encode contexts with the dictionary loaded, and the prepared decoder dictionary.
/// Shared behind an `Arc` from `ServerState`.
pub struct PageDict {
    raw: Vec<u8>,
    generation: u32,
    level: i32,
    encoders: Mutex<Vec<Compressor<'static>>>,
    /// `None` for [`PageDict::plain`].
    dec: Option<DecoderDictionary<'static>>,
}

impl PageDict {
    /// Prepare a dictionary from raw `dict` bytes; `level` is the zstd level used when compressing
    /// bodies against it. Returns `None` if `dict` is empty.
    pub fn new(dict: Vec<u8>, level: i32) -> Option<Self> {
        if dict.is_empty() {
            return None;
        }
        // generation: FNV-1a 32 of the dict bytes, forced non-zero (0 == "not dict-compressed"
        // sentinel on a cached entry).
        let generation = match fnv1a32(&dict).max(1) {
            PLAIN_GENERATION => PLAIN_GENERATION - 1,
            g => g,
        };
        // `copy` (vs `new`) owns the dictionary bytes → `'static`, so the prepared dictionary
        // can live in an `Arc<PageDict>` on `ServerState` without borrowing `raw`.
        let dec = DecoderDictionary::copy(&dict);
        Some(PageDict {
            raw: dict,
            generation,
            level,
            encoders: Mutex::new(Vec::with_capacity(ENCODE_POOL_CAP)),
            dec: Some(dec),
        })
    }

    /// The dictionary-less codec under [`PLAIN_GENERATION`]: plain zstd at `level`. It lets a body
    /// stored in the form it was already encoded for egress decode through the same
    /// generation-keyed paths as a dictionary-compressed one.
    pub fn plain(level: i32) -> Self {
        PageDict {
            raw: Vec::new(),
            generation: PLAIN_GENERATION,
            level,
            encoders: Mutex::new(Vec::with_capacity(ENCODE_POOL_CAP)),
            dec: None,
        }
    }

    /// A context with the dictionary loaded under [`DICT_HASH_LOG`]. Parameters are set before
    /// the load so zstd builds the context's local dictionary tables at that size.
    fn new_encoder(&self) -> Option<Compressor<'static>> {
        let mut c = Compressor::new(self.level).ok()?;
        if self.dec.is_some() {
            c.set_parameter(CParameter::HashLog(DICT_HASH_LOG)).ok()?;
            c.set_dictionary(self.level, &self.raw).ok()?;
        }
        Some(c)
    }

    /// The dictionary generation id (always non-zero).
    pub fn generation(&self) -> u32 {
        self.generation
    }

    /// Raw dictionary size in bytes (the fixed overhead held once, regardless of entry count).
    pub fn raw_len(&self) -> usize {
        self.raw.len()
    }

    /// Compress `input` against the dictionary (zstd). `None` only on a zstd failure.
    pub fn encode(&self, input: &[u8]) -> Option<Vec<u8>> {
        let pooled = self
            .encoders
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop();
        let mut c = match pooled {
            Some(c) => c,
            None => self.new_encoder()?,
        };
        // A failed frame may leave the context mid-stream, so only a clean one goes back.
        let mut out =
            crate::encoding::exact_output(zstd::zstd_safe::compress_bound(input.len()), |out| {
                c.compress_to_buffer(input, out).ok().map(drop)
            })?;
        {
            let mut pool = self.encoders.lock().unwrap_or_else(PoisonError::into_inner);
            if pool.len() < ENCODE_POOL_CAP {
                pool.push(c);
            }
        }
        // zstd sizes this Vec at compress_bound(input) ≈ input.len() and the page cache keeps
        // it for the entry's whole TTL — unshrunk, every "8-20 KiB" stored body pins an
        // identity-size (~60-150 KiB) heap block, usually one already fully faulted by an
        // ephemeral same-bin buffer, which is what put GiBs of cold [anon:mimalloc] in swap.
        out.shrink_to_fit();
        Some(out)
    }

    /// Decompress dictionary-compressed `input` back to identity, bounded to `max` bytes
    /// (decompression-bomb guard). `None` on malformed input, a dictionary mismatch, or if the
    /// content would exceed `max`.
    pub fn decode(&self, input: &[u8], max: usize) -> Option<Vec<u8>> {
        let Some(bound) = zstd::bulk::Decompressor::upper_bound(input) else {
            // Streaming zstd frames (e.g. stream-fill PLAIN_GENERATION bodies) omit the
            // Frame Content Size header, so `upper_bound` is `None`. Decode incrementally
            // rather than reserving `max` (up to 100 MiB) up front, and shrink before
            // returning so callers like `HotTier` never pin oversized heap capacity.
            let mut out = match &self.dec {
                None => {
                    crate::encoding::decode_bytes_bounded(crate::Encoding::Zstd, input, max as u64)?
                }
                Some(dec) => {
                    use std::io::Read;
                    let read_cap = max.saturating_add(1);
                    let mut reader =
                        zstd::stream::read::Decoder::with_prepared_dictionary(input, dec).ok()?;
                    reader.window_log_max(24).ok()?;
                    let mut buf =
                        Vec::with_capacity(input.len().saturating_mul(3).max(64).min(max));
                    let mut limited = reader.take(read_cap as u64);
                    limited.read_to_end(&mut buf).ok()?;
                    if buf.len() > max {
                        return None;
                    }
                    buf
                }
            };
            out.shrink_to_fit();
            return Some(out);
        };
        let capacity = bound.min(max);
        let mut out = Vec::with_capacity(capacity);
        DECODE_CTX
            .try_with(|cell| {
                let mut slot = cell.try_borrow_mut().ok()?;
                let dctx = match &mut *slot {
                    Some(dctx) => dctx,
                    None => slot.insert(DCtx::try_create()?),
                };
                match &self.dec {
                    Some(dec) => dctx.decompress_using_ddict(&mut out, input, dec.as_ddict()),
                    None => dctx.decompress(&mut out, input),
                }
                .ok()
            })
            .ok()
            .flatten()?;
        out.shrink_to_fit();
        Some(out)
    }

    /// Like [`Self::decode`] for a transient egress/re-encode buffer: decodes into a
    /// pre-faulted [`hj_core::BODY_BUFS`] buffer that returns to the thread-local pool
    /// when the returned [`bytes::Bytes`] drops, avoiding minor page faults under
    /// `MIMALLOC_PURGE_DELAY=0`. Never store the returned `Bytes` in long-lived caches.
    pub fn decode_transient(&self, input: &[u8], max: usize) -> Option<bytes::Bytes> {
        let Some(bound) = zstd::bulk::Decompressor::upper_bound(input) else {
            if self.dec.is_none() {
                return crate::encoding::decode_bytes_transient(
                    crate::Encoding::Zstd,
                    input,
                    max as u64,
                    0,
                );
            }
            return self.decode(input, max).map(bytes::Bytes::from);
        };
        let capacity = bound.min(max);
        let pool = &hj_core::BODY_BUFS;
        let mut out = pool.take_buf(capacity, hj_core::BODY_BUF_CAP);
        let ok = DECODE_CTX
            .try_with(|cell| {
                let mut slot = cell.try_borrow_mut().ok()?;
                let dctx = match &mut *slot {
                    Some(dctx) => dctx,
                    None => slot.insert(DCtx::try_create()?),
                };
                match &self.dec {
                    Some(dec) => dctx.decompress_using_ddict(&mut out, input, dec.as_ddict()),
                    None => dctx.decompress(&mut out, input),
                }
                .ok()
            })
            .ok()
            .flatten()
            .is_some();
        if !ok || out.len() > max {
            pool.give_buf(out, hj_core::BODY_BUF_CAP);
            return None;
        }
        Some(pool.freeze(out, hj_core::BODY_BUF_CAP))
    }
}

thread_local! {
    /// A fresh decode context per cold hit was a ~100 KiB libc allocation whose pages
    /// faulted in again on every decode. The dictionary is passed per call, so one
    /// context serves every vhost's dictionary.
    static DECODE_CTX: RefCell<Option<DCtx<'static>>> = const { RefCell::new(None) };
}

/// Decompress a plain (non-dictionary) zstd frame whose header declares a content size
/// `<= cap` using the thread-local [`DECODE_CTX`] (zero ~100 KiB context allocation).
/// Returns `Ok(Some(out))` on success, `Ok(None)` when the frame has no declared size or
/// exceeds `cap` (caller falls back to streaming decode), or `Err(())` on corrupt input.
pub(crate) fn decompress_plain_tls(
    input: &[u8],
    cap: usize,
    expected: usize,
) -> Result<Option<Vec<u8>>, ()> {
    let Some(capacity) = plain_tls_capacity(input, cap, expected) else {
        return Ok(None);
    };
    let mut out = Vec::with_capacity(capacity);
    match decompress_plain_tls_into(input, cap, &mut out) {
        Ok(true) => Ok(Some(out)),
        Ok(false) => Ok(None),
        Err(()) => Err(()),
    }
}

/// [`decompress_plain_tls`] backed by [`hj_core::BODY_BUFS`] so transient decode
/// buffers (e.g., cross-encoding page-cache hits) reuse pre-faulted thread-local
/// pages instead of faulting and purging on every request.
pub(crate) fn decompress_plain_tls_pooled(
    input: &[u8],
    cap: usize,
    expected: usize,
) -> Result<Option<bytes::Bytes>, ()> {
    let Some(capacity) = plain_tls_capacity(input, cap, expected) else {
        return Ok(None);
    };
    let pool = &hj_core::BODY_BUFS;
    let mut out = pool.take_buf(capacity, hj_core::BODY_BUF_CAP);
    match decompress_plain_tls_into(input, cap, &mut out) {
        Ok(true) => Ok(Some(pool.freeze(out, hj_core::BODY_BUF_CAP))),
        Ok(false) => {
            pool.give_buf(out, hj_core::BODY_BUF_CAP);
            Ok(None)
        }
        Err(()) => {
            pool.give_buf(out, hj_core::BODY_BUF_CAP);
            Err(())
        }
    }
}

fn plain_tls_capacity(input: &[u8], cap: usize, expected: usize) -> Option<usize> {
    let bound = zstd::bulk::Decompressor::upper_bound(input)?;
    // Guard against untrusted frames declaring a huge Frame_Content_Size (up to `cap`)
    // in a tiny payload: only use the one-shot pre-allocated fast path when the declared
    // size is bounded proportionally to the compressed input and <= 1 MiB. Larger valid
    // frames fall back to the incremental streaming decoder, which still enforces `cap`.
    let one_shot_limit = input
        .len()
        .saturating_mul(16)
        .max(64 * 1024)
        .min(1024 * 1024)
        .min(cap);
    if bound > one_shot_limit {
        return None;
    }
    Some(bound.max(expected.min(one_shot_limit)).min(one_shot_limit))
}

fn decompress_plain_tls_into(input: &[u8], cap: usize, out: &mut Vec<u8>) -> Result<bool, ()> {
    let res = DECODE_CTX.try_with(|cell| {
        let Ok(mut slot) = cell.try_borrow_mut() else {
            return Ok(false);
        };
        let dctx = match &mut *slot {
            Some(dctx) => dctx,
            None => {
                let Some(mut fresh) = DCtx::try_create() else {
                    return Ok(false);
                };
                let _ = fresh.set_parameter(DParameter::WindowLogMax(24));
                slot.insert(fresh)
            }
        };
        let _ = dctx.set_parameter(DParameter::WindowLogMax(24));
        match dctx.decompress(out, input) {
            Ok(_) => Ok(true),
            Err(_) => Err(()),
        }
    });
    match res {
        Ok(Ok(true)) => {
            if out.len() > cap {
                Err(())
            } else {
                Ok(true)
            }
        }
        Ok(Ok(false)) | Err(_) => Ok(false),
        Ok(Err(())) => Err(()),
    }
}

/// FNV-1a 32-bit hash of the dictionary bytes → its generation id.
fn fnv1a32(bytes: &[u8]) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    for &b in bytes {
        h ^= b as u32;
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

/// A set of [`PageDict`]s, one per vhost, plus an optional fallback used for any vhost without its
/// own entry. Each vhost's cached bodies compress against a dictionary trained on *that vhost's*
/// content — a shared dictionary trained on one site's boilerplate does little for a differently
/// templated site. Decode is vhost-agnostic: a stored entry's `dict_gen` alone identifies which
/// loaded dictionary decodes it (see [`PageDict::generation`]), so [`Self::by_generation`] serves
/// every read path regardless of which vhost originally wrote the entry.
#[derive(Default)]
pub struct PageDictRegistry {
    by_vhost: HashMap<String, Arc<PageDict>>,
    fallback: Option<Arc<PageDict>>,
    by_generation: HashMap<u32, Arc<PageDict>>,
}

impl PageDictRegistry {
    /// Build a registry from per-vhost dicts (vhost keys should already be lowercase) plus an
    /// optional fallback. Logs a warning if two configured dicts collide on generation (either an
    /// accidental duplicate file, or — astronomically unlikely — an FNV-1a32 collision); the later
    /// entry in iteration order wins the `by_generation` slot, matching `HashMap::insert` semantics.
    pub fn new(by_vhost: HashMap<String, Arc<PageDict>>, fallback: Option<Arc<PageDict>>) -> Self {
        let mut by_generation = HashMap::new();
        for (vhost, dict) in by_vhost.iter() {
            if let Some(prev) = by_generation.insert(dict.generation(), dict.clone()) {
                tracing::warn!(
                    vhost,
                    generation = dict.generation(),
                    prev_raw_len = prev.raw_len(),
                    "page-cache dict generation collision; one dict will shadow the other for decode"
                );
            }
        }
        if let Some(fb) = fallback.as_ref() {
            if let Some(prev) = by_generation.insert(fb.generation(), fb.clone()) {
                tracing::warn!(
                    generation = fb.generation(),
                    prev_raw_len = prev.raw_len(),
                    "page-cache fallback dict generation collides with a per-vhost dict"
                );
            }
        }
        PageDictRegistry {
            by_vhost,
            fallback,
            by_generation,
        }
    }

    /// Also decode bodies stored under [`PLAIN_GENERATION`] (plain zstd, see [`PageDict::plain`]).
    /// Registered even where nothing stores that form, so entries written while it was enabled
    /// keep decoding after it is turned off.
    pub fn with_plain(mut self, level: i32) -> Self {
        self.by_generation
            .insert(PLAIN_GENERATION, Arc::new(PageDict::plain(level)));
        self
    }

    /// An empty registry (no dicts configured at all) — dict compression is inert.
    pub fn empty() -> Self {
        PageDictRegistry::default()
    }

    /// The dictionary to compress a NEW body for `vhost` with (lowercase vhost name), falling back
    /// to the global fallback dict when this vhost has no dedicated entry.
    pub fn for_vhost(&self, vhost: &str) -> Option<&Arc<PageDict>> {
        self.by_vhost.get(vhost).or(self.fallback.as_ref())
    }

    /// The dictionary that decodes a stored entry carrying this `generation` id (0 = not
    /// dict-compressed, never matches).
    pub fn by_generation(&self, generation: u32) -> Option<&Arc<PageDict>> {
        if generation == 0 {
            return None;
        }
        self.by_generation.get(&generation)
    }

    /// Every generation id currently loaded (per-vhost dicts + fallback) — what a persisted-store
    /// boot scan should treat as valid.
    pub fn all_generations(&self) -> HashSet<u32> {
        self.by_generation.keys().copied().collect()
    }

    /// True when no dict — per-vhost or fallback — is configured at all.
    pub fn is_empty(&self) -> bool {
        self.by_vhost.is_empty() && self.fallback.is_none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A stand-in "dictionary" of XenForo-ish boilerplate. zstd accepts arbitrary bytes as a
    // content dictionary (a trained dict is just better at it), which is all a unit test needs.
    const CHROME: &[u8] =
        b"<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title></title>\
          <link rel=\"stylesheet\" href=\"/css.php\"><nav class=\"p-nav\">Forums Home Help</nav>\
          </head><body class=\"template-thread\"><footer class=\"p-footer\">(c) Example Forum</footer>";

    fn dict() -> PageDict {
        PageDict::new(CHROME.to_vec(), DEFAULT_DICT_LEVEL).expect("non-empty dict")
    }

    #[test]
    fn empty_dict_is_none() {
        assert!(PageDict::new(Vec::new(), DEFAULT_DICT_LEVEL).is_none());
    }

    #[test]
    fn generation_is_nonzero_and_deterministic() {
        let a = dict();
        let b = dict();
        assert_ne!(a.generation(), 0);
        assert_eq!(
            a.generation(),
            b.generation(),
            "same bytes → same generation"
        );
        let other =
            PageDict::new(b"different dictionary bytes".to_vec(), DEFAULT_DICT_LEVEL).unwrap();
        assert_ne!(
            a.generation(),
            other.generation(),
            "different bytes → different generation"
        );
    }

    #[test]
    fn round_trips_identity() {
        let d = dict();
        let body = [
            CHROME,
            b"<article>unique thread content here, post #12345</article>",
        ]
        .concat();
        let comp = d.encode(&body).expect("encode");
        assert_eq!(d.decode(&comp, 1 << 20).expect("decode"), body);
    }

    #[test]
    fn dict_beats_no_dict_on_boilerplate_heavy_body() {
        // A body that is mostly chrome (the dict) + a little unique content compresses smaller
        // WITH the dict than without — this is the whole point.
        let d = dict();
        let body = [
            CHROME,
            CHROME,
            b"<article>tiny unique tail</article>",
            CHROME,
        ]
        .concat();
        let with_dict = d.encode(&body).expect("encode").len();
        let without_dict = crate::encode_bytes(
            crate::Encoding::Zstd,
            &body,
            &crate::Levels {
                zstd: DEFAULT_DICT_LEVEL,
                ..crate::Levels::default()
            },
        )
        .expect("no-dict encode")
        .len();
        assert!(
            with_dict < without_dict,
            "dict-compressed ({with_dict}) should beat no-dict ({without_dict})"
        );
    }

    #[test]
    fn wrong_dictionary_fails_to_decode() {
        // The generation-safety property: a body dict-compressed with one dict must NOT silently
        // decode with a different dict (it errors → the caller degrades the entry to a miss,
        // never corrupt output).
        let a = dict();
        let b = PageDict::new(
            b"a completely different dictionary corpus entirely".to_vec(),
            DEFAULT_DICT_LEVEL,
        )
        .unwrap();
        let body = [CHROME, b"unique"].concat();
        let comp = a.encode(&body).expect("encode with a");
        assert!(
            b.decode(&comp, 1 << 20).is_none(),
            "decode with the wrong dict must fail"
        );
    }

    #[test]
    fn pooled_encoders_are_reused_deterministically_and_capped() {
        let d = dict();
        let body = CHROME.repeat(8);
        let first = d.encode(&body).expect("encode");
        let second = d.encode(&body).expect("encode on a reused context");
        assert_eq!(
            first, second,
            "a reused context must produce the same frame"
        );
        assert_eq!(
            d.decode(&second, crate::MAX_DECODE as usize).as_deref(),
            Some(body.as_slice())
        );
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| d.encode(&body).expect("concurrent encode"));
            }
        });
        assert!(d.encoders.lock().unwrap().len() <= ENCODE_POOL_CAP);
    }

    #[test]
    fn encode_output_is_exact_sized() {
        // The encoded Vec is held by the page cache for the entry's whole TTL. zstd allocates
        // it at compress_bound(input) ≈ input.len(); unshrunk, a 64 KiB page stored as 8 KiB
        // still owned a ~64 KiB block — multiplied by the entry count this swapped GiBs of
        // cold heap. Capacity must equal length when it leaves encode().
        let d = dict();
        let body = [
            CHROME,
            CHROME,
            b"<article>post body</article>",
            CHROME,
            CHROME,
        ]
        .concat();
        let comp = d.encode(&body).expect("encode");
        assert!(comp.len() < body.len(), "compressible input must shrink");
        assert_eq!(
            comp.capacity(),
            comp.len(),
            "stored buffer must carry no capacity slack"
        );
    }

    #[test]
    fn decode_bounded_by_max() {
        // A body larger than the supplied cap must not decode (bomb guard).
        let d = dict();
        let body = vec![b'x'; 4096];
        let comp = d.encode(&body).expect("encode");
        assert!(
            d.decode(&comp, 1024).is_none(),
            "decode must respect the max-output cap"
        );
        assert!(d.decode(&comp, 8192).is_some(), "under the cap it decodes");
    }

    #[test]
    fn one_thread_decodes_alternating_dictionaries_after_a_failure() {
        // The per-thread context takes its dictionary per call: a failed decode against the
        // wrong dictionary must not leave state behind for the next, right one.
        let a = dict();
        let b = other_dict();
        let body_a = [CHROME, b"thread a"].concat();
        let body_b = [b"a completely different".as_slice(), b" body b"].concat();
        let comp_a = a.encode(&body_a).expect("encode a");
        let comp_b = b.encode(&body_b).expect("encode b");
        for _ in 0..3 {
            assert!(b.decode(&comp_a, 1 << 20).is_none());
            assert_eq!(
                a.decode(&comp_a, 1 << 20).as_deref(),
                Some(body_a.as_slice())
            );
            assert_eq!(
                b.decode(&comp_b, 1 << 20).as_deref(),
                Some(body_b.as_slice())
            );
        }
        let decoded = a.decode(&comp_a, 1 << 20).expect("decode");
        assert_eq!(
            decoded.capacity(),
            body_a.len(),
            "sized from the frame header"
        );
    }

    #[test]
    fn plain_codec_decodes_standard_zstd_between_dictionary_decodes() {
        let a = dict();
        let plain = PageDict::plain(3);
        assert_eq!(plain.generation(), PLAIN_GENERATION);
        let body = [CHROME, b"thread a"].concat();
        let comp_a = a.encode(&body).expect("encode a");
        let standard = zstd::bulk::compress(&body, 3).expect("plain zstd");
        for _ in 0..3 {
            assert_eq!(a.decode(&comp_a, 1 << 20).as_deref(), Some(body.as_slice()));
            assert_eq!(
                plain.decode(&standard, 1 << 20).as_deref(),
                Some(body.as_slice())
            );
            assert!(
                plain.decode(&comp_a, 1 << 20).is_none(),
                "needs the dictionary"
            );
        }
        assert!(plain.decode(&standard, body.len() - 1).is_none(), "bounded");
        let own = plain.encode(&body).expect("plain encode");
        assert_eq!(zstd::decode_all(&own[..]).unwrap(), body);
    }

    #[test]
    fn plain_decode_streaming_frame_without_content_size_does_not_overallocate() {
        use std::io::Write;
        let plain = PageDict::plain(3);
        let mut body = Vec::new();
        let mut enc = zstd::stream::write::Encoder::new(Vec::new(), 3).unwrap();
        for _ in 0..20 {
            enc.write_all(CHROME).unwrap();
            enc.flush().unwrap();
            body.extend_from_slice(CHROME);
        }
        let streamed = enc.finish().unwrap();
        // Streaming zstd frames without Frame Content Size either return None or
        // overestimate via `nb_blocks * 128 KiB` (multi-MiB for a few KiB body).
        let decoded = plain
            .decode(&streamed, 100 * 1024 * 1024)
            .expect("decode streaming frame");
        assert_eq!(decoded, body);
        assert!(
            decoded.capacity() <= decoded.len().saturating_mul(2).max(1024),
            "decoded Vec must not retain oversized capacity (got {} for {} bytes)",
            decoded.capacity(),
            decoded.len()
        );
        assert!(
            plain.decode(&streamed, body.len() - 1).is_none(),
            "streaming decode must still enforce max bound"
        );
    }

    #[test]
    fn registry_decodes_the_plain_generation_only_when_registered() {
        let reg = PageDictRegistry::new(HashMap::new(), Some(Arc::new(dict())));
        assert!(reg.by_generation(PLAIN_GENERATION).is_none());
        let reg = reg.with_plain(3);
        assert!(reg.by_generation(PLAIN_GENERATION).is_some());
        assert!(reg.all_generations().contains(&PLAIN_GENERATION));
        assert!(
            reg.for_vhost("any.example").map(|d| d.generation()) != Some(PLAIN_GENERATION),
            "new bodies still compress against the real dictionary"
        );
        assert!(!reg.is_empty());
        assert!(PageDictRegistry::empty().with_plain(3).is_empty());
    }

    fn other_dict() -> PageDict {
        PageDict::new(
            b"a completely different dictionary corpus entirely".to_vec(),
            DEFAULT_DICT_LEVEL,
        )
        .unwrap()
    }

    #[test]
    fn empty_registry_resolves_nothing() {
        let reg = PageDictRegistry::empty();
        assert!(reg.is_empty());
        assert!(reg.for_vhost("forum.example").is_none());
        assert!(reg.by_generation(1).is_none());
        assert!(reg.all_generations().is_empty());
    }

    #[test]
    fn for_vhost_prefers_dedicated_dict_over_fallback() {
        let dedicated = Arc::new(dict());
        let fallback = Arc::new(other_dict());
        let mut by_vhost = HashMap::new();
        by_vhost.insert("forum.example".to_string(), dedicated.clone());
        let reg = PageDictRegistry::new(by_vhost, Some(fallback.clone()));

        assert!(!reg.is_empty());
        assert_eq!(
            reg.for_vhost("forum.example").unwrap().generation(),
            dedicated.generation()
        );
        assert_eq!(
            reg.for_vhost("moon.example").unwrap().generation(),
            fallback.generation(),
            "a vhost with no dedicated dict falls back to the global dict"
        );
    }

    #[test]
    fn for_vhost_none_without_fallback() {
        let mut by_vhost = HashMap::new();
        by_vhost.insert("forum.example".to_string(), Arc::new(dict()));
        let reg = PageDictRegistry::new(by_vhost, None);
        assert!(reg.for_vhost("moon.example").is_none());
    }

    #[test]
    fn by_generation_resolves_any_loaded_dict_regardless_of_vhost() {
        let a = Arc::new(dict());
        let b = Arc::new(other_dict());
        let mut by_vhost = HashMap::new();
        by_vhost.insert("forum.example".to_string(), a.clone());
        by_vhost.insert("moon.example".to_string(), b.clone());
        let reg = PageDictRegistry::new(by_vhost, None);

        assert_eq!(
            reg.by_generation(a.generation()).unwrap().generation(),
            a.generation()
        );
        assert_eq!(
            reg.by_generation(b.generation()).unwrap().generation(),
            b.generation()
        );
        assert!(reg.by_generation(0).is_none(), "0 is the no-dict sentinel");
        assert!(reg.by_generation(u32::MAX).is_none());
    }

    #[test]
    fn all_generations_dedups_across_vhosts_and_fallback() {
        let shared = Arc::new(dict());
        let mut by_vhost = HashMap::new();
        by_vhost.insert("forum.example".to_string(), shared.clone());
        by_vhost.insert("moon.example".to_string(), shared.clone());
        let reg = PageDictRegistry::new(by_vhost, Some(shared.clone()));

        let gens = reg.all_generations();
        assert_eq!(
            gens.len(),
            1,
            "identical dict bytes collapse to one generation"
        );
        assert!(gens.contains(&shared.generation()));
    }

    #[test]
    fn decompress_plain_tls_refuses_huge_untrusted_frame_content_size() {
        // Minimal zstd frame header with FCS_Field_Size=4 (flags=0xA0: Single_Segment=1,
        // FCS=4-byte, Content_Checksum=0) declaring 100 MiB in a 14-byte payload.
        let mut crafted = vec![0x28, 0xB5, 0x2F, 0xFD, 0xA0];
        crafted.extend_from_slice(&(100u32 * 1024 * 1024).to_le_bytes());
        crafted.extend_from_slice(&[0x01, 0x00, 0x00, 0x00, 0x00]);
        assert_eq!(
            decompress_plain_tls(&crafted, 100 * 1024 * 1024, 0).unwrap(),
            None,
            "oversized declared Frame_Content_Size must fall back to streaming decode"
        );
    }

    #[test]
    fn colliding_generations_do_not_panic() {
        // Two vhosts pointed at byte-identical dict files (a real, if unusual, config) share a
        // generation; construction must not panic and by_generation must still resolve.
        let shared = Arc::new(dict());
        let mut by_vhost = HashMap::new();
        by_vhost.insert("forum.example".to_string(), shared.clone());
        by_vhost.insert("news.forum.example".to_string(), shared.clone());
        let reg = PageDictRegistry::new(by_vhost, None);
        assert!(reg.by_generation(shared.generation()).is_some());
    }
}
