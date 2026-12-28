//! Compressed resident metadata for the page cache.
//!
//! A `MetaBlob` is the RAM-resident copy of an entry's key + headers + tags, held compressed so the
//! index footprint stays small (its `compressed_len()` is what `ResidentEntry::weight()` charges
//! against `--page-cache-mem`). It is **purely in-RAM**: the tmpfs file tier persists a separate
//! *plaintext* meta block (see `diskstore::encode_meta`/`read_meta`), and the boot scan re-encodes a
//! fresh `MetaBlob` from that — nothing on disk references this representation. So we are free to
//! compress it however we like with no on-disk format/version concern.
//!
//! The raw blob is tiny (~hundreds of bytes), and plain zstd barely shrinks sub-KiB inputs (the
//! frame overhead rivals the data). The repeated content here, though, is the *same header
//! vocabulary across every entry* (`content-type`, `cache-control`, `vary`, security headers, the
//! host, path prefixes). A small shared **content dictionary** ([`META_DICT`]) lets each blob
//! reference that vocabulary instead of re-emitting it, roughly halving the per-entry resident bytes.
//!
//! HOT PATH: `MetaBlob::decode` runs on **every cache HIT** (`store::get_entry` →
//! `ResidentEntry::to_cached`). zstd decompression speed is independent of the compression level and
//! the dictionary is prepared once, so an L19+dict blob decodes as fast as the old L9-no-dict one
//! (faster, even — fewer input bytes). To stay strictly at-or-below the old per-hit cost we reuse a
//! **thread-local `Decompressor`** (a loaded DCtx) rather than building one per call as
//! `zstd::bulk::decompress` did — mirroring the egress `ZSTD_CCTX` thread-local in `hj-compress`.

use std::cell::RefCell;
use std::fmt;
use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue};
use zstd::bulk::{Compressor, Decompressor};
use zstd::dict::{DecoderDictionary, EncoderDictionary};

use crate::key::{PageCacheKey, PageCacheKeyRef};
use crate::store::{CachedResponse, PageBody, PageScope};

const MAGIC: [u8; 4] = *b"HJPM";
// v2: explicit 1-byte scope flag replaces the `owner == 0` public sentinel (a private
// session hashing to owner 0 previously decoded as Public). RAM-only format, rebuilt each
// process, so the bump needs no migration.
const VERSION: u16 = 2;
/// Level 3, not "free" 19: the encode runs synchronously inside every store — before the miss
/// response is built, twice per capsule render — and once per entry in the boot scan. Measured on
/// 3,000 real prod entries (avg 2.6 KB raw, 2026-09-22, `meta_level_sweep`): L19 309 µs / 1,098 B,
/// L6 34 µs / 1,109 B (+1%), L3 14 µs / 1,188 B (+8%). Decode speed is level-independent.
const ZSTD_LEVEL: i32 = 3;
const MAX_RAW_META: usize = 4 << 20;
const MAX_COMP_META: usize = 4 << 20;
const MAX_SCRATCH_CAP: usize = 64 * 1024;

/// Shared dictionary for the resident metadata blob. It is trained exclusively on deterministic,
/// synthetic `encode_raw` fixtures using reserved example domains; it contains no traffic captures
/// or production-derived values. [`../scripts/generate-synthetic-meta-dict.py`](../scripts/generate-synthetic-meta-dict.py)
/// pins the corpus, zstd trainer version, parameters, dictionary ID, and checksum so the embedded
/// bytes are reproducible and their provenance is reviewable.
///
/// Safe + self-contained: the blob never crosses a process boundary, so the running binary always
/// holds the dictionary that decodes what it encoded. Changing it cannot corrupt persisted cache
/// data; entries are re-encoded under the new dictionary on their next store.
const META_DICT: &[u8] = include_bytes!("pagecache-meta.dict");
/// Fixed by the synthetic generator; this acts as a cheap provenance/version marker in tests.
#[cfg(test)]
const SYNTHETIC_META_DICT_ID: u32 = u32::from_le_bytes(*b"HJSM") & 0x7fff_ffff;

/// Prepared (level-baked) dictionaries, built once. `::copy` owns the bytes → `'static`, so they can
/// back `'static` thread-local (de)compressors.
struct MetaDict {
    enc: EncoderDictionary<'static>,
    dec: DecoderDictionary<'static>,
}

fn meta_dict() -> &'static MetaDict {
    static D: OnceLock<MetaDict> = OnceLock::new();
    D.get_or_init(|| MetaDict {
        enc: EncoderDictionary::copy(META_DICT, ZSTD_LEVEL),
        dec: DecoderDictionary::copy(META_DICT),
    })
}

thread_local! {
    /// Reused per-thread compress context (off the hot path: store time only).
    static META_COMP: RefCell<Compressor<'static>> = RefCell::new(
        Compressor::with_prepared_dictionary(&meta_dict().enc).expect("meta compressor init"),
    );
    /// Reused per-thread decompress context — HOT PATH (one per cache hit). Reusing the loaded DCtx
    /// avoids the per-call allocation `zstd::bulk::decompress` paid.
    static META_DECOMP: RefCell<Decompressor<'static>> = RefCell::new(
        Decompressor::with_prepared_dictionary(&meta_dict().dec).expect("meta decompressor init"),
    );
    /// Reused per-thread raw metadata scratch buffer to avoid allocating/growing temporary Vecs on encode/decode.
    static META_RAW_SCRATCH: RefCell<Vec<u8>> = RefCell::new(Vec::with_capacity(4096));
    /// Reused per-thread compressed metadata scratch buffer so `MetaBlob::encode` allocates once at exact size.
    static META_COMP_SCRATCH: RefCell<Vec<u8>> = RefCell::new(Vec::with_capacity(2048));
}

#[derive(Debug, Clone)]
pub struct MetaBlob {
    compressed: Bytes,
    raw_len: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct MetaError(&'static str);

impl MetaError {
    fn encode(msg: &'static str) -> Self {
        MetaError(msg)
    }

    fn decode(msg: &'static str) -> Self {
        MetaError(msg)
    }
}

impl fmt::Display for MetaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

#[derive(Debug)]
pub struct DecodedMeta {
    pub key: PageCacheKey,
    pub status: u16,
    pub identity: String,
    pub headers: Vec<(HeaderName, HeaderValue)>,
    pub tags: Vec<Arc<str>>,
    pub vary_cookie_name: String,
    pub vary_value: String,
    pub scope: PageScope,
}

/// Run `f` with this thread's scratch buffer — or with a buffer of its own when the
/// scratch is already in use further up the stack. [`MetaBlob::with_listing_fields`]
/// runs its caller's closure while it still reads from the scratch, so a closure that
/// encoded or decoded another blob would otherwise abort the process on a double borrow.
fn with_scratch<R>(f: impl FnOnce(&mut Vec<u8>) -> R) -> R {
    META_RAW_SCRATCH.with(|cell| match cell.try_borrow_mut() {
        Ok(mut scratch) => f(&mut scratch),
        Err(_) => f(&mut Vec::new()),
    })
}

impl MetaBlob {
    pub fn encode(key: &PageCacheKey, entry: &CachedResponse) -> Result<Self, MetaError> {
        with_scratch(|raw| {
            raw.clear();
            encode_raw_into(raw, key, entry)?;
            let raw_len = raw.len();
            let bound = zstd::zstd_safe::compress_bound(raw_len);
            let compressed = META_COMP_SCRATCH.with(|comp_cell| {
                let mut comp = comp_cell.borrow_mut();
                if comp.len() < bound {
                    comp.resize(bound, 0);
                }
                let n = META_COMP
                    .with(|c| c.borrow_mut().compress_to_buffer(raw, &mut comp[..bound]))
                    .map_err(|_| MetaError::encode("zstd metadata encode failed"))?;
                if n > MAX_COMP_META {
                    return Err(MetaError::encode("compressed metadata over format bound"));
                }
                let bytes = Bytes::copy_from_slice(&comp[..n]);
                if comp.capacity() > MAX_SCRATCH_CAP {
                    *comp = Vec::with_capacity(2048);
                }
                Ok(bytes)
            })?;
            if raw.capacity() > MAX_SCRATCH_CAP {
                *raw = Vec::with_capacity(4096);
            }
            Ok(MetaBlob {
                raw_len: raw_len as u32,
                compressed,
            })
        })
    }

    pub fn decode(&self) -> Result<DecodedMeta, MetaError> {
        let raw_len = self.raw_len as usize;
        if self.compressed.len() > MAX_COMP_META || raw_len > MAX_RAW_META {
            return Err(MetaError::decode("metadata length over format bound"));
        }
        with_scratch(|raw| {
            if raw.len() < raw_len {
                raw.resize(raw_len, 0);
            }
            let n = META_DECOMP
                .with(|d| {
                    d.borrow_mut()
                        .decompress_to_buffer(&self.compressed, &mut raw[..raw_len])
                })
                .map_err(|_| MetaError::decode("zstd metadata decode failed"))?;
            let res = decode_raw(&raw[..n]);
            if raw.capacity() > MAX_SCRATCH_CAP {
                *raw = Vec::with_capacity(4096);
            }
            res
        })
    }

    /// Decode only the status and identity needed by cache diagnostics. The callback borrows
    /// the identity directly from the decompression buffer, so entries that do not make the
    /// top-N listing allocate no identity/header/tag objects.
    pub fn with_listing_fields<R>(
        &self,
        inspect: impl FnOnce(u16, &str) -> R,
    ) -> Result<R, MetaError> {
        self.with_index_fields(|_, status, identity| inspect(status, identity))
    }

    /// Read the key of a departing node without rebuilding its response.
    /// This is the resident blob, produced by encode, never a disk record.
    /// The file sweep still validates the entire file metadata separately.
    pub(crate) fn purge_key(&self) -> Result<PageCacheKey, MetaError> {
        self.with_index_fields(|key, _, _| key.to_owned())
    }

    fn with_index_fields<R>(
        &self,
        inspect: impl FnOnce(PageCacheKeyRef<'_>, u16, &str) -> R,
    ) -> Result<R, MetaError> {
        let raw_len = self.raw_len as usize;
        if self.compressed.len() > MAX_COMP_META || raw_len > MAX_RAW_META {
            return Err(MetaError::decode("metadata length over format bound"));
        }
        with_scratch(|raw_buf| {
            if raw_buf.len() < raw_len {
                raw_buf.resize(raw_len, 0);
            }
            let n = META_DECOMP
                .with(|d| {
                    d.borrow_mut()
                        .decompress_to_buffer(&self.compressed, &mut raw_buf[..raw_len])
                })
                .map_err(|_| MetaError::decode("zstd metadata decode failed"))?;
            let raw = &raw_buf[..n];
            let res = (|| {
                let mut c = Cursor { buf: raw, pos: 0 };
                if c.take(4)? != MAGIC || c.u16()? != VERSION {
                    return Err(MetaError::decode("bad index metadata header"));
                }
                let key = c.key()?;
                let status = c.u16()?;
                let _ = c.u8()?;
                let _ = c.u64()?;
                let identity = std::str::from_utf8(c.lp()?)
                    .map_err(|_| MetaError::decode("bad identity utf-8"))?;
                let _ = c.lp()?;
                let _ = c.lp()?;
                let tag_count = c.u16()?;
                for _ in 0..tag_count {
                    let _ = c.lp()?;
                }
                let header_count = c.u16()?;
                for _ in 0..header_count {
                    let _ = c.lp()?;
                    let _ = c.lp()?;
                }
                if c.pos != raw.len() {
                    return Err(MetaError::decode("trailing metadata bytes"));
                }
                Ok(inspect(key, status, identity))
            })();
            if raw_buf.capacity() > MAX_SCRATCH_CAP {
                *raw_buf = Vec::with_capacity(4096);
            }
            res
        })
    }

    pub fn compressed_len(&self) -> usize {
        self.compressed.len()
    }

    pub fn raw_len(&self) -> usize {
        self.raw_len as usize
    }

    /// True when both blobs share the exact same immutable backing slice
    /// (O(1) pointer+length check, zero zstd decode).
    #[inline]
    pub fn ptr_eq(&self, other: &Self) -> bool {
        self.raw_len == other.raw_len
            && self.compressed.len() == other.compressed.len()
            && std::ptr::eq(self.compressed.as_ptr(), other.compressed.as_ptr())
    }
}

impl DecodedMeta {
    /// Consume `DecodedMeta` to build a `CachedResponse` without cloning headers,
    /// identity, tags, or vary strings, and pre-build the `HeaderMap` once so
    /// every subsequent cache hit clones the table instead of re-hashing ~40 headers.
    pub fn into_cached_response(
        self,
        body: PageBody,
        variants: Vec<(String, Bytes)>,
        variants_filled: bool,
        dict_gen: u32,
        stored_at: Instant,
        ttl: Duration,
        swr: Duration,
        sie: Duration,
    ) -> (PageCacheKey, CachedResponse) {
        let mut h = HeaderMap::with_capacity(self.headers.len() + 5);
        for (k, v) in &self.headers {
            h.append(k.clone(), v.clone());
        }
        (
            self.key,
            CachedResponse {
                status: self.status,
                identity: self.identity,
                headers: self.headers,
                prebuilt_headers: Some(Arc::new(crate::store::PrebuiltHeaders::new(h))),
                body,
                variants,
                variants_filled,
                dict_gen,
                tags: self.tags,
                vary_cookie_name: self.vary_cookie_name,
                vary_value: self.vary_value,
                scope: self.scope,
                stored_at,
                ttl,
                swr,
                sie,
            },
        )
    }
}

#[cfg(test)]
fn encode_raw(key: &PageCacheKey, entry: &CachedResponse) -> Result<Vec<u8>, MetaError> {
    let mut m = Vec::with_capacity(512);
    encode_raw_into(&mut m, key, entry)?;
    Ok(m)
}

fn encode_raw_into(
    m: &mut Vec<u8>,
    key: &PageCacheKey,
    entry: &CachedResponse,
) -> Result<(), MetaError> {
    if entry.tags.len() > u16::MAX as usize || entry.headers.len() > u16::MAX as usize {
        return Err(MetaError::encode("tag/header count over format bound"));
    }
    m.extend_from_slice(&MAGIC);
    m.extend_from_slice(&VERSION.to_le_bytes());
    m.extend_from_slice(&key.vhost_id.to_le_bytes());
    m.push(key.secure as u8);
    push_lp(m, key.host.as_bytes())?;
    push_lp(m, key.path.as_bytes())?;
    push_lp(m, key.normalized_query.as_bytes())?;
    push_lp(m, key.vary_value.as_bytes())?;
    m.extend_from_slice(&key.private_owner.to_le_bytes());
    m.extend_from_slice(&entry.status.to_le_bytes());
    let (is_private, scope_owner) = match entry.scope {
        PageScope::Public => (0u8, 0u64),
        PageScope::Private { owner_hash } => (1u8, owner_hash),
    };
    m.push(is_private);
    m.extend_from_slice(&scope_owner.to_le_bytes());
    push_lp(m, entry.identity.as_bytes())?;
    push_lp(m, entry.vary_cookie_name.as_bytes())?;
    push_lp(m, entry.vary_value.as_bytes())?;
    m.extend_from_slice(&(entry.tags.len() as u16).to_le_bytes());
    for t in &entry.tags {
        push_lp(m, t.as_bytes())?;
    }
    m.extend_from_slice(&(entry.headers.len() as u16).to_le_bytes());
    for (n, v) in &entry.headers {
        push_lp(m, n.as_str().as_bytes())?;
        push_lp(m, v.as_bytes())?;
    }
    if m.len() > MAX_RAW_META {
        return Err(MetaError::encode("raw metadata over format bound"));
    }
    Ok(())
}

fn decode_raw(raw: &[u8]) -> Result<DecodedMeta, MetaError> {
    let mut c = Cursor { buf: raw, pos: 0 };
    if c.take(4)? != MAGIC {
        return Err(MetaError::decode("bad metadata magic"));
    }
    if c.u16()? != VERSION {
        return Err(MetaError::decode("unknown metadata version"));
    }
    let key = c.key()?.to_owned();
    let status = c.u16()?;
    let is_private = c.u8()?;
    let scope_owner = c.u64()?;
    let identity = c.string()?;
    let vary_cookie_name = c.string()?;
    let vary_value = c.string()?;
    let tag_count = c.u16()?;
    let mut tags = Vec::with_capacity(tag_count as usize);
    for _ in 0..tag_count {
        tags.push(Arc::<str>::from(c.string()?));
    }
    let header_count = c.u16()?;
    let mut headers = Vec::with_capacity(header_count as usize);
    for _ in 0..header_count {
        let name =
            HeaderName::from_bytes(c.lp()?).map_err(|_| MetaError::decode("bad header name"))?;
        let value =
            HeaderValue::from_bytes(c.lp()?).map_err(|_| MetaError::decode("bad header value"))?;
        headers.push((name, value));
    }
    if c.pos != raw.len() {
        return Err(MetaError::decode("trailing metadata bytes"));
    }
    let scope = if is_private != 0 {
        PageScope::Private {
            owner_hash: scope_owner,
        }
    } else {
        PageScope::Public
    };
    Ok(DecodedMeta {
        key,
        status,
        identity,
        headers,
        tags,
        vary_cookie_name,
        vary_value,
        scope,
    })
}

fn push_lp(buf: &mut Vec<u8>, bytes: &[u8]) -> Result<(), MetaError> {
    if bytes.len() > u32::MAX as usize {
        return Err(MetaError::encode("field over format bound"));
    }
    buf.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    buf.extend_from_slice(bytes);
    Ok(())
}

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], MetaError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(MetaError::decode("length overflow"))?;
        if end > self.buf.len() {
            return Err(MetaError::decode("field past metadata end"));
        }
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn u8(&mut self) -> Result<u8, MetaError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, MetaError> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }

    fn u32(&mut self) -> Result<u32, MetaError> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }

    fn u64(&mut self) -> Result<u64, MetaError> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }

    fn lp(&mut self) -> Result<&'a [u8], MetaError> {
        let n = self.u32()? as usize;
        self.take(n)
    }

    fn string(&mut self) -> Result<String, MetaError> {
        String::from_utf8(self.lp()?.to_vec()).map_err(|_| MetaError::decode("bad utf-8"))
    }

    fn key(&mut self) -> Result<PageCacheKeyRef<'a>, MetaError> {
        let text = |s| std::str::from_utf8(s).map_err(|_| MetaError::decode("bad key utf-8"));
        Ok(PageCacheKeyRef {
            vhost_id: self.u32()?,
            secure: self.u8()? != 0,
            host: text(self.lp()?)?,
            path: text(self.lp()?)?,
            normalized_query: text(self.lp()?)?,
            vary_value: text(self.lp()?)?,
            private_owner: self.u64()?,
        })
    }
}

pub fn cloned_file_path(body: &PageBody) -> Option<Arc<Path>> {
    match body {
        PageBody::File { path, .. } => Some(path.clone()),
        PageBody::InMem(_) | PageBody::Derived { .. } => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Offline level sweep over REAL metadata (#487). Read-only against a file-tier root:
    /// `HJ_META_SWEEP_DIR=/dev/shm/jetcache cargo test -p hj-pagecache --release --lib \
    ///  -- --ignored meta_level_sweep --nocapture`
    #[test]
    #[ignore]
    fn meta_level_sweep() {
        let root =
            std::env::var("HJ_META_SWEEP_DIR").unwrap_or_else(|_| "/dev/shm/jetcache".into());
        let mut stack = vec![std::path::PathBuf::from(root)];
        let mut raws = Vec::new();
        while let Some(dir) = stack.pop() {
            let Ok(rd) = std::fs::read_dir(&dir) else {
                continue;
            };
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() {
                    stack.push(p);
                } else if raws.len() < 3000
                    && let Ok(se) = crate::diskstore::read_meta(&p)
                {
                    let entry = CachedResponse {
                        status: se.status,
                        identity: se.identity.clone(),
                        headers: se.headers.clone(),
                        prebuilt_headers: None,
                        body: PageBody::InMem(Bytes::new()),
                        variants: Vec::new(),
                        variants_filled: false,
                        dict_gen: se.dict_gen,
                        tags: se.tags.clone(),
                        vary_cookie_name: se.vary_cookie_name.clone(),
                        vary_value: se.vary_value.clone(),
                        scope: se.scope,
                        stored_at: Instant::now(),
                        ttl: se.ttl,
                        swr: se.swr,
                        sie: se.sie,
                    };
                    raws.push(encode_raw(&se.key, &entry).expect("encode_raw"));
                }
            }
        }
        assert!(
            !raws.is_empty(),
            "no scannable entries under the sweep root"
        );
        let raw_total: usize = raws.iter().map(Vec::len).sum();
        println!(
            "entries={} raw_total={} avg_raw={}",
            raws.len(),
            raw_total,
            raw_total / raws.len()
        );
        for level in [1, 3, 5, 6, 9, 12, 15, 19] {
            let enc = EncoderDictionary::copy(META_DICT, level);
            let mut c = Compressor::with_prepared_dictionary(&enc).unwrap();
            for r in raws.iter().take(50) {
                c.compress(r).unwrap();
            }
            let t = Instant::now();
            let mut out = 0usize;
            for r in &raws {
                out += c.compress(r).unwrap().len();
            }
            let us = t.elapsed().as_secs_f64() * 1e6 / raws.len() as f64;
            println!(
                "L{level:>2}: {us:>8.1} us/encode  avg_out={:>5} B  ratio={:.2}",
                out / raws.len(),
                raw_total as f64 / out as f64
            );
        }
    }
    use http::header::{
        CACHE_CONTROL, CONTENT_LANGUAGE, CONTENT_TYPE, REFERRER_POLICY, STRICT_TRANSPORT_SECURITY,
        VARY, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
    };

    fn entry() -> CachedResponse {
        CachedResponse {
            status: 200,
            identity: "https\nexample.com\n/threads/a".to_string(),
            headers: vec![
                (
                    CONTENT_TYPE,
                    HeaderValue::from_static("text/html; charset=utf-8"),
                ),
                (
                    CACHE_CONTROL,
                    HeaderValue::from_static("public, max-age=900"),
                ),
            ],
            prebuilt_headers: None,
            body: PageBody::InMem(Bytes::from_static(b"body")),
            variants: Vec::new(),
            variants_filled: false,
            dict_gen: 0,
            tags: vec![Arc::from("T1"), Arc::from("F2")],
            vary_cookie_name: "xf_language_id".to_string(),
            vary_value: "1".to_string(),
            scope: PageScope::Public,
            stored_at: Instant::now(),
            ttl: Duration::from_secs(900),
            swr: Duration::ZERO,
            sie: Duration::ZERO,
        }
    }

    #[test]
    fn metadata_blob_round_trips() {
        let key = PageCacheKey::public(7, true, "example.com", "/threads/a", "b=2");
        let blob = MetaBlob::encode(&key, &entry()).unwrap();
        assert!(blob.compressed_len() < blob.raw_len());
        let got = blob.decode().unwrap();
        assert_eq!(got.key, key);
        assert_eq!(got.identity, "https\nexample.com\n/threads/a");
        assert_eq!(got.headers.len(), 2);
        assert_eq!(got.tags.len(), 2);
        assert_eq!(got.vary_cookie_name, "xf_language_id");
    }

    #[test]
    fn private_scope_round_trips_even_with_owner_zero() {
        // A private session whose owner hash is 0 must NOT decode as Public (the old
        // `owner == 0` sentinel did exactly that). The explicit scope flag fixes it.
        let key = PageCacheKey::public(7, true, "example.com", "/account/", "");
        let mut e = entry();
        e.scope = PageScope::Private { owner_hash: 0 };
        let got = MetaBlob::encode(&key, &e).unwrap().decode().unwrap();
        assert_eq!(got.scope, PageScope::Private { owner_hash: 0 });

        // A non-zero private owner and a public entry still round-trip correctly.
        e.scope = PageScope::Private { owner_hash: 42 };
        let got = MetaBlob::encode(&key, &e).unwrap().decode().unwrap();
        assert_eq!(got.scope, PageScope::Private { owner_hash: 42 });
        e.scope = PageScope::Public;
        let got = MetaBlob::encode(&key, &e).unwrap().decode().unwrap();
        assert_eq!(got.scope, PageScope::Public);
    }

    #[test]
    fn malformed_blob_fails_closed() {
        let blob = MetaBlob {
            compressed: Bytes::from_static(b"not zstd"),
            raw_len: 128,
        };
        assert!(blob.decode().is_err());
    }

    // A wholly synthetic public-page header set. It intentionally overlaps the generator's
    // reserved-domain fixtures so this test measures the checked-in dictionary without relying on
    // production-derived values.
    fn synthetic_entry() -> CachedResponse {
        CachedResponse {
            status: 200,
            identity: "https\ncache-a.example\n/articles/amber-atlas.12345/".to_string(),
            prebuilt_headers: None,
            headers: vec![
                (
                    CONTENT_TYPE,
                    HeaderValue::from_static("text/html; charset=utf-8"),
                ),
                (
                    CACHE_CONTROL,
                    HeaderValue::from_static("public, max-age=900"),
                ),
                (VARY, HeaderValue::from_static("Accept-Encoding")),
                (X_FRAME_OPTIONS, HeaderValue::from_static("SAMEORIGIN")),
                (X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff")),
                (
                    REFERRER_POLICY,
                    HeaderValue::from_static("strict-origin-when-cross-origin"),
                ),
                (CONTENT_LANGUAGE, HeaderValue::from_static("en-US")),
                (
                    STRICT_TRANSPORT_SECURITY,
                    HeaderValue::from_static("max-age=31536000; includeSubDomains; preload"),
                ),
            ],
            body: PageBody::InMem(Bytes::from_static(b"body")),
            variants: Vec::new(),
            variants_filled: false,
            dict_gen: 0,
            tags: vec![
                Arc::from("public"),
                Arc::from("item_12345"),
                Arc::from("guest"),
            ],
            vary_cookie_name: "theme".to_string(),
            vary_value: String::new(),
            scope: PageScope::Public,
            stored_at: Instant::now(),
            ttl: Duration::from_secs(900),
            swr: Duration::ZERO,
            sie: Duration::ZERO,
        }
    }

    #[test]
    fn synthetic_dict_beats_no_dict_on_representative_headers() {
        // The synthetic dictionary must actually pay off on a representative fixture.
        let key = PageCacheKey::public(
            7,
            true,
            "cache-a.example",
            "/articles/amber-atlas.12345/",
            "",
        );
        let e = synthetic_entry();
        let raw = encode_raw(&key, &e).unwrap();
        let no_dict = zstd::bulk::compress(&raw, ZSTD_LEVEL).expect("no-dict encode");
        let blob = MetaBlob::encode(&key, &e).unwrap();
        assert!(
            blob.compressed_len() < no_dict.len(),
            "dict ({}) should beat no-dict ({}) on a realistic header set",
            blob.compressed_len(),
            no_dict.len()
        );
    }

    #[test]
    fn synthetic_entry_round_trips_through_dict() {
        let key = PageCacheKey::public(
            7,
            true,
            "cache-a.example",
            "/articles/amber-atlas.12345/",
            "page=2",
        );
        let e = synthetic_entry();
        let blob = MetaBlob::encode(&key, &e).unwrap();
        let got = blob.decode().unwrap();
        assert_eq!(got.key, key);
        assert_eq!(got.status, 200);
        assert_eq!(got.headers.len(), 8);
        assert_eq!(got.tags.len(), 3);
        assert_eq!(got.identity, e.identity);
    }

    #[test]
    fn purge_key_preserves_every_dimension_and_rejects_a_truncated_blob() {
        let key = PageCacheKey {
            vhost_id: 193,
            secure: false,
            host: "alias.example".into(),
            path: "/a/b/".into(),
            normalized_query: "a=b".into(),
            vary_value: "lang=es".into(),
            private_owner: 42,
        };
        let mut blob = MetaBlob::encode(&key, &entry()).unwrap();
        assert_eq!(blob.purge_key().unwrap(), key);
        assert_eq!(blob.decode().unwrap().key, key);
        blob.compressed.truncate(blob.compressed.len() / 2);
        assert!(blob.purge_key().is_err());
    }

    #[test]
    fn over_bound_raw_len_is_rejected_before_decompress() {
        // The bomb guard must fire on a too-large declared raw_len even if the bytes are junk.
        let blob = MetaBlob {
            compressed: Bytes::from_static(b"\x28\xb5\x2f\xfd"),
            raw_len: (MAX_RAW_META + 1) as u32,
        };
        assert!(blob.decode().is_err());
    }

    #[test]
    fn embedded_dictionary_has_synthetic_provenance_marker() {
        assert_eq!(&META_DICT[..4], b"\x37\xa4\x30\xec");
        assert_eq!(
            u32::from_le_bytes(META_DICT[4..8].try_into().unwrap()),
            SYNTHETIC_META_DICT_ID,
        );
        assert_eq!(META_DICT.len(), 16_384);
    }
}
