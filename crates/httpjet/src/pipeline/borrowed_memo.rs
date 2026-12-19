use super::*;

/// Thread-local 64-slot direct-mapped H2 memo hint keyed by the monotonic
/// `RequestHeadTemplate::template_id` (unique per distinct repeated HPACK head
/// on an H2 connection). Covers both static and page-cached H2 responses while
/// keeping every security, purge, TTL, throttle, telemetry, and logging check
/// live, and avoiding cross-core `Arc<AccessLogger>` refcount bouncing.
struct H2MemoHint {
    template_id: u64,
    state_ptr: usize,
    generation: u64,
    peer_ip: IpAddr,
    is_tls: bool,
    client_auth_requested: bool,
    peer_unix: bool,
    purge_epoch: u64,
    response_epoch: Option<Arc<str>>,
    vhost_idx: usize,
    client_ip: IpAddr,
    date_sec: u64,
    expires_delta_secs: Option<u64>,
    expires: std::time::Instant,
    page: Option<fast_memo::PageMemoServe>,
    headers: Arc<http::HeaderMap>,
    body: bytes::Bytes,
    log: Option<Arc<hj_log::AccessLogger>>,
    log_chunk_slot: usize,
    log_prefix: Option<Box<[u8]>>,
}

const H2_MEMO_HINT_SLOTS: usize = 512;

thread_local! {
    static H2_MEMO_HINTS: std::cell::RefCell<[Option<H2MemoHint>; H2_MEMO_HINT_SLOTS]> =
        const { std::cell::RefCell::new([const { None }; H2_MEMO_HINT_SLOTS]) };
}

#[inline]
fn compute_expires_delta_secs(headers: &http::HeaderMap, date_sec: u64) -> Option<u64> {
    let raw = headers.get(http::header::EXPIRES)?.to_str().ok()?;
    let exp = httpdate::parse_http_date(raw).ok()?;
    let exp_sec = exp.duration_since(std::time::UNIX_EPOCH).ok()?.as_secs();
    exp_sec.checked_sub(date_sec)
}

#[inline]
fn refresh_date_and_expires_in_place(
    headers: &mut Arc<http::HeaderMap>,
    date_sec: u64,
    new_date: http::HeaderValue,
    expires_delta_secs: Option<u64>,
) -> bool {
    if headers.contains_key(http::header::EXPIRES) {
        let Some(delta) = expires_delta_secs else {
            return false;
        };
        let Some(exp_sec) = date_sec.checked_add(delta) else {
            return false;
        };
        let exp_str = httpdate::fmt_http_date(
            std::time::UNIX_EPOCH + std::time::Duration::from_secs(exp_sec),
        );
        let Ok(exp_val) = http::HeaderValue::from_str(&exp_str) else {
            return false;
        };
        let map = Arc::make_mut(headers);
        map.insert(http::header::DATE, new_date);
        map.insert(http::header::EXPIRES, exp_val);
        true
    } else {
        Arc::make_mut(headers).insert(http::header::DATE, new_date);
        true
    }
}

#[inline]
fn refresh_page_age_in_place(
    page: &mut fast_memo::PageMemoServe,
    headers: &mut Arc<http::HeaderMap>,
    now: std::time::Instant,
) {
    if page.stamp_age {
        let age_sec = now.saturating_duration_since(page.stored_at).as_secs();
        if age_sec != page.stamped_age_sec {
            Arc::make_mut(headers).insert(http::header::AGE, http::HeaderValue::from(age_sec));
            page.stamped_age_sec = age_sec;
        }
    }
}

/// Probe only a transport-validated, complete H2 GET head. Every application
/// guard remains live; returning `false` grants nothing and uses the ordinary
/// handler path. On a warm `H2_MEMO_HINTS` hit, invokes `visit` with borrowed
/// `&Arc<HeaderMap>` and `&Bytes` directly inside the TLS borrow — zero
/// `Arc`/`Bytes` atomic RMWs when the caller emits inline.
#[allow(clippy::too_many_arguments)]
pub(crate) fn probe_borrowed_h2_memo(
    state: &ServerState,
    listener: &str,
    peer_ip: IpAddr,
    is_tls: bool,
    client_auth_requested: bool,
    peer_unix: bool,
    proto: Proto,
    tls: Option<&hj_core::TlsParams>,
    template_id: u64,
    method: &http::Method,
    uri: &http::Uri,
    headers: &http::HeaderMap,
    batch_now: Option<std::time::Instant>,
    visit: &mut dyn FnMut(&Arc<http::HeaderMap>, &bytes::Bytes, bool) -> bool,
) -> BorrowedMemoOutcome {
    if proto != Proto::Http2 {
        return BorrowedMemoOutcome::Bypassed;
    }
    if template_id != 0
        && !state.request_id_header
        && state.waf.is_none()
        && state.extensions.is_empty()
    {
        #[cfg(feature = "otel")]
        let otel_on = crate::otel::enabled();
        #[cfg(not(feature = "otel"))]
        let otel_on = false;
        if !otel_on {
            let state_ptr = std::ptr::from_ref(state) as usize;
            let purge_epoch = state
                .page_cache
                .as_ref()
                .map_or(0, |store| store.memo_epoch());
            let slot_idx = (template_id as usize) & (H2_MEMO_HINT_SLOTS - 1);
            let fast_hit = H2_MEMO_HINTS.with(|cell| {
                let mut table = cell.borrow_mut();
                let Some(slot) = table.get_mut(slot_idx) else {
                    return false;
                };
                let Some(hint) = slot.as_mut() else {
                    return false;
                };
                if hint.template_id != template_id
                    || hint.peer_ip != peer_ip
                    || hint.is_tls != is_tls
                    || hint.client_auth_requested != client_auth_requested
                    || hint.peer_unix != peer_unix
                {
                    return false;
                }
                let now = batch_now.unwrap_or_else(std::time::Instant::now);
                // A stale hint can never hit again: drop it so its body does not
                // outlive the memo budget that admitted it.
                if hint.state_ptr != state_ptr
                    || hint.generation != state.generation
                    || hint.purge_epoch != purge_epoch
                    || hint.response_epoch.as_deref() != state.response_cache_epoch.as_deref()
                    || now >= hint.expires
                    || hint
                        .page
                        .as_ref()
                        .is_some_and(|page| now >= page.deadline || !page.lease.is_current())
                {
                    *slot = None;
                    return false;
                }
                let Some(hint) = slot.as_mut() else {
                    return false;
                };
                // Phase-align `Age` and `Date` header updates onto the same 1-second
                // `date_sec` tick so `Arc::make_mut` (which invalidates all 32 H2
                // connections' HPACK caches) fires at most 1x/sec instead of 2x/sec.
                let (date_sec, changed) = hj_core::http_date_sec_if_changed(now, hint.date_sec);
                if let Some(new_date) = changed {
                    if !refresh_date_and_expires_in_place(
                        &mut hint.headers,
                        date_sec,
                        new_date,
                        hint.expires_delta_secs,
                    ) {
                        return false;
                    }
                    if let Some(page) = hint.page.as_mut() {
                        refresh_page_age_in_place(page, &mut hint.headers, now);
                    }
                    hint.date_sec = date_sec;
                }
                let throttle_disabled = state.client_throttle.is_disabled();
                if !throttle_disabled
                    && !state
                        .client_throttle
                        .allow_deferring_rejection_at(hint.client_ip, now)
                {
                    return false;
                }
                let batch_eligible =
                    throttle_disabled && (hint.log.is_none() || hint.log_prefix.is_some());
                let batch_seeded = visit(&hint.headers, &hint.body, batch_eligible);
                if !(batch_eligible && batch_seeded) {
                    state
                        .metrics
                        .fast_memo_hits
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if let Some(page) = hint.page.as_ref() {
                        state
                            .telemetry
                            .record_cache_hit_idx(peer_ip.is_loopback(), hint.vhost_idx);
                        crate::lscache::record_response_memo_hit_codec(
                            state,
                            page.key_hash,
                            page.variant_codec,
                        );
                    }
                    state.telemetry.record_request(
                        Proto::Http2,
                        200,
                        std::time::Duration::ZERO,
                        hint.vhost_idx,
                    );
                    if let Some(log) = hint.log.as_ref() {
                        let req_id = hj_core::reqid::next().as_u64();
                        if let Some(prefix) = hint.log_prefix.as_deref() {
                            record_prefixed_access_line(
                                log,
                                hint.log_chunk_slot,
                                now,
                                prefix,
                                req_id,
                            );
                        } else {
                            record_fast_memo_log_only(
                                log,
                                hint.client_ip,
                                peer_unix,
                                Proto::Http2,
                                method,
                                uri,
                                headers,
                                now,
                                date_sec,
                                req_id,
                                200,
                                hint.body.len() as u64,
                            );
                        }
                    }
                }
                true
            });
            if fast_hit {
                return BorrowedMemoOutcome::Hit;
            }
        }
    }
    let mut probed_miss = false;
    if let Some((hdrs, body)) = probe_borrowed_memo_inner(
        state,
        listener,
        peer_ip,
        is_tls,
        client_auth_requested,
        peer_unix,
        proto,
        tls,
        template_id,
        method,
        uri,
        headers,
        None,
        None,
        Some(&mut probed_miss),
    ) {
        visit(&hdrs, &body, false);
        BorrowedMemoOutcome::Hit
    } else if probed_miss {
        BorrowedMemoOutcome::Missed
    } else {
        BorrowedMemoOutcome::Bypassed
    }
}

/// Commit `count` additional byte-identical H2 borrowed-memo frames served
/// inside the same TCP read batch in one shot (1x metrics, 1x telemetry,
/// 1x pagecache counters, 1x `ACCESS_CHUNKS` append).
pub(crate) fn commit_borrowed_h2_memo_batch(
    state: &ServerState,
    peer_ip: IpAddr,
    template_id: u64,
    now: std::time::Instant,
    count: u64,
) {
    if count == 0 || template_id == 0 {
        return;
    }
    let slot_idx = (template_id as usize) & (H2_MEMO_HINT_SLOTS - 1);
    H2_MEMO_HINTS.with(|cell| {
        let table = cell.borrow();
        let Some(hint) = table.get(slot_idx).and_then(Option::as_ref) else {
            return;
        };
        if hint.template_id != template_id {
            return;
        }
        state
            .metrics
            .fast_memo_hits
            .fetch_add(count, std::sync::atomic::Ordering::Relaxed);
        if let Some(page) = hint.page.as_ref() {
            state.telemetry.record_cache_hits_batch_idx(
                peer_ip.is_loopback(),
                hint.vhost_idx,
                count,
            );
            crate::lscache::record_response_memo_hits_batch(
                state,
                page.key_hash,
                page.variant_codec,
                count,
            );
        }
        state
            .telemetry
            .record_requests_batch_200(Proto::Http2, hint.vhost_idx, count);
        if let Some(log) = hint.log.as_ref()
            && let Some(prefix) = hint.log_prefix.as_deref()
        {
            record_prefixed_access_lines_batch(log, hint.log_chunk_slot, now, prefix, count);
        }
    });
}

/// True when the `H2_MEMO_HINTS` slot for `template_id` is safe for intra-batch
/// replay (per-IP throttling disabled, and either access logging is off or uses
/// a precomputed `log_prefix`).
pub(crate) fn h2_memo_batch_eligible(state: &ServerState, template_id: u64) -> bool {
    if template_id == 0 || !state.client_throttle.is_disabled() {
        return false;
    }
    let slot_idx = (template_id as usize) & (H2_MEMO_HINT_SLOTS - 1);
    H2_MEMO_HINTS.with(|cell| {
        let table = cell.borrow();
        let Some(hint) = table.get(slot_idx).and_then(Option::as_ref) else {
            return false;
        };
        hint.template_id == template_id && (hint.log.is_none() || hint.log_prefix.is_some())
    })
}

/// Per-connection H1 keep-alive memo hint: when `H1RequestHeadCache` confirms
/// the incoming request wire bytes are byte-for-byte identical to the previous
/// request on the same TCP connection, reuse the resolved static memo entry
/// while still validating `generation`, `purge_epoch`, `response_epoch`,
/// `expires`, `date_sec`, `client_throttle`, telemetry, and access logging.
pub(crate) struct H1MemoHint {
    state_ptr: usize,
    generation: u64,
    purge_epoch: u64,
    response_epoch: Option<Arc<str>>,
    vhost_idx: usize,
    peer_is_loopback: bool,
    client_ip: IpAddr,
    date_sec: u64,
    date_override: Option<http::HeaderValue>,
    expires_delta_secs: Option<u64>,
    expires: std::time::Instant,
    page: Option<fast_memo::PageMemoServe>,
    headers: Arc<http::HeaderMap>,
    body: bytes::Bytes,
    log: Option<Arc<hj_log::AccessLogger>>,
    log_chunk_slot: usize,
    log_prefix: Option<Box<[u8]>>,
    pending_hits: u64,
    batch_started: Option<std::time::Instant>,
    last_now: Option<std::time::Instant>,
}

const H1_MEMO_BATCH_FLUSH: u64 = 64;
const H1_MEMO_BATCH_MAX_AGE: std::time::Duration = std::time::Duration::from_millis(250);

/// Flush any buffered H1 memo hits on `hint_slot` into metrics, telemetry, and
/// access logs in one batched shot. Called on hint invalidation, 250ms batch
/// age (#1291), and connection exit.
pub(crate) fn flush_h1_memo_hint(state: &ServerState, hint_slot: &mut Option<H1MemoHint>) {
    let Some(hint) = hint_slot.as_mut() else {
        return;
    };
    let count = std::mem::take(&mut hint.pending_hits);
    hint.batch_started = None;
    if count == 0 {
        return;
    }
    state
        .metrics
        .fast_memo_hits
        .fetch_add(count, std::sync::atomic::Ordering::Relaxed);
    if let Some(page) = hint.page.as_ref() {
        state
            .telemetry
            .record_cache_hits_batch_idx(hint.peer_is_loopback, hint.vhost_idx, count);
        crate::lscache::record_response_memo_hits_batch(
            state,
            page.key_hash,
            page.variant_codec,
            count,
        );
    }
    state
        .telemetry
        .record_requests_batch_200(Proto::Http1, hint.vhost_idx, count);
    if let Some(log) = hint.log.as_ref()
        && let Some(prefix) = hint.log_prefix.as_deref()
    {
        let now = hint.last_now.unwrap_or_else(std::time::Instant::now);
        record_prefixed_access_lines_batch(log, hint.log_chunk_slot, now, prefix, count);
    }
}

/// Thread-local 1-slot route/policy cache for `probe_borrowed_memo_inner`
/// (shared by H2 and H1 on the same monoio core). Skips 6 hash/CIDR lookups
/// (`router`, `acl`, `mtls`, `inline_rules`, `vhost_idx`, `access_logger`) on
/// repeated requests to the same `(generation, listener, host, peer_ip)`.
struct BorrowedRouteEntry {
    state_ptr: usize,
    generation: u64,
    listener: String,
    host: String,
    peer_ip: IpAddr,
    vhost_name: Arc<str>,
    vhost_idx: usize,
    trusted_proxy: bool,
    log: Option<Arc<hj_log::AccessLogger>>,
}

const BORROWED_ROUTE_CACHE_SLOTS: usize = 16;

#[inline]
fn borrowed_route_slot(host: &str) -> usize {
    use std::hash::{Hash, Hasher};
    let mut h = rustc_hash::FxHasher::default();
    host.hash(&mut h);
    (h.finish() as usize) & (BORROWED_ROUTE_CACHE_SLOTS - 1)
}

thread_local! {
    static BORROWED_ROUTE_CACHE: std::cell::RefCell<[Option<BorrowedRouteEntry>; BORROWED_ROUTE_CACHE_SLOTS]> =
        const { std::cell::RefCell::new([const { None }; BORROWED_ROUTE_CACHE_SLOTS]) };
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum BorrowedMemoOutcome {
    Hit,
    Missed,
    Bypassed,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn probe_borrowed_h1_memo_with_hint(
    state: &ServerState,
    listener: &str,
    peer_ip: IpAddr,
    is_tls: bool,
    client_auth_requested: bool,
    peer_unix: bool,
    tls: Option<&hj_core::TlsParams>,
    method: &http::Method,
    uri: &http::Uri,
    headers: &http::HeaderMap,
    now: std::time::Instant,
    mut hint_slot: Option<&mut Option<H1MemoHint>>,
    visit: &mut dyn FnMut(&Arc<http::HeaderMap>, &bytes::Bytes, Option<&http::HeaderValue>),
) -> BorrowedMemoOutcome {
    let state_ptr = std::ptr::from_ref(state) as usize;
    if let Some(slot) = hint_slot.as_deref_mut()
        && let Some(hint) = slot.as_mut()
        && hint.state_ptr == state_ptr
        && hint.generation == state.generation
        && hint.purge_epoch
            == state
                .page_cache
                .as_ref()
                .map_or(0, |store| store.memo_epoch())
        && hint.response_epoch.as_deref() == state.response_cache_epoch.as_deref()
        && now < hint.expires
        && hint
            .page
            .as_ref()
            .is_none_or(|page| now < page.deadline && page.lease.is_current())
    {
        if let Some(page) = hint.page.as_mut() {
            refresh_page_age_in_place(page, &mut hint.headers, now);
        }
        let (date_sec, changed) = hj_core::http_date_sec_if_changed(now, hint.date_sec);
        let date_ok = if let Some(new_date) = changed {
            if hint.headers.contains_key(http::header::EXPIRES) {
                if refresh_date_and_expires_in_place(
                    &mut hint.headers,
                    date_sec,
                    new_date,
                    hint.expires_delta_secs,
                ) {
                    hint.date_sec = date_sec;
                    hint.date_override = None;
                    true
                } else {
                    false
                }
            } else {
                hint.date_sec = date_sec;
                hint.date_override = Some(new_date);
                true
            }
        } else {
            true
        };
        let throttle_disabled = state.client_throttle.is_disabled();
        if date_ok
            && (throttle_disabled
                || state
                    .client_throttle
                    .allow_deferring_rejection_at(hint.client_ip, now))
        {
            if throttle_disabled && (hint.log.is_none() || hint.log_prefix.is_some()) {
                if hint.pending_hits == 0 {
                    hint.batch_started = Some(now);
                }
                hint.pending_hits += 1;
                hint.last_now = Some(now);
                if hint.pending_hits >= H1_MEMO_BATCH_FLUSH
                    || hint
                        .batch_started
                        .is_some_and(|t| now.saturating_duration_since(t) >= H1_MEMO_BATCH_MAX_AGE)
                {
                    let count = std::mem::take(&mut hint.pending_hits);
                    hint.batch_started = None;
                    state
                        .metrics
                        .fast_memo_hits
                        .fetch_add(count, std::sync::atomic::Ordering::Relaxed);
                    if let Some(page) = hint.page.as_ref() {
                        state.telemetry.record_cache_hits_batch_idx(
                            hint.peer_is_loopback,
                            hint.vhost_idx,
                            count,
                        );
                        crate::lscache::record_response_memo_hits_batch(
                            state,
                            page.key_hash,
                            page.variant_codec,
                            count,
                        );
                    }
                    state
                        .telemetry
                        .record_requests_batch_200(Proto::Http1, hint.vhost_idx, count);
                    if let Some(log) = hint.log.as_ref()
                        && let Some(prefix) = hint.log_prefix.as_deref()
                    {
                        record_prefixed_access_lines_batch(
                            log,
                            hint.log_chunk_slot,
                            now,
                            prefix,
                            count,
                        );
                    }
                }
            } else {
                state
                    .metrics
                    .fast_memo_hits
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if let Some(page) = hint.page.as_ref() {
                    state
                        .telemetry
                        .record_cache_hit_idx(hint.peer_is_loopback, hint.vhost_idx);
                    crate::lscache::record_response_memo_hit_codec(
                        state,
                        page.key_hash,
                        page.variant_codec,
                    );
                }
                state.telemetry.record_request(
                    Proto::Http1,
                    200,
                    std::time::Duration::ZERO,
                    hint.vhost_idx,
                );
                if let Some(log) = hint.log.as_ref() {
                    let req_id = hj_core::reqid::next().as_u64();
                    if let Some(prefix) = hint.log_prefix.as_deref() {
                        record_prefixed_access_line(log, hint.log_chunk_slot, now, prefix, req_id);
                    } else {
                        record_fast_memo_log_only(
                            log,
                            hint.client_ip,
                            peer_unix,
                            Proto::Http1,
                            method,
                            uri,
                            headers,
                            now,
                            date_sec,
                            req_id,
                            200,
                            hint.body.len() as u64,
                        );
                    }
                }
            }
            visit(&hint.headers, &hint.body, hint.date_override.as_ref());
            return BorrowedMemoOutcome::Hit;
        }
    }
    if let Some(slot) = hint_slot.as_deref_mut()
        && slot.is_some()
    {
        flush_h1_memo_hint(state, slot);
        *slot = None;
    }
    let mut probed_miss = false;
    if let Some((hdrs, body)) = probe_borrowed_memo_inner(
        state,
        listener,
        peer_ip,
        is_tls,
        client_auth_requested,
        peer_unix,
        Proto::Http1,
        tls,
        0,
        method,
        uri,
        headers,
        hint_slot,
        None,
        Some(&mut probed_miss),
    ) {
        visit(&hdrs, &body, None);
        BorrowedMemoOutcome::Hit
    } else if probed_miss {
        BorrowedMemoOutcome::Missed
    } else {
        BorrowedMemoOutcome::Bypassed
    }
}

const H3_RAW_MEMO_SLOTS: usize = 256;
const H3_RAW_QPACK_MAX: usize = 3072;

/// Thread-local 64-slot direct-mapped H3 memo hint keyed by exact validated raw
/// QPACK field-section bytes (`raw_qpack == field`). Populated only AFTER full
/// RFC 9114 QPACK decode + authorized `probe_borrowed_h3_memo` hit, allowing
/// `drive_one_conn` to serve repeated H3 static/page-cache GETs directly with
/// zero QPACK decode, zero `http::Request`/`HeaderMap` allocation, zero
/// `Recycled<F>` boxing, and zero `flume` completion-channel hops.
struct H3RawMemoHint {
    raw_hash: u64,
    raw_qpack: Box<[u8]>,
    state_ptr: usize,
    generation: u64,
    listener: Box<str>,
    peer_ip: IpAddr,
    peer_is_loopback: bool,
    client_auth_requested: bool,
    has_client_cert: bool,
    purge_epoch: u64,
    response_epoch: Option<Arc<str>>,
    vhost_idx: usize,
    client_ip: IpAddr,
    date_sec: u64,
    expires_delta_secs: Option<u64>,
    expires: std::time::Instant,
    page: Option<fast_memo::PageMemoServe>,
    headers: Arc<http::HeaderMap>,
    body: bytes::Bytes,
    log: Option<Arc<hj_log::AccessLogger>>,
    log_chunk_slot: usize,
    log_prefix: Option<Box<[u8]>>,
    pending_hits: u64,
    batch_started: Option<std::time::Instant>,
    last_now: Option<std::time::Instant>,
}

fn flush_h3_raw_memo_hint(state: &ServerState, hint: &mut H3RawMemoHint) {
    let count = std::mem::take(&mut hint.pending_hits);
    hint.batch_started = None;
    if count == 0 {
        return;
    }
    state
        .metrics
        .fast_memo_hits
        .fetch_add(count, std::sync::atomic::Ordering::Relaxed);
    if let Some(page) = hint.page.as_ref() {
        state
            .telemetry
            .record_cache_hits_batch_idx(hint.peer_is_loopback, hint.vhost_idx, count);
        crate::lscache::record_response_memo_hits_batch(
            state,
            page.key_hash,
            page.variant_codec,
            count,
        );
    }
    state
        .telemetry
        .record_requests_batch_200(Proto::Http3, hint.vhost_idx, count);
    if let Some(log) = hint.log.as_ref()
        && let Some(prefix) = hint.log_prefix.as_deref()
    {
        let now = hint.last_now.unwrap_or_else(std::time::Instant::now);
        record_prefixed_access_lines_batch(log, hint.log_chunk_slot, now, prefix, count);
    }
}

/// Flush all pending batched hits from `H3_RAW_MEMO_HINTS` on the calling worker
/// thread (called on H3 shutdown and periodic maintenance so idle connections
/// never lose buffered access logs or metrics).
pub(crate) fn flush_all_h3_raw_memo_hints(state: &ServerState) {
    let state_ptr = std::ptr::from_ref(state) as usize;
    H3_RAW_MEMO_HINTS.with(|cell| {
        if let Ok(mut table) = cell.try_borrow_mut() {
            for slot in table.iter_mut() {
                if let Some(hint) = slot.as_mut()
                    && hint.state_ptr == state_ptr
                    && hint.pending_hits > 0
                {
                    flush_h3_raw_memo_hint(state, hint);
                }
            }
        }
    });
}

thread_local! {
    static H3_RAW_MEMO_HINTS: std::cell::RefCell<[Option<H3RawMemoHint>; H3_RAW_MEMO_SLOTS]> =
        const { std::cell::RefCell::new([const { None }; H3_RAW_MEMO_SLOTS]) };
}

#[inline]
fn hash_raw_qpack(raw: &[u8]) -> u64 {
    use std::hash::Hasher;
    let mut h = rustc_hash::FxHasher::default();
    h.write(raw);
    h.finish()
}

/// Zero-allocation synchronous H3 fast-memo probe directly from raw QPACK bytes.
/// Invokes `visit` with borrowed `(&Arc<HeaderMap>, &Bytes)` inside the TLS
/// borrow; returning `true` confirms the response was written/queued and records
/// metrics, telemetry, and access logs. Any miss, expiry, or guard mismatch
/// returns `false` so the caller falls through to the full RFC 9114 path.
#[allow(clippy::too_many_arguments)]
#[inline]
fn h3_raw_memo_slot(raw_hash: u64, peer_ip: IpAddr) -> usize {
    let ip_mix = match peer_ip {
        IpAddr::V4(v4) => u64::from(u32::from(v4)),
        IpAddr::V6(v6) => {
            let b = v6.octets();
            u64::from_ne_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
                ^ u64::from_ne_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]])
        }
    };
    let mixed =
        (raw_hash ^ ip_mix.wrapping_mul(0x9e37_79b9_7f4a_7c15)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    ((mixed ^ (mixed >> 32)) as usize) & (H3_RAW_MEMO_SLOTS - 1)
}

pub(crate) fn probe_borrowed_h3_raw_memo(
    state: &ServerState,
    listener: &str,
    peer_ip: IpAddr,
    client_auth_requested: bool,
    has_client_cert: bool,
    raw_qpack: &[u8],
    now: std::time::Instant,
    visit: &mut dyn FnMut(&Arc<http::HeaderMap>, &bytes::Bytes) -> bool,
) -> bool {
    if raw_qpack.is_empty()
        || raw_qpack.len() > H3_RAW_QPACK_MAX
        || state.request_id_header
        || state.waf.is_some()
        || !state.extensions.is_empty()
    {
        return false;
    }
    #[cfg(feature = "otel")]
    if crate::otel::enabled() {
        return false;
    }
    let raw_hash = hash_raw_qpack(raw_qpack);
    let slot_idx = h3_raw_memo_slot(raw_hash, peer_ip);
    let state_ptr = std::ptr::from_ref(state) as usize;
    let purge_epoch = state
        .page_cache
        .as_ref()
        .map_or(0, |store| store.memo_epoch());
    H3_RAW_MEMO_HINTS.with(|cell| {
        let mut table = cell.borrow_mut();
        let Some(hint) = table.get_mut(slot_idx).and_then(Option::as_mut) else {
            return false;
        };
        if hint.raw_hash != raw_hash
            || hint.state_ptr != state_ptr
            || hint.generation != state.generation
            || hint.peer_ip != peer_ip
            || hint.client_auth_requested != client_auth_requested
            || hint.has_client_cert != has_client_cert
            || hint.purge_epoch != purge_epoch
            || hint.listener.as_ref() != listener
            || hint.response_epoch.as_deref() != state.response_cache_epoch.as_deref()
            || &*hint.raw_qpack != raw_qpack
        {
            if hint.state_ptr == state_ptr && hint.pending_hits > 0 {
                flush_h3_raw_memo_hint(state, hint);
            }
            return false;
        }
        if now >= hint.expires {
            if hint.pending_hits > 0 {
                flush_h3_raw_memo_hint(state, hint);
            }
            return false;
        }
        if let Some(page) = hint.page.as_mut() {
            if now >= page.deadline || !page.lease.is_current() {
                if hint.pending_hits > 0 {
                    flush_h3_raw_memo_hint(state, hint);
                }
                return false;
            }
            refresh_page_age_in_place(page, &mut hint.headers, now);
        }
        let (date_sec, changed) = hj_core::http_date_sec_if_changed(now, hint.date_sec);
        if let Some(new_date) = changed {
            if !refresh_date_and_expires_in_place(
                &mut hint.headers,
                date_sec,
                new_date,
                hint.expires_delta_secs,
            ) {
                if hint.pending_hits > 0 {
                    flush_h3_raw_memo_hint(state, hint);
                }
                return false;
            }
            hint.date_sec = date_sec;
        }
        let throttle_disabled = state.client_throttle.is_disabled();
        if !throttle_disabled
            && !state
                .client_throttle
                .allow_deferring_rejection_at(hint.client_ip, now)
        {
            if hint.pending_hits > 0 {
                flush_h3_raw_memo_hint(state, hint);
            }
            return false;
        }
        if !visit(&hint.headers, &hint.body) {
            return false;
        }
        if throttle_disabled && (hint.log.is_none() || hint.log_prefix.is_some()) {
            if hint.pending_hits == 0 {
                hint.batch_started = Some(now);
            }
            hint.pending_hits += 1;
            hint.last_now = Some(now);
            if hint.pending_hits >= H1_MEMO_BATCH_FLUSH
                || hint
                    .batch_started
                    .is_some_and(|t| now.saturating_duration_since(t) >= H1_MEMO_BATCH_MAX_AGE)
            {
                flush_h3_raw_memo_hint(state, hint);
            }
        } else {
            state
                .metrics
                .fast_memo_hits
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if let Some(page) = hint.page.as_ref() {
                state
                    .telemetry
                    .record_cache_hit_idx(hint.peer_is_loopback, hint.vhost_idx);
                crate::lscache::record_response_memo_hit_codec(
                    state,
                    page.key_hash,
                    page.variant_codec,
                );
            }
            state.telemetry.record_request(
                Proto::Http3,
                200,
                std::time::Duration::ZERO,
                hint.vhost_idx,
            );
            if let Some(log) = hint.log.as_ref()
                && let Some(prefix) = hint.log_prefix.as_deref()
            {
                let req_id = hj_core::reqid::next().as_u64();
                record_prefixed_access_line(log, hint.log_chunk_slot, now, prefix, req_id);
            }
        }
        true
    })
}

/// Synchronous borrowed fast-memo probe for HTTP/3 requests on-core.
/// Returns `(hit, probed_miss)` so the caller can skip a redundant second
/// memo probe inside `fast_serve_uring` when the table was already probed.
#[allow(clippy::too_many_arguments)]
pub(crate) fn probe_borrowed_h3_memo(
    state: &ServerState,
    listener: &str,
    peer_ip: IpAddr,
    is_tls: bool,
    client_auth_requested: bool,
    peer_unix: bool,
    tls: Option<&hj_core::TlsParams>,
    method: &http::Method,
    uri: &http::Uri,
    headers: &http::HeaderMap,
    raw_qpack: Option<&[u8]>,
) -> (Option<(Arc<http::HeaderMap>, bytes::Bytes)>, bool) {
    let mut probed_miss = false;
    let hit = probe_borrowed_memo_inner(
        state,
        listener,
        peer_ip,
        is_tls,
        client_auth_requested,
        peer_unix,
        Proto::Http3,
        tls,
        0,
        method,
        uri,
        headers,
        None,
        raw_qpack,
        Some(&mut probed_miss),
    );
    (hit, probed_miss)
}

#[allow(clippy::too_many_arguments)]
fn probe_borrowed_memo_inner(
    state: &ServerState,
    listener: &str,
    peer_ip: IpAddr,
    is_tls: bool,
    client_auth_requested: bool,
    peer_unix: bool,
    proto: Proto,
    tls: Option<&hj_core::TlsParams>,
    template_id: u64,
    method: &http::Method,
    uri: &http::Uri,
    headers: &http::HeaderMap,
    h1_hint_out: Option<&mut Option<H1MemoHint>>,
    raw_qpack: Option<&[u8]>,
    probed_miss: Option<&mut bool>,
) -> Option<(Arc<http::HeaderMap>, bytes::Bytes)> {
    #[cfg(feature = "otel")]
    if crate::otel::enabled() {
        return None;
    }
    if state.request_id_header
        || state.waf.is_some()
        || !state.extensions.is_empty()
        || uri.path().starts_with("/__hj_cache_")
    {
        return None;
    }
    #[cfg(feature = "acme")]
    if state.acme.as_ref().is_some_and(|acme| {
        uri.path().starts_with("/.well-known/acme-challenge/")
            || !is_tls && acme.may_redirect(listener, uri, headers)
    }) {
        return None;
    }
    if state.server.health_path.as_deref() == Some(uri.path()) {
        return None;
    }
    let query = uri.query().unwrap_or("");
    let url_len = uri.path().len() + if query.is_empty() { 0 } else { 1 + query.len() };
    if url_len > state.serve_config.max_req_url_len {
        return None;
    }
    let facts = memo_request_facts(headers);
    let guest_cookie_vary = if facts.multi_cookie {
        lscache::guest_cookie_vary_for_memo_headers(state, headers)
    } else {
        facts
            .cookie_hdr
            .and_then(|c| lscache::guest_cookie_vary_for_memo(state, c))
    };
    let has_cookie = facts.cookie_hdr.is_some();
    if facts.has_disqualifying_borrowed_hdr
        || !memo_request_eligible(
            state,
            method,
            has_cookie && guest_cookie_vary.is_none(),
            facts.has_conditional_or_auth,
        )
    {
        return None;
    }
    let req_start = std::time::Instant::now();
    let host = facts.host_hdr?;
    // Thread-local 16-slot route/ACL/logger cache: skips 6 hash/CIDR lookups on
    // repeated streams across up to 16 active vhosts on the same worker core.
    let state_ptr = std::ptr::from_ref(state) as usize;
    let route_slot = borrowed_route_slot(host);
    let cached_route = BORROWED_ROUTE_CACHE.with(|cell| {
        let borrow = cell.borrow();
        let entry = borrow.get(route_slot).and_then(Option::as_ref)?;
        if entry.state_ptr == state_ptr
            && entry.generation == state.generation
            && entry.peer_ip == peer_ip
            && entry.host == host
            && entry.listener == listener
        {
            Some((
                Arc::clone(&entry.vhost_name),
                entry.vhost_idx,
                entry.trusted_proxy,
            ))
        } else {
            None
        }
    });
    let (vhost_name_owned, cached_vhost_idx, trusted_proxy, mut cached_log) =
        if let Some(hit) = cached_route {
            (hit.0, Some(hit.1), hit.2, None)
        } else {
            let (vhost_name, vhost_cfg, _) =
                state.router.resolve_ref_with_exact(listener, Some(host))?;
            if vhost_cfg.disabled || vhost_cfg.has_native_middleware() {
                return None;
            }
            let (peer_acl, trusted_proxy) = state.acl.classify_peer(peer_ip);
            if !peer_acl.is_allowed() {
                return None;
            }
            if state
                .inline_rules
                .get(vhost_name)
                .is_some_and(|rules| !rules.path_cacheable)
            {
                return None;
            }
            let vhost_idx = state.telemetry.vhost_idx(vhost_name);
            let log = state.access_logger_for(vhost_name).cloned();
            let vhost_arc: Arc<str> = Arc::from(vhost_name);
            BORROWED_ROUTE_CACHE.with(|cell| {
                if let Some(slot) = cell.borrow_mut().get_mut(route_slot) {
                    *slot = Some(BorrowedRouteEntry {
                        state_ptr,
                        generation: state.generation,
                        listener: listener.to_owned(),
                        host: host.to_owned(),
                        peer_ip,
                        vhost_name: Arc::clone(&vhost_arc),
                        vhost_idx,
                        trusted_proxy,
                        log: log.clone(),
                    });
                }
            });
            (vhost_arc, Some(vhost_idx), trusted_proxy, Some(log))
        };
    let vhost_name: &str = &vhost_name_owned;
    let https = effective_request_https(is_tls, trusted_proxy, headers);
    if !https
        && !state.mtls_required_vhosts.is_empty()
        && mtls_gate_redirects(
            https,
            state.mtls_required_vhosts.contains(vhost_name),
            peer_ip,
        )
    {
        return None;
    }
    let purge_epoch = state
        .page_cache
        .as_ref()
        .map_or(0, |store| store.memo_epoch());
    let key = fast_memo::MemoKey {
        generation: state.generation,
        allow_file_replay: fast_memo::allow_file_replay(proto, 0),
        allow_page_responses: (!has_cookie || guest_cookie_vary.is_some())
            && state
                .page_cache
                .as_ref()
                .is_some_and(|store| store.config().response_memo)
            && !facts.has_cc_or_pragma,
        response_epoch: state.response_cache_epoch.as_deref(),
        purge_epoch,
        listener,
        https,
        proto,
        trusted_proxy,
        vhost: vhost_name,
        host_src: fast_memo::HostSource::Header,
        host: host.as_bytes(),
        path: uri.path(),
        query,
        ae: facts.ae_bytes,
        has_cookie,
        cookie_vary: guest_cookie_vary.as_deref().unwrap_or(""),
    };
    let Some(probed) = fast_memo::probe_shared_serve(
        &key,
        headers,
        &state.ua_classify,
        req_start,
        || {
            let client_ip = state.acl.resolve_client_ip_with_trust(
                peer_ip,
                trusted_proxy,
                headers,
                state.server.use_ip_in_proxy_header,
                mtls_ok(client_auth_requested, is_tls, tls),
            );
            if !state
                .acl
                .check_client_after_peer(peer_ip, true, client_ip)
                .is_allowed()
                || !state.geo.allows(client_ip)
            {
                return Err(());
            }
            Ok(client_ip)
        },
        |epoch| {
            state
                .page_cache
                .as_ref()
                .is_none_or(|store| store.memo_epoch() == epoch)
        },
        (),
    ) else {
        if let Some(flag) = probed_miss {
            *flag = true;
        }
        return None;
    };
    let (hit, client_ip, page, date_sec) = probed.ok()?;
    // Keep context-paced responses on their existing path in this first
    // prototype; H2's connection-wide pacer remains the only egress limiter.
    if hit.status != StatusCode::OK
        || hit.bandwidth.is_some()
        || (proto == Proto::Http2 && hit.suppress_h2_hints)
    {
        return None;
    }
    if !state
        .client_throttle
        .allow_deferring_rejection_at(client_ip, req_start)
    {
        return None;
    }
    let vhost_idx = if let Some(idx) = cached_vhost_idx {
        state
            .metrics
            .fast_memo_hits
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if let Some(page) = page.as_ref() {
            state
                .telemetry
                .record_cache_hit_idx(peer_ip.is_loopback(), idx);
            crate::lscache::record_response_memo_hit_codec(
                state,
                page.key_hash,
                page.variant_codec,
            );
        }
        idx
    } else {
        record_fast_memo_hit(state, vhost_name, peer_ip, page.clone())
    };
    // Defer cloning `Option<Arc<AccessLogger>>` from `BORROWED_ROUTE_CACHE` until
    // after `MEMO` hits so misses pay zero atomic `Arc` RMWs.
    if cached_log.is_none() {
        cached_log = BORROWED_ROUTE_CACHE.with(|cell| {
            let borrow = cell.borrow();
            let entry = borrow.get(route_slot).and_then(Option::as_ref)?;
            if entry.state_ptr == state_ptr
                && entry.generation == state.generation
                && entry.peer_ip == peer_ip
                && entry.host == host
                && entry.listener == listener
            {
                Some(entry.log.clone())
            } else {
                None
            }
        });
    }
    let log_owned = cached_log.flatten();
    let log = log_owned.as_ref();
    let req_id = if log.is_some() {
        hj_core::reqid::next().as_u64()
    } else {
        0
    };
    record_fast_memo_fields(
        state,
        vhost_idx,
        client_ip,
        peer_unix,
        proto,
        method,
        uri,
        headers,
        req_start,
        date_sec,
        req_id,
        log,
        200,
        Some(hit.body.len() as u64),
    );
    if let Some(slot) = h1_hint_out {
        let log_prefix = log_owned.as_deref().and_then(|logger| {
            build_memo_log_prefix(
                logger,
                client_ip,
                peer_unix,
                Proto::Http1,
                method,
                uri,
                headers,
                date_sec,
                200,
                hit.body.len() as u64,
            )
        });
        let log_chunk_slot = log_owned.as_ref().map_or(usize::MAX, |logger| {
            access_chunk_slot_for(logger, req_start)
        });
        *slot = Some(H1MemoHint {
            state_ptr: std::ptr::from_ref(state) as usize,
            generation: state.generation,
            purge_epoch,
            response_epoch: state.response_cache_epoch.clone(),
            vhost_idx,
            peer_is_loopback: peer_ip.is_loopback(),
            client_ip,
            date_sec,
            date_override: None,
            expires_delta_secs: compute_expires_delta_secs(&hit.headers, date_sec),
            expires: hit.expires,
            page,
            headers: Arc::clone(&hit.headers),
            body: hit.body.clone(),
            log: log_owned,
            log_chunk_slot,
            log_prefix,
            pending_hits: 0,
            batch_started: None,
            last_now: None,
        });
    } else if proto == Proto::Http2 && template_id != 0 {
        let log_prefix = log_owned.as_deref().and_then(|logger| {
            build_memo_log_prefix(
                logger,
                client_ip,
                peer_unix,
                Proto::Http2,
                method,
                uri,
                headers,
                date_sec,
                200,
                hit.body.len() as u64,
            )
        });
        let log_chunk_slot = log_owned.as_ref().map_or(usize::MAX, |logger| {
            access_chunk_slot_for(logger, req_start)
        });
        let slot_idx = (template_id as usize) & (H2_MEMO_HINT_SLOTS - 1);
        H2_MEMO_HINTS.with(|cell| {
            let mut table = cell.borrow_mut();
            if let Some(slot) = table.get_mut(slot_idx) {
                *slot = Some(H2MemoHint {
                    template_id,
                    state_ptr,
                    generation: state.generation,
                    peer_ip,
                    is_tls,
                    client_auth_requested,
                    peer_unix,
                    purge_epoch,
                    response_epoch: state.response_cache_epoch.clone(),
                    vhost_idx,
                    client_ip,
                    date_sec,
                    expires_delta_secs: compute_expires_delta_secs(&hit.headers, date_sec),
                    expires: hit.expires,
                    page,
                    headers: Arc::clone(&hit.headers),
                    body: hit.body.clone(),
                    log: log_owned,
                    log_chunk_slot,
                    log_prefix,
                });
            }
        });
    } else if proto == Proto::Http3
        && method == http::Method::GET
        && let Some(raw) = raw_qpack
        && !raw.is_empty()
        && raw.len() <= H3_RAW_QPACK_MAX
        && (!client_auth_requested || tls.as_ref().is_some_and(|t| t.client_cert.is_some()))
    {
        let log_prefix = log_owned.as_deref().and_then(|logger| {
            build_memo_log_prefix(
                logger,
                client_ip,
                peer_unix,
                Proto::Http3,
                method,
                uri,
                headers,
                date_sec,
                200,
                hit.body.len() as u64,
            )
        });
        if log_owned.is_none() || log_prefix.is_some() {
            let log_chunk_slot = log_owned.as_ref().map_or(usize::MAX, |logger| {
                access_chunk_slot_for(logger, req_start)
            });
            let raw_hash = hash_raw_qpack(raw);
            let slot_idx = h3_raw_memo_slot(raw_hash, peer_ip);
            let has_client_cert = tls.as_ref().is_some_and(|t| t.client_cert.is_some());
            H3_RAW_MEMO_HINTS.with(|cell| {
                let mut table = cell.borrow_mut();
                if let Some(slot) = table.get_mut(slot_idx) {
                    if let Some(prev) = slot.as_mut()
                        && prev.state_ptr == state_ptr
                        && prev.pending_hits > 0
                    {
                        flush_h3_raw_memo_hint(state, prev);
                    }
                    *slot = Some(H3RawMemoHint {
                        raw_hash,
                        raw_qpack: raw.into(),
                        state_ptr,
                        generation: state.generation,
                        listener: listener.into(),
                        peer_ip,
                        peer_is_loopback: peer_ip.is_loopback(),
                        client_auth_requested,
                        has_client_cert,
                        purge_epoch,
                        response_epoch: state.response_cache_epoch.clone(),
                        vhost_idx,
                        client_ip,
                        date_sec,
                        expires_delta_secs: compute_expires_delta_secs(&hit.headers, date_sec),
                        expires: hit.expires,
                        page,
                        headers: Arc::clone(&hit.headers),
                        body: hit.body.clone(),
                        log: log_owned,
                        log_chunk_slot,
                        log_prefix,
                        pending_hits: 0,
                        batch_started: None,
                        last_now: None,
                    });
                }
            });
        }
    }
    Some((hit.headers, hit.body))
}
