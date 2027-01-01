use super::replay_batch::{ReplayBatch, SharedLogPrefix};
use super::*;
use std::cell::RefCell;
use std::rc::Rc;

const HTTP_DATE_BYTES: usize = 29;

/// Hints only borrow the worker memo's payload. The transport clones
/// Bytes when it queues a write, so eviction never releases an in-flight
/// buffer and an idle connection cannot retain an evicted body.
/// Thread-local, bounded direct-mapped H2 memo hint keyed by the monotonic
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
    stamp_date: bool,
    date_override: Option<[u8; HTTP_DATE_BYTES]>,
    expires_delta_secs: Option<u64>,
    expires: std::time::Instant,
    page: Option<fast_memo::PageMemoServe>,
    headers: Arc<http::HeaderMap>,
    body: std::rc::Weak<bytes::Bytes>,
    log: Option<Arc<hj_log::AccessLogger>>,
    log_chunk_slot: usize,
    log_prefix: Option<(Box<[u8]>, u16)>,
}

// Grow a worker's direct-mapped index only on *return* of an older
// template displaced by a younger one. A monotonically increasing scan
// pays for the small initial table. Table size never determines validity.
const HINT_START: usize = 64;
const HINT_LIMIT: usize = 4096;

#[inline]
fn hint_bucket(id: u64, len: usize) -> usize {
    // An empty table is always a miss through get/get_mut.
    id as usize & len.wrapping_sub(1)
}

fn prepare_bucket<T>(
    table: &mut Vec<Option<T>>,
    id: u64,
    identity: impl Fn(&T) -> u64,
    live: impl Fn(&T) -> bool,
) -> usize {
    let old = table.len();
    if old == 0 {
        table.resize_with(HINT_START, || None);
    } else if old < HINT_LIMIT
        && let Some(previous) = table.get(hint_bucket(id, old)).and_then(Option::as_ref)
        && identity(previous) > id
        && hint_bucket(identity(previous), HINT_LIMIT) != hint_bucket(id, HINT_LIMIT)
        && live(previous)
    {
        // Reserve address space once a real collision has been observed.
        // Initialize only the next band. Sequential scans retain 64 slots.
        if old == HINT_START {
            table.reserve_exact(HINT_LIMIT - old);
        }
        // Old buckets have unique low bits. Each stays where it was or
        // moves to the corresponding new bucket in the upper half.
        table.resize_with(old * 2, || None);
        if let Some((lower, upper)) = table.split_at_mut_checked(old) {
            for (from, to) in lower.iter_mut().zip(upper) {
                if from
                    .as_ref()
                    .is_some_and(|value| identity(value) as usize & old != 0)
                {
                    *to = from.take();
                }
            }
        }
    }
    hint_bucket(id, table.len())
}

thread_local! {
    static H2_MEMO_HINTS: std::cell::RefCell<Vec<Option<H2MemoHint>>> =
        const { std::cell::RefCell::new(Vec::new()) };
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

/// Refresh `Date`, `Expires` (if present), and `Age` (if `stamp_age`) on a
/// 1-second `date_sec` tick. When there is no `Expires` header and no `Age`
/// change, records the 29-byte ASCII date into `date_override` without calling
/// `Arc::make_mut`, keeping all connections' `Weak<HeaderMap>` HPACK/QPACK
/// wire caches alive across second boundaries.
#[inline]
#[allow(clippy::too_many_arguments)]
fn refresh_hint_headers_on_tick(
    stamp_date: bool,
    headers: &mut Arc<http::HeaderMap>,
    page: Option<&mut fast_memo::PageMemoServe>,
    date_override: &mut Option<[u8; HTTP_DATE_BYTES]>,
    date_sec: u64,
    new_date: http::HeaderValue,
    expires_delta_secs: Option<u64>,
    now: std::time::Instant,
) -> bool {
    // A supplied Date and its associated Expires belong to the response.
    // Page age and the access-log timestamp still advance independently.
    if !stamp_date {
        if let Some(page) = page {
            refresh_page_age_in_place(page, headers, now);
        }
        *date_override = None;
        return true;
    }
    if headers.contains_key(http::header::EXPIRES) {
        if !refresh_date_and_expires_in_place(headers, date_sec, new_date, expires_delta_secs) {
            return false;
        }
        if let Some(page) = page {
            refresh_page_age_in_place(page, headers, now);
        }
        *date_override = None;
        return true;
    }
    let age_changed = page.as_ref().and_then(|p| {
        if p.stamp_age {
            let age_sec = now.saturating_duration_since(p.stored_at).as_secs();
            (age_sec != p.stamped_age_sec).then_some(age_sec)
        } else {
            None
        }
    });
    if let Some(age_sec) = age_changed {
        let map = Arc::make_mut(headers);
        map.insert(http::header::DATE, new_date);
        map.insert(http::header::AGE, http::HeaderValue::from(age_sec));
        if let Some(page) = page {
            page.stamped_age_sec = age_sec;
        }
        *date_override = None;
        return true;
    }
    if headers.contains_key(http::header::DATE)
        && let Ok(arr) = <[u8; HTTP_DATE_BYTES]>::try_from(new_date.as_bytes())
    {
        *date_override = Some(arr);
        return true;
    }
    Arc::make_mut(headers).insert(http::header::DATE, new_date);
    *date_override = None;
    true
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
    visit: &mut dyn FnMut(
        &Arc<http::HeaderMap>,
        &bytes::Bytes,
        Option<&[u8; HTTP_DATE_BYTES]>,
        bool,
    ) -> bool,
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
            let fast_hit = H2_MEMO_HINTS.with(|cell| {
                let mut table = cell.borrow_mut();
                let slot_idx = hint_bucket(template_id, table.len());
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
                let Some(body) = hint.body.upgrade() else {
                    *slot = None;
                    return false;
                };
                // Phase-align `Age`, `Date`, and CLF timestamp updates onto the
                // same 1-second `date_sec` tick. Updating the CLF timestamp and
                // `date_override` in place avoids evicting hints and avoids
                // `Arc::make_mut` invalidating all connections' HPACK caches.
                let (date_sec, changed) = hj_core::http_date_sec_if_changed(now, hint.date_sec);
                if let Some(new_date) = changed {
                    if let Some((prefix, ts_off)) = hint.log_prefix.as_mut()
                        && !update_clf_timestamp_in_place(prefix, *ts_off, date_sec)
                    {
                        *slot = None;
                        return false;
                    }
                    if !refresh_hint_headers_on_tick(
                        hint.stamp_date,
                        &mut hint.headers,
                        hint.page.as_mut(),
                        &mut hint.date_override,
                        date_sec,
                        new_date,
                        hint.expires_delta_secs,
                        now,
                    ) {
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
                    return false;
                }
                let batch_eligible =
                    throttle_disabled && (hint.log.is_none() || hint.log_prefix.is_some());
                let batch_seeded = visit(
                    &hint.headers,
                    &body,
                    hint.date_override.as_ref(),
                    batch_eligible,
                );
                if !(batch_eligible && batch_seeded) {
                    page_core::note_requests(1);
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
                    state
                        .telemetry
                        .record_replay(Proto::Http2, 200, hint.vhost_idx);
                    if let Some(log) = hint.log.as_ref() {
                        let req_id = hj_core::reqid::next().as_u64();
                        if let Some((prefix, _)) = hint.log_prefix.as_ref() {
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
                                body.len() as u64,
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
    if let Some((_, hdrs, body)) = probe_borrowed_memo_inner(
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
        None,
    ) {
        visit(&hdrs, &body, None, false);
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
    H2_MEMO_HINTS.with(|cell| {
        let table = cell.borrow();
        let slot_idx = hint_bucket(template_id, table.len());
        let Some(hint) = table.get(slot_idx).and_then(Option::as_ref) else {
            return;
        };
        if hint.template_id != template_id {
            return;
        }
        page_core::note_requests(u32::try_from(count).unwrap_or(u32::MAX));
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
            && let Some((prefix, _)) = hint.log_prefix.as_ref()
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
    H2_MEMO_HINTS.with(|cell| {
        let table = cell.borrow();
        let slot_idx = hint_bucket(template_id, table.len());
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
    stamp_date: bool,
    date_override: Option<http::HeaderValue>,
    expires_delta_secs: Option<u64>,
    expires: std::time::Instant,
    page: Option<fast_memo::PageMemoServe>,
    headers: Arc<http::HeaderMap>,
    body: std::rc::Weak<bytes::Bytes>,
    log: Option<Arc<hj_log::AccessLogger>>,
    log_chunk_slot: usize,
    log_prefix: Option<(SharedLogPrefix, u16)>,
    batch: Option<Rc<ReplayBatch>>,
}

pub(crate) fn flush_h1_memo_hint(hint_slot: &Option<H1MemoHint>) {
    if let Some(batch) = hint_slot.as_ref().and_then(|hint| hint.batch.as_ref()) {
        batch.flush();
    }
}

/// Thread-local 16-slot route/policy cache for `probe_borrowed_memo_inner`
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
        && let Some(body) = hint.body.upgrade()
        && hint
            .page
            .as_ref()
            .is_none_or(|page| now < page.deadline && page.lease.is_current())
    {
        let (date_sec, changed) = hj_core::http_date_sec_if_changed(now, hint.date_sec);
        let date_ok = if let Some(new_date) = changed {
            let mut ts_ok = true;
            if let Some((prefix, ts_off)) = hint.log_prefix.as_ref() {
                // Flush the ending second's batched hits before mutating the
                // shared prefix timestamp in place for the new second.
                if let Some(batch) = &hint.batch {
                    batch.flush();
                }
                ts_ok = update_clf_timestamp_in_place(&mut prefix.borrow_mut(), *ts_off, date_sec);
            }
            if !ts_ok {
                false
            } else if hint.stamp_date && hint.headers.contains_key(http::header::EXPIRES) {
                if refresh_date_and_expires_in_place(
                    &mut hint.headers,
                    date_sec,
                    new_date,
                    hint.expires_delta_secs,
                ) {
                    if let Some(page) = hint.page.as_mut() {
                        refresh_page_age_in_place(page, &mut hint.headers, now);
                    }
                    hint.date_sec = date_sec;
                    hint.date_override = None;
                    true
                } else {
                    false
                }
            } else {
                if let Some(page) = hint.page.as_mut() {
                    refresh_page_age_in_place(page, &mut hint.headers, now);
                }
                hint.date_sec = date_sec;
                hint.date_override = hint.stamp_date.then_some(new_date);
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
                hint.batch
                    .get_or_insert_with(|| {
                        ReplayBatch::new(
                            state,
                            Proto::Http1,
                            hint.vhost_idx,
                            hint.peer_is_loopback,
                            hint.page.as_ref(),
                            hint.log.as_ref(),
                            hint.log_chunk_slot,
                            hint.log_prefix.as_ref().map(|(p, _)| p),
                            now,
                        )
                    })
                    .hit(now);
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
                state
                    .telemetry
                    .record_replay(Proto::Http1, 200, hint.vhost_idx);
                if let Some(log) = hint.log.as_ref() {
                    let req_id = hj_core::reqid::next().as_u64();
                    if let Some((prefix, _)) = hint.log_prefix.as_ref() {
                        let prefix = prefix.borrow();
                        record_prefixed_access_line(log, hint.log_chunk_slot, now, &prefix, req_id);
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
                            body.len() as u64,
                        );
                    }
                }
            }
            page_core::note_requests(1);
            visit(&hint.headers, &body, hint.date_override.as_ref());
            return BorrowedMemoOutcome::Hit;
        }
    }
    if let Some(slot) = hint_slot.as_deref_mut()
        && slot.is_some()
    {
        flush_h1_memo_hint(slot);
        *slot = None;
    }
    let mut probed_miss = false;
    if let Some((_, hdrs, body)) = probe_borrowed_memo_inner(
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
        None,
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

/// Thread-local direct-mapped H3 memo hint keyed by exact validated raw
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
    stamp_date: bool,
    date_override: Option<[u8; HTTP_DATE_BYTES]>,
    expires_delta_secs: Option<u64>,
    expires: std::time::Instant,
    page: Option<fast_memo::PageMemoServe>,
    headers: Arc<http::HeaderMap>,
    body: std::rc::Weak<bytes::Bytes>,
    log: Option<Arc<hj_log::AccessLogger>>,
    log_chunk_slot: usize,
    log_prefix: Option<(SharedLogPrefix, u16)>,
    batch: Option<Rc<ReplayBatch>>,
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
/// borrow. By then the client is charged, so `visit` has to answer it and
/// return the HTTP status actually sent (200, or a refusal such as 500/503) so
/// telemetry and the access log record that status. Any miss, expiry, or guard
/// mismatch returns `false` so the caller falls through to the full RFC 9114
/// path.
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
    visit: &mut dyn FnMut(
        &Arc<http::HeaderMap>,
        &bytes::Bytes,
        Option<&[u8; HTTP_DATE_BYTES]>,
    ) -> u16,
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
            if let Some(batch) = &hint.batch {
                batch.flush();
            }
            return false;
        }
        if now >= hint.expires {
            if let Some(batch) = &hint.batch {
                batch.flush();
            }
            return false;
        }
        if let Some(page) = hint.page.as_ref()
            && (now >= page.deadline || !page.lease.is_current())
        {
            if let Some(batch) = &hint.batch {
                batch.flush();
            }
            return false;
        }
        let Some(body) = hint.body.upgrade() else {
            if let Some(batch) = &hint.batch {
                batch.flush();
            }
            return false;
        };
        let (date_sec, changed) = hj_core::http_date_sec_if_changed(now, hint.date_sec);
        if let Some(new_date) = changed {
            if let Some((prefix, ts_off)) = hint.log_prefix.as_ref() {
                if let Some(batch) = &hint.batch {
                    batch.flush();
                }
                if !update_clf_timestamp_in_place(&mut prefix.borrow_mut(), *ts_off, date_sec) {
                    return false;
                }
            }
            if !refresh_hint_headers_on_tick(
                hint.stamp_date,
                &mut hint.headers,
                hint.page.as_mut(),
                &mut hint.date_override,
                date_sec,
                new_date,
                hint.expires_delta_secs,
                now,
            ) {
                if let Some(batch) = &hint.batch {
                    batch.flush();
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
            if let Some(batch) = &hint.batch {
                batch.flush();
            }
            return false;
        }
        let status = visit(&hint.headers, &body, hint.date_override.as_ref());
        page_core::note_requests(1);
        if status == 200 && throttle_disabled && (hint.log.is_none() || hint.log_prefix.is_some()) {
            hint.batch
                .get_or_insert_with(|| {
                    ReplayBatch::new(
                        state,
                        Proto::Http3,
                        hint.vhost_idx,
                        hint.peer_is_loopback,
                        hint.page.as_ref(),
                        hint.log.as_ref(),
                        hint.log_chunk_slot,
                        hint.log_prefix.as_ref().map(|(p, _)| p),
                        now,
                    )
                })
                .hit(now);
        } else {
            if status != 200
                && let Some(batch) = &hint.batch
            {
                batch.flush();
            }
            if status == 200 {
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
            }
            state
                .telemetry
                .record_replay(Proto::Http3, status, hint.vhost_idx);
            if let Some(log) = hint.log.as_ref()
                && let Some((prefix, ts_off)) = hint.log_prefix.as_ref()
            {
                let req_id = hj_core::reqid::next().as_u64();
                let prefix = prefix.borrow();
                if status == 200 {
                    record_prefixed_access_line(log, hint.log_chunk_slot, now, &prefix, req_id);
                } else {
                    record_prefixed_access_line_with_status(
                        log,
                        hint.log_chunk_slot,
                        now,
                        &prefix,
                        *ts_off,
                        status,
                        req_id,
                    );
                }
            }
        }
        true
    })
}

/// Synchronous borrowed fast-memo probe for HTTP/3 requests on-core.
/// Returns `(hit, probed_miss)` so the caller can skip a redundant second
/// memo probe inside `fast_serve_uring_local` when the table was already probed.
///
/// When `refuse_status` returns `Some(status)` (for example 500 for the peer's
/// `SETTINGS_MAX_FIELD_SECTION_SIZE` or 503 for an exhausted egress budget),
/// telemetry and the access log record that refused status with no body bytes,
/// cache-hit counters are skipped, and no raw-memo hint is seeded.
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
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
    refuse_status: Option<&dyn Fn(&Arc<http::HeaderMap>, &bytes::Bytes) -> Option<StatusCode>>,
) -> (
    Option<(StatusCode, Arc<http::HeaderMap>, bytes::Bytes)>,
    bool,
) {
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
        refuse_status,
    );
    (hit, probed_miss)
}

#[allow(clippy::too_many_arguments, clippy::type_complexity)]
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
    refuse_status: Option<&dyn Fn(&Arc<http::HeaderMap>, &bytes::Bytes) -> Option<StatusCode>>,
) -> Option<(StatusCode, Arc<http::HeaderMap>, bytes::Bytes)> {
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
    page_core::note_requests(1);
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
    let refused = refuse_status.and_then(|check| check(&hit.headers, &hit.body));
    let vhost_idx = if refused.is_some() {
        cached_vhost_idx.unwrap_or_else(|| state.telemetry.vhost_idx(vhost_name))
    } else if let Some(idx) = cached_vhost_idx {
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
        refused.map_or(200, |s| s.as_u16()),
        Some(if refused.is_some() {
            0
        } else {
            hit.body.len() as u64
        }),
    );
    if let Some(status) = refused {
        return Some((status, hit.headers, bytes::Bytes::new()));
    }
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
            stamp_date: hit.stamp_date,
            date_override: None,
            expires_delta_secs: compute_expires_delta_secs(&hit.headers, date_sec),
            expires: hit.expires,
            page,
            headers: Arc::clone(&hit.headers),
            body: Rc::downgrade(&hit.body),
            log: log_owned,
            log_chunk_slot,
            log_prefix: log_prefix.map(|(buf, off)| (Rc::new(RefCell::new(buf)), off)),
            batch: None,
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
        H2_MEMO_HINTS.with(|cell| {
            let mut table = cell.borrow_mut();
            let slot_idx = prepare_bucket(
                &mut table,
                template_id,
                |h| h.template_id,
                |h| h.expires > req_start && h.body.strong_count() > 0,
            );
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
                    stamp_date: hit.stamp_date,
                    date_override: None,
                    expires_delta_secs: compute_expires_delta_secs(&hit.headers, date_sec),
                    expires: hit.expires,
                    page,
                    headers: Arc::clone(&hit.headers),
                    body: Rc::downgrade(&hit.body),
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
                    if let Some(batch) = slot.as_ref().and_then(|h| h.batch.as_ref()) {
                        batch.flush();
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
                        stamp_date: hit.stamp_date,
                        date_override: None,
                        expires_delta_secs: compute_expires_delta_secs(&hit.headers, date_sec),
                        expires: hit.expires,
                        page,
                        headers: Arc::clone(&hit.headers),
                        body: Rc::downgrade(&hit.body),
                        log: log_owned,
                        log_chunk_slot,
                        log_prefix: log_prefix.map(|(buf, off)| (Rc::new(RefCell::new(buf)), off)),
                        batch: None,
                    });
                }
            });
        }
    }
    Some((StatusCode::OK, hit.headers, (*hit.body).clone()))
}

pub(crate) async fn reclaim_idle_memos() {
    let now = std::time::Instant::now();
    if fast_memo::next_expiry().is_none_or(|at| now < at) {
        return;
    }
    for _ in 0..64 {
        if !fast_memo::reclaim_idle(now) {
            break;
        }
        monoio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
    H2_MEMO_HINTS.with(|hints| {
        let mut table = hints.borrow_mut();
        let mut busy = false;
        for slot in table.iter_mut() {
            if slot
                .as_ref()
                .is_some_and(|h| h.expires <= now || h.body.strong_count() == 0)
            {
                *slot = None;
            }
            busy |= slot.is_some();
        }
        if !busy && table.len() > HINT_START {
            *table = Vec::new();
        }
    });
    H3_RAW_MEMO_HINTS.with(|hints| {
        for slot in hints.borrow_mut().iter_mut() {
            if slot
                .as_ref()
                .is_some_and(|h| h.expires <= now || h.body.strong_count() == 0)
            {
                *slot = None;
            }
        }
    });
}

#[cfg(test)]
mod hint_tests {
    use super::*;

    #[test]
    fn borrowed_date_tick_only_restamps_generated_headers() {
        use http::header::{DATE, EXPIRES};
        let first = "Mon, 01 Jan 2024 00:00:00 GMT";
        let next = "Mon, 01 Jan 2024 00:00:01 GMT";
        for generated in [false, true] {
            for expires in [false, true] {
                let mut h = http::HeaderMap::new();
                h.insert(DATE, http::HeaderValue::from_static(first));
                if expires {
                    h.insert(
                        EXPIRES,
                        http::HeaderValue::from_static("Mon, 01 Jan 2024 00:01:00 GMT"),
                    );
                }
                let mut shared = Arc::new(h);
                let original = shared.clone();
                let mut tick = None;
                assert!(refresh_hint_headers_on_tick(
                    generated,
                    &mut shared,
                    None,
                    &mut tick,
                    1704067201,
                    http::HeaderValue::from_static(next),
                    Some(60),
                    std::time::Instant::now()
                ));
                let date = tick
                    .as_ref()
                    .map_or_else(|| shared[DATE].as_bytes(), |d| d.as_slice());
                assert_eq!(date, if generated { next } else { first }.as_bytes());
                assert_eq!(original[DATE], first);
                if expires {
                    assert_eq!(
                        shared[EXPIRES],
                        if generated {
                            "Mon, 01 Jan 2024 00:01:01 GMT"
                        } else {
                            "Mon, 01 Jan 2024 00:01:00 GMT"
                        }
                    );
                }
                assert_eq!(tick.is_some(), generated && !expires);
            }
        }
    }

    #[test]
    fn direct_index_ignores_stale_and_unresolvable_collisions() {
        let mut table = vec![None; HINT_START];
        for (previous, live) in [(65, false), (4097, true), (2, true)] {
            table.fill(None);
            table[hint_bucket(previous, HINT_START)] = Some(previous);
            let i = prepare_bucket(&mut table, 1, |id| *id, |_| live);
            assert_eq!(table.len(), HINT_START);
            assert_eq!(i, 1);
        }
    }

    #[test]
    fn direct_index_grows_on_reuse_and_keeps_every_live_slot_reachable() {
        let mut table = Vec::new();
        const CAP: usize = HINT_LIMIT;
        let put = |values: &mut Vec<Option<u64>>, id| {
            let i = prepare_bucket(values, id, |v| *v, |_| true);
            values[i] = Some(id);
        };
        for id in 1..=16384 {
            put(&mut table, id);
            assert_eq!(table.len(), HINT_START);
        }
        for _ in 0..8 {
            for id in 1..=CAP as u64 {
                put(&mut table, id);
            }
            assert!(table.len() <= CAP);
            for (i, entry) in table.iter().enumerate() {
                if let Some(id) = entry {
                    assert_eq!(hint_bucket(*id, table.len()), i);
                }
            }
        }
        assert_eq!(table.len(), CAP);
        for id in 1..=CAP as u64 {
            assert_eq!(table[hint_bucket(id, CAP)], Some(id));
        }
        put(&mut table, u64::MAX);
        put(&mut table, CAP as u64 - 1);
        assert_eq!(table.len(), CAP);
        assert_eq!(table[CAP - 1], Some(CAP as u64 - 1));
    }

    #[tokio::test]
    async fn clf_prefix_updates_timestamp_in_place_across_second_tick() {
        let dir = std::env::temp_dir().join(format!(
            "hj-clf-prefix-test-{}-{}",
            std::process::id(),
            hj_core::reqid::next().as_u64()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let logger = hj_log::AccessLogger::spawn(
            dir.join("access.log"),
            hj_log::LogFormat::CombinedHost,
            10 * 1024 * 1024,
            1,
            false,
        );
        let mut headers = http::HeaderMap::new();
        headers.insert(
            http::header::HOST,
            http::HeaderValue::from_static("canon.test"),
        );
        headers.insert(
            http::header::USER_AGENT,
            http::HeaderValue::from_static("probe/1.0"),
        );
        let uri: http::Uri = "/index.html?a=1".parse().unwrap();
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        let t0 = 1_700_000_000u64;
        let t1 = t0 + 1;
        let (mut prefix, ts_off) = build_memo_log_prefix(
            &logger,
            ip,
            false,
            Proto::Http2,
            &http::Method::GET,
            &uri,
            &headers,
            t0,
            200,
            4096,
        )
        .expect("CLF prefix must expose timestamp offset");
        let ptr_before = prefix.as_ptr();
        assert!(update_clf_timestamp_in_place(&mut prefix, ts_off, t1));
        assert_eq!(
            prefix.as_ptr(),
            ptr_before,
            "timestamp patch must be in-place"
        );
        let (expected_t1, _) = build_memo_log_prefix(
            &logger,
            ip,
            false,
            Proto::Http2,
            &http::Method::GET,
            &uri,
            &headers,
            t1,
            200,
            4096,
        )
        .unwrap();
        assert_eq!(&*prefix, &*expected_t1);
        logger.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn clf_prefix_status_rewrite_matches_rendered_error_line() {
        let formats = [
            hj_log::LogFormat::Common,
            hj_log::LogFormat::Combined,
            hj_log::LogFormat::CombinedHost,
            hj_log::LogFormat::Headers(hj_log::LOG_VHOST),
        ];
        let mut headers = http::HeaderMap::new();
        headers.insert(
            http::header::HOST,
            http::HeaderValue::from_static("canon.test"),
        );
        headers.insert(
            http::header::USER_AGENT,
            http::HeaderValue::from_static("probe/1.0"),
        );
        let uri: http::Uri = "/page.txt?a=1".parse().unwrap();
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        let t0 = 1_700_000_000u64;
        let now = std::time::Instant::now();
        for (idx, format) in formats.into_iter().enumerate() {
            for (body_idx, body_len) in [0u64, 4096u64].into_iter().enumerate() {
                let dir = std::env::temp_dir().join(format!(
                    "hj-clf-status-test-{}-{idx}-{body_idx}-{}",
                    std::process::id(),
                    hj_core::reqid::next().as_u64()
                ));
                std::fs::create_dir_all(&dir).unwrap();
                let log_path = dir.join("access.log");
                let logger = Arc::new(hj_log::AccessLogger::spawn(
                    log_path.clone(),
                    format,
                    10 * 1024 * 1024,
                    1,
                    false,
                ));
                let (prefix, ts_off) = build_memo_log_prefix(
                    &logger,
                    ip,
                    false,
                    Proto::Http3,
                    &http::Method::GET,
                    &uri,
                    &headers,
                    t0,
                    200,
                    body_len,
                )
                .unwrap();
                for status in [500u16, 503u16] {
                    let req_id = 0x0123_4567_89ab_cdef;
                    record_prefixed_access_line_with_status(
                        &logger,
                        usize::MAX,
                        now,
                        &prefix,
                        ts_off,
                        status,
                        req_id,
                    );
                    flush_access_chunks();
                }
                logger.as_ref().clone().shutdown().await;
                let written = std::fs::read_to_string(&log_path).unwrap();
                let mut expected = Vec::new();
                for status in [500u16, 503u16] {
                    hj_log::AccessLine {
                        client_ip: ip,
                        ts: std::time::UNIX_EPOCH + std::time::Duration::from_secs(t0),
                        method: "GET",
                        path: uri.path(),
                        query: uri.query(),
                        protocol: "HTTP/3",
                        status,
                        bytes: 0,
                        referer: None,
                        user_agent: (format.header_mask() & 2 != 0)
                            .then_some(b"probe/1.0".as_slice()),
                        host: (format.header_mask() & 4 != 0).then_some(b"canon.test".as_slice()),
                        remote_user: None,
                        request_id: Some(0x0123_4567_89ab_cdef),
                        peer_unix: false,
                    }
                    .render_into(&mut expected, format);
                }
                assert_eq!(
                    written.as_bytes(),
                    expected.as_slice(),
                    "format={format:?} body_len={body_len}"
                );
                let _ = std::fs::remove_dir_all(&dir);
            }
        }
        // Also verify escaped quotes and backslashes inside the request line cannot confuse the span.
        let mut escaped = Vec::new();
        hj_log::AccessLine {
            client_ip: ip,
            ts: std::time::UNIX_EPOCH + std::time::Duration::from_secs(t0),
            method: "GET",
            path: "/a\"b\\c",
            query: None,
            protocol: "HTTP/3",
            status: 200,
            bytes: 123,
            referer: None,
            user_agent: None,
            host: None,
            remote_user: None,
            request_id: Some(0),
            peer_unix: false,
        }
        .render_into(&mut escaped, hj_log::LogFormat::Common);
        escaped.truncate(escaped.len() - 17);
        let ts_off = escaped
            .windows(6)
            .position(|w| w == b" - - [")
            .map(|p| p + 6)
            .unwrap() as u16;
        let (start, end) = clf_status_bytes_span(&escaped, ts_off).unwrap();
        assert_eq!(&escaped[start..end], b"200 123");
    }
}
