//! Origin response and static-body cache for httpjet.
//!
//! Its primary role is the clean-room LiteSpeed **LSCache** equivalent: caching
//! full HTTP responses, typically rendered PHP/LSAPI or proxy output, so a
//! cacheable guest pageview is served from memory/tmpfs instead of re-running
//! the application. The same sharded store also holds stat-validated static
//! file bodies, sharing the tmpfs backing store and byte budgets with page
//! entries.
//!
//! Cacheability is **opt-in by the application**, exactly as LSCache: the
//! backend signals it via the `X-LiteSpeed-Cache-Control` response header
//! (`public,max-age=N` / `private,max-age=N` / `no-cache`), tags entries with
//! `X-LiteSpeed-Tag` (for tag-based purge), and varies them with
//! `X-LiteSpeed-Vary`. The pipeline parses these (see [`proto`]), decides
//! cacheability (see [`classify`]), and stores/serves via the [`PageStore`].
//!
//! This crate is transport-agnostic: it knows `http` header/method types but
//! nothing about the httpjet pipeline. The pipeline glue lives in the binary
//! crate (`crates/httpjet/src/lscache.rs`).
//!
//! Private entries, vary dimensions, stale windows, tag purge, static bodies,
//! and the optional tmpfs file tier all use the same store. The HTTPJet pipeline
//! handles ESI assembly after reading a template from the store.

pub mod admission;
pub mod classify;
pub mod diskstore;
mod index_hash;
pub mod key;
mod metablob;
pub mod proto;
pub mod shadow;
pub mod shared_paths;
pub mod store;
pub mod urlvary;

pub use admission::AdmissionFilter;
pub use classify::{Disposition, classify_response};
/// Process-local page index and admission keys. Use `diskstore::key_hash` for stable file locators.
pub use index_hash::{
    key_hash, key_hash_host_prefix, key_hash_prefix, key_hash_ref, key_hash_ref_with_prefix,
    key_hash_vhost_prefix,
};
pub use key::{
    PageCacheKey, PageCacheKeyRef, PhpCookieName, QsStrip, compute_vary_value,
    compute_vary_value_with_defaults, normalize_query, php_cookie_lookup, php_cookie_name,
    php_cookie_name_eq, php_trim, public_with_vary, vary_value_from_request,
};
pub use proto::esi_requested;
pub use proto::{
    LsCacheControl, Purge, ScopedPurge, StdCacheControl, parse_lscache_control, parse_purge,
    parse_purge_scoped, parse_std_cache_control, parse_tags, parse_vary,
};
pub use shared_paths::{SharedPathMatcher, parse_shared_paths, path_has_segment_prefix};
pub use store::{
    BodyReadFailures, CacheFootprint, CacheListing, CacheStats, CachedResponse, EntryInfo,
    EntryState, ExclusiveHolds, ExclusiveUse, FileId, Freshness, PageBody, PageScope, PageStore,
    SnapshotLease, StaticNode, StoreConfig,
};
