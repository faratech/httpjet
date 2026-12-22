//! Process-local index keys. Boot scans rehash the exact fields stored in
//! metadata. The stable disk locators and durable purge journal are independent.
use crate::key::{PageCacheKey, PageCacheKeyRef};
use std::hash::{BuildHasher, RandomState};
use std::sync::LazyLock;

static STATE: LazyLock<RandomState> = LazyLock::new(RandomState::new);

#[inline]
pub fn key_hash(key: &PageCacheKey) -> u64 {
    key_hash_ref(&key.as_ref())
}

#[inline]
pub fn key_hash_ref(key: &PageCacheKeyRef<'_>) -> u64 {
    key_hash_ref_with_prefix(key, key_hash_prefix(key.vhost_id, key.secure, key.host))
}

#[inline]
pub fn key_hash_prefix(vhost_id: u32, secure: bool, host: &str) -> u64 {
    key_hash_host_prefix(key_hash_vhost_prefix(vhost_id, secure), host)
}

#[inline]
pub fn key_hash_vhost_prefix(vhost_id: u32, secure: bool) -> u64 {
    STATE.hash_one((vhost_id, secure))
}

#[inline]
pub fn key_hash_host_prefix(vhost_prefix: u64, host: &str) -> u64 {
    STATE.hash_one((vhost_prefix, host))
}

/// The prefix must describe this exact virtual host, scheme and normalized host.
#[inline]
pub fn key_hash_ref_with_prefix(key: &PageCacheKeyRef<'_>, prefix: u64) -> u64 {
    let h = STATE.hash_one((
        prefix,
        key.path,
        key.normalized_query,
        key.vary_value,
        key.private_owner,
    ));
    if h == u64::MAX { 0 } else { h }
}

#[inline]
pub(crate) fn static_hash(vhost_id: u32, path: &str) -> u64 {
    STATE.hash_one((vhost_id, path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_index_users_share_the_same_process_seed_and_fields() {
        let mut key = PageCacheKey::public(7, true, "site", "/a", "x=1");
        key.vary_value = "language".into();
        for owner in [0, 1, u64::MAX] {
            key.private_owner = owner;
            let r = key.as_ref();
            let id = key_hash(&key);
            let vh = key_hash_vhost_prefix(r.vhost_id, r.secure);
            let prefix = key_hash_host_prefix(vh, r.host);
            assert_eq!(key_hash_ref_with_prefix(&r, prefix), id);
            assert_eq!(key_hash_ref(&r), id);
            std::thread::scope(|s| {
                assert_eq!(s.spawn(|| key_hash_ref(&r)).join().unwrap(), id);
            });
            for alternate in [
                PageCacheKeyRef { host: "other", ..r },
                PageCacheKeyRef { vhost_id: 8, ..r },
                PageCacheKeyRef { secure: false, ..r },
                PageCacheKeyRef {
                    path: "/ax=1",
                    normalized_query: "",
                    ..r
                },
                PageCacheKeyRef {
                    vary_value: "",
                    ..r
                },
                PageCacheKeyRef {
                    private_owner: owner ^ 1,
                    ..r
                },
            ] {
                assert_ne!(key_hash_ref(&alternate), id);
            }
        }
    }
}
