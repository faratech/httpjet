//! The `HJ_*` environment variables this version reads. A name that is not here does nothing:
//! at startup the server says so, because a unit file often outlives the switch it sets.

/// Kill switches and settings, each with a row in `docs/performance/ROLLBACK.md`.
const SETTINGS: &[&str] = &[
    "HJ_FAST_HTML_ZSTD",
    "HJ_FILL_CHUNKS",
    "HJ_H2_FRAME_OWNER",
    "HJ_H2_PHP_BATCH",
    "HJ_H2_ZSTD_PEERS",
    "HJ_H3_FRAME_OWNER",
    "HJ_H3_PAGE_POLICY",
    "HJ_H3_ZSTD_PEERS",
    "HJ_LSAPI_FULL_HEADER_ENV",
    "HJ_ONCORE_LSAPI",
    "HJ_PARK_SPIN_US",
    "HJ_PHP_ZSTD_OVERLAP",
    "HJ_PUBLISH_SEGMENTS",
    "HJ_REWRITE_ADMIT",
    "HJ_SERVING_SLICE_US",
    "HJ_STORE_AFTER_REPLY",
    "HJ_TLS_ADAPTIVE_AFFINITY",
];

/// Set by the lab to measure, not for a server in use (`scripts/lab/DELIVERY.md`).
const LAB: &[&str] = &["HJ_DENSE_PATH_TIMING", "HJ_PROFILE_ALLOCATIONS"];

/// Set by this repository's scripts for themselves. A server they start inherits them.
const SCRIPTS: &[&str] = &[
    "HJ_BIN",
    "HJ_JOBS",
    "HJ_LOCK_DIR",
    "HJ_MEMORY_HIGH",
    "HJ_MEMORY_MAX",
    "HJ_SLOT_HELD",
];

/// Values that older versions knew and this one does not: name, value, what holds now.
const OLD_VALUES: &[(&str, &str, &str)] = &[
    (
        "HJ_FILL_CHUNKS",
        "1",
        "it means 0 now; the values are predict and 0",
    ),
    (
        "HTTPJET_URING_NO_IOWAIT",
        "0",
        "the variable is gone: waits never count as iowait where the kernel can do that",
    ),
];

fn is_known(name: &str) -> bool {
    [SETTINGS, LAB, SCRIPTS]
        .iter()
        .any(|names| names.contains(&name))
}

/// The `HJ_*` names among `names` that nothing reads, in order.
fn unread(names: impl Iterator<Item = std::ffi::OsString>) -> Vec<String> {
    let mut unread: Vec<String> = names
        .filter_map(|name| name.into_string().ok())
        .filter(|name| name.starts_with("HJ_") && !is_known(name))
        .collect();
    unread.sort_unstable();
    unread
}

pub(crate) fn warn_about_unread() {
    let names = unread(std::env::vars_os().map(|(name, _)| name));
    if !names.is_empty() {
        tracing::warn!(
            names = names.join(" "),
            "this version does not read these environment variables; they have no effect"
        );
    }
    for (name, value, now) in OLD_VALUES {
        if std::env::var_os(name).is_some_and(|set| set == *value) {
            tracing::warn!(name, value, "old value of an environment variable: {now}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::{Path, PathBuf};

    fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap().flatten() {
            let path = entry.path();
            if path.is_dir() {
                rust_files(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push(path);
            }
        }
    }

    /// The string literals in a source that are an `HJ_` name and nothing else, however
    /// they reach `env::var`.
    fn names_quoted(source: &str) -> impl Iterator<Item = &str> {
        source.split('"').filter(|text| {
            text.strip_prefix("HJ_").is_some_and(|rest| {
                !rest.is_empty()
                    && rest
                        .bytes()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
            })
        })
    }

    /// Names written anywhere in a text. `RUSTLS_HJ_...` is the vendored crate's own.
    fn names_written(text: &str) -> BTreeSet<&str> {
        text.split(|c: char| !(c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_'))
            .filter(|word| word.starts_with("HJ_"))
            .collect()
    }

    #[test]
    fn the_list_is_what_the_code_reads_and_what_the_rollback_page_documents() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        // Variables of a request (CGI, `.htaccess`), and the names that only tests use.
        let others = [
            "HJ_ANYTHING",
            "HJ_AUTH_USER",
            "HJ_CACHE_REFRESH",
            "HJ_KNOWN_CRAWLER",
            "HJ_LSAPI_PTY_PROBE",
            "HJ_PEBBLE_BIN",
            "HJ_PEBBLE_DNS_BIN",
            "HJ_PEBBLE_SOURCE",
            "HJ_PLUMBING",
            "HJ_REQUEST_HEADER_PRIVATE",
            "HJ_REQUEST_PATH_QUERY",
            "HJ_REWRITE_COOKIE",
            "HJ_STATIC_ISOLATED_TEST",
            "HJ_X",
        ];
        let mut files = Vec::new();
        for group in ["crates", "vendor"] {
            for package in std::fs::read_dir(root.join(group)).unwrap().flatten() {
                let src = package.path().join("src");
                if src.is_dir() {
                    rust_files(&src, &mut files);
                }
            }
        }
        let sources: Vec<String> = files
            .iter()
            .filter(|file| !file.ends_with("env_names.rs"))
            .map(|file| std::fs::read_to_string(file).unwrap())
            .collect();
        let read: BTreeSet<&str> = sources
            .iter()
            .flat_map(|source| names_quoted(source))
            .filter(|name| !others.contains(name))
            .collect();
        let listed: BTreeSet<&str> = SETTINGS.iter().chain(LAB).copied().collect();
        assert_eq!(
            read, listed,
            "named in the code (left), listed above (right); a name that is no setting goes in `others`"
        );

        // The public source tree has no docs directory.
        let Ok(page) = std::fs::read_to_string(root.join("docs/performance/ROLLBACK.md")) else {
            return;
        };
        let settings: BTreeSet<&str> = SETTINGS.iter().copied().collect();
        assert_eq!(
            names_written(&page),
            settings,
            "in ROLLBACK.md (left), listed (right)"
        );
    }

    #[test]
    fn only_unknown_hj_names_are_reported() {
        let names = [
            "HJ_ZSTD_SIZE_HINT",
            "HJ_PARK_SPIN_US",
            "HJ_DENSE_PATH_TIMING",
            "HJ_MEMORY_MAX",
            "HJ_ACCEPT_SPREAD",
            "HTTPJET_LOG_DIR",
            "PATH",
        ];
        assert_eq!(
            unread(names.into_iter().map(Into::into)),
            ["HJ_ACCEPT_SPREAD", "HJ_ZSTD_SIZE_HINT"]
        );
    }
}
