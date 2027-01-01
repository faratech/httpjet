//! `.htaccess` HTTP Basic authentication (Tier 1.3).
//!
//! [`AuthRealm`] captures `AuthType Basic` + `AuthName` +
//! `AuthUserFile` (+ `Require valid-user` / `Require user …`). Verification
//! reads the htpasswd file at authorization time (admin-controlled path, low
//! traffic trees) and supports the standard hash formats:
//!
//! * `$apr1$` APR1-MD5 (htpasswd `-m`, the htpasswd default) and its glibc
//!   `crypt()` sibling `$1$` MD5-crypt
//! * `$2y$` / `$2b$` / `$2a$` / `$2x$` bcrypt (htpasswd `-B`)
//! * `{SHA}base64(sha1)` (htpasswd `-s`)
//! * traditional DES `crypt()` (htpasswd `-d`) and `$5$`/`$6$` SHA-crypt →
//!   **unsupported**: verifies false
//! * plaintext (htpasswd `-p`) → **unsupported**, as in Apache on Unix: accepting it
//!   would let any readable `user:value` line act as a password
//!
//! `AuthUserFile` is written by whoever controls the `.htaccess`, so the file must
//! resolve inside the docroot or an operator-allowed root ([`open_user_file`]);
//! otherwise the plaintext branch would turn any readable file into a per-line
//! equality oracle.

use std::path::{Component, Path, PathBuf};

/// bcrypt costs above this are refused: each verification would otherwise let a
/// `.htaccess` author pin a worker thread for seconds per request.
pub const MAX_BCRYPT_COST: u32 = 14;

#[derive(Debug, thiserror::Error)]
pub enum AuthFileError {
    #[error("AuthUserFile {path} resolves outside the docroot and the allowed roots")]
    OutsideAllowedRoots { path: PathBuf },
    #[error("AuthUserFile {path} is unreadable: {source}")]
    Unreadable {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("AuthUserFile {path} uses bcrypt cost {cost}, above {MAX_BCRYPT_COST}")]
    BcryptCostTooHigh { path: PathBuf, cost: u32 },
}

/// Upper bound on an htpasswd file read per verification.
const MAX_USER_FILE_BYTES: u64 = 1 << 20;

/// Open an `AuthUserFile` for verification. A relative path (no `.`/`..`
/// components) is taken from `doc_root`. The file is opened once and its real
/// path is read back from the descriptor, so containment is judged on exactly the
/// file that will be read: it must lie inside `doc_root` or one of `allowed_roots`.
pub fn open_user_file(
    user_file: &Path,
    doc_root: &Path,
    allowed_roots: &[PathBuf],
) -> Result<std::fs::File, AuthFileError> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    let outside = || AuthFileError::OutsideAllowedRoots {
        path: user_file.to_path_buf(),
    };
    let unreadable = |source| AuthFileError::Unreadable {
        path: user_file.to_path_buf(),
        source,
    };
    let joined = if user_file.is_absolute() {
        user_file.to_path_buf()
    } else {
        if user_file
            .components()
            .any(|c| !matches!(c, Component::Normal(_)))
        {
            return Err(outside());
        }
        doc_root.join(user_file)
    };
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(&joined)
        .map_err(unreadable)?;
    if !file.metadata().map_err(unreadable)?.is_file() {
        return Err(outside());
    }
    let real =
        std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd())).map_err(unreadable)?;
    let inside = std::iter::once(doc_root)
        .chain(allowed_roots.iter().map(PathBuf::as_path))
        .filter_map(|root| root.canonicalize().ok())
        .any(|root| real.starts_with(root));
    if inside { Ok(file) } else { Err(outside()) }
}

/// The cost a bcrypt hash asks for, whether or not the rest of it is one.
pub fn bcrypt_cost(hash: &str) -> Option<u32> {
    if !is_bcrypt(hash) {
        return None;
    }
    hash.get(4..6)?.parse().ok()
}

pub fn is_bcrypt(hash: &str) -> bool {
    ["$2a$", "$2b$", "$2x$", "$2y$"]
        .iter()
        .any(|version| hash.starts_with(version))
}

/// A user record resolved from an htpasswd file.
pub struct HtpasswdEntry {
    pub user: String,
    pub hash: String,
}

/// Read htpasswd text: `user:hash` per line, `#` comments skipped.
pub fn read_htpasswd(reader: impl std::io::Read) -> std::io::Result<Vec<HtpasswdEntry>> {
    use std::io::Read;
    let mut text = String::new();
    reader.take(MAX_USER_FILE_BYTES).read_to_string(&mut text)?;
    Ok(text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| l.split_once(':'))
        .map(|(user, hash)| HtpasswdEntry {
            user: user.trim().to_string(),
            hash: hash.trim().to_string(),
        })
        .collect())
}

/// Verify `pass` against an htpasswd hash. `false` for unsupported schemes
/// (the caller warns once per file at parse time).
pub fn verify_hash(pass: &str, hash: &str) -> bool {
    if is_bcrypt(hash) {
        bcrypt::verify(pass, hash).unwrap_or(false)
    } else if let Some(b64) = hash.strip_prefix("{SHA}") {
        match base64::Engine::decode(&base64::engine::general_purpose::STANDARD, b64) {
            Ok(expected) if expected.len() == 20 => {
                let digest = sha1_sha1(pass.as_bytes());
                ct_eq(&digest, &expected)
            }
            _ => false,
        }
    } else if let Some((magic, salt, expected)) = md5_crypt_parts(hash) {
        ct_eq(&md5_crypt(pass.as_bytes(), magic, salt), expected)
    } else {
        false // DES/SHA crypt() and plaintext: unsupported
    }
}

/// Split `$apr1$salt$digest` / `$1$salt$digest` into (magic, salt, digest).
fn md5_crypt_parts(hash: &str) -> Option<(&'static [u8], &[u8], &[u8])> {
    let (magic, rest): (&'static [u8], &str) = if let Some(rest) = hash.strip_prefix("$apr1$") {
        (b"$apr1$", rest)
    } else {
        (b"$1$", hash.strip_prefix("$1$")?)
    };
    let (salt, digest) = rest.split_once('$')?;
    (salt.len() <= 8 && digest.len() == 22).then_some((magic, salt.as_bytes(), digest.as_bytes()))
}

/// The FreeBSD MD5-crypt algorithm (APR1 differs only in its magic string):
/// returns the 22-character encoded digest.
fn md5_crypt(pw: &[u8], magic: &[u8], salt: &[u8]) -> [u8; 22] {
    use md5::{Digest, Md5};
    const ITOA64: &[u8; 64] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let alt: [u8; 16] = Md5::new()
        .chain_update(pw)
        .chain_update(salt)
        .chain_update(pw)
        .finalize()
        .into();
    let mut ctx = Md5::new();
    ctx.update(pw);
    ctx.update(magic);
    ctx.update(salt);
    for chunk in pw.chunks(16) {
        ctx.update(&alt[..chunk.len()]);
    }
    let mut i = pw.len();
    while i > 0 {
        if i & 1 == 1 {
            ctx.update([0u8]);
        } else {
            ctx.update(&pw[..1]);
        }
        i >>= 1;
    }
    let mut fin: [u8; 16] = ctx.finalize().into();
    for round in 0..1000 {
        let mut c = Md5::new();
        if round & 1 == 1 {
            c.update(pw);
        } else {
            c.update(fin);
        }
        if round % 3 != 0 {
            c.update(salt);
        }
        if round % 7 != 0 {
            c.update(pw);
        }
        if round & 1 == 1 {
            c.update(fin);
        } else {
            c.update(pw);
        }
        fin = c.finalize().into();
    }
    let mut out = [0u8; 22];
    let mut pos = 0;
    let mut put = |mut v: u32, n: usize| {
        for _ in 0..n {
            out[pos] = ITOA64[(v & 0x3f) as usize];
            pos += 1;
            v >>= 6;
        }
    };
    let f = |i: usize| u32::from(fin[i]);
    for (a, b, c) in [(0, 6, 12), (1, 7, 13), (2, 8, 14), (3, 9, 15), (4, 10, 5)] {
        put((f(a) << 16) | (f(b) << 8) | f(c), 4);
    }
    put(f(11), 2);
    out
}

fn sha1_sha1(data: &[u8]) -> [u8; 20] {
    use sha1::{Digest, Sha1};
    let mut h = Sha1::new();
    h.update(data);
    h.finalize().into()
}

/// Constant-time equality for equal-length secret comparisons.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// The records of an htpasswd file, if checking a password against them is affordable.
fn read_user_file(
    user_file: &Path,
    file: std::fs::File,
) -> Result<Vec<HtpasswdEntry>, AuthFileError> {
    let entries = read_htpasswd(file).map_err(|source| AuthFileError::Unreadable {
        path: user_file.to_path_buf(),
        source,
    })?;
    let too_costly = entries
        .iter()
        .filter_map(|e| bcrypt_cost(&e.hash))
        .find(|cost| *cost > MAX_BCRYPT_COST);
    match too_costly {
        Some(cost) => Err(AuthFileError::BcryptCostTooHigh {
            path: user_file.to_path_buf(),
            cost,
        }),
        None => Ok(entries),
    }
}

/// Verify `user`/`pass` against an htpasswd file with [`check_password`] and return the hash
/// that matched. The file is read for every verification.
pub fn verify_credentials(
    user_file: &Path,
    file: std::fs::File,
    user: &str,
    pass: &str,
) -> Result<Option<String>, AuthFileError> {
    let entries = read_user_file(user_file, file)?;
    let accounts = entries.iter().map(|e| (e.user.as_str(), e.hash.as_str()));
    Ok(check_password(accounts, user, pass).map(str::to_owned))
}

/// The slow part of checking a password: rounds of bcrypt, and MD5-crypt hashes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Work {
    bcrypt: u64,
    md5: u64,
}

/// What no user makes the others pay more than: one hash at the highest cost.
const MAX_WORK: Work = Work {
    bcrypt: 1 << MAX_BCRYPT_COST,
    md5: 16,
};

/// The work [`verify_hash`] does for `hash`: none for one it refuses at a glance, because it
/// is cut short, is not base64, or is of a kind that is not supported.
fn work(hash: &str) -> Work {
    let bcrypt = hash.parse::<bcrypt::HashParts>().map_or(0, |parts| {
        let cost = parts.get_cost();
        if (4..=31).contains(&cost) {
            1 << cost
        } else {
            0
        }
    });
    Work {
        bcrypt,
        md5: md5_crypt_parts(hash).is_some().into(),
    }
}

/// What checking a password of `user` lacks to be as much work as for the user with the most
/// of it. Somebody can be listed more than once, and then all their hashes are checked.
fn missing_work<'a>(accounts: impl Iterator<Item = (&'a str, &'a str)>, user: &str) -> Work {
    let mut by_user = std::collections::HashMap::<&str, Work>::new();
    for (name, hash) in accounts {
        let Work { bcrypt, md5 } = work(hash);
        let total = by_user.entry(name).or_default();
        total.bcrypt += bcrypt;
        total.md5 += md5;
    }
    let own = by_user.get(user).copied().unwrap_or_default();
    let most = |of: fn(&Work) -> u64| {
        let most = by_user.values().map(of).max().unwrap_or(0);
        most.min(of(&MAX_WORK)).saturating_sub(of(&own))
    };
    Work {
        bcrypt: most(|work| work.bcrypt),
        md5: most(|work| work.md5),
    }
}

/// Check `pass` against every hash that `accounts` has for `user`, and return the one that
/// matched. The rest of the work that the costliest user takes is done as well, so the time
/// tells neither who is listed nor whose hash is cheap or broken.
pub fn check_password<'a>(
    accounts: impl Iterator<Item = (&'a str, &'a str)> + Clone,
    user: &str,
    pass: &str,
) -> Option<&'a str> {
    let missing = missing_work(accounts.clone(), user);
    let mut matched = None;
    for (name, hash) in accounts {
        if ct_eq_str(name, user) && verify_hash(pass, hash) {
            matched = Some(hash);
        }
    }
    // A hash at cost `n` takes 2^n rounds, so the bits of the number say which costs add up
    // to it: a user with cost 4 in a file with cost 8 lacks 4, 5, 6 and 7.
    for cost in (4..=MAX_BCRYPT_COST).filter(|cost| (missing.bcrypt >> cost) & 1 == 1) {
        let _ = std::hint::black_box(bcrypt::hash_with_salt(pass, cost, [0; 16]));
    }
    for _ in 0..missing.md5 {
        std::hint::black_box(md5_crypt(pass.as_bytes(), b"$apr1$", b"hjdummy0"));
    }
    matched
}

/// Whether the htpasswd file still gives `user` the record `hash`, so that a password
/// verified against it before is still the right one.
pub fn user_has_hash(user_file: &Path, file: std::fs::File, user: &str, hash: &str) -> bool {
    read_user_file(user_file, file)
        .is_ok_and(|entries| entries.iter().any(|e| e.user == user && e.hash == hash))
}

/// Decode a `Basic` Authorization header value (`base64(user:pass)`).
pub fn decode_basic_credentials(encoded: &str) -> Option<(String, String)> {
    use base64::Engine as _;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(encoded.trim())
        .ok()?;
    let joined = String::from_utf8(decoded).ok()?;
    let (user, pass) = joined.split_once(':')?;
    Some((user.to_string(), pass.to_string()))
}

/// Constant-time string comparison (realm/user checks).
pub fn ct_eq_str(a: &str, b: &str) -> bool {
    ct_eq(a.as_bytes(), b.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha_hashes_verify() {
        // htpasswd -s user:password
        let hash = "{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=";
        assert!(verify_hash("password", hash));
        assert!(!verify_hash("wrong", hash));
    }

    #[test]
    fn bcrypt_hashes_verify() {
        // htpasswd -bnBC 4 user password — generated at test time so the vector
        // is authoritative for the bcrypt crate in the lockfile.
        let hash = bcrypt::hash("password", 4).expect("bcrypt hash");
        assert!(hash.starts_with("$2"));
        assert!(verify_hash("password", &hash));
        assert!(!verify_hash("definitely-wrong", &hash));
    }

    #[test]
    fn plaintext_entries_never_verify() {
        assert!(!verify_hash("secret", "secret"));
        assert!(!verify_hash("", ""));
    }

    #[test]
    fn apr1_hashes_verify() {
        // htpasswd -nbm user <password> (Apache htpasswd 2.4) and
        // `openssl passwd -apr1 -salt <salt>` cross-checks.
        for (pass, hash) in [
            ("password", "$apr1$d.1VdWhX$i8q6s25E0eSCUQLOfOkbr."),
            ("password", "$apr1$1PxDvRiG$SScsMyA0Mcb/n8o7brYkH/"),
            ("", "$apr1$6Ez.wQaX$lxRWPdrwvmgxST26PnEG8."),
            (
                "a-much-longer-password-than-sixteen-bytes",
                "$apr1$ZuvKTgZZ$X8o9mWZfFnMTjRAyEFu7m1",
            ),
            // openssl passwd -apr1 -salt xx password (short salt).
            ("password", "$apr1$xx$2eRrCdRwKOfJOth0w31wR."),
        ] {
            assert!(verify_hash(pass, hash), "{hash}");
            assert!(!verify_hash("wrong", hash), "{hash}");
        }
        // openssl passwd -1 -salt abcdefgh password (glibc MD5-crypt).
        assert!(verify_hash(
            "password",
            "$1$abcdefgh$G//4keteveJp0qb8z2DxG/"
        ));
        assert!(!verify_hash(
            "password",
            "$apr1$abcdefgh$G//4keteveJp0qb8z2DxG/"
        ));
    }

    #[test]
    fn malformed_and_des_crypt_are_unsupported() {
        assert!(!verify_hash("x", "$apr1$salt$hash"));
        assert!(!verify_hash(
            "x",
            "$apr1$toolongsalt$i8q6s25E0eSCUQLOfOkbr."
        ));
        // htpasswd -nbd user password (traditional DES crypt).
        assert!(!verify_hash("password", "rqXexS6ZhobKA"));
        assert!(!verify_hash("x", "cryptstylehash"));
    }

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("hj-auth-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn open_user_file_confines_relative_and_absolute_paths() {
        let base = scratch("confine");
        let doc_root = base.join("docroot");
        let conf = base.join("conf");
        let outside = base.join("outside");
        for dir in [&doc_root, &conf, &outside] {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::fs::write(doc_root.join("users"), "a:b\n").unwrap();
        std::fs::write(conf.join("users"), "a:b\n").unwrap();
        std::fs::write(outside.join("secret"), "line\n").unwrap();
        std::os::unix::fs::symlink(outside.join("secret"), doc_root.join("link")).unwrap();
        let roots = [conf.clone()];

        assert!(open_user_file(Path::new("users"), &doc_root, &roots).is_ok());
        assert!(open_user_file(&conf.join("users"), &doc_root, &roots).is_ok());
        assert!(
            matches!(
                open_user_file(&conf.join("users"), &doc_root, &[]),
                Err(AuthFileError::OutsideAllowedRoots { .. })
            ),
            "only the docroot is allowed by default"
        );
        for rejected in [
            PathBuf::from("../outside/secret"),
            PathBuf::from("./users"),
            outside.join("secret"),
            PathBuf::from("link"),
        ] {
            assert!(
                matches!(
                    open_user_file(&rejected, &doc_root, &roots),
                    Err(AuthFileError::OutsideAllowedRoots { .. })
                ),
                "{rejected:?}"
            );
        }
        assert!(matches!(
            open_user_file(Path::new("missing"), &doc_root, &roots),
            Err(AuthFileError::Unreadable { .. })
        ));
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn bcrypt_cost_above_the_cap_is_refused_before_hashing() {
        let base = scratch("cost");
        let file = base.join("users");
        std::fs::write(
            &file,
            "admin:$2y$15$abcdefghijklmnopqrstuuvwxyzabcdefghijklmnopqrstuvwxyz12\n",
        )
        .unwrap();
        let started = std::time::Instant::now();
        assert!(matches!(
            verify_credentials(&file, std::fs::File::open(&file).unwrap(), "admin", "x"),
            Err(AuthFileError::BcryptCostTooHigh { cost: 15, .. })
        ));
        assert!(started.elapsed() < std::time::Duration::from_millis(500));
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn missing_user_pays_the_same_bcrypt_cost() {
        let base = scratch("timing");
        let file = base.join("users");
        let hash = bcrypt::hash("password", 8).unwrap();
        std::fs::write(&file, format!("admin:{hash}\n")).unwrap();
        let verify = |user: &str, pass: &str| {
            verify_credentials(&file, std::fs::File::open(&file).unwrap(), user, pass)
                .unwrap()
                .is_some()
        };
        assert!(verify("admin", "password"));
        assert!(!verify("admin", "wrong"));
        let time = |user: &str| {
            let started = std::time::Instant::now();
            for _ in 0..4 {
                assert!(!verify(user, "wrong"));
            }
            started.elapsed()
        };
        let (known, unknown) = (time("admin"), time("nobody"));
        assert!(
            unknown * 3 > known,
            "an unknown user must pay a comparable bcrypt: known {known:?}, unknown {unknown:?}"
        );
        assert_eq!(bcrypt_cost(&hash), Some(8));
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn mixed_hash_file_charges_every_user_the_costliest_hash() {
        let base = scratch("mixed-cost");
        let file = base.join("users");
        // The cheap bcrypt entry comes first: an unknown user must still pay the
        // file's highest cost, and a {SHA} user must not answer faster.
        let cheap = bcrypt::hash("password", 4).unwrap();
        let costly = bcrypt::hash("password", 8).unwrap();
        std::fs::write(
            &file,
            format!(
                "cheap:{cheap}\nsha:{{SHA}}W6ph5Mm5Pz8GgiULbPgzG37mj9g=\ncostly:{costly}\n\
                 cut:{}\nnot-base64:{}!\n",
                &costly[..20],
                &costly[..59],
            ),
        )
        .unwrap();
        let verify = |user: &str, pass: &str| {
            verify_credentials(&file, std::fs::File::open(&file).unwrap(), user, pass)
                .unwrap()
                .is_some()
        };
        assert!(verify("sha", "password"));
        assert!(verify("cheap", "password"));
        let time = |user: &str| {
            let started = std::time::Instant::now();
            for _ in 0..3 {
                assert!(!verify(user, "wrong"));
            }
            started.elapsed()
        };
        let costly_time = time("costly");
        for user in ["nobody", "sha", "cheap", "cut", "not-base64"] {
            let elapsed = time(user);
            assert!(
                elapsed * 3 > costly_time,
                "{user} must pay the costliest hash: {elapsed:?} vs {costly_time:?}"
            );
        }
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn every_user_of_a_realm_takes_the_same_work() {
        let (low, high) = (
            bcrypt::hash("pw", 4).unwrap(),
            bcrypt::hash("pw", 8).unwrap(),
        );
        let md5 = "$apr1$1PxDvRiG$SScsMyA0Mcb/n8o7brYkH/";
        let (cut, bad) = (&high[..20], format!("{}!", &high[..59]));
        let all = [
            ("high", high.as_str()),
            ("low", &low),
            ("twice", &high),
            ("twice", &high),
            ("both", &low),
            ("both", md5),
            ("md5", md5),
            ("cut", cut),
            ("bad", &bad),
            ("plain", "secret"),
        ];
        // All of them, those without the one who is listed twice, and only cheap ones.
        for (realm, bcrypt, md5) in [(&all[..], 512, 1), (&all[4..7], 16, 1), (&all[7..], 0, 0)] {
            for (user, _) in all.iter().chain([&("nobody", "")]) {
                let mut total = missing_work(realm.iter().copied(), user);
                for (_, hash) in realm.iter().filter(|(name, _)| name == user) {
                    total.bcrypt += work(hash).bcrypt;
                    total.md5 += work(hash).md5;
                }
                assert_eq!(total, Work { bcrypt, md5 }, "{user}");
            }
        }
        let lacks = missing_work(all[..2].iter().copied(), "low");
        assert_eq!(lacks.bcrypt, 256 - 16);
        // Somebody with a hundred hashes is not a reason to do as much for everybody.
        let many = std::iter::repeat_n(("many", format!("$2y$14${}", &high[7..])), 100);
        let many: Vec<_> = many.collect();
        let many = many.iter().map(|(user, hash)| (*user, hash.as_str()));
        assert_eq!(missing_work(many.clone(), "nobody").bcrypt, 1 << 14);
        assert_eq!(missing_work(many, "many").bcrypt, 0);
    }

    #[test]
    fn a_hash_that_is_refused_at_a_glance_is_no_work() {
        let bcrypt = |start: &str| work(&format!("{start}{}", ".".repeat(53))).bcrypt;
        for version in ["$2a$", "$2b$", "$2x$", "$2y$"] {
            let sample = format!("{version}12${}", ".".repeat(53));
            assert!(is_bcrypt(&sample), "{version}");
            assert_eq!(bcrypt_cost(&sample), Some(12), "{version}");
            assert_eq!(bcrypt(&format!("{version}12$")), 1 << 12);
        }
        // Verify a real $2x$ hash passes verify_hash (catches dropping "$2x$" from is_bcrypt).
        let h2y = bcrypt::hash("pw", 4).unwrap();
        let h2x = format!("$2x${}", &h2y[4..]);
        assert!(verify_hash("pw", &h2x));
        assert!(!verify_hash("wrong", &h2x));
        for start in ["$2y$03$", "$2y$32$", "$2y$99$", "$2z$12$", "$2y$12$."] {
            assert_eq!(bcrypt(start), 0, "{start}");
        }
        for hash in ["", "$2y$12$", "$apr1$salt$short", "{SHA}abc", "plain"] {
            assert_eq!(work(hash), Work::default(), "{hash}");
        }
    }

    #[test]
    fn a_user_listed_twice_has_two_passwords() {
        let accounts = [
            ("ann", "{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g="),
            ("ann", "$apr1$xx$2eRrCdRwKOfJOth0w31wR."),
            ("ann", "$1$abcdefgh$G//4keteveJp0qb8z2DxG/"),
            ("bob", "$2y$04$cut"),
        ];
        let check = |user, pass| check_password(accounts.iter().copied(), user, pass);
        assert_eq!(check("ann", "password"), Some(accounts[2].1));
        assert_eq!(check("ann", "wrong"), None);
        assert_eq!(check("bob", "password"), None);
        assert_eq!(check("Ann", "password"), None);
    }

    #[test]
    fn basic_credentials_decode() {
        // base64("user:pass")
        let (u, p) = decode_basic_credentials("dXNlcjpwYXNz").unwrap();
        assert_eq!((u.as_str(), p.as_str()), ("user", "pass"));
        assert!(decode_basic_credentials("!!!").is_none());
        assert!(decode_basic_credentials("dXNlcg==").is_none(), "no colon");
    }

    #[test]
    fn usernames_require_exact_case_and_length() {
        assert!(!ct_eq_str("Admin", "admin"));
        let long = format!("admin{}", "x".repeat(256));
        assert!(!ct_eq_str(&long, "admin"));
        assert!(!ct_eq_str("admin", &long));
    }
}

/// (Tier 1.3) A resolved Basic-auth realm from one `.htaccess` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthRealm {
    pub realm: String,
    pub user_file: std::path::PathBuf,
    pub require_valid_user: bool,
    pub require_users: Vec<String>,
}

impl AuthRealm {
    /// `WWW-Authenticate` challenge value for a 401 response.
    pub fn challenge(&self) -> String {
        let escaped = self.realm.replace('\\', "\\\\").replace('"', "\\\"");
        format!("Basic realm=\"{escaped}\"")
    }

    /// True when `user` satisfies the realm's `Require` directives.
    pub fn user_satisfies(&self, user: &str) -> bool {
        if self.require_valid_user {
            return true;
        }
        self.require_users
            .iter()
            .any(|u| crate::auth::ct_eq_str(u, user))
    }
}
