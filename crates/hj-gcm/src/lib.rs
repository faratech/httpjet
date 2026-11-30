//! Multi-part AES-GCM over aws-lc, for sealing a TLS record whose plaintext is several
//! slices without first copying them into one buffer.
//!
//! The vendored rustls is `#![forbid(unsafe_code)]`; the FFI lives here behind a safe API
//! so it stays that way. [`GatherGcm::seal_append`] writes exactly what aws-lc-rs'
//! `seal_in_place_append_tag` would produce for the concatenated plaintext (checked by the
//! tests below against aws-lc-rs itself).

use core::ffi::c_int;

/// Bytes of the GCM tag appended after the ciphertext.
pub const TAG_LEN: usize = 16;

/// One AES-GCM key schedule in an aws-lc `EVP_CIPHER_CTX`.
pub struct GatherGcm {
    ctx: *mut aws_lc_sys::EVP_CIPHER_CTX,
}

// SAFETY: the context is only used through `&mut self`, so two threads never touch it at
// once; it holds no thread-affine state.
unsafe impl Send for GatherGcm {}
// SAFETY: no `&self` method touches the context.
unsafe impl Sync for GatherGcm {}

impl GatherGcm {
    /// A context for AES-128-GCM (16-byte key) or AES-256-GCM (32-byte key); `None` for
    /// any other key length or if aws-lc refuses the key.
    pub fn new(key: &[u8]) -> Option<Self> {
        // SAFETY: the cipher getters return static descriptors.
        let cipher = unsafe {
            match key.len() {
                16 => aws_lc_sys::EVP_aes_128_gcm(),
                32 => aws_lc_sys::EVP_aes_256_gcm(),
                _ => return None,
            }
        };
        // SAFETY: a fresh context is owned by the returned value and freed in Drop (also on
        // the error path, through `this`); `key` is valid for its length, which matches
        // the cipher chosen above.
        unsafe {
            let ctx = aws_lc_sys::EVP_CIPHER_CTX_new();
            if ctx.is_null() {
                return None;
            }
            let this = Self { ctx };
            if aws_lc_sys::EVP_EncryptInit_ex(
                ctx,
                cipher,
                core::ptr::null_mut(),
                key.as_ptr(),
                core::ptr::null(),
            ) != 1
            {
                return None;
            }
            Some(this)
        }
    }

    /// Append to `out` the encryption of (`plain_len` bytes produced by `plain`, then
    /// `trailer`) under `nonce` and `aad`, followed by the tag. `plain` is called once and
    /// hands each plaintext slice, in order, to the visitor it is given. Returns false and
    /// leaves `out` as it was when aws-lc refuses anything or the slices do not add up to
    /// `plain_len`.
    pub fn seal_append(
        &mut self,
        nonce: &[u8; 12],
        aad: &[u8],
        plain_len: usize,
        plain: impl FnOnce(&mut dyn FnMut(&[u8])),
        trailer: &[u8],
        out: &mut Vec<u8>,
    ) -> bool {
        let total = plain_len + trailer.len() + TAG_LEN;
        if total > c_int::MAX as usize || aad.len() > c_int::MAX as usize {
            return false;
        }
        let start = out.len();
        out.reserve(total);
        let ctx = self.ctx;
        let base = out.spare_capacity_mut().as_mut_ptr().cast::<u8>();
        // SAFETY: `base` points to at least `total` writable bytes (reserved above) that
        // nothing else references until `set_len`. Each write is bounded: an update writes
        // exactly as many bytes as it is given (checked), the plaintext may not pass
        // `plain_len`, the trailer follows it, and the tag takes the last TAG_LEN bytes.
        unsafe {
            let mut n: c_int = 0;
            if aws_lc_sys::EVP_EncryptInit_ex(
                ctx,
                core::ptr::null(),
                core::ptr::null_mut(),
                core::ptr::null(),
                nonce.as_ptr(),
            ) != 1
                || aws_lc_sys::EVP_EncryptUpdate(
                    ctx,
                    core::ptr::null_mut(),
                    &mut n,
                    aad.as_ptr(),
                    aad.len() as c_int,
                ) != 1
            {
                return false;
            }
            let mut st = Writer {
                ctx,
                base,
                off: 0,
                ok: true,
            };
            plain(&mut |chunk| st.write(chunk, plain_len));
            if !st.ok || st.off != plain_len {
                return false;
            }
            st.write(trailer, plain_len + trailer.len());
            if !st.ok || st.off != plain_len + trailer.len() {
                return false;
            }
            let off = st.off;
            if aws_lc_sys::EVP_EncryptFinal_ex(ctx, base.add(off), &mut n) != 1 || n != 0 {
                return false;
            }
            if aws_lc_sys::EVP_CIPHER_CTX_ctrl(
                ctx,
                aws_lc_sys::EVP_CTRL_GCM_GET_TAG,
                TAG_LEN as c_int,
                base.add(off).cast(),
            ) != 1
            {
                return false;
            }
            out.set_len(start + total);
        }
        true
    }
}

/// Encrypts successive slices into consecutive output bytes.
struct Writer {
    ctx: *mut aws_lc_sys::EVP_CIPHER_CTX,
    base: *mut u8,
    off: usize,
    ok: bool,
}

impl Writer {
    /// Encrypt `chunk` to `base + off`, refusing to pass `limit` output bytes.
    ///
    /// # Safety contract (upheld by `seal_append`)
    /// `base` points to at least `limit` writable bytes for every `limit` passed.
    fn write(&mut self, chunk: &[u8], limit: usize) {
        if !self.ok || chunk.is_empty() {
            return;
        }
        if self.off + chunk.len() > limit || chunk.len() > c_int::MAX as usize {
            self.ok = false;
            return;
        }
        let mut n: c_int = 0;
        // SAFETY: `off + chunk.len() <= limit` and `base` has `limit` writable bytes (see
        // the contract above); GCM writes exactly `chunk.len()` bytes for an update.
        let rc = unsafe {
            aws_lc_sys::EVP_EncryptUpdate(
                self.ctx,
                self.base.add(self.off),
                &mut n,
                chunk.as_ptr(),
                chunk.len() as c_int,
            )
        };
        if rc != 1 || n as usize != chunk.len() {
            self.ok = false;
            return;
        }
        self.off += chunk.len();
    }
}

impl Drop for GatherGcm {
    fn drop(&mut self) {
        // SAFETY: `ctx` came from EVP_CIPHER_CTX_new and is freed exactly once; freeing
        // also cleanses the key schedule.
        unsafe { aws_lc_sys::EVP_CIPHER_CTX_free(self.ctx) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::aead::{AES_128_GCM, AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};

    /// A small deterministic generator, so a failure reproduces.
    fn bytes(seed: &mut u64, n: usize) -> Vec<u8> {
        (0..n)
            .map(|_| {
                *seed ^= *seed << 13;
                *seed ^= *seed >> 7;
                *seed ^= *seed << 17;
                *seed as u8
            })
            .collect()
    }

    #[test]
    fn seal_append_matches_aws_lc_rs_in_place_seal() {
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        for (alg, key_len) in [(&AES_128_GCM, 16), (&AES_256_GCM, 32)] {
            for round in 0..200 {
                let key = bytes(&mut seed, key_len);
                let nonce: [u8; 12] = bytes(&mut seed, 12).try_into().unwrap();
                let aad = bytes(&mut seed, 5);
                let plain_len =
                    [0, 1, 9, 2047, 2048, 4096, 16_375, 16_384][round % 8] + (round / 8) % 3;
                let plain = bytes(&mut seed, plain_len);
                let trailer = [0x17u8];
                // Split the plaintext at up to three random points (a frame header, body
                // slices), including empty slices.
                let mut cuts: Vec<usize> = (0..3)
                    .map(|_| (bytes(&mut seed, 2)[0] as usize * 97) % (plain_len + 1))
                    .collect();
                cuts.sort_unstable();
                let mut pieces = Vec::new();
                let mut at = 0;
                for c in cuts.into_iter().chain([plain_len]) {
                    pieces.push(&plain[at..c]);
                    at = c;
                }

                let mut gcm = GatherGcm::new(&key).expect("AES key");
                let mut ours = vec![0xAAu8; 3];
                assert!(gcm.seal_append(
                    &nonce,
                    &aad,
                    plain_len,
                    |visit| pieces.iter().for_each(|p| visit(p)),
                    &trailer,
                    &mut ours,
                ));
                assert_eq!(&ours[..3], &[0xAA; 3], "existing bytes are kept");

                let sealing = LessSafeKey::new(UnboundKey::new(alg, &key).unwrap());
                let mut theirs = plain.clone();
                theirs.extend_from_slice(&trailer);
                sealing
                    .seal_in_place_append_tag(
                        Nonce::assume_unique_for_key(nonce),
                        Aad::from(&aad[..]),
                        &mut theirs,
                    )
                    .unwrap();
                assert_eq!(&ours[3..], &theirs[..], "round {round}, {key_len}-byte key");

                // And the key schedule survives reuse for the next record.
                let mut again = Vec::new();
                assert!(gcm.seal_append(
                    &nonce,
                    &aad,
                    plain_len,
                    |visit| visit(&plain),
                    &trailer,
                    &mut again
                ));
                assert_eq!(again, theirs);
            }
        }
    }

    #[test]
    fn refuses_slices_that_do_not_add_up() {
        let mut gcm = GatherGcm::new(&[7u8; 16]).unwrap();
        let mut out = vec![1u8, 2];
        assert!(!gcm.seal_append(&[0; 12], &[], 10, |visit| visit(&[0u8; 11]), &[], &mut out));
        assert!(!gcm.seal_append(&[0; 12], &[], 10, |visit| visit(&[0u8; 9]), &[], &mut out));
        assert_eq!(
            out,
            vec![1u8, 2],
            "a refused seal leaves the output as it was"
        );
        assert!(GatherGcm::new(&[0u8; 24]).is_none());
    }
}
