//! HKDF-SHA512 (RFC 5869).

use crate::hmac::{HmacSha512, hmac_sha512};
use crate::sha512::HASH_LEN;
use crate::zeroize::wipe;

pub const MAX_LEN: usize = 255 * HASH_LEN;

/// An absent salt is the same as an empty one.
pub fn extract(salt: &[u8], ikm: &[u8]) -> [u8; 64] {
    hmac_sha512(salt, ikm)
}

/// Panics if `len` is above `MAX_LEN`.
pub fn expand(prk: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    assert!(len <= MAX_LEN, "HKDF output too long");
    let mut m = HmacSha512::new();
    let mut out = Vec::with_capacity(len);
    let mut prev = [0u8; HASH_LEN];
    let mut counter = 0u8;
    while out.len() < len {
        m.start(prk);
        if counter > 0 {
            m.update(&prev);
        }
        counter += 1;
        m.update(info);
        m.update(&[counter]);
        m.finish(&mut prev);
        let take = (len - out.len()).min(HASH_LEN);
        out.extend_from_slice(&prev[..take]);
    }
    wipe(&mut prev);
    out
}
