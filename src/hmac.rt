//! HMAC-SHA512 (RFC 2104) and a constant-time comparison.

use crate::sha512::{BLOCK_LEN, Sha512};
use crate::zeroize::wipe;

/// Used in place, since a move would leave a copy of the keyed state on the stack.
pub struct HmacSha512 {
    inner: Sha512,
    outer: Sha512,
}

impl HmacSha512 {
    /// `start` has to follow.
    pub fn new() -> HmacSha512 {
        HmacSha512 { inner: Sha512::new(), outer: Sha512::new() }
    }

    /// Starts a message under `key`.
    pub fn start(&mut self, key: &[u8]) {
        let mut pad = [0u8; BLOCK_LEN];
        if key.len() > BLOCK_LEN {
            self.inner.reset();
            self.inner.update(key);
            let mut hashed = [0u8; 64];
            self.inner.finish(&mut hashed);
            pad[..64].copy_from_slice(&hashed);
            wipe(&mut hashed);
        } else {
            pad[..key.len()].copy_from_slice(key);
        }
        for b in pad.iter_mut() {
            *b ^= 0x36;
        }
        self.inner.reset();
        self.inner.update(&pad);
        for b in pad.iter_mut() {
            *b ^= 0x36 ^ 0x5c;
        }
        self.outer.reset();
        self.outer.update(&pad);
        wipe(&mut pad);
    }

    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    pub fn finish(&mut self, out: &mut [u8; 64]) {
        self.inner.finish(out);
        self.outer.update(out);
        self.outer.finish(out);
    }
}

pub fn hmac_sha512(key: &[u8], msg: &[u8]) -> [u8; 64] {
    let mut m = HmacSha512::new();
    m.start(key);
    m.update(msg);
    let mut out = [0u8; 64];
    m.finish(&mut out);
    out
}

/// Compares in time that depends only on the lengths, which are public.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff = std::hint::black_box(diff | (a[i] ^ b[i]));
    }
    diff == 0
}
