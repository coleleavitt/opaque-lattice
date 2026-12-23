//! Unkeyed BLAKE2b with an output of 1 to 64 bytes (RFC 7693).

use crate::zeroize::wipe;

const IV: [u64; 8] = [
    0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
    0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
];

const SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

fn mix(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

#[derive(Clone)]
pub struct Blake2b {
    h: [u64; 8],
    buf: [u8; 128],
    pos: usize,
    total: u128,
    out_len: usize,
}

impl Blake2b {
    pub fn new(out_len: usize) -> Blake2b {
        assert!(out_len >= 1 && out_len <= 64, "BLAKE2b output length out of range");
        let mut h = IV;
        h[0] ^= 0x01010000 ^ out_len as u64;
        Blake2b { h, buf: [0u8; 128], pos: 0, total: 0, out_len }
    }

    fn compress(&mut self, last: bool) {
        let mut m = [0u64; 16];
        for i in 0..16 {
            for j in 0..8 {
                m[i] |= (self.buf[8 * i + j] as u64) << (8 * j);
            }
        }
        let mut v = [0u64; 16];
        for i in 0..8 {
            v[i] = self.h[i];
            v[i + 8] = IV[i];
        }
        v[12] ^= self.total as u64;
        v[13] ^= (self.total >> 64) as u64;
        if last {
            v[14] = !v[14];
        }
        for round in 0..12 {
            let s = &SIGMA[round % 10];
            mix(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
            mix(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
            mix(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
            mix(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
            mix(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
            mix(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
            mix(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
            mix(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
        }
        for i in 0..8 {
            self.h[i] ^= v[i] ^ v[i + 8];
        }
        wipe(&mut m);
        wipe(&mut v);
    }

    pub fn update(&mut self, data: &[u8]) {
        for &b in data {
            // The last block needs its own flag, so a full buffer waits for more input.
            if self.pos == 128 {
                self.compress(false);
                self.pos = 0;
            }
            self.buf[self.pos] = b;
            self.pos += 1;
            self.total += 1;
        }
    }

    /// `out` must have the length that was given to `new`.
    pub fn finalize_into(&mut self, out: &mut [u8]) {
        assert!(out.len() == self.out_len);
        for i in self.pos..128 {
            self.buf[i] = 0;
        }
        self.compress(true);
        for i in 0..out.len() {
            out[i] = (self.h[i / 8] >> (8 * (i % 8))) as u8;
        }
    }
}

impl Drop for Blake2b {
    fn drop(&mut self) {
        wipe(&mut self.h);
        wipe(&mut self.buf);
    }
}

pub fn blake2b(data: &[u8], out: &mut [u8]) {
    let mut s = Blake2b::new(out.len());
    s.update(data);
    s.finalize_into(out);
}
