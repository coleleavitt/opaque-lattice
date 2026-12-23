//! ML-KEM-768 (FIPS 203), and arithmetic on its public keys for oblivious
//! transfer.
//!
//! Coefficients are `u32`s in `0..Q`. Nothing divides, branches or indexes by a
//! secret. Only sampling from public seeds takes a time that varies.

use crate::keccak::{self, Sponge};
use crate::rng;
use crate::zeroize::wipe;
use std::hint::black_box;

pub const EK_LEN: usize = 1184;
pub const DK_LEN: usize = 2400;
pub const CT_LEN: usize = 1088;

const Q: u32 = 3329;
const K: usize = 3;
const POLY_LEN: usize = 384;
const T_LEN: usize = K * POLY_LEN;
const DU: usize = 10;
const DV: usize = 4;
const U_LEN: usize = K * 32 * DU;

type Poly = [u32; 256];
type PolyVec = [Poly; K];

const ZERO: Poly = [0u32; 256];

/// `17^bitrev7(i) mod Q`.
const ZETAS: [u32; 128] = [
    1, 1729, 2580, 3289, 2642, 630, 1897, 848, 1062, 1919, 193, 797, 2786, 3260, 569, 1746,
    296, 2447, 1339, 1476, 3046, 56, 2240, 1333, 1426, 2094, 535, 2882, 2393, 2879, 1974, 821,
    289, 331, 3253, 1756, 1197, 2304, 2277, 2055, 650, 1977, 2513, 632, 2865, 33, 1320, 1915,
    2319, 1435, 807, 452, 1438, 2868, 1534, 2402, 2647, 2617, 1481, 648, 2474, 3110, 1227, 910,
    17, 2761, 583, 2649, 1637, 723, 2288, 1100, 1409, 2662, 3281, 233, 756, 2156, 3015, 3050,
    1703, 1651, 2789, 1789, 1847, 952, 1461, 2687, 939, 2308, 2437, 2388, 733, 2337, 268, 641,
    1584, 2298, 2037, 3220, 375, 2549, 2090, 1645, 1063, 319, 2773, 757, 2099, 561, 2466, 2594,
    2804, 1092, 403, 1026, 1143, 2150, 2775, 886, 1722, 1212, 1874, 1029, 2110, 2935, 885, 2154,
];

/// `17^(2 * bitrev7(i) + 1) mod Q`.
const GAMMAS: [u32; 128] = [
    17, 3312, 2761, 568, 583, 2746, 2649, 680, 1637, 1692, 723, 2606, 2288, 1041, 1100, 2229,
    1409, 1920, 2662, 667, 3281, 48, 233, 3096, 756, 2573, 2156, 1173, 3015, 314, 3050, 279,
    1703, 1626, 1651, 1678, 2789, 540, 1789, 1540, 1847, 1482, 952, 2377, 1461, 1868, 2687, 642,
    939, 2390, 2308, 1021, 2437, 892, 2388, 941, 733, 2596, 2337, 992, 268, 3061, 641, 2688,
    1584, 1745, 2298, 1031, 2037, 1292, 3220, 109, 375, 2954, 2549, 780, 2090, 1239, 1645, 1684,
    1063, 2266, 319, 3010, 2773, 556, 757, 2572, 2099, 1230, 561, 2768, 2466, 863, 2594, 735,
    2804, 525, 1092, 2237, 403, 2926, 1026, 2303, 1143, 2186, 2150, 1179, 2775, 554, 886, 2443,
    1722, 1607, 1212, 2117, 1874, 1455, 1029, 2300, 2110, 1219, 2935, 394, 885, 2444, 2154, 1175,
];

/// `a mod Q`, for `a < 2 * Q`.
fn reduce_once(a: u32) -> u32 {
    let t = a.wrapping_sub(Q);
    t.wrapping_add(Q & 0u32.wrapping_sub(t >> 31))
}

/// `a mod Q`, for any `a`. The estimated quotient is at most one too small.
fn reduce(a: u32) -> u32 {
    let quotient = ((a as u64 * 20642678) >> 36) as u32;
    reduce_once(a - quotient * Q)
}

/// Sets `a` to `a + b`.
fn add(a: &mut Poly, b: &Poly) {
    for i in 0..256 {
        a[i] = reduce_once(a[i] + b[i]);
    }
}

/// Sets `a` to `a - b`.
fn sub(a: &mut Poly, b: &Poly) {
    for i in 0..256 {
        a[i] = reduce_once(a[i] + Q - b[i]);
    }
}

fn ntt(f: &mut Poly) {
    let mut k = 1;
    let mut len = 128;
    while len >= 2 {
        let mut start = 0;
        while start < 256 {
            let zeta = ZETAS[k];
            k += 1;
            for j in start..start + len {
                let t = reduce(zeta * f[j + len]);
                let u = f[j];
                f[j + len] = reduce_once(u + Q - t);
                f[j] = reduce_once(u + t);
            }
            start += 2 * len;
        }
        len /= 2;
    }
}

fn inverse_ntt(f: &mut Poly) {
    let mut k = 127;
    let mut len = 2;
    while len <= 128 {
        let mut start = 0;
        while start < 256 {
            let zeta = ZETAS[k];
            k -= 1;
            for j in start..start + len {
                let t = f[j];
                let u = f[j + len];
                f[j] = reduce_once(t + u);
                f[j + len] = reduce(zeta * (u + Q - t));
            }
            start += 2 * len;
        }
        len *= 2;
    }
    for c in f.iter_mut() {
        *c = reduce(*c * 3303);
    }
}

/// Sets `r` to the inner product of two vectors in the NTT domain.
fn dot(a: &PolyVec, b: &PolyVec, r: &mut Poly) {
    for i in 0..128 {
        let gamma = GAMMAS[i];
        let mut even = 0u32;
        let mut odd = 0u32;
        for j in 0..K {
            let (a0, a1) = (a[j][2 * i], a[j][2 * i + 1]);
            let (b0, b1) = (b[j][2 * i], b[j][2 * i + 1]);
            even += a0 * b0 + reduce(a1 * b1) * gamma;
            odd += a0 * b1 + a1 * b0;
        }
        r[2 * i] = reduce(even);
        r[2 * i + 1] = reduce(odd);
    }
}

/// Packs the low `d` bits of each coefficient into `out`, of `32 * d` bytes.
fn encode(f: &Poly, d: usize, out: &mut [u8]) {
    let mut acc = 0u32;
    let mut bits = 0;
    let mut n = 0;
    for &c in f {
        acc |= c << bits;
        bits += d;
        while bits >= 8 {
            out[n] = acc as u8;
            n += 1;
            acc >>= 8;
            bits -= 8;
        }
    }
}

fn decode(data: &[u8], d: usize, f: &mut Poly) {
    let mut acc = 0u32;
    let mut bits = 0;
    let mut n = 0;
    for c in f.iter_mut() {
        while bits < d {
            acc |= (data[n] as u32) << bits;
            n += 1;
            bits += 8;
        }
        *c = acc & ((1u32 << d) - 1);
        acc >>= d;
        bits -= d;
    }
}

/// Sets each `x` to `round(2^d * x / Q) mod 2^d`. The multiplication gives the exact
/// quotient for the numerators that occur, which are below `2^23`.
fn compress(f: &mut Poly, d: usize) {
    for x in f.iter_mut() {
        let numerator = ((*x << d) + Q / 2) as u64;
        *x = ((numerator * 20642679) >> 36) as u32 & ((1u32 << d) - 1);
    }
}

fn decompress(f: &mut Poly, d: usize) {
    for x in f.iter_mut() {
        *x = (*x * Q + (1u32 << (d - 1))) >> d;
    }
}

/// Uniform coefficients, by rejection from the bytes that `next_block` gives.
fn sample_uniform(mut next_block: impl FnMut(&mut [u8; 168])) -> Poly {
    let mut f = ZERO;
    let mut n = 0;
    let mut block = [0u8; 168];
    while n < 256 {
        next_block(&mut block);
        let mut i = 0;
        while i < 168 {
            let (b0, b1, b2) = (block[i] as u32, block[i + 1] as u32, block[i + 2] as u32);
            for c in [b0 | (b1 & 15) << 8, b1 >> 4 | b2 << 4] {
                if c < Q && n < 256 {
                    f[n] = c;
                    n += 1;
                }
            }
            i += 3;
        }
    }
    f
}

fn sample_ntt(rho: &[u8; 32], first: usize, second: usize) -> Poly {
    let mut xof = Sponge::shake128();
    xof.absorb(rho);
    xof.absorb(&[first as u8, second as u8]);
    sample_uniform(|block| xof.squeeze(block))
}

/// Row `i` of the matrix `A`, or of its transpose.
fn matrix_row(rho: &[u8; 32], i: usize, transpose: bool) -> PolyVec {
    let mut row = [ZERO; K];
    for j in 0..K {
        row[j] = if transpose { sample_ntt(rho, i, j) } else { sample_ntt(rho, j, i) };
    }
    row
}

/// The centered binomial distribution with eta = 2, from `PRF(seed, nonce)`.
fn sample_noise(seed: &[u8; 32], nonce: usize, f: &mut Poly) {
    let mut prf = Sponge::shake256();
    prf.absorb(seed);
    prf.absorb(&[nonce as u8]);
    let mut bytes = [0u8; 128];
    prf.squeeze(&mut bytes);
    for i in 0..256 {
        let b = (bytes[i / 2] >> (4 * (i % 2))) as u32;
        f[i] = reduce_once((b & 1) + (b >> 1 & 1) + Q - (b >> 2 & 1) - (b >> 3 & 1));
    }
    wipe(&mut bytes);
}

fn sample_noise_ntt(seed: &[u8; 32], first_nonce: usize, v: &mut PolyVec) {
    for i in 0..K {
        sample_noise(seed, first_nonce + i, &mut v[i]);
        ntt(&mut v[i]);
    }
}

fn encode_vec(v: &PolyVec, out: &mut [u8]) {
    for i in 0..K {
        encode(&v[i], 12, &mut out[POLY_LEN * i..POLY_LEN * (i + 1)]);
    }
}

fn decode_vec(data: &[u8], v: &mut PolyVec) {
    for i in 0..K {
        decode(&data[POLY_LEN * i..POLY_LEN * (i + 1)], 12, &mut v[i]);
    }
}

fn wipe_vec(v: &mut PolyVec) {
    for f in v.iter_mut() {
        wipe(f);
    }
}

fn array32(data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(data);
    out
}

/// Sets `x || y` to `G(a || b)`.
fn hash_g(a: &[u8], b: &[u8], x: &mut [u8; 32], y: &mut [u8; 32]) {
    let mut g = Sponge::sha3_512();
    g.absorb(a);
    g.absorb(b);
    g.squeeze(x);
    g.squeeze(y);
}

/// K-PKE.Encrypt, for a key whose coefficients are reduced.
fn encrypt(ek: &[u8; EK_LEN], m: &[u8; 32], r: &[u8; 32], ct: &mut [u8; CT_LEN]) {
    let mut t = [ZERO; K];
    decode_vec(&ek[..T_LEN], &mut t);
    let rho = ek_rho(ek);
    let mut y = [ZERO; K];
    sample_noise_ntt(r, 0, &mut y);
    let mut f = ZERO;
    let mut noise = ZERO;
    for i in 0..K {
        dot(&matrix_row(&rho, i, true), &y, &mut f);
        inverse_ntt(&mut f);
        sample_noise(r, K + i, &mut noise);
        add(&mut f, &noise);
        compress(&mut f, DU);
        encode(&f, DU, &mut ct[32 * DU * i..32 * DU * (i + 1)]);
    }
    dot(&t, &y, &mut f);
    inverse_ntt(&mut f);
    sample_noise(r, 2 * K, &mut noise);
    add(&mut f, &noise);
    let mut message = ZERO;
    decode(m, 1, &mut message);
    decompress(&mut message, 1);
    add(&mut f, &message);
    compress(&mut f, DV);
    encode(&f, DV, &mut ct[U_LEN..]);
    wipe_vec(&mut y);
    wipe(&mut f);
    wipe(&mut noise);
    wipe(&mut message);
}

/// K-PKE.Decrypt.
fn decrypt(dk: &[u8; DK_LEN], ct: &[u8; CT_LEN], m: &mut [u8; 32]) {
    let mut u = [ZERO; K];
    for i in 0..K {
        decode(&ct[32 * DU * i..32 * DU * (i + 1)], DU, &mut u[i]);
        decompress(&mut u[i], DU);
        ntt(&mut u[i]);
    }
    let mut s = [ZERO; K];
    decode_vec(&dk[..T_LEN], &mut s);
    let mut noise = ZERO;
    dot(&s, &u, &mut noise);
    inverse_ntt(&mut noise);
    let mut f = ZERO;
    decode(&ct[U_LEN..], DV, &mut f);
    decompress(&mut f, DV);
    sub(&mut f, &noise);
    compress(&mut f, 1);
    encode(&f, 1, m);
    wipe_vec(&mut s);
    wipe(&mut noise);
    wipe(&mut f);
}

/// ML-KEM.KeyGen_internal: the encapsulation key and the decapsulation key.
pub fn keygen_from_seed(d: &[u8; 32], z: &[u8; 32]) -> ([u8; EK_LEN], [u8; DK_LEN]) {
    let mut rho = [0u8; 32];
    let mut sigma = [0u8; 32];
    hash_g(d, &[K as u8], &mut rho, &mut sigma);
    let keys = keygen_with_rho(&sigma, &rho, z);
    wipe(&mut sigma);
    keys
}

pub fn keygen() -> ([u8; EK_LEN], [u8; DK_LEN]) {
    let mut d: [u8; 32] = rng::bytes();
    let mut z: [u8; 32] = rng::bytes();
    let keys = keygen_from_seed(&d, &z);
    wipe(&mut d);
    wipe(&mut z);
    keys
}

/// ML-KEM.KeyGen_internal with the matrix seed `rho` and the noise seed `sigma`
/// given, instead of derived from `d`.
pub fn keygen_with_rho(sigma: &[u8; 32], rho: &[u8; 32], z: &[u8; 32]) -> ([u8; EK_LEN], [u8; DK_LEN]) {
    let mut s = [ZERO; K];
    sample_noise_ntt(sigma, 0, &mut s);
    let mut e = [ZERO; K];
    sample_noise_ntt(sigma, K, &mut e);
    let mut t = [ZERO; K];
    for i in 0..K {
        dot(&matrix_row(rho, i, false), &s, &mut t[i]);
        add(&mut t[i], &e[i]);
    }
    let ek = ek_encode(&t, rho);
    let mut dk = [0u8; DK_LEN];
    encode_vec(&s, &mut dk[..T_LEN]);
    dk[T_LEN..T_LEN + EK_LEN].copy_from_slice(&ek);
    dk[DK_LEN - 64..DK_LEN - 32].copy_from_slice(&keccak::sha3_256(&ek));
    dk[DK_LEN - 32..].copy_from_slice(z);
    wipe_vec(&mut s);
    wipe_vec(&mut e);
    (ek, dk)
}

/// FIPS 203's modulus check: whether each coefficient of `ek` is below `Q`.
pub fn ek_is_valid(ek: &[u8; EK_LEN]) -> bool {
    let mut t = [ZERO; K];
    decode_vec(&ek[..T_LEN], &mut t);
    for f in &t {
        for &c in f {
            if c >= Q {
                return false;
            }
        }
    }
    true
}

/// ML-KEM.Encaps_internal: the ciphertext and the shared secret. Panics if `ek`
/// fails the modulus check.
pub fn encaps_from_seed(ek: &[u8; EK_LEN], m: &[u8; 32]) -> ([u8; CT_LEN], [u8; 32]) {
    assert!(ek_is_valid(ek));
    let mut key = [0u8; 32];
    let mut r = [0u8; 32];
    hash_g(m, &keccak::sha3_256(ek), &mut key, &mut r);
    let mut ct = [0u8; CT_LEN];
    encrypt(ek, m, &r, &mut ct);
    wipe(&mut r);
    (ct, key)
}

/// `None` if `ek` fails the modulus check.
pub fn encaps(ek: &[u8; EK_LEN]) -> Option<([u8; CT_LEN], [u8; 32])> {
    if !ek_is_valid(ek) {
        return None;
    }
    let mut m: [u8; 32] = rng::bytes();
    let result = encaps_from_seed(ek, &m);
    wipe(&mut m);
    Some(result)
}

/// ML-KEM.Decaps_internal. A ciphertext that does not re-encrypt to itself gives
/// a pseudorandom secret, in the same time.
pub fn decaps(dk: &[u8; DK_LEN], ct: &[u8; CT_LEN]) -> [u8; 32] {
    let mut ek = [0u8; EK_LEN];
    ek.copy_from_slice(&dk[T_LEN..T_LEN + EK_LEN]);
    let mut m = [0u8; 32];
    decrypt(dk, ct, &mut m);
    let mut key = [0u8; 32];
    let mut r = [0u8; 32];
    hash_g(&m, &dk[DK_LEN - 64..DK_LEN - 32], &mut key, &mut r);
    let mut out = [0u8; 32];
    let mut j = Sponge::shake256();
    j.absorb(&dk[DK_LEN - 32..]);
    j.absorb(ct);
    j.squeeze(&mut out);

    let mut expected = [0u8; CT_LEN];
    encrypt(&ek, &m, &r, &mut expected);
    let mut diff = 0u8;
    for i in 0..CT_LEN {
        diff |= ct[i] ^ expected[i];
    }
    // All ones if `diff` is 0, and else 0.
    let same = black_box(((diff as u32).wrapping_sub(1) >> 8) as u8);
    for i in 0..32 {
        out[i] ^= same & (out[i] ^ key[i]);
    }
    // Whether `ct` was rejected is secret, and `expected` would tell.
    wipe(&mut expected);
    for secret in [&mut m, &mut key, &mut r] {
        wipe(secret);
    }
    out
}

fn ek_rho(ek: &[u8; EK_LEN]) -> [u8; 32] {
    array32(&ek[T_LEN..])
}

fn ek_encode(t: &PolyVec, rho: &[u8; 32]) -> [u8; EK_LEN] {
    let mut ek = [0u8; EK_LEN];
    encode_vec(t, &mut ek[..T_LEN]);
    ek[T_LEN..].copy_from_slice(rho);
    ek
}

/// A key with a uniform vector derived from `seed`, for which nobody knows a
/// decapsulation key.
pub fn ek_hash_to_key(seed: &[u8], rho: &[u8; 32]) -> [u8; EK_LEN] {
    let mut xof = Sponge::shake128();
    xof.absorb(b"opaque-lattice/ML-KEM-768/hash-to-key/v1");
    xof.absorb(seed);
    let mut t = [ZERO; K];
    for i in 0..K {
        t[i] = sample_uniform(|block| xof.squeeze(block));
    }
    ek_encode(&t, rho)
}

/// A key with a uniform vector from the system's randomness.
pub fn ek_random(rho: &[u8; 32]) -> [u8; EK_LEN] {
    let mut t = [ZERO; K];
    for i in 0..K {
        t[i] = sample_uniform(|block| rng::fill(block));
    }
    ek_encode(&t, rho)
}

fn ek_combine(a: &[u8; EK_LEN], b: &[u8; EK_LEN], op: fn(&mut Poly, &Poly)) -> [u8; EK_LEN] {
    assert!(ek_is_valid(a) && ek_is_valid(b));
    let rho = ek_rho(a);
    assert!(rho == ek_rho(b));
    let mut t = [ZERO; K];
    let mut u = [ZERO; K];
    decode_vec(&a[..T_LEN], &mut t);
    decode_vec(&b[..T_LEN], &mut u);
    for i in 0..K {
        op(&mut t[i], &u[i]);
    }
    ek_encode(&t, &rho)
}

/// The sum of two keys with the same `rho`. Panics if `rho` differs, or if
/// either key fails `ek_is_valid`.
pub fn ek_add(a: &[u8; EK_LEN], b: &[u8; EK_LEN]) -> [u8; EK_LEN] {
    ek_combine(a, b, add)
}

/// The difference of two keys, with the conditions of `ek_add`.
pub fn ek_sub(a: &[u8; EK_LEN], b: &[u8; EK_LEN]) -> [u8; EK_LEN] {
    ek_combine(a, b, sub)
}
