//! ML-DSA-65 (FIPS 204): key generation, signing and verification.
//!
//! Polynomials are `[i32; 256]`. Products use Montgomery reduction with
//! R = 2^32, so a table entry `ZETAS[k]` is `1753^brv(k) * R mod Q`, centred.

use crate::keccak::{Sponge, shake256};
use crate::rng;
use crate::zeroize::wipe;

pub const PK_LEN: usize = 1952;
pub const SK_LEN: usize = 4032;
pub const SIG_LEN: usize = 3309;

const N: usize = 256;
const K: usize = 6;
const L: usize = 5;
const Q: i32 = 8380417;
const Q_INV: i32 = 58728449;
const ETA: i32 = 4;
const TAU: usize = 49;
const BETA: i32 = 196;
const GAMMA1: i32 = 524288;
const GAMMA2: i32 = 261888;
const OMEGA: usize = 55;
const C_TILDE_LEN: usize = 48;

/// How many bytes of the commitment hash choose the challenge polynomial.
const BALL_SEED_LEN: usize = C_TILDE_LEN;

const T1_LEN: usize = 320;
const T0_LEN: usize = 416;
const ETA_LEN: usize = 128;
const Z_LEN: usize = 640;
const W1_LEN: usize = 128;
const HINT_START: usize = 3248;

type Poly = [i32; N];
type VecK = [Poly; K];
type VecL = [Poly; L];

const ZERO: Poly = [0; N];

const ZETAS: [i32; N] = [
    0, 25847, -2608894, -518909, 237124, -777960, -876248, 466468,
    1826347, 2353451, -359251, -2091905, 3119733, -2884855, 3111497, 2680103,
    2725464, 1024112, -1079900, 3585928, -549488, -1119584, 2619752, -2108549,
    -2118186, -3859737, -1399561, -3277672, 1757237, -19422, 4010497, 280005,
    2706023, 95776, 3077325, 3530437, -1661693, -3592148, -2537516, 3915439,
    -3861115, -3043716, 3574422, -2867647, 3539968, -300467, 2348700, -539299,
    -1699267, -1643818, 3505694, -3821735, 3507263, -2140649, -1600420, 3699596,
    811944, 531354, 954230, 3881043, 3900724, -2556880, 2071892, -2797779,
    -3930395, -1528703, -3677745, -3041255, -1452451, 3475950, 2176455, -1585221,
    -1257611, 1939314, -4083598, -1000202, -3190144, -3157330, -3632928, 126922,
    3412210, -983419, 2147896, 2715295, -2967645, -3693493, -411027, -2477047,
    -671102, -1228525, -22981, -1308169, -381987, 1349076, 1852771, -1430430,
    -3343383, 264944, 508951, 3097992, 44288, -1100098, 904516, 3958618,
    -3724342, -8578, 1653064, -3249728, 2389356, -210977, 759969, -1316856,
    189548, -3553272, 3159746, -1851402, -2409325, -177440, 1315589, 1341330,
    1285669, -1584928, -812732, -1439742, -3019102, -3881060, -3628969, 3839961,
    2091667, 3407706, 2316500, 3817976, -3342478, 2244091, -2446433, -3562462,
    266997, 2434439, -1235728, 3513181, -3520352, -3759364, -1197226, -3193378,
    900702, 1859098, 909542, 819034, 495491, -1613174, -43260, -522500,
    -655327, -3122442, 2031748, 3207046, -3556995, -525098, -768622, -3595838,
    342297, 286988, -2437823, 4108315, 3437287, -3342277, 1735879, 203044,
    2842341, 2691481, -2590150, 1265009, 4055324, 1247620, 2486353, 1595974,
    -3767016, 1250494, 2635921, -3548272, -2994039, 1869119, 1903435, -1050970,
    -1333058, 1237275, -3318210, -1430225, -451100, 1312455, 3306115, -1962642,
    -1279661, 1917081, -2546312, -1374803, 1500165, 777191, 2235880, 3406031,
    -542412, -2831860, -1671176, -1846953, -2584293, -3724270, 594136, -3776993,
    -2013608, 2432395, 2454455, -164721, 1957272, 3369112, 185531, -1207385,
    -3183426, 162844, 1616392, 3014001, 810149, 1652634, -3694233, -1799107,
    -3038916, 3523897, 3866901, 269760, 2213111, -975884, 1717735, 472078,
    -426683, 1723600, -1803090, 1910376, -1667432, -1104333, -260646, -3833893,
    -2939036, -2235985, -420899, -2286327, 183443, -976891, 1612842, -3545687,
    -554416, 3919660, -48306, -1362209, 3937738, 1400424, -846154, 1976782,
];

// ---------------------------------------------------------------------------
// Arithmetic modulo Q

/// `a / 2^32 mod Q`, in `(-Q, Q)`, for `|a| < 2^31 * Q`.
fn montgomery(a: i64) -> i32 {
    let t = (a as i32).wrapping_mul(Q_INV);
    ((a - t as i64 * Q as i64) >> 32) as i32
}

fn mul(a: i32, b: i32) -> i32 {
    montgomery(a as i64 * b as i64)
}

/// A representative of `a` in `[-6283008, 6283008]`.
fn reduce(a: i32) -> i32 {
    let t = (a + (1 << 22)) >> 23;
    a - t * Q
}

/// The representative in `[0, Q)` of an `a` in `(-Q, Q)`.
fn positive(a: i32) -> i32 {
    a + ((a >> 31) & Q)
}

/// For coefficients below Q in absolute value, the result is below 9Q.
fn ntt(p: &mut Poly) {
    let mut k = 0;
    let mut len = 128;
    while len > 0 {
        let mut start = 0;
        while start < N {
            k += 1;
            let zeta = ZETAS[k];
            for j in start..start + len {
                let t = mul(zeta, p[j + len]);
                p[j + len] = p[j] - t;
                p[j] += t;
            }
            start += 2 * len;
        }
        len >>= 1;
    }
}

/// Inverse NTT, times 2^32. Coefficients must be below Q in absolute value,
/// and so are the results.
fn inverse_ntt(p: &mut Poly) {
    const R_SQUARED_OVER_256: i32 = 41978;
    let mut k = 256;
    let mut len = 1;
    while len < N {
        let mut start = 0;
        while start < N {
            k -= 1;
            let zeta = -ZETAS[k];
            for j in start..start + len {
                let t = p[j];
                p[j] = t + p[j + len];
                p[j + len] = mul(zeta, t - p[j + len]);
            }
            start += 2 * len;
        }
        len <<= 1;
    }
    for c in p.iter_mut() {
        *c = mul(*c, R_SQUARED_OVER_256);
    }
}

/// Sets `out` to `c * p`, for `c` and `p` in the NTT domain; the product is not.
fn product(c: &Poly, p: &Poly, out: &mut Poly) {
    for i in 0..N {
        out[i] = mul(c[i], p[i]);
    }
    inverse_ntt(out);
}

fn wipe_all(polys: &mut [Poly]) {
    for p in polys.iter_mut() {
        wipe(p);
    }
}

/// Row `r` of `A * v` in the NTT domain, with reduced coefficients.
fn row_product(row: &VecL, v: &VecL) -> Poly {
    let mut out = ZERO;
    for i in 0..N {
        let mut sum = 0i64;
        for s in 0..L {
            sum += row[s][i] as i64 * v[s][i] as i64;
        }
        out[i] = montgomery(sum);
    }
    out
}

/// Whether every coefficient is below `bound` in absolute value. It reads all
/// of them, so its time does not depend on which one is too large.
fn within(p: &Poly, bound: i32) -> bool {
    let mut over = 0;
    for &c in p {
        let sign = c >> 31;
        over |= (bound - 1 - ((c ^ sign) - sign)) >> 31;
    }
    over == 0
}

/// `(a1, a0)` with `a = a1 * 2^13 + a0` and `a0` in `(-2^12, 2^12]`.
fn power2round(a: i32) -> (i32, i32) {
    let a1 = (a + 4095) >> 13;
    (a1, a - (a1 << 13))
}

/// `(a1, a0)` with `a = a1 * 2 * GAMMA2 + a0 mod Q`, for `a` in `[0, Q)`.
fn decompose(a: i32) -> (i32, i32) {
    let a1 = ((((a + 127) >> 7) * 1025 + (1 << 21)) >> 22) & 15;
    let a0 = a - a1 * 2 * GAMMA2;
    (a1, a0 - ((((Q - 1) / 2 - a0) >> 31) & Q))
}

/// 1 if adding the low part `a0` carries into the high part `a1`, else 0.
fn make_hint(a0: i32, a1: i32) -> i32 {
    let outside = ((GAMMA2 - a0) | (a0 + GAMMA2)) >> 31;
    let edge = (a0 + GAMMA2 == 0) & (a1 != 0);
    (outside & 1) | edge as i32
}

fn use_hint(a: i32, hint: i32) -> i32 {
    let (a1, a0) = decompose(a);
    if hint == 0 {
        a1
    } else if a0 > 0 {
        (a1 + 1) & 15
    } else {
        (a1 - 1) & 15
    }
}

// ---------------------------------------------------------------------------
// Encodings

/// Writes each value's low `bits` bits, least significant first.
fn pack(p: &Poly, bits: u32, out: &mut [u8]) {
    let mut acc = 0u64;
    let mut held = 0;
    let mut at = 0;
    for &c in p {
        acc |= (c as u32 as u64) << held;
        held += bits;
        while held >= 8 {
            out[at] = acc as u8;
            at += 1;
            acc >>= 8;
            held -= 8;
        }
    }
}

fn unpack(data: &[u8], bits: u32) -> Poly {
    let mask = (1u64 << bits) - 1;
    let mut out = ZERO;
    let mut acc = 0u64;
    let mut held = 0;
    let mut at = 0;
    for c in out.iter_mut() {
        while held < bits {
            acc |= (data[at] as u64) << held;
            at += 1;
            held += 8;
        }
        *c = (acc & mask) as i32;
        acc >>= bits;
        held -= bits;
    }
    out
}

/// `pack` of `top - c`, for the signed ranges.
fn pack_below(p: &Poly, top: i32, bits: u32, out: &mut [u8]) {
    let mut shifted = ZERO;
    for i in 0..N {
        shifted[i] = top - p[i];
    }
    pack(&shifted, bits, out);
    wipe(&mut shifted);
}

fn unpack_below(data: &[u8], top: i32, bits: u32) -> Poly {
    let mut p = unpack(data, bits);
    for c in p.iter_mut() {
        *c = top - *c;
    }
    p
}

fn pack_hint(h: &VecK, out: &mut [u8]) {
    let mut at = 0;
    for r in 0..K {
        for i in 0..N {
            if h[r][i] != 0 {
                out[at] = i as u8;
                at += 1;
            }
        }
        out[OMEGA + r] = at as u8;
    }
}

/// `None` unless this is the one valid encoding of a hint: indices strictly
/// increase in each polynomial, and unused places are 0.
fn unpack_hint(data: &[u8]) -> Option<VecK> {
    let mut h = [ZERO; K];
    let mut at = 0;
    for r in 0..K {
        let end = data[OMEGA + r] as usize;
        if end < at || end > OMEGA {
            return None;
        }
        let first = at;
        while at < end {
            if at > first && data[at - 1] >= data[at] {
                return None;
            }
            h[r][data[at] as usize] = 1;
            at += 1;
        }
    }
    while at < OMEGA {
        if data[at] != 0 {
            return None;
        }
        at += 1;
    }
    Some(h)
}

// ---------------------------------------------------------------------------
// Sampling

fn expand_a(rho: &[u8]) -> [VecL; K] {
    let mut a = [[ZERO; L]; K];
    for r in 0..K {
        for s in 0..L {
            let mut xof = Sponge::shake128();
            xof.absorb(rho);
            xof.absorb(&[s as u8, r as u8]);
            let mut block = [0u8; 168];
            let mut at = 168;
            let mut n = 0;
            while n < N {
                if at == 168 {
                    xof.squeeze(&mut block);
                    at = 0;
                }
                let v = block[at] as i32 | (block[at + 1] as i32) << 8 | ((block[at + 2] & 127) as i32) << 16;
                at += 3;
                if v < Q {
                    a[r][s][n] = v;
                    n += 1;
                }
            }
        }
    }
    a
}

fn sample_eta(seed: &[u8], nonce: usize) -> Poly {
    let mut xof = Sponge::shake256();
    xof.absorb(seed);
    xof.absorb(&[nonce as u8, 0]);
    let mut p = ZERO;
    let mut n = 0;
    while n < N {
        let mut b = [0u8; 1];
        xof.squeeze(&mut b);
        for v in [b[0] & 15, b[0] >> 4] {
            if v < 9 && n < N {
                p[n] = ETA - v as i32;
                n += 1;
            }
        }
        wipe(&mut b);
    }
    p
}

fn sample_mask(seed: &[u8; 64], nonce: usize) -> Poly {
    let mut xof = Sponge::shake256();
    xof.absorb(seed);
    xof.absorb(&[nonce as u8, (nonce >> 8) as u8]);
    let mut buf = [0u8; Z_LEN];
    xof.squeeze(&mut buf);
    let y = unpack_below(&buf, GAMMA1, 20);
    wipe(&mut buf);
    y
}

fn sample_in_ball(c_tilde: &[u8]) -> Poly {
    let mut xof = Sponge::shake256();
    xof.absorb(c_tilde);
    let mut sign_bytes = [0u8; 8];
    xof.squeeze(&mut sign_bytes);
    let mut signs = u64::from_le_bytes(sign_bytes);
    let mut c = ZERO;
    for i in N - TAU..N {
        let mut b = [0u8; 1];
        loop {
            xof.squeeze(&mut b);
            if b[0] as usize <= i {
                break;
            }
        }
        let j = b[0] as usize;
        c[i] = c[j];
        c[j] = 1 - 2 * (signs & 1) as i32;
        signs >>= 1;
    }
    c
}

/// SHAKE256 of the concatenation of `parts`.
fn hash<const LEN: usize>(parts: &[&[u8]]) -> [u8; LEN] {
    let mut xof = Sponge::shake256();
    for part in parts {
        xof.absorb(part);
    }
    let mut out = [0u8; LEN];
    xof.squeeze(&mut out);
    out
}

/// The commitment hash of `mu` and the high bits `w1`.
fn challenge(mu: &[u8; 64], w1: &VecK) -> [u8; C_TILDE_LEN] {
    let mut packed = [0u8; K * W1_LEN];
    for r in 0..K {
        pack(&w1[r], 4, &mut packed[r * W1_LEN..(r + 1) * W1_LEN]);
    }
    hash(&[mu, &packed])
}

/// The encoding of a message and context that pure ML-DSA signs.
fn with_context(msg: &[u8], ctx: &[u8]) -> Vec<u8> {
    let mut m_prime = Vec::new();
    m_prime.push(0);
    m_prime.push(ctx.len() as u8);
    m_prime.extend_from_slice(ctx);
    m_prime.extend_from_slice(msg);
    m_prime
}

// ---------------------------------------------------------------------------
// The scheme

/// ML-DSA.KeyGen_internal: the public and the secret key.
pub fn keygen_from_seed(xi: &[u8; 32]) -> ([u8; PK_LEN], [u8; SK_LEN]) {
    expand_keys(hash(&[xi, &[K as u8, L as u8]]))
}

/// The keys for the hashed seed `rho | rho' | K`.
fn expand_keys(mut seeds: [u8; 128]) -> ([u8; PK_LEN], [u8; SK_LEN]) {
    let rho = &seeds[..32];
    let rho_prime = &seeds[32..96];

    let a = expand_a(rho);
    let mut s1 = [ZERO; L];
    for s in 0..L {
        s1[s] = sample_eta(rho_prime, s);
    }

    let mut pk = [0u8; PK_LEN];
    let mut sk = [0u8; SK_LEN];
    pk[..32].copy_from_slice(rho);
    sk[..32].copy_from_slice(rho);
    sk[32..64].copy_from_slice(&seeds[96..]);

    let mut at = 128;
    for s in 0..L {
        pack_below(&s1[s], ETA, 4, &mut sk[at..at + ETA_LEN]);
        at += ETA_LEN;
        ntt(&mut s1[s]);
    }
    for r in 0..K {
        let mut s2 = sample_eta(rho_prime, L + r);
        pack_below(&s2, ETA, 4, &mut sk[at + r * ETA_LEN..at + (r + 1) * ETA_LEN]);

        let mut t1 = row_product(&a[r], &s1);
        inverse_ntt(&mut t1);
        let mut t0 = ZERO;
        for i in 0..N {
            (t1[i], t0[i]) = power2round(positive(reduce(t1[i] + s2[i])));
        }
        pack(&t1, 10, &mut pk[32 + r * T1_LEN..32 + (r + 1) * T1_LEN]);
        let t0_at = at + K * ETA_LEN + r * T0_LEN;
        pack_below(&t0, 4096, 13, &mut sk[t0_at..t0_at + T0_LEN]);
        wipe(&mut s2);
        wipe(&mut t0);
    }
    wipe_all(&mut s1);
    wipe(&mut seeds);
    shake256(&pk, &mut sk[64..128]);
    (pk, sk)
}

pub fn keygen() -> ([u8; PK_LEN], [u8; SK_LEN]) {
    let mut xi = rng::bytes();
    let keys = keygen_from_seed(&xi);
    wipe(&mut xi);
    keys
}

/// ML-DSA.Sign_internal. `m_prime` is hashed as it is, with no context.
pub fn sign_internal(sk: &[u8; SK_LEN], m_prime: &[u8], rnd: &[u8; 32]) -> [u8; SIG_LEN] {
    sign_with(sk, m_prime, rnd, BALL_SEED_LEN)
}

fn sign_with(sk: &[u8; SK_LEN], m_prime: &[u8], rnd: &[u8; 32], ball_seed_len: usize) -> [u8; SIG_LEN] {
    let mut s1 = [ZERO; L];
    let mut s2 = [ZERO; K];
    let mut t0 = [ZERO; K];
    let mut at = 128;
    for s in 0..L {
        s1[s] = unpack_below(&sk[at..at + ETA_LEN], ETA, 4);
        ntt(&mut s1[s]);
        at += ETA_LEN;
    }
    for r in 0..K {
        s2[r] = unpack_below(&sk[at..at + ETA_LEN], ETA, 4);
        ntt(&mut s2[r]);
        at += ETA_LEN;
    }
    for r in 0..K {
        t0[r] = unpack_below(&sk[at..at + T0_LEN], 4096, 13);
        ntt(&mut t0[r]);
        at += T0_LEN;
    }
    let a = expand_a(&sk[..32]);
    let mu: [u8; 64] = hash(&[&sk[64..128], m_prime]);
    let mut mask_seed: [u8; 64] = hash(&[&sk[32..64], rnd, &mu]);

    let mut y = [ZERO; L];
    let mut y_hat = [ZERO; L];
    let mut w1 = [ZERO; K];
    let mut w0 = [ZERO; K];
    let mut secret_product = ZERO;
    let mut nonce = 0;
    loop {
        for s in 0..L {
            y[s] = sample_mask(&mask_seed, nonce + s);
            y_hat[s] = y[s];
            ntt(&mut y_hat[s]);
        }
        nonce += L;

        for r in 0..K {
            let mut w = row_product(&a[r], &y_hat);
            inverse_ntt(&mut w);
            for i in 0..N {
                (w1[r][i], w0[r][i]) = decompose(positive(w[i]));
            }
        }
        let c_tilde = challenge(&mu, &w1);
        let mut c = sample_in_ball(&c_tilde[..ball_seed_len]);
        ntt(&mut c);

        // Only whether an attempt is rejected may show, so each check runs in
        // full before the branch.
        let mut z = [ZERO; L];
        let mut ok = true;
        for s in 0..L {
            product(&c, &s1[s], &mut secret_product);
            for i in 0..N {
                z[s][i] = reduce(y[s][i] + secret_product[i]);
            }
            ok &= within(&z[s], GAMMA1 - BETA);
        }
        if !ok {
            continue;
        }
        for r in 0..K {
            product(&c, &s2[r], &mut secret_product);
            for i in 0..N {
                w0[r][i] = reduce(w0[r][i] - secret_product[i]);
            }
            ok &= within(&w0[r], GAMMA2 - BETA);
        }
        if !ok {
            continue;
        }
        let mut h = [ZERO; K];
        let mut ones = 0;
        for r in 0..K {
            product(&c, &t0[r], &mut secret_product);
            for i in 0..N {
                secret_product[i] = reduce(secret_product[i]);
                h[r][i] = make_hint(w0[r][i] + secret_product[i], w1[r][i]);
                ones += h[r][i];
            }
            ok &= within(&secret_product, GAMMA2);
        }
        if !ok || ones > OMEGA as i32 {
            continue;
        }

        let mut sig = [0u8; SIG_LEN];
        sig[..C_TILDE_LEN].copy_from_slice(&c_tilde);
        for s in 0..L {
            let z_at = C_TILDE_LEN + s * Z_LEN;
            pack_below(&z[s], GAMMA1, 20, &mut sig[z_at..z_at + Z_LEN]);
        }
        pack_hint(&h, &mut sig[HINT_START..]);

        wipe_all(&mut s1);
        wipe_all(&mut s2);
        wipe_all(&mut t0);
        wipe_all(&mut y);
        wipe_all(&mut y_hat);
        wipe_all(&mut w0);
        wipe(&mut secret_product);
        wipe(&mut mask_seed);
        return sig;
    }
}

/// Hedged signing. Panics if `ctx` is longer than 255 bytes.
pub fn sign(sk: &[u8; SK_LEN], msg: &[u8], ctx: &[u8]) -> [u8; SIG_LEN] {
    assert!(ctx.len() <= 255);
    sign_internal(sk, &with_context(msg, ctx), &rng::bytes())
}

/// Deterministic signing. Panics if `ctx` is longer than 255 bytes.
pub fn sign_deterministic(sk: &[u8; SK_LEN], msg: &[u8], ctx: &[u8]) -> [u8; SIG_LEN] {
    assert!(ctx.len() <= 255);
    sign_internal(sk, &with_context(msg, ctx), &[0u8; 32])
}

/// ML-DSA.Verify_internal. `m_prime` is hashed as it is, with no context.
pub fn verify_internal(pk: &[u8; PK_LEN], m_prime: &[u8], sig: &[u8; SIG_LEN]) -> bool {
    verify_with(pk, m_prime, sig, BALL_SEED_LEN)
}

fn verify_with(pk: &[u8; PK_LEN], m_prime: &[u8], sig: &[u8; SIG_LEN], ball_seed_len: usize) -> bool {
    let c_tilde = &sig[..C_TILDE_LEN];
    let h = match unpack_hint(&sig[HINT_START..]) {
        Some(h) => h,
        None => return false,
    };
    let mut z = [ZERO; L];
    for s in 0..L {
        let z_at = C_TILDE_LEN + s * Z_LEN;
        z[s] = unpack_below(&sig[z_at..z_at + Z_LEN], GAMMA1, 20);
        if !within(&z[s], GAMMA1 - BETA) {
            return false;
        }
        ntt(&mut z[s]);
    }

    let a = expand_a(&pk[..32]);
    let tr: [u8; 64] = hash(&[pk]);
    let mu: [u8; 64] = hash(&[&tr, m_prime]);
    let mut c = sample_in_ball(&c_tilde[..ball_seed_len]);
    ntt(&mut c);

    let mut w1 = [ZERO; K];
    for r in 0..K {
        let mut t1 = unpack(&pk[32 + r * T1_LEN..32 + (r + 1) * T1_LEN], 10);
        for v in t1.iter_mut() {
            *v <<= 13;
        }
        ntt(&mut t1);
        let mut w = row_product(&a[r], &z);
        for i in 0..N {
            w[i] = reduce(w[i] - mul(c[i], t1[i]));
        }
        inverse_ntt(&mut w);
        for i in 0..N {
            w1[r][i] = use_hint(positive(w[i]), h[r][i]);
        }
    }
    challenge(&mu, &w1)[..] == *c_tilde
}

pub fn verify(pk: &[u8; PK_LEN], msg: &[u8], ctx: &[u8], sig: &[u8; SIG_LEN]) -> bool {
    ctx.len() <= 255 && verify_internal(pk, &with_context(msg, ctx), sig)
}

/// Dilithium3 as in the `pqcrypto-dilithium` crate, version 0.5: a draft of
/// ML-DSA-65 whose keys and signatures have the same sizes and encodings but
/// do not verify under the final standard, nor the other way round. For data
/// made by the Rust version of this crate; new keys should be ML-DSA-65.
///
/// It differs in that key generation hashes the seed alone, the message has no
/// context prefix, and only 32 bytes of the commitment hash choose the
/// challenge. Its signing is deterministic.
pub mod legacy {
    use super::{PK_LEN, SIG_LEN, SK_LEN, expand_keys, hash, sign_with, verify_with};

    const BALL_SEED_LEN: usize = 32;

    pub fn keygen_from_seed(seed: &[u8; 32]) -> ([u8; PK_LEN], [u8; SK_LEN]) {
        expand_keys(hash(&[seed]))
    }

    pub fn sign(sk: &[u8; SK_LEN], msg: &[u8]) -> [u8; SIG_LEN] {
        sign_with(sk, msg, &[0u8; 32], BALL_SEED_LEN)
    }

    pub fn verify(pk: &[u8; PK_LEN], msg: &[u8], sig: &[u8; SIG_LEN]) -> bool {
        verify_with(pk, msg, sig, BALL_SEED_LEN)
    }
}
