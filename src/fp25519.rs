//! Arithmetic modulo p = 2^255 - 19, the field of the Legendre OPRF
//! (Beullens, Dodgson, Faller, Hesse, EUROCRYPT 2025, eprint 2024/450, §5.2).
//!
//! Five limbs of 51 bits, products in u128, as in curve25519-dalek's
//! `FieldElement51`. Every operation runs in time independent of the values;
//! the only branches are on public exponents. The Legendre symbol is Euler's
//! criterion, `x^((p-1)/2)`.

const MASK: u64 = (1 << 51) - 1;

const P_MINUS_2: [u8; 32] = [235, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 127];
const HALF: [u8; 32] = [246, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 63];
/// (p + 3) / 8, for square roots (p = 5 mod 8).
const P38: [u8; 32] = [254, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 15];
/// 2^((p-1)/4), a square root of -1.
const SQRT_M1: [u8; 32] = [176, 160, 14, 74, 39, 27, 238, 196, 120, 228, 47, 173, 6, 24, 67, 47, 167, 215, 251, 61, 153, 0, 77, 43, 11, 223, 193, 79, 128, 36, 131, 43];

#[derive(Clone, Copy, Default)]
pub struct Fe(pub [u64; 5]);

pub const BYTES: usize = 32;

impl Fe {
    pub fn zero() -> Fe {
        Fe([0; 5])
    }

    pub fn one() -> Fe {
        Fe([1, 0, 0, 0, 0])
    }

    pub fn from_u64(x: u64) -> Fe {
        Fe([x & MASK, x >> 51, 0, 0, 0])
    }

    /// Little-endian, the top bit ignored (as `fe25519_unpack` in the
    /// reference implementation). The value need not be below p.
    pub fn from_bytes(b: &[u8; 32]) -> Fe {
        let mut w = [0u64; 4];
        for i in 0..4 {
            for j in 0..8 {
                w[i] |= (b[8 * i + j] as u64) << (8 * j);
            }
        }
        Fe([
            w[0] & MASK,
            (w[0] >> 51 | w[1] << 13) & MASK,
            (w[1] >> 38 | w[2] << 26) & MASK,
            (w[2] >> 25 | w[3] << 39) & MASK,
            (w[3] >> 12) & MASK,
        ])
    }

    /// All 256 bits, reduced: 2^255 = 19.
    pub fn from_u256(b: &[u8; 32]) -> Fe {
        Fe::from_bytes(b).add(&Fe::from_u64(19 * (b[31] >> 7) as u64))
    }

    /// 64 bytes, reduced: lo + 2^256 hi, and 2^256 = 38. Statistically close
    /// to uniform for uniform input.
    pub fn from_wide(b: &[u8; 64]) -> Fe {
        let lo: [u8; 32] = b[..32].try_into().unwrap();
        let hi: [u8; 32] = b[32..].try_into().unwrap();
        Fe::from_u256(&lo).add(&Fe::from_u256(&hi).mul_small(38))
    }

    /// The integer `sum_k acc[k] * 2^(32 k)` modulo p, for accumulators
    /// below 2^63.
    pub fn from_u32_accumulators(acc: &[u64; 8]) -> Fe {
        let mut limbs = [0u64; 9];
        let mut carry = 0u64;
        for k in 0..8 {
            let t = acc[k] + carry;
            limbs[k] = t & 0xffff_ffff;
            carry = t >> 32;
        }
        limbs[8] = carry;
        let mut lo = [0u8; 32];
        for k in 0..8 {
            lo[4 * k..4 * k + 4].copy_from_slice(&(limbs[k] as u32).to_le_bytes());
        }
        // Bits 255 and up: bit 31 of limb 7 and the whole of limb 8.
        let high = (limbs[7] >> 31) | (limbs[8] << 1);
        Fe::from_bytes(&lo).add(&Fe::from_u64(high).mul_small(19))
    }

    fn weak_reduce(&self) -> Fe {
        let l = self.0;
        let c0 = l[0] >> 51;
        let c1 = l[1] >> 51;
        let c2 = l[2] >> 51;
        let c3 = l[3] >> 51;
        let c4 = l[4] >> 51;
        Fe([(l[0] & MASK) + c4 * 19, (l[1] & MASK) + c0, (l[2] & MASK) + c1, (l[3] & MASK) + c2, (l[4] & MASK) + c3])
    }

    /// The canonical encoding, the value below p.
    pub fn to_bytes(&self) -> [u8; 32] {
        let mut l = self.weak_reduce().weak_reduce().0;
        let mut q = (l[0] + 19) >> 51;
        q = (l[1] + q) >> 51;
        q = (l[2] + q) >> 51;
        q = (l[3] + q) >> 51;
        q = (l[4] + q) >> 51;
        l[0] += 19 * q;
        l[1] += l[0] >> 51;
        l[0] &= MASK;
        l[2] += l[1] >> 51;
        l[1] &= MASK;
        l[3] += l[2] >> 51;
        l[2] &= MASK;
        l[4] += l[3] >> 51;
        l[3] &= MASK;
        l[4] &= MASK;
        let w = [l[0] | l[1] << 51, l[1] >> 13 | l[2] << 38, l[2] >> 26 | l[3] << 25, l[3] >> 39 | l[4] << 12];
        let mut out = [0u8; 32];
        for i in 0..4 {
            out[8 * i..8 * i + 8].copy_from_slice(&w[i].to_le_bytes());
        }
        out
    }

    pub fn add(&self, b: &Fe) -> Fe {
        let a = self.0;
        let b = b.0;
        Fe([a[0] + b[0], a[1] + b[1], a[2] + b[2], a[3] + b[3], a[4] + b[4]]).weak_reduce()
    }

    pub fn sub(&self, b: &Fe) -> Fe {
        // Add 16 p so that no limb goes negative.
        let a = self.weak_reduce().0;
        let b = b.weak_reduce().0;
        Fe([
            (a[0] + 36028797018963664) - b[0],
            (a[1] + 36028797018963952) - b[1],
            (a[2] + 36028797018963952) - b[2],
            (a[3] + 36028797018963952) - b[3],
            (a[4] + 36028797018963952) - b[4],
        ])
        .weak_reduce()
    }

    pub fn neg(&self) -> Fe {
        Fe::zero().sub(self)
    }

    pub fn mul_small(&self, s: u64) -> Fe {
        let a = self.weak_reduce().0;
        let mut c = [0u128; 5];
        for i in 0..5 {
            c[i] = a[i] as u128 * s as u128;
        }
        carry_wide(c)
    }

    pub fn mul(&self, b: &Fe) -> Fe {
        let a = self.0;
        let b = b.0;
        let m = |x: u64, y: u64| x as u128 * y as u128;
        let b1 = b[1] * 19;
        let b2 = b[2] * 19;
        let b3 = b[3] * 19;
        let b4 = b[4] * 19;
        let c0 = m(a[0], b[0]) + m(a[4], b1) + m(a[3], b2) + m(a[2], b3) + m(a[1], b4);
        let c1 = m(a[1], b[0]) + m(a[0], b[1]) + m(a[4], b2) + m(a[3], b3) + m(a[2], b4);
        let c2 = m(a[2], b[0]) + m(a[1], b[1]) + m(a[0], b[2]) + m(a[4], b3) + m(a[3], b4);
        let c3 = m(a[3], b[0]) + m(a[2], b[1]) + m(a[1], b[2]) + m(a[0], b[3]) + m(a[4], b4);
        let c4 = m(a[4], b[0]) + m(a[3], b[1]) + m(a[2], b[2]) + m(a[1], b[3]) + m(a[0], b[4]);
        carry_wide([c0, c1, c2, c3, c4])
    }

    pub fn square(&self) -> Fe {
        self.mul(self)
    }

    /// `self^e` for a public little-endian exponent.
    fn pow(&self, e: &[u8; 32]) -> Fe {
        let mut r = Fe::one();
        for i in (0..256).rev() {
            r = r.square();
            if (e[i / 8] >> (i % 8)) & 1 == 1 {
                r = r.mul(self);
            }
        }
        r
    }

    /// The inverse; 0 for 0.
    pub fn invert(&self) -> Fe {
        self.pow(&P_MINUS_2)
    }

    /// 1 if zero, else 0.
    pub fn is_zero(&self) -> u8 {
        let b = self.to_bytes();
        let mut acc = 0u8;
        for x in b.iter() {
            acc |= *x;
        }
        ((acc as u16).wrapping_sub(1) >> 15) as u8
    }

    pub fn ct_eq(&self, b: &Fe) -> u8 {
        self.sub(b).is_zero()
    }

    /// `b` if `c == 1`, `self` if `c == 0`.
    pub fn select(&self, b: &Fe, c: u8) -> Fe {
        let m = (c as u64).wrapping_neg();
        let mut out = [0u64; 5];
        for i in 0..5 {
            out[i] = self.0[i] ^ (m & (self.0[i] ^ b.0[i]));
        }
        Fe(out)
    }

    /// The Legendre symbol as a byte: 0, 1, or 255 for -1, the encoding of
    /// the reference implementation.
    pub fn legendre(&self) -> u8 {
        let t = self.pow(&HALF);
        let one = t.ct_eq(&Fe::one());
        let zero = t.is_zero();
        // 1 -> 1, 0 -> 0, otherwise (t = -1) -> 255.
        let minus = 1 ^ one ^ zero;
        one | (minus.wrapping_neg())
    }

    /// A square root of a square (`None`-free: for a non-square the result
    /// is meaningless; callers only pass squares). Constant time.
    pub fn sqrt_of_square(&self) -> Fe {
        let r = self.pow(&P38);
        let ok = r.square().ct_eq(self);
        let fixed = r.mul(&Fe::from_bytes(&SQRT_M1));
        r.select(&fixed, 1 ^ ok)
    }

    /// `(e, s)` with e the Legendre symbol of `self` and `self * s^2 = E(e)`,
    /// where E(0) = 0, E(1) = 1 and E(-1) = 2 (2 is a non-square mod p).
    /// The server's ZK witness for its key commitment (Fig. 6 of the paper).
    pub fn legendre_with_s(&self) -> (u8, Fe) {
        let e = self.legendre();
        let nonsquare = (e >> 7) & 1;
        let c = Fe::one().select(&Fe::from_u64(2), nonsquare);
        let s = c.mul(&self.invert()).sqrt_of_square();
        (e, s)
    }

    pub fn random() -> Fe {
        let mut b: [u8; 64] = crate::rng::bytes();
        let f = Fe::from_wide(&b);
        crate::zeroize::wipe(&mut b);
        f
    }
}

fn carry_wide(c: [u128; 5]) -> Fe {
    let mut c = c;
    let mut out = [0u64; 5];
    c[1] += c[0] >> 51;
    out[0] = c[0] as u64 & MASK;
    c[2] += c[1] >> 51;
    out[1] = c[1] as u64 & MASK;
    c[3] += c[2] >> 51;
    out[2] = c[2] as u64 & MASK;
    c[4] += c[3] >> 51;
    out[3] = c[3] as u64 & MASK;
    let carry = (c[4] >> 51) as u64;
    out[4] = c[4] as u64 & MASK;
    out[0] += carry * 19;
    out[1] += out[0] >> 51;
    out[0] &= MASK;
    Fe(out)
}

/// `E(e)` for a Legendre symbol byte: 0, 1 or 2.
pub fn encode_symbol(e: u8) -> Fe {
    let is_one = ((e ^ 1) as u16).wrapping_sub(1) >> 15;
    let is_minus = ((e ^ 255) as u16).wrapping_sub(1) >> 15;
    Fe::from_u64(is_one as u64 + 2 * is_minus as u64)
}

pub fn dot(a: &[Fe], b: &[Fe]) -> Fe {
    let mut acc = Fe::zero();
    for i in 0..a.len() {
        acc = acc.add(&a[i].mul(&b[i]));
    }
    acc
}
