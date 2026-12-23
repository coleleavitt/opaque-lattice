//! AES-256 encryption (FIPS 197) with no secret-dependent branch or index.
//!
//! The S-box is a Boolean circuit that is generic over what a wire is. Here a wire
//! is a `u16`, one bit for each byte of the state. `gc` runs the same circuit on
//! wire labels.

pub type RoundKeys = [[u8; 16]; 15];

/// Evaluates Boolean gates on some representation of a wire.
pub trait Gates {
    type Wire: Copy;
    fn xor(&mut self, a: Self::Wire, b: Self::Wire) -> Self::Wire;
    fn xnor(&mut self, a: Self::Wire, b: Self::Wire) -> Self::Wire;
    fn and(&mut self, a: Self::Wire, b: Self::Wire) -> Self::Wire;
}

/// The AES S-box in 113 gates: 32 AND, 77 XOR and 4 XNOR. `x[0]` and the result's
/// element 0 are the least significant bits.
///
/// The gate list is Boyar and Peralta's `SLP_AES_113.txt`, from
/// <http://www.cs.yale.edu/homes/peralta/CircuitStuff/CMT.html>. It improves the
/// 115 gates of "A new combinational logic minimization technique with applications
/// to cryptology" (<https://eprint.iacr.org/2009/191>). Their `U0` and `S0` are the
/// most significant bits.
pub fn sbox<G: Gates>(g: &mut G, x: [G::Wire; 8]) -> [G::Wire; 8] {
    let [u7, u6, u5, u4, u3, u2, u1, u0] = x;
    let y14 = g.xor(u3, u5);
    let y13 = g.xor(u0, u6);
    let y9 = g.xor(u0, u3);
    let y8 = g.xor(u0, u5);
    let t0 = g.xor(u1, u2);
    let y1 = g.xor(t0, u7);
    let y4 = g.xor(y1, u3);
    let y12 = g.xor(y13, y14);
    let y2 = g.xor(y1, u0);
    let y5 = g.xor(y1, u6);
    let y3 = g.xor(y5, y8);
    let t1 = g.xor(u4, y12);
    let y15 = g.xor(t1, u5);
    let y20 = g.xor(t1, u1);
    let y6 = g.xor(y15, u7);
    let y10 = g.xor(y15, t0);
    let y11 = g.xor(y20, y9);
    let y7 = g.xor(u7, y11);
    let y17 = g.xor(y10, y11);
    let y19 = g.xor(y10, y8);
    let y16 = g.xor(t0, y11);
    let y21 = g.xor(y13, y16);
    let y18 = g.xor(u0, y16);
    let t2 = g.and(y12, y15);
    let t3 = g.and(y3, y6);
    let t4 = g.xor(t3, t2);
    let t5 = g.and(y4, u7);
    let t6 = g.xor(t5, t2);
    let t7 = g.and(y13, y16);
    let t8 = g.and(y5, y1);
    let t9 = g.xor(t8, t7);
    let t10 = g.and(y2, y7);
    let t11 = g.xor(t10, t7);
    let t12 = g.and(y9, y11);
    let t13 = g.and(y14, y17);
    let t14 = g.xor(t13, t12);
    let t15 = g.and(y8, y10);
    let t16 = g.xor(t15, t12);
    let t17 = g.xor(t4, y20);
    let t18 = g.xor(t6, t16);
    let t19 = g.xor(t9, t14);
    let t20 = g.xor(t11, t16);
    let t21 = g.xor(t17, t14);
    let t22 = g.xor(t18, y19);
    let t23 = g.xor(t19, y21);
    let t24 = g.xor(t20, y18);
    let t25 = g.xor(t21, t22);
    let t26 = g.and(t21, t23);
    let t27 = g.xor(t24, t26);
    let t28 = g.and(t25, t27);
    let t29 = g.xor(t28, t22);
    let t30 = g.xor(t23, t24);
    let t31 = g.xor(t22, t26);
    let t32 = g.and(t31, t30);
    let t33 = g.xor(t32, t24);
    let t34 = g.xor(t23, t33);
    let t35 = g.xor(t27, t33);
    let t36 = g.and(t24, t35);
    let t37 = g.xor(t36, t34);
    let t38 = g.xor(t27, t36);
    let t39 = g.and(t29, t38);
    let t40 = g.xor(t25, t39);
    let t41 = g.xor(t40, t37);
    let t42 = g.xor(t29, t33);
    let t43 = g.xor(t29, t40);
    let t44 = g.xor(t33, t37);
    let t45 = g.xor(t42, t41);
    let z0 = g.and(t44, y15);
    let z1 = g.and(t37, y6);
    let z2 = g.and(t33, u7);
    let z3 = g.and(t43, y16);
    let z4 = g.and(t40, y1);
    let z5 = g.and(t29, y7);
    let z6 = g.and(t42, y11);
    let z7 = g.and(t45, y17);
    let z8 = g.and(t41, y10);
    let z9 = g.and(t44, y12);
    let z10 = g.and(t37, y3);
    let z11 = g.and(t33, y4);
    let z12 = g.and(t43, y13);
    let z13 = g.and(t40, y5);
    let z14 = g.and(t29, y2);
    let z15 = g.and(t42, y9);
    let z16 = g.and(t45, y14);
    let z17 = g.and(t41, y8);
    let tc1 = g.xor(z15, z16);
    let tc2 = g.xor(z10, tc1);
    let tc3 = g.xor(z9, tc2);
    let tc4 = g.xor(z0, z2);
    let tc5 = g.xor(z1, z0);
    let tc6 = g.xor(z3, z4);
    let tc7 = g.xor(z12, tc4);
    let tc8 = g.xor(z7, tc6);
    let tc9 = g.xor(z8, tc7);
    let tc10 = g.xor(tc8, tc9);
    let tc11 = g.xor(tc6, tc5);
    let tc12 = g.xor(z3, z5);
    let tc13 = g.xor(z13, tc1);
    let tc14 = g.xor(tc4, tc12);
    let s3 = g.xor(tc3, tc11);
    let tc16 = g.xor(z6, tc8);
    let tc17 = g.xor(z14, tc10);
    let tc18 = g.xor(tc13, tc14);
    let s7 = g.xnor(z12, tc18);
    let tc20 = g.xor(z15, tc16);
    let tc21 = g.xor(tc2, z11);
    let s0 = g.xor(tc3, tc16);
    let s6 = g.xnor(tc10, tc18);
    let s4 = g.xor(tc14, s3);
    let s1 = g.xnor(s3, tc16);
    let tc26 = g.xor(tc17, tc20);
    let s2 = g.xnor(tc26, z17);
    let s5 = g.xor(tc21, tc17);
    [s7, s6, s5, s4, s3, s2, s1, s0]
}

struct Sliced;

impl Gates for Sliced {
    type Wire = u16;
    fn xor(&mut self, a: u16, b: u16) -> u16 { a ^ b }
    fn xnor(&mut self, a: u16, b: u16) -> u16 { !(a ^ b) }
    fn and(&mut self, a: u16, b: u16) -> u16 { a & b }
}

pub fn sub_bytes(state: &mut [u8; 16]) {
    let mut planes = [0u16; 8];
    for i in 0..16 {
        for b in 0..8 {
            planes[b] |= ((state[i] >> b & 1) as u16) << i;
        }
    }
    let planes = sbox(&mut Sliced, planes);
    for i in 0..16 {
        let mut v = 0;
        for b in 0..8 {
            v |= ((planes[b] >> i & 1) as u8) << b;
        }
        state[i] = v;
    }
}

fn xtime(v: u8) -> u8 {
    v << 1 ^ (v >> 7) * 0x1b
}

/// `state[i]` after ShiftRows comes from `state[shifted(i)]`.
pub fn shifted(i: usize) -> usize {
    (i + 4 * (i % 4)) % 16
}

fn mix_columns(s: &mut [u8; 16]) {
    for c in 0..4 {
        let a = [s[4 * c], s[4 * c + 1], s[4 * c + 2], s[4 * c + 3]];
        let all = a[0] ^ a[1] ^ a[2] ^ a[3];
        for r in 0..4 {
            s[4 * c + r] = a[r] ^ all ^ xtime(a[r] ^ a[(r + 1) % 4]);
        }
    }
}

fn add_round_key(s: &mut [u8; 16], rk: &[u8; 16]) {
    for i in 0..16 {
        s[i] ^= rk[i];
    }
}

pub fn expand_key(key: &[u8; 32]) -> RoundKeys {
    let mut w = [[0u8; 4]; 60];
    for i in 0..8 {
        for b in 0..4 {
            w[i][b] = key[4 * i + b];
        }
    }
    let mut rcon = 1u8;
    for i in 8..60 {
        let mut t = w[i - 1];
        if i % 8 == 0 {
            t = sub_word([t[1], t[2], t[3], t[0]]);
            t[0] ^= rcon;
            rcon = xtime(rcon);
        } else if i % 8 == 4 {
            t = sub_word(t);
        }
        for b in 0..4 {
            w[i][b] = w[i - 8][b] ^ t[b];
        }
    }
    let mut rk = [[0u8; 16]; 15];
    for i in 0..240 {
        rk[i / 16][i % 16] = w[i / 4][i % 4];
    }
    rk
}

fn sub_word(t: [u8; 4]) -> [u8; 4] {
    let mut s = [0u8; 16];
    s[..4].copy_from_slice(&t);
    sub_bytes(&mut s);
    [s[0], s[1], s[2], s[3]]
}

pub fn encrypt_block(rk: &RoundKeys, block: &[u8; 16]) -> [u8; 16] {
    let mut s = *block;
    add_round_key(&mut s, &rk[0]);
    for round in 1..15 {
        sub_bytes(&mut s);
        let t = s;
        for i in 0..16 {
            s[i] = t[shifted(i)];
        }
        if round < 14 {
            mix_columns(&mut s);
        }
        add_round_key(&mut s, &rk[round]);
    }
    s
}
