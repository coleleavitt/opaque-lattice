//! The 2Hash Legendre OPRF of Beullens, Dodgson, Faller and Hesse
//! (EUROCRYPT 2025, eprint 2024/450), the second OPRF of this crate. It is
//! UC-secure against a malicious client **and a malicious server**, which
//! the garbled-circuit OPRF (`gc_oprf`) is not.
//!
//! `F_K(x) = H2(f_LSeq(H1(x), K), x)` with
//! `f_LSeq(h, K) = ( ((K + l_i) / p) )_{i < LCOM} || ( ((h + K + l'_i) / p) )_{i < LEVAL}`,
//! Legendre symbols modulo p = 2^255 - 19. The first LCOM symbols do not
//! depend on the input: they are `fpub(K)`, a commitment to the key.
//!
//! Parameters (§5.2 of the paper): LEVAL = 128, LCOM = 493, statistical
//! security 64, small-set VOLE domain 2^8, H1 slowed down by 2^16.
//!
//! The protocol is Fig. 6 of the paper: the server commits to its witness
//! (K, a, s, r_u, r_v, a_last^-1) in a Quicksilver proof (`quicksilver`),
//! VOLE+ (`vole_plus`) gives the client `o = u + h v` with
//! `v = a^2 * shift(a^2)`, `u = (K + l') * v`, whose Legendre symbols are those
//! of `h + K + l'`, and the proof shows that u, v and the sent symbols e are
//! consistent with the committed K. Both VOLEs come from small-set VOLEs
//! (`softspoken`) on punctured PRFs (`ggm`), on OT extension (`ot_ext`) from
//! 128 ML-KEM base OTs (`ot`). Nine messages, the server sends the first.

use crate::fp25519::{self, Fe};
use crate::{blake2b, hkdf, keccak, zeroize};

pub const LEVAL: usize = 128;
pub const LCOM: usize = 493;
pub const OUTPUT_LEN: usize = 64;

/// The server's key for one credential. Wiped when dropped.
pub struct Key {
    pub k: Fe,
}

impl Drop for Key {
    fn drop(&mut self) {
        zeroize::wipe(&mut self.k.0);
    }
}

impl Key {
    pub fn generate() -> Key {
        Key { k: Fe::random() }
    }
}

/// The public offsets: `l'` (LEVAL of them) then `l` (LCOM), SHAKE256 of a
/// fixed string, 64 bytes reduced per offset.
pub fn offsets() -> Vec<Fe> {
    let mut s = keccak::Sponge::shake256();
    s.absorb(b"opaque-lattice/legendre-oprf/offsets/v1");
    let mut out = Vec::with_capacity(LEVAL + LCOM);
    let mut b = [0u8; 64];
    for _ in 0..LEVAL + LCOM {
        s.squeeze(&mut b);
        out.push(Fe::from_wide(&b));
    }
    out
}

/// H1, as in the reference implementation: BLAKE2b-256 of x, then 2^16
/// rounds of BLAKE2b-256 with the round counter XORed into the first two
/// bytes. The slowdown is what lets the paper use a 255-bit prime.
pub fn h1(x: &[u8]) -> Fe {
    let mut h = [0u8; 32];
    blake2b::blake2b(x, &mut h);
    for i in 0..(1u32 << 16) {
        h[0] ^= i as u8;
        h[1] ^= (i >> 8) as u8;
        let prev = h;
        blake2b::blake2b(&prev, &mut h);
    }
    let f = Fe::from_bytes(&h);
    zeroize::wipe(&mut h);
    f
}

/// H2: BLAKE2b-512 of the LCOM + LEVAL symbol bytes, then x.
pub fn h2(symbols: &[u8], x: &[u8]) -> [u8; OUTPUT_LEN] {
    let mut b = blake2b::Blake2b::new(OUTPUT_LEN);
    b.update(symbols);
    b.update(x);
    let mut out = [0u8; OUTPUT_LEN];
    b.finalize_into(&mut out);
    out
}

/// `fpub(K)`: the Legendre symbols of `K + l_i`, the key commitment.
pub fn fpub(key: &Key) -> Vec<u8> {
    fpub_with(&offsets(), &key.k)
}

fn fpub_with(off: &[Fe], k: &Fe) -> Vec<u8> {
    let mut e = Vec::with_capacity(LCOM);
    for i in 0..LCOM {
        e.push(k.add(&off[LEVAL + i]).legendre());
    }
    e
}

/// `f_LSeq(h, K)`: LCOM + LEVAL symbol bytes.
pub fn f_lseq(off: &[Fe], h: &Fe, k: &Fe) -> Vec<u8> {
    let mut e = fpub_with(off, k);
    let hk = h.add(k);
    for i in 0..LEVAL {
        e.push(hk.add(&off[i]).legendre());
    }
    e
}

/// The PRF with the key in the clear.
pub fn eval(key: &Key, x: &[u8]) -> [u8; OUTPUT_LEN] {
    let off = offsets();
    let h = h1(x);
    h2(&f_lseq(&off, &h, &key.k), x)
}

/// The per-credential key, as in RFC 9807's `DeriveKeyPair(seed, id)`.
pub fn derive_key(oprf_seed: &[u8; 64], credential_id: &[u8]) -> Key {
    let mut prk = hkdf::extract(b"opaque-lattice/legendre-oprf/key/v1", oprf_seed);
    let mut wide: [u8; 64] = hkdf::expand(&prk, credential_id, 64).try_into().unwrap();
    let k = Fe::from_wide(&wide);
    zeroize::wipe(&mut prk);
    zeroize::wipe(&mut wide);
    Key { k }
}
