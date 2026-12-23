//! A garbled circuit for `x -> AES-256_k(x)`: the core of an OPRF in which the server
//! garbles with its key `k`, and the client learns only the output at its input.
//!
//! - **Circuit.** The server computes the round keys in the clear, so AddRoundKey is an
//!   XOR with constants that only it knows. Only the S-boxes need AND gates:
//!   14 rounds * 16 bytes * 32 = 7168.
//! - **Garbling.** Free XOR with point-and-permute (Kolesnikov, Schneider 2008) and half
//!   gates (Zahur, Rosulek, Evans, <https://eprint.iacr.org/2014/756>), so an AND gate is
//!   two 16-byte ciphertexts and every other gate is free.
//!
//! # What it does and doesn't protect
//!
//! The server's key is safe from a malicious client if the oblivious transfer (OT) is
//! secure against a malicious receiver, and if every `Garbled` is used for one OT batch.
//! The client's input is hidden by the OT's receiver security, and `encode_input` hides it
//! from a server that corrupts OT messages and watches whether the client fails.
//!
//! **A malicious server can garble another circuit.** Nothing here proves that the tables
//! are AES. If the server sees whether the client accepts the result, it can learn one
//! bit of its choice about the input in each run, whatever `encode_input` does. The
//! protocol has to rule that out or accept it.
//!
//! Labels have 128 bits, of which one is the permute bit. That is the level of AES-128,
//! also against Grover's algorithm.

use crate::aes::{self, Gates, RoundKeys};
use crate::keccak::{Sponge, keccak_f};
use crate::rng;

pub const AND_GATES: usize = 14 * 16 * 32;

/// The number of the client's encoded input bits, and so of OTs.
///
/// If the client used its 128 bits `y` as OT choices, a server could corrupt one label of
/// one pair, and learn that bit from whether the client fails. So the client picks a
/// uniform `e` with `M * e = y`, for a public 128 x `M_INPUT` matrix, and the circuit
/// starts by computing `M * e`, which is free (Lindell, Pinkas 2007).
///
/// `M` has to be k-probe-resistant (shelat, Shen 2013, <https://eprint.iacr.org/2013/196>,
/// Definition 5): the XOR of any non-empty set of rows has weight at least `k`. Then any
/// `k - 1` bits of `e` are uniform and independent of `y`. A server that corrupts fewer
/// than `k` pairs sees failures that don't depend on `y`. One that corrupts more goes
/// unnoticed with probability at most `2^-(k-1)`. So `k = 41` gives the statistical
/// parameter 40.
///
/// `M` is `[I | R]`, where `R` is 128 x 216 bits of SHAKE128 of a fixed string. As in
/// Lindell and Pinkas, a random matrix is good with high probability, but this counts
/// exactly instead of taking their `m = max(4n, 8k) = 512`. Each XOR of rows is `(c, cR)`
/// with `cR` uniform, so the expected number of those with a weight of 40 or less is below
/// `2^-216 * sum(binomial(344, i) for i in 0..=40) = 2^-41.3`, by Vandermonde's identity.
/// 343 is the least `m` that gets below `2^-40`, and 344 makes the rows whole bytes. The
/// Reed-Solomon construction of shelat and Shen needs 462 for the same `k`.
pub const M_INPUT: usize = 344;

const MATRIX_SEED: &[u8] = b"opaque-lattice/gc/probe-matrix/v1";
/// `u64::from_le_bytes(*b"OPQ-GC/H")`, written out because a proved build
/// cannot evaluate library calls in constants.
const HASH_DOMAIN: u64 = 0x482f43472d51504f;

/// The rows of `R`. Bit `j` of a row is bit `j % 64` of its word `j / 64`.
pub fn matrix() -> Vec<[u64; 4]> {
    let mut s = Sponge::shake128();
    s.absorb(MATRIX_SEED);
    let mut rows = Vec::with_capacity(128);
    for _ in 0..128 {
        let mut bytes = [0u8; 32];
        s.squeeze(&mut bytes[..(M_INPUT - 128) / 8]);
        rows.push(words(&bytes));
    }
    rows
}

fn words(bytes: &[u8; 32]) -> [u64; 4] {
    let mut out = [0u64; 4];
    for i in 0..32 {
        out[i / 8] |= (bytes[i] as u64) << (8 * (i % 8));
    }
    out
}

/// A uniform `e` of `M_INPUT` bits with `M * e = y`. Bit `i` of `y` is bit `i % 8` of its
/// byte `i / 8`. These are the client's OT choices, and are as secret as `y`.
pub fn encode_input(y: &[u8; 16]) -> Vec<bool> {
    let mut bytes = [0u8; 32];
    rng::fill(&mut bytes[..(M_INPUT - 128) / 8]);
    let r = words(&bytes);
    let mut e = Vec::with_capacity(M_INPUT);
    for (i, row) in matrix().iter().enumerate() {
        let mut p = 0;
        for k in 0..4 {
            p ^= row[k] & r[k];
        }
        for shift in [32, 16, 8, 4, 2, 1] {
            p ^= p >> shift;
        }
        e.push((y[i / 8] >> (i % 8) ^ p as u8) & 1 != 0);
    }
    for j in 0..M_INPUT - 128 {
        e.push(r[j / 64] >> (j % 64) & 1 != 0);
    }
    e
}

/// The gates of the whole circuit: those of the S-box, and the XOR with a bit of a round
/// key, which only the garbler knows.
pub trait KeyedGates: Gates {
    fn add_key_bit(&mut self, w: Self::Wire, round: usize, byte: usize, bit: usize) -> Self::Wire;
}

/// `AES-256(M * e)`, least significant bit of each byte first.
pub fn circuit<G: KeyedGates>(g: &mut G, e: &[G::Wire]) -> Vec<G::Wire> {
    assert!(e.len() == M_INPUT);
    let mut s = Vec::with_capacity(128);
    for (i, row) in matrix().iter().enumerate() {
        let mut w = e[i];
        for j in 0..M_INPUT - 128 {
            if row[j / 64] >> (j % 64) & 1 != 0 {
                w = g.xor(w, e[128 + j]);
            }
        }
        s.push(w);
    }
    add_round_key(g, &mut s, 0);
    for round in 1..15 {
        let mut t = s.clone();
        for i in 0..16 {
            let x = [s[8 * i], s[8 * i + 1], s[8 * i + 2], s[8 * i + 3], s[8 * i + 4], s[8 * i + 5], s[8 * i + 6], s[8 * i + 7]];
            t[8 * i..8 * i + 8].copy_from_slice(&aes::sbox(g, x));
        }
        for i in 0..16 {
            for b in 0..8 {
                s[8 * i + b] = t[8 * aes::shifted(i) + b];
            }
        }
        if round < 14 {
            s = mix_columns(g, &s);
        }
        add_round_key(g, &mut s, round);
    }
    s
}

fn add_round_key<G: KeyedGates>(g: &mut G, s: &mut [G::Wire], round: usize) {
    for i in 0..128 {
        s[i] = g.add_key_bit(s[i], round, i / 8, i % 8);
    }
}

fn mix_columns<G: Gates>(g: &mut G, s: &[G::Wire]) -> Vec<G::Wire> {
    let mut out = Vec::with_capacity(128);
    for i in 0..16 {
        let at = |r: usize| 8 * (i / 4 * 4 + (i + r) % 4);
        let (a0, a1, a2, a3) = (at(0), at(1), at(2), at(3));
        let high = g.xor(s[a0 + 7], s[a1 + 7]);
        for b in 0..8 {
            let mut w = g.xor(s[a1 + b], s[a2 + b]);
            w = g.xor(w, s[a3 + b]);
            if b == 0 {
                w = g.xor(w, high);
            } else {
                w = g.xor(w, s[a0 + b - 1]);
                w = g.xor(w, s[a1 + b - 1]);
                if b == 1 || b == 3 || b == 4 {
                    w = g.xor(w, high);
                }
            }
            out.push(w);
        }
    }
    out
}

/// The garbling's hash: `SHAKE128(label || tweak || nonce || "OPQ-GC/H")` cut to 16 bytes,
/// with integers in little endian.
///
/// Half gates with free XOR need a hash that is circular correlation robust. A random
/// oracle is, and this is SHAKE128 itself, on an input of one block. So it costs one call
/// of Keccak-f and assumes nothing beyond what SHAKE128 is designed for. The tweak differs
/// between the half gates of a circuit, and the random nonce between circuits, so work on
/// one circuit doesn't help against another.
pub fn hash(label: u128, tweak: u64, nonce: u128) -> u128 {
    let mut a = [0u64; 25];
    a[0] = label as u64;
    a[1] = (label >> 64) as u64;
    a[2] = tweak;
    a[3] = nonce as u64;
    a[4] = (nonce >> 64) as u64;
    a[5] = HASH_DOMAIN;
    a[6] = 0x1f;
    a[20] = 1 << 63;
    keccak_f(&mut a);
    a[0] as u128 | (a[1] as u128) << 64
}

/// `w` if the least significant bit of `bit` is set, and else 0, without a branch.
fn when(bit: u128, w: u128) -> u128 {
    (bit & 1).wrapping_neg() & w
}

/// A wire is its label for 0. The label for 1 is that XOR `delta`.
struct Garbler {
    delta: u128,
    nonce: u128,
    round_keys: RoundKeys,
    tables: Vec<[u8; 16]>,
}

impl Gates for Garbler {
    type Wire = u128;

    fn xor(&mut self, a: u128, b: u128) -> u128 { a ^ b }
    fn xnor(&mut self, a: u128, b: u128) -> u128 { a ^ b ^ self.delta }

    fn and(&mut self, a: u128, b: u128) -> u128 {
        let tweak = self.tables.len() as u64;
        let a0 = hash(a, tweak, self.nonce);
        let a1 = hash(a ^ self.delta, tweak, self.nonce);
        let b0 = hash(b, tweak + 1, self.nonce);
        let b1 = hash(b ^ self.delta, tweak + 1, self.nonce);
        let garbler_half = a0 ^ a1 ^ when(b, self.delta);
        let evaluator_half = b0 ^ b1 ^ a;
        self.tables.push(garbler_half.to_le_bytes());
        self.tables.push(evaluator_half.to_le_bytes());
        a0 ^ when(a, garbler_half) ^ b0 ^ when(b, evaluator_half ^ a)
    }
}

impl KeyedGates for Garbler {
    fn add_key_bit(&mut self, w: u128, round: usize, byte: usize, bit: usize) -> u128 {
        w ^ when((self.round_keys[round][byte] >> bit) as u128, self.delta)
    }
}

/// A wire is the one label that the client holds.
struct Evaluator<'a> {
    nonce: u128,
    tables: &'a [[u8; 16]],
    next: usize,
}

impl Gates for Evaluator<'_> {
    type Wire = u128;

    fn xor(&mut self, a: u128, b: u128) -> u128 { a ^ b }
    fn xnor(&mut self, a: u128, b: u128) -> u128 { a ^ b }

    fn and(&mut self, a: u128, b: u128) -> u128 {
        let tweak = self.next as u64;
        let garbler_half = u128::from_le_bytes(self.tables[self.next]);
        let evaluator_half = u128::from_le_bytes(self.tables[self.next + 1]);
        self.next += 2;
        hash(a, tweak, self.nonce) ^ when(a, garbler_half)
            ^ hash(b, tweak + 1, self.nonce) ^ when(b, evaluator_half ^ a)
    }
}

impl KeyedGates for Evaluator<'_> {
    fn add_key_bit(&mut self, w: u128, _round: usize, _byte: usize, _bit: usize) -> u128 { w }
}

/// What the server sends, besides the OT messages.
#[derive(Clone, PartialEq, Eq)]
pub struct Garbled {
    pub nonce: [u8; 16],
    /// Two ciphertexts for each AND gate.
    pub tables: Vec<[u8; 16]>,
    /// The permute bits of the output wires' labels for 0.
    pub output_decode: [u8; 16],
}

impl Garbled {
    pub const BYTES: usize = 16 + 2 * AND_GATES * 16 + 16;

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Garbled::BYTES);
        out.extend_from_slice(&self.nonce);
        for t in &self.tables {
            out.extend_from_slice(t);
        }
        out.extend_from_slice(&self.output_decode);
        out
    }

    /// `None` if the length isn't `BYTES`. Every string of that length is accepted.
    pub fn from_bytes(bytes: &[u8]) -> Option<Garbled> {
        if bytes.len() != Garbled::BYTES {
            return None;
        }
        let block = |i: usize| {
            let mut b = [0u8; 16];
            b.copy_from_slice(&bytes[16 * i..16 * i + 16]);
            b
        };
        let mut tables = Vec::with_capacity(2 * AND_GATES);
        for i in 0..2 * AND_GATES {
            tables.push(block(1 + i));
        }
        Some(Garbled { nonce: block(0), tables, output_decode: block(1 + 2 * AND_GATES) })
    }
}

/// Garbles AES-256 under `key`, with fresh randomness. The second result has the labels for
/// 0 and for 1 of each of the `M_INPUT` input bits. They are the sender's OT messages, and
/// the client must get exactly one of each pair.
pub fn garble(key: &[u8; 32]) -> (Garbled, Vec<[[u8; 16]; 2]>) {
    let nonce: [u8; 16] = rng::bytes();
    let delta = u128::from_le_bytes(rng::bytes()) | 1;
    let mut zeros = Vec::with_capacity(M_INPUT);
    let mut pairs = Vec::with_capacity(M_INPUT);
    for _ in 0..M_INPUT {
        let zero = u128::from_le_bytes(rng::bytes());
        zeros.push(zero);
        pairs.push([zero.to_le_bytes(), (zero ^ delta).to_le_bytes()]);
    }
    let mut g = Garbler {
        delta,
        nonce: u128::from_le_bytes(nonce),
        round_keys: aes::expand_key(key),
        tables: Vec::with_capacity(2 * AND_GATES),
    };
    let output_decode = permute_bits(&circuit(&mut g, &zeros));
    (Garbled { nonce, tables: g.tables, output_decode }, pairs)
}

fn permute_bits(labels: &[u128]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for i in 0..128 {
        out[i / 8] |= (labels[i] as u8 & 1) << (i % 8);
    }
    out
}

/// The AES output, from the `M_INPUT` labels that the OTs gave for `encode_input`'s bits.
/// Wrong labels or tables give a wrong output and no error. It panics if the number of
/// labels or tables is wrong, which `from_bytes` rules out for the tables.
pub fn evaluate(garbled: &Garbled, input_labels: &[[u8; 16]]) -> [u8; 16] {
    assert!(garbled.tables.len() == 2 * AND_GATES);
    let mut labels = Vec::with_capacity(M_INPUT);
    for l in input_labels {
        labels.push(u128::from_le_bytes(*l));
    }
    let mut g = Evaluator { nonce: u128::from_le_bytes(garbled.nonce), tables: &garbled.tables, next: 0 };
    let mut out = permute_bits(&circuit(&mut g, &labels));
    for i in 0..16 {
        out[i] ^= garbled.output_decode[i];
    }
    out
}
