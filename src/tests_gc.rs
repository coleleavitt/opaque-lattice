//! Tests of `aes` and `gc` against `vectors_gc`, which were generated from the
//! RustCrypto crates.

use crate::aes::{self, Gates, RoundKeys};
use crate::gc::{self, Garbled, KeyedGates, M_INPUT};
use crate::hex;
use crate::keccak;
use crate::rng;
use crate::vectors_gc as v;

/// The circuit on plain bits, counting its gates.
struct Plain {
    round_keys: RoundKeys,
    ands: usize,
    xors: usize,
}

impl Gates for Plain {
    type Wire = bool;
    fn xor(&mut self, a: bool, b: bool) -> bool { self.xors += 1; a ^ b }
    fn xnor(&mut self, a: bool, b: bool) -> bool { self.xors += 1; !(a ^ b) }
    fn and(&mut self, a: bool, b: bool) -> bool { self.ands += 1; a & b }
}

impl KeyedGates for Plain {
    fn add_key_bit(&mut self, w: bool, round: usize, byte: usize, bit: usize) -> bool {
        w ^ (self.round_keys[round][byte] >> bit & 1 != 0)
    }
}

fn array<const N: usize>(s: &str) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(&hex::decode(s));
    out
}

fn pack(bits: &[bool]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for i in 0..128 {
        out[i / 8] |= (bits[i] as u8) << (i % 8);
    }
    out
}

/// `M * e`, from the definition.
fn decode(e: &[bool]) -> [u8; 16] {
    let mut bits = Vec::new();
    for (i, row) in gc::matrix().iter().enumerate() {
        let mut b = e[i];
        for j in 0..M_INPUT - 128 {
            b ^= row[j / 64] >> (j % 64) & 1 != 0 && e[128 + j];
        }
        bits.push(b);
    }
    pack(&bits)
}

fn choose(pairs: &[[[u8; 16]; 2]], e: &[bool]) -> Vec<[u8; 16]> {
    let mut out = Vec::new();
    for i in 0..e.len() {
        out.push(pairs[i][e[i] as usize]);
    }
    out
}

/// The S-box from its definition: the inverse in GF(2^8), then an affine map.
fn sbox_by_definition(x: u8) -> u8 {
    fn mul(mut a: u8, mut b: u8) -> u8 {
        let mut p = 0;
        while b != 0 {
            if b & 1 != 0 { p ^= a; }
            a = a << 1 ^ (a >> 7) * 0x1b;
            b >>= 1;
        }
        p
    }
    let mut inv = 1;
    for _ in 0..254 {
        inv = mul(inv, x);
    }
    inv ^ inv.rotate_left(1) ^ inv.rotate_left(2) ^ inv.rotate_left(3) ^ inv.rotate_left(4) ^ 0x63
}

pub fn run(check: &mut dyn FnMut(&str, bool)) {
    let mut ok = true;
    for x in 0..=255u8 {
        let mut g = Plain { round_keys: [[0; 16]; 15], ands: 0, xors: 0 };
        let mut bits = [false; 8];
        for b in 0..8 { bits[b] = x >> b & 1 != 0; }
        let out = aes::sbox(&mut g, bits);
        let mut y = 0u8;
        for b in 0..8 { y |= (out[b] as u8) << b; }
        let mut sliced = [x; 16];
        aes::sub_bytes(&mut sliced);
        ok &= y == sbox_by_definition(x) && sliced == [y; 16] && g.ands == 32 && g.xors == 81;
    }
    check("aes sbox circuit, all 256 inputs", ok);

    let rk = aes::expand_key(&array("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4"));
    check("aes key expansion, FIPS 197 A.3", hex::encode(&rk[14]) == "fe4890d1e6188d0b046df344706c631e");
    let c3_key = array("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    let c3_in = array("00112233445566778899aabbccddeeff");
    let c3_out: [u8; 16] = array("8ea2b7ca516745bfeafc49904b496089");
    check("aes-256, FIPS 197 C.3", aes::encrypt_block(&aes::expand_key(&c3_key), &c3_in) == c3_out);
    let mut ok = true;
    for (key, block, want) in v::AES256 {
        ok &= hex::encode(&aes::encrypt_block(&aes::expand_key(&array(key)), &array(block))) == want;
    }
    check("aes-256, aes crate", ok);

    let mut ok = true;
    for (label, tweak, nonce, want) in v::HASH {
        let h = gc::hash(u128::from_le_bytes(array(label)), tweak, u128::from_le_bytes(array(nonce)));
        ok &= hex::encode(&h.to_le_bytes()) == want;
    }
    check("gc hash is SHAKE128", ok);

    let rows = gc::matrix();
    let mut bytes = Vec::new();
    for row in &rows {
        for k in 0..4 {
            bytes.extend_from_slice(&row[k].to_le_bytes()[..if k == 3 { 3 } else { 8 }]);
        }
    }
    check("gc matrix, sha3 crate", hex::encode(&keccak::sha3_256(&bytes)) == v::MATRIX_SHA3);
    let mut least = u32::MAX;
    for i in 0..128 {
        for j in 0..=i {
            let mut weight = if i == j { 1 } else { 2 };
            for k in 0..4 {
                weight += if i == j { rows[i][k] } else { rows[i][k] ^ rows[j][k] }.count_ones();
            }
            least = least.min(weight);
        }
    }
    check("gc matrix, one or two rows weigh 41 or more", least >= 41);

    let mut ok = true;
    for _ in 0..50 {
        let y: [u8; 16] = rng::bytes();
        let (a, b) = (gc::encode_input(&y), gc::encode_input(&y));
        ok &= a.len() == M_INPUT && a != b && a[..128] != b[..128] && decode(&a) == y && decode(&b) == y;
    }
    check("gc encode_input inverts M and is random", ok);

    let mut g = Plain { round_keys: aes::expand_key(&c3_key), ands: 0, xors: 0 };
    let out = gc::circuit(&mut g, &gc::encode_input(&c3_in));
    check("gc circuit on plain bits", pack(&out) == c3_out);
    check("gc circuit has 7168 AND gates", g.ands == 7168 && gc::AND_GATES == 7168);

    let mut ok = true;
    for (key, block, want) in v::AES256 {
        let (garbled, pairs) = gc::garble(&array(key));
        let labels = choose(&pairs, &gc::encode_input(&array(block)));
        ok &= hex::encode(&gc::evaluate(&garbled, &labels)) == want;
    }
    check("gc garble and evaluate, aes crate", ok);
    let mut ok = true;
    for _ in 0..20 {
        let (key, y): ([u8; 32], [u8; 16]) = (rng::bytes(), rng::bytes());
        let (garbled, pairs) = gc::garble(&key);
        let labels = choose(&pairs, &gc::encode_input(&y));
        ok &= pairs.len() == M_INPUT && gc::evaluate(&garbled, &labels) == aes::encrypt_block(&aes::expand_key(&key), &y);
    }
    check("gc garble and evaluate, random", ok);

    let (garbled, pairs) = gc::garble(&c3_key);
    let e = gc::encode_input(&c3_in);
    let labels = choose(&pairs, &e);
    let mut ok = true;
    for i in [0, 127, 128, M_INPUT - 1] {
        let mut other = e.clone();
        other[i] = !other[i];
        let y = decode(&other);
        ok &= y != c3_in && gc::evaluate(&garbled, &choose(&pairs, &other)) == aes::encrypt_block(&aes::expand_key(&c3_key), &y);
    }
    check("gc the other label of a pair gives AES of the other input", ok);
    let mut ok = true;
    for i in [0, 127, 128, M_INPUT - 1] {
        for bit in [0, 77] {
            let mut bad = labels.clone();
            bad[i][bit / 8] ^= 1 << (bit % 8);
            ok &= gc::evaluate(&garbled, &bad) != c3_out;
        }
    }
    check("gc a flipped label bit gives a wrong output", ok);

    let (again, pairs_again) = gc::garble(&c3_key);
    check("gc garble is random", again.nonce != garbled.nonce && again.tables[0] != garbled.tables[0] && pairs_again[0] != pairs[0]);

    let bytes = garbled.to_bytes();
    let back = Garbled::from_bytes(&bytes);
    check("gc serialization", bytes.len() == Garbled::BYTES && back.is_some_and(|g| g == garbled && gc::evaluate(&g, &labels) == c3_out));
    let mut long = bytes.clone();
    long.push(0);
    check("gc from_bytes refuses other lengths", Garbled::from_bytes(&bytes[1..]).is_none() && Garbled::from_bytes(&long).is_none() && Garbled::from_bytes(&[]).is_none());
}
