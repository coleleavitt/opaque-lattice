//! Tests of `mlkem` against the `ml-kem` crate's output, and of its hooks for
//! oblivious transfer.

use crate::hex;
use crate::keccak::{self, Sponge};
use crate::mlkem::{self, CT_LEN, EK_LEN};
use crate::rng;
use crate::vectors_mlkem as vectors;

fn b32(s: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&hex::decode(s));
    out
}

fn digest(data: &[u8]) -> String {
    hex::encode(&keccak::sha3_256(data))
}

fn known_answers(check: &mut dyn FnMut(&str, bool)) {
    let (mut ek_ok, mut dk_ok, mut ct_ok, mut ss_ok) = (true, true, true, true);
    let (mut decaps_ok, mut first_ok, mut last_ok, mut zero_ok) = (true, true, true, true);
    for v in &vectors::KATS {
        let (ek, dk) = mlkem::keygen_from_seed(&b32(v[0]), &b32(v[1]));
        let (ct, ss) = mlkem::encaps_from_seed(&ek, &b32(v[2]));
        ek_ok &= digest(&ek) == v[3];
        dk_ok &= digest(&dk) == v[4];
        ct_ok &= digest(&ct) == v[5];
        ss_ok &= hex::encode(&ss) == v[6];
        decaps_ok &= mlkem::decaps(&dk, &ct) == ss;
        let mut bad = ct;
        bad[0] ^= 1;
        first_ok &= hex::encode(&mlkem::decaps(&dk, &bad)) == v[7];
        let mut bad = ct;
        bad[CT_LEN - 1] ^= 0x80;
        last_ok &= hex::encode(&mlkem::decaps(&dk, &bad)) == v[8];
        zero_ok &= hex::encode(&mlkem::decaps(&dk, &[0u8; CT_LEN])) == v[9];
    }
    check("mlkem kat ek", ek_ok);
    check("mlkem kat dk", dk_ok);
    check("mlkem kat ct", ct_ok);
    check("mlkem kat ss", ss_ok);
    check("mlkem kat decaps", decaps_ok);
    check("mlkem kat reject, first byte", first_ok);
    check("mlkem kat reject, last byte", last_ok);
    check("mlkem kat reject, zero ct", zero_ok);
}

/// Many seeds from one SHAKE128 stream, with all outputs in one digest.
fn chain(check: &mut dyn FnMut(&str, bool)) {
    let mut seeds = Sponge::shake128();
    seeds.absorb(b"mlkem chain");
    let mut all = Sponge::sha3_256();
    for _ in 0..vectors::CHAIN_LEN {
        let mut s = [[0u8; 32]; 3];
        for part in s.iter_mut() {
            seeds.squeeze(part);
        }
        let (ek, dk) = mlkem::keygen_from_seed(&s[0], &s[1]);
        let (mut ct, ss) = mlkem::encaps_from_seed(&ek, &s[2]);
        all.absorb(&ek);
        all.absorb(&dk);
        all.absorb(&ct);
        all.absorb(&ss);
        all.absorb(&mlkem::decaps(&dk, &ct));
        ct[s[0][0] as usize] ^= 1;
        all.absorb(&mlkem::decaps(&dk, &ct));
    }
    let mut out = [0u8; 32];
    all.squeeze(&mut out);
    check("mlkem chain digest", hex::encode(&out) == vectors::CHAIN);
}

fn modulus_check(check: &mut dyn FnMut(&str, bool)) {
    let (ek, dk) = mlkem::keygen();
    let ok = match mlkem::encaps(&ek) {
        Some((ct, ss)) => mlkem::decaps(&dk, &ct) == ss,
        None => false,
    };
    check("mlkem random roundtrip", ok);
    // The last coefficient, in the top 12 bits of bytes 1150 and 1151.
    let mut at_q = ek;
    at_q[1150] = at_q[1150] & 0x0f | 0x10;
    at_q[1151] = 0xd0;
    check("mlkem encaps refuses coefficient q", mlkem::encaps(&at_q).is_none());
    at_q[1150] &= 0x0f;
    check("mlkem encaps accepts coefficient q - 1", mlkem::encaps(&at_q).is_some());
}

fn hooks(check: &mut dyn FnMut(&str, bool)) {
    let rho: [u8; 32] = rng::bytes();
    let (ek, dk) = mlkem::keygen_with_rho(&rng::bytes(), &rho, &rng::bytes());
    let (ct, ss) = mlkem::encaps_from_seed(&ek, &rng::bytes());
    check("mlkem keygen_with_rho roundtrip", ek[EK_LEN - 32..] == rho && mlkem::decaps(&dk, &ct) == ss);

    let d: [u8; 32] = rng::bytes();
    let z: [u8; 32] = rng::bytes();
    let mut input = [3u8; 33];
    input[..32].copy_from_slice(&d);
    let g = hex::encode(&keccak::sha3_512(&input));
    check(
        "mlkem keygen_with_rho matches keygen_from_seed",
        mlkem::keygen_with_rho(&b32(&g[64..]), &b32(&g[..64]), &z) == mlkem::keygen_from_seed(&d, &z),
    );

    let mut hash_ok = true;
    for v in &vectors::HASH_TO_KEY {
        hash_ok &= digest(&mlkem::ek_hash_to_key(&hex::decode(v[0]), &b32(v[1]))) == v[2];
    }
    check("mlkem ek_hash_to_key", hash_ok);

    let x = mlkem::ek_random(&rho);
    let y = mlkem::ek_random(&rho);
    check("mlkem ek_random", x != y && mlkem::ek_is_valid(&x) && x[EK_LEN - 32..] == rho);
    check("mlkem ek_add undoes ek_sub", mlkem::ek_add(&mlkem::ek_sub(&x, &y), &y) == x);
    check("mlkem ek_sub undoes ek_add", mlkem::ek_sub(&mlkem::ek_add(&x, &y), &y) == x);
    let zero = mlkem::ek_sub(&x, &x);
    check("mlkem ek_sub to zero", zero[..EK_LEN - 32] == [0u8; EK_LEN - 32]);
}

/// The receiver learns the key of its choice, and not the other one.
fn oblivious_transfer(b: usize) -> bool {
    let rho: [u8; 32] = rng::bytes();
    let (ek, dk) = mlkem::keygen_with_rho(&rng::bytes(), &rho, &rng::bytes());
    let mut r = [[0u8; EK_LEN]; 2];
    r[1 - b] = mlkem::ek_random(&rho);
    r[b] = mlkem::ek_sub(&ek, &mlkem::ek_hash_to_key(&r[1 - b], &rho));

    let ek0 = mlkem::ek_add(&r[0], &mlkem::ek_hash_to_key(&r[1], &rho));
    let ek1 = mlkem::ek_add(&r[1], &mlkem::ek_hash_to_key(&r[0], &rho));
    let sent = [mlkem::encaps(&ek0).unwrap(), mlkem::encaps(&ek1).unwrap()];

    mlkem::decaps(&dk, &sent[b].0) == sent[b].1 && mlkem::decaps(&dk, &sent[1 - b].0) != sent[1 - b].1
}

pub fn run(check: &mut dyn FnMut(&str, bool)) {
    known_answers(check);
    chain(check);
    modulus_check(check);
    hooks(check);
    check("mlkem toy OT, choice 0", oblivious_transfer(0));
    check("mlkem toy OT, choice 1", oblivious_transfer(1));
}
