use crate::fp25519::{self, Fe};
use crate::{hex, keccak, legendre_oprf as lo, vectors_legendre as v};

fn fe_hex(s: &str) -> Fe {
    Fe::from_bytes(&hex::decode(s).try_into().unwrap())
}

pub fn run(check: &mut dyn FnMut(&str, bool)) {
    let mut ok = true;
    for (a, b, sum, diff, prod, inv, leg) in v::FIELD.iter() {
        let (a, b) = (fe_hex(a), fe_hex(b));
        ok &= hex::encode(&a.add(&b).to_bytes()) == *sum;
        ok &= hex::encode(&a.sub(&b).to_bytes()) == *diff;
        ok &= hex::encode(&a.mul(&b).to_bytes()) == *prod;
        ok &= hex::encode(&a.invert().to_bytes()) == *inv;
        ok &= a.legendre() == *leg;
    }
    check("fp25519 add, sub, mul, invert and Legendre match the vectors", ok);

    let mut ok = true;
    let mut seen = [false; 3];
    for i in 0..40u64 {
        let x = if i == 0 { Fe::zero() } else { Fe::random() };
        let (e, s) = x.legendre_with_s();
        ok &= x.mul(&s.square()).ct_eq(&fp25519::encode_symbol(e)) == 1;
        seen[match e { 0 => 0, 1 => 1, _ => 2 }] = true;
    }
    check("fp25519 x * s^2 = E(Legendre(x)) for 0, squares and non-squares", ok && seen == [true; 3]);

    let off = lo::offsets();
    let mut ok = off.len() == lo::LEVAL + lo::LCOM;
    for (i, h) in v::OFFSETS.iter() {
        ok &= hex::encode(&off[*i].to_bytes()) == *h;
    }
    check("legendre offsets match the vectors", ok);
    check("legendre H1 matches the vectors", hex::encode(&lo::h1(b"").to_bytes()) == v::H1_EMPTY && hex::encode(&lo::h1(b"hunter2").to_bytes()) == v::H1_HUNTER2);

    let mut seed = [0u8; 64];
    for i in 0..64 {
        seed[i] = i as u8;
    }
    let key = lo::derive_key(&seed, b"alice");
    check("legendre derive_key matches the vectors", hex::encode(&key.k.to_bytes()) == v::KEY_ALICE);
    check("legendre fpub matches the vectors", hex::encode(&keccak::sha3_256(&lo::fpub(&key))) == v::FPUB_ALICE_SHA3);
    check("legendre PRF in the clear matches the vectors", hex::encode(&lo::eval(&key, b"hunter2")) == v::EVAL_ALICE_HUNTER2);
}
