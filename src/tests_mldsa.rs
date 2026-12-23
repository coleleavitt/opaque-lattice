//! Tests of ML-DSA-65 against vectors from the `fips204` crate.

use crate::hex;
use crate::keccak::{self, Sponge};
use crate::mldsa;
use crate::vectors_mldsa::{KEYS, MANY, REFERENCE_SIGNATURE, SIGNATURES, Z_AT_BOUND};

const HINTS: usize = 3248;
const HINT_COUNTS: usize = 3303;

fn digest(data: &[u8]) -> String {
    hex::encode(&keccak::sha3_256(data))
}

/// The same bytes as the message pattern the vector generator used.
fn pattern(len: usize, start: u8) -> Vec<u8> {
    let mut out = Vec::new();
    for i in 0..len {
        out.push((i as u8).wrapping_mul(7).wrapping_add(start));
    }
    out
}

fn keys(index: usize) -> ([u8; 1952], [u8; 4032]) {
    let seed: [u8; 32] = hex::decode(KEYS[index].0).try_into().unwrap();
    mldsa::keygen_from_seed(&seed)
}

pub fn run(check: &mut dyn FnMut(&str, bool)) {
    for i in 0..KEYS.len() {
        let (pk, sk) = keys(i);
        check(&format!("mldsa keygen, seed {}", i), digest(&pk) == KEYS[i].1 && digest(&sk) == KEYS[i].2);
    }

    for (key, msg_len, ctx_len, rnd, expected) in SIGNATURES {
        let (pk, sk) = keys(key);
        let (msg, ctx) = (pattern(msg_len, 3), pattern(ctx_len, 101));
        let sig = if rnd == 0 {
            mldsa::sign_deterministic(&sk, &msg, &ctx)
        } else {
            let mut m_prime = vec![0, ctx_len as u8];
            m_prime.extend_from_slice(&ctx);
            m_prime.extend_from_slice(&msg);
            mldsa::sign_internal(&sk, &m_prime, &[rnd; 32])
        };
        let name = format!("key {}, message {}, context {}, rnd {}", key, msg_len, ctx_len, rnd);
        check(&format!("mldsa sign, {}", name), digest(&sig) == expected);
        check(&format!("mldsa verify, {}", name), mldsa::verify(&pk, &msg, &ctx, &sig));
    }

    let (pk, sk) = keys(3);
    let mut all = Sponge::sha3_256();
    let mut verified = true;
    for i in 0..MANY.0 {
        let msg = i.to_le_bytes();
        let sig = mldsa::sign_deterministic(&sk, &msg, b"");
        verified &= mldsa::verify(&pk, &msg, b"", &sig);
        all.absorb(&sig);
    }
    let mut all_digest = [0u8; 32];
    all.squeeze(&mut all_digest);
    check("mldsa many signatures", hex::encode(&all_digest) == MANY.1);
    check("mldsa many verifications", verified);

    let msg = b"reference signature";
    let sig: [u8; 3309] = hex::decode(REFERENCE_SIGNATURE).try_into().unwrap();
    check("mldsa verifies the reference signature", mldsa::verify(&pk, msg, b"ctx", &sig));
    check("mldsa rejects another message", !mldsa::verify(&pk, b"reference signaturf", b"ctx", &sig));
    check("mldsa rejects another context", !mldsa::verify(&pk, msg, b"cty", &sig));
    check("mldsa rejects no context", !mldsa::verify(&pk, msg, b"", &sig));
    check("mldsa rejects a long context", !mldsa::verify(&pk, msg, &[0u8; 256], &sig));
    check("mldsa rejects another key", !mldsa::verify(&keys(0).0, msg, b"ctx", &sig));

    let z_at_bound: [u8; 3309] = hex::decode(Z_AT_BOUND).try_into().unwrap();
    check("mldsa rejects z at its bound", !mldsa::verify(&pk, b"z at the bound", b"", &z_at_bound));

    let mut rejects = |name: &str, change: &dyn Fn(&mut [u8; 3309])| {
        let mut bad = sig;
        change(&mut bad);
        check(&format!("mldsa rejects {}", name), bad != sig && !mldsa::verify(&pk, msg, b"ctx", &bad));
    };
    rejects("a flipped bit in the challenge", &|s| s[0] ^= 1);
    rejects("a flipped bit at the challenge's end", &|s| s[47] ^= 128);
    rejects("a flipped bit in z", &|s| s[1000] ^= 1);
    rejects("z out of range", &|s| s[48..51].copy_from_slice(&[0, 0, 0]));
    // These two encode the same hint as before, in a way that is not allowed.
    rejects("hints out of order", &|s| s.swap(HINTS, HINTS + 1));
    rejects("hints with padding that is not 0", &|s| s[HINT_COUNTS - 1] = 1);
    rejects("a repeated hint", &|s| s[HINTS + 1] = s[HINTS]);
    rejects("a hint count above the limit", &|s| s[HINT_COUNTS + 5] = 56);
    rejects("the largest hint count", &|s| s[HINT_COUNTS] = 255);
    rejects("hint counts that decrease", &|s| s[HINT_COUNTS + 1] = 0);
    rejects("a dropped hint", &|s| s[HINT_COUNTS + 5] -= 1);

    let (pk, sk) = mldsa::keygen();
    let first = mldsa::sign(&sk, b"hedged", b"");
    let second = mldsa::sign(&sk, b"hedged", b"");
    check("mldsa hedged signatures differ", first != second);
    check("mldsa hedged signatures verify", mldsa::verify(&pk, b"hedged", b"", &first) && mldsa::verify(&pk, b"hedged", b"", &second));
}
