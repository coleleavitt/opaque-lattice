//! Tests of SHA-512, HMAC, HKDF, BLAKE2b and Argon2id against `vectors_sym`,
//! which were generated from the RustCrypto crates.

use crate::argon2::{argon2id, argon2id_with};
use crate::blake2b::{Blake2b, blake2b};
use crate::hex;
use crate::hkdf;
use crate::hmac::{ct_eq, hmac_sha512};
use crate::sha512::{Sha512, sha512};
use crate::vectors_sym as v;

/// The generator's `pattern`.
fn pattern(len: usize, seed: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for i in 0..len {
        out.push(((i * 7 + seed * 31 + i / 256) % 251) as u8);
    }
    out
}

pub fn run(check: &mut dyn FnMut(&str, bool)) {
    check("sha512 abc", hex::encode(&sha512(b"abc")) == "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f");
    for (len, want) in v::SHA512 {
        check(&format!("sha512 len {}", len), hex::encode(&sha512(&pattern(len, 1))) == want);
    }
    let msg = pattern(1000, 1);
    let mut ok = true;
    for step in [1, 63, 127, 128, 129, 300] {
        let mut s = Sha512::new();
        for part in msg.chunks(step) {
            s.update(part);
        }
        ok &= s.finalize() == sha512(&msg);
    }
    check("sha512 incremental", ok);

    for (key, len, want) in v::HMAC {
        check(&format!("hmac key {} msg {}", key, len), hex::encode(&hmac_sha512(&pattern(key, 2), &pattern(len, 3))) == want);
    }
    check("ct_eq", ct_eq(&msg, &msg.clone()) && ct_eq(&[], &[]) && !ct_eq(&msg, &msg[..999]));
    let mut ok = true;
    for i in [0, 1, 500, 999] {
        for bit in 0..8 {
            let mut other = msg.clone();
            other[i] ^= 1 << bit;
            ok &= !ct_eq(&msg, &other);
        }
    }
    check("ct_eq one bit differs", ok);

    for (salt, ikm, info, len, prk_want, okm_want) in v::HKDF {
        let prk = hkdf::extract(&pattern(salt, 4), &pattern(ikm, 5));
        let okm = hkdf::expand(&prk, &pattern(info, 6), len);
        let ok = hex::encode(&prk) == prk_want && okm.len() == len && hex::encode(&sha512(&okm)) == okm_want;
        check(&format!("hkdf salt {} ikm {} info {} len {}", salt, ikm, info, len), ok);
    }

    for (len, out_len, want) in v::BLAKE2B {
        let mut out = vec![0u8; out_len];
        blake2b(&pattern(len, 7), &mut out);
        check(&format!("blake2b len {} out {}", len, out_len), hex::encode(&out) == want);
    }
    let mut whole = [0u8; 64];
    blake2b(&msg, &mut whole);
    let mut ok = true;
    for step in [1, 127, 128, 129, 300] {
        let mut s = Blake2b::new(64);
        for part in msg.chunks(step) {
            s.update(part);
        }
        let mut out = [0u8; 64];
        s.finalize_into(&mut out);
        ok &= out == whole;
    }
    check("blake2b incremental", ok);

    let rfc = argon2id_with(&[1; 32], &[2; 16], &[3; 8], &[4; 12], 32, 3, 4, 32);
    check("argon2id RFC 9106 5.3", hex::encode(&rfc) == "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659");
    for (pw, salt, m, t, p, out_len, want) in v::ARGON2ID {
        let out = argon2id(&pattern(pw, 8), &pattern(salt, 9), m, t, p, out_len);
        check(&format!("argon2id pw {} salt {} m {} t {} p {} out {}", pw, salt, m, t, p, out_len), hex::encode(&out) == want);
    }
    for (m, t, p, want) in v::KSF {
        let out = argon2id(&pattern(64, 10), b"OPAQUE-Lattice-KSF-Argon2id-v1", m, t, p, 64);
        check(&format!("argon2id KSF m {} t {} p {}", m, t, p), hex::encode(&out) == want);
    }
}
