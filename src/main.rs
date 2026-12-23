//! opaque-lattice, in Rattle.

mod aes;
mod argon2;
mod attacks;
mod blake2b;
mod ct;
mod envelope;
mod gc;
mod gc_oprf;
mod hex;
mod hkdf;
mod hmac;
mod keccak;
mod ksf;
mod mldsa;
mod mlkem;
mod opaque;
mod ot;
mod pool;
mod rng;
mod sha512;
mod tests_gc;
mod tests_mldsa;
mod tests_mlkem;
mod tests_opaque;
mod tests_ot;
mod tests_pool;
mod tests_sym;
mod vectors_gc;
mod vectors_mldsa;
mod vectors_mlkem;
mod vectors_sym;
mod wire;
mod zeroize;

use std::process::ExitCode;

fn check(name: &str, ok: bool, failures: &mut u32) {
    println!("{} {}", if ok { "ok  " } else { "FAIL" }, name);
    if !ok {
        *failures += 1;
    }
}

fn main() -> ExitCode {
    if std::env::args().nth(1).as_deref() == Some("ct") {
        let filter = std::env::args().nth(2).unwrap_or_default();
        return if ct::run(&filter) == 0 { ExitCode::SUCCESS } else { ExitCode::FAILURE };
    }
    let mut failures = 0;
    check("sha3-256 abc", hex::encode(&keccak::sha3_256(b"abc")) == "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532", &mut failures);
    check("sha3-512 empty", hex::encode(&keccak::sha3_512(b"")) == "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26", &mut failures);
    let mut o = [0u8; 32];
    keccak::shake128(b"", &mut o);
    check("shake128 empty", hex::encode(&o) == "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26", &mut failures);
    let mut long = [0u8; 300];
    keccak::shake256(b"abc", &mut long);
    check("shake256 abc", hex::encode(&long[..32]) == "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739", &mut failures);
    let r: [u8; 16] = rng::bytes();
    check("rng", r != [0u8; 16], &mut failures);
    tests_sym::run(&mut |n: &str, ok: bool| check(n, ok, &mut failures));
    tests_mlkem::run(&mut |n: &str, ok: bool| check(n, ok, &mut failures));
    tests_mldsa::run(&mut |n: &str, ok: bool| check(n, ok, &mut failures));
    tests_ot::run(&mut |n: &str, ok: bool| check(n, ok, &mut failures));
    tests_pool::run(&mut |n: &str, ok: bool| check(n, ok, &mut failures));
    tests_gc::run(&mut |n: &str, ok: bool| check(n, ok, &mut failures));
    tests_opaque::run(&mut |n: &str, ok: bool| check(n, ok, &mut failures));
    println!("failures: {}", failures);
    if failures == 0 { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}
