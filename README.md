# opaque-lattice

A post-quantum, OPAQUE-style password-authenticated key exchange (aPAKE),
written in [Rattle](https://github.com/anthropics/rattle). Its OPRF is
oblivious and stays secure against malicious clients. Every primitive is
implemented here from scratch: no external crates.

> **Research code.** Nothing here is audited, Rattle itself is a research
> preview, and the build proves memory safety, not correctness. Do not
> deploy it.

```bash
rattle-run .                       # build and run every test (~1 s to build)
rattle-run --release .             # the same at -O3, with timings
rattle-run --proved --build-only . # check the proofs: the crate gets a verdict
```

`rattle-run` comes with Rattle's prebuilt toolchain. The proved build gets a
verdict for the whole crate. For Rust-dialect code, that means Rattle proved
there is no undefined behaviour (memory safety, no out-of-bounds access, no
overflow UB). A dialect program can still panic, and no functional property
is proved. The functional claims rest on the 219 tests.

This started as a Rust crate. That crate's OPRF was not oblivious: it sent
`SHA512(password)`. Its login also accepted anyone without a password
(attack A9, below). This repository replaces both. `research/` keeps the
Rust crate's research notes and Prolog proofs. They describe constructions
that are **not** in this repository; see `research/README.md`.

## What is here

| Module | What | Checked against |
|---|---|---|
| `keccak` | SHA3-256/512, SHAKE128/256 | FIPS 202 values |
| `sha512`, `hmac`, `hkdf` | SHA-512, HMAC-SHA512, HKDF-SHA512 | `sha2`, `hmac`, `hkdf` |
| `blake2b`, `argon2` | BLAKE2b, Argon2id v1.3 | RFC 9106 vector, `blake2`, `argon2` |
| `mlkem` | ML-KEM-768 (FIPS 203), plus key arithmetic for OT | RustCrypto `ml-kem` |
| `mldsa` | ML-DSA-65 (FIPS 204) | `fips204` |
| `ot` | 1-of-2 OT from ML-KEM (Masny-Rindal), 1-of-N (Naor-Pinkas) | tests |
| `aes`, `gc` | AES-256; a garbled AES-256 circuit (free-XOR, half-gates, Boyar-Peralta S-box) | FIPS 197, `aes` |
| `gc_oprf` | **The protocol's OPRF** | the PRF in the clear |
| `pool` | Pool, an LWR OPRF (CCS 2025), semi-honest only | the PRF in the clear |
| `ksf`, `envelope`, `opaque` | Argon2id stretching, RFC 9807 envelope, registration and login | tests |
| `attacks` | Attacks that the tests expect to succeed (or, for A9, to fail here) | |

`src/vectors_*.rs` were generated from the Rust reference crates named in
the table. The generators are not part of this repository.

## The OPRF

`research/RESEARCH.md` argues that no cheap two-message lattice
OPRF exists, and every lattice OPRF the Rust crate tried was broken. Two constructions from
outside that design space are implemented here.

### Pool (Davidson, Deo, Tremblay Thibault, CCS 2025, eprint 2025/1816)

`F_sk(x) = floor(<H(x), sk> / Δ) mod p` with a binary key, `n = 482`,
`q = 2^12`, `p = 2^8`, sixteen limbs for 128 bits. The server's key bits are
its OT choice bits. Because they never change, the `n · τ` random OTs of
the paper become `n` base OTs of seeds, expanded by counter. The 1-of-Δ OT
needs a fresh choice per evaluation (with a fixed one the server learns
`<a1 − a2, sk> mod Δ` and can link queries).

Measured: 11,840 bytes online per evaluation, matching the paper's 11.9 kB;
296 kB of input-independent preprocessing; 2.2 MB of pairing, once.

**Pool is not usable for an aPAKE.** It is proved secure against
semi-honest parties only, and a malicious client is not bound to
`a = H(x)`. With `a = Σ_k Δ·2^k·e_{i_k}` each 8-bit limb returns 8 key bits,
so **four queries recover the whole key** (`attacks::pool_key_extraction`,
tested). With the key and the envelope that KE2 hands to anyone, every
password guess is offline.

### Garbled-circuit OPRF (`gc_oprf`), used by the protocol

The server garbles `x ↦ AES-256_k(x)` with its per-user key hard-wired. The
client fetches its input labels by ML-KEM OT, evaluates, and outputs
`SHA-512(pw, AES_k(SHA3-256(pw)[..16]))`.

- **Malicious client:** Yao's garbled circuits reveal only the output to
  the evaluator, and the OT gives one label per wire. A cheating client gets
  `AES_k` at one input of its choice per query, which is what an OPRF allows.
- **Client privacy:** the server sees OT requests, pseudorandom under MLWE.
  The input goes through a probe-resistant matrix (`gc::M_INPUT = 344` OTs)
  against selective-failure attacks.
- **Malicious server** garbling another circuit learns one chosen bit of
  `SHA3-256(pw)` per login from acceptance. Only a server holding the record
  and OPRF key can make a client accept, and that server can already grind
  passwords offline.
- **Post-quantum:** ML-KEM, AES-256 (128-bit against Grover), Keccak.
- **Cost:** 815 kB request, 989 kB response (229 kB of it the circuit, the rest
  OT). Garbling 10 ms, evaluating 5 ms at -O3. This is the price of base OTs
  without OT extension; IKNP/KOS extension would cut the OT part to a few kB
  plus 128 base OTs.

Neither construction is new research. Pool is from 2025; garbled-circuit
OPRFs are folklore. What this port adds is a working post-quantum aPAKE that
is secure against malicious clients. The Rust crate did not have one.

## The protocol, and attack A9

The Rust crate's `login.rs` derived the session and MAC keys only from the
KEM exchange with the client's **ephemeral** key, and never used the
client's static key or anything derived from the password. Whoever sends
KE1 can decapsulate KE2 and compute a valid KE3: **a login as any user
without the password.** We confirmed this with a test against the crate's
public API before removing it. Its `envelope::store` also stored the
client's ML-KEM *secret* key as its "public key".

Here (`opaque.rs`):

- The client's ML-KEM key pair is derived from the randomized password and
  the envelope nonce, like RFC 9807's `DeriveDiffieHellmanKeyPair`. The record
  holds the real public key.
- The server encapsulates to the client's ephemeral key **and** to its
  static key, and the keys need both shared secrets.
- The server signs the transcript hash with ML-DSA-65 under the key that the
  envelope authenticates. Both sides confirm with HMACs over a transcript that
  covers both identities, the OPRF messages, the masked response and both
  ciphertexts.

`attacks::original_login_bypass` runs A9 against this protocol and the test
checks that it fails. Removing the static shared secret from the key
derivation makes that test fail.

Measured at -O3, one thread: a full login with the `owasp_baseline` Argon2id
profile is 315 ms for client and server together. KE1 is 816 kB, KE2 997 kB,
KE3 64 B.

## Not carried over from the Rust crate

| Rust module | Why |
|---|---|
| `oprf::hybrid` | Sends `SHA512(pw)`, attack A4. Replaced by `gc_oprf`. |
| `oprf::ristretto_oprf`, `oprf::sealed`, `oprf::suite` | Classical OPRF and the KEM tunnel that existed to protect its transcript. `gc_oprf` is post-quantum by itself, so neither is needed. |
| `experimental` OPRFs (`ntru_*`, `vole_*`, `ring_lpr`, `leap_oprf`, `fast_oprf`, `unlinkable_oprf`, `voprf`, `ot`, `ring`) and `security_proofs.rs` | Broken constructions. `research/` describes them. |
| `cryptanalysis` A1-A8, `analysis` | They attack and measure the modules above. |
| `protocol::session`, `server` feature, benches, `debug-trace` | Wrapper and tooling around the old protocol; Rattle has no axum or criterion. |

Messages are in-memory structs with `wire_len()`; there is no byte encoding
for the protocol messages yet (the garbled circuit has one).

## Known limits

- No constant-time verification beyond reading the source; secrets are not
  zeroized.
- `mlkem::decaps` skips the FIPS 203 hash check of the decapsulation key,
  which is always generated locally here.
- `mldsa` matches final FIPS 204, so it does not interoperate with the old
  Rust crate's default `pqcrypto-dilithium` backend, which was pre-standard.
- No protection against user enumeration (RFC 9807 fake records).

## License

MIT or Apache-2.0, at your option.
