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

`rattle-run` comes with Rattle's prebuilt toolchain. The sources are `.rt`
files. `src/main.rt` puts them all in Rattle's Rust dialect
(`#![dialect(Rust)]`), because no contracts are written yet: overflow and bad
indexes panic instead of needing proofs. Any file can opt out with
`#![dialect(Rattle)]` and take contracts and proofs.

The proved build gets a verdict for the whole crate. For Rust-dialect code, that means Rattle proved
there is no undefined behaviour (memory safety, no out-of-bounds access, no
overflow UB). A dialect program can still panic, and no functional property
is proved. The functional claims rest on the 298 tests.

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
| `mldsa` | ML-DSA-65 (FIPS 204), and `mldsa::legacy` for the pre-standard Dilithium3 of `pqcrypto-dilithium` 0.5 | `fips204`, `pqcrypto-dilithium` |
| `ot` | 1-of-2 OT from ML-KEM (Masny-Rindal), 1-of-N (Naor-Pinkas) | tests |
| `aes`, `gc` | AES-256; a garbled AES-256 circuit (free-XOR, half-gates, Boyar-Peralta S-box) | FIPS 197, `aes` |
| `gc_oprf` | **The protocol's OPRF** | the PRF in the clear |
| `legendre_oprf`, `fp25519`, `ggm`, `softspoken`, `vole_plus`, `quicksilver` | The 2Hash Legendre OPRF (EUROCRYPT 2025), secure against a malicious server too: field arithmetic mod 2^255−19, OT extension with the KOS check, punctured PRFs, small-set VOLE, VOLE+, a Quicksilver proof | the authors' Python and C++, the PRF in the clear |
| `pool` | Pool, an LWR OPRF (CCS 2025), semi-honest only | the PRF in the clear |
| `ksf`, `envelope`, `opaque` | Argon2id stretching, RFC 9807 envelope, registration and login | tests |
| `opaque_legendre` | The same protocol with the Legendre OPRF | tests |
| `wire` | Byte encoding of every protocol message: type tag, length checks, no trailing bytes | tests |
| `zeroize` | Wiping of secrets, and `Secret<N>` that wipes itself on drop | memory scans (see below) |
| `ct` | Timing tests in the style of dudect (Welch's t-test): `rattle-run --release . -- ct [filter]` | |
| `attacks` | Attacks that the tests expect to succeed (or, for A9, to fail here) | |

`src/vectors_*.rt` were generated from the Rust reference crates named in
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
- **Malicious server:** Yao's protocol trusts the garbler. A server can
  garble a circuit that is correct only when the input lies in a set of its
  choice, and learn from each login whether the client accepted. A server
  holding the record can binary-search a dictionary this way:
  `attacks::predicate_garbling` finds a password among 64 words in 6 logins.
  Without a fix, each word costs the attacker one hash, which skips the
  Argon2id stretching OPAQUE relies on. So the protocol stretches the
  password with Argon2id *before* the OPRF too (`ksf::pre_stretch`, salted
  with the credential id). Each word then costs one Argon2id, the same as the
  offline attack such a server already has. The test checks that count.
  What remains: the salt is public, so the work can be done before a
  compromise, and every failed probe is a failed login the user sees. A
  construction secure against a malicious server is the second suite below.
- **Post-quantum:** ML-KEM, AES-256 (128-bit against Grover), Keccak.
- **Cost:** 815 kB request, 992 kB response (229 kB of it the circuit, the rest
  OT). Garbling 10 ms, evaluating 5 ms at -O3. This is the price of base OTs
  without OT extension; IKNP/KOS extension would cut the OT part to a few kB
  plus 128 base OTs.

### 2Hash Legendre OPRF (`legendre_oprf`), the second protocol suite

Bonte, Dinur, Faller and Huguenin-Dumittan, EUROCRYPT 2025
([eprint 2024/450](https://eprint.iacr.org/2024/450)), with parameters from
its section 5.2. `F_K(x) = H2(x, f(H1(x), K))`, where `f` is a sequence of
Legendre symbols mod p = 2^255−19 and `H1` is a slow hash. The server proves
with Quicksilver that it used the key it committed to, so it is **UC-secure
against a malicious server as well as a malicious client**. The
predicate-garbling attack has no counterpart, and no pre-OPRF stretching is
needed.

- Tests: the output equals the PRF in the clear. The deterministic pieces
  match the authors' Python and C++. Six kinds of cheating server make the
  client abort for both passwords alike. A client choosing its own `H1`
  value gets only the PRF value. Breaking each check on purpose fails tests.
- Deviation from the reference: the reference's OT extension (plain IKNP) is
  semi-honest, and a client cheating there could recover the key. This one
  adds the KOS consistency check.
- Cost: nine messages, server first, 981,736 bytes in all (msgs 1–5,
  975 kB, do not depend on the password). About 0.5 s for both parties at
  -O3. The paper reports 748 KB and 185 ms; the difference is ML-KEM-768
  base OTs against their Kyber-512, and a slower PRG.
- Assumption: the Legendre PRF with a public prime. It is younger than
  AES. Known 2026 attacks target extension fields and secret primes, not
  this setting. It falls to an attacker with superposition access to the
  function, which an OPRF server does not give.

`opaque_legendre` runs registration and login on it, with the same envelope
and AKE. The digests of OPRF messages 1–6 and 7–9 are bound into the AKE
transcript.

None of these constructions is new research. Pool and the Legendre OPRF
are from 2025; garbled-circuit OPRFs are folklore. What this port adds is a working post-quantum aPAKE that
is secure against malicious clients. The Rust crate did not have one.

## The protocol, and attack A9

The Rust crate's `login.rs` derived the session and MAC keys only from the
KEM exchange with the client's **ephemeral** key, and never used the
client's static key or anything derived from the password. Whoever sends
KE1 can decapsulate KE2 and compute a valid KE3: **a login as any user
without the password.** We confirmed this with a test against the crate's
public API before removing it. Its `envelope::store` also stored the
client's ML-KEM *secret* key as its "public key".

Here (`opaque.rt`):

- The client's ML-KEM key pair is derived from the randomized password and
  the envelope nonce, like RFC 9807's `DeriveDiffieHellmanKeyPair`. The record
  holds the real public key.
- The server encapsulates to the client's ephemeral key **and** to its
  static key, and the keys need both shared secrets.
- The server signs the transcript hash with ML-DSA-65 under the key that the
  envelope authenticates. Both sides confirm with HMACs over a transcript that
  covers both identities, the OPRF messages, the masked response and both
  ciphertexts.

- An unknown username gets a fake record (RFC 9807 section 10.9), derived
  from the OPRF seed, so KE2 has the same size and shape and the login just
  fails. All fake records share one client key made at setup, so answering
  for an unknown user costs no key generation.

`attacks::original_login_bypass` runs A9 against this protocol and the test
checks that it fails. Removing the static shared secret from the key
derivation makes that test fail.

Measured at -O3, one thread: a full login with the `owasp_baseline` Argon2id
profile, which the client runs twice (before and after the OPRF), takes
117 ms for client and server together. KE1 is 816 kB, KE2 999 kB,
KE3 65 B, as encoded by `wire`.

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

## Side channels and wiping

- **Timing:** `ct` measures, in the style of dudect, each primitive with
  inputs that differ only in secrets: `ct_eq`, HMAC, HKDF, AES, Argon2id's
  data-independent half, ML-KEM decapsulation (valid against rejected
  ciphertexts, fixed against random keys), key generation, garbling,
  evaluation, both OT roles, and the Legendre OPRF (field operations, the
Legendre symbol, OT extension, both parties' message functions). None
exceeded dudect's |t| > 4.5. A
  decapsulation with an early-exit compare, kept as a control, is caught.
  The machine code of `ct_eq` and of the decapsulation compare has no branch
  on secret data.
- **Choices:** the OT receiver selects by masking, not by indexing with the
  choice bit. The client key's matrix seed comes from the public envelope
  nonce, so its variable-time rejection sampling depends on nothing secret.
- **Wiping:** secrets are wiped after use, and key and state types wipe
  themselves when dropped. Memory dumps searched for known secrets after
  each call show HMAC, HKDF, Argon2id and ML-KEM key generation clean, and
  encapsulation and decapsulation leaving only the returned shared secret.

A pass is evidence for one machine and those inputs, not a proof. Rattle
proves no side-channel property.

## Known limits

- The memory scans did not cover AES, the garbled circuit, or debug builds.
  Rattle's overflow checks branch on secret coefficients in ML-KEM; the
  branches checked only guard panics that in-range values never reach.
- `mlkem::decaps` skips the FIPS 203 hash check of the decapsulation key,
  which is always generated locally here.
- `mldsa` and `mldsa::legacy` keys have the same sizes, so the bytes do not
  say which variant a key is. The protocol uses FIPS 204 only.
- The garbled-circuit OPRF is secure against a malicious client, but not
  against a malicious server (see above). The Legendre suite is, at the cost
  of nine OPRF messages and a younger assumption.

## License

MIT or Apache-2.0, at your option.
