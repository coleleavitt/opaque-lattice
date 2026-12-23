# opaque-lattice

A post-quantum, OPAQUE-style password-authenticated key exchange (aPAKE),
written in [Rattle](https://github.com/anthropics/rattle). Its OPRF is
oblivious and stays secure against malicious clients. Every primitive is
implemented here from scratch: no external crates.

> **Research code.** Nothing here is audited, Rattle itself is a research
> preview, and the build proves memory safety and the correctness of a few
> modules, not security. Do not deploy it.

```bash
rattle-run .                       # build and run every test (~1 s to build)
rattle-run --release .             # the same at -O3, with timings
rattle-run --proved --build-only . # check the proofs: the crate gets a verdict
```

`rattle-run` comes with Rattle's prebuilt toolchain. The sources are `.rt`
files. `src/main.rt` puts them in Rattle's Rust dialect
(`#![dialect(Rust)]`), where overflow and bad indexes panic instead of needing
proofs. A file can opt out with `#![dialect(Rattle)]` and take contracts, with
definitions in `specs/` and proofs in `proofs/`.

The proved build gets a verdict for the whole crate. For Rust-dialect code, that means Rattle proved
there is no undefined behaviour (memory safety, no out-of-bounds access, no
overflow UB). Such code can still panic. These files also have functional
contracts, which the build proves for every input:

| File | What is proved |
|---|---|
| `wipe` | Every element is the default afterwards, and the length is the same |
| `masks` | `ct_eq` is true exactly for equal slices; `select` gives `a` or `b` |
| `sha512` | SHA-512 equals FIPS 180-4's definition (`specs/Sha512.antt`), however the message is split between calls |
| `hmac`, `hkdf` | HMAC-SHA512 and HKDF-SHA512 equal the definitions of RFC 2104 and RFC 5869 (`specs/Hmac.antt`) |
| `wire`, `wire_roundtrip` | Decoding undoes encoding; a wrong tag, short input and trailing bytes are refused |
| `pool_request` | Pool's 12-bit and 4-bit packing, and the whole request, survive a roundtrip |
| `pool_limb` | One limb of Pool, run by both parties, gives `floor((<a, sk> mod Q) / DELTA)`, if the OTs deliver what they should |

`pool_limb` rests on `proofs/PoolCorrect.antt`, which proves the arithmetic for
every `p` and `Δ`. The build also runs the hash specs on published examples, and
proves that SHA-512's constants are the roots of primes that the standard says
they are, so the specs themselves are checked. No contract says anything about secrecy or timing. All other
functional claims rest on the 583 tests.

This started as a Rust crate. That crate's OPRF was not oblivious: it sent
`SHA512(password)`. Its login also accepted anyone without a password
(attack A9, below). This repository replaces both. `research/` keeps the
Rust crate's research notes and Prolog proofs. They describe constructions
that are **not** in this repository; see `research/README.md`.

## Try it: a login over the network

```bash
rattle-run --release --build-only -o opaque-demo .
./opaque-demo demo server 127.0.0.1:7878 ./demo-state &
./opaque-demo demo register 127.0.0.1:7878 alice 'correct horse battery staple'
./opaque-demo demo login    127.0.0.1:7878 alice 'correct horse battery staple'   # ok
./opaque-demo demo login    127.0.0.1:7878 alice 'wrong'                          # failed
```

The server keeps its setup in `demo-state/server.key` (mode 0600) and one
1,345-byte record per user in `demo-state/records/`; it never sees the
password. Both sides print a fingerprint of the session key they derived, so
you can see they agree. An unknown user gets a fake record and fails the
same way as a wrong password. A login sends about 816 kB and receives about
999 kB, and takes about 0.1 s on one machine. This uses the default suite
(garbled-circuit OPRF) with the `owasp_baseline` Argon2id profile. It is a
demo: no TLS, no rate limiting, one connection at a time.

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
| `aesop`, `aesop_ot`, `aesop_cot`, `aesop_prep`, `aesop_garble`, `aesop_zk`, `aesop_circuit`, `kpke`, `gf128`, `sha256`, `shake_block` | AESOP (eprint 2026/3223): authenticated garbling of AES, actively secure, NIST assumptions only; plus its VOPRF variant | the authors' base-OT fixtures (emp-ot), the PRF in the clear |
| `ristretto`, `scalar25519`, `dh_oprf` | ristretto255 (RFC 9496) and OPRF(ristretto255, SHA-512) (RFC 9497) | every RFC 9496 and RFC 9497 A.1.1 vector |
| `cascade` | **The cascade OPRF** (experimental): 2HashDH feeding AESOP | the PRF in the clear |
| `pool` | Pool, an LWR OPRF (CCS 2025), semi-honest only | the PRF in the clear |
| `ksf`, `envelope`, `opaque` | Argon2id stretching, RFC 9807 envelope, registration and login | tests |
| `opaque_legendre`, `opaque_cascade` | The same protocol with the Legendre or the cascade OPRF | tests |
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
  975 kB, do not depend on the password). About 0.34 s for both parties at
  -O3. The paper reports 748 KB and 185 ms; the difference is ML-KEM-768
  base OTs against their Kyber-512, and a slower PRG.
- Assumption: the Legendre PRF with a public prime. It is younger than
  AES. Known 2026 attacks target extension fields and secret primes, not
  this setting. It falls to an attacker with superposition access to the
  function, which an OPRF server does not give.

`opaque_legendre` runs registration and login on it, with the same envelope
and AKE. The digests of OPRF messages 1–6 and 7–9 are bound into the AKE
transcript.

### AESOP (`aesop`)

Cui, Guo, Wang, Yang, Yang, Yu and Zhang, "AESOP: Post-Quantum Oblivious
PRFs from NIST Assumptions" ([eprint 2026/3223](https://eprint.iacr.org/2026/3223),
December 2026). Authenticated garbling of AES with SoftSpokenOT
correlations, leaky ANDs with bucketing, a QuickSilver proof and an actively
secure two-message base OT from K-PKE. **Secure against a malicious client
and a malicious server**, from AES, SHA-3/SHA-256 and ML-KEM's lattice
problem only.

- 774,058 bytes in 12 messages, client first (the paper: 774.7 KB). Messages
  1–8 do not depend on the input; after them 2,740 bytes and a few
  milliseconds remain. About 200 ms for both parties here.
- The predicate-garbling attack now fails: a tampered garbled row is
  caught exactly when a random mask bit is 1, so the client aborts with
  probability 1/2 whatever its input, and it never accepted a wrong output.
- The base OT matches the authors' emp-ot fixtures byte for byte. No full
  AESOP OPRF by the authors was found to compare against.
- `aesop_prep::Params` chooses AES-128 (the paper, NIST category 1) or
  AES-256, the statistical security (the paper's 2^-40, or more), and
  batching. The plain API uses the paper's parameters.
- This is an independent implementation of their protocol, with SHAKE in
  place of fixed-key AES as the random oracle; the 12-message schedule is
  ours and has no proof.
- **AESOP-light** (`Params::LIGHT`, Appendix C): Ascon-PRFShort in 3,584 AND
  gates, and most COTs from silent OT on HQC's quasi-cyclic code
  (`aesop_silent`). 659,932 bytes in 14 messages (the paper: 634.7 KB), about
  400 ms here. The paper describes its silent OT in one paragraph; the
  Half-Tree trees, the Ferret-style check against a cheating sender, 75
  regular errors in each half, and the two extra messages are ours.
  It assumes more than NIST's standards: Ascon-PRFShort as a PRF (its
  permutation is in SP 800-232, the PRF is not), regular-noise decoding for
  HQC's quasi-cyclic code at n = 17,669, and, from our sender check, that
  this still holds when a cheating sender learns one yes/no fact about the
  error positions (the leakage model of Ferret and Wolverine). The base OT
  is still ML-KEM's lattice problem. The protocol suites use full AESOP.

### The Legendre OPRF against a malicious client

The reference implementation of the 2Hash Legendre OPRF builds its subset
VOLEs on libOTe's plain IKNP OT extension, which is semi-honest only, while
Theorem 2 of the paper assumes a maliciously secure subset VOLE. This port
adds the KOS consistency check (`src/ggm.rt`), and the tests in
`src/tests_kos_audit.rt` measure what it does:

- an honest receiver is accepted every time;
- a receiver that changes its columns after computing the check values is
  refused every time;
- a receiver that uses one inconsistent column from the start is refused
  exactly when the server's secret bit for that column is 1 (KOS's allowed
  selective-failure leak), in 200 of 200 runs;
- the server's per-session secret is fresh every session.

A malicious client against the reference can learn one bit of the secret per
session at most, and recovering the key is infeasible regardless: the client
receives 493 Legendre symbols of (key + public offset), each a quadratic
condition, and brute force over 2^255 candidates costs ~5×10^66 years at the
measured 2.7 ms per candidate. The VOLE linear system is under-determined
(128 equations, 129 unknowns), so the key is not pinned down by the VOLE
outputs either. `specs/Legendre.antt` and `proofs/LegendreCorrect.antt`
prove these facts in AnTT.

### The cascade OPRF (`cascade`), experimental

Our composition, from a red-team review of a parallel combiner, building on
Faller, Fischlin, Hardt and Hesse, "Combining Oblivious Pseudorandom
Functions" ([eprint 2025/1084](https://eprint.iacr.org/2025/1084)):

`D = 2HashDH_kd(pw)` (RFC 9497, ristretto255), then
`F(pw) = SHA-512(label, pw, D, AESOP_ka(D))`.

| | AESOP alone | Cascade |
|---|---|---|
| Password privacy against anyone but the real server | AESOP private | AESOP private **or** discrete log hard |
| Server-key security against a malicious client | AESOP secure | AESOP **or** one-more DH secure |
| Cost | AESOP's | **+84 B**, same 12 messages |

AESOP's input is `D`, not the password. If AESOP's privacy fails, through a
bug or recorded traffic plus a later break of ML-KEM, the attacker learns `D`,
which is useless without the server's DH key. Sessions become linkable
through `D`, which is why this is not a UC OPRF (Faller et al.'s objection to
sequential combiners), but in an aPAKE the username links them anyway.

What it is not: a new primitive, or proved. It is a composition of two
published OPRFs whose security argument above is informal; a strong-aPAKE
proof is open. The DH stage is classical and not verifiable (RFC 9497 mode
0): a server that answers it wrongly only makes the login fail. Against a
quantum attacker it is as strong as AESOP, no stronger.

The cascade runs AESOP with AES-256 (about 128 bits of key strength
against Grover) and 2^-40 statistical security, and its server refuses any
other parameters, so a client can neither weaken them nor crash it:

| AESOP parameters | Bytes | Both parties, -O3 |
|---|---|---|
| AES-128, 2^-40 (the paper) | 774 KB | ~195 ms |
| **AES-256, 2^-40 (the cascade)** | **991,424 B** | **267 ms** |
| AES-128, 2^-64 | 1,126 KB | 276 ms |
| AES-256, 2^-64 | 1,484 KB | 388 ms |

The tests check that each key is load-bearing, that a wrong DH answer gives a
wrong output, that weaker parameters are refused, and registration and login
through `opaque_cascade`.

Pool, the Legendre OPRF and AESOP are published constructions (2025–2026);
garbled-circuit OPRFs are folklore. The cascade is our composition of two of
them and is unproved. What this port adds is a working post-quantum aPAKE secure
against malicious clients and, with the Legendre or cascade suites,
malicious servers. The Rust crate had neither.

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
96 ms for client and server together. KE1 is 816 kB, KE2 999 kB,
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
  themselves when dropped. The Keccak sponge wipes its state on drop; the
  permutation's working values are local variables and are not wiped.
  Memory dumps searched for known secrets after each call, taken before the
  permutation was unrolled, showed HMAC, HKDF, Argon2id and ML-KEM key generation clean, and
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
