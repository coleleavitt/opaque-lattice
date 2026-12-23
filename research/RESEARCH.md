# The Blinding Dichotomy: why there is no cheap post-quantum OPRF

**Status:** research note with executable evidence.
**Scope:** everything asserted here is either proved below or measured by code in
this repository. Claims that are neither are marked *conjecture*.

---

## 0. Summary

This project set out to build "a true post-quantum OPAQUE" (`PLAN.md:5`). It did
not, and the interesting part is *why not*. The obstruction is not an
engineering shortfall; it is structural, and it explains why every practical
lattice OPAQUE implementation to date either punts on obliviousness or costs
megabytes per login.

The contribution of this note is threefold:

1. **A precise statement** of the obstruction as an exhaustive case analysis
   over blinding operations (Theorem 1). This is folklore in the lattice-OPRF
   literature -- it is the reason Albrecht-Davidson-Deo-Smart needed heavy
   machinery -- but the repository previously stated it in a form
   (`UNLINKABLE ∧ CORRECT is impossible`) that is refutable in one sentence.
   The corrected statement is not.
2. **Executable evidence** for every branch of the analysis. Five working
   attacks in `src/cryptanalysis/` and a calibrated lattice estimator in
   `src/analysis/` replace narration with measurement.
3. **A positive result** (Theorem 2) that is weaker than "post-quantum OPAQUE"
   but is actually achievable today, and a precise statement of what it does
   and does not buy.

**What was previously claimed, and what is true:**

| Claim | Source | Status |
|---|---|---|
| "true post-quantum OPAQUE" | `PLAN.md:5` | **False.** No obliviousness; see A4. |
| "Argon2id -- Implemented" | `PLAN.md:94` | **Was false.** Now true (`src/ksf.rs`). |
| "Password Obliviousness: Server learns nothing" | `SECURITY_PROOF.md:1.2` | **False** for the shipping path. Analyses a module that is not wired in. |
| "Classical security 248 bits" | `proofs/README.md` | **Overstated.** Core-SVP gives 164. |
| "Quantum security ~128 bits" | `proofs/README.md` | **Roughly right.** Core-SVP gives 148. |
| `n * log2(q/beta)` = 3072 bits | `security_proofs.rs:2417` | **Wrong by 69x**, and directionally inverted. Actual: 45 bits. |
| "UNLINKABLE ∧ CORRECT impossible" | `proofs/README.md` | **Overstated.** True for rounding-based blinding; false in general (ADDS'21). |
| "protocol-level unlinkability via Kyber wrapper" | `proofs/README.md` | **False against the server.** See A5. |

---

## 1. Setting

Let `R_q = Z_q[x]/(f)` be a finite commutative ring, `H` a hash into `R_q`, and
`k ∈ R_q` a server-held key. The target functionality is

```
    F_k(x) = Round_p( k · H(x) )
```

with `Round_p` the coefficient-wise rounding to `p` bins.

We consider **two-message** protocols of the shape

```
    Client → Server :  C = β(H(x), ρ)          β = blinding, ρ = client randomness
    Server → Client :  V = k · C  (+ aux)
    Client outputs  :  Round_p( unblind(V, ρ) )
```

An OPRF must satisfy three properties simultaneously:

- **(C) Correctness.** Two evaluations on the same `x` with the same `k` yield
  the same output.
- **(O) Obliviousness.** The server learns nothing about `x`. In particular no
  offline dictionary attack on the transcript.
- **(Q) Post-quantum security.** (O) survives a quantum adversary.

### 1.1 Formal definitions

The prose above is not precise enough to price an attack against. The following
games make each property falsifiable and give every attack in §6 a concrete
advantage.

**Definition 1 (OPRF syntax).** A two-message OPRF is a tuple
`(KeyGen, Blind, Eval, Finalize)` with

```
    KeyGen(1^λ)        -> (k, pp)
    Blind(pp, x; ρ)    -> (st, C)
    Eval(k, C)         -> V
    Finalize(st, pp, V) -> y
```

and the *ideal* function `F_k(x)` it is meant to realise.

**Definition 2 (Pseudorandomness, `PRF`).** For adversary `A` with oracle access
to either `F_k(·)` or a random function `R(·)`:

```
    Adv^prf_Π(A) = | Pr[A^{F_k}(pp) = 1] - Pr[A^{R}(pp) = 1] |
```

**Definition 3 (Obliviousness / input privacy, `OBL`).** The server is the
adversary. `A` picks `x_0, x_1`, receives `C = Blind(pp, x_b; ρ)` for random
`b`, and outputs a guess `b'`:

```
    Adv^obl_Π(A) = | 2 · Pr[b' = b] - 1 |
```

This is the property OPAQUE depends on. Note it is stated against an adversary
holding `k` and `pp`, because a compromised server holds both.

**Definition 4 (Unlinkability, `LINK`).** `A` receives two blinded messages
`C_1, C_2` produced from either the same input or two independent inputs, and
guesses which:

```
    Adv^link_Π(A) = | 2 · Pr[A guesses correctly] - 1 |
```

**Definition 5 (Output privacy, `OUT`).** The server must not learn `y`. `A` is
the server; it wins by outputting the client's `Finalize` result:

```
    Adv^out_Π(A) = Pr[A(k, pp, C) = Finalize(st, pp, Eval(k, C))]
```

Standard OPRF definitions fold this into obliviousness. It is separated here
because attack A3 breaks it while leaving Definitions 3 and 4 formally
untouched, and because it is the break that destroys the OPAQUE envelope.

**Definition 6 (Correctness error).** For `n` coefficients rounded to `p` bins,

```
    ε_corr = Pr[ Finalize(...) ≠ F_k(x) ]
```

taken over the client's blinding randomness.

### 1.2 Password distributions

Offline-search advantages depend on the password distribution `D`. Write
`H_∞(D) = -log2 max_x Pr[D = x]` for its min-entropy, and let `T` be the number
of offline evaluations the adversary performs. A *dictionary* `W ⊆ supp(D)` of
size `N` costs `T = N` evaluations and succeeds with probability `Pr[x ∈ W]`.

---

## 2. Theorem 1 (Blinding Dichotomy)

> **Theorem 1.** No two-message protocol of the above shape achieves (C), (O),
> and (Q) simultaneously, for any of the four natural instantiations of `β`.

The proof is an exhaustive case analysis. Each case is accompanied by the code
that demonstrates it.

### Case 1a -- Multiplicative blinding, `β(h, r) = r · h`, `r ∈ R_q^×`

Unblinding is exact: `r⁻¹ · (k · r · h) = k · h`. So **(C) holds**.

But a passive observer sees both `C = r·h` and `V = k·r·h`, and

```
    V · C⁻¹ = k
```

The server's key is recovered by one ring division. **Broken classically**, no
quantum computer required. (O) and (Q) both fail.

*This is why the group version of this idea uses exponentiation, not
multiplication.*

### Case 1b -- Exponential blinding, `β(h, r) = h^r` (the 2HashDH analogue)

This is the construction that works classically: `C = h^r`, `V = C^k = h^{rk}`,
client computes `V^{r⁻¹ mod ord} = h^k`. Unblinding is exact, so **(C) holds**,
and **(O) holds** under the assumption that recovering `k` from `(C, C^k)` is
hard.

That assumption is exactly the **discrete logarithm problem in `R_q^×`**. When
`f` is irreducible mod `q`, `R_q ≅ GF(q^p)` and `R_q^×` is a finite cyclic group
of order `q^p − 1`.

Shor's algorithm solves the discrete logarithm problem in any finite abelian
group in polynomial time.

**(Q) fails.** No choice of ring, degree, or modulus repairs this: the very
property that makes unblinding exact -- invertibility of the blinding operation
-- is what supplies the group structure Shor consumes.

> This is the sharpest point in the analysis and the one the repository's prior
> documentation never stated. "Just use multiplicative blinding like 2HashDH"
> is the first thing a reader will propose, and it is precisely wrong.

### Case 2 -- Additive blinding, `β(h, b) = h + b`

`V = k·(h + b) = k·h + k·b`. To recover `k·h` the client must subtract `k·b`.
The client knows `b`; it does not know `k`. The server knows `k`; revealing
`k·b` for client-chosen `b` is a key-recovery oracle (set `b = 1`).

**No two-message unblinding exists.** (C) fails absent additional interaction.

This is exactly the wall `silent_vole_oprf` hits. Its module header now records
the specific form: the server computes reconciliation hints from `V = k·C`, the
client needs hints for `V − W` where `W = r·pk`, and **neither party ever holds
`k·s`**. A hint for a value nobody possesses cannot be transmitted.

### Case 3 -- Noisy additive, password-derived randomness

Set `ρ = f(x)` to restore determinism. Then

```
    C = A·r(x) + e(x) + H(x)
```

is a deterministic, publicly computable function of `x`. **(C) holds.**

But an adversary holding only the public parameters can, for each candidate
`x'`, recompute `C'` and test `C' = C`. **(O) fails catastrophically** -- not
merely linkage, but full password recovery, at one ring multiplication per
guess.

> **Evidence:** `cryptanalysis::attack_offline_dictionary_ntru_lwr`.
> Recovers a 28-character passphrase from a single observed transcript.
> A guard test (`adversary_reimplementation_matches_real_client_exactly`)
> confirms the attack targets the real client bit-for-bit, not a strawman.

### Case 4 -- Noisy additive, fresh randomness

Draw `(r, e)` freshly per session. **(O) holds**: `C` is an LWE sample and hides
`H(x)` statistically. **(Q) holds** under Ring-LWE.

Now `V − W = k·H(x) + η` with `η = k·e − r·e_k` varying per session. Rounding is
stable only if no coefficient sits within `|η|` of a bin boundary. Modelling
`k·H(x)` as uniform mod `q`:

```
    δ      = p · 2|η| / q                (per-coefficient flip probability)
    P[fail] = 1 − (1 − δ)^n              (over n coefficients)
```

**(C) fails** with overwhelming probability for every parameter choice that
keeps `q` small enough for (Q) to hold.

> **Evidence:** `analysis::predicted_failure_probability` and the negative-result
> tests in `silent_vole_oprf`. For `n=256, q=65537, p=8, β=1`:
> predicted failure 0.87 (heuristic noise) to 1.00 (worst case);
> **measured 32/32 sessions disagreed.** Sweeping `p` over `{2,…,256}` never
> drops failure below 0.39, so re-parameterisation cannot rescue it. ∎

### Summary of Theorem 1

| Case | β | (C) | (O) | (Q) | Failure mode |
|---|---|:-:|:-:|:-:|---|
| 1a | `r · h` | ✓ | ✗ | ✗ | `V·C⁻¹ = k`, one division |
| 1b | `h^r` | ✓ | ✓ | **✗** | DL in `R_q^×`; Shor |
| 2 | `h + b` | **✗** | ✓ | ✓ | unblinding needs `k` |
| 3 | `A·r(x)+e(x)+h` | ✓ | **✗** | ✗ | offline dictionary (A1) |
| 4 | `A·r+e+h`, fresh | **✗** | ✓ | ✓ | noise crosses bin boundaries |

---

## 3. What the literature does about it

Theorem 1 constrains *two-message protocols with algebraic unblinding*. The
known escapes all step outside that box, and all of them are expensive:

- **Albrecht, Davidson, Deo, Smart (PKC 2021)**, *Round-Optimal Verifiable
  Oblivious Pseudorandom Functions from Ideal Lattices.* Fresh randomness
  (Case 4) plus a zero-knowledge proof that the noise is small, plus error
  correction with enough slack to absorb the residual. Achieves (C), (O), (Q)
  simultaneously. Communication on the order of megabytes per evaluation.
  **This is the existence proof that "impossible" is the wrong word.**
- **OT-based evaluation.** Obliviousness from oblivious transfer rather than
  algebra, sidestepping the unblinding problem entirely. Theorem 1 does **not**
  cover this route, so it is the honest escape. Cost scales with the number of
  OTs and the protocol is no longer two-message.

  `oprf/ring_lpr.rs` and `oprf/ot.rs` are this repository's attempt at it, and
  **the attempt fails** -- for a reason unrelated to lattices.
  `ot_receiver_setup` generates a decoy keypair and discards the secret key:

  ```text
      let (real_pk,  real_sk)   = generate_kem_keypair();
      let (dummy_pk, _dummy_sk) = generate_kem_keypair();   // discarded
  ```

  Receiver privacy holds and correctness holds, but **sender security rests on
  the receiver voluntarily forgetting `_dummy_sk`**. Nothing binds it to. A real
  1-out-of-2 OT (Bellare-Micali, Naor-Pinkas) derives the second public key so
  that knowing both secret keys is provably infeasible; this one just asks
  nicely. Attack A7 keeps the key and reads both messages, in a setup that is
  byte-indistinguishable from an honest one.

  With one OT per ring coefficient, a malicious client learns the server's
  entire message table and can then evaluate offline -- destroying exactly the
  rate-limiting that makes an OPRF worth having for passwords.
- **Do not use a lattice OPRF.** See Theorem 2.

The correct characterisation of the field is therefore *not* "post-quantum OPRFs
are impossible" but **"post-quantum OPRFs exist and cost three orders of
magnitude more than the classical one, and nobody has closed that gap."** That
gap is the open problem. It is a real one and it is worth working on.

---

## 4. Theorem 2 (PQ transport suffices against harvest-now-decrypt-later)

The practical question is not "can we make the OPRF post-quantum" but "what does
an adversary actually gain from a quantum computer here". The answer is narrower
than it first appears.

> **Theorem 2.** Let `Π` be an OPRF whose obliviousness holds against classical
> adversaries. Run `Π` entirely inside a channel established by an IND-CCA2
> post-quantum KEM. Let `A` be an adversary who passively records traffic at
> time `T` and acquires quantum capability at time `T' > T`.
>
> Then `A` learns nothing about the password beyond what the server already
> learned at time `T`.

**Proof (by simulation).** Construct a simulator `S` that, given only the
*lengths* of the recorded flows and no password, produces a transcript
indistinguishable from the real one to a quantum `A`.

```
    S(1^λ, ℓ_1..ℓ_m):
      for each session i in 1..q_sess:
        (pk_i, _)  <- MLKEM.KeyGen(1^λ)
        (c_i, K_i) <- MLKEM.Encaps(pk_i)        // K_i discarded
        K'_i       <- {0,1}^λ                   // independent uniform key
        out_i      <- AEAD.Enc(K'_i, 0^{ℓ_i})   // encrypt zeros
      return (pk_i, c_i, out_i)_{i=1..q_sess}
```

`S` never touches `x`, `k`, or any OPRF message. Define hybrids `H_0` (real)
through `H_{q_sess}` (fully simulated), where `H_j` replaces the first `j`
sessions' shared secrets with independent uniform keys. Any distinguisher
between `H_{j-1}` and `H_j` yields an IND-CCA2 distinguisher `B_j` against
ML-KEM by embedding the challenge into session `j`. Replacing the plaintext with
zeros is then a reduction to AEAD confidentiality. Summing over the hybrids:

```
    Adv^hndl_Π(A)  ≤  q_sess · ( Adv^ind-cca2_MLKEM(B) + Adv^aead_AEAD(B') )
```

Both terms are assumed negligible against quantum adversaries; §5 measures
ML-KEM-768 at 164-bit quantum core-SVP, so heuristically
`Adv^ind-cca2_MLKEM ≲ 2^{-164}`. With `q_sess ≤ 2^{40}` recorded sessions the
bound is still below `2^{-124}`.

The server's view at time `T` is a fixed random variable and is not enlarged by
`A`'s later capability, so `A` learns nothing beyond it. ∎

**Tightness.** The `q_sess` factor is the standard multi-instance loss and is
not known to be avoidable without a tighter multi-user ML-KEM analysis. It is
harmless at realistic session counts.

**Corollary.** A *classically* secure OPRF inside a post-quantum tunnel is
post-quantum secure against harvest-now-decrypt-later. Obliviousness is only
required to hold *during the online session*, because the server is an online,
interactive party; an adversary who wants to exploit a classical break must do
so live, not retrospectively.

**What Theorem 2 does not give you.** It says nothing about a malicious or
compromised **server**, which terminates the tunnel and sees plaintext. Against
that adversary -- the one OPAQUE is defined against -- the OPRF's own
obliviousness is the only defence, and Theorem 2 does not supply it.

**And it does not apply to `login.rs` as written.** This is a correction to an
over-broad reading I made when adding `oprf::ristretto_oprf`. The theorem's
premise is that the OPRF transcript never reaches a recording adversary. In the
`login.rs` flow that premise is **false**: `KE1` carries
`credential_request.blinded_element` in plaintext, and the ML-KEM encapsulation
there establishes the *session* key -- it does not wrap the OPRF exchange.
`protocol/session.rs` is a separate code path.

So a recorded `login.rs` transcript under `OprfSuite::Ristretto255` gives a
future quantum adversary both `C = r*H2C(x)` and `V = k*C`. One Shor invocation
on `dlog_C(V)` yields `k` from a **single** pair, after which the password falls
to an offline dictionary against the stored record.

> **Evidence:** `cryptanalysis::attack_hndl_ristretto_given_recovered_key`
> (attack A8) executes the post-Shor half and recovers the password. A control
> confirms the attack fails without the key, so the quantum step is load-bearing
> rather than decorative.

`OprfSuite::Ristretto255` used bare therefore trades a live classical break
(A4) for a delayed quantum one -- a real improvement against today's
adversaries, and not what Theorem 2 promises.

**This is now fixed, and wired into the protocol** via
`client_login_start_sealed` / `server_login_respond_sealed` and their
registration counterparts. `src/oprf/sealed.rs` wraps the OPRF exchange in an
ML-KEM-768 envelope (encrypt-then-MAC, tag binding the KEM ciphertext), so the
transcript never appears on the wire and Theorem 2's premise holds:

> **Evidence:** `cryptanalysis::a8_sealed_transcript_leaks_no_oprf_material`
> records all 1280 bytes a passive adversary would capture and confirms that
> neither `C` nor `V` occurs anywhere in them. A control checks the unsealed
> flow does leak both, so the test is not vacuous. Shor has no `(C, V)` pair to
> operate on; ML-KEM-768 must fall first.

The seal does **not** defend against the server, which holds the static KEM
secret and terminates the envelope -- the same limitation as A5. A tunnel
removes the recording adversary; it is not a substitute for an oblivious
primitive. It also requires the client to hold the server's static KEM public
key in advance, which is a genuine deployment requirement rather than an
implementation detail.

This is precisely where the repository's prior "resolution" failed:

> *"Accept OPRF-level linkability, achieve protocol-level unlinkability via
> Kyber AKE encryption wrapper."* — `proofs/README.md`

The wrapper defends against the network adversary. The threat model calls for
defending against the server.

> **Evidence:** `cryptanalysis::attack_server_links_sessions` and
> `attack_server_deanonymises`. `protocol::session::server_handle_oprf`
> decrypts `C` before evaluating it (`session.rs:261`), so the server sees the
> deterministic blinded value and can both link sessions and name the password.

---

## 5. Measured parameter security

`security_proofs.rs:2417` estimated security as `n · log2(q/β)`. That formula is
wrong in magnitude and inverted in direction: increasing `q` at fixed noise makes
Ring-LWE **weaker**, because it widens the gap lattice reduction exploits.

`src/analysis/` implements the standard core-SVP methodology (the "2016
estimate", BKZ priced at `2^{0.292β}` classical / `2^{0.265β}` quantum) for
**both** the primal uSVP attack and the dual distinguishing attack, and reports
the cheaper of the two. Quoting only the primal attack would overstate security
for large modulus-to-noise ratios, which is exactly the regime two of the three
parameter sets sit in.

**Calibration** against published figures, without which the estimator would be
worthless -- and the third point below is the one that mattered:

| Reference | Published | This estimator |
|---|---|---|
| ML-KEM-768 | 181 / 164 | **182 / 164** |
| ML-KEM-512 | 118 / 107 | **119 / 108** |
| sntrup761 | ~153 pre-quantum | **152** |

> **The third calibration point exposed a substantive fact about the
> construction, not just an arithmetic one.**
>
> Two calibration points, both ML-KEM, are two points from one design family
> using one secret distribution. Adding sntrup761 required modelling
> **fixed-weight** ternary secrets -- exactly 286 of 761 coefficients non-zero,
> `Var = w/n = 0.3758`, `sigma = 0.6130` -- which reproduces the published ~153
> to within one bit.
>
> Then the question worth asking: does `ntru_lwr_oprf` actually *sample* that
> distribution? It does not. `ntru_oprf::sample_small` computes
> `byte % 3 -> {-1, 0, 1}` uniformly. There is **no fixed-weight sampler
> anywhere in this crate**.
>
> So the module borrows NTRU Prime's ring parameters `(p, q)` and **not its
> secret distribution**, which means it does not inherit NTRU Prime's security
> analysis either. Both numbers below are correct and they measure different
> objects:
>
> | | sigma | Classical | Quantum |
> |---|---|---|---|
> | sntrup761, the specification | 0.6130 | 152 | 138 |
> | `ntru_lwr_oprf`, the code | 0.8165 | **164** | **148** |
>
> The implementation's uniform secrets happen to be *larger* than sntrup761's,
> so it estimates 12 bits stronger -- but "we use NTRU Prime's ring" is not the
> same claim as "we are sntrup761", and only the second would license citing
> their analysis.
>
> **All six samplers are now measured, not read.** The first version of the
> guard test measured `ntru_oprf` and concluded the other five matched "by
> reading the formula" -- the same substitution of description for measurement,
> committed one revision after diagnosing it. Measured:
>
> | Sampler | measured sigma | model sigma |
> |---|---|---|
> | `ntru_oprf` (ternary) | 0.8166 | 0.8165 |
> | `fast_oprf` (bound 3) | 1.9940 | 2.0000 |
> | `silent_vole_oprf` (beta 1) | 0.8171 | 0.8165 |
> | `unlinkable_oprf` (bound 3) | 2.0090 | 2.0000 |
> | `leap_oprf` (bound 3) | 1.9921 | 2.0000 |
> | `vole_oprf` (bound 1) | 0.8242 | 0.8165 |
>
> Tolerance is 0.05, which is a quarter of the 0.20 gap between uniform and
> fixed-weight ternary, so the check can still distinguish the error it exists
> to catch. Every bit figure published in this document is therefore derived
> from a distribution that was sampled, not one that was assumed.
>
> An intermediate revision of this document reported 152/138 for the
> implementation. That was checking the specification instead of the sampler --
> the precise error this repository exists to catalogue, committed while
> correcting a different instance of it. Both figures are now measured, both
> are asserted in the calibration test, and the parameter set is named
> `UNIFORM ternary` so the distinction is visible at the point of use.

**Results** for the parameter sets this crate instantiates:

| Parameter set | Primal | Dual | **Binding** | Quantum | Verdict |
|---|---|---|---|---|---|
| `fast_oprf` (n=256, q=12289, bound 3) | 45 | 66 | **45 bits** | 41 bits | Breakable on a laptop |
| `silent_vole_oprf` (n=256, q=65537, ternary) | 24 | 36 | **24 bits** | 22 bits | Trivially breakable |
| `vole_oprf` (n=256, q=65537, β=1) | 24 | 36 | **24 bits** | 22 bits | Trivially breakable |
| `unlinkable_oprf` (n=256, q=65537, bound 3) | 33 | 48 | **33 bits** | 30 bits | Trivially breakable |
| `ntru_lwr_oprf` (p=761 q=4591, uniform ternary) | 164 | 231 | **164 bits** | 148 bits | **Sound** |

The primal attack binds in every case, including for the ML-KEM references,
which matches the published analyses and is a second calibration check.

Three observations:

1. **`fast_oprf` is the module `security_proofs.rs` analyses.** Four thousand
   lines of tests certify a construction with 45-bit security while reporting
   3072. The overstatement factor is 69x.
2. **`silent_vole_oprf` is broken twice over** -- 24-bit parameters *and*
   unreachable correctness. Either alone is disqualifying.
3. **`ntru_lwr_oprf` is genuinely sound at the parameter level.** sntrup761 is a
   well-studied ring and 164/148 is a real security level. The construction built
   on top of it is broken (Case 3, attack A1), but the substrate is the right
   choice. *The instinct to move to NTRU Prime was correct.*

---

## 6. The attack suite

`src/cryptanalysis/` -- every test asserts the attack **succeeds**. If one starts
failing, the corresponding construction has been fixed and the attack should be
re-derived, not deleted.

| # | Target | Break | Adversary | Cost | Advantage (Defs 2-5) |
|---|---|---|---|---|---|
| A1 | `ntru_lwr_oprf` | Password recovered from one transcript | NET | `T = N` ring-mults | `Adv^obl = Pr[x ∈ W]`, **→ 1** |
| A1b | `ntru_lwr_oprf` | `r_pk` is a second independent oracle | NET | `T = N` ring-mults | `Adv^obl = Pr[x ∈ W]` |
| A2 | `ntru_lwr_oprf` | `reconcile()` discards the client value | — | `O(1)` | structural; enables A3 |
| A3 | `ntru_lwr_oprf` | Server derives the client's OPRF output | SRV | 0 queries | **`Adv^out = 1`** |
| A4 | `oprf::hybrid` **(shipping)** | `SHA512(pw)` sent in clear | SRV / DB | `T = N` hashes | `Adv^obl = Pr[x ∈ W]`, **→ 1** |
| A5 | `protocol::session` | Server links sessions through the KEM tunnel | SRV | 0 queries | **`Adv^link = 1`** |
| A5b | `protocol::session` | Server labels the link with the password | SRV | `T = N` ring-mults | `Adv^obl = Pr[x ∈ W]` |
| A6 | `ntru_lwr_oprf` | *Attempted* bias in pre-hash vector | — | `1.5·10^5` coeffs | `Adv^prf` not distinguishable; see below |
| A7 | `oprf::ot` / `ring_lpr` | Malicious receiver reads **both** OT messages | malicious client | 0 extra queries | **1-of-2 OT property = 0** |
| A8 | `oprf::ristretto_oprf` in `login.rs` | HNDL: Shor recovers `k` from one plaintext `(C,V)`, then offline dictionary | quantum NET | 1 Shor + `T` guesses | `Adv^obl -> 1` post-quantum |
| A8-fix | `oprf::sealed` | The same attack, **defeated**: no `C` or `V` in 1280 recorded bytes | quantum NET | — | reduces to ML-KEM-768 |

### Concrete advantage bounds

For A1 / A4 / A5b, against a password drawn from `D` with an adversary spending
`T` offline evaluations, the search is *unblinded* -- the adversary recomputes
the honest client's message exactly -- so no cryptographic hardness term enters
at all:

```
    Adv^obl_Π(A_T)  =  Pr[ x ∈ W_T ]      W_T = the T most likely passwords
```

Contrast the same quantity for a *correct* OPRF, where the adversary is confined
to online queries and each guess costs a round trip:

```
    Adv^obl_correct(A_T)  ≤  T / 2^{H_∞(D)}  +  negl(λ)
```

The difference is not a constant factor. In the broken construction `T` counts
offline ring multiplications -- parallel, unobserved, unlimited. In the correct
one `T` counts online, rate-limitable, server-logged authentication attempts.
That is the entire practical content of the word "oblivious".

For A3 and A5 the advantage is exactly `1` with zero queries. These are
structural, not search attacks, so no distribution assumption enters and no
parameter choice mitigates them.

### A6 -- the one attack that failed

`Adv^prf` was probed statistically against the pre-hash rounded vector
`Round_2(k·H(x))`, which is the entire entropy source feeding SHA3-256. Testing
the hashed output would measure SHA3, not the construction.

| Statistic | Measured | Ideal |
|---|---|---|
| `P[bit = 1]` | 0.49930 | 0.50000 |
| χ² (1 d.f.) | 0.301 | < 3.841 at *p* = 0.05 |
| Max per-position bias | 0.135 | — |
| Entropy | 761.0 bits | 761 |

No exploitable bias. **This is a failed falsification, not a proof.**
Establishing Definition 2 requires a reduction, which this repository does not
possess for any of its constructions. A control test
(`a6_control_both_thresholds_are_load_bearing`) confirms the detector can fire:
the balance check trips at `P[1] ≥ 0.52`, the entropy check at `P[1] ≥ 0.9377`.

This entry exists because `proofs/README.md` previously listed Pseudorandomness
as `✅ Proved` with no supporting argument anywhere in the repository. "Tested
and not refuted" is a weaker claim, and it is the true one.

**A2** deserves a note. With `P_LWR = 2` the bins are `{0,1}`, so `bin_diff` is
always `0` or `1`, so the guard `bin_diff <= 1` is a tautology and the branch
always returns `server_bin`. The client loads its own value, rounds it, compares
it, and discards it. Combined with A3, the "OPRF" is a remote procedure call in
which the server computes the answer and sends it.

**A3 is the one that ends the OPAQUE claim.** The randomized password seals the
envelope holding the client's long-term private key. A server that derives it
opens the envelope and impersonates the client to third parties.

---

## 7. What was fixed

- **`src/ksf.rs`** -- RFC 9807 §3.1 key stretching with Argon2id, previously
  claimed as implemented (`PLAN.md:94`) while no call site existed. Now wired
  into `registration.rs` and `login.rs`.
  The RFC applies the KSF to the **OPRF output**, not the raw password:
  `randomized_password = Extract("", oprf_output ‖ Stretch(oprf_output))`.
  This hardens the *server-compromise* dictionary attack. **Measured**
  (`cryptanalysis::a4_cost_ksf_slows_the_offline_search`, release, single
  thread): bare SHA-512 search runs at order **10^6-10^7 guesses/sec**; the
  same search against an Argon2id-hardened value runs at order **10^2
  guesses/sec** — a slowdown of order **10^4-10^5x** (observed 7.2e4 to 8.7e4
  across runs). These are wall-clock figures and vary with machine and load;
  the order of magnitude is the meaningful part, and the test asserts only a
  1000x floor.

  It does **not** repair A4, and this note does not pretend otherwise. The
  server still receives a password-derived value it can grind; the KSF only
  changes how fast the grinding goes.
- **`src/analysis/`** -- calibrated core-SVP estimator replacing the invented
  formula.
- **`src/cryptanalysis/`** -- the attack suite above.
- **`silent_vole_oprf`** -- three tests that asserted properties the module does
  not have, and failed on every run, are now negative results that measure the
  actual failure rate and cross-check it against the analytical prediction.
- **Library `println!`** -- eleven unconditional prints inside `ntru_lwr_oprf`
  crypto paths, now behind `debug-trace`.
- **`proofs/blinding_dichotomy.pl`** -- Theorem 1, mechanised, at a **100%
  mutation kill rate** (5/5). This is the constructive counterpart to the
  criticism of the other Prolog files: making every parameter load-bearing by
  pinning derived quantities to concrete values (`noise_bound(1522)`,
  `bin_width(2295)`, `correctness_margin(-375)`), reaching conclusions through
  predicates that can fail rather than through `format/2`, and calling
  `halt(1)` so exit status means something. Case 1b is explicitly marked
  *cited, not executed* -- Shor is not something a Prolog file can run, and
  saying so beats implying five cases were checked when four were.

  The harness itself now self-tests against two known-answer cases before
  reporting a score, after producing wrong answers twice during development.

  **All six Prolog files were then repaired to the same standard: 21/21
  mutants killed, 100%, up from 4/15.** Each also gained a failure path --
  previously every one exited `0` unconditionally, so a failed lemma was
  invisible to any caller. Two `security_model.pl` mutants turned out to be
  *equivalent mutants* (they edited a comment) and were replaced; counting
  them as survivors had been a harness error, not a file defect.

- **`tests/docs_match_reality.rs`** -- this document is falsifiable too. It
  publishes roughly twenty measured numbers, and nothing checked that any of
  them still matched the code. That is the exact failure catalogued in §0:
  `PLAN.md:94` said "Argon2id -- Implemented" and stayed plausible for months
  while no call site existed; `proofs/README.md` claimed 248 bits with no
  derivation. Each figure here -- 45 / 24 / 164 / 148, the 182-vs-181
  calibration, the 69x overstatement, the 0.87 failure probability -- is now
  re-derived by a test that fails if the prose disagrees. Verified by mutation:
  changing `**164 bits**` to `**999 bits**` fails two tests; changing `69x` to
  `70x` fails one.

- **"Every check has a control" was itself an unverified claim.** Enumerating
  them showed **4 of ~20** did, and the name-matching heuristic used to check
  that was unreliable in both directions -- it missed two gates that do have
  controls and counted helper functions as gates.

  `proofs/verify_gates.sh` replaces name-matching with the empirical test:
  break each gate's premise, require it to fail. **All 15 enforcing gates are
  now covered, 15/15 firing**, wired into CI.

  Extending it from 5 gates to 15 exposed that the weakness found first was
  **systemic, not isolated**. Four `assert_documents` calls checked bare
  numbers -- `"182"`, `"148"`, `"69x"`, `"0.87"` -- each of which occurs two to
  four times in this document, so corrupting the actual table row left every
  one of those checks satisfied. All four now anchor on surrounding context
  (`"**164 bits** | 148 bits"`, `"**Wrong by 69x**"`, `"failure 0.87"`).

  A substring check on a number that appears more than once is not a check, and
  I had written four of them before a control caught the first.

  Two of the new controls were themselves badly designed and had to be fixed
  rather than the gate: mutating one of `ksf`'s three call sites cannot orphan
  it (the lint correctly passes while any remain, so the control targets
  `ristretto_oprf`, which has exactly one), and a gate asserting a file does
  *not* exist needs that file created, not text edited.

  Two process failures in the same turn. The harness's first run reported all
  five working gates as broken: piping `cargo test` into `grep` under
  `set -o pipefail` returns cargo's exit code (101) rather than grep's, so the
  branch inverted precisely when a gate fired. And recovering an earlier manual
  experiment with `git checkout RESEARCH.md || cp /tmp/backup` silently
  restored a stale backup, losing ~200 lines of this document -- caught only
  because `docs_match_reality` re-derives every published figure, and recovered
  from the `cargo package` tarball. That tarball was itself one edit stale,
  which is how this bullet came to be written twice.

- **The exhaustive lint had its own blind spot, and a control found it.**
  Its extension list covered `.rs .md .typ .pl .toml .yml .sh` -- omitting
  `.txt`/`.log` by accident rather than decision. A control (write a violating
  file, confirm failure) showed it fired for `.md` and silently ignored
  identical content in `.txt`. Now **61 files scanned, 0 unaudited**, with the
  two captured `cargo test` transcripts exempted by name and reason.

- **Exhaustive enumeration, finally.** Four turns ended with some version of
  "the space is covered" -- after `docs/`, after bit-numbers, after
  proof-claims, after `src/oprf/`. Each sweep was real and each *scope* was an
  assumption, and each time a later sweep found more.

  `docs_match_reality::no_file_in_the_tree_makes_an_unaudited_security_claim`
  now walks the entire repository: **59 text files, 42 containing claim
  language, 0 unaudited.** A file either has no claim, is a declared source of
  truth, or carries a correction marker; there is no fourth category and no
  directory skipped except build output. It immediately found two more --
  `mathematical_proofs.pl`, whose PROOF 6 was titled "Protocol Unlinkability"
  and concluded the server "cannot determine if the underlying message is the
  same" (it holds the key and decrypts), and `benches/oprf_benchmark.rs`,
  repeating "truly unlinkable" for a module measured at 33 bits.

  PROOF 6 is rescoped rather than deleted: the arithmetic is correct and that
  file is the only one in `proofs/` that scored 100% on mutation testing before
  this audit. What was wrong was the framing -- ciphertext indistinguishability
  against a key-less observer is not unlinkability against the party holding
  the key.

- **Scoping the module sweep to `src/oprf/` was itself an assumption.**
  After every OPRF module was audited, `src/protocol/mod.rs` still opened with
  *"**Protocol-level unlinkability**: Server cannot correlate login sessions"* --
  the claim attack A5 refutes, in the module A5 targets. `session.rs` likewise
  printed `[PASS] Protocol-level unlinkability` from a test that only shows two
  ciphertexts differ, which is true of a network observer and irrelevant to the
  server that decrypts them.

  Both now carry correction headers, added as doc comments only: these are the
  user's uncommitted files and their serialization work was left untouched
  (verified symbol-by-symbol after the edit). The self-status lint now covers
  14 modules rather than the 12 under `src/oprf/`.

- **The shipping module had no warning in its own file.** `oprf::hybrid` is
  the default and the one attack A4 breaks. Its warning appeared in
  `oprf/mod.rs`, `README.md`, this document and `lib.rs` -- everywhere except
  `hybrid.rs`. A reader opening the module directly, which is what `cargo doc`
  and go-to-definition both do, saw a header describing the transmitted value
  as `blinded_element`: a field name asserting a property the code does not
  have, which is plausibly how this survived in the first place.

  Now fixed, and generalised:
  `test_hygiene::every_oprf_module_states_its_own_status` requires each of the
  12 OPRF modules to carry its status in its own file. It immediately caught
  `security_proofs.rs`, the 4000-line "proof" file, which had inline
  corrections but no module-level statement that it analyses a construction the
  protocol never calls. **A warning in the index is not a warning on the
  thing.**

- **Enumerating claim *kinds* found two more unaudited modules.** Sweeping for
  assertive language by category -- impossibility claims, guarantees,
  resistance claims, novelty claims -- surfaced `vole_oprf.rs`, headed
  *"Revolutionary VOLE-based Rounded OPRF - Patent-Worthy Construction"* with a
  Patent Claims section, and `unlinkable_oprf.rs`, claiming to achieve
  *"BOTH unlinkability AND single-evaluation speed"*.

  Neither had been measured. Both were then run through the calibrated
  estimator: `vole_oprf` at **24 bits** classical (the same parameters as its
  successor `silent_vole_oprf`, which fails 32/32 correctness), and
  `unlinkable_oprf` at **33 bits**. A module asserting patent-worthiness and
  "Post-Quantum" at 24 bits is the sharpest version of the pattern this whole
  audit is about, and `unlinkable_oprf`'s headline claim is precisely the pair
  Theorem 1 forbids.

  Both now carry correction headers with measured figures, and both parameter
  sets were added to `analysis::crate_parameter_sets` so the numbers are
  computed rather than asserted.

- **"Enumerate the space" means claim *kinds*, not just files.** Having swept
  the tree for bit-security numbers and declared it covered, a grep for
  `✓ Proven` found `FORMAL_SECURITY_PROOF.typ` carrying a summary table with
  **ten rows** all marked proven -- Obliviousness (refuted by A4), Session
  Unlinkability (refuted by A5), and eight more asserted with no supporting
  argument anywhere in the repository. That table sat directly beneath a
  correction banner added two revisions earlier. The VOLE document likewise
  claimed "Perfect Unlinkability" and "Deterministic Output" together, which is
  exactly the pair Theorem 1 says you cannot have.

  Both tables now state per-property status with an evidence column, and
  `docs_match_reality::no_unqualified_proof_claims_survive` scans 49 files for
  proof assertions, distinguishing backtick-*quoted* citations from bare
  assertions so describing the old claim stays legal while making it does not.

- **The formula had three copies, not one.** After refuting
  `n · log2(q/beta)` and fixing it in `security_proofs.rs`, a repo-wide grep
  found it twice more: inline in `docs/security_proof.typ` computing 3072/1536
  bits *underneath a correction banner I had just added*, and in
  `vole_rounded_oprf_security_proof.typ` computing 3064. Worse,
  `security_proofs.rs::test_quantum_security_parameters` still **asserted**
  `quantum_bits >= 60` where that value was 1536 -- the test passed, and in
  passing certified a 41-bit parameter set. And `fast_oprf.rs:54` documented
  "~128-bit classical, ~64-bit quantum (conservative)" for the same module.

  All corrected in place, with the wrong formula retained struck-through so the
  error stays legible rather than erased. The test now asserts the *measured*
  value and fails if the module ever estimates above 80 bits.
  `docs_match_reality::bit_security_claims_appear_only_in_audited_locations`
  scans all 55 text files in the tree, because a correction banner at the top
  of a file does not correct the numbers inside it.

- **`docs/` audited -- the directory nobody opened.** When `PLAN.md`,
  `SECURITY_PROOF.md` and `proofs/README.md` were corrected, `docs/` was
  skipped simply because it had not come up. It contained, in files that ship
  in the published crate: `security_proof.typ` Theorem 9.1 asserting
  "~128-bit security against quantum adversaries" for the parameter set
  measured at **41 bits quantum**; `FORMAL_SECURITY_PROOF.typ` Theorem 7.1
  claiming ~128/~64 for a set measured at 45/41, with a summary table marking
  Obliviousness `✓ Proven`; and `vole_rounded_oprf_security_proof.typ`
  computing **3064 bits** from `n · log2(q/p)` -- the same invented formula
  refuted in §5, which had been fixed in the Rust source and nowhere else.
  Also `hello.typ`, a literal "Hello World" stub, shipping to consumers.

  All four now carry correction headers with the measured figures; the stub is
  deleted. `docs_match_reality::every_security_document_carries_an_audit_marker`
  enumerates the directory rather than a known list, so a security claim can no
  longer hide in a file nobody thought to open.

- **Suite stability, measured.** 22 consecutive full runs (12 debug, 10
  release), plus single-threaded execution to rule out ordering dependence:
  **zero flakes**. The statistical assertions were then checked for *margin*
  rather than for having passed -- `a6_statistical_thresholds_have_real_margin`
  computes the bit-balance bound's headroom at **15.1 sigma** (observed
  deviation 0.55 sigma, exactly a fair coin) and fails below 6. A threshold set
  1.5 sigma out passes most runs and fails forever after; a suite that flakes
  occasionally is a suite people learn to ignore, which is how a real
  regression gets waved through.

- **`.github/workflows/ci.yml`** -- the gates above now run automatically.
  Building enforcement and not wiring it up would reproduce, one level removed,
  exactly the failure this document catalogues: a check nobody runs is a check
  that does not exist. `mutation_test.sh` also gained a real exit status
  (`MIN_KILL_RATE`, default 100) -- it previously always exited `0`, so CI could
  have printed "kill rate: 26%" and passed.

  Wiring it up surfaced a regression I had introduced: feature-gating the
  experimental OPRFs broke both benches, which import them, so
  `cargo check --all-targets` failed on the default feature set. Fixed with
  `required-features`. Four genuine warnings and two clippy lints in the new
  code were also cleared, and `bench_message_sizes` -- written but never
  registered with criterion, so it had never run -- was wired in.

- **`tests/test_hygiene.rs`** -- the criticism in this document ("proofs that
  cannot fail") applied to this repository's own Rust tests. A lint scans every
  `#[test]` in `src/` and fails the build if one contains no assertion. It found
  **24 tests that could not fail**, including `test_ring_lpr_reduction` (cited
  by name in §0) and, worse, two in the *default* feature surface.

  Two were fixed rather than grandfathered:
  `ntru_lwr_oprf::test_proof_of_noise_instability_with_random_blinding` -- a
  test named "proof", reachable by default, that computed the Theorem 1 Case 4
  result and merely printed it. It now asserts, and reports **10 distinct
  outputs from 10 sessions on the same password**. And
  `silent_vole_oprf::test_server_cannot_unmask`, a security claim that ended in
  an unconditional `println!("[PASS] Server CANNOT unmask password!")`; it now
  asserts that a wrong guess leaves a uniform residual (measured L-inf 32758
  against `q/2 = 32768`), which is the property that denies the server a
  verification oracle.

  The remaining 22 are recorded in an explicit **ratchet**: the baseline may
  shrink, never grow, and a second test fails if a baselined entry gains an
  assertion without being removed from the list. Deleting them to silence the
  lint would have been the dishonest fix.

## 8. What remains broken, deliberately

- **`oprf::hybrid` is still not oblivious**, and remains the default. By
  Theorem 1 no cheap post-quantum fix exists, and inventing one would repeat the
  original error.

  But Theorem 2's route is no longer only a recommendation:
  **`src/oprf/ristretto_oprf.rs` implements it.** A real RFC 9497
  `OPRF(ristretto255, SHA-512)` behind `--features classical-oprf`, with exact
  unblinding, fresh uniform blinding, and 100/100 session correctness --
  against `silent_vole_oprf`'s 0/32. Recommending a fix and not shipping it
  would have reproduced precisely the pattern this document catalogues:
  `PLAN.md` specified a Ring-LPR OPRF and shipped `SHA512(password)`.

  The comparative test `a4_versus_the_fix_same_attack_both_constructions` runs
  one adversary against both: A4 recovers the password from `hybrid` in 19
  guesses and fails against the ristretto construction even when handed the
  correct password. The difference is structural, not parametric -- `hybrid`
  transmits a deterministic function of the input, so it can be recomputed;
  the ristretto blind is uniform and independent of the input, so there is
  nothing to recompute.

  It is **not** post-quantum, and Theorem 1 Case 1b says why that is not
  fixable: the exact invertibility that makes unblinding work is the group
  structure Shor consumes. Use it only inside the ML-KEM tunnel.
- **`fast_oprf` and `silent_vole_oprf` retain broken parameters.** They are
  labelled, measured, and excluded from the default feature set rather than
  quietly re-parameterised, because their failure is the evidence for Theorem 1.

---

## 9. Open problem

> Construct a two-message post-quantum OPRF with communication `o(2^20)` bits per
> evaluation, achieving (C), (O), and (Q).

Theorem 1 says algebraic unblinding cannot get there. ADDS'21 gets there at
megabyte cost. The gap between "megabytes" and "the 64 bytes 2HashDH needs" is
the open problem, and closing it is what a genuine post-quantum OPAQUE requires.

## References

- Bourse, Davidson, et al. / **RFC 9807**, *The OPAQUE Augmented PAKE Protocol.*
- **RFC 9497**, *Oblivious Pseudorandom Functions using Prime-Order Groups.*
- Albrecht, Davidson, Deo, Smart. *Round-Optimal Verifiable Oblivious
  Pseudorandom Functions from Ideal Lattices.* PKC 2021.
- Alkim, Ducas, Pöppelmann, Schwabe. *Post-quantum key exchange -- a new hope.*
  USENIX Security 2016. (core-SVP methodology)
- Bernstein, Chuengsatiansup, Lange, van Vredendaal. *NTRU Prime.* SAC 2017.
- Albrecht et al. *Lattice Estimator.* <https://github.com/malb/lattice-estimator>
- Shor. *Polynomial-Time Algorithms for Prime Factorization and Discrete
  Logarithms on a Quantum Computer.* SIAM J. Comput. 1997.
