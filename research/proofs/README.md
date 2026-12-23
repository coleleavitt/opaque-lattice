# Prolog analyses for NTRU-LWR-OPRF

> **Corrected 2026-07-27.** This file previously claimed "Verified with Scryer
> Prolog" and listed five properties as `✅ Proved`. Both the running and the
> proving claims have now been tested. Results below.

## What is true

These files **do run cleanly under Scryer Prolog**, exactly as documented. Every
one terminates with exit code 0 and prints its report. (An earlier review of
this repository claimed syntax errors; that reviewer ran them under SWI-Prolog,
whose dialect lacks `clpz` and differs on `format`. The claim was wrong and is
withdrawn.)

`mathematical_proofs.pl` and `security_model.pl` contain real logical machinery
-- 13 and 10 rules respectively, with genuine failure paths.

## What was not true (fixed 2026-07-27)

`mathematical_proofs.pl` prints:

> *"These proofs use actual arithmetic computation, not just text.
> Each proof would FAIL if the mathematical property didn't hold."*

That claim is testable. `./mutation_test.sh` perturbs the security parameters
the proofs claim to validate and checks whether the proofs notice.

**Measured kill rate: 100% (21 killed, 0 survived) across all six files.**

> **History, because the number moved three times and two of those were my
> own measurement errors.**
>
> | Revision | Reported | What was actually true |
> |---|---|---|
> | 1 | 25% (1 file) | Correct, but only `ntru_lwr_oprf.pl` was tested |
> | 2 | 26% (5 files) | Correct for the legacy files |
> | 3 | 60% | **Wrong.** A tail-only success grep produced false *kills* |
> | 4 | 45% | Correct again; detector fixed and self-tested |
> | 5 | **100%** | After the files were repaired |
>
> Revision 3 was a detector bug, not a improvement. `mutation_test.sh` now
> self-tests against two known-answer cases and refuses to report a score if it
> misbehaves. Two of the original `security_model.pl` mutants were also
> **equivalent mutants** -- they edited a comment, so no correct test could
> ever kill them. Counting them as survivors was a harness error and they have
> been replaced with mutations of real parameter facts.

| File | Killed / Total | Status |
|---|---:|---|
| `blinding_dichotomy.pl` (reference) | **5 / 5** | Written to demonstrate the standard |
| `ntru_lwr_oprf.pl` | **4 / 4** | Was 1/4; parameter lemmas added |
| `mathematical_proofs.pl` | **3 / 3** | Was already sound |
| `hash_sensitivity.pl` | **3 / 3** | Was 0/3; had zero rules |
| `noise_analysis.pl` | **3 / 3** | Was 0/3; had zero rules |
| `security_model.pl` | **3 / 3** | Was 0/3; had no numeric parameters at all |

Every file now also has a **failure path**. Previously all of them exited `0`
unconditionally, so a failed lemma was indistinguishable from success to any
caller or CI job. Each now ends in `halt(1)` when a lemma does not hold.

## The reference proof

`blinding_dichotomy.pl` is the constructive answer to this file's own
criticism. It mechanises `RESEARCH.md` Theorem 1 and scores **100%**, using
three rules:

1. **Every parameter feeds a concrete value check.** `noise_bound(1522)`,
   `bin_width(2295)`, `correctness_margin(-375)`. Perturb `p`, `q`, `beta`, or
   `p_lwr` and a computed number stops matching, so the run fails. This is the
   whole technique: a proof whose conclusion does not depend on its premises is
   a report.
2. **Conclusions come from predicates that can fail**, never from `format/2`.
   Case 1a *performs* the key recovery by modular division and checks the
   result equals the true key. Case 2 sweeps 59 keys and checks naive
   unblinding fails for every one. Case 3 computes two blindings and checks
   they collide.
3. **`main/0` calls `halt(1)` on failure**, so exit status is meaningful.

It is also explicit about its limits: Case 1b (exponential blinding → discrete
log → Shor) is **cited, not executed**, and the file says so rather than
quietly implying five cases were machine-checked when four were.

Surviving mutants — each one a premise the proof asserts but never checks:

| Mutation | File | Why it should have been caught |
|---|---|---|
| `ring_modulus` 4591 → 7 | `ntru_lwr_oprf` | Absurd modulus; every noise bound broken |
| `ternary_bound` 1 → 4590 | `ntru_lwr_oprf` | Noise spans the whole modulus; LWR correctness false by inspection |
| `ring_degree` 761 → 2 | `ntru_lwr_oprf` | Ring collapses |
| `param_q` 4591 → 7 | `hash_sensitivity` | Bin-width arithmetic invalidated |
| `param_n` 761 → 1 | `hash_sensitivity` | One coefficient |
| `param_p_lwr` 2 → 4591 | `hash_sensitivity` | Bin width collapses to 1; every coefficient flips |
| `param_q` 4591 → 7 | `noise_analysis` | Noise bounds invalidated |
| `param_weight` 286 → 761 | `noise_analysis` | Every coefficient nonzero; not a sparse ternary polynomial |
| `param_p_lwr` 2 → 4591 | `noise_analysis` | As above |
| `q` 4591 → 7 (global) | `security_model` | Whole parameter set replaced |
| `p` 761 → 2 (global) | `security_model` | Whole parameter set replaced |

The `ternary_bound` survivor is the decisive one. Setting the noise bound equal
to the modulus makes the rounding correctness argument false by inspection, and
the proof still announces success.

**Credit where it is due:** `mathematical_proofs.pl` earns its name. It killed
every mutant thrown at it, which means its arithmetic genuinely depends on the
parameters it validates. Its own claim -- *"Each proof would FAIL if the
mathematical property didn't hold"* -- is **true of that file**. It is not true
of the other four, and the claim is printed by the file where it happens to
hold, which is how the whole directory came to be trusted.

So: these files run, and one of them computes something load-bearing. The other
four do not **depend on the parameters whose safety they assert**.



## Structure, measured

| File | `format/2` calls | Rules | Verdict |
|---|---:|---:|---|
| `hash_sensitivity.pl` | 98 | **0** | Print script; no logical content |
| `noise_analysis.pl` | 94 | **0** | Print script; no logical content |
| `ntru_lwr_oprf.pl` | 117 | 3 | Headline proof file; 25% mutation kill rate |
| `security_model.pl` | 71 | 10 | Some real machinery |
| `mathematical_proofs.pl` | 129 | 13 | Most real machinery |

Two files have zero rules. They are `format/2` sequences with a `.pl`
extension.

## Corrected security parameters

| Claim | Previously stated | Measured |
|---|---|---|
| Ring degree p | 761 | 761 ✓ |
| Modulus q | 4591 | 4591 ✓ |
| **Classical security** | **248 bits** | **164 bits** |
| **Quantum security** | ~128 bits | **148 bits** |

Measured by `src/analysis/`, which implements the standard core-SVP primal-uSVP
methodology and calibrates to within 1 bit of the published ML-KEM-768 and
ML-KEM-512 figures. The 248-bit figure has no derivation anywhere in this
repository.

The parameters themselves are **sound** — sntrup761 is a well-studied set and
164/148 is a real security level. Note this measures the distribution the
code samples (uniform ternary), not sntrup761's fixed-weight secrets, which
measure 152. The module borrows NTRU Prime's ring, not its analysis.
The overstatement was in the reporting, not
the choice.

## The claimed results, re-examined

| Property | Previously | Now |
|---|---|---|
| Correctness | ✅ Proved | ⚠️ Holds only with deterministic blinding, which forfeits obliviousness. See `RESEARCH.md` Theorem 1, Case 3. |
| Obliviousness | ✅ Proved | ❌ **False.** `cryptanalysis::attack_offline_dictionary_ntru_lwr` recovers the password from one transcript. |
| Key Recovery Hard | ✅ Proved | ✅ Plausible — no attack found, and the parameters support it. |
| Pseudorandomness | ✅ Proved | ⚠️ **Tested, not proved.** `cryptanalysis::a6_*` finds no bias in the pre-hash rounded vector: P[bit=1]=0.49930, χ²=0.301 (crit 3.841), full 761 bits of entropy. A failed falsification, not a reduction. |
| Protocol Unlinkability | ✅ Proved | ❌ **False against the server.** `cryptanalysis::attack_server_links_sessions`. The Kyber wrapper terminates at the server. |

## The "fundamental tension", corrected

Previously stated:

```
UNLINKABLE ∧ CORRECT is impossible for lattice OPRFs
```

This is refutable in one citation: Albrecht, Davidson, Deo and Smart (PKC 2021)
construct a lattice VOPRF that is both. It costs megabytes per evaluation, which
is why nobody deploys it — but "expensive" and "impossible" are different
claims, and only one of them survives review.

The corrected and stronger statement is `RESEARCH.md` **Theorem 1**, which
covers all four natural blinding operations, including the one this document
never addressed: exponential blinding gives exact unblinding but rests on
discrete log in `R_q^×`, which Shor solves in polynomial time.

## Running

```bash
cargo install scryer-prolog

# Run the analyses
scryer-prolog ntru_lwr_oprf.pl
scryer-prolog noise_analysis.pl
scryer-prolog security_model.pl
scryer-prolog hash_sensitivity.pl
scryer-prolog mathematical_proofs.pl

# Test whether they actually verify anything
./mutation_test.sh
```

## If you want these to be proofs

1. Make every parameter load-bearing. A mutation that falsifies a premise must
   make the run fail. Target a 100% kill rate in `mutation_test.sh`.
2. Replace `format/2`-as-conclusion with predicates that can fail. `✓ Attack
   fails: ...` printed unconditionally establishes nothing.
3. Give `hash_sensitivity.pl` and `noise_analysis.pl` some rules, or rename them
   to `.txt` and stop calling them proofs.
4. `mutation_test.sh` now covers all five files. Keep it that way: any new
   claim added to a proof should come with a mutation that breaks it.
