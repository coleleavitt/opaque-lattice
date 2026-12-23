#!/usr/bin/env bash
# Mutation testing for the Prolog proofs.
#
# A proof that reports success regardless of its inputs is a report generator,
# not a proof. This script perturbs the security parameters the proofs claim to
# validate and checks whether the proof notices.
#
# A surviving mutant means: the proof printed "VERIFIED" while the property it
# claims to verify was false.
#
# Usage:  ./mutation_test.sh
# Requires: scryer-prolog  (cargo install scryer-prolog)

set -uo pipefail
cd "$(dirname "$0")"

if ! command -v scryer-prolog >/dev/null 2>&1; then
    echo "scryer-prolog not found; install with: cargo install scryer-prolog" >&2
    exit 127
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

KILLED=0
SURVIVED=0
SURVIVORS=()

# A mutant is "killed" if the proof either fails to run to completion or stops
# claiming success. It "survives" if it still prints a success banner.
check_mutant() {
    local src="$1" expr="$2" label="$3"
    cp "$src" "$WORK/m.pl"
    sed -i "$expr" "$WORK/m.pl"

    local out code
    out="$(timeout 60 scryer-prolog "$WORK/m.pl" </dev/null 2>&1)"
    code=$?

    # A mutant is KILLED when the proof stops claiming success. Checked in
    # order of reliability, because the two obvious heuristics are each wrong
    # on their own:
    #
    #   * grepping the WHOLE transcript for a success word reports false
    #     SURVIVORS, because a partially-failing proof may print "[PROVED]"
    #     for earlier lemmas before hitting the broken one.
    #   * grepping only the LAST few lines reports false KILLS, because some
    #     files print their banner above a box-drawing footer.
    #
    # Exit status and explicit failure text are unambiguous, so they are
    # consulted first; the loose success grep is only the fallback.
    if [ "$code" -ne 0 ]; then
        printf '  killed    %s\n' "$label"
        KILLED=$((KILLED + 1))
    elif printf '%s\n' "$out" | grep -q "Warning: initialization"; then
        printf '  killed    %s\n' "$label"
        KILLED=$((KILLED + 1))
    elif printf '%s\n' "$out" | grep -qiE "PROOF FAILED|REFUTED"; then
        printf '  killed    %s\n' "$label"
        KILLED=$((KILLED + 1))
    elif printf '%s\n' "$out" | grep -qiE "VERIFIED|COMPLETE|PROVED|SUCCESS"; then
        printf '  SURVIVED  %s\n' "$label"
        SURVIVED=$((SURVIVED + 1))
        SURVIVORS+=("$src: $label")
    else
        printf '  killed    %s\n' "$label"
        KILLED=$((KILLED + 1))
    fi
}

# ---------------------------------------------------------------------------
# Detector self-test.
#
# This harness produced wrong answers twice during development -- once with
# false SURVIVORS (whole-transcript grep) and once with false KILLS (tail-only
# grep). A detector that cannot be trusted makes every number below worthless,
# so it is now checked against two cases with known answers before use.
# ---------------------------------------------------------------------------
selftest() {
    local before_k=$KILLED before_s=$SURVIVED rc=0

    # (a) A no-op mutation must SURVIVE: nothing was changed, so a correct
    #     detector has nothing to detect.
    check_mutant blinding_dichotomy.pl 's/__no_such_token__/x/' \
        "[selftest] no-op mutation must survive" >/dev/null
    if [ "$SURVIVED" -ne $((before_s + 1)) ]; then
        echo "SELFTEST FAILED: a no-op mutation was reported as killed" >&2
        rc=1
    fi

    # (b) A real mutation of the reference proof must be KILLED.
    before_k=$KILLED
    check_mutant blinding_dichotomy.pl 's/ring_degree(761)\./ring_degree(3)./' \
        "[selftest] real mutation must be killed" >/dev/null
    if [ "$KILLED" -ne $((before_k + 1)) ]; then
        echo "SELFTEST FAILED: a real mutation was reported as surviving" >&2
        rc=1
    fi

    # Self-test results must not pollute the reported score.
    KILLED=0
    SURVIVED=0
    SURVIVORS=()

    if [ "$rc" -ne 0 ]; then
        echo "Detector is unreliable; refusing to report a score." >&2
        exit 2
    fi
    echo "detector self-test: ok (no-op survives, real mutation killed)"
    echo
}

echo "Mutation testing the Prolog proofs"
echo "=================================="
echo
selftest
echo
echo "ntru_lwr_oprf.pl"
check_mutant ntru_lwr_oprf.pl 's/ring_modulus(4591)\./ring_modulus(7)./' \
    "modulus 4591 -> 7 (absurd; breaks every noise bound)"
check_mutant ntru_lwr_oprf.pl 's/ring_modulus(4591)\./ring_modulus(999983)./' \
    "modulus 4591 -> 999983"
check_mutant ntru_lwr_oprf.pl 's/ternary_bound(1)\./ternary_bound(4590)./' \
    "ternary bound 1 -> 4590 (noise spans the whole modulus)"
check_mutant ntru_lwr_oprf.pl 's/ring_degree(761)\./ring_degree(2)./' \
    "degree 761 -> 2"

echo
echo "hash_sensitivity.pl"
check_mutant hash_sensitivity.pl 's/param_q(4591)\./param_q(7)./' \
    "modulus 4591 -> 7"
check_mutant hash_sensitivity.pl 's/param_n(761)\./param_n(1)./' \
    "coefficient count 761 -> 1"
check_mutant hash_sensitivity.pl 's/param_p_lwr(2)\./param_p_lwr(4591)./' \
    "LWR modulus 2 -> 4591 (bin width collapses to 1)"

echo
echo "noise_analysis.pl"
check_mutant noise_analysis.pl 's/param_q(4591)\./param_q(7)./' \
    "modulus 4591 -> 7"
check_mutant noise_analysis.pl 's/param_weight(286)\./param_weight(761)./' \
    "ternary weight 286 -> 761 (every coefficient nonzero)"
check_mutant noise_analysis.pl 's/param_p_lwr(2)\./param_p_lwr(4591)./' \
    "LWR modulus 2 -> 4591"

echo
echo "mathematical_proofs.pl"
check_mutant mathematical_proofs.pl 's/^q(4591)\./q(7)./' \
    "modulus 4591 -> 7"
check_mutant mathematical_proofs.pl 's/^p(761)\./p(1)./' \
    "degree 761 -> 1"
check_mutant mathematical_proofs.pl 's/^p_lwr(2)\./p_lwr(4591)./' \
    "LWR modulus 2 -> 4591"

echo
echo "security_model.pl"
# NOTE: earlier revisions mutated 4591/761 globally, but this file mentioned
# those numbers only inside a comment -- an *equivalent mutant*, which no
# correct test can kill. Reporting them as survivors was a harness error.
# Real parameter facts now exist and are mutated instead.
check_mutant security_model.pl 's/sm_ring_modulus(4591)\./sm_ring_modulus(7)./' \
    "modulus 4591 -> 7"
check_mutant security_model.pl 's/sm_ring_degree(761)\./sm_ring_degree(2)./' \
    "degree 761 -> 2"
check_mutant security_model.pl 's/sm_lwr_modulus(2)\./sm_lwr_modulus(4591)./' \
    "LWR modulus 2 -> 4591"

echo
echo "blinding_dichotomy.pl  (reference proof -- target 100%)"
check_mutant blinding_dichotomy.pl 's/ring_modulus(4591)\./ring_modulus(7)./' \
    "modulus 4591 -> 7"
check_mutant blinding_dichotomy.pl 's/ring_modulus(4591)\./ring_modulus(999983)./' \
    "modulus 4591 -> 999983"
check_mutant blinding_dichotomy.pl 's/ring_degree(761)\./ring_degree(2)./' \
    "degree 761 -> 2"
check_mutant blinding_dichotomy.pl 's/ternary_bound(1)\./ternary_bound(4590)./' \
    "ternary bound 1 -> 4590"
check_mutant blinding_dichotomy.pl 's/lwr_modulus(2)\./lwr_modulus(4591)./' \
    "LWR modulus 2 -> 4591"

echo
echo "=================================="
TOTAL=$((KILLED + SURVIVED))
if [ "$TOTAL" -gt 0 ]; then
    RATE=$((100 * KILLED / TOTAL))
else
    RATE=0
fi
echo "killed:   $KILLED"
echo "survived: $SURVIVED"
echo "kill rate: ${RATE}%"

if [ "$SURVIVED" -gt 0 ]; then
    echo
    echo "Surviving mutants (proof claimed success on a false premise):"
    for s in "${SURVIVORS[@]}"; do
        echo "  - $s"
    done
    echo
    echo "Each survivor is a property the proof does not actually check."
fi

# ---------------------------------------------------------------------------
# Exit status is a GATE.
#
# This previously always exited 0, which made it a report rather than a check:
# CI could run it, print "kill rate: 26%", and pass. The whole point of the
# exercise is that a measurement nobody acts on is the same failure mode as a
# proof that cannot fail.
#
# MIN_KILL_RATE is a ratchet. It may be raised, never lowered.
# ---------------------------------------------------------------------------
MIN_KILL_RATE="${MIN_KILL_RATE:-100}"

echo
if [ "$RATE" -lt "$MIN_KILL_RATE" ]; then
    echo "GATE FAILED: kill rate ${RATE}% is below the required ${MIN_KILL_RATE}%."
    echo "A surviving mutant means a proof asserted something it never checked."
    exit 1
fi

echo "GATE PASSED: kill rate ${RATE}% >= ${MIN_KILL_RATE}%."
exit 0
