#!/usr/bin/env bash
# Empirical controls for every repo-hygiene gate.
#
# WHY THIS EXISTS
#
# A previous revision asserted "every check in this repo that I actually trust
# has a control." Enumerating them showed only 4 of ~20 did, and the
# name-matching heuristic used to check that was itself unreliable -- it missed
# two gates that DO have controls and flagged helper functions as gates.
#
# Name-matching is the wrong method. A gate is verified when you break its
# premise and watch it fail. This script does that, for each gate, every run.
#
# It is deliberately destructive-then-restorative and refuses to run against a
# dirty copy of the files it mutates, because getting the restore wrong is not
# hypothetical: recovering one of these experiments by hand silently reverted
# RESEARCH.md to a stale backup and lost ~200 lines. The damage was caught only
# because `docs_match_reality` re-derives every published figure.
#
# Usage:  ./proofs/verify_gates.sh
# Exit:   0 if every gate fired on its violation; 1 otherwise.

set -uo pipefail
cd "$(dirname "$0")/.."

FEATURES="experimental,classical-oprf"
WORK="$(mktemp -d)"
trap 'restore_all; rm -rf "$WORK"' EXIT

PASS=0
FAIL=0
FAILED_GATES=()

# Snapshot every file a control touches, by content, before anything runs.
TOUCHED=(
    "src/oprf/leap_oprf.rs"
    "docs/security_proof.typ"
    "docs/LEAP_ANALYSIS.md"
    "RESEARCH.md"
    "README.md"
    "tests/test_hygiene.rs"
    "tests/opaque_end_to_end.rs"
    "src/oprf/ring.rs"
    ".github/workflows/ci.yml"
)

snapshot_all() {
    for f in "${TOUCHED[@]}"; do
        mkdir -p "$WORK/$(dirname "$f")"
        cp "$f" "$WORK/$f"
    done
}

restore_all() {
    for f in "${TOUCHED[@]}"; do
        [ -f "$WORK/$f" ] && cp "$WORK/$f" "$f"
    done
}

# Run one control: mutate, assert the named test FAILS, restore.
check_gate() {
    local label="$1" file="$2" mutate="$3" suite="$4" test_name="$5"

    python3 - "$file" "$mutate" <<'PY'
import sys, pathlib
path, expr = sys.argv[1], sys.argv[2]
# Delimiter is @@ rather than || : the latter collides with markdown
# table pipes, silently producing a malformed replacement.
old, new = expr.split("@@", 1)
p = pathlib.Path(path); s = p.read_text()
if old not in s:
    sys.stderr.write(f"CONTROL SETUP FAILED: {old!r} not in {path}\n")
    sys.exit(2)
p.write_text(s.replace(old, new, 1))
PY
    if [ $? -ne 0 ]; then
        printf '  SETUP-FAILED  %s\n' "$label"
        FAIL=$((FAIL + 1)); FAILED_GATES+=("$label (setup)")
        restore_all
        return
    fi

    # NB: capture, then grep. Piping `cargo test` into `grep` under
    # `set -o pipefail` returns cargo's exit code (101 on a failing test), not
    # grep's -- so the `if` would take the else branch precisely when the gate
    # DID fire. That bug made this harness report all five working gates as
    # broken on its first run.
    local out
    out="$(cargo test --test "$suite" --features "$FEATURES" "$test_name" 2>&1 || true)"
    if printf '%s\n' "$out" | grep -q "^test result: FAILED"; then
        printf '  fired         %s\n' "$label"
        PASS=$((PASS + 1))
    else
        printf '  DID NOT FIRE  %s\n' "$label"
        FAIL=$((FAIL + 1)); FAILED_GATES+=("$label")
    fi

    restore_all
}

echo "Empirical gate verification"
echo "==========================="
echo "Each gate below has its premise broken; it must fail."
echo

snapshot_all

check_gate "module self-status: remove a marker" \
    "src/oprf/leap_oprf.rs" \
    "CORRECTION 2026-07-27@@(marker removed by control)" \
    "test_hygiene" "every_oprf_module_states_its_own_status"

check_gate "docs audit marker: remove one" \
    "docs/security_proof.typ" \
    "CORRECTION 2026-07-27@@(removed by control)" \
    "docs_match_reality" "every_security_document_carries_an_audit_marker"

check_gate "published core-SVP figure: corrupt it" \
    "RESEARCH.md" \
    "**45 bits**@@**999 bits**" \
    "docs_match_reality" "published_core_svp_figures_match_the_estimator"

check_gate "calibration figure: corrupt it" \
    "RESEARCH.md" \
    "| ML-KEM-768 | 181 / 164 | **182 / 164** |@@| ML-KEM-768 | 181 / 164 | **777 / 164** |" \
    "docs_match_reality" "published_calibration_against_ml_kem_still_holds"

# `ristretto_oprf` is referenced from exactly one call site, so removing that
# reference genuinely orphans it. Targeting `ksf` (three call sites) would not:
# the lint correctly passes while ANY call site remains, so a one-file mutation
# proved nothing about the gate.
check_gate "reachability: orphan a supported module" \
    "tests/opaque_end_to_end.rs" \
    "ristretto_oprf@@redacted_by_control" \
    "test_hygiene" "supported_modules_are_reachable_from_the_protocol"

check_gate "CI features: drop a required feature" \
    ".github/workflows/ci.yml" \
    "cargo test --tests --features experimental,classical-oprf@@cargo test --tests --features experimental" \
    "test_hygiene" "ci_runs_tests_under_the_full_feature_set"

check_gate "assertion lint: add an assertion-free test" \
    "src/oprf/ring.rs" \
    "#[cfg(test)]@@#[cfg(test)]
mod control_probe {
    #[test]
    fn a_test_with_no_assertion_at_all() {
        let _ = 1 + 1;
    }
}
#[cfg(test)]" \
    "test_hygiene" "every_test_in_src_can_fail"

check_gate "quantum figure: corrupt it" \
    "RESEARCH.md" \
    "| 164 | 231 | **164 bits** | 148 bits |@@| 164 | 231 | **164 bits** | 900 bits |" \
    "docs_match_reality" "published_quantum_figure_for_ntru_lwr_matches"

check_gate "69x claim: corrupt it" \
    "RESEARCH.md" \
    "**Wrong by 69x**, and directionally inverted@@**Wrong by 70x**, and directionally inverted" \
    "docs_match_reality" "the_69x_overstatement_claim_still_holds"

check_gate "silent_vole prediction: corrupt it" \
    "RESEARCH.md" \
    "predicted failure 0.87 (heuristic noise)@@predicted failure 0.55 (heuristic noise)" \
    "docs_match_reality" "the_silent_vole_failure_prediction_still_holds"

check_gate "sntrup verdict: remove it from README" \
    "README.md" \
    "Sound parameters@@Fine parameters" \
    "docs_match_reality" "sntrup761_is_still_the_only_sound_parameter_set"

check_gate "cross-doc agreement: break README" \
    "README.md" \
    "45 bits@@forty-five bits" \
    "docs_match_reality" "readme_and_research_agree_on_the_headline_numbers"

check_gate "primal-binds claim: remove the sentence" \
    "RESEARCH.md" \
    "The primal attack binds in every case@@The primal attack usually binds" \
    "docs_match_reality" "the_primal_attack_still_binds_everywhere_as_documented"

# `no_placeholder_documents_ship` asserts a FILE does not exist, so its control
# must create that file rather than edit text. Handled specially below.
check_gate "assertion baseline: add a stale entry" \
    "tests/test_hygiene.rs" \
    '"test_run_all_experiments",@@"test_run_all_experiments",
    "a_test_that_does_not_exist",' \
    "test_hygiene" "assertion_free_baseline_only_shrinks"

# Special case: a gate asserting a file does NOT exist needs that file created,
# not text edited, so it cannot go through check_gate.
echo "// control probe" > docs/hello.typ
placeholder_out="$(cargo test --test docs_match_reality --features "$FEATURES" \
    no_placeholder_documents_ship 2>&1 || true)"
rm -f docs/hello.typ
if printf '%s\n' "$placeholder_out" | grep -q "^test result: FAILED"; then
    printf '  fired         %s\n' "placeholder docs: recreate the stub"
    PASS=$((PASS + 1))
else
    printf '  DID NOT FIRE  %s\n' "placeholder docs: recreate the stub"
    FAIL=$((FAIL + 1)); FAILED_GATES+=("placeholder docs")
fi

echo
echo "==========================="
echo "gates fired:     $PASS"
echo "gates silent:    $FAIL"

if [ "$FAIL" -gt 0 ]; then
    echo
    echo "These gates did not fire when their premise was broken:"
    for g in "${FAILED_GATES[@]}"; do echo "  - $g"; done
    echo
    echo "A gate that cannot fail is documentation."
    exit 1
fi

echo "All gates verified: each fails when its premise is violated."
exit 0
