#!/usr/bin/env bash
# Consolidated correctness suite for the masked CROSS Sign v2.0 implementation.
# Runs: unmasked baseline + KAT verification, every masked gadget unit test
# (recombine == reference, d in {1,2,3}, both variants), and the end-to-end
# byte-diff of the full masked signer against the ground-truth fixtures.
# Deliverable #3 (correctness logs). Run from the workspace root.
set -uo pipefail
cd "$(dirname "$0")"
PASS=0; FAIL=0; LOG="test_results.log"; : > "$LOG"

run() { # name  script...
  local name="$1"; shift
  echo "===== $name =====" | tee -a "$LOG"
  if bash "$@" >>"$LOG" 2>&1; then
    if grep -qiE "FAIL|error:" "$LOG.tmp" 2>/dev/null; then :; fi
    echo "  [OK]   $name" ; PASS=$((PASS+1))
  else
    echo "  [FAIL] $name (see $LOG)"; FAIL=$((FAIL+1))
  fi
}

echo "### Masked CROSS Sign v2.0 — full correctness suite ###"
run "baseline build + fixtures"      baseline/build_baseline.sh
run "KAT verification (SHA-512)"      baseline/verify_kat.sh
run "masked SHAKE (Keccak-f1600)"     impl/tests/build_test_sha3.sh
run "G0 key expansion"                impl/tests/build_test_g0.sh
run "G1.0 masked seed tree"           impl/tests/build_test_g1_0.sh
run "G1 ephemeral sampling"           impl/tests/build_test_g1.sh
run "G2 transitive subtract"          impl/tests/build_test_g2.sh
run "G3 restriction lift"             impl/tests/build_test_g3.sh
run "G4 ISW SecMult"                  impl/tests/build_test_g4.sh
run "G5 syndrome"                     impl/tests/build_test_g5.sh
run "G7 first response"               impl/tests/build_test_g7.sh
run "END-TO-END masked Sign vs baseline" impl/tests/build_test_sign_masked.sh

echo
echo "### SUMMARY: $PASS passed, $FAIL failed  (full log: $LOG) ###"
[ "$FAIL" -eq 0 ] && echo "ALL CORRECTNESS TESTS PASSED" || echo "SOME TESTS FAILED"
exit "$FAIL"
