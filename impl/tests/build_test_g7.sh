#!/usr/bin/env bash
# Build + run the G7 (SecFirstResp, Alg 15, Thm 19) correctness gate for both
# field variants (RSDP P=127/Z=7, RSDP(G) P=509/Z=127) at NSHARES = 1, 2, 3.
#
# G7 needs no reference lib .c files: the ground truth
# (fp_vec_by_restr_vec_scaled, fp_dz_norm, RESTR_TO_VAL) and the reduction macros
# are all header-only in fp_arith.h. G7 links its own gadget plus the reused G3
# (SecExpLift) and G4 (SecMult, pulled in by G3) and the masking randomness src.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
REF="$ROOT/impl/vendor/cross-v2.0"

MASK="$ROOT/impl/masking"
MASKED="$ROOT/impl/masked"
TESTS="$ROOT/impl/tests"

CC=${CC:-gcc}
CFLAGS='-O2 -std=c11 -Wall -Wextra'

build_run() {
  local tag="$1"; shift
  local defs=("$@")
  for d in 1 2 3; do
    local bin="/tmp/tg7_${tag}_d${d}"
    echo "=== build ${tag}  NSHARES=${d} ==="
    "$CC" $CFLAGS \
       -I"$MASK" -I"$MASKED" -I"$REF/include" \
       "${defs[@]}" -DNSHARES=${d} \
       "$MASKED/g7_response.c" \
       "$MASKED/g3_restr_lift.c" \
       "$MASKED/g4_secmult.c" \
       "$MASK/mask_random.c" \
       "$TESTS/test_g7.c" \
       -o "$bin" -lm
    echo "=== run   ${tag}  NSHARES=${d} ==="
    "$bin"
  done
}

build_run rsdp  -DRSDP  -DCATEGORY_1 -DSIG_SIZE
build_run rsdpg -DRSDPG -DCATEGORY_1 -DSPEED -DNO_TREES=1

echo "=== ALL G7 VARIANTS/SHARES PASSED ==="
