#!/usr/bin/env bash
# Build + run the G3 (SecExpLift / restriction lift, Alg 11, Thm 15) correctness
# gate for both field variants (RSDP P=127/Z=7, RSDP(G) P=509/Z=127) at
# NSHARES = 1, 2, 3.
#
# G3 needs no reference lib .c files: the ground truth (convert_restr_vec_to_fp,
# RESTR_TO_VAL) and the reduction macros are all header-only in fp_arith.h
# (P=127 uses RESTR_G_TABLE, P=509 the constant-time S&M static inline). Only the
# masking randomness source and the reused G4 SecMult link in.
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
    local bin="/tmp/tg3_${tag}_d${d}"
    echo "=== build ${tag}  NSHARES=${d} ==="
    "$CC" $CFLAGS \
       -I"$MASK" -I"$MASKED" -I"$REF/include" \
       "${defs[@]}" -DNSHARES=${d} \
       "$MASKED/g3_restr_lift.c" \
       "$MASKED/g4_secmult.c" \
       "$MASK/mask_random.c" \
       "$TESTS/test_g3.c" \
       -o "$bin" -lm
    echo "=== run   ${tag}  NSHARES=${d} ==="
    "$bin"
  done
}

build_run rsdp  -DRSDP  -DCATEGORY_1 -DSIG_SIZE
build_run rsdpg -DRSDPG -DCATEGORY_1 -DSPEED -DNO_TREES=1

echo "=== ALL G3 VARIANTS/SHARES PASSED ==="
