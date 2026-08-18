#!/usr/bin/env bash
# Build + run the G4 (SecMult, Alg 12, Thm 16 ISW) correctness gate for both
# field variants (RSDP P=127, RSDP(G) P=509) at NSHARES = 1, 2, 3.
#
# G4 needs no reference lib .c files: the ground truth
# (fp_vec_by_fp_vec_pointwise, fp_arith.h) and the reduction macros are all
# header-only (static inline). Only the masking randomness source links in.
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
    local bin="/tmp/tg4_${tag}_d${d}"
    echo "=== build ${tag}  NSHARES=${d} ==="
    "$CC" $CFLAGS \
       -I"$MASK" -I"$MASKED" -I"$REF/include" \
       "${defs[@]}" -DNSHARES=${d} \
       "$MASKED/g4_secmult.c" \
       "$MASK/mask_random.c" \
       "$TESTS/test_g4.c" \
       -o "$bin" -lm
    echo "=== run   ${tag}  NSHARES=${d} ==="
    "$bin"
  done
}

build_run rsdp  -DRSDP  -DCATEGORY_1 -DSIG_SIZE
build_run rsdpg -DRSDPG -DCATEGORY_1 -DSPEED -DNO_TREES=1

echo "=== ALL G4 VARIANTS/SHARES PASSED ==="
