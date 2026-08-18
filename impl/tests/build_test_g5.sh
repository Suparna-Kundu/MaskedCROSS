#!/usr/bin/env bash
# Build + run the G5 (SecPubMatVec, Alg 13) correctness gate for both variants
# (RSDP small, RSDPG fast) at NSHARES = 1, 2, 3.
#
# G5 is public-matrix x shared-vector over F_p: applied SHARE-WISE, it needs no
# reference .c objects (fp_vec_by_fp_matrix / fp_dz_norm_synd are static-inline
# in fp_arith.h and compile straight into the test TU) and no CSPRNG.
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
    local bin="/tmp/tg5_${tag}_d${d}"
    echo "=== build ${tag}  NSHARES=${d} ==="
    "$CC" $CFLAGS \
       -I"$MASK" -I"$MASKED" -I"$REF/include" \
       "${defs[@]}" -DNSHARES=${d} \
       "$MASKED/g5_syndrome.c" \
       "$MASK/mask_random.c" \
       "$TESTS/test_g5.c" \
       -o "$bin" -lm
    echo "=== run   ${tag}  NSHARES=${d} ==="
    "$bin"
  done
}

build_run rsdp  -DRSDP  -DCATEGORY_1 -DSIG_SIZE
build_run rsdpg -DRSDPG -DCATEGORY_1 -DSPEED -DNO_TREES=1

echo "=== ALL G5 VARIANTS/SHARES PASSED ==="
