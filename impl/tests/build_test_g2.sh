#!/usr/bin/env bash
# Build + run the G2 (SecRestrSub, Alg 10) correctness gate for both variants
# (RSDP small, RSDP(G) fast) at NSHARES = 1, 2, 3.
#
# G2 is a pure share-wise F_z subtraction: no SHAKE, no CSPRNG, no ISW — the
# only extra TU beyond the gadget and test is the masking-randomness source.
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
    local bin="/tmp/tg2_${tag}_d${d}"
    echo "=== build ${tag}  NSHARES=${d} ==="
    "$CC" $CFLAGS \
       -I"$MASK" -I"$MASKED" -I"$REF/include" \
       "${defs[@]}" -DNSHARES=${d} \
       "$MASKED/g2_transitive.c" \
       "$MASK/mask_random.c" \
       "$TESTS/test_g2.c" \
       -o "$bin" -lm
    echo "=== run   ${tag}  NSHARES=${d} ==="
    "$bin"
  done
}

build_run rsdp  -DRSDP  -DCATEGORY_1 -DSIG_SIZE
build_run rsdpg -DRSDPG -DCATEGORY_1 -DSPEED -DNO_TREES=1

echo "=== ALL G2 VARIANTS/SHARES PASSED ==="
