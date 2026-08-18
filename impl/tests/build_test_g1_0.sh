#!/usr/bin/env bash
# Build + run the G1.0 (MaskedSeedLeaves, Alg 7) correctness gate for both
# variants (RSDP small = GGM trees, RSDPG fast = NO_TREES flat) at NSHARES 1,2,3.
# Ground truth is the CROSS v2.0 reference seed tree (seedtree.c).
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
    local bin="/tmp/tg10_${tag}_d${d}"
    echo "=== build ${tag}  NSHARES=${d} ==="
    "$CC" $CFLAGS \
       -I"$MASK" -I"$MASKED" -I"$REF/include" \
       "${defs[@]}" -DNSHARES=${d} \
       "$MASKED/g1_0_seedtree.c" \
       "$MASKED/masked_gadgets_common.c" \
       "$MASK/sha3_masked.c" \
       "$MASK/mask_random.c" \
       "$REF/lib/seedtree.c" \
       "$REF/lib/csprng_hash.c" \
       "$REF/lib/fips202.c" \
       "$REF/lib/keccakf1600.c" \
       "$TESTS/test_g1_0.c" \
       -o "$bin" -lm
    echo "=== run   ${tag}  NSHARES=${d} ==="
    "$bin"
  done
}

# small / RSDP: GGM binary seed tree (gen_seed_tree + seed_leaves)
build_run rsdp  -DRSDP  -DCATEGORY_1 -DSIG_SIZE
# fast / RSDPG: flat seed_leaves (NO_TREES)
build_run rsdpg -DRSDPG -DCATEGORY_1 -DSPEED -DNO_TREES=1

echo "=== ALL G1.0 VARIANTS/SHARES PASSED ==="
