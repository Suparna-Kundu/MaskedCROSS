#!/usr/bin/env bash
# Capstone gate: build + run the masked signer and assert signed messages are
# BYTE-IDENTICAL to baseline fixtures under a TEST-ONLY shared-root injection
# path (production keeps SampleSharedSeed root). Also checks reference-verify.
# Both variants (RSDP small / RSDPG fast), NSHARES = 1, 2, 3.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
REF="$ROOT/impl/vendor/cross-v2.0"

MASK="$ROOT/impl/masking"
MASKED="$ROOT/impl/masked"
TESTS="$ROOT/impl/tests"
FIX="$ROOT/baseline/fixtures"

CC=${CC:-gcc}
CFLAGS='-O2 -std=c11 -D_GNU_SOURCE -Wall -Wextra'

MASKED_SRC=(
  "$MASKED/cross_sign_masked.c"
  "$MASKED/cross_keygen_masked.c"
  "$MASKED/g0_key_expansion.c"
  "$MASKED/g1_0_seedtree.c"
  "$MASKED/g1_ephemeral.c"
  "$MASKED/g2_transitive.c"
  "$MASKED/g3_restr_lift.c"
  "$MASKED/g4_secmult.c"
  "$MASKED/g5_syndrome.c"
  "$MASKED/g6_commit.c"
  "$MASKED/g7_response.c"
  "$MASKED/masked_gadgets_common.c"
  "$MASK/sha3_masked.c"
  "$MASK/mask_random.c"
)
REF_SRC=(
  "$REF/lib/CROSS.c"
  "$REF/lib/merkle.c"
  "$REF/lib/seedtree.c"
  "$REF/lib/csprng_hash.c"
  "$REF/lib/pack_unpack.c"
  "$REF/lib/keccakf1600.c"
  "$REF/lib/fips202.c"
  "$REF/lib/sign.c"
)

build_run() {
  local tag="$1"; local fixture="$2"; shift 2
  local defs=("$@")
  for d in 1 2 3; do
    local bin="/tmp/tsign_${tag}_d${d}"
    echo "=== build ${tag}  NSHARES=${d} ==="
    "$CC" $CFLAGS \
       -I"$MASK" -I"$MASKED" -I"$REF/include" \
       "${defs[@]}" -DNSHARES=${d} -DUSE_MASKED \
       "${MASKED_SRC[@]}" "${REF_SRC[@]}" \
       "$TESTS/test_sign_masked.c" \
       -o "$bin" -lm
    echo "=== run   ${tag}  NSHARES=${d} ==="
    "$bin" "$fixture" 8
  done
}

build_run sdp_small  "$FIX/ground_truth_sdp_small.txt"  -DRSDP  -DCATEGORY_1 -DSIG_SIZE
build_run sdpg_fast  "$FIX/ground_truth_sdpg_fast.txt"  -DRSDPG -DCATEGORY_1 -DSPEED -DNO_TREES=1

echo "=== ALL MASKED SIGN VARIANTS/SHARES: byte-identical to baseline + open rc=0 ==="
