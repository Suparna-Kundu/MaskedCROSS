#!/usr/bin/env bash
# Build + run the masked-SHAKE correctness gate for NSHARES = 1, 2, 3.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
REF="$ROOT/impl/vendor/cross-v2.0"

MASK="$ROOT/impl/masking"
TESTS="$ROOT/impl/tests"

CC=${CC:-gcc}
CFLAGS='-O2 -std=c11 -Wall -Wextra'

for d in 1 2 3; do
  BIN="/tmp/tsha_d${d}"
  echo "=== building NSHARES=${d} ==="
  "$CC" $CFLAGS \
     -I"$MASK" -I"$REF/include" \
     -DNSHARES=${d} \
     "$MASK/sha3_masked.c" \
     "$MASK/mask_random.c" \
     "$TESTS/test_sha3_masked.c" \
     "$REF/lib/fips202.c" \
     "$REF/lib/keccakf1600.c" \
     -o "$BIN" -lm
  echo "=== running  NSHARES=${d} ==="
  "$BIN"
done

echo "=== ALL NSHARES PASSED ==="
