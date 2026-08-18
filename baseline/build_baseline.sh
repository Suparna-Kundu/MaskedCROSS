#!/usr/bin/env bash
# Build the unmasked v2.0 baseline for both maintained variants and emit
# deterministic ground-truth fixtures. Reads Original/ read-only; writes here.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
REF="$HERE/../impl/vendor/cross-v2.0"
SRC=( "$REF/lib/CROSS.c" "$REF/lib/merkle.c" "$REF/lib/seedtree.c" "$REF/lib/csprng_hash.c" \
      "$REF/lib/pack_unpack.c" "$REF/lib/keccakf1600.c" "$REF/lib/fips202.c" "$REF/lib/sign.c" )
mkdir -p "$HERE/bin" "$HERE/fixtures"
CC=${CC:-gcc}
# NOTE: include path contains spaces -> must be a single quoted token, never an unquoted CFLAGS string.
INC="-I$REF/include"

echo "[*] building sdp-1-small (RSDP CAT1 SIG_SIZE)"
$CC -O2 -std=c11 -Wall "$INC" -DRSDP  -DCATEGORY_1 -DSIG_SIZE           "${SRC[@]}" "$HERE/harness.c" -o "$HERE/bin/gt_sdp_small"  -lm
echo "[*] building sdpg-1-fast (RSDPG CAT1 SPEED NO_TREES)"
$CC -O2 -std=c11 -Wall "$INC" -DRSDPG -DCATEGORY_1 -DSPEED -DNO_TREES=1 "${SRC[@]}" "$HERE/harness.c" -o "$HERE/bin/gt_sdpg_fast" -lm

echo "[*] generating ground-truth fixtures (8 vectors each)"
"$HERE/bin/gt_sdp_small"  8 > "$HERE/fixtures/ground_truth_sdp_small.txt"
"$HERE/bin/gt_sdpg_fast"  8 > "$HERE/fixtures/ground_truth_sdpg_fast.txt"
echo "[*] done"
