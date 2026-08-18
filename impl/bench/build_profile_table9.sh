#!/usr/bin/env bash
# Sign phase breakdown for RSDPG-fast (paper parameter set), d = 2,3.
# Terminal output is the combined tables only.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
REF="$ROOT/impl/vendor/cross-v2.0"
BENCH_INC="$ROOT/impl/vendor/cross-v2.0/bench-include"
MASK="$ROOT/impl/masking"
MASKED="$ROOT/impl/masked"
BENCH="$ROOT/impl/bench"
OUT="${OUT:-/tmp/cross_profile_table9}"
mkdir -p "$OUT"

CC=${CC:-gcc}
NUM_ITERS=${NUM_ITERS:-10}
ONLY_D=${ONLY_D:-}

BASE_CFLAGS="-O3 -march=native -std=c11 -D_GNU_SOURCE -Wall -DPROFILE_MASKED -DNUM_ITERS=${NUM_ITERS}"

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
  "$BENCH/profile_accum.c"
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

PHASES=(G0_expand G1_0_seedtree G1_ephemeral G2_subtract G3_lift G4_secmult
        G5_syndrome G6_commit G7_response public_FS_merkle G8_reveal
        accounted_sum sign_wall)
CONVS=(B2A_Fz B2A_Fp SecA2B_Fz SecA2B_Fp)

field() { echo "$1" | tr ' ' '\n' | grep "^$2=" | cut -d= -f2; }

declare -A ROW

build_run() {
  local d="$1"
  if [[ -n "$ONLY_D" && "$ONLY_D" != "$d" ]]; then return 0; fi
  local bin="$OUT/profile_t9_rsdpg_fast_d${d}"
  local log="$OUT/profile_t9_rsdpg_fast_d${d}.txt"
  if ! "$CC" $BASE_CFLAGS -DNSHARES="$d" \
    -I"$BENCH_INC" -I"$BENCH" -I"$MASK" -I"$MASKED" -I"$REF/include" \
    -DRSDPG -DCATEGORY_1 -DSPEED -DNO_TREES=1 \
    "${MASKED_SRC[@]}" "${REF_SRC[@]}" "$BENCH/profile_table9.c" \
    -o "$bin" -lm 2>"$OUT/build_rsdpg_fast_d${d}.log"
  then
    echo "BUILD FAILED — see $OUT/build_rsdpg_fast_d${d}.log" >&2
    cat "$OUT/build_rsdpg_fast_d${d}.log" >&2
    exit 1
  fi
  local line
  line="$("$bin" | tee "$log" | grep '^RESULT ')"
  ROW["$d"]="$line"
}

for d in 2 3; do
  build_run "$d"
done

print_col() {
  local d="$1" key="$2"
  field "${ROW[$d]}" "$key"
}

printf '\nSign profile  RSDPG-fast  NUM_ITERS=%s  (mean kCycles / Sign)\n' "$NUM_ITERS"
printf '\n%-20s %12s %12s\n' "phase" "d=2" "d=3"
printf '%-20s %12s %12s\n' "--------------------" "------------" "------------"
for key in "${PHASES[@]}"; do
  printf '%-20s %12s %12s\n' "$key" \
    "$(print_col 2 "$key")" "$(print_col 3 "$key")"
done

printf '\n%-20s %12s %12s\n' "nested (not additive)" "d=2" "d=3"
printf '%-20s %12s %12s\n' "--------------------" "------------" "------------"
for key in "${CONVS[@]}"; do
  printf '%-20s %12s %12s\n' "$key" \
    "$(print_col 2 "$key")" "$(print_col 3 "$key")"
done
echo
