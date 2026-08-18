#!/usr/bin/env bash
# Masked-vs-unmasked Sign overhead for RSDPG-fast (paper parameter set).
# Terminal output is the ρ table only. Full RESULT lines: /tmp/cross_bench/results.txt
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
REF="$ROOT/impl/vendor/cross-v2.0"
BENCH_INC="$ROOT/impl/vendor/cross-v2.0/bench-include"
MASK="$ROOT/impl/masking"
MASKED="$ROOT/impl/masked"
BENCH="$ROOT/impl/bench"
OUT="/tmp/cross_bench"
mkdir -p "$OUT"

CC=${CC:-gcc}
CFLAGS='-O3 -march=native -std=c11 -D_GNU_SOURCE -Wall'
RESULTS="$OUT/results.txt"
: > "$RESULTS"

UNMASKED_TESTS=${UNMASKED_TESTS:-500}
MASKED_TESTS=${MASKED_TESTS:-30}

DEFS=(-DRSDPG -DCATEGORY_1 -DSPEED -DNO_TREES=1)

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

declare -A RESLINE

field() { echo "$1" | tr ' ' '\n' | grep "^$2=" | cut -d= -f2; }

run_one() {
  local mode="$1"; local d="$2"; shift 2
  local bin extra tests key
  extra=()
  if [[ "$mode" == unmasked ]]; then
    bin="$OUT/bench_rsdpg_fast_unmasked"
    tests=$UNMASKED_TESTS
    key="unmasked"
  else
    bin="$OUT/bench_rsdpg_fast_masked_d${d}"
    extra=(-DNSHARES="$d" -DUSE_MASKED -I"$MASK" -I"$MASKED")
    tests=$MASKED_TESTS
    key="masked_d${d}"
  fi
  if ! "$CC" $CFLAGS -I"$BENCH_INC" -I"$REF/include" "${DEFS[@]}" "${extra[@]}" \
     "$@" "${REF_SRC[@]}" "$BENCH/bench_masked.c" \
     -o "$bin" -lm 2>"$OUT/build_${key}.log"
  then
    echo "BUILD FAILED — see $OUT/build_${key}.log" >&2
    cat "$OUT/build_${key}.log" >&2
    exit 1
  fi
  local line
  line="$("$bin" "$tests" 2>/dev/null | tee -a "$OUT/last_run.log" | grep '^RESULT ')"
  RESLINE["$key"]="$line"
  echo "$line" >> "$RESULTS"
}

run_one unmasked 0
run_one masked 2 "${MASKED_SRC[@]}"
run_one masked 3 "${MASKED_SRC[@]}"

u="${RESLINE[unmasked]}"
m2="${RESLINE[masked_d2]}"
m3="${RESLINE[masked_d3]}"

us=$(field "$u"  sign_kcyc);  usd=$(field "$u"  sign_sd)
m2s=$(field "$m2" sign_kcyc); m2sd=$(field "$m2" sign_sd)
m3s=$(field "$m3" sign_kcyc); m3sd=$(field "$m3" sign_sd)

r2=$(awk -v m="$m2s" -v u="$us" 'BEGIN{printf "%.2f", m/u}')
r3=$(awk -v m="$m3s" -v u="$us" 'BEGIN{printf "%.2f", m/u}')

printf '\nSign overhead  RSDPG-fast  (host kCycles, ρ = masked/unmasked)\n'
printf '%-10s  %-22s  %s\n' "d" "Sign mean±sd" "ρ"
printf '%-10s  %-22s  %s\n' "----------" "----------------------" "----"
printf '%-10s  %10s±%-10s  %s\n' "unmasked" "$us" "$usd" "1.00"
printf '%-10s  %10s±%-10s  %s\n' "2" "$m2s" "$m2sd" "$r2"
printf '%-10s  %10s±%-10s  %s\n' "3" "$m3s" "$m3sd" "$r3"
echo
