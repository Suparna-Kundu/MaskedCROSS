#!/usr/bin/env bash
# Optional KAT ground-truth check: regenerate the official CROSS v2.0 KAT .rsp
# with the vendored PQCgenKAT_sign.c + AES-CTR-DRBG, confirm SHA-512 matches the
# shipped checksums, and confirm count-0 keypair == baseline fixture vec0.
# NEEDS OpenSSL (libcrypto). If OpenSSL is absent this step SKIPS cleanly (exit 0)
# — the rest of the suite needs only gcc.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
REF="$ROOT/impl/vendor/cross-v2.0"
KATDIR="$REF/kat"
SHIP="$KATDIR/sha_512_sum_KATs"

# --- OpenSSL availability probe -> skip gracefully if missing --------------
if ! echo '#include <openssl/evp.h>
int main(void){return 0;}' | gcc -x c - -o /tmp/_ossl_probe -lcrypto >/dev/null 2>&1; then
  echo "[skip] KAT verification needs OpenSSL (libcrypto) — not found; skipping (core suite is unaffected)."
  exit 0
fi
rm -f /tmp/_ossl_probe

SRC=( "$REF/lib/CROSS.c" "$REF/lib/merkle.c" "$REF/lib/seedtree.c" "$REF/lib/csprng_hash.c" \
      "$REF/lib/pack_unpack.c" "$REF/lib/keccakf1600.c" "$REF/lib/fips202.c" "$REF/lib/sign.c" )
INC="-I$REF/include"; KINC="-I$KATDIR"
mkdir -p "$HERE/bin" "$HERE/kat/small" "$HERE/kat/fast"

echo "[*] build vendored KAT generator (both variants)"
gcc -O2 -std=c11 "$INC" "$KINC" -DRSDP  -DCATEGORY_1 -DSIG_SIZE           "${SRC[@]}" "$KATDIR/KAT_NIST_rng.c" "$KATDIR/PQCgenKAT_sign.c" -o "$HERE/bin/kat_small" -lm -lcrypto
gcc -O2 -std=c11 "$INC" "$KINC" -DRSDPG -DCATEGORY_1 -DSPEED -DNO_TREES=1 "${SRC[@]}" "$KATDIR/KAT_NIST_rng.c" "$KATDIR/PQCgenKAT_sign.c" -o "$HERE/bin/kat_fast"  -lm -lcrypto

( cd "$HERE/kat/small" && "$HERE/bin/kat_small" >/dev/null 2>&1 )
( cd "$HERE/kat/fast"  && "$HERE/bin/kat_fast"  >/dev/null 2>&1 )

echo "[*] SHA-512 of regenerated .rsp vs shipped checksum"
ok=1
for f in "$HERE"/kat/small/*.rsp "$HERE"/kat/fast/*.rsp; do
  bn=$(basename "$f"); got=$(sha512sum "$f" | cut -d' ' -f1)
  want=$(awk -v b="./$bn" '$2==b{print $1}' "$SHIP")
  if [ "$got" = "${want:-x}" ]; then echo "  $bn: MATCH"; else echo "  $bn: DIFFER"; ok=0; fi
done

echo "[*] count-0 keypair vs baseline/fixtures vec0"
for pair in "small:ground_truth_sdp_small.txt" "fast:ground_truth_sdpg_fast.txt"; do
  v=${pair%%:*}; fx=${pair##*:}; rsp=$(ls "$HERE"/kat/$v/*.rsp)
  kpk=$(grep -m1 '^pk = ' "$rsp" | sed 's/^pk = //' | tr 'A-F' 'a-f')
  ksk=$(grep -m1 '^sk = ' "$rsp" | sed 's/^sk = //' | tr 'A-F' 'a-f')
  fpk=$(awk '/^pk /{print $2; exit}' "$HERE/fixtures/$fx"); fsk=$(awk '/^sk /{print $2; exit}' "$HERE/fixtures/$fx")
  [ "$kpk" = "$fpk" ] && echo "  [$v] count0 pk == fixture: YES" || { echo "  [$v] count0 pk == fixture: NO"; ok=0; }
  [ "$ksk" = "$fsk" ] && echo "  [$v] count0 sk == fixture: YES" || { echo "  [$v] count0 sk == fixture: NO"; ok=0; }
done
[ "$ok" = 1 ] && echo "KAT VERIFICATION PASSED" || { echo "KAT VERIFICATION FAILED"; exit 1; }
