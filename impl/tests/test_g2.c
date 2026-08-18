/* Objective correctness gate for gadget G2 (SecRestrSub, paper Alg 10, Thm 13).
 *
 * Ground truth = the CROSS v2.0 reference restricted-field subtraction
 * (Reference_Implementation/include/restr_arith.h):
 *
 *   RSDP  :  fz_vec_sub_n(res, a, b)   over length N
 *   RSDP(G): fz_vec_sub_m(res, a, b)   over length M   (and the length-N form too)
 *
 * Note on canonicalisation (see g2_transitive.h): fz_vec_sub_{n,m} reduce with
 * FZRED_SINGLE, which leaves the "double-zero" representative Z (== 0 mod Z)
 * whenever a[i] == b[i]. The reference removes it with fz_dz_norm_{n,m}
 * immediately downstream (CROSS.c lines 263-264 / 268-272). An additive mod-Z
 * masking recombination (Sum_k shares mod Z) is inherently canonical in
 * [0, Z-1], so both sides are put through fz_dz_norm before comparison — i.e.
 * we assert the recombination equals the reference fz_vec_sub value under the
 * reference's own normalisation. (fz_dz_norm is the identity on [0, Z-1], so
 * this only ever folds the reference's Z-representative down to 0.)
 *
 * For many random input vectors a, b (values in [0, Z)) and NSHARES in {1,2,3}:
 *   (1) additively mod-Z share each of a, b (shares 1..d-1 <- mask_randombytes
 *       reduced mod Z, share 0 <- value - Sum(rest) mod Z);
 *   (2) run masked G2, recombine (Sum_k shares mod Z);
 *   (3) assert the (normalised) recombination equals the (normalised) reference;
 *   (4) re-run under a different mask_random_seed and assert the recombined
 *       output is unchanged (masking-randomness independence — G2 draws none).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include "parameters.h"
#include "restr_arith.h"
#include "masking.h"
#include "masked_types.h"
#include "g2_transitive.h"

#define NTESTS 500

/* ----- input source, independent of the masking PRNG ---------------------- */
static uint64_t rng_state = 0x243F6A8885A308D3ULL;
static uint64_t nextrand(void) {
    uint64_t x = rng_state;
    x ^= x << 13; x ^= x >> 7; x ^= x << 17;
    rng_state = x;
    return x;
}
static void fill_fz(FZ_ELEM *v, int len) {          /* random values in [0, Z) */
    for (int j = 0; j < len; j++) v[j] = (FZ_ELEM)(nextrand() % (uint64_t)Z);
}

/* ----- ShareInput: additive mod-Z sharing of one F_z vector (share-major) --- */
static void share_fz(FZ_ELEM *shares, const FZ_ELEM *val, int len) {
    for (int j = 0; j < len; j++) {
        unsigned acc = 0;
        for (int k = 1; k < NSHARES; k++) {
            uint8_t r;
            mask_randombytes(&r, 1);
            FZ_ELEM sk = (FZ_ELEM)(r % (unsigned)Z);       /* random mod-Z share */
            shares[(size_t)k * len + j] = sk;
            acc += sk;
        }
        /* share 0 = value - Sum(rest)  (mod Z), kept non-negative */
        unsigned s0 = ((unsigned)val[j] + (unsigned)NSHARES * (unsigned)Z - acc % (unsigned)Z) % (unsigned)Z;
        shares[(size_t)0 * len + j] = (FZ_ELEM)s0;
    }
}

/* ----- recombination: Sum_k shares mod Z (share-major container) ------------ */
static void recombine_fz(const FZ_ELEM *shares, int len, FZ_ELEM *out) {
    for (int j = 0; j < len; j++) {
        unsigned acc = 0;
        for (int k = 0; k < NSHARES; k++) acc += (unsigned)shares[(size_t)k * len + j];
        out[j] = (FZ_ELEM)(acc % (unsigned)Z);
    }
}

/* ----- length-N variant (RSDP & RSDP(G)) ---------------------------------- */
static int check_len_n(void) {
    int fails = 0;
    for (int t = 0; t < NTESTS; t++) {
        FZ_ELEM a[N], b[N];
        fill_fz(a, N);
        fill_fz(b, N);

        masked_fz_vec_n as, bs, cs;
        share_fz((FZ_ELEM *)as.shares, a, N);
        share_fz((FZ_ELEM *)bs.shares, b, N);

        masked_restr_vec_sub(&cs, &as, &bs);

        FZ_ELEM rec[N];
        recombine_fz((const FZ_ELEM *)cs.shares, N, rec);

        FZ_ELEM ref[N];
        fz_vec_sub_n(ref, a, b);
        fz_dz_norm_n(ref);           /* reference's own canonicalisation */
        fz_dz_norm_n(rec);           /* identity on [0,Z-1]; parallels the reference */
        if (memcmp(rec, ref, sizeof(ref)) != 0) {
            printf("  [N t=%d] recombination MISMATCH\n", t); fails++;
        }

        /* masking-randomness independence: different mask seed, same output */
        mask_random_seed(0xA5A5A5A500000000ULL ^ (uint64_t)t);
        masked_fz_vec_n as2, bs2, cs2;
        share_fz((FZ_ELEM *)as2.shares, a, N);
        share_fz((FZ_ELEM *)bs2.shares, b, N);
        masked_restr_vec_sub(&cs2, &as2, &bs2);
        FZ_ELEM rec2[N];
        recombine_fz((const FZ_ELEM *)cs2.shares, N, rec2);
        fz_dz_norm_n(rec2);
        if (memcmp(rec2, ref, sizeof(ref)) != 0) {
            printf("  [N t=%d] output NOT independent of mask randomness\n", t); fails++;
        }
    }
    return fails;
}

#if defined(RSDPG)
/* ----- length-M variant (RSDP(G) compact information word) ----------------- */
static int check_len_m(void) {
    int fails = 0;
    for (int t = 0; t < NTESTS; t++) {
        FZ_ELEM a[M], b[M];
        fill_fz(a, M);
        fill_fz(b, M);

        masked_fz_vec_m as, bs, cs;
        share_fz((FZ_ELEM *)as.shares, a, M);
        share_fz((FZ_ELEM *)bs.shares, b, M);

        masked_restr_inf_w_sub(&cs, &as, &bs);

        FZ_ELEM rec[M];
        recombine_fz((const FZ_ELEM *)cs.shares, M, rec);

        FZ_ELEM ref[M];
        fz_vec_sub_m(ref, a, b);
        fz_dz_norm_m(ref);
        fz_dz_norm_m(rec);
        if (memcmp(rec, ref, sizeof(ref)) != 0) {
            printf("  [M t=%d] recombination MISMATCH\n", t); fails++;
        }

        mask_random_seed(0x5A5A5A5A00000000ULL ^ (uint64_t)t);
        masked_fz_vec_m as2, bs2, cs2;
        share_fz((FZ_ELEM *)as2.shares, a, M);
        share_fz((FZ_ELEM *)bs2.shares, b, M);
        masked_restr_inf_w_sub(&cs2, &as2, &bs2);
        FZ_ELEM rec2[M];
        recombine_fz((const FZ_ELEM *)cs2.shares, M, rec2);
        fz_dz_norm_m(rec2);
        if (memcmp(rec2, ref, sizeof(ref)) != 0) {
            printf("  [M t=%d] output NOT independent of mask randomness\n", t); fails++;
        }
    }
    return fails;
}
#endif

int main(void) {
    int fails = 0;

    printf("=== G2 test : "
#if defined(RSDP)
           "RSDP"
#else
           "RSDPG"
#endif
           "  CATEGORY_1  NSHARES=%d  (%d vectors, Z=%d, N=%d) ===\n",
           NSHARES, NTESTS, (int)Z, (int)N);

    fails += check_len_n();
#if defined(RSDPG)
    /* restr_arith.h defines a static (non-inline) fz_inf_w_by_fz_matrix that
     * this TU does not call; reference its address so -Wunused-function stays
     * quiet under -Wall -Wextra. */
    (void)(&fz_inf_w_by_fz_matrix);
    fails += check_len_m();
#endif

    if (fails == 0)
        printf("PASS: all G2 length-N"
#if defined(RSDPG)
               " + length-M"
#endif
               " subtractions recombine to the reference (mask-randomness independent)\n");
    else
        printf("FAIL: %d mismatches\n", fails);

    return fails ? 1 : 0;
}
