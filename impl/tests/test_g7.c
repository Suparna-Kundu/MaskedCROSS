/* Objective correctness gate for gadget G7 (SecFirstResp, Alg 15, Thm 19).
 *
 * Ground truth = the CROSS v2.0 reference (fp_arith.h), exactly as used in
 * CROSS.c after chall_1 is expanded:
 *
 *     fp_vec_by_restr_vec_scaled(y_ref, e_bar_prime, chall_1, u_prime);
 *     fp_dz_norm(y_ref);
 *
 * i.e. y_ref[j] = fp_dz_norm( u'[j] + RESTR_TO_VAL(ē'[j])·chall1 )  (mod P).
 *
 * For many random plaintext (ē', u', chall1) and NSHARES in {1,2,3} we:
 *   (1) split ē' into NSHARES CANONICAL additive mod-Z shares (each in [0,Z-1],
 *       as G2 guarantees in the real flow) and u' into additive mod-P shares;
 *   (2) run masked G7 (masked_first_resp) with the PUBLIC scalar chall1;
 *   (3) recombine (Sum_k y.shares[k] mod P) and assert it equals y_ref coord-wise;
 *   (4) re-run under a different mask_random_seed and assert the recombined
 *       output is unchanged (masking-randomness independence: G7.1's SecExpLift
 *       fresh split / ISW / refresh randomness must not affect the recombination).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include "parameters.h"
#include "masking.h"
#include "masked_types.h"
#include "g7_response.h"

/* Reference reduction / lift helpers. fp_arith.h ships unused non-inline
 * statics; silence their warning for this TU only. */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#include "fp_arith.h"
#pragma GCC diagnostic pop

#define NTESTS 500

/* ----- public-data RNG, independent of the masking PRNG -------------------- */
static uint64_t rng_state = 0x1122334455667788ULL;
static uint64_t nextrand(void) {
    uint64_t x = rng_state;
    x ^= x << 13; x ^= x >> 7; x ^= x << 17;
    rng_state = x;
    return x;
}
static FZ_ELEM rand_fz(void) { return (FZ_ELEM)(nextrand() % (uint64_t)Z); }
static FP_ELEM rand_fp(void) { return (FP_ELEM)(nextrand() % (uint64_t)P); }
/* chall1 is public, drawn in [1,P) like the reference chall_1 coordinates. */
static FP_ELEM rand_chall1(void) {
    return (FP_ELEM)(1 + nextrand() % (uint64_t)(P - 1));
}

/* ----- CANONICAL additive mod-Z sharing of a plaintext length-N vector.
 * Every share lands in [0,Z-1] (guaranteed by G2 in the real flow). --------- */
static void share_fz_vec_n(masked_fz_vec_n *sh, const FZ_ELEM vbar[N])
{
    for (int j = 0; j < N; j++) {
        int acc = 0;
        for (int k = 1; k < NSHARES; k++) {
            FZ_ELEM r = rand_fz();               /* in [0,Z-1] */
            sh->shares[k][j] = r;
            acc += (int)r;
        }
        int s0 = ((int)vbar[j] - (acc % Z)) % Z; /* share 0 = (vbar - rest) mod Z */
        if (s0 < 0) s0 += Z;                     /* -> [0,Z-1] */
        sh->shares[0][j] = (FZ_ELEM)s0;
    }
}

/* ----- CANONICAL additive mod-P sharing of a plaintext length-N vector.
 * Every share lands in [0,P-1]. --------------------------------------------- */
static void share_fp_vec_n(masked_fp_vec_n *sh, const FP_ELEM u[N])
{
    for (int j = 0; j < N; j++) {
        int acc = 0;
        for (int k = 1; k < NSHARES; k++) {
            FP_ELEM r = rand_fp();               /* in [0,P-1] */
            sh->shares[k][j] = r;
            acc += (int)r;
        }
        int s0 = ((int)u[j] - (acc % P)) % P;    /* share 0 = (u - rest) mod P */
        if (s0 < 0) s0 += P;                     /* -> [0,P-1] */
        sh->shares[0][j] = (FP_ELEM)s0;
    }
}

/* ----- recombine length-N mod-P shares ------------------------------------- */
static void recombine_fp_n(const masked_fp_vec_n *sh, FP_ELEM out[N])
{
    for (int j = 0; j < N; j++) {
        int acc = 0;
        for (int k = 0; k < NSHARES; k++)
            acc += (int)sh->shares[k][j];
        out[j] = (FP_ELEM)(acc % P);
    }
}

int main(void)
{
    int fails = 0;

    printf("=== G7 test : "
#if defined(RSDP)
           "RSDP"
#else
           "RSDPG"
#endif
           "  CATEGORY_1  NSHARES=%d  (N=%d, Z=%d, P=%d, %d cases) ===\n",
           NSHARES, N, Z, P, NTESTS);

    for (int t = 0; t < NTESTS; t++) {
        /* random plaintext inputs */
        FZ_ELEM ebar[N];
        FP_ELEM uprime[N];
        for (int j = 0; j < N; j++) { ebar[j] = rand_fz(); uprime[j] = rand_fp(); }
        FP_ELEM chall1 = rand_chall1();

        /* reference ground truth (on plaintext), exactly as CROSS.c */
        FP_ELEM y_ref[N];
        fp_vec_by_restr_vec_scaled(y_ref, ebar, chall1, uprime);
        fp_dz_norm(y_ref);

        /* masked G7 */
        masked_fz_vec_n ebar_sh;
        masked_fp_vec_n uprime_sh;
        masked_fp_vec_n y_sh;
        share_fz_vec_n(&ebar_sh, ebar);
        share_fp_vec_n(&uprime_sh, uprime);
        masked_first_resp(&uprime_sh, chall1, &ebar_sh, &y_sh);

        FP_ELEM y_rec[N];
        recombine_fp_n(&y_sh, y_rec);

        for (int j = 0; j < N; j++) {
            if ((int)(y_rec[j] % P) != (int)(y_ref[j] % P)) {
                printf("  [case %d] y[%d] MISMATCH: masked=%d ref=%d "
                       "(ebar=%d u'=%d chall1=%d)\n",
                       t, j, (int)y_rec[j], (int)y_ref[j],
                       (int)ebar[j], (int)uprime[j], (int)chall1);
                fails++;
            }
        }

        /* masking-randomness independence: different mask seed -> same output */
        mask_random_seed(0xa5a5a5a587654321ULL ^ (uint64_t)t);
        masked_fz_vec_n ebar_sh2;
        masked_fp_vec_n uprime_sh2;
        masked_fp_vec_n y_sh2;
        share_fz_vec_n(&ebar_sh2, ebar);
        share_fp_vec_n(&uprime_sh2, uprime);
        masked_first_resp(&uprime_sh2, chall1, &ebar_sh2, &y_sh2);
        FP_ELEM y_rec2[N];
        recombine_fp_n(&y_sh2, y_rec2);
        for (int j = 0; j < N; j++) {
            if ((int)(y_rec2[j] % P) != (int)(y_ref[j] % P)) {
                printf("  [case %d] output NOT independent of mask randomness at y[%d]\n", t, j);
                fails++;
            }
        }
    }

    if (fails == 0)
        printf("PASS: all %d cases recombine to reference "
               "y = fp_dz_norm(u' + chall1·g^{ē'}) (mask-randomness independent)\n",
               NTESTS);
    else
        printf("FAIL: %d mismatches\n", fails);

    return fails ? 1 : 0;
}
