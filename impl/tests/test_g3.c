/* Objective correctness gate for gadget G3 (SecExpLift, Alg 11, Thm 15).
 *
 * Ground truth = the CROSS v2.0 reference restriction lift (fp_arith.h),
 * exactly as used in CROSS.c:
 *
 *     convert_restr_vec_to_fp(v_ref, v_bar);   // v_ref[j] = RESTR_TO_VAL(v_bar[j])
 *
 * For many random plaintext exponent vectors v_bar (len N, each coord in [0,Z))
 * and NSHARES in {1,2,3} we:
 *   (1) split v_bar into NSHARES CANONICAL additive mod-Z shares (each share in
 *       [0,Z-1]: shares 1..d-1 random in [0,Z), share 0 = (v_bar - sum) mod Z);
 *   (2) run masked G3 (masked_restr_vec_to_fp);
 *   (3) recombine (Sum_k v.shares[k] mod P) and assert it equals the reference
 *       lift g^{v_bar}, coordinate by coordinate;
 *   (4) re-run under a different mask_random_seed and assert the recombined
 *       output is unchanged (masking-randomness independence: G3's fresh split /
 *       ISW / refresh randomness must not affect the recombined value).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include "parameters.h"
#include "masking.h"
#include "masked_types.h"
#include "g3_restr_lift.h"

/* Reference reduction / lift helpers. fp_arith.h ships unused non-inline
 * statics; silence their warning for this TU only. */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#include "fp_arith.h"
#pragma GCC diagnostic pop

#define NTESTS 500

/* ----- public-data RNG, independent of the masking PRNG -------------------- */
static uint64_t rng_state = 0x0f1e2d3c4b5a6978ULL;
static uint64_t nextrand(void) {
    uint64_t x = rng_state;
    x ^= x << 13; x ^= x >> 7; x ^= x << 17;
    rng_state = x;
    return x;
}
static FZ_ELEM rand_fz(void) { return (FZ_ELEM)(nextrand() % (uint64_t)Z); }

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

    printf("=== G3 test : "
#if defined(RSDP)
           "RSDP"
#else
           "RSDPG"
#endif
           "  CATEGORY_1  NSHARES=%d  (N=%d, Z=%d, P=%d, %d cases) ===\n",
           NSHARES, N, Z, P, NTESTS);

    for (int t = 0; t < NTESTS; t++) {
        /* random plaintext exponent vector v_bar, each coord in [0,Z) */
        FZ_ELEM vbar[N];
        for (int j = 0; j < N; j++) vbar[j] = rand_fz();

        /* reference ground truth (on plaintext v_bar) */
        FP_ELEM v_ref[N];
        convert_restr_vec_to_fp(v_ref, vbar);

        /* masked G3 */
        masked_fz_vec_n vbar_sh;
        masked_fp_vec_n v_sh;
        share_fz_vec_n(&vbar_sh, vbar);
        masked_restr_vec_to_fp(&vbar_sh, &v_sh);

        FP_ELEM v_rec[N];
        recombine_fp_n(&v_sh, v_rec);

        for (int j = 0; j < N; j++) {
            if ((int)(v_rec[j] % P) != (int)(v_ref[j] % P)) {
                printf("  [case %d] v[%d] MISMATCH: masked=%d ref=%d (vbar=%d)\n",
                       t, j, (int)v_rec[j], (int)v_ref[j], (int)vbar[j]);
                fails++;
            }
        }

        /* masking-randomness independence: different mask seed -> same output */
        mask_random_seed(0x5a5a5a5a1234abcdULL ^ (uint64_t)t);
        masked_fz_vec_n vbar_sh2;
        masked_fp_vec_n v_sh2;
        share_fz_vec_n(&vbar_sh2, vbar);
        masked_restr_vec_to_fp(&vbar_sh2, &v_sh2);
        FP_ELEM v_rec2[N];
        recombine_fp_n(&v_sh2, v_rec2);
        for (int j = 0; j < N; j++) {
            if ((int)(v_rec2[j] % P) != (int)(v_ref[j] % P)) {
                printf("  [case %d] output NOT independent of mask randomness at v[%d]\n", t, j);
                fails++;
            }
        }
    }

    if (fails == 0)
        printf("PASS: all %d cases recombine to the reference lift v = g^{v_bar} "
               "(mask-randomness independent)\n", NTESTS);
    else
        printf("FAIL: %d mismatches\n", fails);

    return fails ? 1 : 0;
}
