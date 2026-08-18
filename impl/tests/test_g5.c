/* Objective correctness gate for gadget G5 (SecPubMatVec, Alg 13).
 *
 * Ground truth = the CROSS v2.0 reference syndrome computation (fp_arith.h),
 * exactly as used in CROSS.c:
 *
 *     fp_vec_by_fp_matrix(s_prime_ref, u, V_tr);
 *     fp_dz_norm_synd(s_prime_ref);
 *
 * For many random public matrices V_tr and random plaintext vectors u (len N,
 * entries in [0,P)) and NSHARES in {1,2,3} we:
 *   (1) split u into NSHARES additive mod-P shares (shares 1..d-1 random in
 *       [0,P), share 0 = (u - sum_rest) mod P);
 *   (2) run masked G5 (masked_fp_vec_by_fp_matrix);
 *   (3) recombine (Sum_k s'.shares[k] mod P) and assert it equals the reference
 *       normalized syndrome, entry by entry;
 *   (4) re-run under a different mask_random_seed and assert the recombined
 *       output is unchanged (G5 draws NO masking randomness -> trivially
 *       independent; this pins that invariant).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include "parameters.h"
#include "masking.h"
#include "masked_types.h"
#include "g5_syndrome.h"

/* Reference reduction / syndrome helpers. fp_arith.h ships an unused non-inline
 * static (restr_vec_by_fp_matrix); silence its warning for this TU only. */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#include "fp_arith.h"
#pragma GCC diagnostic pop

#define NTESTS 500

/* ----- public-data RNG, independent of the masking PRNG -------------------- */
static uint64_t rng_state = 0x123456789abcdef0ULL;
static uint64_t nextrand(void) {
    uint64_t x = rng_state;
    x ^= x << 13; x ^= x >> 7; x ^= x << 17;
    rng_state = x;
    return x;
}
static FP_ELEM rand_fp(void) { return (FP_ELEM)(nextrand() % (uint64_t)P); }

/* ----- additive mod-P sharing of a plaintext length-N vector --------------- */
static void share_fp_vec_n(masked_fp_vec_n *sh, const FP_ELEM u[N])
{
    for (int j = 0; j < N; j++) {
        int acc = 0;
        for (int k = 1; k < NSHARES; k++) {
            FP_ELEM r = rand_fp();
            sh->shares[k][j] = r;
            acc += (int)r;
        }
        /* share 0 = (u[j] - sum_{k>=1} share_k) mod P, forced non-negative */
        int s0 = ((int)u[j] - (acc % P)) % P;
        if (s0 < 0) s0 += P;
        sh->shares[0][j] = (FP_ELEM)s0;
    }
}

/* ----- recombine length-(N-K) mod-P shares --------------------------------- */
static void recombine_fp_nk(const masked_fp_vec_nk *sh, FP_ELEM out[N - K])
{
    for (int j = 0; j < N - K; j++) {
        int acc = 0;
        for (int k = 0; k < NSHARES; k++)
            acc += (int)sh->shares[k][j];
        out[j] = (FP_ELEM)(acc % P);
    }
}

int main(void)
{
    int fails = 0;

    printf("=== G5 test : "
#if defined(RSDP)
           "RSDP"
#else
           "RSDPG"
#endif
           "  CATEGORY_1  NSHARES=%d  (N=%d, K=%d, N-K=%d, P=%d, %d cases) ===\n",
           NSHARES, N, K, N - K, P, NTESTS);

    for (int t = 0; t < NTESTS; t++) {
        /* random public matrix V_tr and random plaintext u (entries in [0,P)) */
        FP_ELEM V_tr[K][N - K];
        for (int i = 0; i < K; i++)
            for (int j = 0; j < N - K; j++)
                V_tr[i][j] = rand_fp();

        FP_ELEM u[N];
        for (int j = 0; j < N; j++) u[j] = rand_fp();

        /* reference ground truth (on plaintext u) */
        FP_ELEM s_prime_ref[N - K];
        fp_vec_by_fp_matrix(s_prime_ref, u, V_tr);
        fp_dz_norm_synd(s_prime_ref);

        /* masked G5 */
        masked_fp_vec_n  u_sh;
        masked_fp_vec_nk sp_sh;
        share_fp_vec_n(&u_sh, u);
        masked_fp_vec_by_fp_matrix(&u_sh, (const FP_ELEM (*)[N - K])V_tr, &sp_sh);

        FP_ELEM s_prime_rec[N - K];
        recombine_fp_nk(&sp_sh, s_prime_rec);

        for (int j = 0; j < N - K; j++) {
            if ((int)(s_prime_rec[j] % P) != (int)(s_prime_ref[j] % P)) {
                printf("  [case %d] s'[%d] MISMATCH: masked=%d ref=%d\n",
                       t, j, (int)s_prime_rec[j], (int)s_prime_ref[j]);
                fails++;
            }
        }

        /* masking-randomness independence: different mask seed -> same output */
        mask_random_seed(0xa5a5a5a5deadbeefULL ^ (uint64_t)t);
        masked_fp_vec_n  u_sh2;
        masked_fp_vec_nk sp_sh2;
        share_fp_vec_n(&u_sh2, u);
        masked_fp_vec_by_fp_matrix(&u_sh2, (const FP_ELEM (*)[N - K])V_tr, &sp_sh2);
        FP_ELEM s_prime_rec2[N - K];
        recombine_fp_nk(&sp_sh2, s_prime_rec2);
        for (int j = 0; j < N - K; j++) {
            if ((int)(s_prime_rec2[j] % P) != (int)(s_prime_ref[j] % P)) {
                printf("  [case %d] output NOT independent of mask randomness at s'[%d]\n", t, j);
                fails++;
            }
        }
    }

    if (fails == 0)
        printf("PASS: all %d cases recombine to the reference syndrome s' = u*H^T "
               "(mask-randomness independent)\n", NTESTS);
    else
        printf("FAIL: %d mismatches\n", fails);

    return fails ? 1 : 0;
}
