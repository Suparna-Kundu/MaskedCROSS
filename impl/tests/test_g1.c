/* Objective correctness gate for gadget G1 (MaskedRoundSample, Alg 9).
 *
 * Ground truth = the CROSS v2.0 reference per-round sampling block (CROSS.c),
 * rebuilt here with the public csprng API for a given round index i and round
 * seed:
 *
 *   csprng_input = round_seed | salt
 *   dsc = CSPRNG_DOMAIN_SEP_CONST + i + (2*T-1)
 *   csprng_initialize(&st, csprng_input, SEED_LENGTH_BYTES+SALT_LENGTH_BYTES, dsc)
 *   RSDP :  csprng_fz_vec(e_bar_prime_ref, &st)
 *   RSDPG:  csprng_fz_inf_w(e_G_bar_prime_ref, &st)
 *           fz_inf_w_by_fz_matrix(e_bar_prime_ref, e_G_bar_prime_ref, W_mat)
 *           fz_dz_norm_n(e_bar_prime_ref)
 *   csprng_fp_vec(u_prime_ref, &st)
 *
 * For many random (round_seed, salt, i) and NSHARES in {1,2,3} we:
 *   (1) ShareInput the reference round seed (shares 1..d-1 <- mask_randombytes,
 *       share 0 <- seed XOR others) and run masked G1;
 *   (2) recombine and assert Sum[[e'[i]]] mod Z == e_bar_prime_ref (and
 *       [[e'_G[i]]] mod Z for R-SDP(G)), and Sum[[u'[i]]] mod P == u_prime_ref;
 *   (3) re-run under a different mask_random_seed and assert the recombined
 *       outputs are unchanged (masking-randomness independence).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include "parameters.h"
#include "csprng_hash.h"
#include "restr_arith.h"
#include "masking.h"
#include "masked_types.h"
#include "g1_ephemeral.h"

#define NTESTS 200

/* ----- seed source, independent of the masking PRNG ----------------------- */
static uint64_t rng_state = 0x0f1e2d3c4b5a6978ULL;
static uint64_t nextrand(void) {
    uint64_t x = rng_state;
    x ^= x << 13; x ^= x >> 7; x ^= x << 17;
    rng_state = x;
    return x;
}
static void fill_rand(uint8_t *s, int n) {
    for (int i = 0; i < n; i++) s[i] = (uint8_t)nextrand();
}

/* ----- reference ground truth (mirror of the CROSS.c per-round block) ------ */
#if defined(RSDP)
static void reference_round(const uint8_t round_seed[SEED_LENGTH_BYTES],
                            const uint8_t salt[SALT_LENGTH_BYTES],
                            uint16_t i,
                            FZ_ELEM e_bar_prime_ref[N],
                            FP_ELEM u_prime_ref[N])
{
    uint8_t csprng_input[SEED_LENGTH_BYTES + SALT_LENGTH_BYTES];
    memcpy(csprng_input, round_seed, SEED_LENGTH_BYTES);
    memcpy(csprng_input + SEED_LENGTH_BYTES, salt, SALT_LENGTH_BYTES);

    uint16_t dsc = (uint16_t)(CSPRNG_DOMAIN_SEP_CONST + i + (2 * T - 1));
    CSPRNG_STATE_T st;
    csprng_initialize(&st, csprng_input, SEED_LENGTH_BYTES + SALT_LENGTH_BYTES, dsc);
    csprng_fz_vec(e_bar_prime_ref, &st);
    csprng_fp_vec(u_prime_ref, &st);
}
#elif defined(RSDPG)
static void reference_round(const uint8_t round_seed[SEED_LENGTH_BYTES],
                            const uint8_t salt[SALT_LENGTH_BYTES],
                            uint16_t i,
                            FZ_ELEM W_mat[M][N - M],
                            FZ_ELEM e_bar_prime_ref[N],
                            FZ_ELEM e_G_bar_prime_ref[M],
                            FP_ELEM u_prime_ref[N])
{
    uint8_t csprng_input[SEED_LENGTH_BYTES + SALT_LENGTH_BYTES];
    memcpy(csprng_input, round_seed, SEED_LENGTH_BYTES);
    memcpy(csprng_input + SEED_LENGTH_BYTES, salt, SALT_LENGTH_BYTES);

    uint16_t dsc = (uint16_t)(CSPRNG_DOMAIN_SEP_CONST + i + (2 * T - 1));
    CSPRNG_STATE_T st;
    csprng_initialize(&st, csprng_input, SEED_LENGTH_BYTES + SALT_LENGTH_BYTES, dsc);
    csprng_fz_inf_w(e_G_bar_prime_ref, &st);
    fz_inf_w_by_fz_matrix(e_bar_prime_ref, e_G_bar_prime_ref, W_mat);
    fz_dz_norm_n(e_bar_prime_ref);
    csprng_fp_vec(u_prime_ref, &st);
}
#endif

/* ----- recombination ------------------------------------------------------ */
static void recombine_fz(const FZ_ELEM *shares, int len, FZ_ELEM z, FZ_ELEM *out)
{
    for (int j = 0; j < len; j++) {
        int acc = 0;
        for (int k = 0; k < NSHARES; k++)
            acc += (int)shares[(size_t)k * len + j];      /* share-major container */
        out[j] = (FZ_ELEM)(acc % z);
    }
}
static void recombine_fp(const FP_ELEM *shares, int len, int p, FP_ELEM *out)
{
    for (int j = 0; j < len; j++) {
        int acc = 0;
        for (int k = 0; k < NSHARES; k++)
            acc += (int)shares[(size_t)k * len + j];
        out[j] = (FP_ELEM)(acc % p);
    }
}

/* ----- ShareInput: Boolean-share the reference round seed ------------------ */
static void share_input(uint8_t *seed_shares, const uint8_t round_seed[SEED_LENGTH_BYTES])
{
    for (int k = 1; k < NSHARES; k++)
        mask_randombytes(&seed_shares[(size_t)k * SEED_LENGTH_BYTES], SEED_LENGTH_BYTES);
    for (int j = 0; j < SEED_LENGTH_BYTES; j++) {
        uint8_t x = round_seed[j];
        for (int k = 1; k < NSHARES; k++)
            x ^= seed_shares[(size_t)k * SEED_LENGTH_BYTES + j];
        seed_shares[j] = x;                                /* share 0 = seed XOR rest */
    }
}

int main(void)
{
    int fails = 0;

    printf("=== G1 test : "
#if defined(RSDP)
           "RSDP"
#else
           "RSDPG"
#endif
           "  CATEGORY_1  NSHARES=%d  (%d rounds, T=%d) ===\n", NSHARES, NTESTS, T);

    for (int t = 0; t < NTESTS; t++) {
        uint8_t round_seed[SEED_LENGTH_BYTES];
        uint8_t salt[SALT_LENGTH_BYTES];
        fill_rand(round_seed, SEED_LENGTH_BYTES);
        fill_rand(salt, SALT_LENGTH_BYTES);
        uint16_t i = (uint16_t)(nextrand() % (uint64_t)T);   /* random round index */

        uint8_t seed_shares[NSHARES * SEED_LENGTH_BYTES];
        share_input(seed_shares, round_seed);

#if defined(RSDP)
        FZ_ELEM e_bar_prime_ref[N];
        FP_ELEM u_prime_ref[N];
        reference_round(round_seed, salt, i, e_bar_prime_ref, u_prime_ref);

        masked_fz_vec_n ebp;
        masked_fp_vec_n up;
        masked_round_sample(&ebp, &up, seed_shares, salt, i);

        FZ_ELEM e_bar_prime_rec[N];
        FP_ELEM u_prime_rec[N];
        recombine_fz((const FZ_ELEM *)ebp.shares, N, Z, e_bar_prime_rec);
        recombine_fp((const FP_ELEM *)up.shares, N, P, u_prime_rec);
        if (memcmp(e_bar_prime_rec, e_bar_prime_ref, sizeof(e_bar_prime_ref)) != 0) {
            printf("  [round %d, i=%u] e'_bar recombination MISMATCH\n", t, i); fails++;
        }
        if (memcmp(u_prime_rec, u_prime_ref, sizeof(u_prime_ref)) != 0) {
            printf("  [round %d, i=%u] u' recombination MISMATCH\n", t, i); fails++;
        }

        /* masking-randomness independence: different mask seed, same output */
        mask_random_seed(0x1122334455667788ULL ^ (uint64_t)t);
        uint8_t seed_shares2[NSHARES * SEED_LENGTH_BYTES];
        share_input(seed_shares2, round_seed);
        masked_fz_vec_n ebp2;
        masked_fp_vec_n up2;
        masked_round_sample(&ebp2, &up2, seed_shares2, salt, i);
        FZ_ELEM e_bar_prime_rec2[N];
        FP_ELEM u_prime_rec2[N];
        recombine_fz((const FZ_ELEM *)ebp2.shares, N, Z, e_bar_prime_rec2);
        recombine_fp((const FP_ELEM *)up2.shares, N, P, u_prime_rec2);
        if (memcmp(e_bar_prime_rec2, e_bar_prime_ref, sizeof(e_bar_prime_ref)) != 0 ||
            memcmp(u_prime_rec2,    u_prime_ref,    sizeof(u_prime_ref))    != 0) {
            printf("  [round %d, i=%u] output NOT independent of mask randomness\n", t, i);
            fails++;
        }
#elif defined(RSDPG)
        /* public W_mat (any entries < Z); both reference and masked use the same */
        FZ_ELEM W_mat[M][N - M];
        for (int a = 0; a < M; a++)
            for (int b = 0; b < N - M; b++)
                W_mat[a][b] = (FZ_ELEM)(nextrand() % (uint64_t)Z);

        FZ_ELEM e_bar_prime_ref[N], e_G_bar_prime_ref[M];
        FP_ELEM u_prime_ref[N];
        reference_round(round_seed, salt, i, W_mat,
                        e_bar_prime_ref, e_G_bar_prime_ref, u_prime_ref);

        masked_fz_vec_n ebp;
        masked_fz_vec_m egbp;
        masked_fp_vec_n up;
        masked_round_sample(&ebp, &egbp, &up, W_mat, seed_shares, salt, i);

        FZ_ELEM e_bar_prime_rec[N], e_G_bar_prime_rec[M];
        FP_ELEM u_prime_rec[N];
        recombine_fz((const FZ_ELEM *)egbp.shares, M, Z, e_G_bar_prime_rec);
        recombine_fz((const FZ_ELEM *)ebp.shares,  N, Z, e_bar_prime_rec);
        recombine_fp((const FP_ELEM *)up.shares,   N, P, u_prime_rec);
        if (memcmp(e_G_bar_prime_rec, e_G_bar_prime_ref, sizeof(e_G_bar_prime_ref)) != 0) {
            printf("  [round %d, i=%u] e'_G recombination MISMATCH\n", t, i); fails++;
        }
        if (memcmp(e_bar_prime_rec, e_bar_prime_ref, sizeof(e_bar_prime_ref)) != 0) {
            printf("  [round %d, i=%u] e'_bar recombination MISMATCH\n", t, i); fails++;
        }
        if (memcmp(u_prime_rec, u_prime_ref, sizeof(u_prime_ref)) != 0) {
            printf("  [round %d, i=%u] u' recombination MISMATCH\n", t, i); fails++;
        }

        mask_random_seed(0x1122334455667788ULL ^ (uint64_t)t);
        uint8_t seed_shares2[NSHARES * SEED_LENGTH_BYTES];
        share_input(seed_shares2, round_seed);
        masked_fz_vec_n ebp2;
        masked_fz_vec_m egbp2;
        masked_fp_vec_n up2;
        masked_round_sample(&ebp2, &egbp2, &up2, W_mat, seed_shares2, salt, i);
        FZ_ELEM e_bar_prime_rec2[N], e_G_bar_prime_rec2[M];
        FP_ELEM u_prime_rec2[N];
        recombine_fz((const FZ_ELEM *)egbp2.shares, M, Z, e_G_bar_prime_rec2);
        recombine_fz((const FZ_ELEM *)ebp2.shares,  N, Z, e_bar_prime_rec2);
        recombine_fp((const FP_ELEM *)up2.shares,   N, P, u_prime_rec2);
        if (memcmp(e_G_bar_prime_rec2, e_G_bar_prime_ref, sizeof(e_G_bar_prime_ref)) != 0 ||
            memcmp(e_bar_prime_rec2,   e_bar_prime_ref,   sizeof(e_bar_prime_ref))   != 0 ||
            memcmp(u_prime_rec2,       u_prime_ref,       sizeof(u_prime_ref))       != 0) {
            printf("  [round %d, i=%u] output NOT independent of mask randomness\n", t, i);
            fails++;
        }
#endif
    }

    if (fails == 0)
        printf("PASS: all %d rounds recombine to the reference e'_bar"
#if defined(RSDPG)
               " / e'_G"
#endif
               " / u' (mask-randomness independent)\n", NTESTS);
    else
        printf("FAIL: %d mismatches\n", fails);

    return fails ? 1 : 0;
}
