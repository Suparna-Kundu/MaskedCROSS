/* Objective correctness gate for gadget G0 (MaskedExpandPrivateSeed).
 *
 * Ground truth = the CROSS v2.0 reference expand_sk path, rebuilt here with the
 * public csprng API (csprng_initialize / csprng_randombytes / csprng_fz_vec /
 * csprng_fz_inf_w / fz_inf_w_by_fz_matrix). For many random seed_sk and for
 * NSHARES in {1,2,3} we:
 *   (1) run masked G0, recombine the arithmetic shares (sum mod Z), and assert
 *       the result equals the reference e_bar (and e_G_bar for R-SDP(G));
 *   (2) assert the public matrices (V_tr == H, and W_mat) equal the reference;
 *   (3) re-run masked G0 under a different mask_random_seed and assert the
 *       recombined e_bar is unchanged (masking-randomness independence).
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
#include "g0_key_expansion.h"

#define NTESTS 300

/* ----- seed source, independent of the masking PRNG ----------------------- */
static uint64_t rng_state = 0x0123456789abcdefULL;
static uint64_t nextrand(void) {
    uint64_t x = rng_state;
    x ^= x << 13; x ^= x >> 7; x ^= x << 17;
    rng_state = x;
    return x;
}
static void fill_seed(uint8_t *s, int n) {
    for (int i = 0; i < n; i++) s[i] = (uint8_t)nextrand();
}

/* ----- reference ground truth (mirror of expand_sk) ----------------------- */
#if defined(RSDP)
static void reference_expand(const uint8_t seed_sk[KEYPAIR_SEED_LENGTH_BYTES],
                             FZ_ELEM e_bar_ref[N],
                             FP_ELEM V_tr_ref[K][N - K])
{
    uint8_t seed_e_seed_pk[2][KEYPAIR_SEED_LENGTH_BYTES];
    CSPRNG_STATE_T st;
    csprng_initialize(&st, seed_sk, KEYPAIR_SEED_LENGTH_BYTES,
                      CSPRNG_DOMAIN_SEP_CONST + (3 * T + 1));
    csprng_randombytes((uint8_t *)seed_e_seed_pk, 2 * KEYPAIR_SEED_LENGTH_BYTES, &st);

    CSPRNG_STATE_T st_pk;
    csprng_initialize(&st_pk, seed_e_seed_pk[1], KEYPAIR_SEED_LENGTH_BYTES,
                      CSPRNG_DOMAIN_SEP_CONST + (3 * T + 2));
    csprng_fp_mat(V_tr_ref, &st_pk);

    CSPRNG_STATE_T st_e;
    csprng_initialize(&st_e, seed_e_seed_pk[0], KEYPAIR_SEED_LENGTH_BYTES,
                      CSPRNG_DOMAIN_SEP_CONST + (3 * T + 3));
    csprng_fz_vec(e_bar_ref, &st_e);
}
#elif defined(RSDPG)
static void reference_expand(const uint8_t seed_sk[KEYPAIR_SEED_LENGTH_BYTES],
                             FZ_ELEM e_bar_ref[N],
                             FZ_ELEM e_G_bar_ref[M],
                             FP_ELEM V_tr_ref[K][N - K],
                             FZ_ELEM W_mat_ref[M][N - M])
{
    uint8_t seed_e_seed_pk[2][KEYPAIR_SEED_LENGTH_BYTES];
    CSPRNG_STATE_T st;
    csprng_initialize(&st, seed_sk, KEYPAIR_SEED_LENGTH_BYTES,
                      CSPRNG_DOMAIN_SEP_CONST + (3 * T + 1));
    csprng_randombytes((uint8_t *)seed_e_seed_pk, 2 * KEYPAIR_SEED_LENGTH_BYTES, &st);

    CSPRNG_STATE_T st_pk;
    csprng_initialize(&st_pk, seed_e_seed_pk[1], KEYPAIR_SEED_LENGTH_BYTES,
                      CSPRNG_DOMAIN_SEP_CONST + (3 * T + 2));
    csprng_fz_mat(W_mat_ref, &st_pk);
    csprng_fp_mat(V_tr_ref, &st_pk);

    CSPRNG_STATE_T st_e;
    csprng_initialize(&st_e, seed_e_seed_pk[0], KEYPAIR_SEED_LENGTH_BYTES,
                      CSPRNG_DOMAIN_SEP_CONST + (3 * T + 3));
    csprng_fz_inf_w(e_G_bar_ref, &st_e);
    fz_inf_w_by_fz_matrix(e_bar_ref, e_G_bar_ref, W_mat_ref);
    fz_dz_norm_n(e_bar_ref);
}
#endif

/* ----- recombination ------------------------------------------------------ */
static void recombine(const FZ_ELEM *shares, int len, FZ_ELEM z, FZ_ELEM *out)
{
    for (int j = 0; j < len; j++) {
        int acc = 0;
        for (int k = 0; k < NSHARES; k++)
            acc += (int)shares[(size_t)k * len + j];  /* NB: struct is share-major */
        out[j] = (FZ_ELEM)(acc % z);
    }
}
/* recombine a container whose per-share stride is `len` */
static void recombine_vec(const void *vec, int len, FZ_ELEM z, FZ_ELEM *out)
{
    const FZ_ELEM *s = (const FZ_ELEM *)vec;
    recombine(s, len, z, out);
}

/* ----- share plaintext seed in the TEST only (production uses SampleSharedSeed) */
static void test_share_seed(uint8_t out[NSHARES * KEYPAIR_SEED_LENGTH_BYTES],
                            const uint8_t seed[KEYPAIR_SEED_LENGTH_BYTES])
{
    const int L = KEYPAIR_SEED_LENGTH_BYTES;
    for (int k = 1; k < NSHARES; k++)
        mask_randombytes(&out[(size_t)k * L], L);
    for (int j = 0; j < L; j++) {
        uint8_t x = seed[j];
        for (int k = 1; k < NSHARES; k++)
            x ^= out[(size_t)k * L + j];
        out[j] = x;
    }
}

int main(void)
{
    int fails = 0;

    printf("=== G0 test : "
#if defined(RSDP)
           "RSDP"
#else
           "RSDPG"
#endif
           "  CATEGORY_1  NSHARES=%d  (%d seeds) ===\n", NSHARES, NTESTS);

    for (int t = 0; t < NTESTS; t++) {
        uint8_t seed_sk[KEYPAIR_SEED_LENGTH_BYTES];
        fill_seed(seed_sk, KEYPAIR_SEED_LENGTH_BYTES);
        uint8_t seed_sh[NSHARES * KEYPAIR_SEED_LENGTH_BYTES];
        test_share_seed(seed_sh, seed_sk);

#if defined(RSDP)
        FZ_ELEM e_bar_ref[N];
        FP_ELEM V_tr_ref[K][N - K];
        reference_expand(seed_sk, e_bar_ref, V_tr_ref);

        masked_fz_vec_n eb;
        FP_ELEM V_tr[K][N - K];
        uint8_t seed_pk[KEYPAIR_SEED_LENGTH_BYTES];
        masked_expand_private_seed(&eb, V_tr, seed_pk, seed_sh);

        FZ_ELEM e_bar_rec[N];
        recombine_vec(eb.shares, N, Z, e_bar_rec);
        if (memcmp(e_bar_rec, e_bar_ref, sizeof(e_bar_ref)) != 0) {
            printf("  [seed %d] e_bar recombination MISMATCH\n", t); fails++;
        }
        if (memcmp(V_tr, V_tr_ref, sizeof(V_tr_ref)) != 0) {
            printf("  [seed %d] V_tr (H) MISMATCH\n", t); fails++;
        }

        mask_random_seed(0xDEADBEEFCAFEBABEULL ^ (uint64_t)t);
        test_share_seed(seed_sh, seed_sk);
        masked_fz_vec_n eb2;
        FP_ELEM V_tr2[K][N - K];
        uint8_t seed_pk2[KEYPAIR_SEED_LENGTH_BYTES];
        masked_expand_private_seed(&eb2, V_tr2, seed_pk2, seed_sh);
        FZ_ELEM e_bar_rec2[N];
        recombine_vec(eb2.shares, N, Z, e_bar_rec2);
        if (memcmp(e_bar_rec2, e_bar_ref, sizeof(e_bar_ref)) != 0) {
            printf("  [seed %d] e_bar NOT independent of mask randomness\n", t); fails++;
        }
#elif defined(RSDPG)
        FZ_ELEM e_bar_ref[N], e_G_bar_ref[M];
        FP_ELEM V_tr_ref[K][N - K];
        FZ_ELEM W_mat_ref[M][N - M];
        reference_expand(seed_sk, e_bar_ref, e_G_bar_ref, V_tr_ref, W_mat_ref);

        masked_fz_vec_n eb;
        masked_fz_vec_m egb;
        FP_ELEM V_tr[K][N - K];
        FZ_ELEM W_mat[M][N - M];
        uint8_t seed_pk[KEYPAIR_SEED_LENGTH_BYTES];
        masked_expand_private_seed(&eb, &egb, V_tr, W_mat, seed_pk, seed_sh);

        FZ_ELEM e_G_bar_rec[M], e_bar_rec[N];
        recombine_vec(egb.shares, M, Z, e_G_bar_rec);
        recombine_vec(eb.shares, N, Z, e_bar_rec);
        if (memcmp(e_G_bar_rec, e_G_bar_ref, sizeof(e_G_bar_ref)) != 0) {
            printf("  [seed %d] e_G_bar recombination MISMATCH\n", t); fails++;
        }
        if (memcmp(e_bar_rec, e_bar_ref, sizeof(e_bar_ref)) != 0) {
            printf("  [seed %d] e_bar recombination MISMATCH\n", t); fails++;
        }
        if (memcmp(V_tr, V_tr_ref, sizeof(V_tr_ref)) != 0) {
            printf("  [seed %d] V_tr (H) MISMATCH\n", t); fails++;
        }
        if (memcmp(W_mat, W_mat_ref, sizeof(W_mat_ref)) != 0) {
            printf("  [seed %d] W_mat MISMATCH\n", t); fails++;
        }

        mask_random_seed(0xDEADBEEFCAFEBABEULL ^ (uint64_t)t);
        test_share_seed(seed_sh, seed_sk);
        masked_fz_vec_n eb2;
        masked_fz_vec_m egb2;
        FP_ELEM V_tr2[K][N - K];
        FZ_ELEM W_mat2[M][N - M];
        uint8_t seed_pk2[KEYPAIR_SEED_LENGTH_BYTES];
        masked_expand_private_seed(&eb2, &egb2, V_tr2, W_mat2, seed_pk2, seed_sh);
        FZ_ELEM e_bar_rec2[N];
        recombine_vec(eb2.shares, N, Z, e_bar_rec2);
        if (memcmp(e_bar_rec2, e_bar_ref, sizeof(e_bar_ref)) != 0) {
            printf("  [seed %d] e_bar NOT independent of mask randomness\n", t); fails++;
        }
#endif
    }

    if (fails == 0)
        printf("PASS: all %d seeds recombine to the reference e_bar"
#if defined(RSDPG)
               " / e_G_bar"
#endif
               " (mask-randomness independent)\n", NTESTS);
    else
        printf("FAIL: %d mismatches\n", fails);

    return fails ? 1 : 0;
}
