/* Masked CROSS Sign — capstone driver (v2 Alg 21). See cross_sign_masked.h.
 *
 * Consumes masked_sk_t (d Seedsk shares). No ShareInput / plaintext seed_sk.
 * G6 is fully masked (Alg 17). y[i] revealed after G7 before chall2 (OQ10).
 *
 * Host memory/speed tradeoff (IMPL_NOTES #3): per-round ([[e'[i]]], [[u'[i]]],
 * and G2's [[v̄[i]]] / [[v̄_G[i]]]) are computed once in the commitment loop and
 * reused by G7 and G8 Reveal — no second/third G1(+G2) pass. Security: same
 * SNI share-reuse composition as Theorem 14 (see IMPL_NOTES).
 */
#include "cross_sign_masked.h"

#include "parameters.h"

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#include "csprng_hash.h"
#pragma GCC diagnostic pop
#include "pack_unpack.h"
#include "merkle_tree.h"

#include "masking.h"
#include "masked_types.h"
#include "g0_key_expansion.h"
#include "g1_0_seedtree.h"
#include "g1_ephemeral.h"
#include "g2_transitive.h"
#include "g3_restr_lift.h"
#include "g4_secmult.h"
#include "g5_syndrome.h"
#include "g6_commit.h"
#include "g7_response.h"

#include <string.h>
#include <assert.h>
#include <stdlib.h>

#ifdef PROFILE_MASKED
#define HIGH_PERFORMANCE_X86_64
#include "timing_and_stat.h"
#include "profile_accum.h"
/* Single timer for exclusive phases; conversions use separate nested timers
 * inside masked_gadgets_common.c (B2A / SecA2B). Same phase id may fire many times. */
static uint64_t _prof_t0;
#define PROF_BEGIN(id) do { _prof_t0 = x86_64_rtdsc(); } while (0)
#define PROF_END(id)   do { profile_add((id), x86_64_rtdsc() - _prof_t0); } while (0)
#else
#define PROF_BEGIN(id) do { } while (0)
#define PROF_END(id)   do { } while (0)
#endif

static void gather_round_seed_shares(uint8_t seed_sh[NSHARES * SEED_LENGTH_BYTES],
                                     const uint8_t *leaves_shares, uint16_t i)
{
    for (int k = 0; k < NSHARES; k++)
        memcpy(&seed_sh[(size_t)k * SEED_LENGTH_BYTES],
               &leaves_shares[(size_t)k * T * SEED_LENGTH_BYTES +
                              (size_t)i * SEED_LENGTH_BYTES],
               SEED_LENGTH_BYTES);
}

static void recombine_fp_n(FP_ELEM out[N], const masked_fp_vec_n *sh)
{
    for (int j = 0; j < N; j++) {
        uint32_t acc = 0;
        for (int k = 0; k < NSHARES; k++) acc += (uint32_t)sh->shares[k][j];
        out[j] = (FP_ELEM)(acc % (uint32_t)P);
    }
}

#if defined(RSDP)
static void reveal_fz_n(FZ_ELEM out[N], const masked_fz_vec_n *sh)
{
    for (int j = 0; j < N; j++) {
        uint32_t acc = 0;
        for (int k = 0; k < NSHARES; k++) acc += (uint32_t)sh->shares[k][j];
        out[j] = (FZ_ELEM)(acc % (uint32_t)Z);
    }
}
#elif defined(RSDPG)
static void reveal_fz_m(FZ_ELEM out[M], const masked_fz_vec_m *sh)
{
    for (int j = 0; j < M; j++) {
        uint32_t acc = 0;
        for (int k = 0; k < NSHARES; k++) acc += (uint32_t)sh->shares[k][j];
        out[j] = (FZ_ELEM)(acc % (uint32_t)Z);
    }
}
#endif

static void cross_sign_masked_core(const masked_sk_t *SK,
                                   const char *m,
                                   uint64_t mlen,
                                   CROSS_sig_t *sig,
                                   const uint8_t *root_shares_override)
{
    memset(sig, 0, sizeof(CROSS_sig_t));

    /* ===================== G0 : masked key expansion ===================== */
    FP_ELEM V_tr[K][N - K];
    masked_fz_vec_n e_bar_sh;
    uint8_t seed_pk_unused[KEYPAIR_SEED_LENGTH_BYTES];
    PROF_BEGIN(PROF_G0);
#if defined(RSDP)
    masked_expand_private_seed(&e_bar_sh, V_tr, seed_pk_unused, SK->seed_sk_shares);
#elif defined(RSDPG)
    masked_fz_vec_m e_G_bar_sh;
    FZ_ELEM W_mat[M][N - M];
    masked_expand_private_seed(&e_bar_sh, &e_G_bar_sh, V_tr, W_mat,
                               seed_pk_unused, SK->seed_sk_shares);
#endif
    PROF_END(PROF_G0);
    secure_zero(seed_pk_unused, sizeof(seed_pk_unused));

    randombytes(sig->salt, SALT_LENGTH_BYTES);

    /* ================== G1.0 : SampleSharedSeed root + masked leaves ====== *
     * Alg 9 invariant: root never plaintext. Path uses shared tree / leaves. */
    uint8_t leaves_shares[NSHARES * T * SEED_LENGTH_BYTES];
#if !defined(NO_TREES)
    uint8_t *tree_shares = (uint8_t *)malloc(
        (size_t)NSHARES * (size_t)NUM_NODES_SEED_TREE * SEED_LENGTH_BYTES);
    assert(tree_shares);
#else
    uint8_t *tree_shares = NULL;
#endif
    PROF_BEGIN(PROF_G1_0);
    if (root_shares_override) {
        masked_seed_leaves_from_root_shares(root_shares_override, sig->salt,
                                            leaves_shares, tree_shares);
    } else {
        masked_seed_leaves(sig->salt, leaves_shares, tree_shares);
    }
    PROF_END(PROF_G1_0);

    uint8_t cmt_0[T][HASH_DIGEST_LENGTH] = {0};
    uint8_t cmt_1[T * HASH_DIGEST_LENGTH] = {0};

    /* Per-round cache: one G1+G2; G7 and G8 Reveal reuse the same shares.
     * Heap (not stack): RSDP-small T=520 × d shares is hundreds of KB. */
    masked_fz_vec_n *e_bar_prime_cache =
        (masked_fz_vec_n *)malloc((size_t)T * sizeof(masked_fz_vec_n));
    masked_fp_vec_n *u_prime_cache =
        (masked_fp_vec_n *)malloc((size_t)T * sizeof(masked_fp_vec_n));
#if defined(RSDP)
    masked_fz_vec_n *v_bar_cache =
        (masked_fz_vec_n *)malloc((size_t)T * sizeof(masked_fz_vec_n));
    assert(e_bar_prime_cache && u_prime_cache && v_bar_cache);
#elif defined(RSDPG)
    masked_fz_vec_m *v_G_bar_cache =
        (masked_fz_vec_m *)malloc((size_t)T * sizeof(masked_fz_vec_m));
    assert(e_bar_prime_cache && u_prime_cache && v_G_bar_cache);
#endif

    /* ======================= LOOP 1 : G1->G6 per round ===================== */
    for (uint16_t i = 0; i < T; i++) {
        uint8_t seed_sh_i[NSHARES * SEED_LENGTH_BYTES];
        gather_round_seed_shares(seed_sh_i, leaves_shares, i);

#if defined(RSDP)
        PROF_BEGIN(PROF_G1);
        masked_round_sample(&e_bar_prime_cache[i], &u_prime_cache[i],
                            seed_sh_i, sig->salt, i);
        PROF_END(PROF_G1);

        PROF_BEGIN(PROF_G2);
        masked_restr_vec_sub(&v_bar_cache[i], &e_bar_sh, &e_bar_prime_cache[i]);
        PROF_END(PROF_G2);

        masked_fp_vec_n v_sh;
        PROF_BEGIN(PROF_G3);
        masked_restr_vec_to_fp(&v_bar_cache[i], &v_sh);
        PROF_END(PROF_G3);
#elif defined(RSDPG)
        masked_fz_vec_m e_G_bar_prime_sh;
        PROF_BEGIN(PROF_G1);
        masked_round_sample(&e_bar_prime_cache[i], &e_G_bar_prime_sh, &u_prime_cache[i],
                            W_mat, seed_sh_i, sig->salt, i);
        PROF_END(PROF_G1);

        masked_fz_vec_n v_bar_sh;
        PROF_BEGIN(PROF_G2);
        masked_restr_inf_w_sub(&v_G_bar_cache[i], &e_G_bar_sh, &e_G_bar_prime_sh);
        masked_restr_vec_sub(&v_bar_sh, &e_bar_sh, &e_bar_prime_cache[i]);
        PROF_END(PROF_G2);
        secure_zero(&e_G_bar_prime_sh, sizeof(e_G_bar_prime_sh));

        masked_fp_vec_n v_sh;
        PROF_BEGIN(PROF_G3);
        masked_restr_vec_to_fp(&v_bar_sh, &v_sh);
        PROF_END(PROF_G3);
        secure_zero(&v_bar_sh, sizeof(v_bar_sh));
#endif

        masked_fp_vec_n u_sh;
        PROF_BEGIN(PROF_G4);
        masked_fp_vec_pointwise(&v_sh, &u_prime_cache[i], &u_sh);
        PROF_END(PROF_G4);

        masked_fp_vec_nk s_prime_sh;
        PROF_BEGIN(PROF_G5);
        masked_fp_vec_by_fp_matrix(&u_sh, V_tr, &s_prime_sh);
        PROF_END(PROF_G5);

        PROF_BEGIN(PROF_G6);
#if defined(RSDP)
        masked_g6_commit_cmt0(cmt_0[i], &s_prime_sh, &v_bar_cache[i], sig->salt, i);
#elif defined(RSDPG)
        masked_g6_commit_cmt0(cmt_0[i], &s_prime_sh, &v_G_bar_cache[i], sig->salt, i);
#endif
        masked_g6_commit_cmt1(&cmt_1[(size_t)i * HASH_DIGEST_LENGTH],
                              seed_sh_i, sig->salt, i);
        PROF_END(PROF_G6);
    }

    PROF_BEGIN(PROF_G8_PUB);
    uint8_t digest_cmt0_cmt1[2 * HASH_DIGEST_LENGTH];
#if defined(NO_TREES)
    tree_root(digest_cmt0_cmt1, cmt_0);
#else
    uint8_t merkle_tree_0[NUM_NODES_MERKLE_TREE * HASH_DIGEST_LENGTH];
    tree_root(digest_cmt0_cmt1, merkle_tree_0, cmt_0);
#endif
    hash(digest_cmt0_cmt1 + HASH_DIGEST_LENGTH, cmt_1, sizeof(cmt_1), HASH_DOMAIN_SEP_CONST);
    hash(sig->digest_cmt, digest_cmt0_cmt1, sizeof(digest_cmt0_cmt1), HASH_DOMAIN_SEP_CONST);

    uint8_t digest_msg_cmt_salt[2 * HASH_DIGEST_LENGTH + SALT_LENGTH_BYTES];
    hash(digest_msg_cmt_salt, (const uint8_t *)m, mlen, HASH_DOMAIN_SEP_CONST);
    memcpy(digest_msg_cmt_salt + HASH_DIGEST_LENGTH, sig->digest_cmt, HASH_DIGEST_LENGTH);
    memcpy(digest_msg_cmt_salt + 2 * HASH_DIGEST_LENGTH, sig->salt, SALT_LENGTH_BYTES);

    uint8_t digest_chall_1[HASH_DIGEST_LENGTH];
    hash(digest_chall_1, digest_msg_cmt_salt, sizeof(digest_msg_cmt_salt), HASH_DOMAIN_SEP_CONST);

    const uint16_t dsc_csprng_chall_1 = CSPRNG_DOMAIN_SEP_CONST + (3 * T - 1);
    FP_ELEM chall_1[T];
    CSPRNG_STATE_T csprng_state;
    csprng_initialize(&csprng_state, digest_chall_1, sizeof(digest_chall_1), dsc_csprng_chall_1);
    csprng_fp_vec_chall_1(chall_1, &csprng_state);
    PROF_END(PROF_G8_PUB);

    /* ============ LOOP 2 : G7 from cached G1 material, reveal y[i] ========= */
    FP_ELEM y[T][N];
    for (uint16_t i = 0; i < T; i++) {
        masked_fp_vec_n y_sh;
        PROF_BEGIN(PROF_G7);
        masked_first_resp(&u_prime_cache[i], chall_1[i], &e_bar_prime_cache[i], &y_sh);
        PROF_END(PROF_G7);
        recombine_fp_n(y[i], &y_sh);
    }

    PROF_BEGIN(PROF_G8_PUB);
    uint8_t y_digest_chall_1[T * DENSELY_PACKED_FP_VEC_SIZE + HASH_DIGEST_LENGTH];
    for (int x = 0; x < T; x++)
        pack_fp_vec(y_digest_chall_1 + ((size_t)x * DENSELY_PACKED_FP_VEC_SIZE), y[x]);
    memcpy(y_digest_chall_1 + (size_t)T * DENSELY_PACKED_FP_VEC_SIZE,
           digest_chall_1, HASH_DIGEST_LENGTH);

    hash(sig->digest_chall_2, y_digest_chall_1, sizeof(y_digest_chall_1), HASH_DOMAIN_SEP_CONST);

    uint8_t chall_2[T] = {0};
    expand_digest_to_fixed_weight(chall_2, sig->digest_chall_2);

#if defined(NO_TREES)
    tree_proof(sig->proof, cmt_0, chall_2);
#else
    tree_proof(sig->proof, merkle_tree_0, chall_2);
#endif
    masked_publish_seed_path(sig->path, chall_2, leaves_shares, tree_shares);
    PROF_END(PROF_G8_PUB);

    /* G8: closed rounds Reveal from cached G2 output (OQ10 ordering kept). */
    int published_rsps = 0;
    for (int i = 0; i < T; i++) {
        if (chall_2[i] == 0) {
            assert(published_rsps < T - W);
            pack_fp_vec(sig->resp_0[published_rsps].y, y[i]);

            PROF_BEGIN(PROF_G8_REVEAL);
#if defined(RSDP)
            FZ_ELEM v_plain[N];
            reveal_fz_n(v_plain, &v_bar_cache[i]);
            pack_fz_vec(sig->resp_0[published_rsps].v_bar, v_plain);
            secure_zero(v_plain, sizeof(v_plain));
#elif defined(RSDPG)
            FZ_ELEM v_plain[M];
            reveal_fz_m(v_plain, &v_G_bar_cache[i]);
            pack_fz_rsdp_g_vec(sig->resp_0[published_rsps].v_G_bar, v_plain);
            secure_zero(v_plain, sizeof(v_plain));
#endif
            PROF_END(PROF_G8_REVEAL);
            memcpy(sig->resp_1[published_rsps],
                   &cmt_1[(size_t)i * HASH_DIGEST_LENGTH], HASH_DIGEST_LENGTH);
            published_rsps++;
        }
    }

    secure_zero(&e_bar_sh, sizeof(e_bar_sh));
#if defined(RSDPG)
    secure_zero(&e_G_bar_sh, sizeof(e_G_bar_sh));
#endif
    secure_zero(e_bar_prime_cache, (size_t)T * sizeof(*e_bar_prime_cache));
    secure_zero(u_prime_cache, (size_t)T * sizeof(*u_prime_cache));
#if defined(RSDP)
    secure_zero(v_bar_cache, (size_t)T * sizeof(*v_bar_cache));
    free(v_bar_cache);
#elif defined(RSDPG)
    secure_zero(v_G_bar_cache, (size_t)T * sizeof(*v_G_bar_cache));
    free(v_G_bar_cache);
#endif
    free(e_bar_prime_cache);
    free(u_prime_cache);
    secure_zero(leaves_shares, sizeof(leaves_shares));
#if !defined(NO_TREES)
    secure_zero(tree_shares,
                (size_t)NSHARES * (size_t)NUM_NODES_SEED_TREE * SEED_LENGTH_BYTES);
    free(tree_shares);
#endif
}

void CROSS_sign_masked(const masked_sk_t *SK,
                       const char *m,
                       uint64_t mlen,
                       CROSS_sig_t *sig)
{
    cross_sign_masked_core(SK, m, mlen, sig, NULL);
}

void CROSS_sign_masked_with_root_shares(
                       const masked_sk_t *SK,
                       const char *m,
                       uint64_t mlen,
                       CROSS_sig_t *sig,
                       const uint8_t root_shares[NSHARES * SEED_LENGTH_BYTES])
{
    cross_sign_masked_core(SK, m, mlen, sig, root_shares);
}

int crypto_sign_masked(unsigned char *sm,
                       unsigned long long *smlen,
                       const unsigned char *m,
                       unsigned long long mlen,
                       const unsigned char *sk)
{
    memcpy(sm, m, mlen);
    cross_sign_masked_core((const masked_sk_t *)sk,
                           (const char *const)m,
                           (const uint64_t)mlen,
                           (CROSS_sig_t *)(sm + mlen),
                           NULL);
    *smlen = mlen + (unsigned long long)sizeof(CROSS_sig_t);
    return 0;
}
