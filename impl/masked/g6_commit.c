/* Gadget G6 — SecCommit (v2 Algorithm 17). */
#include "g6_commit.h"
#include "masked_gadgets_common.h"
#include "sha3_masked.h"
#include "pack_unpack.h"
#include "csprng_hash.h"
#include <string.h>

static void g6_dsc_le(uint8_t out[2], uint16_t round_index)
{
    const uint16_t dsc = (uint16_t)(HASH_DOMAIN_SEP_CONST + round_index + (2 * T - 1));
    out[0] = (uint8_t)(dsc & 0xff);
    out[1] = (uint8_t)((dsc >> 8) & 0xff);
}

static void reveal_digest(uint8_t out[HASH_DIGEST_LENGTH],
                          const uint8_t dig_sh[NSHARES * HASH_DIGEST_LENGTH])
{
    for (int j = 0; j < HASH_DIGEST_LENGTH; j++) {
        uint8_t x = 0;
        for (int k = 0; k < NSHARES; k++)
            x ^= dig_sh[(size_t)k * HASH_DIGEST_LENGTH + j];
        out[j] = x;
    }
}

/* Pack Boolean-shared FP syndrome: per-share pack of the bit-masked share values. */
static void pack_fp_syn_shared(uint8_t out_sh[NSHARES * DENSELY_PACKED_FP_SYN_SIZE],
                               const uint16_t bool_sh[][NSHARES], /* [N-K][NSHARES] */
                               int len)
{
    const uint16_t mask = (uint16_t)((1u << BITS_FOR_P) - 1u);
    for (int k = 0; k < NSHARES; k++) {
        FP_ELEM tmp[N - K];
        for (int j = 0; j < len; j++)
            tmp[j] = (FP_ELEM)(bool_sh[j][k] & mask);
        pack_fp_syn(&out_sh[(size_t)k * DENSELY_PACKED_FP_SYN_SIZE], tmp);
        secure_zero(tmp, sizeof(tmp));
    }
}

#if defined(RSDP)
static void pack_fz_vec_shared(uint8_t out_sh[NSHARES * DENSELY_PACKED_FZ_VEC_SIZE],
                               const uint16_t bool_sh[][NSHARES],
                               int len)
{
    const uint16_t mask = (uint16_t)((1u << BITS_FOR_Z) - 1u);
    for (int k = 0; k < NSHARES; k++) {
        FZ_ELEM tmp[N];
        for (int j = 0; j < len; j++)
            tmp[j] = (FZ_ELEM)(bool_sh[j][k] & mask);
        pack_fz_vec(&out_sh[(size_t)k * DENSELY_PACKED_FZ_VEC_SIZE], tmp);
        secure_zero(tmp, sizeof(tmp));
    }
}
#elif defined(RSDPG)
static void pack_fz_g_shared(uint8_t out_sh[NSHARES * DENSELY_PACKED_FZ_RSDP_G_VEC_SIZE],
                             const uint16_t bool_sh[][NSHARES],
                             int len)
{
    const uint16_t mask = (uint16_t)((1u << BITS_FOR_Z) - 1u);
    for (int k = 0; k < NSHARES; k++) {
        FZ_ELEM tmp[M];
        for (int j = 0; j < len; j++)
            tmp[j] = (FZ_ELEM)(bool_sh[j][k] & mask);
        pack_fz_rsdp_g_vec(&out_sh[(size_t)k * DENSELY_PACKED_FZ_RSDP_G_VEC_SIZE], tmp);
        secure_zero(tmp, sizeof(tmp));
    }
}
#endif

#if defined(RSDP)
void masked_g6_commit_cmt0(uint8_t cmt0[HASH_DIGEST_LENGTH],
                           const masked_fp_vec_nk *s_prime_sh,
                           const masked_fz_vec_n  *v_bar_sh,
                           const uint8_t salt[SALT_LENGTH_BYTES],
                           uint16_t round_index)
{
    uint16_t s_bool[N - K][NSHARES];
    uint16_t v_bool[N][NSHARES];

    for (int j = 0; j < N - K; j++) {
        FP_ELEM col[NSHARES];
        for (int k = 0; k < NSHARES; k++) col[k] = s_prime_sh->shares[k][j];
        masked_seca2b_fp(s_bool[j], col);
        secure_zero(col, sizeof(col));
    }
    for (int j = 0; j < N; j++) {
        FZ_ELEM col[NSHARES];
        for (int k = 0; k < NSHARES; k++) col[k] = v_bar_sh->shares[k][j];
        masked_seca2b_fz(v_bool[j], col, (FZ_ELEM)Z);
        secure_zero(col, sizeof(col));
    }

    uint8_t s_pack_sh[NSHARES * DENSELY_PACKED_FP_SYN_SIZE];
    uint8_t v_pack_sh[NSHARES * DENSELY_PACKED_FZ_VEC_SIZE];
    pack_fp_syn_shared(s_pack_sh, s_bool, N - K);
    pack_fz_vec_shared(v_pack_sh, v_bool, N);

    /* Concatenate pack(s')|pack(v) as shared bytes for absorb. */
    const size_t body = DENSELY_PACKED_FP_SYN_SIZE + DENSELY_PACKED_FZ_VEC_SIZE;
    uint8_t body_sh[NSHARES * (DENSELY_PACKED_FP_SYN_SIZE + DENSELY_PACKED_FZ_VEC_SIZE)];
    for (int k = 0; k < NSHARES; k++) {
        memcpy(&body_sh[(size_t)k * body],
               &s_pack_sh[(size_t)k * DENSELY_PACKED_FP_SYN_SIZE],
               DENSELY_PACKED_FP_SYN_SIZE);
        memcpy(&body_sh[(size_t)k * body + DENSELY_PACKED_FP_SYN_SIZE],
               &v_pack_sh[(size_t)k * DENSELY_PACKED_FZ_VEC_SIZE],
               DENSELY_PACKED_FZ_VEC_SIZE);
    }

    masked_shake_ctx ctx;
    const int shake_val = (SEED_LENGTH_BYTES * 8 <= 128) ? 128 : 256;
    mshake_init(&ctx, shake_val);
    mshake_absorb_shared(&ctx, body_sh, body);
    mshake_absorb_public(&ctx, salt, SALT_LENGTH_BYTES);
    uint8_t dsc_le[2];
    g6_dsc_le(dsc_le, round_index);
    mshake_absorb_public(&ctx, dsc_le, 2);
    mshake_finalize(&ctx);

    uint8_t dig_sh[NSHARES * HASH_DIGEST_LENGTH];
    mshake_squeeze_shared(&ctx, dig_sh, HASH_DIGEST_LENGTH);
    reveal_digest(cmt0, dig_sh);

    secure_zero(s_bool, sizeof(s_bool));
    secure_zero(v_bool, sizeof(v_bool));
    secure_zero(s_pack_sh, sizeof(s_pack_sh));
    secure_zero(v_pack_sh, sizeof(v_pack_sh));
    secure_zero(body_sh, sizeof(body_sh));
    secure_zero(dig_sh, sizeof(dig_sh));
}
#elif defined(RSDPG)
void masked_g6_commit_cmt0(uint8_t cmt0[HASH_DIGEST_LENGTH],
                           const masked_fp_vec_nk *s_prime_sh,
                           const masked_fz_vec_m  *v_G_bar_sh,
                           const uint8_t salt[SALT_LENGTH_BYTES],
                           uint16_t round_index)
{
    uint16_t s_bool[N - K][NSHARES];
    uint16_t v_bool[M][NSHARES];

    for (int j = 0; j < N - K; j++) {
        FP_ELEM col[NSHARES];
        for (int k = 0; k < NSHARES; k++) col[k] = s_prime_sh->shares[k][j];
        masked_seca2b_fp(s_bool[j], col);
        secure_zero(col, sizeof(col));
    }
    for (int j = 0; j < M; j++) {
        FZ_ELEM col[NSHARES];
        for (int k = 0; k < NSHARES; k++) col[k] = v_G_bar_sh->shares[k][j];
        masked_seca2b_fz(v_bool[j], col, (FZ_ELEM)Z);
        secure_zero(col, sizeof(col));
    }

    uint8_t s_pack_sh[NSHARES * DENSELY_PACKED_FP_SYN_SIZE];
    uint8_t v_pack_sh[NSHARES * DENSELY_PACKED_FZ_RSDP_G_VEC_SIZE];
    pack_fp_syn_shared(s_pack_sh, s_bool, N - K);
    pack_fz_g_shared(v_pack_sh, v_bool, M);

    const size_t body = DENSELY_PACKED_FP_SYN_SIZE + DENSELY_PACKED_FZ_RSDP_G_VEC_SIZE;
    uint8_t body_sh[NSHARES * (DENSELY_PACKED_FP_SYN_SIZE + DENSELY_PACKED_FZ_RSDP_G_VEC_SIZE)];
    for (int k = 0; k < NSHARES; k++) {
        memcpy(&body_sh[(size_t)k * body],
               &s_pack_sh[(size_t)k * DENSELY_PACKED_FP_SYN_SIZE],
               DENSELY_PACKED_FP_SYN_SIZE);
        memcpy(&body_sh[(size_t)k * body + DENSELY_PACKED_FP_SYN_SIZE],
               &v_pack_sh[(size_t)k * DENSELY_PACKED_FZ_RSDP_G_VEC_SIZE],
               DENSELY_PACKED_FZ_RSDP_G_VEC_SIZE);
    }

    masked_shake_ctx ctx;
    const int shake_val = (SEED_LENGTH_BYTES * 8 <= 128) ? 128 : 256;
    mshake_init(&ctx, shake_val);
    mshake_absorb_shared(&ctx, body_sh, body);
    mshake_absorb_public(&ctx, salt, SALT_LENGTH_BYTES);
    uint8_t dsc_le[2];
    g6_dsc_le(dsc_le, round_index);
    mshake_absorb_public(&ctx, dsc_le, 2);
    mshake_finalize(&ctx);

    uint8_t dig_sh[NSHARES * HASH_DIGEST_LENGTH];
    mshake_squeeze_shared(&ctx, dig_sh, HASH_DIGEST_LENGTH);
    reveal_digest(cmt0, dig_sh);

    secure_zero(s_bool, sizeof(s_bool));
    secure_zero(v_bool, sizeof(v_bool));
    secure_zero(s_pack_sh, sizeof(s_pack_sh));
    secure_zero(v_pack_sh, sizeof(v_pack_sh));
    secure_zero(body_sh, sizeof(body_sh));
    secure_zero(dig_sh, sizeof(dig_sh));
}
#endif

void masked_g6_commit_cmt1(uint8_t cmt1[HASH_DIGEST_LENGTH],
                           const uint8_t *leaf_shares,
                           const uint8_t salt[SALT_LENGTH_BYTES],
                           uint16_t round_index)
{
    masked_shake_ctx ctx;
    const int shake_val = (SEED_LENGTH_BYTES * 8 <= 128) ? 128 : 256;
    mshake_init(&ctx, shake_val);
    mshake_absorb_shared(&ctx, leaf_shares, SEED_LENGTH_BYTES);
    mshake_absorb_public(&ctx, salt, SALT_LENGTH_BYTES);
    uint8_t dsc_le[2];
    g6_dsc_le(dsc_le, round_index);
    mshake_absorb_public(&ctx, dsc_le, 2);
    mshake_finalize(&ctx);

    uint8_t dig_sh[NSHARES * HASH_DIGEST_LENGTH];
    mshake_squeeze_shared(&ctx, dig_sh, HASH_DIGEST_LENGTH);
    reveal_digest(cmt1, dig_sh);
    secure_zero(dig_sh, sizeof(dig_sh));
}
