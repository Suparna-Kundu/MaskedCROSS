/* Gadget G0 — MaskedExpandPrivateSeed (v2 Alg 8). See g0_key_expansion.h.
 *
 * Consumes already-Boolean-shared Seedsk (from SampleSharedSeed / masked KeyGen).
 * No ShareInput / plaintext seed on this path (D1 retired).
 */
#include "g0_key_expansion.h"
#include "masked_gadgets_common.h"
#include "sha3_masked.h"
#include "csprng_hash.h"
#include <string.h>

#if defined(RSDP)
static void masked_expand_public(FP_ELEM V_tr[K][N - K],
                                 const uint8_t seed_pk[KEYPAIR_SEED_LENGTH_BYTES])
{
    const uint16_t dsc = (uint16_t)(CSPRNG_DOMAIN_SEP_CONST + (3 * T + 2));
    CSPRNG_STATE_T st;
    csprng_initialize(&st, seed_pk, KEYPAIR_SEED_LENGTH_BYTES, dsc);
    csprng_fp_mat(V_tr, &st);
}
#elif defined(RSDPG)
static void masked_expand_public(FP_ELEM V_tr[K][N - K],
                                 FZ_ELEM W_mat[M][N - M],
                                 const uint8_t seed_pk[KEYPAIR_SEED_LENGTH_BYTES])
{
    const uint16_t dsc = (uint16_t)(CSPRNG_DOMAIN_SEP_CONST + (3 * T + 2));
    CSPRNG_STATE_T st;
    csprng_initialize(&st, seed_pk, KEYPAIR_SEED_LENGTH_BYTES, dsc);
    csprng_fz_mat(W_mat, &st);
    csprng_fp_mat(V_tr, &st);
}
#endif

#define SEEDLEN KEYPAIR_SEED_LENGTH_BYTES
#define SEEDOUT (2 * KEYPAIR_SEED_LENGTH_BYTES) /* 64 bytes = 4λ bits (OQ5) */

#if defined(RSDP)
#  define FZ_STREAM_BYTES (ROUND_UP(BITS_N_FZ_CT_RNG, 8) / 8)
#elif defined(RSDPG)
#  define FZ_STREAM_BYTES (ROUND_UP(BITS_M_FZ_CT_RNG, 8) / 8)
#endif

#if defined(RSDP)
void masked_expand_private_seed(masked_fz_vec_n *e_bar_shares,
                                FP_ELEM V_tr[K][N - K],
                                uint8_t seed_pk_out[SEEDLEN],
                                const uint8_t seed_sk_shares[NSHARES * SEEDLEN])
#elif defined(RSDPG)
void masked_expand_private_seed(masked_fz_vec_n *e_bar_shares,
                                masked_fz_vec_m *e_G_bar_shares,
                                FP_ELEM V_tr[K][N - K],
                                FZ_ELEM W_mat[M][N - M],
                                uint8_t seed_pk_out[SEEDLEN],
                                const uint8_t seed_sk_shares[NSHARES * SEEDLEN])
#endif
{
    /* --- MaskedSHAKE(seed_sk_shares, dsc=3T+1) -> 64 shared bytes --------- */
    masked_shake_ctx ctx;
    mshake_init(&ctx, 128);
    mshake_absorb_shared(&ctx, seed_sk_shares, SEEDLEN);
    {
        const uint16_t dsc = (uint16_t)(CSPRNG_DOMAIN_SEP_CONST + (3 * T + 1));
        uint8_t dsc_le[2] = { (uint8_t)(dsc & 0xff), (uint8_t)((dsc >> 8) & 0xff) };
        mshake_absorb_public(&ctx, dsc_le, 2);
    }
    mshake_finalize(&ctx);
    uint8_t seedout_sh[NSHARES * SEEDOUT];
    mshake_squeeze_shared(&ctx, seedout_sh, SEEDOUT);

    uint8_t seed_e_sh[NSHARES * SEEDLEN];
    for (int k = 0; k < NSHARES; k++)
        memcpy(&seed_e_sh[(size_t)k * SEEDLEN],
               &seedout_sh[(size_t)k * SEEDOUT], SEEDLEN);
    for (int j = 0; j < SEEDLEN; j++) {
        uint8_t x = 0;
        for (int k = 0; k < NSHARES; k++)
            x ^= seedout_sh[(size_t)k * SEEDOUT + SEEDLEN + j];
        seed_pk_out[j] = x; /* reveal public half */
    }

#if defined(RSDP)
    masked_expand_public(V_tr, seed_pk_out);
#elif defined(RSDPG)
    masked_expand_public(V_tr, W_mat, seed_pk_out);
#endif

    masked_shake_ctx ctx_e;
    mshake_init(&ctx_e, 128);
    mshake_absorb_shared(&ctx_e, seed_e_sh, SEEDLEN);
    {
        const uint16_t dsc = (uint16_t)(CSPRNG_DOMAIN_SEP_CONST + (3 * T + 3));
        uint8_t dsc_le[2] = { (uint8_t)(dsc & 0xff), (uint8_t)((dsc >> 8) & 0xff) };
        mshake_absorb_public(&ctx_e, dsc_le, 2);
    }
    mshake_finalize(&ctx_e);

    uint8_t fzstream_sh[NSHARES * FZ_STREAM_BYTES];
    mshake_squeeze_shared(&ctx_e, fzstream_sh, FZ_STREAM_BYTES);

#if defined(RSDP)
    masked_sec_sample_fz((FZ_ELEM *)e_bar_shares->shares, N,
                         fzstream_sh, FZ_STREAM_BYTES, (FZ_ELEM)Z, BITS_FOR_Z);
    for (int j = 0; j < N; j++) {
        FZ_ELEM col[NSHARES];
        for (int k = 0; k < NSHARES; k++) col[k] = e_bar_shares->shares[k][j];
        masked_refresh_fz(col, (FZ_ELEM)Z);
        for (int k = 0; k < NSHARES; k++) e_bar_shares->shares[k][j] = col[k];
    }
#elif defined(RSDPG)
    masked_sec_sample_fz((FZ_ELEM *)e_G_bar_shares->shares, M,
                         fzstream_sh, FZ_STREAM_BYTES, (FZ_ELEM)Z, BITS_FOR_Z);
    masked_sec_pubmatvec_fz(e_bar_shares, e_G_bar_shares, W_mat);
    for (int j = 0; j < N; j++) {
        FZ_ELEM col[NSHARES];
        for (int k = 0; k < NSHARES; k++) col[k] = e_bar_shares->shares[k][j];
        masked_refresh_fz(col, (FZ_ELEM)Z);
        for (int k = 0; k < NSHARES; k++) e_bar_shares->shares[k][j] = col[k];
    }
#endif

    secure_zero(seedout_sh, sizeof(seedout_sh));
    secure_zero(seed_e_sh, sizeof(seed_e_sh));
    secure_zero(fzstream_sh, sizeof(fzstream_sh));
}
