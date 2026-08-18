/* Gadget G1 — MaskedRoundSample (paper Alg 9). See g1_ephemeral.h.
 *
 * Masked mirror of the reference CROSS.c per-round sampling block. Given the
 * round seed Seed[i] as Boolean shares, plus the public Salt and round index i,
 * it derives the ephemeral ([[e'[i]]], [[e'_G[i]]] for R-SDP(G), [[u'[i]]]) that
 * recombine to exactly the reference e_bar_prime/e_G_bar_prime/u_prime.
 *
 * Byte-stream layout matches the reference CSPRNG exactly: from ONE masked SHAKE
 * state we squeeze first the F_z stream (SecSampleFz, G1.2) then the F_p stream
 * (SecSampleFq, G1.3) — the same order and byte counts csprng_fz_* then
 * csprng_fp_vec consume, so the continuous SHAKE stream aligns bit-for-bit.
 */
#include "g1_ephemeral.h"
#include "masked_gadgets_common.h"
#include "sha3_masked.h"
#include "csprng_hash.h"   /* BITS_FOR_Z, BITS_FOR_P, byte-count macros */
#include <string.h>

/* --- F_z / F_p stream byte counts, exactly as the reference CSPRNG reads --- */
#if defined(RSDP)
#  define FZ_STREAM_BYTES (ROUND_UP(BITS_N_FZ_CT_RNG, 8) / 8)   /* csprng_fz_vec   */
#  define FZ_LEN N
#elif defined(RSDPG)
#  define FZ_STREAM_BYTES (ROUND_UP(BITS_M_FZ_CT_RNG, 8) / 8)   /* csprng_fz_inf_w */
#  define FZ_LEN M
#endif
#define FP_STREAM_BYTES (ROUND_UP(BITS_N_FP_CT_RNG, 8) / 8)      /* csprng_fp_vec   */

/* ------------------------------------------------------------------------- *
 *  G1.1  MaskedSHAKE — absorb shared Seed[i] + public Salt|(i+c), dsc=i+2T-1  *
 *  Mirrors csprng_initialize(Seed[i]|Salt, dsc); SHAKE128 at CATEGORY_1       *
 *  (csprng_initialize uses xof_shake_init(SEED_LENGTH_BYTES*8)).              *
 * ------------------------------------------------------------------------- */
static void g1_masked_shake_init(masked_shake_ctx *ctx,
                                 const uint8_t *seed_shares,
                                 const uint8_t salt[SALT_LENGTH_BYTES],
                                 uint16_t round_index)
{
    mshake_init(ctx, 128);                                  /* SHAKE128, rate 168 */
    mshake_absorb_shared(ctx, seed_shares, SEED_LENGTH_BYTES);   /* Seed[i] shared */
    mshake_absorb_public(ctx, salt, SALT_LENGTH_BYTES);          /* Salt public    */
    {
        const uint16_t dsc =
            (uint16_t)(CSPRNG_DOMAIN_SEP_CONST + round_index + G1_ROUND_DSC_OFFSET);
        uint8_t dsc_le[2] = { (uint8_t)(dsc & 0xff), (uint8_t)((dsc >> 8) & 0xff) };
        mshake_absorb_public(ctx, dsc_le, 2);                    /* i+c public     */
    }
    mshake_finalize(ctx);
}

/* ------------------------------------------------------------------------- *
 *  G1.3  SecSampleFq (Alg 8) — [[u'[i]]] (len N, mod P)                       *
 *                                                                            *
 *  G1.3 secure per IMPL_NOTES Q1 (author-specified): masked comparator +      *
 *  masked B2A, u' never materialized. Follows the G0.3/G0.4 discipline — the   *
 *  F_p SHAKE stream is consumed as Boolean SHARES (never squeezed in the       *
 *  clear); `rnd` is never a plaintext wire:                                    *
 *    (1) extract BITS_FOR_P Boolean-shared bits per candidate from the masked  *
 *        stream, per share (the sub_buffer/refill math is XOR-linear ⇒ runs    *
 *        share-wise, exactly as SecSampleFz does for F_z). Same bits/candidate  *
 *        and LSB-first refill as csprng_fp_vec.                                *
 *    (2) masked comparator cand < P (masked_lessthan_bits), revealing ONLY the *
 *        public accept/reject flag — p=127 degenerates to NOT(AND of 7 bits);  *
 *        p=509 is a genuine 9-bit masked less-than.                            *
 *    (3) masked B2A into F_p of the accepted candidate (masked_b2a_fp) —       *
 *        p=127 byte-indexed mod 127; p=509 multi-limb mod 509.                 *
 *  Recombining Sum[[u'[i]]] mod P == csprng_fp_vec bit-for-bit (correctness    *
 *  unchanged); the value is never recombined into the clear inside the gadget. *
 * ------------------------------------------------------------------------- */
static void g1_sec_sample_fq(masked_fp_vec_n *u_prime, const uint8_t *stream_shares)
{
    const uint64_t maskp = ((uint64_t)1 << BITS_FOR_P) - 1;

    /* per-share uint64 sub-buffer (Boolean, XOR-linear): the XOR-fold over shares
     * reproduces the reference csprng_fp_vec sub_buffer bit-for-bit. Consumed
     * LSB-first and refilled 4 bytes at a time — the exact machine, run per share. */
    uint64_t sub_buffer[NSHARES];
    for (int k = 0; k < NSHARES; k++) {
        sub_buffer[k] = 0;
        for (int i = 0; i < 8; i++)
            sub_buffer[k] |= ((uint64_t)stream_shares[(size_t)k * FP_STREAM_BYTES + i]) << (8 * i);
    }
    int bits_in_sub_buf = 64;   /* public counters, shared across all shares */
    int pos_in_buf = 8;
    int pos_remaining = (int)FP_STREAM_BYTES - pos_in_buf;
    int placed = 0;

    while (placed < N) {
        if (bits_in_sub_buf <= 32 && pos_remaining > 0) {
            int refresh_amount = (pos_remaining >= 4) ? 4 : pos_remaining;
            for (int k = 0; k < NSHARES; k++) {
                uint32_t refresh_buf = 0;
                for (int i = 0; i < refresh_amount; i++)
                    refresh_buf |= ((uint32_t)stream_shares[(size_t)k * FP_STREAM_BYTES + pos_in_buf + i]) << (8 * i);
                sub_buffer[k] |= ((uint64_t)refresh_buf) << bits_in_sub_buf;
            }
            pos_in_buf += refresh_amount;
            bits_in_sub_buf += 8 * refresh_amount;
            pos_remaining -= refresh_amount;
        }

        /* Boolean shares of the BITS_FOR_P-bit candidate (XOR == reference cand) */
        uint16_t cand_sh[NSHARES];
        for (int k = 0; k < NSHARES; k++)
            cand_sh[k] = (uint16_t)(sub_buffer[k] & maskp);

        /* SecAdd(cand, −P); reveal XOR of MSB only (v2 Alg 10) */
        int accept = masked_secadd_cmplt(cand_sh, BITS_FOR_P, (uint16_t)P);
        if (accept) {
            FP_ELEM ar[NSHARES];
            masked_b2a_fp(ar, cand_sh);                    /* masked B2A into F_p */
            masked_refresh_fp(ar);                /* G0.5 Refresh sink */
            for (int k = 0; k < NSHARES; k++)
                u_prime->shares[k][placed] = ar[k];
            placed++;
            secure_zero(ar, sizeof(ar));
        }

        for (int k = 0; k < NSHARES; k++)
            sub_buffer[k] >>= BITS_FOR_P;
        bits_in_sub_buf -= BITS_FOR_P;
    }
    secure_zero(sub_buffer, sizeof(sub_buffer));
}

/* ------------------------------------------------------------------------- *
 *  G1 master — MaskedRoundSample (Alg 9)                                      *
 *  G1.1 -> G1.2 (SecSampleFz) [-> G1.4 SecPubMatVecFz for R-SDP(G)] -> G1.3   *
 * ------------------------------------------------------------------------- */
#if defined(RSDP)
void masked_round_sample(masked_fz_vec_n *e_bar_prime,
                         masked_fp_vec_n *u_prime,
                         const uint8_t *seed_shares,
                         const uint8_t salt[SALT_LENGTH_BYTES],
                         uint16_t round_index)
{
    masked_shake_ctx ctx;
    g1_masked_shake_init(&ctx, seed_shares, salt, round_index);   /* G1.1 */

    /* G1.2: F_z stream first (== csprng_fz_vec), kept Boolean-shared. */
    uint8_t fzstream_sh[NSHARES * FZ_STREAM_BYTES];
    mshake_squeeze_shared(&ctx, fzstream_sh, FZ_STREAM_BYTES);
    masked_sec_sample_fz((FZ_ELEM *)e_bar_prime->shares, N,
                         fzstream_sh, FZ_STREAM_BYTES, (FZ_ELEM)Z, BITS_FOR_Z);

    /* G1.3: F_p stream next (== csprng_fp_vec), kept Boolean-SHARED (secure Q1
     * fix): u' is derived without ever squeezing the stream in the clear. */
    uint8_t fpstream_sh[NSHARES * FP_STREAM_BYTES];
    mshake_squeeze_shared(&ctx, fpstream_sh, FP_STREAM_BYTES);
    g1_sec_sample_fq(u_prime, fpstream_sh);

    secure_zero(fzstream_sh, sizeof(fzstream_sh));
    secure_zero(fpstream_sh, sizeof(fpstream_sh));
}
#elif defined(RSDPG)
void masked_round_sample(masked_fz_vec_n *e_bar_prime,
                         masked_fz_vec_m *e_G_bar_prime,
                         masked_fp_vec_n *u_prime,
                         FZ_ELEM W_mat[M][N - M],
                         const uint8_t *seed_shares,
                         const uint8_t salt[SALT_LENGTH_BYTES],
                         uint16_t round_index)
{
    masked_shake_ctx ctx;
    g1_masked_shake_init(&ctx, seed_shares, salt, round_index);   /* G1.1 */

    /* G1.2: compact F_z stream first (== csprng_fz_inf_w), Boolean-shared. */
    uint8_t fzstream_sh[NSHARES * FZ_STREAM_BYTES];
    mshake_squeeze_shared(&ctx, fzstream_sh, FZ_STREAM_BYTES);
    masked_sec_sample_fz((FZ_ELEM *)e_G_bar_prime->shares, M,
                         fzstream_sh, FZ_STREAM_BYTES, (FZ_ELEM)Z, BITS_FOR_Z);

    /* G1.4: [[e'[i]]] = [[e'_G[i]]] * [W_mat | I] share-wise (== fz_inf_w_by_fz_matrix
     * followed by fz_dz_norm_n; mod-Z reduction is the normalisation). */
    masked_sec_pubmatvec_fz(e_bar_prime, e_G_bar_prime, W_mat);

    /* G1.3: F_p stream next (== csprng_fp_vec), kept Boolean-SHARED (secure Q1
     * fix): u' is derived without ever squeezing the stream in the clear. */
    uint8_t fpstream_sh[NSHARES * FP_STREAM_BYTES];
    mshake_squeeze_shared(&ctx, fpstream_sh, FP_STREAM_BYTES);
    g1_sec_sample_fq(u_prime, fpstream_sh);

    secure_zero(fzstream_sh, sizeof(fzstream_sh));
    secure_zero(fpstream_sh, sizeof(fpstream_sh));
}
#endif
