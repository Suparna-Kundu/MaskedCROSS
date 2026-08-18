/* Gadget G1 — MaskedRoundSample (paper Alg 9, Thm 12 t_mask-probing).
 *
 * Per-round ephemeral sampling of one CROSS round i from a *shared* round seed
 * Seed[i]. Masked mirror of the reference CROSS.c per-round block:
 *
 *   csprng_initialize(Seed[i] | Salt, dsc = i + (2*T-1))
 *   csprng_fz_vec (RSDP)  / csprng_fz_inf_w + fz_inf_w_by_fz_matrix (RSDP(G))  -> e'
 *   csprng_fp_vec                                                              -> u'
 *
 * This milestone covers G1.1..G1.4 only. G1.0 (MaskedSeedLeaves, Alg 7) is a
 * separate milestone; here the caller supplies the round seed already Boolean-
 * shared (share-major, SEED_LENGTH_BYTES per share), e.g. via a ShareInput of a
 * reference round seed in the test harness.
 *
 * Sub-gadgets (SecSampleFz/B2A/Refresh/SecPubMatVecFz) are shared with G0 via
 * masked_gadgets_common.{c,h}. Only the accept/reject flags (G1.2) and the
 * plaintext F_p rejection stream (G1.3, Alg-8-literal, see IMPL_NOTES Q1) are
 * ever revealed; recombining the arithmetic output reproduces the reference
 * e'[i] (mod Z) / e'_G[i] (mod Z) / u'[i] (mod P) bit-for-bit.
 *
 *   [[e'[i]]]   arithmetic mod-Z shares, length N   (masked_fz_vec_n)
 *   [[e'_G[i]]] arithmetic mod-Z shares, length M   (masked_fz_vec_m, RSDP(G))
 *   [[u'[i]]]   arithmetic mod-P shares, length N   (masked_fp_vec_n)
 */
#pragma once
#include "masking.h"
#include "masked_types.h"
#include "masked_gadgets_common.h"
#include "parameters.h"
#include <stdint.h>

/* c = 2*T - 1, the per-round domain-separation offset (matches the reference:
 * dsc = CSPRNG_DOMAIN_SEP_CONST + i + (2*T-1)). */
#define G1_ROUND_DSC_OFFSET ((uint16_t)(2 * T - 1))

/* G1 master — MaskedRoundSample (Alg 9). `seed_shares` is share-major
 * (seed_shares[k*SEED_LENGTH_BYTES + j] = share k of round-seed byte j).
 * `salt` (SALT_LENGTH_BYTES) and `round_index` are public. */
#if defined(RSDP)
void masked_round_sample(masked_fz_vec_n *e_bar_prime,
                         masked_fp_vec_n *u_prime,
                         const uint8_t *seed_shares,
                         const uint8_t salt[SALT_LENGTH_BYTES],
                         uint16_t round_index);
#elif defined(RSDPG)
void masked_round_sample(masked_fz_vec_n *e_bar_prime,
                         masked_fz_vec_m *e_G_bar_prime,
                         masked_fp_vec_n *u_prime,
                         FZ_ELEM W_mat[M][N - M],
                         const uint8_t *seed_shares,
                         const uint8_t salt[SALT_LENGTH_BYTES],
                         uint16_t round_index);
#endif
