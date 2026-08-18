/* Gadget G6 — SecCommit (v2 Alg 17). Fully masked: SecA2B + masked SHAKE + Reveal.
 * No intermediate plaintext of s'[i], v̄[i]/v̄_G[i], or Seed[i].
 */
#pragma once
#include "masking.h"
#include "masked_types.h"
#include "parameters.h"
#include <stdint.h>

#if defined(RSDP)
void masked_g6_commit_cmt0(uint8_t cmt0[HASH_DIGEST_LENGTH],
                           const masked_fp_vec_nk *s_prime_sh,
                           const masked_fz_vec_n  *v_bar_sh,
                           const uint8_t salt[SALT_LENGTH_BYTES],
                           uint16_t round_index);
#elif defined(RSDPG)
void masked_g6_commit_cmt0(uint8_t cmt0[HASH_DIGEST_LENGTH],
                           const masked_fp_vec_nk *s_prime_sh,
                           const masked_fz_vec_m  *v_G_bar_sh,
                           const uint8_t salt[SALT_LENGTH_BYTES],
                           uint16_t round_index);
#endif

/* cmt1[i]: absorb Boolean-shared [[Seed[i]]]_B + public Salt|dsc; Reveal digest. */
void masked_g6_commit_cmt1(uint8_t cmt1[HASH_DIGEST_LENGTH],
                           const uint8_t *leaf_shares,
                           const uint8_t salt[SALT_LENGTH_BYTES],
                           uint16_t round_index);
