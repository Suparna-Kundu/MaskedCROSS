/* Gadget G0 — MaskedExpandPrivateSeed (v2 Alg 8, Thm 8).
 *
 * Input is already-Boolean-shared Seedsk (NSHARES * KEYPAIR_SEED_LENGTH_BYTES,
 * share-major). No plaintext seed / ShareInput on this path.
 */
#pragma once
#include "masking.h"
#include "masked_types.h"
#include "masked_gadgets_common.h"
#include "parameters.h"

#if defined(RSDP)
void masked_expand_private_seed(masked_fz_vec_n *e_bar_shares,
                                FP_ELEM V_tr[K][N - K],
                                uint8_t seed_pk_out[KEYPAIR_SEED_LENGTH_BYTES],
                                const uint8_t seed_sk_shares[NSHARES * KEYPAIR_SEED_LENGTH_BYTES]);
#elif defined(RSDPG)
void masked_expand_private_seed(masked_fz_vec_n *e_bar_shares,
                                masked_fz_vec_m *e_G_bar_shares,
                                FP_ELEM V_tr[K][N - K],
                                FZ_ELEM W_mat[M][N - M],
                                uint8_t seed_pk_out[KEYPAIR_SEED_LENGTH_BYTES],
                                const uint8_t seed_sk_shares[NSHARES * KEYPAIR_SEED_LENGTH_BYTES]);
#endif
