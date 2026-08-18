/* Shared masked sub-gadgets (v2 paper), factored so G0/G1/G6 reuse one copy:
 *
 *   B2A            (G0.4)  D-B2A-bitserial: SPOG19 1bitB2A × μ + Horner
 *   Refresh        (G0.5)  Barthe RefreshM / pairwise SNI — sole schedule refresh
 *   RefreshBoolean         same pairwise structure over XOR (G1.0 / G6.0 wrap)
 *   SecSampleFz    (G0.3)  masked rejection sampling; SecAdd comparator
 *   SecA2B         (G6.0)  D-A2B-SecA2BModp + Boolean Refresh at boundary
 *   SecPubMatVecFz (G0.6)  R-SDP(G) share-wise expand
 *
 * Note: cheap CGMZ ``RefreshAdd'' is gone — it was only for the superseded
 * table B2A. Bitserial 1bitB2A uses its own LinearRefresh internally (SPOG19).
 */
#pragma once
#include "masking.h"
#include "masked_types.h"
#include "parameters.h"

/* --- SampleSharedSeed (Alg 2 / G0.1): d independent uniform Boolean shares.
 * Never materializes the combined value. Length-parametric: KeyGen uses
 * KEYPAIR_SEED_LENGTH_BYTES (2λ); G1.0 MaskedSeedLeaves uses SEED_LENGTH_BYTES (λ). */
void masked_sample_shared_bytes(uint8_t *out_shares, size_t nbytes);
void masked_sample_shared_seed(uint8_t out_shares[NSHARES * KEYPAIR_SEED_LENGTH_BYTES]);

/* B2A: D-B2A-bitserial — SPOG19 1bitB2A × μ with Horner in prime field F_q.
 * (Not Alg 4 table; not CGTZ23 mod-switch.) */
void masked_b2a(FZ_ELEM out[NSHARES], const FZ_ELEM in_bool[NSHARES], FZ_ELEM z);

/* Refresh (G0.5): tmask-SNI RefreshM (Barthe et al.), cost d(d-1)/2. */
void masked_refresh_fz(FZ_ELEM a[NSHARES], FZ_ELEM z);
void masked_refresh_fp(FP_ELEM a[NSHARES]);

/* Refresh over XOR (Boolean domain): same pairwise SNI structure as G0.5.
 * Use at G1.0 after NI MaskedSHAKE, and inside SecA2BModp wrap. */
void masked_refresh_boolean(uint8_t *buf, size_t nbytes);

/* SecSampleFz (Alg 3). */
void masked_sec_sample_fz(FZ_ELEM *out_shares, int len,
                          const uint8_t *stream_shares, int stream_bytes,
                          FZ_ELEM z, int bits_for_z);

/* Single-bit ISW AND (= SecAnd). */
void masked_bit_and(uint8_t c[NSHARES], const uint8_t a[NSHARES], const uint8_t b[NSHARES]);

/* Masked comparator via SecAdd(cand, -cval); reveal XOR of MSB only.
 * Returns 1 iff cand < cval. */
int masked_secadd_cmplt(const uint16_t cand_sh[NSHARES], int bits, uint16_t cval);

/* Masked B2A into F_p — D-B2A-bitserial for all maintained (p,b) pairs. */
void masked_b2a_fp(FP_ELEM out[NSHARES], const uint16_t cand_sh[NSHARES]);

/* SecA2B: D-A2B-SecA2BModp (Bronchain–Cassiers) + Boolean Refresh (G0.5)
 * at the gadget boundary for SNI composition into the paper proof tree. */
void masked_seca2b_fz(uint16_t out_bool[NSHARES], const FZ_ELEM in_ar[NSHARES], FZ_ELEM q);
void masked_seca2b_fp(uint16_t out_bool[NSHARES], const FP_ELEM in_ar[NSHARES]);

#if defined(RSDPG)
void masked_sec_pubmatvec_fz(masked_fz_vec_n *e_bar,
                             const masked_fz_vec_m *e_G_bar,
                             FZ_ELEM W_mat[M][N - M]);
#endif
