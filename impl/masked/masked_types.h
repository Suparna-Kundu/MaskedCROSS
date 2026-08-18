/* Arithmetic additive-share containers for F_z vectors (masked CROSS Sign v2.0).
 *
 * A masked F_z vector holds NSHARES arithmetic shares of each coordinate:
 *   secret[j] == ( sum_{k=0..NSHARES-1} shares[k][j] ) mod Z
 * The layout is SHARE-MAJOR (shares[k][j] = share k of coordinate j), which is
 * the same flat layout the masked SHAKE uses for shared byte buffers, so a
 * container's `.shares` can be passed as a flat `FZ_ELEM*` to length-parametric
 * gadgets (SecSampleFz, B2A, Refresh, SecPubMatVecFz).
 *
 * Two concrete lengths are needed by G0: N (the full error vector e_bar) and,
 * for R-SDP(G) only, M (the compact information word e_G_bar). Both are minted
 * from one length-parametric macro so downstream gadgets (G1..) can declare
 * further lengths without touching this header.
 */
#pragma once
#include "masking.h"
#include "parameters.h"   /* FZ_ELEM, Z, N, M */

/* Declare a share-major arithmetic-mod-Z container of a given coordinate count. */
#define MASKED_FZ_VEC_TYPE(name, LEN) \
    typedef struct { FZ_ELEM shares[NSHARES][LEN]; } name

MASKED_FZ_VEC_TYPE(masked_fz_vec_n, N);   /* full error vector e_bar (length N) */
#if defined(RSDPG)
MASKED_FZ_VEC_TYPE(masked_fz_vec_m, M);   /* compact word e_G_bar (length M)    */
#endif

/* Declare a share-major arithmetic-mod-P container of a given coordinate count.
 * Recombination is Sum_k shares[k][j] mod P. Introduced for G1 (the ephemeral
 * u'[i] vector, Alg 8/SecSampleFq, mod P). */
#define MASKED_FP_VEC_TYPE(name, LEN) \
    typedef struct { FP_ELEM shares[NSHARES][LEN]; } name

MASKED_FP_VEC_TYPE(masked_fp_vec_n, N);   /* ephemeral u'[i] / v[i] / u[i] (length N, mod P) */
MASKED_FP_VEC_TYPE(masked_fp_vec_nk, N-K);/* syndrome s'[i] (length N-K, mod P)  */
