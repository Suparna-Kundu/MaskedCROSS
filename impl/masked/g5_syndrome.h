/* Gadget G5 — SecPubMatVec (paper Alg 13, Thm 17 t_mask-SNI).
 *
 * Masked syndrome computation  s' = u * H^T  over F_p, where H = [V | I] is the
 * PUBLIC systematic parity-check matrix (only the non-systematic part V is
 * supplied, transposed and column-linearised as V_tr[K][N-K], exactly as the
 * reference).  This mirrors the reference CROSS.c sequence
 *
 *     fp_vec_by_fp_matrix(s_prime, u, V_tr);   // fp_arith.h
 *     fp_dz_norm_synd(s_prime);
 *
 * Because H is public, the map u |-> u*H^T is F_p-LINEAR, so the gadget applies
 * the reference computation SHARE-WISE (share k of u -> share k of s'): no
 * cross-share interaction and no fresh randomness are needed (SNI-linear /
 * AFFINE-free, cf. Thm 17). This is exactly the paper's "temporal share
 * separation": one share index carried end-to-end.
 *
 * Recombining the output (Sum_k s'.shares[k] mod P) reproduces the reference
 * syndrome bit-for-bit:
 *   [[u]]  arithmetic mod-P shares, length N     (masked_fp_vec_n)
 *   [[s']] arithmetic mod-P shares, length N-K   (masked_fp_vec_nk)
 */
#pragma once
#include "masking.h"
#include "masked_types.h"
#include "parameters.h"   /* FP_ELEM, N, K, P */

/* Masked s' = u * H^T (systematic H = [V | I]), applied share-wise.
 *   u       : [[u]]     length-N   mod-P arithmetic shares  (input,  const)
 *   V_tr    : public V^T, V_tr[i][j] the (i,j) entry, K x (N-K)  (input, const)
 *   s_prime : [[s']]    length-(N-K) mod-P arithmetic shares  (output)
 */
void masked_fp_vec_by_fp_matrix(const masked_fp_vec_n *u,
                                const FP_ELEM V_tr[K][N - K],
                                masked_fp_vec_nk *s_prime);
