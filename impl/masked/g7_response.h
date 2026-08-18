/* Gadget G7 — SecFirstResp (paper Alg 15, Thm 19, t_mask-SNI).
 *
 * Masked evaluation of the first response of one CROSS round:
 *
 *     y[i] = u'[i] + chall1[i] · e'[i]   (mod p),   e'[i] = g^{ē'[i]}
 *
 * i.e. exactly the reference (fp_arith.h) as used in CROSS.c:
 *
 *     fp_vec_by_restr_vec_scaled(y[i], e_bar_prime[i], chall_1[i], u_prime[i]);
 *     fp_dz_norm(y[i]);
 *
 * Inputs  [[u']]   : additive shares mod P, length N   (masked_fp_vec_n)
 *         chall1   : PUBLIC scalar in F_p               (plaintext, no shares)
 *         [[ē']]   : additive shares mod Z, length N    (masked_fz_vec_n)
 * Output  [[y]]    : additive shares mod P, length N    (masked_fp_vec_n)
 *
 * Structure (paper Alg 15):
 *   G7.1 SecExpLift : [[e']] <- SecExpLift([[ē']])   (REUSE G3, ē' never recombined)
 *   G7.2 scale      : s <- chall1 · e'_{j,k} mod p   (share x PUBLIC scalar -> share-wise)
 *   G7.3 add        : y_{j,k} <- u'_{j,k} + s mod p  (share-wise add)
 *
 * chall1 is public, so G7.2/G7.3 are purely share-wise (no ISW): recombining
 * (Sum_k y.shares[k] mod P) reproduces fp_dz_norm(fp_vec_by_restr_vec_scaled(...))
 * bit-for-bit, because Sum_k (u'_{j,k} + chall1·e'_{j,k}) = u'_j + chall1·e'_j.
 */
#pragma once
#include "masking.h"
#include "masked_types.h"
#include "parameters.h"   /* FP_ELEM, FZ_ELEM, N, P, Z */

/* Vector SecFirstResp (Alg 15) over all N coordinates of one round i.
 *   u_prime      : [[u'[i]]]  length-N additive mod-P shares   (input,  const)
 *   chall1       : chall1[i]  PUBLIC scalar in F_p             (input,  plaintext)
 *   e_bar_prime  : [[ē'[i]]]  length-N additive mod-Z shares   (input,  const)
 *   y            : [[y[i]]]   length-N additive mod-P shares    (output)
 */
void masked_first_resp(const masked_fp_vec_n *u_prime,
                       FP_ELEM chall1,
                       const masked_fz_vec_n *e_bar_prime,
                       masked_fp_vec_n *y);
