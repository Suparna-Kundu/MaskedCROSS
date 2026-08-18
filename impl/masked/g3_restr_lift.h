/* Gadget G3 — SecExpLift / restriction lift (paper Alg 11, Thm 15 t_mask-SNI).
 *
 * Masked evaluation of the componentwise restriction lift  v[j] = g^{v_bar[j]}
 * (mod p), the map the reference calls convert_restr_vec_to_fp (fp_arith.h):
 *
 *     res[j] = RESTR_TO_VAL(v_bar[j]) = g^{v_bar[j]}   (g = order-z generator)
 *
 * Input  [[v_bar]] : additive shares mod Z, length N   (masked_fz_vec_n)
 * Output [[v]]     : additive shares mod P, length N    (masked_fp_vec_n)
 *
 * Because g has order z and the shares v_bar_{j,k} are additive mod Z, the lift
 * telescopes into a product over the shares (paper Alg 11):
 *
 *     g^{v_bar_j} = g^{sum_k v_bar_{j,k}} = PROD_k g^{v_bar_{j,k}}  (mod p)
 *
 * so per coordinate j the gadget:
 *   G3.1 TableLift  : w = T[v_bar_{j,k}] for each share k, a PLAINTEXT scalar
 *                     from ONE share (OTP-safe: one additive share leaks
 *                     nothing), then re-splits w into a fresh d-sharing of
 *                     g^{v_bar_{j,k}} over F_p.  T[y] = RESTR_TO_VAL(y) is the
 *                     public restriction-lift table (y = 0..Z-1).
 *   G3.2 SecMult    : telescopes the d fresh sharings with (d-1) ISW secret x
 *                     secret F_p multiplications  (reuses G4 masked_fp_secmult).
 *   (v2 Alg 13: no G3.3 RefreshFp — removed from the proven composition.)
 *
 * Recombining the output (Sum_k v.shares[k] mod P) reproduces the reference
 * convert_restr_vec_to_fp(v_bar) bit-for-bit, because the recombined product
 * equals g^{sum_k v_bar_{j,k}} = g^{v_bar_j} and g^z = 1.
 */
#pragma once
#include "masking.h"
#include "masked_types.h"
#include "parameters.h"   /* FZ_ELEM, FP_ELEM, N, Z, P */

/* Scalar SecExpLift (Alg 11) on ONE coordinate:
 *   vbar : NSHARES additive-mod-Z shares of an exponent in [0,Z)
 *   out  : NSHARES additive-mod-P shares of g^{vbar}  (Sum_k out[k] == g^{vbar})
 */
void masked_restr_scalar_to_fp(const FZ_ELEM vbar[NSHARES],
                               FP_ELEM out[NSHARES]);

/* Vector SecExpLift (Alg 11) over all N coordinates:
 *   v_bar : [[v_bar]]  length-N  additive mod-Z shares   (input,  const)
 *   v     : [[v]]      length-N  additive mod-P shares    (output, g^{v_bar})
 */
void masked_restr_vec_to_fp(const masked_fz_vec_n *v_bar,
                            masked_fp_vec_n *v);
