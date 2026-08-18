/* Gadget G4 — SecMult (paper Alg 12, Thm 16, ISW secret x secret over F_p).
 *
 * The only genuine secret x secret multiplication in the masked CROSS Sign
 * flow.  Given two arithmetic mod-P sharings [[a]] and [[b]] it produces
 * [[c]] with  Sum_k c[k] == (Sum_k a[k]) * (Sum_k b[k])  (mod P), using the
 * Ishai-Sahai-Wagner cross-term construction with O(d^2) fresh randomness.
 *
 * Reductions are IDENTICAL to the CROSS v2.0 reference fp_arith.h
 * (FPRED_SINGLE / FPRED_DOUBLE: P=127 -> &0x7F fold; P=509 -> Barrett), so the
 * recombined product matches the reference bit-for-bit.
 *
 * Two entry points:
 *   masked_fp_secmult      scalar Alg 12 on one pair of sharings
 *   masked_fp_vec_pointwise the sign-flow use: [[u]] = [[v]] * [[u']] applying
 *                           scalar SecMult to each of the N coordinates
 *                           (== reference fp_vec_by_fp_vec_pointwise, but masked)
 */
#pragma once
#include "masking.h"
#include "masked_types.h"
#include "parameters.h"

/* Scalar SecMult (Alg 12): [[c]] = [[a]] * [[b]] over F_p, in place into c[]. */
void masked_fp_secmult(const FP_ELEM a[NSHARES],
                       const FP_ELEM b[NSHARES],
                       FP_ELEM c[NSHARES]);

/* Pointwise vector SecMult: out = v * u' coordinate-wise (N calls to Alg 12).
 * All three containers are share-major masked_fp_vec_n (length N, mod P). */
void masked_fp_vec_pointwise(const masked_fp_vec_n *v,
                             const masked_fp_vec_n *u_prime,
                             masked_fp_vec_n *out);
