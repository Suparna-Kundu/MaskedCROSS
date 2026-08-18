/* Gadget G7 — SecFirstResp (paper Alg 15, Thm 19). See header.
 *
 * Per round i:
 *   [[e']] <- SecExpLift([[ē']])                 # G7.1  (reuse G3)
 *   for j = 0..N-1, for k = 0..d-1:              # G7.2 + G7.3, share-wise
 *       y_{j,k} <- (u'_{j,k} + chall1 · e'_{j,k}) mod p
 *
 * The share-wise inner expression is precisely the reference kernel
 *   fp_vec_by_restr_vec_scaled: res = FPRED_DOUBLE(u' + RESTR_TO_VAL(e)·chall1),
 * with RESTR_TO_VAL(ē'_j) replaced by the already-lifted share e'_{j,k} (G7.1),
 * and applied per share instead of on the recombined value.  The trailing
 * FP_DOUBLE_ZERO_NORM is the reference fp_dz_norm, applied share-wise; it maps
 * the redundant zero (P) to 0, which is mod-P preserving on each share, so it
 * cannot change the recombined result. For RSDP(G) it is the identity.
 *
 * chall1 is PUBLIC, hence no ISW is needed: the map is linear and share-wise,
 * and Sum_k y_{j,k} = u'_j + chall1·e'_j (mod p) reproduces the reference.
 */
#include "g7_response.h"
#include "g3_restr_lift.h"   /* REUSE G3: masked_restr_vec_to_fp (SecExpLift) */

/* fp_arith.h ships a few unused non-inline statics; silence -Wunused-function
 * across the include only (identical treatment to g3_restr_lift.c / the tests). */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#include "fp_arith.h"        /* FPRED_DOUBLE, FP_DOUBLE_ZERO_NORM, P, FP_DOUBLEPREC */
#pragma GCC diagnostic pop

void masked_first_resp(const masked_fp_vec_n *u_prime,
                       FP_ELEM chall1,
                       const masked_fz_vec_n *e_bar_prime,
                       masked_fp_vec_n *y)
{
    /* G7.1 SecExpLift: [[e']] <- g^{[[ē']]} (reuse G3; ē' never recombined).
     * e_prime holds additive mod-P shares of e'[j] = RESTR_TO_VAL(ē'[j]). */
    masked_fp_vec_n e_prime;
    masked_restr_vec_to_fp(e_bar_prime, &e_prime);

    /* G7.2 + G7.3: share-wise scale-by-public-scalar and add.
     * Same reduction kernel as the reference fp_vec_by_restr_vec_scaled, plus
     * the reference fp_dz_norm (FP_DOUBLE_ZERO_NORM) applied per share. */
    for (int j = 0; j < N; j++) {
        for (int k = 0; k < NSHARES; k++) {
            FP_ELEM acc = FPRED_DOUBLE(
                (FP_DOUBLEPREC) u_prime->shares[k][j] +
                (FP_DOUBLEPREC) e_prime.shares[k][j] * (FP_DOUBLEPREC) chall1);
            y->shares[k][j] = (FP_ELEM) FP_DOUBLE_ZERO_NORM(acc);
        }
    }

    /* ē'/e' never leave the gadget in the clear; scrub the intermediate lift. */
    secure_zero(&e_prime, sizeof(e_prime));
}
