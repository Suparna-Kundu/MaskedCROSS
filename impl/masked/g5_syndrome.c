/* Gadget G5 — SecPubMatVec (Alg 13, Thm 17). Share-wise public matrix-vector
 * product over F_p. See g5_syndrome.h for the security rationale. */
#include "g5_syndrome.h"

/* fp_arith.h is the single source of truth for the reference reduction macros
 * (FPRED_DOUBLE, FP_DOUBLEPREC, FP_DOUBLE_ZERO_NORM) so the masked arithmetic
 * matches the reference EXACTLY. It also ships two non-inline static helpers
 * (fp_vec_by_fp_matrix, restr_vec_by_fp_matrix) that we mirror share-wise rather
 * than call directly; silence their unused-function warnings here only. */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#include "fp_arith.h"
#pragma GCC diagnostic pop

#include <string.h>

void masked_fp_vec_by_fp_matrix(const masked_fp_vec_n *u,
                                const FP_ELEM V_tr[K][N - K],
                                masked_fp_vec_nk *s_prime)
{
    for (int k = 0; k < NSHARES; k++) {
        FP_ELEM       *res = s_prime->shares[k];   /* share k of s' (length N-K)     */
        const FP_ELEM *e   = u->shares[k];         /* share k of u  (length N)       */

        /* Systematic identity block: res[j] = u_k[K + j]
         * (mirror of the reference `memcpy(res, e + K, (N-K)*sizeof(FP_ELEM))`). */
        memcpy(res, e + K, (N - K) * sizeof(FP_ELEM));

        /* Non-systematic V block, accumulated share-wise. H is PUBLIC, so each
         * output share depends only on the matching input share -> no cross-share
         * mixing, no fresh randomness. Same index layout & reduction as
         * fp_arith.h `fp_vec_by_fp_matrix`. */
        for (int i = 0; i < K; i++) {
            for (int j = 0; j < N - K; j++) {
                res[j] = FPRED_DOUBLE( (FP_DOUBLEPREC) res[j] +
                                       (FP_DOUBLEPREC) e[i] *
                                       (FP_DOUBLEPREC) V_tr[i][j] );
            }
        }

        /* Redundant-zero normalization, share-wise (mirror of `fp_dz_norm_synd`).
         * RSDP: maps the redundant 127 -> 0; RSDPG: identity. Each share is only
         * changed by a multiple of P, so Sum_k res_k mod P is preserved and the
         * recombined syndrome equals the reference's normalized s'. */
        for (int j = 0; j < N - K; j++) {
            res[j] = FP_DOUBLE_ZERO_NORM(res[j]);
        }
    }
}
