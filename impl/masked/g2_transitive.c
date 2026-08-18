/* Gadget G2 — SecRestrSub implementation (paper Alg 10, Thm 13). See
 * g2_transitive.h. Pure share-wise F_z subtraction: SNI-linear, stateless, no
 * randomness, no cross-share interaction. */
#include "g2_transitive.h"

/* One coordinate, one share:  c = (a + (Z - b)) mod Z.
 * Inputs are canonical mod-Z shares (a, b in [0, Z-1]), so the intermediate
 * a + (Z - b) lies in [1, 2*Z-1] (<= 253 for Z=127) and a single reduction
 * canonicalises it. This is the additive opposite: Sum_k (a_k + (Z - b_k))
 * ≡ (Sum_k a_k) - (Sum_k b_k) (mod Z). */
static inline FZ_ELEM fz_share_sub(FZ_ELEM a, FZ_ELEM b) {
    unsigned t = (unsigned)a + ((unsigned)Z - (unsigned)b);
    return (FZ_ELEM)(t % (unsigned)Z);
}

void masked_restr_vec_sub(masked_fz_vec_n *c,
                          const masked_fz_vec_n *a,
                          const masked_fz_vec_n *b) {
    for (int k = 0; k < NSHARES; k++)
        for (int j = 0; j < N; j++)
            c->shares[k][j] = fz_share_sub(a->shares[k][j], b->shares[k][j]);
}

#if defined(RSDPG)
void masked_restr_inf_w_sub(masked_fz_vec_m *c,
                            const masked_fz_vec_m *a,
                            const masked_fz_vec_m *b) {
    for (int k = 0; k < NSHARES; k++)
        for (int j = 0; j < M; j++)
            c->shares[k][j] = fz_share_sub(a->shares[k][j], b->shares[k][j]);
}
#endif
