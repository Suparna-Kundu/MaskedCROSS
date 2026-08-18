/* Gadget G2 — SecRestrSub (paper Alg 10, Thm 13 t_mask-SNI; composition Thm 14).
 *
 * Share-wise subtraction in the restricted-exponent field F_z (the "transitive
 * map" step of CROSS Sign):
 *
 *     v_bar   = e_bar   - e_bar_prime     (mod Z)   -- length N   (RSDP & RSDP(G))
 *     v_G_bar = e_G_bar - e_G_bar_prime   (mod Z)   -- length M   (RSDP(G) only)
 *
 * As shares, per coordinate j and per share k:
 *
 *     c_{j,k} = ( a_{j,k} + (Z - b_{j,k}) ) mod Z .
 *
 * The map is additive-LINEAR in the shares: no cross-share interaction and no
 * fresh randomness — each output share depends on exactly one share of each
 * input (AFFINE ⇒ SNI for free, paper §Composition). Recombination
 * Sum_{k} c_{j,k} mod Z equals (a_j - b_j) mod Z, i.e. the value the reference
 * fz_vec_sub_{n,m} produces *after* its canonical double-zero normalisation
 * (fz_dz_norm_{n,m}), which the reference applies immediately downstream
 * (Reference_Implementation/lib/CROSS.c). See notes/paper_extraction.md §G2.
 *
 * Container reuse (masked_types.h): masked_fz_vec_n [len N, mod Z] and, for
 * RSDP(G), masked_fz_vec_m [len M]. Layout is share-major
 * (shares[k][j] = share k of coordinate j).
 */
#pragma once
#include "masking.h"
#include "masked_types.h"
#include "parameters.h"

/* [[c]] = [[a]] - [[b]] over F_z, length N.
 * Recombines to the reference fz_vec_sub_n(a,b) value (double-zero normalised). */
void masked_restr_vec_sub(masked_fz_vec_n *c,
                          const masked_fz_vec_n *a,
                          const masked_fz_vec_n *b);

#if defined(RSDPG)
/* [[c]] = [[a]] - [[b]] over F_z, length M (compact information word, RSDP(G)).
 * Recombines to the reference fz_vec_sub_m(a,b) value (double-zero normalised). */
void masked_restr_inf_w_sub(masked_fz_vec_m *c,
                            const masked_fz_vec_m *a,
                            const masked_fz_vec_m *b);
#endif
