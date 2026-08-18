/* Gadget G4 — SecMult (paper Alg 12, Thm 16). See g4_secmult.h.
 *
 * ISW secret x secret multiplication over F_p:
 *
 *   for k=0..d-1:            c[k] <- a[k]*b[k] mod P               (diagonal)
 *   for k=0..d-2, l=k+1..d-1:
 *       r  <-$ [0,P)                                               (fresh mask)
 *       c[k] <- c[k] + r                    mod P
 *       c[l] <- c[l] + a[k]*b[l] + a[l]*b[k] + (P - r) mod P
 *
 * The r terms cancel pairwise on recombination, so Sum_k c[k] == a*b mod P.
 *
 * The modular reduction is the reference one: fp_arith.h FPRED_SINGLE /
 * FPRED_DOUBLE (P=127 redundant-zero fold, P=509 Hacker's-Delight Barrett), so
 * each c[k] is a valid F_p representative and the recombined product equals the
 * reference fp_vec_by_fp_vec_pointwise result modulo P.
 */
#include "g4_secmult.h"

/* fp_arith.h defines a couple of `static` (non-inline) helpers we do not use
 * here; silence -Wunused-function only across the include, nothing else. */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#include "fp_arith.h"     /* FPRED_SINGLE / FPRED_DOUBLE — reference reduction */
#pragma GCC diagnostic pop

/* Uniform r in [0,P) from the masking randomness source, by rejection on
 * mask_rand64() (debiased so every residue is exactly equiprobable): reject the
 * (2^64 mod P) lowest 64-bit values, then reduce.  Rejection probability is
 * negligible (P << 2^64). */
static FP_ELEM g4_rand_fp(void)
{
    const uint64_t n = (uint64_t)P;
    const uint64_t threshold = (0u - n) % n;   /* == 2^64 mod P */
    uint64_t x;
    do {
        x = mask_rand64();
    } while (x < threshold);
    return (FP_ELEM)(x % n);
}

void masked_fp_secmult(const FP_ELEM a[NSHARES],
                       const FP_ELEM b[NSHARES],
                       FP_ELEM c[NSHARES])
{
    /* diagonal terms: c[k] = a[k]*b[k] mod P */
    for (int k = 0; k < NSHARES; k++) {
        c[k] = (FP_ELEM)FPRED_DOUBLE((FP_DOUBLEPREC)a[k] * (FP_DOUBLEPREC)b[k]);
    }

    /* ISW cross terms */
    for (int k = 0; k < NSHARES - 1; k++) {
        for (int l = k + 1; l < NSHARES; l++) {
            FP_ELEM r = g4_rand_fp();

            /* c[k] <- c[k] + r mod P */
            c[k] = (FP_ELEM)FPRED_DOUBLE((FP_DOUBLEPREC)c[k] + (FP_DOUBLEPREC)r);

            /* cross = a[k]*b[l] + a[l]*b[k] (each product reference-reduced) */
            FP_DOUBLEPREC akbl =
                (FP_DOUBLEPREC)FPRED_DOUBLE((FP_DOUBLEPREC)a[k] * (FP_DOUBLEPREC)b[l]);
            FP_DOUBLEPREC albk =
                (FP_DOUBLEPREC)FPRED_DOUBLE((FP_DOUBLEPREC)a[l] * (FP_DOUBLEPREC)b[k]);

            /* c[l] <- c[l] + a[k]*b[l] + a[l]*b[k] + (P - r) mod P */
            FP_DOUBLEPREC t = (FP_DOUBLEPREC)c[l] + akbl + albk +
                              (FP_DOUBLEPREC)((FP_DOUBLEPREC)P - (FP_DOUBLEPREC)r);
            c[l] = (FP_ELEM)FPRED_DOUBLE(t);

            secure_zero(&r, sizeof(r));
        }
    }
}

void masked_fp_vec_pointwise(const masked_fp_vec_n *v,
                             const masked_fp_vec_n *u_prime,
                             masked_fp_vec_n *out)
{
    for (int j = 0; j < N; j++) {
        FP_ELEM a[NSHARES], b[NSHARES], c[NSHARES];
        for (int k = 0; k < NSHARES; k++) {
            a[k] = v->shares[k][j];
            b[k] = u_prime->shares[k][j];
        }
        masked_fp_secmult(a, b, c);          /* Alg 12 on coordinate j */
        for (int k = 0; k < NSHARES; k++) {
            out->shares[k][j] = c[k];
        }
        secure_zero(a, sizeof(a));
        secure_zero(b, sizeof(b));
        secure_zero(c, sizeof(c));
    }
}
