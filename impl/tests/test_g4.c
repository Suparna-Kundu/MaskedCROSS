/* Objective correctness gate for gadget G4 (SecMult, Alg 12, Thm 16, ISW).
 *
 * Ground truth = plain F_p arithmetic and the CROSS v2.0 reference
 * fp_arith.h `fp_vec_by_fp_vec_pointwise`.  For NSHARES in {1,2,3} and both
 * field variants (P=127 R-SDP, P=509 R-SDP(G)) we check three things:
 *
 *  (1) Scalar SecMult: random a,b in [0,P); additively mod-P split each into
 *      NSHARES shares; run masked_fp_secmult; recombine (Sum shares mod P) and
 *      assert == (a*b) mod P.  Many cases.
 *  (2) Pointwise SecMult: random length-N vectors v,u'; split each coordinate;
 *      run masked_fp_vec_pointwise; recombine and assert each coordinate ==
 *      fp_vec_by_fp_vec_pointwise(v,u') (reference), reduced mod P.  Many cases.
 *  (3) Mask-randomness independence: re-run under a different mask_random_seed
 *      on the SAME input sharings and assert the recombined result is unchanged
 *      (the ISW randomness must not affect the recombined value).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include "parameters.h"

/* fp_arith.h has a couple of `static` (non-inline) helpers we do not call;
 * suppress -Wunused-function only across this include. */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#include "fp_arith.h"      /* reference fp_vec_by_fp_vec_pointwise (ground truth) */
#pragma GCC diagnostic pop

#include "masking.h"
#include "masked_types.h"
#include "g4_secmult.h"

#define NSCALAR 5000       /* scalar SecMult cases                 */
#define NVEC     300       /* pointwise cases (each is N coords)   */

/* ----- test-only RNG, independent of the masking PRNG --------------------- */
static uint64_t rng_state = 0x0123456789abcdefULL;
static uint64_t nextrand(void)
{
    uint64_t x = rng_state;
    x ^= x << 13; x ^= x >> 7; x ^= x << 17;
    rng_state = x;
    return x;
}
static FP_ELEM rand_fp(void) { return (FP_ELEM)(nextrand() % (uint64_t)P); }

/* additive mod-P split: shares 0..d-2 uniform in [0,P), last = val - Sum. */
static void split_fp(FP_ELEM shares[NSHARES], FP_ELEM val)
{
    uint32_t acc = (uint32_t)val;
    for (int k = 0; k < NSHARES - 1; k++) {
        FP_ELEM r = rand_fp();
        shares[k] = r;
        acc = (acc + (uint32_t)P - (uint32_t)r) % (uint32_t)P;
    }
    shares[NSHARES - 1] = (FP_ELEM)acc;
}

static FP_ELEM recombine_fp(const FP_ELEM shares[NSHARES])
{
    uint32_t acc = 0;
    for (int k = 0; k < NSHARES; k++) acc += (uint32_t)shares[k];
    return (FP_ELEM)(acc % (uint32_t)P);
}

int main(void)
{
    int fails = 0;

    printf("=== G4 test (SecMult, Alg 12) : "
#if defined(RSDP)
           "RSDP  P=127"
#else
           "RSDPG P=509"
#endif
           "  CATEGORY_1  NSHARES=%d  (N=%d) ===\n", NSHARES, N);

    /* ---------------------------------------------------------------------- *
     * (1) scalar SecMult                                                     *
     * ---------------------------------------------------------------------- */
    for (int t = 0; t < NSCALAR; t++) {
        FP_ELEM a = rand_fp(), b = rand_fp();
        FP_ELEM as[NSHARES], bs[NSHARES], cs[NSHARES];
        split_fp(as, a);
        split_fp(bs, b);

        masked_fp_secmult(as, bs, cs);
        FP_ELEM got  = recombine_fp(cs);
        FP_ELEM want = (FP_ELEM)(((uint32_t)a * (uint32_t)b) % (uint32_t)P);
        if (got != want) {
            printf("  [scalar %d] a=%u b=%u  got=%u want=%u  MISMATCH\n",
                   t, (unsigned)a, (unsigned)b, (unsigned)got, (unsigned)want);
            fails++;
        }

        /* (3) mask-randomness independence on the same input sharings */
        mask_random_seed(0xA5A5A5A500000000ULL ^ (uint64_t)t);
        FP_ELEM cs2[NSHARES];
        masked_fp_secmult(as, bs, cs2);
        if (recombine_fp(cs2) != want) {
            printf("  [scalar %d] result NOT independent of mask randomness\n", t);
            fails++;
        }
    }

    /* ---------------------------------------------------------------------- *
     * (2) pointwise SecMult vs reference fp_vec_by_fp_vec_pointwise          *
     * ---------------------------------------------------------------------- */
    for (int t = 0; t < NVEC; t++) {
        FP_ELEM v[N], up[N], ref[N];
        for (int j = 0; j < N; j++) { v[j] = rand_fp(); up[j] = rand_fp(); }

        /* reference ground truth (values may be in redundant-zero form) */
        fp_vec_by_fp_vec_pointwise(ref, v, up);

        /* build masked containers by additively splitting each coordinate */
        masked_fp_vec_n mv, mu, mout;
        for (int j = 0; j < N; j++) {
            FP_ELEM tv[NSHARES], tu[NSHARES];
            split_fp(tv, v[j]);
            split_fp(tu, up[j]);
            for (int k = 0; k < NSHARES; k++) {
                mv.shares[k][j] = tv[k];
                mu.shares[k][j] = tu[k];
            }
        }

        masked_fp_vec_pointwise(&mv, &mu, &mout);

        for (int j = 0; j < N; j++) {
            /* share k of coord j lives at mout.shares[k][j] (share-major, stride N) */
            uint32_t acc = 0;
            for (int k = 0; k < NSHARES; k++) acc += (uint32_t)mout.shares[k][j];
            FP_ELEM rec  = (FP_ELEM)(acc % (uint32_t)P);
            FP_ELEM want = (FP_ELEM)((uint32_t)ref[j] % (uint32_t)P);
            if (rec != want) {
                printf("  [vec %d, coord %d] v=%u u'=%u  rec=%u want=%u  MISMATCH\n",
                       t, j, (unsigned)v[j], (unsigned)up[j],
                       (unsigned)rec, (unsigned)want);
                fails++;
            }
        }

        /* (3) independence for the vector path too */
        mask_random_seed(0x5A5A5A5A00000000ULL ^ (uint64_t)t);
        masked_fp_vec_n mout2;
        masked_fp_vec_pointwise(&mv, &mu, &mout2);
        for (int j = 0; j < N; j++) {
            uint32_t acc = 0;
            for (int k = 0; k < NSHARES; k++) acc += (uint32_t)mout2.shares[k][j];
            FP_ELEM rec  = (FP_ELEM)(acc % (uint32_t)P);
            FP_ELEM want = (FP_ELEM)((uint32_t)ref[j] % (uint32_t)P);
            if (rec != want) {
                printf("  [vec %d, coord %d] output NOT independent of mask randomness\n", t, j);
                fails++;
            }
        }
    }

    if (fails == 0)
        printf("PASS: %d scalar + %d pointwise(x%d coords) SecMult cases recombine "
               "to the reference product (mask-randomness independent)\n",
               NSCALAR, NVEC, N);
    else
        printf("FAIL: %d mismatches\n", fails);

    return fails ? 1 : 0;
}
