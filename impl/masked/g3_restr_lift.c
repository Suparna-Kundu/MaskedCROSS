/* Gadget G3 — SecExpLift / restriction lift (paper Alg 11, Thm 15). See header.
 *
 * Per coordinate j, with input shares v_bar_{j,0..d-1} additive mod Z:
 *
 *   for k = 0..d-1:                       # G3.1 TableLift, one share at a time
 *       w <- T[v_bar_{j,k}]               #   plaintext g^{share_k} (OTP-safe)
 *       for i = 0..d-2: l[i] <-$ F_p ; w <- w - l[i] mod P
 *       l[d-1] <- w                       #   fresh d-sharing of g^{v_bar_{j,k}}
 *   [[acc]] <- l^(0)
 *   for k = 1..d-1: [[acc]] <- SecMult([[acc]], l^(k))   # G3.2, (d-1) ISW mults
 *   [[v_j]] <- [[acc]]                                   # v2 Alg 13: no G3.3
 *
 * The per-share table T[y] = RESTR_TO_VAL(y) (y = 0..Z-1) is the SAME public
 * restriction-lift the reference uses, so recombination matches
 * convert_restr_vec_to_fp bit-for-bit.
 */
#include "g3_restr_lift.h"
#include "g4_secmult.h"   /* REUSE G4: masked_fp_secmult (ISW secret x secret) */

/* fp_arith.h ships a few unused non-inline statics; silence -Wunused-function
 * across the include only (identical treatment to g4_secmult.c / the tests). */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#include "fp_arith.h"     /* RESTR_TO_VAL, FPRED_SINGLE/FPRED_DOUBLE, P, Z */
#pragma GCC diagnostic pop

/* Public restriction-lift table T[y] = g^y mod p (= reference RESTR_TO_VAL(y)),
 * built once on first use. Public data: no secret dependence. */
static FP_ELEM g3_table[Z];
static int     g3_table_ready = 0;

static void g3_init_table(void)
{
    if (g3_table_ready) return;
    for (int y = 0; y < Z; y++) {
        g3_table[y] = RESTR_TO_VAL((FP_ELEM)y);
    }
    g3_table_ready = 1;
}

/* Uniform r in [0,P) from the masking-randomness source, debiased by rejection
 * on mask_rand64() (same construction as G4's internal g4_rand_fp, which is
 * file-static there and cannot be reused directly). */
static FP_ELEM g3_rand_fp(void)
{
    const uint64_t n = (uint64_t)P;
    const uint64_t threshold = (0u - n) % n;   /* == 2^64 mod P */
    uint64_t x;
    do {
        x = mask_rand64();
    } while (x < threshold);
    return (FP_ELEM)(x % n);
}

/* G3.1 helper: split plaintext scalar w in [0,P) into a fresh additive mod-P
 * d-sharing l[0..NSHARES-1] with Sum_k l[k] == w (mod P). */
static void g3_split_fp(FP_ELEM w, FP_ELEM l[NSHARES])
{
    for (int i = 0; i < NSHARES - 1; i++) {
        FP_ELEM r = g3_rand_fp();
        l[i] = r;
        int t = (int)w - (int)r;    /* w - r mod P, forced non-negative */
        if (t < 0) t += P;
        w = (FP_ELEM)t;
    }
    l[NSHARES - 1] = w;
}

void masked_restr_scalar_to_fp(const FZ_ELEM vbar[NSHARES],
                               FP_ELEM out[NSHARES])
{
    g3_init_table();

    FP_ELEM acc[NSHARES];
    FP_ELEM ell[NSHARES];

    /* k = 0 : first fresh sharing seeds the accumulator */
    g3_split_fp(g3_table[vbar[0]], acc);

    /* k = 1..d-1 : telescope via (d-1) ISW SecMult calls (reuse G4) */
    for (int k = 1; k < NSHARES; k++) {
        g3_split_fp(g3_table[vbar[k]], ell);
        FP_ELEM tmp[NSHARES];
        masked_fp_secmult(acc, ell, tmp);        /* [[acc]] <- [[acc]] * l^(k) */
        for (int j = 0; j < NSHARES; j++) acc[j] = tmp[j];
        secure_zero(tmp, sizeof(tmp));
    }

    for (int k = 0; k < NSHARES; k++) out[k] = acc[k];

    secure_zero(ell, sizeof(ell));
    secure_zero(acc, sizeof(acc));
}

void masked_restr_vec_to_fp(const masked_fz_vec_n *v_bar,
                            masked_fp_vec_n *v)
{
    g3_init_table();

    for (int j = 0; j < N; j++) {
        FZ_ELEM vbar[NSHARES];
        FP_ELEM out[NSHARES];
        for (int k = 0; k < NSHARES; k++) vbar[k] = v_bar->shares[k][j];

        masked_restr_scalar_to_fp(vbar, out);

        for (int k = 0; k < NSHARES; k++) v->shares[k][j] = out[k];

        secure_zero(vbar, sizeof(vbar));
        secure_zero(out, sizeof(out));
    }
}
