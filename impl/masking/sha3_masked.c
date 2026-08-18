/* Masked Keccak-f[1600] / SHAKE (G0.2 / G1.1) — implemented from [BDM+20].
 *
 * State s[NSHARES][25] holds Boolean (XOR) shares of the 1600-bit Keccak
 * state: XOR_k s[k][lane] == the true lane. theta, rho, pi, iota are LINEAR
 * over GF(2) and are applied to each share independently (iota XORs the round
 * constant into share 0 only). chi is the single non-linear step; its AND
 * gates are evaluated with the ISW multiplication gadget (d(d-1)/2 fresh
 * 64-bit words per AND). The XOR-fold of the shares therefore reproduces the
 * exact Keccak-f[1600] of the XOR-recombined state — this file NEVER calls the
 * reference permutation; the reference is used only by the test oracle.
 *
 * The sponge (absorb / pad / squeeze) mirrors the CROSS v2.0 reference
 * incremental SHAKE (fips202.c): SHAKE128 rate 168 / SHAKE256 rate 136,
 * domain byte 0x1F, final high bit 0x80, permute when the rate block fills and
 * before the first squeeze block.
 */
#include "sha3_masked.h"
#include "masking.h"
#include <string.h>

#define KECCAK_ROUNDS 24
#define ROTL64(x, o)  (((x) << (o)) ^ ((x) >> (64 - (o))))

/* Round constants (identical to the reference KeccakF_RoundConstants). */
static const uint64_t RC[KECCAK_ROUNDS] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
    0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
    0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
    0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
};

/* rho rotation offsets and pi lane permutation (standard compact Keccak). */
static const unsigned RHO_OFF[24] = {
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
    27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44
};
static const unsigned PI_LANE[24] = {
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
    15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1
};

/* theta + rho + pi on ONE share (all linear → done share-wise). */
static void theta_rho_pi(uint64_t st[25])
{
    uint64_t bc[5], t;
    int i, j;

    /* theta */
    for (i = 0; i < 5; i++)
        bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
    for (i = 0; i < 5; i++) {
        t = bc[(i + 4) % 5] ^ ROTL64(bc[(i + 1) % 5], 1);
        for (j = 0; j < 25; j += 5)
            st[j + i] ^= t;
    }

    /* rho + pi */
    t = st[1];
    for (i = 0; i < 24; i++) {
        unsigned lane = PI_LANE[i];
        uint64_t tmp = st[lane];
        st[lane] = ROTL64(t, RHO_OFF[i]);
        t = tmp;
    }
}

/* ISW-masked AND of two d-shared 64-bit lanes: c = a AND b (word-wise).
 * Consumes d(d-1)/2 fresh 64-bit masking words. */
static void isw_and(uint64_t c[NSHARES],
                    const uint64_t a[NSHARES],
                    const uint64_t b[NSHARES])
{
    int i, j;
    for (i = 0; i < NSHARES; i++)
        c[i] = a[i] & b[i];
    for (i = 0; i < NSHARES; i++) {
        for (j = i + 1; j < NSHARES; j++) {
            uint64_t r = mask_rand64();
            c[i] ^= r;
            c[j] ^= (r ^ (a[i] & b[j])) ^ (a[j] & b[i]);
        }
    }
}

/* Masked chi over all shares. For each of the 5 rows and each column i:
 *   A[i] = B[i] XOR ((NOT B[i+1]) AND B[i+2]).
 * NOT is realized by complementing share 0 only; AND via ISW. */
static void masked_chi(uint64_t s[NSHARES][25])
{
    int base, i, k;
    for (base = 0; base < 25; base += 5) {
        uint64_t b[5][NSHARES];
        uint64_t out[5][NSHARES];

        for (i = 0; i < 5; i++)
            for (k = 0; k < NSHARES; k++)
                b[i][k] = s[k][base + i];

        for (i = 0; i < 5; i++) {
            uint64_t nb[NSHARES], andr[NSHARES];
            for (k = 0; k < NSHARES; k++)
                nb[k] = b[(i + 1) % 5][k];
            nb[0] = ~nb[0];                 /* NOT on the shared value */
            isw_and(andr, nb, b[(i + 2) % 5]);
            for (k = 0; k < NSHARES; k++)
                out[i][k] = b[i][k] ^ andr[k];
        }

        for (i = 0; i < 5; i++)
            for (k = 0; k < NSHARES; k++)
                s[k][base + i] = out[i][k];
    }
}

/* One masked Keccak-f[1600] permutation over the shared state. */
static void masked_permute(masked_shake_ctx *ctx)
{
    int r, k;
    for (r = 0; r < KECCAK_ROUNDS; r++) {
        for (k = 0; k < NSHARES; k++)
            theta_rho_pi(ctx->s[k]);        /* linear, per share */
        masked_chi(ctx->s);                 /* non-linear, ISW    */
        ctx->s[0][0] ^= RC[r];              /* iota: share 0 only */
    }
}

/* ---- byte helpers on the rate region (lane = off>>3, shift = 8*(off&7)) -- */
static inline void xor_byte_share(masked_shake_ctx *ctx, int k, size_t off, uint8_t v)
{
    ctx->s[k][off >> 3] ^= (uint64_t)v << (8 * (off & 7));
}
static inline uint8_t get_byte_share(const masked_shake_ctx *ctx, int k, size_t off)
{
    return (uint8_t)(ctx->s[k][off >> 3] >> (8 * (off & 7)));
}

/* ------------------------------------------------------------------------- */

void mshake_init(masked_shake_ctx *ctx, int val)
{
    memset(ctx->s, 0, sizeof(ctx->s));
    ctx->rate = (val == 128) ? 168 : 136;   /* SHAKE128 vs SHAKE256 */
    ctx->pos = 0;
    ctx->squeezing = 0;
}

void mshake_absorb_public(masked_shake_ctx *ctx, const uint8_t *in, size_t inlen)
{
    size_t pos = ctx->pos;
    size_t rate = (size_t)ctx->rate;
    for (size_t j = 0; j < inlen; j++) {
        xor_byte_share(ctx, 0, pos, in[j]);  /* public → share 0 only */
        if (++pos == rate) { masked_permute(ctx); pos = 0; }
    }
    ctx->pos = pos;
}

void mshake_absorb_shared(masked_shake_ctx *ctx, const uint8_t *in_shares, size_t inlen)
{
    size_t pos = ctx->pos;
    size_t rate = (size_t)ctx->rate;
    for (size_t j = 0; j < inlen; j++) {
        for (int k = 0; k < NSHARES; k++)
            xor_byte_share(ctx, k, pos, in_shares[(size_t)k * inlen + j]);
        if (++pos == rate) { masked_permute(ctx); pos = 0; }
    }
    ctx->pos = pos;
}

void mshake_finalize(masked_shake_ctx *ctx)
{
    size_t pos = ctx->pos;
    size_t rate = (size_t)ctx->rate;
    uint8_t p = 0x1F;                        /* SHAKE domain separation */

    if (pos == rate - 1) {
        p |= 0x80;
        xor_byte_share(ctx, 0, pos, p);
    } else {
        xor_byte_share(ctx, 0, pos, p);
        xor_byte_share(ctx, 0, rate - 1, 0x80);
    }
    ctx->pos = rate;         /* force a permutation before the first squeeze */
    ctx->squeezing = 1;
}

void mshake_squeeze_public(masked_shake_ctx *ctx, uint8_t *out, size_t outlen)
{
    size_t pos = ctx->pos;
    size_t rate = (size_t)ctx->rate;
    for (size_t i = 0; i < outlen; i++) {
        if (pos == rate) { masked_permute(ctx); pos = 0; }
        uint8_t v = 0;
        for (int k = 0; k < NSHARES; k++)
            v ^= get_byte_share(ctx, k, pos);  /* XOR-fold → public byte */
        out[i] = v;
        pos++;
    }
    ctx->pos = pos;
}

void mshake_squeeze_shared(masked_shake_ctx *ctx, uint8_t *out_shares, size_t outlen)
{
    size_t pos = ctx->pos;
    size_t rate = (size_t)ctx->rate;
    for (size_t i = 0; i < outlen; i++) {
        if (pos == rate) { masked_permute(ctx); pos = 0; }
        for (int k = 0; k < NSHARES; k++)
            out_shares[(size_t)k * outlen + i] = get_byte_share(ctx, k, pos);
        pos++;
    }
    ctx->pos = pos;
}
