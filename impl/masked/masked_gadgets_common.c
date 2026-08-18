/* Shared masked sub-gadgets — v2 Algorithms 2–6, 16 (+ SecAdd comparator). */
#include "masked_gadgets_common.h"
#include "csprng_hash.h"
#include <string.h>

#ifdef PROFILE_MASKED
#define HIGH_PERFORMANCE_X86_64
#include "timing_and_stat.h"
#include "profile_accum.h"
#define CONV_BEGIN()  uint64_t _conv_t0 = x86_64_rtdsc()
#define CONV_END(id)  profile_add((id), x86_64_rtdsc() - _conv_t0)
#else
#define CONV_BEGIN()  do { } while (0)
#define CONV_END(id)  do { } while (0)
#endif

/* ------------------------------------------------------------------------- *
 *  SampleSharedSeed (Alg 2 / G0.1)                                            *
 * ------------------------------------------------------------------------- */
void masked_sample_shared_bytes(uint8_t *out_shares, size_t nbytes)
{
    /* Each share independently uniform from the masking RNG — never from a
     * pre-combined plaintext. Effective value := XOR_k share_k is never formed. */
    for (int k = 0; k < NSHARES; k++)
        mask_randombytes(&out_shares[(size_t)k * nbytes], nbytes);
}

void masked_sample_shared_seed(uint8_t out_shares[NSHARES * KEYPAIR_SEED_LENGTH_BYTES])
{
    masked_sample_shared_bytes(out_shares, KEYPAIR_SEED_LENGTH_BYTES);
}

/* ------------------------------------------------------------------------- *
 *  SecAnd = ISW bit-AND                                                      *
 * ------------------------------------------------------------------------- */
void masked_bit_and(uint8_t c[NSHARES],
                    const uint8_t a[NSHARES],
                    const uint8_t b[NSHARES])
{
    for (int i = 0; i < NSHARES; i++)
        c[i] = (uint8_t)(a[i] & b[i]);
    for (int i = 0; i < NSHARES; i++) {
        for (int j = i + 1; j < NSHARES; j++) {
            uint8_t r = (uint8_t)(mask_rand64() & 1u);
            c[i] ^= r;
            c[j] ^= (uint8_t)((r ^ (a[i] & b[j])) ^ (a[j] & b[i]));
        }
    }
}

/* ------------------------------------------------------------------------- *
 *  Refresh (G0.5) — Barthe RefreshM / pairwise SNI                           *
 *  RefreshAdd (CGMZ cheap NI) removed: unused after D-B2A-bitserial.         *
 * ------------------------------------------------------------------------- */
void masked_refresh_fz(FZ_ELEM a[NSHARES], FZ_ELEM z)
{
    for (int i = 0; i < NSHARES; i++) {
        for (int j = i + 1; j < NSHARES; j++) {
            FZ_ELEM r = (FZ_ELEM)(mask_rand64() % z);
            int ai = ((int)a[i] % z + r) % z;
            int aj = ((int)a[j] % z - r) % z;
            if (aj < 0) aj += z;
            a[i] = (FZ_ELEM)ai;
            a[j] = (FZ_ELEM)aj;
        }
    }
}

void masked_refresh_fp(FP_ELEM a[NSHARES])
{
    const uint32_t mod = (uint32_t)P;
    for (int i = 0; i < NSHARES; i++) {
        for (int j = i + 1; j < NSHARES; j++) {
            FP_ELEM r = (FP_ELEM)(mask_rand64() % (uint64_t)mod);
            a[i] = (FP_ELEM)(((uint32_t)a[i] + r) % mod);
            int aj = (int)(a[j] % mod) - (int)r;
            if (aj < 0) aj += (int)mod;
            a[j] = (FP_ELEM)aj;
        }
    }
}

void masked_refresh_boolean(uint8_t *buf, size_t nbytes)
{
    /* Boolean-domain Refresh (G0.5 / RefreshM over XOR): tmask-SNI.
     * G1.0 sinks after NI MaskedSHAKE; also used at SecA2BModp wrap. */
    for (size_t j = 0; j < nbytes; j++) {
        for (int i = 0; i < NSHARES; i++) {
            for (int t = i + 1; t < NSHARES; t++) {
                uint8_t r = (uint8_t)mask_rand64();
                buf[(size_t)i * nbytes + j] ^= r;
                buf[(size_t)t * nbytes + j] ^= r;
            }
        }
    }
}

/* ------------------------------------------------------------------------- *
 *  SecAdd (Boolean-shared) + comparator (Alg 3 / Alg 10)                     *
 * ------------------------------------------------------------------------- */
static void secadd_bits(uint16_t out[NSHARES],
                        const uint16_t a[NSHARES],
                        const uint16_t b[NSHARES],
                        int width)
{
    uint8_t cin[NSHARES];
    for (int k = 0; k < NSHARES; k++) {
        out[k] = 0;
        cin[k] = 0;
    }
    for (int i = 0; i < width; i++) {
        uint8_t ai[NSHARES], bi[NSHARES], aandb[NSHARES], aandc[NSHARES], bandc[NSHARES], cout[NSHARES];
        for (int k = 0; k < NSHARES; k++) {
            ai[k] = (uint8_t)((a[k] >> i) & 1u);
            bi[k] = (uint8_t)((b[k] >> i) & 1u);
        }
        masked_bit_and(aandb, ai, bi);
        masked_bit_and(aandc, ai, cin);
        masked_bit_and(bandc, bi, cin);
        for (int k = 0; k < NSHARES; k++) {
            uint8_t sum = (uint8_t)(ai[k] ^ bi[k] ^ cin[k]);
            out[k] = (uint16_t)(out[k] | ((uint16_t)sum << i));
            cout[k] = (uint8_t)(aandb[k] ^ aandc[k] ^ bandc[k]);
        }
        for (int k = 0; k < NSHARES; k++)
            cin[k] = cout[k];
    }
}

int masked_secadd_cmplt(const uint16_t cand_sh[NSHARES], int bits, uint16_t cval)
{
    /* δ ← SecAdd(cand, −cval) in width bits+1; flag = XOR of MSB (=1 iff cand < cval). */
    const int width = bits + 1;
    const uint16_t mask = (uint16_t)((1u << width) - 1u);
    const uint16_t neg = (uint16_t)((-(int)cval) & (int)mask);

    uint16_t a[NSHARES], b[NSHARES], delta[NSHARES];
    for (int k = 0; k < NSHARES; k++) {
        a[k] = (uint16_t)(cand_sh[k] & mask); /* zero-extend into MSB */
        b[k] = 0;
    }
    b[0] = neg; /* public −cval in share 0 */

    secadd_bits(delta, a, b, width);

    uint8_t flag = 0;
    for (int k = 0; k < NSHARES; k++)
        flag ^= (uint8_t)((delta[k] >> bits) & 1u);

    secure_zero(a, sizeof(a));
    secure_zero(b, sizeof(b));
    secure_zero(delta, sizeof(delta));
    return flag & 1;
}

/* ------------------------------------------------------------------------- *
 *  D-B2A-bitserial — SPOG19 1bitB2A × μ, Horner in F_q (prime-field safe)  *
 *  Cite: Schneider et al. PKC 2019; recalled as CGTZ23 Alg. 2.              *
 *  Not CGTZ23 BtoAqExact (mod-switch) — rejected for CROSS's tiny μ.        *
 * ------------------------------------------------------------------------- */

/* LinearRefresh in (Z/qZ, +) [RP10 / CGTZ23 Alg. 12]: accumulate on last. */
static void linear_refresh_zq(uint32_t *y, const uint32_t *x, int n, uint32_t q)
{
    y[n - 1] = x[n - 1] % q;
    for (int j = 0; j < n - 1; j++) {
        uint32_t r = (uint32_t)(mask_rand64() % (uint64_t)q);
        y[j] = (x[j] % q + r) % q;
        int last = (int)(y[n - 1] % q) - (int)r;
        last %= (int)q;
        if (last < 0) last += (int)q;
        y[n - 1] = (uint32_t)last;
    }
}

/* 1bitB2A [SPOG19 / CGTZ23 Alg. 2]: Boolean bit shares → arithmetic in Z/qZ. */
static void onebit_b2a(uint32_t v[NSHARES], const uint8_t xb[NSHARES], uint32_t q)
{
    const int n = NSHARES;
    if (n == 1) {
        v[0] = xb[0] & 1u;
        return;
    }
    uint32_t work[NSHARES];
    memset(work, 0, sizeof(work));
    work[0] = xb[1] & 1u; /* v1 ← x2 */
    for (int i = 2; i <= n; i++) {
        uint32_t xin[NSHARES];
        for (int j = 0; j < i - 1; j++)
            xin[j] = work[j];
        xin[i - 1] = 0;
        linear_refresh_zq(work, xin, i, q);
        uint8_t xi1 = (i < n) ? (xb[i] & 1u) : (xb[0] & 1u); /* x_{i+1}; x_{n+1}=x1 */
        int32_t coef = 1 - 2 * (int)xi1;
        for (int j = 0; j < i; j++) {
            int64_t t = (int64_t)coef * (int64_t)(work[j] % q);
            t %= (int64_t)q;
            if (t < 0) t += q;
            work[j] = (uint32_t)t;
        }
        work[0] = (work[0] + xi1) % q;
    }
    /* Final LinearRefresh with reversed order (randomness on column 1). */
    uint32_t rev_in[NSHARES], rev_out[NSHARES];
    for (int j = 0; j < n; j++)
        rev_in[j] = work[n - 1 - j];
    linear_refresh_zq(rev_out, rev_in, n, q);
    for (int j = 0; j < n; j++)
        v[j] = rev_out[n - 1 - j];
}

/* Multi-bit B2A: MSB-first Horner in F_q. */
static void b2a_bitserial(uint32_t out[NSHARES], const uint16_t in_bool[NSHARES],
                          int bits, uint32_t q)
{
    memset(out, 0, NSHARES * sizeof(uint32_t));
    for (int j = bits - 1; j >= 0; j--) {
        uint8_t bit[NSHARES];
        for (int k = 0; k < NSHARES; k++)
            bit[k] = (uint8_t)((in_bool[k] >> j) & 1u);
        uint32_t bar[NSHARES];
        onebit_b2a(bar, bit, q);
        for (int k = 0; k < NSHARES; k++)
            out[k] = (2u * out[k] + bar[k]) % q;
        secure_zero(bar, sizeof(bar));
        secure_zero(bit, sizeof(bit));
    }
}

static int b2a_bits_for_modulus(FZ_ELEM modulus)
{
    if (modulus == (FZ_ELEM)Z) return BITS_FOR_Z;
#if defined(RSDP)
    if (modulus == (FZ_ELEM)P) return BITS_FOR_P;
#endif
    return BITS_FOR_Z;
}

void masked_b2a(FZ_ELEM out[NSHARES], const FZ_ELEM in_bool[NSHARES], FZ_ELEM z)
{
    CONV_BEGIN();
    const int bits = b2a_bits_for_modulus(z);
    const uint16_t bmask = (uint16_t)((1u << bits) - 1u);
    uint16_t in16[NSHARES];
    for (int k = 0; k < NSHARES; k++)
        in16[k] = (uint16_t)(in_bool[k] & bmask);
    uint32_t ar[NSHARES];
    b2a_bitserial(ar, in16, bits, (uint32_t)z);
    for (int k = 0; k < NSHARES; k++)
        out[k] = (FZ_ELEM)ar[k];
    secure_zero(in16, sizeof(in16));
    secure_zero(ar, sizeof(ar));
    CONV_END(PROF_B2A_FZ);
}

void masked_b2a_fp(FP_ELEM out[NSHARES], const uint16_t cand_sh[NSHARES])
{
    /* All variants: bit-serial into F_p (retires D-B2A-ml multi-limb for p=509). */
    CONV_BEGIN();
    const uint16_t bmask = (uint16_t)((1u << BITS_FOR_P) - 1u);
    uint16_t in16[NSHARES];
    for (int k = 0; k < NSHARES; k++)
        in16[k] = (uint16_t)(cand_sh[k] & bmask);
    uint32_t ar[NSHARES];
    b2a_bitserial(ar, in16, BITS_FOR_P, (uint32_t)P);
    for (int k = 0; k < NSHARES; k++)
        out[k] = (FP_ELEM)ar[k];
    secure_zero(in16, sizeof(in16));
    secure_zero(ar, sizeof(ar));
    CONV_END(PROF_B2A_FP);
}

/* ------------------------------------------------------------------------- *
 *  D-A2B-SecA2BModp — Bronchain–Cassiers SecA2BModp (PINI black box)         *
 *  + Boolean Refresh (G0.5) at the output boundary for SNI composition       *
 *  into the paper's NI/SNI/NIo tree (not a claim that PINI ≡ SNI).           *
 *  Cite: TCHES 2022/4 Algs 7 & 10 (ePrint 2022/158).                        *
 * ------------------------------------------------------------------------- */

/* ISW SecAnd on `ns` bit-shares (ns ≤ NSHARES). */
static void bit_and_n(uint8_t *c, const uint8_t *a, const uint8_t *b, int ns)
{
    for (int i = 0; i < ns; i++)
        c[i] = (uint8_t)(a[i] & b[i]);
    for (int i = 0; i < ns; i++) {
        for (int j = i + 1; j < ns; j++) {
            uint8_t r = (uint8_t)(mask_rand64() & 1u);
            c[i] ^= r;
            c[j] ^= (uint8_t)((r ^ (a[i] & b[j])) ^ (a[j] & b[i]));
        }
    }
}

static void secadd_bits_n(uint16_t *out, const uint16_t *a, const uint16_t *b,
                          int width, int ns)
{
    uint8_t cin[NSHARES];
    for (int k = 0; k < ns; k++) {
        out[k] = 0;
        cin[k] = 0;
    }
    for (int i = 0; i < width; i++) {
        uint8_t ai[NSHARES], bi[NSHARES], aandb[NSHARES], aandc[NSHARES], bandc[NSHARES], cout[NSHARES];
        for (int k = 0; k < ns; k++) {
            ai[k] = (uint8_t)((a[k] >> i) & 1u);
            bi[k] = (uint8_t)((b[k] >> i) & 1u);
        }
        bit_and_n(aandb, ai, bi, ns);
        bit_and_n(aandc, ai, cin, ns);
        bit_and_n(bandc, bi, cin, ns);
        for (int k = 0; k < ns; k++) {
            uint8_t sum = (uint8_t)(ai[k] ^ bi[k] ^ cin[k]);
            out[k] = (uint16_t)(out[k] | ((uint16_t)sum << i));
            cout[k] = (uint8_t)(aandb[k] ^ aandc[k] ^ bandc[k]);
        }
        for (int k = 0; k < ns; k++)
            cin[k] = cout[k];
    }
}

/* Boolean SecAddModp on `ns` shares (BC Alg. 7). */
static void secadd_modp_n(uint16_t *z, const uint16_t *x, const uint16_t *y,
                          uint32_t p, int k, int ns)
{
    const int kp1 = k + 1;
    const uint16_t mask_kp1 = (uint16_t)((1u << kp1) - 1u);
    const uint16_t mask_k = (uint16_t)((1u << k) - 1u);
    const uint16_t neg_p = (uint16_t)(((1u << kp1) - (p % (1u << kp1))) & mask_kp1);

    uint16_t xe[NSHARES], ye[NSHARES], s[NSHARES], s0[NSHARES];
    for (int i = 0; i < ns; i++) {
        xe[i] = (uint16_t)(x[i] & mask_k);
        ye[i] = (uint16_t)(y[i] & mask_k);
    }
    secadd_bits_n(s, xe, ye, kp1, ns);

    uint16_t negp_sh[NSHARES];
    for (int i = 0; i < ns; i++)
        negp_sh[i] = 0;
    negp_sh[0] = neg_p;
    secadd_bits_n(s0, s, negp_sh, kp1, ns);

    uint8_t bbit[NSHARES];
    uint16_t a[NSHARES], s0lo[NSHARES];
    for (int i = 0; i < ns; i++) {
        bbit[i] = (uint8_t)((s0[i] >> k) & 1u);
        a[i] = 0;
        s0lo[i] = (uint16_t)(s0[i] & mask_k);
        for (int j = 0; j < k; j++) {
            if (((p >> j) & 1u) != 0)
                a[i] |= (uint16_t)((uint16_t)bbit[i] << j);
        }
    }
    secadd_bits_n(z, s0lo, a, k, ns);
    for (int i = 0; i < ns; i++)
        z[i] &= mask_k;
}

/* Recursive SecA2BModp for `ns` arithmetic shares (BC Alg. 10 core). */
static void seca2b_modp_n(uint16_t *out_bool, const uint32_t *in_ar,
                          int ns, uint32_t q, int k)
{
    const uint16_t mask_k = (uint16_t)((1u << k) - 1u);
    if (ns == 1) {
        out_bool[0] = (uint16_t)((in_ar[0] % q) & mask_k);
        return;
    }
    const int n0 = ns / 2;
    const int n1 = ns - n0;

    uint16_t y[NSHARES], y0[NSHARES];
    memset(y, 0, sizeof(y));
    memset(y0, 0, sizeof(y0));
    seca2b_modp_n(y, in_ar, n0, q, k);
    seca2b_modp_n(y0, in_ar + n0, n1, q, k);

    uint16_t ye[NSHARES], y0e[NSHARES], z[NSHARES];
    memset(ye, 0, sizeof(ye));
    memset(y0e, 0, sizeof(y0e));
    for (int i = 0; i < n0; i++)
        ye[i] = y[i];
    for (int i = 0; i < n1; i++)
        y0e[i] = y0[i];

    secadd_modp_n(z, ye, y0e, q, k, ns);
    for (int i = 0; i < ns; i++)
        out_bool[i] = z[i];

    secure_zero(y, sizeof(y));
    secure_zero(y0, sizeof(y0));
    secure_zero(ye, sizeof(ye));
    secure_zero(y0e, sizeof(y0e));
    secure_zero(z, sizeof(z));
}

static void refresh_boolean_pairwise_u16_n(uint16_t *a, int ns)
{
    for (int i = 0; i < ns; i++) {
        for (int j = i + 1; j < ns; j++) {
            uint16_t r = (uint16_t)mask_rand64();
            a[i] ^= r;
            a[j] ^= r;
        }
    }
}

static void seca2b_modp_wrapped(uint16_t out_bool[NSHARES],
                                const uint32_t in_ar[NSHARES],
                                uint32_t q, int k)
{
    uint32_t in_red[NSHARES];
    for (int i = 0; i < NSHARES; i++)
        in_red[i] = in_ar[i] % q;
    seca2b_modp_n(out_bool, in_red, NSHARES, q, k);
    /* Boundary: Boolean Refresh / G0.5 (SNI) for composition into Thm 21 tree. */
    refresh_boolean_pairwise_u16_n(out_bool, NSHARES);
    secure_zero(in_red, sizeof(in_red));
}

void masked_seca2b_fz(uint16_t out_bool[NSHARES], const FZ_ELEM in_ar[NSHARES], FZ_ELEM q)
{
    CONV_BEGIN();
    uint32_t in32[NSHARES];
    for (int k = 0; k < NSHARES; k++)
        in32[k] = (uint32_t)(in_ar[k] % q);
    seca2b_modp_wrapped(out_bool, in32, (uint32_t)q, BITS_FOR_Z);
    secure_zero(in32, sizeof(in32));
    CONV_END(PROF_SECA2B_FZ);
}

void masked_seca2b_fp(uint16_t out_bool[NSHARES], const FP_ELEM in_ar[NSHARES])
{
    CONV_BEGIN();
    uint32_t in32[NSHARES];
    for (int k = 0; k < NSHARES; k++)
        in32[k] = (uint32_t)(in_ar[k] % P);
    seca2b_modp_wrapped(out_bool, in32, (uint32_t)P, BITS_FOR_P);
    secure_zero(in32, sizeof(in32));
    CONV_END(PROF_SECA2B_FP);
}

/* ------------------------------------------------------------------------- *
 *  SecSampleFz (Alg 3)                                                       *
 * ------------------------------------------------------------------------- */
void masked_sec_sample_fz(FZ_ELEM *out_shares, int len,
                          const uint8_t *stream_shares, int stream_bytes,
                          FZ_ELEM z, int bits_for_z)
{
    const uint64_t mask = ((uint64_t)1 << bits_for_z) - 1;

    uint64_t sub_buffer[NSHARES];
    for (int k = 0; k < NSHARES; k++) {
        sub_buffer[k] = 0;
        for (int i = 0; i < 8; i++)
            sub_buffer[k] |= ((uint64_t)stream_shares[(size_t)k * stream_bytes + i]) << (8 * i);
    }
    int bits_in_sub_buf = 64;
    int pos_in_buf = 8;
    int pos_remaining = stream_bytes - pos_in_buf;
    int placed = 0;

    while (placed < len) {
        if (bits_in_sub_buf <= 32 && pos_remaining > 0) {
            int refresh_amount = (pos_remaining >= 4) ? 4 : pos_remaining;
            for (int k = 0; k < NSHARES; k++) {
                uint32_t refresh_buf = 0;
                for (int i = 0; i < refresh_amount; i++)
                    refresh_buf |= ((uint32_t)stream_shares[(size_t)k * stream_bytes + pos_in_buf + i]) << (8 * i);
                sub_buffer[k] |= ((uint64_t)refresh_buf) << bits_in_sub_buf;
            }
            pos_in_buf += refresh_amount;
            bits_in_sub_buf += 8 * refresh_amount;
            pos_remaining -= refresh_amount;
        }

        uint16_t cand_sh[NSHARES];
        FZ_ELEM cand_fz[NSHARES];
        for (int k = 0; k < NSHARES; k++) {
            cand_sh[k] = (uint16_t)(sub_buffer[k] & mask);
            cand_fz[k] = (FZ_ELEM)(sub_buffer[k] & mask);
        }

        int flag = masked_secadd_cmplt(cand_sh, bits_for_z, (uint16_t)z);
        if (flag) {
            FZ_ELEM ar[NSHARES];
            masked_b2a(ar, cand_fz, z);
            for (int k = 0; k < NSHARES; k++)
                out_shares[(size_t)k * len + placed] = ar[k];
            placed++;
            secure_zero(ar, sizeof(ar));
        }

        for (int k = 0; k < NSHARES; k++)
            sub_buffer[k] >>= bits_for_z;
        bits_in_sub_buf -= bits_for_z;
    }
    secure_zero(sub_buffer, sizeof(sub_buffer));
}

#if defined(RSDPG)
void masked_sec_pubmatvec_fz(masked_fz_vec_n *e_bar,
                             const masked_fz_vec_m *e_G_bar,
                             FZ_ELEM W_mat[M][N - M])
{
    for (int k = 0; k < NSHARES; k++) {
        for (int j = 0; j < N - M; j++) {
            uint32_t acc = 0;
            for (int i = 0; i < M; i++)
                acc += (uint32_t)e_G_bar->shares[k][i] * (uint32_t)W_mat[i][j];
            e_bar->shares[k][j] = (FZ_ELEM)(acc % (uint32_t)Z);
        }
        for (int i = 0; i < M; i++)
            e_bar->shares[k][N - M + i] = (FZ_ELEM)(e_G_bar->shares[k][i] % Z);
    }
}
#endif
