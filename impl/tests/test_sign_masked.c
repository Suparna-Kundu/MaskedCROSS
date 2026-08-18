/* Capstone correctness gate for the masked signer + masked KeyGen.
 *
 * Sign path (fixture byte-identical):
 *   (1) seed platform_csprng like the harness;
 *   (2) UNMASKED reference keygen (advances CSPRNG identically to fixtures);
 *   (3) TEST-ONLY share of plaintext seed_sk into masked_sk_t (not production D1);
 *   (4) TEST-ONLY draw root plaintext in harness, share it, call
 *       CROSS_sign_masked_with_root_shares(); byte-diff vs fixture; reference open.
 *
 * KeyGen path (pk byte-identical to reference for the same effective Seedsk):
 *   SampleSharedSeed → masked KeyGen → XOR shares in oracle only → reference
 *   expand+syndrome from that seed → compare pk.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include "api.h"
#include "csprng_hash.h"
#include "cross_sign_masked.h"
#include "cross_keygen_masked.h"
#include "CROSS.h"
#include "pack_unpack.h"
#include "restr_arith.h"
#include "masking.h"
#include "fp_arith.h"

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#include "csprng_hash.h"
#pragma GCC diagnostic pop

static void seed_state(unsigned idx) {
    unsigned char e[48];
    for (int i = 0; i < 48; i++) e[i] = (unsigned char)(i + idx);
    csprng_initialize(&platform_csprng_state, e, 48, CSPRNG_DOMAIN_SEP_CONST);
}

static int hexval(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
static size_t hexdecode(const char *hex, size_t hexlen, unsigned char *out) {
    size_t n = 0;
    for (size_t i = 0; i + 1 < hexlen; i += 2) {
        int hi = hexval((unsigned char)hex[i]);
        int lo = hexval((unsigned char)hex[i + 1]);
        if (hi < 0 || lo < 0) break;
        out[n++] = (unsigned char)((hi << 4) | lo);
    }
    return n;
}

static size_t load_fixture_sig(const char *path, int want, unsigned char **out) {
    FILE *f = fopen(path, "r");
    if (!f) { fprintf(stderr, "cannot open fixture %s\n", path); return 0; }
    char   *line = NULL;
    size_t  cap = 0;
    ssize_t len;
    int     cur_vec = -1;
    size_t  outn = 0;
    *out = NULL;
    while ((len = getline(&line, &cap, f)) != -1) {
        if (strncmp(line, "VEC ", 4) == 0) {
            cur_vec = atoi(line + 4);
        } else if (cur_vec == want && strncmp(line, "sig ", 4) == 0) {
            const char *hex = line + 4;
            size_t hexlen = strlen(hex);
            while (hexlen && (hex[hexlen - 1] == '\n' || hex[hexlen - 1] == '\r')) hexlen--;
            *out = malloc(hexlen / 2 + 1);
            outn = hexdecode(hex, hexlen, *out);
            break;
        }
    }
    free(line);
    fclose(f);
    return outn;
}

/* TEST-ONLY: Boolean-share a plaintext seed into masked_sk_t. */
static void test_share_sk(masked_sk_t *msk, const sk_t *sk)
{
    const int L = KEYPAIR_SEED_LENGTH_BYTES;
    for (int k = 1; k < NSHARES; k++)
        mask_randombytes(&msk->seed_sk_shares[(size_t)k * L], L);
    for (int j = 0; j < L; j++) {
        uint8_t x = sk->seed_sk[j];
        for (int k = 1; k < NSHARES; k++)
            x ^= msk->seed_sk_shares[(size_t)k * L + j];
        msk->seed_sk_shares[j] = x;
    }
}

/* TEST-ONLY: Boolean-share a plaintext G1.0 root. */
static void test_share_root(uint8_t root_sh[NSHARES * SEED_LENGTH_BYTES],
                            const uint8_t root[SEED_LENGTH_BYTES])
{
    for (int k = 1; k < NSHARES; k++)
        mask_randombytes(&root_sh[(size_t)k * SEED_LENGTH_BYTES], SEED_LENGTH_BYTES);
    for (int j = 0; j < SEED_LENGTH_BYTES; j++) {
        uint8_t x = root[j];
        for (int k = 1; k < NSHARES; k++)
            x ^= root_sh[(size_t)k * SEED_LENGTH_BYTES + j];
        root_sh[j] = x;
    }
}

/* Reference pk from an explicit seed_sk (no randombytes). */
static void reference_pk_from_seed(pk_t *PK, const uint8_t seed_sk[KEYPAIR_SEED_LENGTH_BYTES])
{
    uint8_t seed_e_seed_pk[2][KEYPAIR_SEED_LENGTH_BYTES];
    CSPRNG_STATE_T st;
    csprng_initialize(&st, seed_sk, KEYPAIR_SEED_LENGTH_BYTES,
                      CSPRNG_DOMAIN_SEP_CONST + (3 * T + 1));
    csprng_randombytes((uint8_t *)seed_e_seed_pk, 2 * KEYPAIR_SEED_LENGTH_BYTES, &st);
    memcpy(PK->seed_pk, seed_e_seed_pk[1], KEYPAIR_SEED_LENGTH_BYTES);

    FP_ELEM V_tr[K][N - K];
#if defined(RSDP)
    {
        CSPRNG_STATE_T st_pk;
        csprng_initialize(&st_pk, PK->seed_pk, KEYPAIR_SEED_LENGTH_BYTES,
                          CSPRNG_DOMAIN_SEP_CONST + (3 * T + 2));
        csprng_fp_mat(V_tr, &st_pk);
    }
    FZ_ELEM e_bar[N];
    {
        CSPRNG_STATE_T st_e;
        csprng_initialize(&st_e, seed_e_seed_pk[0], KEYPAIR_SEED_LENGTH_BYTES,
                          CSPRNG_DOMAIN_SEP_CONST + (3 * T + 3));
        csprng_fz_vec(e_bar, &st_e);
    }
#elif defined(RSDPG)
    FZ_ELEM W_mat[M][N - M];
    {
        CSPRNG_STATE_T st_pk;
        csprng_initialize(&st_pk, PK->seed_pk, KEYPAIR_SEED_LENGTH_BYTES,
                          CSPRNG_DOMAIN_SEP_CONST + (3 * T + 2));
        csprng_fz_mat(W_mat, &st_pk);
        csprng_fp_mat(V_tr, &st_pk);
    }
    FZ_ELEM e_bar[N], e_G_bar[M];
    {
        CSPRNG_STATE_T st_e;
        csprng_initialize(&st_e, seed_e_seed_pk[0], KEYPAIR_SEED_LENGTH_BYTES,
                          CSPRNG_DOMAIN_SEP_CONST + (3 * T + 3));
        csprng_fz_inf_w(e_G_bar, &st_e);
        fz_inf_w_by_fz_matrix(e_bar, e_G_bar, W_mat);
        fz_dz_norm_n(e_bar);
    }
#endif
    FP_ELEM s[N - K];
    restr_vec_by_fp_matrix(s, e_bar, V_tr);
    fp_dz_norm_synd(s);
    pack_fp_syn(PK->s, s);
}

static int test_masked_keygen(int ntests)
{
    int fails = 0;
    printf("--- masked KeyGen pk check (%d trials) ---\n", ntests);
    for (int t = 0; t < ntests; t++) {
        masked_sk_t msk;
        pk_t pk_masked;
        CROSS_keygen_masked(&msk, &pk_masked);

        /* Oracle-only XOR of shares (= effective Seedsk); never used as a live wire
         * inside KeyGen/Sign production paths. */
        uint8_t seed[KEYPAIR_SEED_LENGTH_BYTES];
        for (int j = 0; j < KEYPAIR_SEED_LENGTH_BYTES; j++) {
            uint8_t x = 0;
            for (int k = 0; k < NSHARES; k++)
                x ^= msk.seed_sk_shares[(size_t)k * KEYPAIR_SEED_LENGTH_BYTES + j];
            seed[j] = x;
        }
        pk_t pk_ref;
        reference_pk_from_seed(&pk_ref, seed);
        if (memcmp(&pk_masked, &pk_ref, sizeof(pk_t)) != 0) {
            printf("  [kg %d] pk MISMATCH vs reference(XOR shares)\n", t);
            fails++;
        }
        secure_zero(seed, sizeof(seed));
        secure_zero(&msk, sizeof(msk));
    }
    if (fails == 0)
        printf("PASS: masked KeyGen pk byte-identical to reference for same Seedsk\n");
    return fails;
}

int main(int argc, char **argv) {
    const char *fixture = (argc > 1) ? argv[1] : NULL;
    int num_vecs = (argc > 2) ? atoi(argv[2]) : 8;
    if (!fixture) { fprintf(stderr, "usage: %s <fixture> [nvecs]\n", argv[0]); return 2; }

    printf("=== masked sign+keygen : "
#if defined(RSDP)
           "RSDP small"
#else
           "RSDPG fast"
#endif
           "  CATEGORY_1  NSHARES=%d  (%d vectors, T=%d) ===\n", NSHARES, num_vecs, T);

    int fails = test_masked_keygen(32);

    unsigned char pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES];

    for (int t = 0; t < num_vecs; t++) {
        seed_state((unsigned)t);
        if (crypto_sign_keypair(pk, sk) != 0) { printf("  [vec %d] keypair FAIL\n", t); fails++; continue; }

        masked_sk_t msk;
        test_share_sk(&msk, (const sk_t *)sk);

        char msg[64];
        int mlen = snprintf(msg, sizeof msg, "cross-mask test vector %d", t);

        unsigned char *sm = malloc((size_t)mlen + CRYPTO_BYTES);
        unsigned char *m2 = malloc((size_t)mlen + CRYPTO_BYTES);
        unsigned long long smlen = 0, mlen2 = 0;

        /* Match fixture schedule without violating production invariant:
         * draw plaintext root in harness, share it, inject shares only. */
        uint8_t root_seed[SEED_LENGTH_BYTES];
        uint8_t root_sh[NSHARES * SEED_LENGTH_BYTES];
        randombytes(root_seed, SEED_LENGTH_BYTES);
        test_share_root(root_sh, root_seed);
        memcpy(sm, msg, (size_t)mlen);
        CROSS_sign_masked_with_root_shares(&msk, msg, (uint64_t)mlen,
                                           (CROSS_sig_t *)(sm + mlen), root_sh);
        smlen = (unsigned long long)mlen + (unsigned long long)sizeof(CROSS_sig_t);
        secure_zero(root_seed, sizeof(root_seed));
        secure_zero(root_sh, sizeof(root_sh));

        int rc = crypto_sign_open(m2, &mlen2, sm, smlen, pk);
        int open_ok = (rc == 0 && mlen2 == (unsigned long long)mlen && memcmp(msg, m2, mlen) == 0);

        unsigned char *ref = NULL;
        size_t refn = load_fixture_sig(fixture, t, &ref);
        int byte_ok = 0;
        if (refn == 0) {
            printf("  [vec %d] could not load fixture sig\n", t);
        } else if (refn != (size_t)smlen) {
            printf("  [vec %d] LENGTH mismatch: masked smlen=%llu fixture=%zu\n",
                   t, smlen, refn);
        } else {
            size_t off;
            for (off = 0; off < refn; off++) if (sm[off] != ref[off]) break;
            if (off == refn) {
                byte_ok = 1;
            } else {
                printf("  [vec %d] BYTE mismatch at offset %zu: masked=%02x fixture=%02x "
                       "(msg is first %d bytes; sig payload starts at %d)\n",
                       t, off, sm[off], ref[off], mlen, mlen);
            }
        }

        printf("  [vec %d] byte-identical=%s  open rc=%d(%s)\n",
               t, byte_ok ? "YES" : "NO", rc, open_ok ? "ok" : "BAD");
        if (!byte_ok || !open_ok) fails++;

        free(sm); free(m2); free(ref);
        secure_zero(&msk, sizeof(msk));
    }

    if (fails == 0)
        printf("PASS: all masked KeyGen + Sign checks OK\n");
    else
        printf("FAIL: %d failure(s)\n", fails);

    return fails ? 1 : 0;
}
