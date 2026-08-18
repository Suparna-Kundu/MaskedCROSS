/* Correctness gate for the masked SHAKE (impl/masking/sha3_masked.c).
 *
 * For every case: the XOR-fold over shares of the masked squeezed output MUST
 * equal the unmasked reference SHAKE (fips202.c inc API) of the XOR-recombined
 * input, for NSHARES in {1,2,3}, over many random (msglen, outlen) pairs, both
 * SHAKE128 and SHAKE256, using public / shared / mixed absorb paths. Also:
 *   - mshake_squeeze_shared must XOR-fold to the same oracle bytes;
 *   - re-running under a different mask seed must not change the folded output.
 *
 * The reference permutation (keccakf1600.c) is linked ONLY to build fips202's
 * oracle; the masked code under test never calls it.
 */
#include "sha3_masked.h"
#include "masking.h"
#include "fips202.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#define MAX_MSG 600
#define MAX_OUT 600

/* -------- a small deterministic PRNG for the *test vectors* (not masking) -- */
static uint64_t tv_state = 0x123456789abcdef0ULL;
static uint64_t tv_next(void) {
    tv_state ^= tv_state << 13;
    tv_state ^= tv_state >> 7;
    tv_state ^= tv_state << 17;
    return tv_state;
}
static void tv_bytes(uint8_t *out, size_t n) {
    for (size_t i = 0; i < n; i++) out[i] = (uint8_t)tv_next();
}
static size_t tv_range(size_t lo, size_t hi) { /* inclusive */
    return lo + (size_t)(tv_next() % (uint64_t)(hi - lo + 1));
}

/* -------- reference oracle via the incremental inc API --------------------- */
static void oracle_shake(int val, uint8_t *out, size_t outlen,
                         const uint8_t *in, size_t inlen) {
    if (val == 128) {
        shake128incctx st;
        shake128_inc_init(&st);
        shake128_inc_absorb(&st, in, inlen);
        shake128_inc_finalize(&st);
        shake128_inc_squeeze(out, outlen, &st);
    } else {
        shake256incctx st;
        shake256_inc_init(&st);
        shake256_inc_absorb(&st, in, inlen);
        shake256_inc_finalize(&st);
        shake256_inc_squeeze(out, outlen, &st);
    }
}

/* Split [in..in+len) into NSHARES Boolean shares, share-major:
 * shares 1..d-1 random, share 0 = byte XOR (other shares). */
static void split_shares(uint8_t *out_shares, const uint8_t *in, size_t len) {
    for (size_t j = 0; j < len; j++) {
        uint8_t acc = in[j];
        for (int k = 1; k < NSHARES; k++) {
            uint8_t r = (uint8_t)mask_rand64();
            out_shares[(size_t)k * len + j] = r;
            acc ^= r;
        }
        out_shares[0 * len + j] = acc;
    }
}

static int g_fail = 0;
static void report(const char *what, size_t msglen, size_t outlen, int val) {
    fprintf(stderr, "FAIL [%s] NSHARES=%d val=%d msglen=%zu outlen=%zu\n",
            what, NSHARES, val, msglen, outlen);
    g_fail = 1;
}

/* Run one full comparison for a given absorb style; returns 0 on success. */
static int check_mixed(int val, const uint8_t *msg, size_t msglen,
                       size_t outlen, const uint8_t *oracle) {
    /* pick a public prefix length in [0, msglen] */
    size_t pubn = (msglen == 0) ? 0 : tv_range(0, msglen);
    size_t sufn = msglen - pubn;

    uint8_t shares[NSHARES * MAX_MSG];
    split_shares(shares, msg + pubn, sufn);

    masked_shake_ctx ctx;
    mshake_init(&ctx, val);
    mshake_absorb_public(&ctx, msg, pubn);
    mshake_absorb_shared(&ctx, shares, sufn);
    mshake_finalize(&ctx);

    uint8_t out[MAX_OUT];
    mshake_squeeze_public(&ctx, out, outlen);
    if (memcmp(out, oracle, outlen) != 0) { report("mixed", msglen, outlen, val); return 1; }
    return 0;
}

static int check_all_public(int val, const uint8_t *msg, size_t msglen,
                            size_t outlen, const uint8_t *oracle) {
    masked_shake_ctx ctx;
    mshake_init(&ctx, val);
    mshake_absorb_public(&ctx, msg, msglen);
    mshake_finalize(&ctx);
    uint8_t out[MAX_OUT];
    mshake_squeeze_public(&ctx, out, outlen);
    if (memcmp(out, oracle, outlen) != 0) { report("all-public", msglen, outlen, val); return 1; }
    return 0;
}

/* All-shared absorb, then verify BOTH squeeze_public and squeeze_shared fold. */
static int check_all_shared(int val, const uint8_t *msg, size_t msglen,
                            size_t outlen, const uint8_t *oracle) {
    uint8_t shares[NSHARES * MAX_MSG];
    split_shares(shares, msg, msglen);

    /* squeeze_public path */
    masked_shake_ctx ctx;
    mshake_init(&ctx, val);
    mshake_absorb_shared(&ctx, shares, msglen);
    mshake_finalize(&ctx);
    uint8_t out[MAX_OUT];
    mshake_squeeze_public(&ctx, out, outlen);
    if (memcmp(out, oracle, outlen) != 0) { report("all-shared/pub", msglen, outlen, val); return 1; }

    /* squeeze_shared path: emit per-share bytes, then XOR-fold here */
    masked_shake_ctx ctx2;
    mshake_init(&ctx2, val);
    mshake_absorb_shared(&ctx2, shares, msglen);
    mshake_finalize(&ctx2);
    uint8_t outsh[NSHARES * MAX_OUT];
    mshake_squeeze_shared(&ctx2, outsh, outlen);
    uint8_t folded[MAX_OUT];
    for (size_t i = 0; i < outlen; i++) {
        uint8_t v = 0;
        for (int k = 0; k < NSHARES; k++) v ^= outsh[(size_t)k * outlen + i];
        folded[i] = v;
    }
    if (memcmp(folded, oracle, outlen) != 0) { report("all-shared/shared", msglen, outlen, val); return 1; }
    return 0;
}

/* Independence: same input, different mask seed → identical folded output. */
static int check_seed_independence(int val, const uint8_t *msg, size_t msglen,
                                   size_t outlen, const uint8_t *oracle) {
    uint8_t out_a[MAX_OUT], out_b[MAX_OUT];
    uint8_t shares[NSHARES * MAX_MSG];

    mask_random_seed(0xA5A5A5A5A5A5A5A5ULL);
    split_shares(shares, msg, msglen);
    masked_shake_ctx c1; mshake_init(&c1, val);
    mshake_absorb_shared(&c1, shares, msglen);
    mshake_finalize(&c1);
    mshake_squeeze_public(&c1, out_a, outlen);

    mask_random_seed(0x1122334455667788ULL);
    split_shares(shares, msg, msglen);
    masked_shake_ctx c2; mshake_init(&c2, val);
    mshake_absorb_shared(&c2, shares, msglen);
    mshake_finalize(&c2);
    mshake_squeeze_public(&c2, out_b, outlen);

    if (memcmp(out_a, out_b, outlen) != 0) { report("seed-independence(a==b)", msglen, outlen, val); return 1; }
    if (memcmp(out_a, oracle, outlen) != 0) { report("seed-independence(a==oracle)", msglen, outlen, val); return 1; }
    return 0;
}

int main(void) {
    const int NCASES = 1000;
    uint8_t msg[MAX_MSG];
    uint8_t oracle[MAX_OUT];

    int fails = 0;
    for (int c = 0; c < NCASES; c++) {
        int val = (tv_next() & 1) ? 128 : 256;
        size_t msglen = tv_range(0, MAX_MSG);
        size_t outlen = tv_range(0, MAX_OUT);

        tv_bytes(msg, msglen);
        oracle_shake(val, oracle, outlen, msg, msglen);

        fails += check_all_public(val, msg, msglen, outlen, oracle);
        fails += check_all_shared(val, msg, msglen, outlen, oracle);
        fails += check_mixed(val, msg, msglen, outlen, oracle);
        if ((c % 97) == 0)  /* seed-independence is expensive; sample it */
            fails += check_seed_independence(val, msg, msglen, outlen, oracle);
    }

    /* A couple of deliberate boundary cases around the rate block. */
    for (int val = 128; ; val = 256) {
        int rate = (val == 128) ? 168 : 136;
        size_t lens[] = { 0, 1, (size_t)rate - 1, (size_t)rate,
                          (size_t)rate + 1, (size_t)(2 * rate) - 1,
                          (size_t)(2 * rate), (size_t)(2 * rate) + 1 };
        for (size_t li = 0; li < sizeof(lens) / sizeof(lens[0]); li++) {
            size_t msglen = lens[li];
            if (msglen > MAX_MSG) continue;
            size_t outs[] = { 0, 1, (size_t)rate, (size_t)rate + 5, (size_t)(2 * rate) + 3 };
            for (size_t oi = 0; oi < sizeof(outs) / sizeof(outs[0]); oi++) {
                size_t outlen = outs[oi];
                if (outlen > MAX_OUT) continue;
                tv_bytes(msg, msglen);
                oracle_shake(val, oracle, outlen, msg, msglen);
                fails += check_all_public(val, msg, msglen, outlen, oracle);
                fails += check_all_shared(val, msg, msglen, outlen, oracle);
                fails += check_mixed(val, msg, msglen, outlen, oracle);
            }
        }
        if (val == 256) break;
    }

    if (fails || g_fail) {
        fprintf(stderr, "\n=== %d FAILURE(S) at NSHARES=%d ===\n", fails, NSHARES);
        return 1;
    }
    printf("ALL PASS  NSHARES=%d  (%d random cases + boundary sweep, SHAKE128+256, "
           "public/shared/mixed absorb, squeeze_public+squeeze_shared, seed-independence)\n",
           NSHARES, NCASES);
    return 0;
}
