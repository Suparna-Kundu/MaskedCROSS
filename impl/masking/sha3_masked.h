/* Masked Keccak-f[1600] / SHAKE (paper G0.2/G1.1, Theorem 2/9: t_mask-NI).
 * Linear steps (theta, rho, pi, iota) act share-wise; the non-linear chi uses
 * ISW-masked AND gates (d(d-1)/2 fresh 64-bit words per permutation).
 * Built from [BDM+20]; NOT lifted from the v1.x tree.
 *
 * Functional contract (what the correctness gate checks):
 *   XOR-fold over shares of the squeezed output == unmasked SHAKE of the
 *   XOR-recombined input, for any share-splitting, at any NSHARES.
 *
 * State layout: s[NSHARES][25] Boolean shares of the 1600-bit Keccak state.
 * Shared byte buffers are share-major: buf[k*len + j] = share k of byte j.
 */
#pragma once
#include "masking.h"
#include <stdint.h>

typedef struct {
    uint64_t s[NSHARES][25];  /* Boolean shares of the 1600-bit state */
    size_t   pos;             /* absorb/squeeze byte offset within the rate */
    int      rate;            /* 168 for SHAKE128 (CAT1), 136 for SHAKE256 */
    int      squeezing;       /* 0 while absorbing, 1 after finalize */
} masked_shake_ctx;

/* val = 128 -> SHAKE128 (rate 168); val = 256 -> SHAKE256 (rate 136). */
void mshake_init(masked_shake_ctx *ctx, int val);

/* Absorb PUBLIC bytes (folded into share 0 only; other shares unchanged). */
void mshake_absorb_public(masked_shake_ctx *ctx, const uint8_t *in, size_t inlen);

/* Absorb SECRET bytes given as NSHARES Boolean shares, share-major
 * (in_shares[k*inlen + j] = share k of byte j). No recombination. */
void mshake_absorb_shared(masked_shake_ctx *ctx, const uint8_t *in_shares, size_t inlen);

/* SHAKE domain separation (0x1F) + pad; switches to squeezing. */
void mshake_finalize(masked_shake_ctx *ctx);

/* Squeeze and XOR-fold to a PUBLIC byte stream (== unmasked SHAKE output). */
void mshake_squeeze_public(masked_shake_ctx *ctx, uint8_t *out, size_t outlen);

/* Squeeze but KEEP the output Boolean-shared (share-major), for gadgets that
 * must consume the stream without recombination (G0.3/G1.2 SecSampleFz). */
void mshake_squeeze_shared(masked_shake_ctx *ctx, uint8_t *out_shares, size_t outlen);
