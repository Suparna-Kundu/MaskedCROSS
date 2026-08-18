/* Core masking infrastructure — share count, secure zeroization, and the
 * masking-randomness source. Shared by all gadgets G0-G8.
 *
 * NSHARES = d = t_mask + 1 (compile-time). Instantiate d in {2,3} without
 * gadget-level changes (paper's evaluation plan). NSHARES==1 degenerates to
 * the unmasked computation (used for round-trip sanity).
 */
#pragma once
#include <stdint.h>
#include <stddef.h>
#include <string.h>

#ifndef NSHARES
#define NSHARES 2
#endif
#if NSHARES < 1
#error "NSHARES must be >= 1"
#endif

/* Constant-time-ish zeroization that the compiler may not elide. */
static inline void secure_zero(void *p, size_t n) {
    volatile unsigned char *v = (volatile unsigned char *)p;
    while (n--) *v++ = 0;
}

/* --- Masking randomness -------------------------------------------------
 * MUST be a source independent of the CROSS protocol CSPRNG (platform_csprng_state):
 * (1) no recursion (the protocol CSPRNG wraps masked SHAKE), and
 * (2) drawing masking randomness must NOT perturb the protocol stream, so that
 *     root_seed/salt/ephemeral values — and hence the final signature — stay
 *     byte-identical to the unmasked baseline. On the real target this is the
 *     hardware TRNG; on host it is a separate deterministic PRNG (mask_random.c).
 * All masking randomness (ISW, share splits, refreshes) comes from here.
 */
void mask_randombytes(uint8_t *out, size_t n);
uint64_t mask_rand64(void);
/* Optional: reseed the host masking PRNG (to prove output-independence of the
 * masking randomness by re-signing under a different mask seed). */
void mask_random_seed(uint64_t seed);
