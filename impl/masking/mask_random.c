/* Host masking-randomness source: xoshiro256** seeded independently of the
 * CROSS protocol CSPRNG. Deterministic (reproducible tests) but completely
 * separate from platform_csprng_state, so it never perturbs root_seed/salt or
 * any protocol-derived value. On the STM32L4R5 target this file is replaced by
 * a hardware-TRNG backend exposing the same three functions. */
#include "masking.h"

#ifdef PROFILE_MASKED
uint64_t g_profile_mask_rand_calls = 0;
#endif

static uint64_t s[4] = {
    /* arbitrary non-zero default seed (distinct from any CROSS constant) */
    0x9E3779B97F4A7C15ULL, 0xBF58476D1CE4E5B9ULL,
    0x94D049BB133111EBULL, 0x2545F4914F6CDD1DULL
};

static inline uint64_t rotl(uint64_t x, int k) { return (x << k) | (x >> (64 - k)); }

uint64_t mask_rand64(void) {
#ifdef PROFILE_MASKED
    g_profile_mask_rand_calls++;
#endif
    const uint64_t result = rotl(s[1] * 5, 7) * 9;
    const uint64_t t = s[1] << 17;
    s[2] ^= s[0]; s[3] ^= s[1]; s[1] ^= s[2]; s[0] ^= s[3];
    s[2] ^= t; s[3] = rotl(s[3], 45);
    return result;
}

void mask_randombytes(uint8_t *out, size_t n) {
    while (n >= 8) { uint64_t r = mask_rand64(); memcpy(out, &r, 8); out += 8; n -= 8; }
    if (n) { uint64_t r = mask_rand64(); memcpy(out, &r, n); }
}

void mask_random_seed(uint64_t seed) {
    /* splitmix64 expansion of the seed into the xoshiro state */
    for (int i = 0; i < 4; i++) {
        seed += 0x9E3779B97F4A7C15ULL;
        uint64_t z = seed;
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        s[i] = z ^ (z >> 31);
    }
}
