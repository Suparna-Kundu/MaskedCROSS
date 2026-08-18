/* Objective correctness gate for gadget G1.0 (MaskedSeedLeaves, Alg 9, Thm 8).
 *
 * Ground truth = CROSS v2.0 reference seed tree driven on an effective root
 * that is NEVER formed on the production path. In this TEST ONLY we ShareInput
 * a known root into shares, expand via masked_seed_leaves_from_root_shares,
 * and XOR-fold leaves vs reference(round_seeds from that root). Production
 * Sign uses SampleSharedSeed (no ShareInput).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include "parameters.h"
#include "csprng_hash.h"
#include "seedtree.h"
#include "masking.h"
#include "g1_0_seedtree.h"

#define NTESTS 200

static uint64_t rng_state = 0x0badf00dd15ea5e5ULL;
static uint64_t nextrand(void) {
    uint64_t x = rng_state;
    x ^= x << 13; x ^= x >> 7; x ^= x << 17;
    rng_state = x;
    return x;
}
static void fill_rand(uint8_t *s, int n) {
    for (int i = 0; i < n; i++) s[i] = (uint8_t)nextrand();
}

static void xor_fold(uint8_t *out, const uint8_t *shares, size_t nb) {
    for (size_t j = 0; j < nb; j++) {
        uint8_t v = 0;
        for (int k = 0; k < NSHARES; k++)
            v ^= shares[(size_t)k * nb + j];
        out[j] = v;
    }
}

/* TEST-ONLY ShareInput — production never does this for the tree root. */
static void test_share_root(uint8_t dst[NSHARES * SEED_LENGTH_BYTES],
                            const uint8_t root[SEED_LENGTH_BYTES])
{
    for (int k = 1; k < NSHARES; k++)
        mask_randombytes(&dst[(size_t)k * SEED_LENGTH_BYTES], SEED_LENGTH_BYTES);
    for (int j = 0; j < SEED_LENGTH_BYTES; j++) {
        uint8_t x = root[j];
        for (int k = 1; k < NSHARES; k++)
            x ^= dst[(size_t)k * SEED_LENGTH_BYTES + j];
        dst[j] = x;
    }
}

static void reference_leaves(uint8_t round_seeds[T * SEED_LENGTH_BYTES],
                             const uint8_t root_seed[SEED_LENGTH_BYTES],
                             const uint8_t salt[SALT_LENGTH_BYTES]) {
#if defined(NO_TREES)
    (void)seed_leaves(round_seeds, root_seed, salt);
#else
    unsigned char seed_tree[NUM_NODES_SEED_TREE * SEED_LENGTH_BYTES];
    gen_seed_tree(seed_tree, root_seed, salt);
    seed_leaves(round_seeds, seed_tree);
#endif
}

int main(void) {
    int fails = 0;
    const size_t nb = (size_t)T * SEED_LENGTH_BYTES;

    printf("=== G1.0 MaskedSeedLeaves : "
#if defined(NO_TREES)
           "RSDPG / NO_TREES (flat)"
#else
           "RSDP / trees (GGM)"
#endif
           "  CAT1  NSHARES=%d  (%d cases, T=%d, leaf-bytes=%zu) ===\n",
           NSHARES, NTESTS, T, nb);

    uint8_t *ref     = malloc(nb);
    uint8_t *shares  = malloc((size_t)NSHARES * nb);
    uint8_t *shares2 = malloc((size_t)NSHARES * nb);
    uint8_t *folded  = malloc(nb);
    uint8_t *folded2 = malloc(nb);
    if (!ref || !shares || !shares2 || !folded || !folded2) {
        printf("FAIL: allocation\n"); return 1;
    }

    for (int t = 0; t < NTESTS; t++) {
        uint8_t root_seed[SEED_LENGTH_BYTES];
        uint8_t salt[SALT_LENGTH_BYTES];
        fill_rand(root_seed, SEED_LENGTH_BYTES);
        fill_rand(salt, SALT_LENGTH_BYTES);

        reference_leaves(ref, root_seed, salt);

        uint8_t root_sh[NSHARES * SEED_LENGTH_BYTES];
        mask_random_seed(0x51ab1e5eed00d001ULL ^ (uint64_t)t);
        test_share_root(root_sh, root_seed);
        masked_seed_leaves_from_root_shares(root_sh, salt, shares, NULL);
        xor_fold(folded, shares, nb);
        if (memcmp(folded, ref, nb) != 0) {
            printf("  [case %d] leaf recombination MISMATCH vs reference\n", t);
            fails++;
        }

        mask_random_seed(0xa5a5a5a5deadbeefULL ^ (uint64_t)t);
        test_share_root(root_sh, root_seed);
        masked_seed_leaves_from_root_shares(root_sh, salt, shares2, NULL);
        xor_fold(folded2, shares2, nb);
        if (memcmp(folded2, ref, nb) != 0) {
            printf("  [case %d] folded leaves NOT independent of mask randomness\n", t);
            fails++;
        }
        if (NSHARES > 1 && memcmp(shares, shares2, (size_t)NSHARES * nb) == 0) {
            printf("  [case %d] share encoding identical across mask seeds "
                   "(masks not live)\n", t);
            fails++;
        }
        secure_zero(root_sh, sizeof(root_sh));
        secure_zero(root_seed, sizeof(root_seed));
    }

    free(ref); free(shares); free(shares2); free(folded); free(folded2);

    if (fails == 0)
        printf("PASS: all %d cases fold to the reference round_seeds "
               "(mask-randomness independent%s)\n",
               NTESTS, (NSHARES > 1) ? ", masks live" : "");
    else
        printf("FAIL: %d mismatches\n", fails);

    return fails ? 1 : 0;
}
