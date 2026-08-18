/* Gadget G1.0 — MaskedSeedLeaves (v2 Algorithm 9, Theorem 8: t_mask-SNI).
 *
 * Invariant (Alg 9): no node of the tree — including the root and the leaves —
 * ever appears as a whole plaintext value on any wire. Root shares come from
 * SampleSharedSeed (G0.1), not ShareInput of a protocol randombytes() value.
 *
 * Output layout (share-major):
 *   leaves_shares[k*(T*SEED_LENGTH_BYTES) + j] = share k of leaf-region byte j
 *
 * Under GGM trees (!NO_TREES), pass a buffer tree_shares of size
 *   NSHARES * NUM_NODES_SEED_TREE * SEED_LENGTH_BYTES
 * so Path can Reveal published nodes after chall2 without re-expanding.
 * Under NO_TREES, tree_shares may be NULL.
 */
#pragma once
#include "masking.h"
#include "parameters.h"
#include <stdint.h>

/* Production (Alg 9): SampleSharedSeed root + expand. */
void masked_seed_leaves(const uint8_t salt[SALT_LENGTH_BYTES],
                        uint8_t leaves_shares[NSHARES * T * SEED_LENGTH_BYTES],
                        uint8_t *tree_shares);

/* Expand from already-shared root (tests may ShareInput a known root in the
 * TEST ONLY; production Sign never calls this with a ShareInput root). */
void masked_seed_leaves_from_root_shares(
    const uint8_t root_shares[NSHARES * SEED_LENGTH_BYTES],
    const uint8_t salt[SALT_LENGTH_BYTES],
    uint8_t leaves_shares[NSHARES * T * SEED_LENGTH_BYTES],
    uint8_t *tree_shares);

/* G8 Path: Reveal only published open-round seeds/nodes into path_out. */
void masked_publish_seed_path(uint8_t *path_out,
                              const uint8_t chall_2[T],
                              const uint8_t leaves_shares[NSHARES * T * SEED_LENGTH_BYTES],
                              const uint8_t *tree_shares);
