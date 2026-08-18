/* Gadget G1.0 — MaskedSeedLeaves (v2 Algorithm 9, Theorem 8). See g1_0_seedtree.h.
 *
 * Root from SampleSharedSeed (G0.1): never plaintext on any wire.
 * Recombination invariant (tests only): XOR_k leaves == reference round_seeds
 * for the never-instantiated effective root XOR_k root_k.
 */
#include "g1_0_seedtree.h"
#include "masked_gadgets_common.h"
#include "sha3_masked.h"
#include <string.h>
#include <stdlib.h>
#include <assert.h>

#define LEFT_CHILD(i) (2 * (i) + 1)
#define RIGHT_CHILD(i) (2 * (i) + 2)
#define PARENT(i) (((i) % 2) ? (((i) - 1) / 2) : (((i) - 2) / 2))
#define SIBLING(i) (((i) % 2) ? (i) + 1 : (i) - 1)
#define TO_PUBLISH 1
#define NOT_TO_PUBLISH 0

static void boolean_refresh(uint8_t *buf, size_t nbytes)
{
    masked_refresh_boolean(buf, nbytes);
}

static void node_prg_init(masked_shake_ctx *ctx,
                          const uint8_t *node_shares,
                          const uint8_t salt[SALT_LENGTH_BYTES],
                          uint16_t dsc)
{
    const int shake_val = (SEED_LENGTH_BYTES * 8 <= 128) ? 128 : 256;
    mshake_init(ctx, shake_val);
    mshake_absorb_shared(ctx, node_shares, SEED_LENGTH_BYTES);
    mshake_absorb_public(ctx, salt, SALT_LENGTH_BYTES);
    uint8_t dsc_le[2] = { (uint8_t)(dsc & 0xff), (uint8_t)((dsc >> 8) & 0xff) };
    mshake_absorb_public(ctx, dsc_le, 2);
    mshake_finalize(ctx);
}

static void reveal_seed_at(uint8_t out[SEED_LENGTH_BYTES],
                           const uint8_t *share_major,
                           size_t share_stride,
                           size_t byte_offset)
{
    for (int j = 0; j < SEED_LENGTH_BYTES; j++) {
        uint8_t x = 0;
        for (int k = 0; k < NSHARES; k++)
            x ^= share_major[(size_t)k * share_stride + byte_offset + (size_t)j];
        out[j] = x;
    }
}

#if defined(NO_TREES)
/* ---------------- Flat expansion (mirrors NO_TREES seed_leaves) ------------- */
void masked_seed_leaves_from_root_shares(
    const uint8_t root_shares[NSHARES * SEED_LENGTH_BYTES],
    const uint8_t salt[SALT_LENGTH_BYTES],
    uint8_t leaves_shares[NSHARES * T * SEED_LENGTH_BYTES],
    uint8_t *tree_shares_unused)
{
    (void)tree_shares_unused;
    const size_t leaf_region = (size_t)T * SEED_LENGTH_BYTES;

    masked_shake_ctx ctx;
    node_prg_init(&ctx, root_shares, salt, (uint16_t)CSPRNG_DOMAIN_SEP_CONST);
    uint8_t quad_sh[NSHARES * 4 * SEED_LENGTH_BYTES];
    mshake_squeeze_shared(&ctx, quad_sh, 4 * SEED_LENGTH_BYTES);
    boolean_refresh(quad_sh, 4 * SEED_LENGTH_BYTES);

    int remainders[4] = { 0, 0, 0, 0 };
    if (T % 4 > 0) remainders[0] = 1;
    if (T % 4 > 1) remainders[1] = 1;
    if (T % 4 > 2) remainders[2] = 1;

    int offset = 0;
    uint16_t dsc_counter = 0;
    for (int i = 0; i < 4; i++) {
        uint8_t sub_sh[NSHARES * SEED_LENGTH_BYTES];
        for (int k = 0; k < NSHARES; k++)
            memcpy(&sub_sh[(size_t)k * SEED_LENGTH_BYTES],
                   &quad_sh[(size_t)k * (4 * SEED_LENGTH_BYTES) + (size_t)i * SEED_LENGTH_BYTES],
                   SEED_LENGTH_BYTES);

        dsc_counter += 1;
        node_prg_init(&ctx, sub_sh, salt,
                      (uint16_t)(CSPRNG_DOMAIN_SEP_CONST + dsc_counter));

        const int blk_leaves = (T / 4) + remainders[i];
        const size_t blk_bytes = (size_t)blk_leaves * SEED_LENGTH_BYTES;
        uint8_t blk_sh[NSHARES * ((T / 4 + 1) * SEED_LENGTH_BYTES)];
        mshake_squeeze_shared(&ctx, blk_sh, blk_bytes);

        const size_t dst0 = (size_t)((T / 4) * i + offset) * SEED_LENGTH_BYTES;
        for (int k = 0; k < NSHARES; k++)
            memcpy(&leaves_shares[(size_t)k * leaf_region + dst0],
                   &blk_sh[(size_t)k * blk_bytes],
                   blk_bytes);
        offset += remainders[i];

        secure_zero(sub_sh, sizeof(sub_sh));
        secure_zero(blk_sh, sizeof(blk_sh));
    }

    boolean_refresh(leaves_shares, leaf_region);
    secure_zero(quad_sh, sizeof(quad_sh));
}

void masked_publish_seed_path(uint8_t *path_out,
                              const uint8_t chall_2[T],
                              const uint8_t leaves_shares[NSHARES * T * SEED_LENGTH_BYTES],
                              const uint8_t *tree_shares_unused)
{
    (void)tree_shares_unused;
    const size_t leaf_region = (size_t)T * SEED_LENGTH_BYTES;
    int published = 0;
    for (int i = 0; i < T; i++) {
        if (chall_2[i] == TO_PUBLISH) {
            reveal_seed_at(&path_out[(size_t)published * SEED_LENGTH_BYTES],
                           leaves_shares, leaf_region,
                           (size_t)i * SEED_LENGTH_BYTES);
            published++;
        }
    }
}

#else
/* ---------------- GGM binary tree ----------------------------------------- */
void masked_seed_leaves_from_root_shares(
    const uint8_t root_shares[NSHARES * SEED_LENGTH_BYTES],
    const uint8_t salt[SALT_LENGTH_BYTES],
    uint8_t leaves_shares[NSHARES * T * SEED_LENGTH_BYTES],
    uint8_t *tree_shares)
{
    const size_t leaf_region = (size_t)T * SEED_LENGTH_BYTES;
    const size_t tree_stride = (size_t)NUM_NODES_SEED_TREE * SEED_LENGTH_BYTES;

    /* Prefer caller buffer (kept for Path); else stack temp. */
    uint8_t *tree_sh = tree_shares;
    uint8_t *tree_tmp = NULL;
    if (!tree_sh) {
        tree_tmp = (uint8_t *)malloc((size_t)NSHARES * tree_stride);
        tree_sh = tree_tmp;
    }
    assert(tree_sh);
    memset(tree_sh, 0, (size_t)NSHARES * tree_stride);

    for (int k = 0; k < NSHARES; k++)
        memcpy(&tree_sh[(size_t)k * tree_stride],
               &root_shares[(size_t)k * SEED_LENGTH_BYTES],
               SEED_LENGTH_BYTES);

    const uint16_t off[LOG2(T) + 1] = TREE_OFFSETS;
    const uint16_t npl[LOG2(T) + 1] = TREE_NODES_PER_LEVEL;
    const uint16_t lpl[LOG2(T) + 1] = TREE_LEAVES_PER_LEVEL;

    int start_node = 0;
    for (int level = 0; level < LOG2(T); level++) {
        for (int node_in_level = 0;
             node_in_level < npl[level] - lpl[level];
             node_in_level++) {
            const uint16_t father = (uint16_t)(start_node + node_in_level);
            const uint16_t left_child = (uint16_t)(LEFT_CHILD(father) - off[level]);
            const uint16_t dsc = (uint16_t)(CSPRNG_DOMAIN_SEP_CONST + father);

            uint8_t father_sh[NSHARES * SEED_LENGTH_BYTES];
            for (int k = 0; k < NSHARES; k++)
                memcpy(&father_sh[(size_t)k * SEED_LENGTH_BYTES],
                       &tree_sh[(size_t)k * tree_stride + (size_t)father * SEED_LENGTH_BYTES],
                       SEED_LENGTH_BYTES);

            masked_shake_ctx ctx;
            node_prg_init(&ctx, father_sh, salt, dsc);

            uint8_t child_sh[NSHARES * 2 * SEED_LENGTH_BYTES];
            mshake_squeeze_shared(&ctx, child_sh, 2 * SEED_LENGTH_BYTES);
            boolean_refresh(child_sh, 2 * SEED_LENGTH_BYTES);

            for (int k = 0; k < NSHARES; k++)
                memcpy(&tree_sh[(size_t)k * tree_stride + (size_t)left_child * SEED_LENGTH_BYTES],
                       &child_sh[(size_t)k * (2 * SEED_LENGTH_BYTES)],
                       2 * SEED_LENGTH_BYTES);

            secure_zero(father_sh, sizeof(father_sh));
            secure_zero(child_sh, sizeof(child_sh));
        }
        start_node += npl[level];
    }

    const uint16_t cons_leaves[TREE_SUBROOTS] = TREE_CONSECUTIVE_LEAVES;
    const uint16_t leaves_start[TREE_SUBROOTS] = TREE_LEAVES_START_INDICES;
    unsigned int cnt = 0;
    for (int i = 0; i < TREE_SUBROOTS; i++) {
        for (int j = 0; j < cons_leaves[i]; j++) {
            const uint16_t node = (uint16_t)(leaves_start[i] + j);
            for (int k = 0; k < NSHARES; k++)
                memcpy(&leaves_shares[(size_t)k * leaf_region + (size_t)cnt * SEED_LENGTH_BYTES],
                       &tree_sh[(size_t)k * tree_stride + (size_t)node * SEED_LENGTH_BYTES],
                       SEED_LENGTH_BYTES);
            cnt++;
        }
    }

    if (tree_tmp) {
        secure_zero(tree_tmp, (size_t)NSHARES * tree_stride);
        free(tree_tmp);
    }
}

static void label_leaves(unsigned char flag_tree[NUM_NODES_SEED_TREE],
                         const unsigned char indices_to_publish[T])
{
    const uint16_t cons_leaves[TREE_SUBROOTS] = TREE_CONSECUTIVE_LEAVES;
    const uint16_t leaves_start_indices[TREE_SUBROOTS] = TREE_LEAVES_START_INDICES;
    unsigned int cnt = 0;
    for (size_t i = 0; i < TREE_SUBROOTS; i++) {
        for (size_t j = 0; j < cons_leaves[i]; j++) {
            flag_tree[leaves_start_indices[i] + j] = indices_to_publish[cnt];
            cnt++;
        }
    }
}

static void compute_seeds_to_publish(unsigned char flags_tree_to_publish[NUM_NODES_SEED_TREE],
                                     const unsigned char indices_to_publish[T])
{
    label_leaves(flags_tree_to_publish, indices_to_publish);
    const uint16_t off[LOG2(T) + 1] = TREE_OFFSETS;
    const uint16_t npl[LOG2(T) + 1] = TREE_NODES_PER_LEVEL;
    const uint16_t leaves_start_indices[TREE_SUBROOTS] = TREE_LEAVES_START_INDICES;

    unsigned int start_node = leaves_start_indices[0];
    for (int level = LOG2(T); level > 0; level--) {
        for (int i = npl[level] - 2; i >= 0; i -= 2) {
            uint16_t current_node = (uint16_t)(start_node + i);
            uint16_t parent_node = (uint16_t)(PARENT(current_node) + (off[level - 1] >> 1));
            flags_tree_to_publish[parent_node] =
                (flags_tree_to_publish[current_node] == TO_PUBLISH) &&
                (flags_tree_to_publish[SIBLING(current_node)] == TO_PUBLISH);
        }
        start_node -= npl[level - 1];
    }
}

void masked_publish_seed_path(uint8_t *path_out,
                              const uint8_t chall_2[T],
                              const uint8_t leaves_shares_unused[NSHARES * T * SEED_LENGTH_BYTES],
                              const uint8_t *tree_shares)
{
    (void)leaves_shares_unused;
    assert(tree_shares);
    const size_t tree_stride = (size_t)NUM_NODES_SEED_TREE * SEED_LENGTH_BYTES;

    unsigned char flags_tree_to_publish[NUM_NODES_SEED_TREE] = { NOT_TO_PUBLISH };
    compute_seeds_to_publish(flags_tree_to_publish, chall_2);

    const uint16_t off[LOG2(T) + 1] = TREE_OFFSETS;
    const uint16_t npl[LOG2(T) + 1] = TREE_NODES_PER_LEVEL;

    int start_node = 1;
    int num_seeds_published = 0;
    for (int level = 1; level <= LOG2(T); level++) {
        for (int node_in_level = 0; node_in_level < npl[level]; node_in_level++) {
            uint16_t current_node = (uint16_t)(start_node + node_in_level);
            uint16_t father_node = (uint16_t)(PARENT(current_node) + (off[level - 1] >> 1));
            if ((flags_tree_to_publish[current_node] == TO_PUBLISH) &&
                (flags_tree_to_publish[father_node] == NOT_TO_PUBLISH)) {
                reveal_seed_at(&path_out[(size_t)num_seeds_published * SEED_LENGTH_BYTES],
                               tree_shares, tree_stride,
                               (size_t)current_node * SEED_LENGTH_BYTES);
                num_seeds_published++;
            }
        }
        start_node += npl[level];
    }
}
#endif

void masked_seed_leaves(const uint8_t salt[SALT_LENGTH_BYTES],
                        uint8_t leaves_shares[NSHARES * T * SEED_LENGTH_BYTES],
                        uint8_t *tree_shares)
{
    uint8_t root_shares[NSHARES * SEED_LENGTH_BYTES];
    masked_sample_shared_bytes(root_shares, SEED_LENGTH_BYTES); /* Alg 9 / G0.1 */
    masked_seed_leaves_from_root_shares(root_shares, salt, leaves_shares, tree_shares);
    secure_zero(root_shares, sizeof(root_shares));
}
