/* Masked CROSS KeyGen — SampleSharedSeed + G0 + G3/G5 syndrome. */
#include "cross_keygen_masked.h"
#include "g0_key_expansion.h"
#include "g3_restr_lift.h"
#include "g5_syndrome.h"
#include "masked_gadgets_common.h"
#include "masked_types.h"
#include "pack_unpack.h"
#include "csprng_hash.h"
#include <string.h>

void CROSS_keygen_masked(masked_sk_t *SK, pk_t *PK)
{
    memset(SK, 0, sizeof(*SK));
    memset(PK, 0, sizeof(*PK));

    /* Alg 2: d independent shares; Seedsk never materialized. */
    masked_sample_shared_seed(SK->seed_sk_shares);

    FP_ELEM V_tr[K][N - K];
    masked_fz_vec_n e_bar_sh;
    uint8_t seed_pk[KEYPAIR_SEED_LENGTH_BYTES];
#if defined(RSDP)
    masked_expand_private_seed(&e_bar_sh, V_tr, seed_pk, SK->seed_sk_shares);
#elif defined(RSDPG)
    masked_fz_vec_m e_G_bar_sh;
    FZ_ELEM W_mat[M][N - M];
    masked_expand_private_seed(&e_bar_sh, &e_G_bar_sh, V_tr, W_mat,
                               seed_pk, SK->seed_sk_shares);
    secure_zero(&e_G_bar_sh, sizeof(e_G_bar_sh));
#endif
    memcpy(PK->seed_pk, seed_pk, KEYPAIR_SEED_LENGTH_BYTES);

    /* Public syndrome: lift [[ē]] then s = e·Hᵀ share-wise; Reveal. */
    masked_fp_vec_n e_fp_sh;
    masked_restr_vec_to_fp(&e_bar_sh, &e_fp_sh);
    masked_fp_vec_nk s_sh;
    masked_fp_vec_by_fp_matrix(&e_fp_sh, V_tr, &s_sh);

    FP_ELEM s[N - K];
    for (int j = 0; j < N - K; j++) {
        uint32_t acc = 0;
        for (int k = 0; k < NSHARES; k++)
            acc += (uint32_t)s_sh.shares[k][j];
        s[j] = (FP_ELEM)(acc % (uint32_t)P);
    }
    pack_fp_syn(PK->s, s);

    secure_zero(&e_bar_sh, sizeof(e_bar_sh));
    secure_zero(&e_fp_sh, sizeof(e_fp_sh));
    secure_zero(&s_sh, sizeof(s_sh));
    secure_zero(s, sizeof(s));
    secure_zero(seed_pk, sizeof(seed_pk));
}

int crypto_sign_keypair_masked(unsigned char *pk, unsigned char *sk)
{
    CROSS_keygen_masked((masked_sk_t *)sk, (pk_t *)pk);
    return 0;
}
