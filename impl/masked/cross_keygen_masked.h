/* Masked KeyGen + extended secret-key type (option a: store d Seedsk shares).
 *
 * SampleSharedSeed (Alg 2) generates shares directly; Seedsk is never combined.
 * MaskedExpandPrivateSeed (G0) derives [[ē]] / [[ē_G]] and public seed_pk / H / M̄.
 * Public syndrome is obtained via G3 lift + G5 matrix, then Reveal (protocol-public).
 */
#pragma once
#include "CROSS.h"
#include "masking.h"
#include "parameters.h"
#include <stdint.h>

/* Parallel masked secret key: d Boolean shares of Seedsk (share-major). */
typedef struct {
    uint8_t seed_sk_shares[NSHARES * KEYPAIR_SEED_LENGTH_BYTES];
} masked_sk_t;

void CROSS_keygen_masked(masked_sk_t *SK, pk_t *PK);

/* NIST-style wrapper: writes pk and masked sk (CRYPTO_MASKED_SECRETKEYBYTES). */
int crypto_sign_keypair_masked(unsigned char *pk, unsigned char *sk);
