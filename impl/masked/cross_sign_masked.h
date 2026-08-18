/* Masked CROSS Sign (v2 Alg 21). Consumes masked_sk_t — no plaintext Seedsk. */
#pragma once
#include "cross_keygen_masked.h"
#include "CROSS.h"
#include <stdint.h>

void CROSS_sign_masked(const masked_sk_t *SK,
                       const char *m,
                       uint64_t mlen,
                       CROSS_sig_t *sig);

/* TEST-ONLY helper: inject an already-shared G1.0 root so harnesses can keep
 * a matching plaintext root outside the signer for byte-identity comparison.
 * Production code should call CROSS_sign_masked(), not this entrypoint. */
void CROSS_sign_masked_with_root_shares(
                       const masked_sk_t *SK,
                       const char *m,
                       uint64_t mlen,
                       CROSS_sig_t *sig,
                       const uint8_t root_shares[NSHARES * SEED_LENGTH_BYTES]);

int crypto_sign_masked(unsigned char *sm,
                       unsigned long long *smlen,
                       const unsigned char *m,
                       unsigned long long mlen,
                       const unsigned char *sk);
