/* Deterministic ground-truth harness for CROSS v2.0 (unmasked baseline).
 * Seeds the library's global platform_csprng_state per test vector, then
 * keygen -> sign -> verify, and dumps pk/sk/signature as hex.
 * The masked signer will reuse this exact harness; signatures must match
 * these fixtures byte-for-byte under the same seed. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "api.h"
#include "csprng_hash.h"   /* platform_csprng_state, csprng_initialize, CSPRNG_DOMAIN_SEP_CONST */

static void seed_state(unsigned idx) {
    unsigned char e[48];
    for (int i = 0; i < 48; i++) e[i] = (unsigned char)(i + idx); /* distinct deterministic stream per vector */
    csprng_initialize(&platform_csprng_state, e, 48, CSPRNG_DOMAIN_SEP_CONST);
}
static void puthex(const unsigned char *b, size_t n) { for (size_t i = 0; i < n; i++) printf("%02x", b[i]); }

int main(int argc, char **argv) {
    int num_vecs = (argc > 1) ? atoi(argv[1]) : 8;   /* NB: 'N' is a CROSS param macro */
    unsigned char pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES];
    for (int t = 0; t < num_vecs; t++) {
        seed_state((unsigned)t);
        if (crypto_sign_keypair(pk, sk) != 0) { fprintf(stderr, "keypair fail %d\n", t); return 2; }
        char msg[64];
        int mlen = snprintf(msg, sizeof msg, "cross-mask test vector %d", t);
        unsigned char *sm = malloc((size_t)mlen + CRYPTO_BYTES);
        unsigned char *m2 = malloc((size_t)mlen + CRYPTO_BYTES);
        unsigned long long smlen = 0, mlen2 = 0;
        if (crypto_sign(sm, &smlen, (const unsigned char *)msg, mlen, sk) != 0) { fprintf(stderr, "sign fail %d\n", t); return 3; }
        int rc = crypto_sign_open(m2, &mlen2, sm, smlen, pk);
        if (rc != 0 || mlen2 != (unsigned long long)mlen || memcmp(msg, m2, mlen) != 0) {
            fprintf(stderr, "verify fail %d rc=%d\n", t, rc); return 4;
        }
        printf("VEC %d msglen %d\npk ", t, mlen); puthex(pk, CRYPTO_PUBLICKEYBYTES);
        printf("\nsk "); puthex(sk, CRYPTO_SECRETKEYBYTES);
        printf("\nsmlen %llu\nsig ", smlen); puthex(sm, (size_t)smlen);
        printf("\n\n");
        free(sm); free(m2);
    }
    fprintf(stderr, "OK: %d vectors, all round-trip verified\n", num_vecs);
    return 0;
}
