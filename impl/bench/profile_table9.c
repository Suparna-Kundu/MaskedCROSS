/* Dilithium Table-9 style Sign breakdown: exclusive G0–G8 phases + nested
 * B2A / SecA2B conversion costs. Averages over NUM_ITERS Sign calls.
 *
 * Build via: bash impl/bench/build_profile_table9.sh
 * Optional:  NUM_ITERS=20 VARIANT=rsdpg_fast NSHARES=2 bash ...
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#define HIGH_PERFORMANCE_X86_64
#include "timing_and_stat.h"
#include "profile_accum.h"

#include "parameters.h"
#include "csprng_hash.h"
#include "CROSS.h"
#include "cross_keygen_masked.h"
#include "cross_sign_masked.h"

#ifndef NUM_ITERS
#define NUM_ITERS 10
#endif

int main(void)
{
#if defined(RSDP)
    const char *variant = "rsdp_small";
#elif defined(RSDPG)
    const char *variant = "rsdpg_fast";
#else
    const char *variant = "unknown";
#endif

    (void)variant;

    csprng_initialize(&platform_csprng_state,
                      (const unsigned char *)"0123456789012345", 16, 0);

    masked_sk_t sk;
    pk_t pk;
    CROSS_sig_t sig;
    CROSS_keygen_masked(&sk, &pk);

    /* Warm-up (not counted). */
    CROSS_sign_masked(&sk, "warmup!!", 8, &sig);

    double sum_phase[PROF_N];
    double sum_calls[PROF_N];
    double sum_wall = 0.0;
    memset(sum_phase, 0, sizeof(sum_phase));
    memset(sum_calls, 0, sizeof(sum_calls));

    int verify_ok = 1;
    for (int it = 0; it < NUM_ITERS; it++) {
        profile_reset();
        profile_mask_rand_reset();
        uint64_t t0 = x86_64_rtdsc();
        CROSS_sign_masked(&sk, "Signme!!", 8, &sig);
        uint64_t t1 = x86_64_rtdsc();
        sum_wall += (double)(t1 - t0);
        for (int id = 0; id < PROF_N; id++) {
            sum_phase[id] += (double)profile_cycles(id);
            sum_calls[id] += (double)profile_calls(id);
        }
        if (CROSS_verify(&pk, "Signme!!", 8, &sig) != 1)
            verify_ok = 0;
    }

    const double inv = 1.0 / (double)NUM_ITERS;
    const double mean_wall = sum_wall * inv;
    const double mean_wall_kc = mean_wall / 1000.0;

    double accounted_kc = 0.0;
    printf("RESULT d=%d verify=%d sign_wall=%.1f",
           NSHARES, verify_ok, mean_wall_kc);
    for (int id = 0; id < PROF_PHASE_N; id++) {
        double mean_k = sum_phase[id] * inv / 1000.0;
        accounted_kc += mean_k;
        printf(" %s=%.1f", profile_name(id), mean_k);
    }
    printf(" accounted_sum=%.1f", accounted_kc);
    for (int id = PROF_PHASE_N; id < PROF_N; id++)
        printf(" %s=%.1f", profile_name(id), sum_phase[id] * inv / 1000.0);
    printf("\n");

    if (!verify_ok)
        fprintf(stderr, "verify failed\n");
    return verify_ok ? 0 : 1;
}
