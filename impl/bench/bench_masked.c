/* ============================================================================
 * bench_masked.c  —  masked-vs-unmasked Sign overhead (rho) micro-benchmark
 *
 * Modeled 1:1 on the CROSS v2.0 reference benchmark
 *   Original/CROSS-v2.0/Additional_Implementations/Benchmarking/lib/CROSS_benchmark.c
 * and REUSES that project's include/timing_and_stat.h verbatim
 *   ( x86_64_rtdsc()  ->  rdtscp   +   Welford streaming mean/stddev ).
 *
 * !!!  HOST x86-64 rdtsc CYCLES  —  proxy for the v2.0 benchmarking STYLE.  !!!
 * !!!  These are NOT the STM32L4R5 (Cortex-M4F) board numbers. The paper's  !!!
 * !!!  Table 2/3 cycle/stack figures MUST come from the physical board.     !!!
 *
 * One binary per configuration, selected at compile time:
 *   - unmasked : (no -DUSE_MASKED)  times the reference CROSS_sign().
 *   - masked   : -DUSE_MASKED -DNSHARES=d  times CROSS_sign_masked() (G0..G8)
 *                with masked_sk_t from CROSS_keygen_masked().
 *
 * NUM_TESTS: compile-time default, overridable by argv[1].
 * ==========================================================================*/
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define HIGH_PERFORMANCE_X86_64
#include "timing_and_stat.h"
#include "CROSS.h"
#include "csprng_hash.h"

#ifdef USE_MASKED
#include "cross_sign_masked.h"
#include "cross_keygen_masked.h"
#endif

#ifndef NUM_TESTS
#define NUM_TESTS 3000
#endif
#ifndef NSHARES
#define NSHARES 1
#endif

static const char *variant_tag(void) {
#if defined(RSDP)
    return "rsdp_small";
#elif defined(RSDPG)
    return "rsdpg_fast";
#else
    return "unknown";
#endif
}

int main(int argc, char *argv[]) {
    int num_tests = NUM_TESTS;
    if (argc > 1) { int v = atoi(argv[1]); if (v > 0) num_tests = v; }

    csprng_initialize(&platform_csprng_state,
                      (const unsigned char *)"0123456789012345", 16, 0);

    pk_t pk;
#ifdef USE_MASKED
    masked_sk_t sk;
#else
    sk_t sk;
#endif
    CROSS_sig_t signature;
    char message[32] = "Signme!!Signme!!Signme!!Signme!";

    welford_t timer_KG, timer_Sig, timer_Ver;
    welford_init(&timer_KG);
    welford_init(&timer_Sig);
    welford_init(&timer_Ver);

    uint64_t cycles;
    double sign_wall_ms_sum = 0.0;

    for (int i = 0; i < num_tests; i++) {
        cycles = x86_64_rtdsc();
#ifdef USE_MASKED
        CROSS_keygen_masked(&sk, &pk);
#else
        CROSS_keygen(&sk, &pk);
#endif
        welford_update(&timer_KG, (x86_64_rtdsc() - cycles) / 1000.0);
    }

    for (int i = 0; i < num_tests; i++) {
        struct timespec t0, t1;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        cycles = x86_64_rtdsc();
#ifdef USE_MASKED
        CROSS_sign_masked(&sk, message, 8, &signature);
#else
        CROSS_sign(&sk, message, 8, &signature);
#endif
        welford_update(&timer_Sig, (x86_64_rtdsc() - cycles) / 1000.0);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        sign_wall_ms_sum += (t1.tv_sec - t0.tv_sec) * 1e3
                          + (t1.tv_nsec - t0.tv_nsec) / 1e6;
    }
    const double sign_wall_ms = sign_wall_ms_sum / (double)num_tests;

    int is_signature_still_ok = 1;
    for (int i = 0; i < num_tests; i++) {
        cycles = x86_64_rtdsc();
        int is_signature_ok = CROSS_verify(&pk, message, 8, &signature);
        welford_update(&timer_Ver, (x86_64_rtdsc() - cycles) / 1000.0);
        is_signature_still_ok = is_signature_ok && is_signature_still_ok;
    }

    if (!is_signature_still_ok)
        fprintf(stderr, "Keygen-Sign-Verify: NOT functional\n");

#ifdef USE_MASKED
    const unsigned long sk_bytes = (unsigned long)sizeof(masked_sk_t);
#else
    const unsigned long sk_bytes = (unsigned long)sizeof(sk_t);
#endif

    printf("RESULT variant=%s masked=%d nshares=%d num_tests=%d "
           "keygen_kcyc=%.2Lf keygen_sd=%.2Lf "
           "sign_kcyc=%.2Lf sign_sd=%.2Lf sign_wall_ms=%.3f "
           "verify_kcyc=%.2Lf verify_sd=%.2Lf "
           "sk=%lu pk=%lu sig=%lu functional=%d\n",
           variant_tag(),
#ifdef USE_MASKED
           1, NSHARES,
#else
           0, 1,
#endif
           num_tests,
           welford_mean(timer_KG),  welford_stddev(timer_KG),
           welford_mean(timer_Sig), welford_stddev(timer_Sig),
           sign_wall_ms,
           welford_mean(timer_Ver), welford_stddev(timer_Ver),
           sk_bytes, (unsigned long)sizeof(pk_t),
           (unsigned long)sizeof(CROSS_sig_t),
           is_signature_still_ok);

    return is_signature_still_ok ? 0 : 1;
}
