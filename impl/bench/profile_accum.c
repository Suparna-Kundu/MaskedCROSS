#include "profile_accum.h"
#include <string.h>

static uint64_t g_cycles[PROF_N];
static uint64_t g_calls[PROF_N];
static const char *g_names[PROF_N] = {
    "G0_expand",
    "G1_0_seedtree",
    "G1_ephemeral",
    "G2_subtract",
    "G3_lift",
    "G4_secmult",
    "G5_syndrome",
    "G6_commit",
    "G7_response",
    "public_FS_merkle",
    "G8_reveal",
    /* nested */
    "B2A_Fz",
    "B2A_Fp",
    "SecA2B_Fz",
    "SecA2B_Fp",
};

/* defined in mask_random.c when PROFILE_MASKED */
extern uint64_t g_profile_mask_rand_calls;

void profile_reset(void)
{
    memset(g_cycles, 0, sizeof(g_cycles));
    memset(g_calls, 0, sizeof(g_calls));
}

void profile_add(int id, uint64_t cycles)
{
    if (id < 0 || id >= PROF_N) return;
    g_cycles[id] += cycles;
    g_calls[id] += 1;
}

uint64_t profile_cycles(int id)
{
    if (id < 0 || id >= PROF_N) return 0;
    return g_cycles[id];
}

uint64_t profile_calls(int id)
{
    if (id < 0 || id >= PROF_N) return 0;
    return g_calls[id];
}

const char *profile_name(int id)
{
    if (id < 0 || id >= PROF_N) return "?";
    return g_names[id];
}

int profile_phase_n(void) { return PROF_PHASE_N; }
int profile_n(void) { return PROF_N; }

uint64_t profile_mask_rand_calls(void)
{
    return g_profile_mask_rand_calls;
}

void profile_mask_rand_reset(void)
{
    g_profile_mask_rand_calls = 0;
}

void profile_report(FILE *f, uint64_t total_sign_cycles)
{
    uint64_t accounted = 0;
    fprintf(f, "\n=== Sign phase breakdown (rdtsc cycles, exclusive) ===\n");
    fprintf(f, "%-22s %12s %10s %8s %12s\n",
            "phase", "total_cyc", "calls", "%sign", "cyc/call");
    for (int i = 0; i < PROF_PHASE_N; i++) {
        accounted += g_cycles[i];
        double pct = total_sign_cycles
            ? (100.0 * (double)g_cycles[i] / (double)total_sign_cycles) : 0.0;
        double cpc = g_calls[i] ? (double)g_cycles[i] / (double)g_calls[i] : 0.0;
        fprintf(f, "%-22s %12llu %10llu %7.1f%% %12.0f\n",
                g_names[i],
                (unsigned long long)g_cycles[i],
                (unsigned long long)g_calls[i],
                pct, cpc);
    }
    fprintf(f, "%-22s %12llu\n", "accounted_sum", (unsigned long long)accounted);
    fprintf(f, "%-22s %12llu\n", "sign_wall_total", (unsigned long long)total_sign_cycles);

    fprintf(f, "\n=== Nested conversions (inside G0/G1/G6; NOT additive) ===\n");
    fprintf(f, "%-22s %12s %10s %8s %12s\n",
            "conversion", "total_cyc", "calls", "%sign", "cyc/call");
    for (int i = PROF_PHASE_N; i < PROF_N; i++) {
        double pct = total_sign_cycles
            ? (100.0 * (double)g_cycles[i] / (double)total_sign_cycles) : 0.0;
        double cpc = g_calls[i] ? (double)g_cycles[i] / (double)g_calls[i] : 0.0;
        fprintf(f, "%-22s %12llu %10llu %7.1f%% %12.0f\n",
                g_names[i],
                (unsigned long long)g_cycles[i],
                (unsigned long long)g_calls[i],
                pct, cpc);
    }
    fprintf(f, "%-22s %12llu\n", "mask_rand64_calls",
            (unsigned long long)g_profile_mask_rand_calls);
}
