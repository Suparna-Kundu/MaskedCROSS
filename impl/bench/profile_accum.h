/* Lightweight cycle accumulators for PROFILE_MASKED builds.
 *
 * Exclusive Sign phases: PROF_G0 .. PROF_G8_REVEAL (sum ≈ Sign wall).
 * Nested conversions: PROF_B2A_* / PROF_SECA2B_* (already counted inside
 * G0/G1/G6 — report separately; do not add to phase sum).
 */
#pragma once
#include <stdint.h>
#include <stdio.h>

enum {
    /* Exclusive Sign phases (Dilithium Table-9 style). */
    PROF_G0 = 0,
    PROF_G1_0,
    PROF_G1,
    PROF_G2,
    PROF_G3,
    PROF_G4,
    PROF_G5,
    PROF_G6,
    PROF_G7,
    PROF_G8_PUB,   /* public merkle/chall/hash outside gadgets */
    PROF_G8_REVEAL,
    PROF_PHASE_N,

    /* Nested conversion / sub-gadget timers (subset of phases above). */
    PROF_B2A_FZ = PROF_PHASE_N,
    PROF_B2A_FP,
    PROF_SECA2B_FZ,
    PROF_SECA2B_FP,
    PROF_N
};

void profile_reset(void);
void profile_add(int id, uint64_t cycles);
void profile_report(FILE *f, uint64_t total_sign_cycles);

uint64_t profile_cycles(int id);
uint64_t profile_calls(int id);
const char *profile_name(int id);
int profile_phase_n(void);   /* exclusive phase count */
int profile_n(void);         /* all ids including nested */

uint64_t profile_mask_rand_calls(void);
void profile_mask_rand_reset(void);
