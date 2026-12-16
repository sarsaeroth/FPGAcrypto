/* Included by the generated copy of the reference fips202.c in place of its
 * KeccakF1600_StatePermute definition (see sw/pqc/Makefile): the permutation goes to the
 * Keccak unit, with the 25 lanes moved through registers in both directions. */
#include "ise.h"

#ifdef SCA_KECCAK_HOOK
/* Fault-attack builds only (sw/sca/mldsa_fault.c): sees every permutation's input */
void sca_keccak_hook(const uint64_t state[25]);
#endif

static inline void KeccakF1600_StatePermute(uint64_t state[25]) {
#ifdef SCA_KECCAK_HOOK
    sca_keccak_hook(state);
#endif
    for (unsigned i = 0; i < 25; i++) ise_kc_wr(i, state[i]);
    ise_kc_perm();
    for (unsigned i = 0; i < 25; i++) state[i] = ise_kc_rd(i);
}

#ifdef PQC_ISE_EMU
uint64_t ise_emu_lanes[25];
static void KeccakF1600_StatePermute_sw(uint64_t state[25]);
void ise_emu_permute(uint64_t lanes[25]) { KeccakF1600_StatePermute_sw(lanes); }
#endif
