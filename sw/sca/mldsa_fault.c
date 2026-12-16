// Fault attack on deterministic ML-DSA-44 signing (beads fpga-3qk.7), on gem5 with the Keccak
// unit (kc.wr / kc.perm / kc.rd) computing every SHAKE permutation.
//
// Deterministic signing derives the mask y from (key, mu) only, so signing one message twice
// repeats y. If a fault changes the challenge c_tilde = H(mu || w1) in one run, the signer
// releases z' = y + c' s1 next to the correct z = y + c s1, and z - z' = (c - c') s1 gives s1
// away (scripts/mldsa_fault.py; Bruinderink and Pessl, "Differential fault attacks on
// deterministic lattice signatures", 2018). The fault is the attacker's (fault.arm, target 2,
// pqc_ise.hh): one 64-bit XOR into a lane of the permutation that absorbs the first block of
// the challenge hash. The trigger is sca_keccak_hook (ise_keccak.h, -DSCA_KECCAK_HOOK), which
// recognises that permutation: its input starts with mu (the sponge state is zero before).
// The clean run counts challenge hashes (one per signing iteration, since iterations can be
// rejected); the faulty run faults the last one, the iteration whose result is released. If
// the faulty iteration is rejected instead, signing goes on with a fresh y and the attempt is
// reported as REJECTED.
//
// Countermeasures (compile-time, plus the unit):
//   (none)             deterministic signing, signature released as computed
//   -DMLDSA_VERIFY     verify before release: an invalid signature is withheld
//   -DMLDSA_HEDGED     hedged signing: fresh rnd per signature, so y differs between the runs.
//                      The reference is built hedged (config.h); the other builds get the
//                      FIPS 204 deterministic variant, rnd = 0, from this file's randombytes.
//   keccak_dup unit    configs/riscv_se.py --ise-keccak keccak_dup: the unit computes twice and
//                      flags a mismatch; the program always checks the flag (ise_kc_err) and
//                      withholds the signature if it is set. FAULT_LANES 3 faults both lanes
//                      the same way (the positive control: the duplication's blind spot).
//
// Output per attempt t: "SIG t clean|faulty <hex signature>" or "SIG t faulty WITHHELD
// <reason>", "CYC t sign <cycles> release <cycles>" (signing alone, and signing plus the
// release checks), and at the end "SECRET" with s1 (for scoring; the attacker never reads it).
//
// Usage: mldsa_fault [attempts=4]
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fips202.h"
#include "packing.h"
#include "params.h"
#include "polyvec.h"
#include "sign.h"
#include "../pqc/ise.h"

#ifndef FAULT_LANES
#define FAULT_LANES 1
#endif
#define FAULT_ARM(a, v) __asm__ volatile(".insn r CUSTOM_0, 7, 0, x0, %0, %1" ::"r"((uint64_t)(a)), "r"((uint64_t)(v)))

static uint64_t cycles(void) {
    uint64_t c;
    __asm__ volatile("rdcycle %0" : "=r"(c));
    return c;
}

static uint64_t g_ctr = 0x5810d11dULL;
static int g_signing;  // signing draws only rnd
void randombytes(uint8_t *out, size_t outlen) {
#ifndef MLDSA_HEDGED
    if (g_signing) {  // deterministic ML-DSA: rnd = 0
        memset(out, 0, outlen);
        return;
    }
#endif
    for (size_t i = 0; i < outlen; i++) {
        g_ctr = g_ctr * 6364136223846793005ULL + 1442695040888963407ULL;
        out[i] = (uint8_t)(g_ctr >> 56);
    }
}

// Trigger state
static uint64_t g_mu[CRHBYTES / 8];
static int g_armed;        // count challenge hashes while signing
static int g_challenges;   // challenge hashes seen in this signing
static int g_fault_at;     // 1-based challenge hash to fault (0: none)
static uint64_t g_value;
static unsigned g_lane;

void sca_keccak_hook(const uint64_t state[25]) {
    if (!g_armed || memcmp(state, g_mu, CRHBYTES)) return;
    g_challenges++;
    if (g_challenges == g_fault_at)
        FAULT_ARM(2 | FAULT_LANES << 4 | 0 << 8 | g_lane << 16, g_value);  // this permutation
}

static void print_hex(const uint8_t *b, size_t n) {
    for (size_t i = 0; i < n; i++) printf("%02x", b[i]);
}

// Sign, then apply the release checks. Returns 0 if the signature is released, otherwise
// the reason it was withheld.
static const char *sign_and_release(uint8_t *sig, const uint8_t *m, size_t mlen, const uint8_t *sk,
                                    const uint8_t *pk, uint64_t *t_sign, uint64_t *t_all) {
    size_t siglen;
    (void)pk;
    ise_kc_err();  // clear the duplicated unit's flag
    g_challenges = 0;
    g_armed = g_signing = 1;
    const uint64_t t0 = cycles();
    crypto_sign_signature(sig, &siglen, m, mlen, NULL, 0, sk);
    const uint64_t t1 = cycles();
    g_armed = g_signing = 0;
    const char *why = 0;
    if (ise_kc_err()) why = "keccak_dup error";
#ifdef MLDSA_VERIFY
    if (!why && crypto_sign_verify(sig, siglen, m, mlen, NULL, 0, pk)) why = "verification failed";
#endif
    const uint64_t t2 = cycles();
    *t_sign = t1 - t0;
    *t_all = t2 - t0;
    return why;
}

int main(int argc, char **argv) {
    const int attempts = argc > 1 ? atoi(argv[1]) : 4;
    static uint8_t pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES], sig[CRYPTO_BYTES];
    uint8_t tr[TRBYTES], m[32], pre[2] = {0, 0};
    crypto_sign_keypair(pk, sk);
    shake256(tr, TRBYTES, pk, CRYPTO_PUBLICKEYBYTES);

    for (int t = 0; t < attempts; t++) {
        for (unsigned i = 0; i < sizeof m; i++) m[i] = (uint8_t)(t * 37 + i);
        // mu = H(tr || 0 || 0 || m), as signing computes it (pure ML-DSA, empty context)
        keccak_state st;
        shake256_init(&st);
        shake256_absorb(&st, tr, TRBYTES);
        shake256_absorb(&st, pre, 2);
        shake256_absorb(&st, m, sizeof m);
        shake256_finalize(&st);
        shake256_squeeze((uint8_t *)g_mu, CRHBYTES, &st);

        uint64_t ts, ta;
        g_fault_at = 0;
        const char *why = sign_and_release(sig, m, sizeof m, sk, pk, &ts, &ta);
        const int iterations = g_challenges;
        printf("CYC %d sign %llu release %llu iterations %d\n", t, (unsigned long long)ts,
               (unsigned long long)ta, iterations);
        printf("SIG %d clean ", t);
        if (why) printf("WITHHELD %s", why); else print_hex(sig, CRYPTO_BYTES);
        printf("\n");

        g_fault_at = iterations;
        g_value = ((uint64_t)rand() << 33) ^ ((uint64_t)rand() << 11) ^ (uint64_t)rand() ^ 1;
        g_lane = (unsigned)(rand() % 17);  // a lane of the first rate block
        why = sign_and_release(sig, m, sizeof m, sk, pk, &ts, &ta);
        printf("SIG %d faulty ", t);
        if (why) printf("WITHHELD %s", why);
        else if (g_challenges != iterations) printf("REJECTED %d iterations", g_challenges);
        else print_hex(sig, CRYPTO_BYTES);
        printf("\n");
    }

    uint8_t rho[SEEDBYTES], key[SEEDBYTES], tr2[TRBYTES];
    polyvecl s1;
    polyveck s2, t0;
    unpack_sk(rho, tr2, key, &t0, &s1, &s2, sk);
    printf("SECRET");
    for (int i = 0; i < L; i++)
        for (int j = 0; j < N; j++) printf(" %d", (int)s1.vec[i].coeffs[j]);
    printf("\n");
    return 0;
}
