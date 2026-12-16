/* Per-operation cost of each accelerator unit, as custom instructions or behind the
 * memory-mapped interface (beads fpga-3qk.8): the same source through sw/pqc/ise.h, built
 * with or without -DPQC_ISE_MMIO. Each operation includes moving its operands in and its
 * result out, as software must:
 *   keccak     25 lanes in, Keccak-f[1600], 25 lanes out
 *   ntt        a polynomial in (128 coefficient pairs), forward NTT, out again
 *   pw         one polynomial of pointwise products (ML-KEM: 64 words, ML-DSA: 128)
 *   pw_masked  the same on two arithmetic shares of the secret operand, plus the share sum
 *   aes        key and plaintext in (4 halves), one block, ciphertext out (2 halves)
 * Prints "UNIT <name> <cycles>": rdcycle, mean of the last 16 of 20 runs.
 * Usage: unit_bench mlkem|mldsa */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "ise.h"

static uint64_t cycles(void) {
    uint64_t c;
    __asm__ volatile("rdcycle %0" : "=r"(c));
    return c;
}

static uint64_t g_lanes[25], g_poly[128], g_a[128], g_b[128], g_b2[128], g_r[128], g_r2[128];

static void op_keccak(int dsa) {
    (void)dsa;
    for (unsigned i = 0; i < 25; i++) ise_kc_wr(i, g_lanes[i]);
    ise_kc_perm();
    for (unsigned i = 0; i < 25; i++) g_lanes[i] = ise_kc_rd(i);
}

static void op_ntt(int dsa) {
    for (unsigned p = 0; p < 128; p++) {
        if (dsa) ISE_NP_WR(1, p, g_poly[p]); else ISE_NP_WR(0, p, g_poly[p]);
    }
    if (dsa) ISE_NP_NTT(1, 0); else ISE_NP_NTT(0, 0);
    for (unsigned p = 0; p < 128; p++) {
        const uint64_t v = ise_np_rd(p);
        g_poly[p] = v;  /* canonical: the unit reduces */
    }
}

static void pw_poly(uint64_t *r, const uint64_t *a, const uint64_t *b, int dsa) {
    if (dsa) ISE_PW_POLY(r, a, b, 32, "64", "64", "64", "64");
    else ISE_PW_POLY(r, a, b, 16, "4*ise_g+0", "4*ise_g+1", "4*ise_g+2", "4*ise_g+3");
}

static void op_pw(int dsa) { pw_poly(g_r, g_a, g_b, dsa); }

static void op_pw_masked(int dsa) {
    pw_poly(g_r, g_a, g_b, dsa);
    pw_poly(g_r2, g_a, g_b2, dsa);
    /* the two products' sum, in the fields' width */
    const unsigned n = dsa ? 128 : 64;
    for (unsigned k = 0; k < n; k++) g_r[k] += g_r2[k];
}

static void op_aes(int dsa) {
    (void)dsa;
    for (unsigned i = 0; i < 4; i++) ise_aes_wr(i, g_lanes[i]);
    ise_aes_enc();
    g_lanes[0] = ise_aes_rd(0);
    g_lanes[1] = ise_aes_rd(1);
}

static void bench(const char *name, void (*op)(int), int dsa) {
    uint64_t total = 0;
    for (int r = 0; r < 20; r++) {
        const uint64_t t0 = cycles();
        op(dsa);
        const uint64_t t1 = cycles();
        if (r >= 4) total += t1 - t0;
    }
    printf("UNIT %s %llu\n", name, (unsigned long long)(total / 16));
}

int main(int argc, char **argv) {
    const int dsa = argc > 1 && !strcmp(argv[1], "mldsa");
    const uint64_t q = dsa ? 8380417 : 3329;
    uint64_t x = 0x5810;
    for (unsigned i = 0; i < 128; i++) {
        x = x * 6364136223846793005ULL + 1;
        g_poly[i] = (x >> 33) % q | ((x >> 13) % q) << 32;
        /* pointwise operands: non-negative fields below q (ML-KEM: four 16-bit fields per word,
         * ML-DSA: two 32-bit ones) */
        const uint64_t m = dsa ? 0x003fffff003fffffULL : 0x03ff03ff03ff03ffULL;
        g_a[i] = (x >> 7) & m;
        g_b[i] = (x >> 9) & m;
        g_b2[i] = (x >> 11) & m;
        if (i < 25) g_lanes[i] = x;
    }
    bench("keccak", op_keccak, dsa);
    bench("ntt", op_ntt, dsa);
    bench("pw", op_pw, dsa);
    bench("pw_masked", op_pw_masked, dsa);
    bench("aes", op_aes, dsa);
    return 0;
}
