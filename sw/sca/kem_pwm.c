/* ML-KEM decapsulation's s_hat * u_hat on gem5, for power analysis of the software (beads
 * fpga-3qk.5). One marked window per trace multiplies the fixed secret polynomial s_hat (NTT
 * domain) by a fresh u_hat (the ciphertext's, known to the attacker), as indcpa_dec() does:
 *
 *   default        the pq-crystals reference: basemul() from third_party/kyber/ref/ntt.c,
 *                  called as poly_basemul_montgomery() does
 *   -DKEM_PW_ISE   pw.mul (sw/pqc/ise.h ISE_PW_POLY, as sw/pqc/ise_pwm_kem.c)
 *   -DKEM_PW_MASK  pw.mul on two arithmetic shares of s_hat (s_hat = s1 + s2 mod q, s1 fresh
 *                  and uniform per trace, drawn outside the window), one pass per share; the
 *                  products stay shared (decapsulation would carry both through the inverse
 *                  NTT). Checked against the unmasked product outside the window.
 *   -DKEM_PW_MASK -DKEM_PW_MASK_FIXED  the same with s1 fixed (positive control)
 *
 * Coefficients are the reference's signed, Barrett-reduced representatives (poly_reduce after
 * the NTT). stdout: "PASSES p", "SECRET <hex>" (256 int16, little-endian) and per window
 * "U <hex>". Usage: kem_pw [traces] [seed]
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define SCA_MARKERS_IMPL
#include "../sca/sca_markers.h"
#ifdef KEM_PW_ISE_ANY
#include "../pqc/ise.h"
#else
#include "params.h"
#include "ntt.h"
#endif

#define Q 3329

#if defined(KEM_PW_MASK)
#define PASSES 2
#else
#define PASSES 1
#endif

static uint64_t g_rng;
static uint64_t rng64(void) {  // splitmix64
    uint64_t z = (g_rng += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}
static int16_t centered(uint32_t c) { return (int16_t)(c > Q / 2 ? (int)c - Q : (int)c); }
static int16_t rnd_coef(void) { return centered((uint32_t)(rng64() % Q)); }

static void print_poly(const char *tag, const int16_t *p) {
    printf("%s ", tag);
    for (int i = 0; i < 256; i++) printf("%02x%02x", (uint16_t)p[i] & 0xff, (uint16_t)p[i] >> 8);
    printf("\n");
}

static int16_t s_hat[256] __attribute__((aligned(8)));
static int16_t u_hat[256] __attribute__((aligned(8)));
static int16_t r[256] __attribute__((aligned(8)));

#ifdef KEM_PW_ISE_ANY
__attribute__((noinline)) static void pw_poly(int16_t *out, const int16_t *a, const int16_t *b) {
    ISE_PW_POLY((uint64_t *)out, (const uint64_t *)a, (const uint64_t *)b, 16, "4*ise_g+0", "4*ise_g+1",
                "4*ise_g+2", "4*ise_g+3");
}
#else
__attribute__((noinline)) static void pw_poly(int16_t *out, const int16_t *a, const int16_t *b) {
    for (unsigned i = 0; i < 64; i++) {  // poly_basemul_montgomery()
        basemul(&out[4 * i], &a[4 * i], &b[4 * i], zetas[64 + i]);
        basemul(&out[4 * i + 2], &a[4 * i + 2], &b[4 * i + 2], -zetas[64 + i]);
    }
}
#endif

int main(int argc, char **argv) {
    const int n = argc > 1 ? atoi(argv[1]) : 100;
    g_rng = argc > 2 ? strtoull(argv[2], NULL, 0) : 0x5810feedULL;
    for (int i = 0; i < 256; i++) s_hat[i] = rnd_coef();
    printf("PASSES %d\n", PASSES);
    print_poly("SECRET", s_hat);
#ifdef KEM_PW_MASK
    static int16_t sh[2][256] __attribute__((aligned(8)));
    static int16_t out[2][256] __attribute__((aligned(8)));
    static int16_t fixed[256];
    for (int i = 0; i < 256; i++) fixed[i] = (int16_t)(rng64() % Q);
    (void)fixed;  // drawn in both variants, so the secret and u_hat streams match
#endif
    for (int t = 0; t < n; t++) {
        for (int i = 0; i < 256; i++) u_hat[i] = rnd_coef();
        print_poly("U", u_hat);
#ifdef KEM_PW_MASK
        for (int i = 0; i < 256; i++) {
#ifdef KEM_PW_MASK_FIXED
            sh[0][i] = fixed[i];
#else
            sh[0][i] = (int16_t)(rng64() % Q);
#endif
            sh[1][i] = (int16_t)(((int)s_hat[i] + 2 * Q - sh[0][i]) % Q);
        }
        sca_begin();
        pw_poly(out[0], sh[0], u_hat);
        pw_poly(out[1], sh[1], u_hat);
        sca_end();
        pw_poly(r, s_hat, u_hat);
        for (int i = 0; i < 256; i++)
            if ((out[0][i] + out[1][i]) % Q != r[i]) {
                fprintf(stderr, "trace %d: share products do not add up at %d\n", t, i);
                return 1;
            }
#else
        sca_begin();
        pw_poly(r, s_hat, u_hat);
        sca_end();
#endif
    }
    return 0;
}
