/* ML-DSA pointwise multiplication on the pw.mul instruction (designs/pwm.v, beads fpga-6n1.4).
 * Replaces poly_pointwise_montgomery() from third_party/dilithium/ref/poly.c, which the build
 * renames. Same results mod q, including the reference's 2^-32 factor; coefficients come out
 * canonical, in [0, q). Inputs must lie in (-q, q): NTT outputs (ise_ntt_dsa.c, canonical)
 * and sampled matrix entries; the emulated build checks every operand.
 *
 * One instruction multiplies two coefficient pairs, so a polynomial is 128 instructions, fed
 * by 64-bit loads and stores. */
#include <stdint.h>
#include <string.h>
#include "params.h"
#include "poly.h"
#include "ise.h"

#ifdef PQC_ISE_EMU
void poly_pointwise_montgomery(poly *c, const poly *a, const poly *b) {
    for (unsigned i = 0; i < N / 2; i++) {
        uint64_t x, y, z;
        memcpy(&x, &a->coeffs[2 * i], 8);
        memcpy(&y, &b->coeffs[2 * i], 8);
        z = ISE_PW_MUL(64, x, y);
        memcpy(&c->coeffs[2 * i], &z, 8);
    }
}
#else
static void nttise_pw_dsa(uint64_t *r, const uint64_t *a, const uint64_t *b) {
    ISE_PW_POLY(r, a, b, 32, "64", "64", "64", "64");
}

void poly_pointwise_montgomery(poly *c, const poly *a, const poly *b) {
    /* poly is only 4-byte aligned by type; copy if a 64-bit access would be misaligned */
    if (((uintptr_t)c | (uintptr_t)a | (uintptr_t)b) & 7) {
        uint64_t ta[N / 2], tb[N / 2];
        memcpy(ta, a->coeffs, sizeof ta);
        memcpy(tb, b->coeffs, sizeof tb);
        nttise_pw_dsa(ta, ta, tb);
        memcpy(c->coeffs, ta, sizeof ta);
    } else {
        nttise_pw_dsa((uint64_t *)c->coeffs, (const uint64_t *)a->coeffs, (const uint64_t *)b->coeffs);
    }
}
#endif
