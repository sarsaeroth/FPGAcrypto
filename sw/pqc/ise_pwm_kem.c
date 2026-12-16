/* ML-KEM pointwise multiplication on the pw.mul instruction (designs/pwm.v, beads fpga-6n1.4).
 * Replaces poly_basemul_montgomery() from third_party/kyber/ref/poly.c, which the build
 * renames. Same results mod q, including the reference's 2^-16 factor; coefficients come
 * out canonical, in [0, q), which the callers accept (they only add a few products and
 * reduce). Inputs are the reference's signed coefficients, which are within (-q, q) here:
 * matrix entries are sampled in [0, q), and NTT outputs (ise_ntt_kem.c) are canonical or
 * Barrett-reduced. The emulated build checks that range on every operand.
 *
 * One instruction multiplies four coefficients of a by four of b (two base multiplications,
 * roots zeta and -zeta with root index i), so a polynomial is 64 instructions, each fed by
 * one 64-bit load per operand and followed by one 64-bit store. */
#include <stdint.h>
#include <string.h>
#include "params.h"
#include "poly.h"
#include "ise.h"

#ifdef PQC_ISE_EMU
void poly_basemul_montgomery(poly *r, const poly *a, const poly *b) {
    for (unsigned i = 0; i < KYBER_N / 4; i++) {
        uint64_t x, y, z;
        memcpy(&x, &a->coeffs[4 * i], 8);
        memcpy(&y, &b->coeffs[4 * i], 8);
        z = ISE_PW_MUL(i, x, y);
        memcpy(&r->coeffs[4 * i], &z, 8);
    }
}
#else
static void nttise_pw_kem(uint64_t *r, const uint64_t *a, const uint64_t *b) {
    ISE_PW_POLY(r, a, b, 16, "4*ise_g+0", "4*ise_g+1", "4*ise_g+2", "4*ise_g+3");
}

void poly_basemul_montgomery(poly *r, const poly *a, const poly *b) {
    /* poly is only 2-byte aligned by type; copy if a 64-bit access would be misaligned */
    if (((uintptr_t)r | (uintptr_t)a | (uintptr_t)b) & 7) {
        uint64_t ta[KYBER_N / 4], tb[KYBER_N / 4];
        memcpy(ta, a->coeffs, sizeof ta);
        memcpy(tb, b->coeffs, sizeof tb);
        nttise_pw_kem(ta, ta, tb);
        memcpy(r->coeffs, ta, sizeof ta);
    } else {
        nttise_pw_kem((uint64_t *)r->coeffs, (const uint64_t *)a->coeffs, (const uint64_t *)b->coeffs);
    }
}
#endif
