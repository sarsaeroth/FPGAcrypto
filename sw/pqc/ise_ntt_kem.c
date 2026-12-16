/* ML-KEM forward and inverse NTT on the custom instructions. Replaces ntt() and invntt()
 * from third_party/kyber/ref/ntt.c, which the build renames. Same results mod q;
 * coefficients leave in canonical [0, q) instead of the reference's signed ranges, which
 * the rest of the reference code accepts. Two versions:
 *
 *  - default (beads fpga-6n1.3): the polynomial-level unit (np.wr / np.ntt / np.rd,
 *    designs/ntt_poly.v) transforms the whole polynomial; software only loads it, reduced
 *    to [0, q), and reads it back.
 *  - ISE_NTT_BUTTERFLY (beads fpga-q3u): one butterfly per ntt.bf instruction, issued eight
 *    at a time (ISE_NTT_BF8) so an in-order core pays the unit's issue interval per
 *    butterfly rather than its full latency. Layers whose blocks have 8 or more pairs walk
 *    each block with pointers; shorter layers work on 16-coefficient chunks, with offsets
 *    that are constants once the layer is inlined.
 */
#include <stdint.h>
#include "params.h"
#include "ntt.h"
#include "reduce.h"
#include "ise.h"

/* The reference barrett_reduce and montgomery_reduce, inlined (the reference ones are in
 * another file, and a call per coefficient would cost more than the arithmetic). */
static inline int16_t nttise_canonical(int16_t a) {
    const int16_t v = ((1 << 26) + KYBER_Q / 2) / KYBER_Q;
    int16_t t = (int16_t)(((int32_t)v * a + (1 << 25)) >> 26);
    t = a - t * KYBER_Q;                     /* centered, in [-(q-1)/2, (q-1)/2] */
    return t + ((t >> 15) & KYBER_Q);
}
static inline int16_t nttise_mont(int32_t a) {
    int16_t t = (int16_t)((int16_t)a * QINV);
    return (int16_t)((a - (int32_t)t * KYBER_Q) >> 16);
}

#ifdef ISE_NTT_BUTTERFLY
/* One butterfly per instruction (ntt.bf), kept for comparison (beads fpga-q3u). */
/* zeta_fwd[i], zeta_inv[i]: the root for the i-th block, in the order the reference
 * visits blocks (its zetas[1], zetas[2], ... forward; zetas[127], zetas[126], ...
 * inverse, negated because the reference computes (b - a) zeta and the unit (a - b) zeta). */
static uint64_t zeta_fwd[128], zeta_inv[128];

/* Before main, so it is outside every timed region. */
__attribute__((constructor)) static void ise_ntt_kem_init(void) {
    for (unsigned i = 0; i < 127; i++) {
        zeta_fwd[i] = ise_powmod(17, ise_brv(i + 1, 7), KYBER_Q);
        zeta_inv[i] = (KYBER_Q - ise_powmod(17, ise_brv(127 - i, 7), KYBER_Q)) % KYBER_Q;
    }
}

static inline uint64_t nttise_pack(int16_t a, int16_t b) {
    return (uint64_t)(uint16_t)a | (uint64_t)(uint16_t)b << 32;
}

#define DEFINE_LAYER(NAME, MODE)                                                     \
    static inline __attribute__((always_inline)) void NAME(int16_t *r, const unsigned lg, \
                                                          const uint64_t *z) {      \
        const unsigned len = 1u << lg;                                               \
        uint64_t x[8], zz[8];                                                        \
        if (len >= 8) {                                                              \
            for (unsigned blk = 0; blk < (128u >> lg); blk++) {                      \
                int16_t *a = r + (blk << (lg + 1)), *b = a + len;                    \
                for (unsigned u = 0; u < 8; u++) zz[u] = z[blk];                     \
                for (unsigned j = 0; j < len; j += 8) {                              \
                    for (unsigned u = 0; u < 8; u++) x[u] = nttise_pack(a[j + u], b[j + u]); \
                    ISE_NTT_BF8(MODE, x, zz);                                        \
                    for (unsigned u = 0; u < 8; u++) {                               \
                        a[j + u] = (int16_t)x[u];                                    \
                        b[j + u] = (int16_t)(x[u] >> 32);                            \
                    }                                                                \
                }                                                                    \
            }                                                                        \
        } else {                                                                     \
            for (unsigned c = 0; c < 256; c += 16) {                                 \
                const uint64_t *zc = z + (c >> (lg + 1));                            \
                for (unsigned u = 0; u < 8; u++) {                                   \
                    const unsigned o = ((u >> lg) << (lg + 1)) | (u & (len - 1));    \
                    x[u] = nttise_pack(r[c + o], r[c + o + len]);                       \
                    zz[u] = zc[u >> lg];                                             \
                }                                                                    \
                ISE_NTT_BF8(MODE, x, zz);                                            \
                for (unsigned u = 0; u < 8; u++) {                                   \
                    const unsigned o = ((u >> lg) << (lg + 1)) | (u & (len - 1));    \
                    r[c + o] = (int16_t)x[u];                                        \
                    r[c + o + len] = (int16_t)(x[u] >> 32);                          \
                }                                                                    \
            }                                                                        \
        }                                                                            \
    }
DEFINE_LAYER(nttise_layer_ct, ISE_NTT_KEM_CT)
DEFINE_LAYER(nttise_layer_gs, ISE_NTT_KEM_GS)

void ntt(int16_t r[256]) {
    for (unsigned j = 0; j < 256; j++) r[j] = nttise_canonical(r[j]);
    nttise_layer_ct(r, 7, zeta_fwd + 0);
    nttise_layer_ct(r, 6, zeta_fwd + 1);
    nttise_layer_ct(r, 5, zeta_fwd + 3);
    nttise_layer_ct(r, 4, zeta_fwd + 7);
    nttise_layer_ct(r, 3, zeta_fwd + 15);
    nttise_layer_ct(r, 2, zeta_fwd + 31);
    nttise_layer_ct(r, 1, zeta_fwd + 63);
}

void invntt(int16_t r[256]) {
    const int16_t f = 1441; /* mont^2/128, as in the reference */
    for (unsigned j = 0; j < 256; j++) r[j] = nttise_canonical(r[j]);
    nttise_layer_gs(r, 1, zeta_inv + 0);
    nttise_layer_gs(r, 2, zeta_inv + 64);
    nttise_layer_gs(r, 3, zeta_inv + 96);
    nttise_layer_gs(r, 4, zeta_inv + 112);
    nttise_layer_gs(r, 5, zeta_inv + 120);
    nttise_layer_gs(r, 6, zeta_inv + 124);
    nttise_layer_gs(r, 7, zeta_inv + 126);
    for (unsigned j = 0; j < 256; j++) r[j] = nttise_mont((int32_t)r[j] * f);
}

#else

/* Polynomial NTT unit (np.wr / np.ntt / np.rd, designs/ntt_poly.v, beads fpga-6n1.3):
 * load the polynomial a pair at a time, reducing each coefficient to [0, q) on the way in,
 * transform it in the unit, and read it back (applying the inverse's scaling on the way out). */
void ntt(int16_t r[256]) {
    for (unsigned p = 0; p < 128; p++) {
        const uint64_t v = (uint64_t)(uint16_t)nttise_canonical(r[2 * p]) |
                           (uint64_t)(uint16_t)nttise_canonical(r[2 * p + 1]) << 32;
        ISE_NP_WR(0, p, v);
    }
    ISE_NP_NTT(0, 0);
    for (unsigned p = 0; p < 128; p++) {
        const uint64_t v = ise_np_rd(p);
        r[2 * p] = (int16_t)v;
        r[2 * p + 1] = (int16_t)(v >> 32);
    }
}

void invntt(int16_t r[256]) {
    const int16_t f = 1441; /* mont^2/128, as in the reference */
    for (unsigned p = 0; p < 128; p++) {
        const uint64_t v = (uint64_t)(uint16_t)nttise_canonical(r[2 * p]) |
                           (uint64_t)(uint16_t)nttise_canonical(r[2 * p + 1]) << 32;
        ISE_NP_WR(0, p, v);
    }
    ISE_NP_NTT(0, 1);
    for (unsigned p = 0; p < 128; p++) {
        const uint64_t v = ise_np_rd(p);
        r[2 * p] = nttise_mont((int32_t)(int16_t)v * f);
        r[2 * p + 1] = nttise_mont((int32_t)(int16_t)(v >> 32) * f);
    }
}

#ifdef PQC_ISE_EMU
/* The unit in C, for the native check: the layer order and roots of designs/ntt_poly.v. */
uint64_t ise_emu_poly[256];
void ise_emu_poly_ntt(unsigned d, unsigned inverse) {
    const unsigned last = (1u << 7) - 1, lg_last = 1;
    unsigned k = 0;
    (void)d;
    for (unsigned step = 0; step <= 7 - lg_last; step++) {
        const unsigned lg = inverse ? lg_last + step : 7 - step, len = 1u << lg;
        for (unsigned blk = 0; blk < (128u >> lg); blk++, k++) {
            const uint64_t z = inverse ? (KYBER_Q - ise_powmod(17, ise_brv(last - k, 7), KYBER_Q)) % KYBER_Q
                                       : ise_powmod(17, ise_brv(k + 1, 7), KYBER_Q);
            for (unsigned i = 0; i < len; i++) {
                const unsigned j = (blk << (lg + 1)) + i;
                const uint64_t x = ise_ntt_bf(0 | inverse, ise_emu_poly[j] | ise_emu_poly[j + len] << 32, z);
                ise_emu_poly[j] = x & 0xffffffffu;
                ise_emu_poly[j + len] = x >> 32;
            }
        }
    }
}
#endif

#endif
