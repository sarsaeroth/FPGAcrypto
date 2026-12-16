/* ML-DSA forward and inverse NTT on the custom instructions. Replaces ntt() and
 * invntt_tomont() from third_party/dilithium/ref/ntt.c, which the build renames. Same
 * results mod q; the forward transform leaves coefficients in canonical [0, q) where the
 * reference leaves them unreduced, which the rest of the reference code accepts. The two
 * versions (polynomial unit by default, ISE_NTT_BUTTERFLY) are as in ise_ntt_kem.c. */
#include <stdint.h>
#include "params.h"
#include "ntt.h"
#include "reduce.h"
#include "ise.h"

/* The reference freeze (reduce32 + caddq) and montgomery_reduce, inlined. */
static inline int32_t nttise_canonical(int32_t a) {
    int32_t t = (a + (1 << 22)) >> 23;
    t = a - t * Q;
    return t + ((t >> 31) & Q);
}
static inline int32_t nttise_mont(int64_t a) {
    int32_t t = (int32_t)((int64_t)(int32_t)a * QINV);
    return (int32_t)((a - (int64_t)t * Q) >> 32);
}

#ifdef ISE_NTT_BUTTERFLY
/* One butterfly per instruction (ntt.bf), kept for comparison (beads fpga-q3u). */
/* zeta_fwd[i], zeta_inv[i]: the root for the i-th block, in the order the reference
 * visits blocks (zetas[1], zetas[2], ... forward; -zetas[255], -zetas[254], ... inverse). */
static uint64_t zeta_fwd[N], zeta_inv[N];

/* Before main, so it is outside every timed region. */
__attribute__((constructor)) static void ise_ntt_dsa_init(void) {
    for (unsigned i = 0; i < 255; i++) {
        zeta_fwd[i] = ise_powmod(1753, ise_brv(i + 1, 8), Q);
        zeta_inv[i] = (Q - ise_powmod(1753, ise_brv(255 - i, 8), Q)) % Q;
    }
}

static inline uint64_t nttise_pack(int32_t a, int32_t b) {
    return (uint64_t)(uint32_t)a | (uint64_t)(uint32_t)b << 32;
}

#define DEFINE_LAYER(NAME, MODE)                                                     \
    static inline __attribute__((always_inline)) void NAME(int32_t *r, const unsigned lg, \
                                                          const uint64_t *z) {      \
        const unsigned len = 1u << lg;                                               \
        uint64_t x[8], zz[8];                                                        \
        if (len >= 8) {                                                              \
            for (unsigned blk = 0; blk < (128u >> lg); blk++) {                      \
                int32_t *a = r + (blk << (lg + 1)), *b = a + len;                    \
                for (unsigned u = 0; u < 8; u++) zz[u] = z[blk];                     \
                for (unsigned j = 0; j < len; j += 8) {                              \
                    for (unsigned u = 0; u < 8; u++) x[u] = nttise_pack(a[j + u], b[j + u]); \
                    ISE_NTT_BF8(MODE, x, zz);                                        \
                    for (unsigned u = 0; u < 8; u++) {                               \
                        a[j + u] = (int32_t)(uint32_t)x[u];                          \
                        b[j + u] = (int32_t)(x[u] >> 32);                            \
                    }                                                                \
                }                                                                    \
            }                                                                        \
        } else {                                                                     \
            for (unsigned c = 0; c < N; c += 16) {                                   \
                const uint64_t *zc = z + (c >> (lg + 1));                            \
                for (unsigned u = 0; u < 8; u++) {                                   \
                    const unsigned o = ((u >> lg) << (lg + 1)) | (u & (len - 1));    \
                    x[u] = nttise_pack(r[c + o], r[c + o + len]);                       \
                    zz[u] = zc[u >> lg];                                             \
                }                                                                    \
                ISE_NTT_BF8(MODE, x, zz);                                            \
                for (unsigned u = 0; u < 8; u++) {                                   \
                    const unsigned o = ((u >> lg) << (lg + 1)) | (u & (len - 1));    \
                    r[c + o] = (int32_t)(uint32_t)x[u];                              \
                    r[c + o + len] = (int32_t)(x[u] >> 32);                          \
                }                                                                    \
            }                                                                        \
        }                                                                            \
    }
DEFINE_LAYER(nttise_layer_ct, ISE_NTT_DSA_CT)
DEFINE_LAYER(nttise_layer_gs, ISE_NTT_DSA_GS)

void ntt(int32_t a[N]) {
    for (unsigned j = 0; j < N; j++) a[j] = nttise_canonical(a[j]);
    nttise_layer_ct(a, 7, zeta_fwd + 0);
    nttise_layer_ct(a, 6, zeta_fwd + 1);
    nttise_layer_ct(a, 5, zeta_fwd + 3);
    nttise_layer_ct(a, 4, zeta_fwd + 7);
    nttise_layer_ct(a, 3, zeta_fwd + 15);
    nttise_layer_ct(a, 2, zeta_fwd + 31);
    nttise_layer_ct(a, 1, zeta_fwd + 63);
    nttise_layer_ct(a, 0, zeta_fwd + 127);
}

void invntt_tomont(int32_t a[N]) {
    const int32_t f = 41978; /* mont^2/256, as in the reference */
    for (unsigned j = 0; j < N; j++) a[j] = nttise_canonical(a[j]);
    nttise_layer_gs(a, 0, zeta_inv + 0);
    nttise_layer_gs(a, 1, zeta_inv + 128);
    nttise_layer_gs(a, 2, zeta_inv + 192);
    nttise_layer_gs(a, 3, zeta_inv + 224);
    nttise_layer_gs(a, 4, zeta_inv + 240);
    nttise_layer_gs(a, 5, zeta_inv + 248);
    nttise_layer_gs(a, 6, zeta_inv + 252);
    nttise_layer_gs(a, 7, zeta_inv + 254);
    for (unsigned j = 0; j < N; j++) a[j] = nttise_mont((int64_t)f * a[j]);
}

#else

/* Polynomial NTT unit (np.wr / np.ntt / np.rd, designs/ntt_poly.v, beads fpga-6n1.3):
 * load the polynomial a pair at a time, reducing each coefficient to [0, q) on the way in,
 * transform it in the unit, and read it back (applying the inverse's scaling on the way out). */
void ntt(int32_t a[N]) {
    for (unsigned p = 0; p < 128; p++) {
        const uint64_t v = (uint64_t)(uint32_t)nttise_canonical(a[2 * p]) |
                           (uint64_t)(uint32_t)nttise_canonical(a[2 * p + 1]) << 32;
        ISE_NP_WR(1, p, v);
    }
    ISE_NP_NTT(1, 0);
    for (unsigned p = 0; p < 128; p++) {
        const uint64_t v = ise_np_rd(p);
        a[2 * p] = (int32_t)(uint32_t)v;
        a[2 * p + 1] = (int32_t)(v >> 32);
    }
}

void invntt_tomont(int32_t a[N]) {
    const int32_t f = 41978; /* mont^2/256, as in the reference */
    for (unsigned p = 0; p < 128; p++) {
        const uint64_t v = (uint64_t)(uint32_t)nttise_canonical(a[2 * p]) |
                           (uint64_t)(uint32_t)nttise_canonical(a[2 * p + 1]) << 32;
        ISE_NP_WR(1, p, v);
    }
    ISE_NP_NTT(1, 1);
    for (unsigned p = 0; p < 128; p++) {
        const uint64_t v = ise_np_rd(p);
        a[2 * p] = nttise_mont((int64_t)f * (int32_t)(uint32_t)v);
        a[2 * p + 1] = nttise_mont((int64_t)f * (int32_t)(v >> 32));
    }
}

#ifdef PQC_ISE_EMU
/* The unit in C, for the native check: the layer order and roots of designs/ntt_poly.v. */
uint64_t ise_emu_poly[256];
void ise_emu_poly_ntt(unsigned d, unsigned inverse) {
    const unsigned last = (1u << 8) - 1, lg_last = 0;
    unsigned k = 0;
    (void)d;
    for (unsigned step = 0; step <= 7 - lg_last; step++) {
        const unsigned lg = inverse ? lg_last + step : 7 - step, len = 1u << lg;
        for (unsigned blk = 0; blk < (128u >> lg); blk++, k++) {
            const uint64_t z = inverse ? (Q - ise_powmod(1753, ise_brv(last - k, 8), Q)) % Q
                                       : ise_powmod(1753, ise_brv(k + 1, 8), Q);
            for (unsigned i = 0; i < len; i++) {
                const unsigned j = (blk << (lg + 1)) + i;
                const uint64_t x = ise_ntt_bf(2 | inverse, ise_emu_poly[j] | ise_emu_poly[j + len] << 32, z);
                ise_emu_poly[j] = x & 0xffffffffu;
                ise_emu_poly[j + len] = x >> 32;
            }
        }
    }
}
#endif

#endif
