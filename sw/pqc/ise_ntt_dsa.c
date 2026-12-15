/* ML-DSA forward and inverse NTT on the ntt.bf instruction (beads fpga-q3u). Replaces
 * ntt() and invntt_tomont() from third_party/dilithium/ref/ntt.c, which the build
 * renames. Same results mod q; the forward transform leaves coefficients in canonical
 * [0, q) where the reference leaves them unreduced, which the rest of the reference
 * code accepts. Structured like ise_ntt_kem.c. */
#include <stdint.h>
#include "params.h"
#include "ntt.h"
#include "reduce.h"
#include "ise.h"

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
