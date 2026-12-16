// Replaces the reference randombytes() (which reads /dev/urandom). Bytes come from a buffer
// that the harness sets (ACVP seeds and rnd values); once it runs out, from a fixed
// LCG stream (not cryptographic), so benchmark runs are deterministic and need no OS entropy.
#include <stddef.h>
#include <stdint.h>
#include "rand_ctl.h"

static const uint8_t *g_buf;
static size_t g_len;
static uint64_t g_ctr = 0x243f6a8885a308d3ULL;

void pqc_rand_set(const uint8_t *buf, size_t len) {
    g_buf = buf;
    g_len = len;
}

void randombytes(uint8_t *out, size_t outlen) {
    for (size_t i = 0; i < outlen; i++) {
        if (g_len) {
            out[i] = *g_buf++;
            g_len--;
        } else {
            g_ctr = g_ctr * 6364136223846793005ULL + 1442695040888963407ULL;  // not for real keys
            out[i] = (uint8_t)(g_ctr >> 56);
        }
    }
}
