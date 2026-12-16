// Simulated power traces of the ML-KEM pointwise multiplication unit (designs/pwm.v, KEM = 1)
// computing s_hat * u_hat, as in decapsulation (beads fpga-3qk.5): s_hat is the secret key in the
// NTT domain (fixed), u_hat the ciphertext's (known to the attacker, random per trace). One trace
// is one polynomial: 64 pw.mul operations streamed one per cycle, as sw/pqc/ise_pwm_kem.c issues
// them, after the unit has idled with zero operands (so its registers start from 0). Leakage per cycle: sum of Hamming distances of every internal signal (sca_trace.h),
// plus Gaussian noise of the given sigma.
//
// Variants (compile-time):
//   CPA_PWM_PLAIN       s_hat goes through the unit once.
//   CPA_PWM_MASK        first-order arithmetic masking: s_hat = s1 + s2 mod q with s1 fresh and
//                       uniform per trace; the unit is linear in s_hat, so it multiplies each share
//                       by u_hat in its own pass (64 operations each) and the two results are added
//                       mod q afterwards. The testbench checks that sum against the plain product.
//   CPA_PWM_MASK_FIXED  the same with s1 fixed for all traces (positive control: each pass then
//                       processes a constant share, which first-order CPA should recover).
//
// With a fifth argument "random-secret", s_hat is redrawn for every trace (for
// scripts/tvla_pwm.py's fixed-vs-random-secret t-test).
//
// File: "PWM1", u32 traces, u32 window, u32 passes, then the 256 secret coefficients (u16), then
// per trace the 256 u_hat coefficients (u16) and `window` float samples. Operation k of pass p is
// driven in cycle 64 p + k (sample index 64 p + k is the clock edge that registers it).
#include "Vpwm.h"
#include "verilated.h"
#include "verilated_syms.h"
#define SCA_TOP_SCOPE "pwm"
#include "sca_trace.h"
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <vector>

static const uint32_t kQ = 3329;
static const int kLatency = 9;
static const int kOps = 64;

#if defined(CPA_PWM_MASK) || defined(CPA_PWM_MASK_FIXED)
static const int kPasses = 2;
#else
static const int kPasses = 1;
#endif

static uint64_t g_rng;
static uint64_t rng64() {  // splitmix64
    uint64_t z = (g_rng += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}
static uint32_t uniform_q() { return (uint32_t)(rng64() % kQ); }
static double gauss() {  // Box-Muller
    double u1 = ((rng64() >> 11) + 1.0) / 9007199254740993.0;
    double u2 = (rng64() >> 11) / 9007199254740992.0;
    return std::sqrt(-2.0 * std::log(u1)) * std::cos(6.283185307179586 * u2);
}

static void tick(Vpwm *tb) {
    tb->clk = 0;
    tb->eval();
    tb->clk = 1;
    tb->eval();
}

static uint64_t pack4(const uint32_t *v) {
    return (uint64_t)v[0] | (uint64_t)v[1] << 16 | (uint64_t)v[2] << 32 | (uint64_t)v[3] << 48;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s out-file [traces] [sigma] [seed] [random-secret]\n", argv[0]);
        return 2;
    }
    const char *path = argv[1];
    const int traces = argc > 2 ? atoi(argv[2]) : 5000;
    const double sigma = argc > 3 ? atof(argv[3]) : 0.0;
    g_rng = argc > 4 ? strtoull(argv[4], nullptr, 0) : 0x5810c0ffeeULL;
    // random-secret: a fresh s_hat per trace, for the fixed-vs-random-secret t-test
    // (scripts/tvla_pwm.py); the file then holds the first trace's s_hat
    const bool random_secret = argc > 5 && std::string(argv[5]) == "random-secret";
    Verilated::commandArgs(argc, argv);
    Vpwm *tb = new Vpwm;

    std::vector<uint32_t> s(256), fixed_mask(256);
    for (auto &v : s) v = uniform_q();
    for (auto &v : fixed_mask) v = uniform_q();

    size_t total_bytes = 0;
    std::vector<Signal> sigs = collect_signals(&total_bytes);
    std::vector<uint64_t> prev(total_bytes / 8 + 1, 0), cur(total_bytes / 8 + 1, 0);

    tb->rst_n = 0;
    tb->in_valid = 0;
    tb->x = 0;
    tb->y = 0;
    tb->idx = 0;
    tick(tb);
    tb->rst_n = 1;
    tick(tb);

    const uint32_t window = kPasses * kOps + kLatency;
    FILE *f = fopen(path, "wb");
    if (!f) {
        perror(path);
        return 1;
    }
    const uint32_t hdr[3] = {(uint32_t)traces, window, (uint32_t)kPasses};
    fwrite("PWM1", 1, 4, f);
    fwrite(hdr, 4, 3, f);
    for (uint32_t v : s) {
        const uint16_t w = (uint16_t)v;
        fwrite(&w, 2, 1, f);
    }

    std::vector<float> samples(window);
    std::vector<uint32_t> u(256), share[2];
    share[0].resize(256);
    share[1].resize(256);
    std::vector<uint64_t> out[2];
    out[0].resize(kOps);
    out[1].resize(kOps);
    for (int t = 0; t < traces; t++) {
        if (random_secret && t > 0)
            for (auto &v : s) v = uniform_q();
        for (auto &v : u) v = uniform_q();
        if (kPasses == 1) {
            share[0] = s;
        } else {
            for (int i = 0; i < 256; i++) {
#ifdef CPA_PWM_MASK_FIXED
                share[0][i] = fixed_mask[i];
#else
                share[0][i] = uniform_q();
#endif
                share[1][i] = (s[i] + kQ - share[0][i]) % kQ;
            }
        }
        // The unit idles between decapsulations: with zero operands for a pipeline's length,
        // every register holds 0 (or a constant) when the trace starts.
        tb->in_valid = 0;
        tb->x = 0;
        tb->y = 0;
        tb->idx = 0;
        for (int c = 0; c <= kLatency; c++) tick(tb);
        tb->clk = 0;
        tb->eval();
        snapshot(sigs, prev);
        int got = 0;
        for (uint32_t c = 0; c < window; c++) {
            if (c < (uint32_t)(kPasses * kOps)) {
                const int p = c / kOps, k = c % kOps;
                tb->in_valid = 1;
                tb->idx = k;
                tb->x = pack4(&share[p][4 * k]);
                tb->y = pack4(&u[4 * k]);
            } else {
                tb->in_valid = 0;
            }
            tick(tb);
            if (tb->out_valid) {
                out[got / kOps][got % kOps] = tb->r;
                got++;
            }
            snapshot(sigs, cur);
            int total = 0;
            for (size_t i = 0; i < sigs.size(); i++) total += hd(sigs[i], prev, cur);
            samples[c] = (float)(total + (sigma > 0 ? sigma * gauss() : 0.0));
            std::swap(prev, cur);
        }
        if (got != kPasses * kOps) {
            fprintf(stderr, "trace %d: %d results, expected %d\n", t, got, kPasses * kOps);
            return 1;
        }
        if (kPasses == 2) {
            // The shares' products must add up to the product of the unmasked s_hat: run it
            // through the unit outside the recorded window and compare.
            std::vector<uint64_t> ref(kOps);
            int n = 0;
            for (int c = 0; c < kOps + kLatency; c++) {
                if (c < kOps) {
                    tb->in_valid = 1;
                    tb->idx = c;
                    tb->x = pack4(&s[4 * c]);
                    tb->y = pack4(&u[4 * c]);
                } else {
                    tb->in_valid = 0;
                }
                tick(tb);
                if (tb->out_valid) ref[n++] = tb->r;
            }
            for (int k = 0; k < kOps; k++)
                for (int j = 0; j < 4; j++) {
                    const uint32_t a = (uint32_t)(out[0][k] >> (16 * j)) & 0xffff;
                    const uint32_t b = (uint32_t)(out[1][k] >> (16 * j)) & 0xffff;
                    const uint32_t r = (uint32_t)(ref[k] >> (16 * j)) & 0xffff;
                    if ((a + b) % kQ != r) {
                        fprintf(stderr, "trace %d: share products do not add up (op %d field %d)\n", t, k, j);
                        return 1;
                    }
                }
        }
        for (uint32_t v : u) {
            const uint16_t w = (uint16_t)v;
            fwrite(&w, 2, 1, f);
        }
        fwrite(samples.data(), 4, window, f);
    }
    fclose(f);
    printf("wrote %d traces x %u samples (%zu signals, %d pass(es), sigma %.1f) to %s\n", traces, window,
           sigs.size(), kPasses, sigma, path);
    delete tb;
    return 0;
}
