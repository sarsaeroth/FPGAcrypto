// Simulated power traces of the RSA private-key exponentiation (beads fpga-3qk.4).
//
// Same leakage model as testbenches/cpa_aes.cpp (testbenches/sca_trace.h): per cycle, the
// summed Hamming distance of every internal signal, plus optional Gaussian noise. Each trace
// computes c^d mod n for one secret key (n, e, d) and a uniformly random ciphertext c the
// attacker knows. The window is aligned to the exponentiation: sample j is the clock edge
// that performs exponent step j (the attacker is given perfect alignment, which only helps
// the attack; rsa_blind's exponentiation starts at an r-dependent cycle).
//
// Variants (compile-time):
//   RSA_BASIC     rsa_basic used as a decryption core (exponent input = d): right-to-left
//                 square-and-multiply, one bit per cycle, stops after d's top bit.
//   RSA_LADDER    rsa_ladder: Montgomery ladder over all 32 bits, MSB first.
//   RSA_BLIND     rsa_blind with a fresh random r per trace (base blinding, then a ladder).
//   RSA_BLIND_R1  rsa_blind with r = 1: no blinding (control).
//
// Output file (little-endian): "RSA1", u32 traces, u32 samples, u32 n, e, d (d for scoring
// only), then per trace: u32 c, u32 m (as released by the core), float32 samples.
//
// Usage: Vsca <out-file> [traces] [sigma] [seed]
#include "verilated.h"
#include "verilated_syms.h"
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <vector>

#if defined(RSA_BASIC)
#include "Vrsa_basic.h"
typedef Vrsa_basic Core;
#define SCA_TOP_SCOPE "rsa_basic"
static const int kRun = 1;  // state value of the exponentiation phase
#elif defined(RSA_LADDER)
#include "Vrsa_ladder.h"
typedef Vrsa_ladder Core;
#define SCA_TOP_SCOPE "rsa_ladder"
static const int kRun = 1;
#else
#include "Vrsa_blind.h"
typedef Vrsa_blind Core;
#define SCA_TOP_SCOPE "rsa_blind"
static const int kRun = 4;  // COMP_MAIN
#endif
#include "sca_trace.h"
#include "rsa_vectors.h"

static const int kWindow = 34;  // 32 ladder steps + 2

static uint64_t g_rng;
static uint64_t rng64() {  // splitmix64
    uint64_t z = (g_rng += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}
static double gauss() {
    double u1 = ((rng64() >> 11) + 1.0) / 9007199254740993.0;
    double u2 = (rng64() >> 11) / 9007199254740992.0;
    return std::sqrt(-2.0 * std::log(u1)) * std::cos(6.283185307179586 * u2);
}
static uint64_t gcd(uint64_t a, uint64_t b) {
    while (b) {
        uint64_t t = a % b;
        a = b;
        b = t;
    }
    return a;
}

static void tick(Core *tb) {
    tb->clk = 0;
    tb->eval();
    tb->clk = 1;
    tb->eval();
}

static void set_inputs(Core *tb, uint32_t n, uint32_t e, uint32_t d, uint32_t c) {
#if defined(RSA_BASIC)
    (void)e;
    tb->message = c;
    tb->e = d;  // the core's exponent input
    tb->n = n;
#else
    tb->c = c;
    tb->d = d;
    tb->n = n;
#if !defined(RSA_LADDER)
    tb->e = e;
    uint32_t r = 1;
#if !defined(RSA_BLIND_R1)
    do r = (uint32_t)(rng64() % n); while (r < 2 || gcd(r, n) != 1);
#endif
    tb->rand_r = r;
#endif
#endif
}

static uint32_t output_of(Core *tb) {
#if defined(RSA_BASIC)
    return tb->cipher;
#else
    return tb->m;
#endif
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s out-file [traces] [sigma] [seed]\n", argv[0]);
        return 2;
    }
    int traces = argc > 2 ? atoi(argv[2]) : 1000;
    double sigma = argc > 3 ? atof(argv[3]) : 0.0;
    g_rng = argc > 4 ? strtoull(argv[4], nullptr, 0) : 0x75a5eedULL;
    Verilated::commandArgs(argc, argv);
    Core *tb = new Core;

    const RsaVector &key = kRsaVectors[8];  // the 30-bit toy modulus
    size_t total_bytes = 0, sb = 0;
    std::vector<Signal> sigs = collect_signals(&total_bytes);
    std::vector<uint64_t> prev(total_bytes / 8 + 1, 0), cur(total_bytes / 8 + 1, 0);
    const uint8_t *state = static_cast<const uint8_t *>(find_var(SCA_TOP_SCOPE, "state", &sb));
    if (!state || sb != 1) {
        fprintf(stderr, "state register not found\n");
        return 1;
    }

    tb->rst_n = 0;
    tb->start = 0;
    tick(tb);
    tb->rst_n = 1;
    tick(tb);

    FILE *f = fopen(argv[1], "wb");
    if (!f) {
        perror(argv[1]);
        return 1;
    }
    uint32_t hdr[5] = {(uint32_t)traces, (uint32_t)kWindow, key.n, key.e, key.d};
    fwrite("RSA1", 1, 4, f);
    fwrite(hdr, 4, 5, f);
    std::vector<float> samples(kWindow);
    for (int t = 0; t < traces; t++) {
        uint32_t c = (uint32_t)(rng64() % key.n);
        set_inputs(tb, key.n, key.e, key.d, c);
        tb->start = 1;
        tick(tb);
        tb->start = 0;
        int guard = 0;
        while (*state != kRun && guard++ < 1000) tick(tb);
        if (*state != kRun) {
            fprintf(stderr, "trace %d: exponentiation never started\n", t);
            return 1;
        }
        tb->clk = 0;
        tb->eval();
        snapshot(sigs, prev);
        for (int j = 0; j < kWindow; j++) {
            tick(tb);
            snapshot(sigs, cur);
            int total = 0;
            for (size_t s = 0; s < sigs.size(); s++) total += hd(sigs[s], prev, cur);
            samples[j] = (float)(total + (sigma > 0 ? sigma * gauss() : 0.0));
            std::swap(prev, cur);
        }
        guard = 0;
        while (!tb->done && guard++ < 1000) tick(tb);
        uint32_t m = output_of(tb);
        tick(tb);
        uint32_t rec[2] = {c, m};
        fwrite(rec, 4, 2, f);
        fwrite(samples.data(), 4, kWindow, f);
    }
    fclose(f);
    printf("wrote %d traces x %d samples (%zu signals, sigma %.1f) to %s\n", traces, kWindow, sigs.size(), sigma,
           argv[1]);
    delete tb;
    return 0;
}
