// Simulated power traces of the AES variants for correlation power analysis (beads fpga-3qk.2).
//
// Leakage model (as make tvla): every cycle, the number of bits that changed in all internal
// signals of the core (registers, nets, memories; --public-flat-rw), summed. That sum is the
// cycle's power sample, plus optional Gaussian noise of standard deviation `sigma` (in bit
// flips), so traces are not noiseless. Top-level ports are not counted.
//
// Each trace encrypts a uniformly random plaintext under one secret key, drawn from the seed
// (not the FIPS key). Countermeasure randomness is fresh and uniform per trace, as a TRNG would
// supply it: masks (aes_mask), fake keys (aes_hiding). The ciphertexts are recorded, and
// scripts/cpa_aes.py checks every one against OpenSSL under the secret key before attacking.
//
// Output file (little-endian): "CPA1", u32 traces, u32 samples per trace, 16-byte key, then
// per trace: 16-byte plaintext, 16-byte ciphertext (FIPS byte order), samples as float32.
// The secret key is in the file only so the analysis can score its result; the attack does
// not read it.
//
// Usage: Vcpa <out-file> [traces] [sigma] [seed]
#include "Vaes.h"
#include "verilated.h"
#include "verilated_syms.h"
#include "sca_trace.h"
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <vector>

static uint64_t g_rng;
static uint64_t rng64() {  // splitmix64
    uint64_t z = (g_rng += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}
static uint32_t rng32() { return (uint32_t)rng64(); }
static double gauss() {  // Box-Muller
    double u1 = ((rng64() >> 11) + 1.0) / 9007199254740993.0;
    double u2 = (rng64() >> 11) / 9007199254740992.0;
    return std::sqrt(-2.0 * std::log(u1)) * std::cos(6.283185307179586 * u2);
}

static void tick(Vaes *tb) {
    tb->clk = 0;
    tb->eval();
    tb->clk = 1;
    tb->eval();
}

// FIPS byte i (0 = most significant) of a 128-bit port held as 4 little-endian words
static uint8_t get_byte(const uint32_t w[4], int i) { return (uint8_t)(w[3 - i / 4] >> (24 - 8 * (i % 4))); }
static void set_bytes(uint32_t w[4], const uint8_t b[16]) {
    for (int k = 0; k < 4; k++)
        w[3 - k] = (uint32_t)b[4 * k] << 24 | (uint32_t)b[4 * k + 1] << 16 | (uint32_t)b[4 * k + 2] << 8 | b[4 * k + 3];
}

static void set_inputs(Vaes *tb, const uint8_t key[16], const uint8_t pt[16]) {
    uint32_t k[4], p[4];
    set_bytes(k, key);
    set_bytes(p, pt);
    for (int i = 0; i < 4; i++) {
        tb->key[i] = k[i];
        tb->plaintext[i] = p[i];
    }
#if defined(CPA_FIXED_MASK)  // control: aes_mask with the same masks on every trace
    tb->mask = 0x6d2c;
#elif defined(CPA_MASK)
    tb->mask = (uint16_t)rng32();
#elif defined(CPA_HIDING)
    for (int i = 0; i < 4; i++) tb->fake_key[i] = rng32();
#elif defined(CPA_FAULT)
    for (int i = 0; i < 4; i++) {
        tb->fault_inject[i] = 0;
        tb->fault_key[i] = 0;
        tb->glitch_state[i] = 0;
        tb->glitch_key[i] = 0;
    }
    tb->fault_round = 0;
    tb->glitch_cycle = 0;
#endif
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s out-file [traces] [sigma] [seed]\n", argv[0]);
        return 2;
    }
    const char *path = argv[1];
    int traces = argc > 2 ? atoi(argv[2]) : 5000;
    double sigma = argc > 3 ? atof(argv[3]) : 0.0;
    g_rng = argc > 4 ? strtoull(argv[4], nullptr, 0) : 0xc0ffee5eedULL;
    Verilated::commandArgs(argc, argv);
    Vaes *tb = new Vaes;

    uint8_t key[16];
    for (int i = 0; i < 16; i++) key[i] = (uint8_t)rng32();

    size_t total_bytes = 0;
    std::vector<Signal> sigs = collect_signals(&total_bytes);
    std::vector<uint64_t> prev(total_bytes / 8 + 1, 0), cur(total_bytes / 8 + 1, 0);

    // Reset, then measure the (constant) latency once
    uint8_t pt[16] = {0};
    tb->rst_n = 0;
    tb->start = 0;
    set_inputs(tb, key, pt);
    tick(tb);
    tb->rst_n = 1;
    tick(tb);
    tb->start = 1;
    tick(tb);
    tb->start = 0;
    int latency = 0;
    while (!tb->ready && latency < 1000) {
        tick(tb);
        latency++;
    }
    if (!tb->ready) {
        fprintf(stderr, "core never became ready\n");
        return 1;
    }
    const uint32_t window = latency + 1;  // the start edge plus `latency` cycles

    FILE *f = fopen(path, "wb");
    if (!f) {
        perror(path);
        return 1;
    }
    uint32_t hdr[2] = {(uint32_t)traces, window};
    fwrite("CPA1", 1, 4, f);
    fwrite(hdr, 4, 2, f);
    fwrite(key, 1, 16, f);

    std::vector<float> samples(window);
    for (int t = 0; t < traces; t++) {
        for (int i = 0; i < 16; i++) pt[i] = (uint8_t)rng32();
        set_inputs(tb, key, pt);
        tb->clk = 0;
        tb->eval();
        snapshot(sigs, prev);
        tb->start = 1;
        for (uint32_t c = 0; c < window; c++) {
            tick(tb);
            tb->start = 0;
            snapshot(sigs, cur);
            int total = 0;
            for (size_t s = 0; s < sigs.size(); s++) total += hd(sigs[s], prev, cur);
            samples[c] = (float)(total + (sigma > 0 ? sigma * gauss() : 0.0));
            std::swap(prev, cur);
        }
        if (!tb->ready) {
            fprintf(stderr, "trace %d: core not ready at the end of the window\n", t);
            return 1;
        }
        uint32_t ctw[4];
        for (int i = 0; i < 4; i++) ctw[i] = tb->ciphertext[i];
        uint8_t ct[16];
        for (int i = 0; i < 16; i++) ct[i] = get_byte(ctw, i);
        fwrite(pt, 1, 16, f);
        fwrite(ct, 1, 16, f);
        fwrite(samples.data(), 4, window, f);
    }
    fclose(f);
    printf("wrote %d traces x %u samples (%zu signals, sigma %.1f) to %s\n", traces, window, sigs.size(), sigma, path);
    delete tb;
    return 0;
}
