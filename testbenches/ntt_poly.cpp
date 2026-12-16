// Testbench for designs/ntt_poly.v (polynomial-level NTT unit, beads fpga-6n1.3).
// Built by the Makefile for NTT_Q=3329 (ML-KEM) and NTT_Q=8380417 (ML-DSA), each with
// NTT_LANES = 1, 2 and 4 butterflies per cycle (beads fpga-6n1.5).
//
// The reference is the pq-crystals code in third_party/ (kyber ntt()/invntt(), dilithium
// ntt()/invntt_tomont()), compiled into this harness. It keeps coefficients in signed
// Montgomery form and scales the inverse, so results are compared mod Q, and the unit's
// unscaled inverse is multiplied by the reference's factor first. Tests:
//   1. Host port: write a random polynomial, read it back
//   2. Forward NTT of random polynomials (and corner ones: zero, all Q-1, a unit impulse)
//      against the reference; outputs canonical
//   3. Inverse NTT likewise
//   4. Forward then inverse gives 2^layers * x (no reference involved)
//   5. Host writes while busy are ignored
//   6. Latency: every transform, forward or inverse, takes the same number of cycles
#include "Vntt_poly.h"
#include "verilated.h"
#include <cstdint>
#include <cstdio>
#include <random>
#include <vector>

#ifndef NTT_Q
#error "define NTT_Q"
#endif
#ifndef NTT_LANES
#define NTT_LANES 1
#endif
#define NTT_STR2(x) #x
#define NTT_STR(x) NTT_STR2(x)
static const int64_t Q = NTT_Q;

#if NTT_Q == 3329
#include "params.h"
#include "ntt.h"
// Must match the design names used by `make synth` (scripts/synth_report.py joins on it)
static const char *kName = NTT_LANES == 1 ? "ntt_poly_mlkem" : "ntt_poly" NTT_STR(NTT_LANES) "_mlkem";
static const int kLayers = 7;
static const int64_t kRefInvScale = 1441;   // invntt: * mont^2/128, then Montgomery (/2^16)
static const int kMontBits = 16;
static void ref_fwd(std::vector<int64_t> &x) {
    int16_t r[256];
    for (int i = 0; i < 256; i++) r[i] = static_cast<int16_t>(x[i]);
    ntt(r);
    for (int i = 0; i < 256; i++) x[i] = r[i];
}
static void ref_inv(std::vector<int64_t> &x) {
    int16_t r[256];
    for (int i = 0; i < 256; i++) r[i] = static_cast<int16_t>(x[i]);
    invntt(r);
    for (int i = 0; i < 256; i++) x[i] = r[i];
}
#elif NTT_Q == 8380417
#include "params.h"
#include "ntt.h"
static const char *kName = NTT_LANES == 1 ? "ntt_poly_mldsa" : "ntt_poly" NTT_STR(NTT_LANES) "_mldsa";
static const int kLayers = 8;
static const int64_t kRefInvScale = 41978;  // invntt_tomont: * mont^2/256, then Montgomery (/2^32)
static const int kMontBits = 32;
static void ref_fwd(std::vector<int64_t> &x) {
    int32_t r[256];
    for (int i = 0; i < 256; i++) r[i] = static_cast<int32_t>(x[i]);
    ntt(r);
    for (int i = 0; i < 256; i++) x[i] = r[i];
}
static void ref_inv(std::vector<int64_t> &x) {
    int32_t r[256];
    for (int i = 0; i < 256; i++) r[i] = static_cast<int32_t>(x[i]);
    invntt_tomont(r);
    for (int i = 0; i < 256; i++) x[i] = r[i];
}
#else
#error "unsupported NTT_Q"
#endif

static int64_t mod(int64_t a) { return ((a % Q) + Q) % Q; }
static int64_t powmod(int64_t b, int64_t e) {
    int64_t r = 1;
    b = mod(b);
    while (e) {
        if (e & 1) r = r * b % Q;
        b = b * b % Q;
        e >>= 1;
    }
    return r;
}

static Vntt_poly *tb;

static void tick() {
    tb->clk = 0;
    tb->eval();
    tb->clk = 1;
    tb->eval();
}

static void load(const std::vector<int64_t> &x) {
    for (int p = 0; p < 128; p++) {
        tb->wr_en = 1;
        tb->wr_pair = p;
        tb->wr_c0 = static_cast<uint32_t>(x[2 * p]);
        tb->wr_c1 = static_cast<uint32_t>(x[2 * p + 1]);
        tick();
    }
    tb->wr_en = 0;
}

static std::vector<int64_t> unload() {
    std::vector<int64_t> x(256);
    for (int p = 0; p < 128; p++) {
        tb->rd_pair = p;
        tick();
        tb->eval();
        x[2 * p] = tb->rd_c0;
        x[2 * p + 1] = tb->rd_c1;
    }
    return x;
}

// Runs a transform; returns cycles from the start pulse to done, or -1 on timeout.
// With poke set, also tries to overwrite pair 5 on every cycle of the run (must be ignored).
static int run(bool inverse, bool poke = false) {
    tb->start = 1;
    tb->inverse = inverse;
    tick();
    tb->start = 0;
    int cycles = 1;
    while (!tb->done) {
        if (poke) {
            tb->wr_en = 1;
            tb->wr_pair = 5;
            tb->wr_c0 = 1;
            tb->wr_c1 = 2;
        } else {
            tb->wr_en = 0;
        }
        tick();
        if (++cycles > 5000) return -1;
    }
    tb->wr_en = 0;
    return cycles;
}

int main(int argc, char **argv) {
    Verilated::commandArgs(argc, argv);
    tb = new Vntt_poly;
    std::mt19937_64 rng(1);
    std::uniform_int_distribution<int64_t> coef(0, Q - 1);
    bool all_pass = true;
    int latency = -1;
    int lat_fail = 0;

    tb->rst_n = 0;
    tb->clk = 0;
    tb->start = 0;
    tb->wr_en = 0;
    tick();
    tb->rst_n = 1;
    tick();

    auto check_latency = [&](int c) {
        if (latency < 0) latency = c;
        if (c != latency) lat_fail++;
    };
    auto rand_poly = [&]() {
        std::vector<int64_t> x(256);
        for (auto &v : x) v = coef(rng);
        return x;
    };
    std::vector<std::vector<int64_t>> inputs;
    inputs.push_back(std::vector<int64_t>(256, 0));
    inputs.push_back(std::vector<int64_t>(256, Q - 1));
    {
        std::vector<int64_t> imp(256, 0);
        imp[1] = 1;
        inputs.push_back(imp);
    }
    for (int i = 0; i < 40; i++) inputs.push_back(rand_poly());

    // 1. host port
    {
        auto x = rand_poly();
        load(x);
        int f = x == unload() ? 0 : 1;
        printf("%s host port write/read: %s\n", kName, f ? "FAIL" : "PASS");
        all_pass &= f == 0;
    }

    // 2. forward, 3. inverse, against the reference
    const int64_t mont_inv = powmod(powmod(2, kMontBits), Q - 2);
    const int64_t inv_scale = kRefInvScale % Q * mont_inv % Q;
    for (int dir = 0; dir < 2; dir++) {
        int fails = 0;
        for (const auto &x : inputs) {
            load(x);
            int c = run(dir == 1);
            if (c < 0) {
                fails++;
                continue;
            }
            check_latency(c);
            auto hw = unload();
            auto ref = x;
            if (dir == 0) ref_fwd(ref); else ref_inv(ref);
            for (int i = 0; i < 256; i++) {
                const int64_t got = dir == 0 ? hw[i] : hw[i] * inv_scale % Q;
                if (hw[i] < 0 || hw[i] >= Q || got != mod(ref[i])) {
                    if (fails++ < 5)
                        printf("  %s coef %d: hw %lld, reference %lld (mod q %lld)\n",
                               dir ? "inverse" : "forward", i, (long long)hw[i],
                               (long long)ref[i], (long long)mod(ref[i]));
                }
            }
        }
        printf("%s %s NTT vs pq-crystals reference (%zu polynomials): %s\n", kName,
               dir ? "inverse" : "forward", inputs.size(), fails ? "FAIL" : "PASS");
        all_pass &= fails == 0;
    }

    // 4. round trip: inverse(forward(x)) = 2^layers * x
    {
        int fails = 0;
        const int64_t n = 1LL << kLayers;
        for (int k = 0; k < 10; k++) {
            auto x = rand_poly();
            load(x);
            check_latency(run(false));
            check_latency(run(true));
            auto y = unload();
            for (int i = 0; i < 256; i++)
                if (y[i] != x[i] * n % Q) fails++;
        }
        printf("%s inverse(forward(x)) = %lld x: %s\n", kName, (long long)n, fails ? "FAIL" : "PASS");
        all_pass &= fails == 0;
    }

    // 5. host writes while busy are ignored
    {
        auto x = rand_poly();
        load(x);
        check_latency(run(false, true));
        auto hw = unload();
        auto ref = x;
        ref_fwd(ref);
        int fails = 0;
        for (int i = 0; i < 256; i++)
            if (hw[i] != mod(ref[i])) fails++;
        printf("%s host write while busy ignored: %s\n", kName, fails ? "FAIL" : "PASS");
        all_pass &= fails == 0;
    }

    // 6. latency
    printf("%s latency: %d cycles for every transform: %s\n", kName, latency, lat_fail ? "FAIL" : "PASS");
    all_pass &= lat_fail == 0 && latency > 0;
    printf("CYCLES %s %d\n", kName, latency);
    printf("%s overall: %s\n", kName, all_pass ? "PASS" : "FAIL");
    delete tb;
    return all_pass ? 0 : 1;
}
