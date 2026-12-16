// Testbench for designs/ntt_bf.v (NTT butterfly, CT and GS modes).
// Built twice by the Makefile: NTT_Q=3329 (ML-KEM) and NTT_Q=8380417 (ML-DSA).
//
// The reference is plain 64-bit C++ '%' arithmetic, independent of the RTL's
// Barrett reduction. Tests:
//   1. Corner values (0, 1, 2, Q-2, Q-1, Q/2) for a, b and zeta, both modes
//   2. Random butterflies streamed back to back, one per cycle
//   3. Random gaps in in_valid: out_valid and results follow exactly kLatency cycles later,
//      and outputs hold while idle
//   4. Latency: exactly kLatency (4) cycles, one butterfly accepted per cycle
#include "Vntt_bf.h"
#include "verilated.h"
#include <cstdio>
#include <cstdint>
#include <random>
#include <vector>

#ifndef NTT_Q
#error "define NTT_Q"
#endif
static const uint64_t Q = NTT_Q;
// Must match the design names used by `make synth` (scripts/synth_report.py joins on it)
static const char *kName = Q == 3329 ? "ntt_mlkem" : Q == 8380417 ? "ntt_mldsa" : "ntt_bf";
static const int kLatency = 4;  // must match the pipeline depth in designs/ntt_bf.v
static const int kRandom = 500000;

struct Bf { uint32_t mode, a, b, zeta; };

static void ref(const Bf &v, uint32_t &a_out, uint32_t &b_out) {
    const uint64_t a = v.a, b = v.b, z = v.zeta;
    if (v.mode == 0) {           // Cooley-Tukey
        const uint64_t t = (z * b) % Q;
        a_out = static_cast<uint32_t>((a + t) % Q);
        b_out = static_cast<uint32_t>((a + Q - t) % Q);
    } else {                     // Gentleman-Sande
        a_out = static_cast<uint32_t>((a + b) % Q);
        b_out = static_cast<uint32_t>((((a + Q - b) % Q) * z) % Q);
    }
}

static void tick(Vntt_bf *tb) {
    tb->clk = 0;
    tb->eval();
    tb->clk = 1;
    tb->eval();
}

static void drive(Vntt_bf *tb, const Bf &v) {
    tb->in_valid = 1;
    tb->mode = v.mode;
    tb->a = v.a;
    tb->b = v.b;
    tb->zeta = v.zeta;
}

// Streams vectors one per cycle and checks each result kLatency cycles later.
static int stream(Vntt_bf *tb, const std::vector<Bf> &vs, const char *name) {
    int fails = 0;
    // Output for vs[j] is visible right after the tick at i = j + kLatency - 1.
    for (size_t i = 0; i + 1 < vs.size() + kLatency; i++) {
        if (i < vs.size()) drive(tb, vs[i]);
        else tb->in_valid = 0;
        tick(tb);
        if (i + 1 >= static_cast<size_t>(kLatency)) {
            const Bf &v = vs[i + 1 - kLatency];
            uint32_t ea, eb;
            ref(v, ea, eb);
            if (!tb->out_valid || tb->a_out != ea || tb->b_out != eb) {
                if (fails < 5) {
                    printf("  %s mismatch: mode=%u a=%u b=%u zeta=%u -> (%u,%u) valid=%d, expected (%u,%u)\n",
                           name, v.mode, v.a, v.b, v.zeta, tb->a_out, tb->b_out, tb->out_valid, ea, eb);
                }
                fails++;
            }
        }
    }
    return fails;
}

int main(int argc, char **argv) {
    Verilated::commandArgs(argc, argv);
    Vntt_bf *tb = new Vntt_bf;
    bool all_pass = true;

    tb->clk = 0;
    tb->in_valid = 0;
    tb->rst_n = 0;
    tick(tb);
    tick(tb);
    tb->rst_n = 1;
    tick(tb);

    // 1. Corners
    const uint32_t corner[] = {0, 1, 2, static_cast<uint32_t>(Q / 2),
                               static_cast<uint32_t>(Q - 2), static_cast<uint32_t>(Q - 1)};
    std::vector<Bf> cv;
    for (uint32_t m = 0; m < 2; m++)
        for (uint32_t a : corner)
            for (uint32_t b : corner)
                for (uint32_t z : corner) cv.push_back({m, a, b, z});
    int f1 = stream(tb, cv, "corner");
    printf("NTT q=%llu corners (%zu): %s\n", (unsigned long long)Q, cv.size(), f1 ? "FAIL" : "PASS");
    all_pass &= f1 == 0;

    // 2. Random, back to back
    std::mt19937_64 rng(5810);
    std::vector<Bf> rv(kRandom);
    for (auto &v : rv) {
        v = {static_cast<uint32_t>(rng() & 1), static_cast<uint32_t>(rng() % Q),
             static_cast<uint32_t>(rng() % Q), static_cast<uint32_t>(rng() % Q)};
    }
    int f2 = stream(tb, rv, "random");
    printf("NTT q=%llu random streamed (%d): %s\n", (unsigned long long)Q, kRandom, f2 ? "FAIL" : "PASS");
    all_pass &= f2 == 0;

    // 3. Random gaps: in_valid is low about 1 cycle in 3. Input cycle j's result (if
    //    valid) must appear after the tick at j + kLatency - 1. Outputs must hold while
    //    out_valid is low.
    const int kGapCycles = 20000;
    std::vector<int> vin(kGapCycles);
    std::vector<Bf> bin(kGapCycles);
    int f3 = 0;
    uint32_t last_a = tb->a_out, last_b = tb->b_out;
    for (int i = 0; i + 1 < kGapCycles + kLatency; i++) {
        if (i < kGapCycles) {
            vin[i] = (rng() % 3) != 0;
            bin[i] = {static_cast<uint32_t>(rng() & 1), static_cast<uint32_t>(rng() % Q),
                      static_cast<uint32_t>(rng() % Q), static_cast<uint32_t>(rng() % Q)};
            drive(tb, bin[i]);
            tb->in_valid = vin[i];
        } else {
            tb->in_valid = 0;
        }
        tick(tb);
        const int j = i + 1 - kLatency;
        if (j < 0) continue;
        bool ok;
        if (vin[j]) {
            uint32_t ea, eb;
            ref(bin[j], ea, eb);
            ok = tb->out_valid && tb->a_out == ea && tb->b_out == eb;
            last_a = tb->a_out;
            last_b = tb->b_out;
        } else {
            ok = !tb->out_valid && tb->a_out == last_a && tb->b_out == last_b;
        }
        if (!ok && f3++ < 5) {
            printf("  gap test cycle %d (valid=%d): out_valid=%d (%u,%u)\n", j, vin[j], tb->out_valid,
                   tb->a_out, tb->b_out);
        }
    }
    printf("NTT q=%llu random gaps in in_valid (%d cycles): %s\n", (unsigned long long)Q, kGapCycles,
           f3 ? "FAIL" : "PASS");
    all_pass &= f3 == 0;

    printf("CYCLES %s %d\n", kName, kLatency);
    // Issue interval: the streaming test (section 2) checks one new butterfly per cycle.
    printf("ISSUE %s 1\n", kName);
    printf("NTT q=%llu overall: %s\n", (unsigned long long)Q, all_pass ? "PASS" : "FAIL");
    delete tb;
    return all_pass ? 0 : 1;
}
