// Testbench for designs/pwm.v (pointwise multiplication unit, beads fpga-6n1.4).
// Built twice by the Makefile: PWM_KEM=1 (ML-KEM base multiplication, q = 3329) and
// PWM_KEM=0 (ML-DSA, q = 8380417).
//
// Expected values come from the pq-crystals reference code, linked in: basemul() with
// zetas[64 + idx] from third_party/kyber/ref/ntt.c, and montgomery_reduce() from
// third_party/dilithium/ref/reduce.c, made canonical here. Tests:
//   1. Corner coefficients (0, +-1, +-(q-1), +-q/2) in every field
//   2. Random operations streamed back to back, one per cycle, every root index
//   3. Random gaps in in_valid: out_valid and results follow exactly kLatency cycles later
#include "Vpwm.h"
#include "verilated.h"
#include <cstdint>
#include <cstdio>
#include <random>
#include <vector>

#if PWM_KEM
// Verilator compiles the reference .c files as C++, so no extern "C"
#include "params.h"
#include "ntt.h"
static const int64_t kQ = 3329;
static const char *kName = "pwm_mlkem";
static const int kLatency = 9;
static const int kFields = 4;
static const int kBits = 16;
#else
#include "params.h"
#include "reduce.h"
static const int64_t kQ = 8380417;
static const char *kName = "pwm_mldsa";
static const int kLatency = 5;
static const int kFields = 2;
static const int kBits = 32;
#endif
static const int kRandom = 200000;

struct Op { uint32_t idx; int32_t a[4], b[4]; };

static uint64_t pack(const int32_t *v) {
    uint64_t w = 0;
    for (int i = 0; i < kFields; i++) {
        const uint64_t m = (kBits == 64) ? ~0ull : ((1ull << kBits) - 1);
        w |= (static_cast<uint64_t>(static_cast<uint32_t>(v[i])) & m) << (kBits * i);
    }
    return w;
}

static uint32_t canon(int64_t v) { return static_cast<uint32_t>(((v % kQ) + kQ) % kQ); }

static uint64_t ref(const Op &o) {
    int32_t c[4] = {0, 0, 0, 0};
#if PWM_KEM
    int16_t a[4], b[4], r[4];
    for (int i = 0; i < 4; i++) { a[i] = static_cast<int16_t>(o.a[i]); b[i] = static_cast<int16_t>(o.b[i]); }
    basemul(&r[0], &a[0], &b[0], zetas[64 + o.idx]);
    basemul(&r[2], &a[2], &b[2], static_cast<int16_t>(-zetas[64 + o.idx]));
    for (int i = 0; i < 4; i++) c[i] = static_cast<int32_t>(canon(r[i]));
#else
    for (int i = 0; i < 2; i++)
        c[i] = static_cast<int32_t>(canon(montgomery_reduce(static_cast<int64_t>(o.a[i]) * o.b[i])));
#endif
    return pack(c);
}

static void tick(Vpwm *tb) {
    tb->clk = 0;
    tb->eval();
    tb->clk = 1;
    tb->eval();
}

static void drive(Vpwm *tb, const Op &o) {
    tb->in_valid = 1;
    tb->idx = o.idx;
    tb->x = pack(o.a);
    tb->y = pack(o.b);
}

// Feeds ops (valid[i] says whether cycle i carries one) and checks each result kLatency
// cycles later.
static int run(Vpwm *tb, const std::vector<Op> &ops, const std::vector<int> &valid, const char *what) {
    int fails = 0;
    const int n = static_cast<int>(ops.size());
    for (int i = 0; i + 1 < n + kLatency; i++) {
        if (i < n) {
            drive(tb, ops[i]);
            tb->in_valid = valid[i];
        } else {
            tb->in_valid = 0;
        }
        tick(tb);
        const int j = i + 1 - kLatency;
        if (j < 0) continue;
        bool ok = tb->out_valid == valid[j];
        if (valid[j]) ok = ok && tb->r == ref(ops[j]);
        if (!ok && fails++ < 5) {
            printf("  %s op %d (valid %d): out_valid=%d r=%016llx expected %016llx\n", what, j, valid[j],
                   tb->out_valid, (unsigned long long)tb->r, (unsigned long long)ref(ops[j]));
        }
    }
    return fails;
}

int main(int argc, char **argv) {
    Verilated::commandArgs(argc, argv);
    Vpwm *tb = new Vpwm;
    bool all_pass = true;
    tb->clk = 0;
    tb->in_valid = 0;
    tb->rst_n = 0;
    tick(tb);
    tick(tb);
    tb->rst_n = 1;
    tick(tb);

    std::mt19937_64 rng(5810);
    auto coef = [&]() { return static_cast<int32_t>(static_cast<int64_t>(rng() % (2 * kQ - 1)) - (kQ - 1)); };

    // 1. Corners
    const int32_t corner[] = {0, 1, -1, static_cast<int32_t>(kQ - 1), static_cast<int32_t>(1 - kQ),
                              static_cast<int32_t>(kQ / 2), static_cast<int32_t>(-kQ / 2)};
    std::vector<Op> cv;
    for (int32_t u : corner)
        for (int32_t v : corner)
            for (int f = 0; f < kFields; f++) {
                Op o{static_cast<uint32_t>(rng() % 64), {0, 0, 0, 0}, {0, 0, 0, 0}};
                for (int g = 0; g < kFields; g++) { o.a[g] = u; o.b[g] = corner[(f + g) % 7]; }
                o.b[f] = v;
                cv.push_back(o);
            }
    int f1 = run(tb, cv, std::vector<int>(cv.size(), 1), "corner");
    printf("%s corners (%zu): %s\n", kName, cv.size(), f1 ? "FAIL" : "PASS");
    all_pass &= f1 == 0;

    // 2. Random, back to back
    std::vector<Op> rv(kRandom);
    for (int i = 0; i < kRandom; i++) {
        rv[i].idx = static_cast<uint32_t>(i % 64);
        for (int g = 0; g < 4; g++) { rv[i].a[g] = g < kFields ? coef() : 0; rv[i].b[g] = g < kFields ? coef() : 0; }
    }
    int f2 = run(tb, rv, std::vector<int>(rv.size(), 1), "random");
    printf("%s random streamed (%d): %s\n", kName, kRandom, f2 ? "FAIL" : "PASS");
    all_pass &= f2 == 0;

    // 3. Random gaps (in_valid low about 1 cycle in 3)
    std::vector<Op> gv(20000);
    std::vector<int> gvalid(gv.size());
    for (size_t i = 0; i < gv.size(); i++) {
        gv[i].idx = static_cast<uint32_t>(rng() % 64);
        for (int g = 0; g < 4; g++) { gv[i].a[g] = g < kFields ? coef() : 0; gv[i].b[g] = g < kFields ? coef() : 0; }
        gvalid[i] = (rng() % 3) != 0;
    }
    int f3 = run(tb, gv, gvalid, "gaps");
    printf("%s random gaps in in_valid (%zu cycles): %s\n", kName, gv.size(), f3 ? "FAIL" : "PASS");
    all_pass &= f3 == 0;

    printf("CYCLES %s %d\n", kName, kLatency);
    // Issue interval: section 2 checks one new operation per cycle.
    printf("ISSUE %s 1\n", kName);
    printf("%s overall: %s\n", kName, all_pass ? "PASS" : "FAIL");
    delete tb;
    return all_pass ? 0 : 1;
}
