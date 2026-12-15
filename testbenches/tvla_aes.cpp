// Simulated first-order leakage assessment (TVLA, fixed-vs-random Welch t-test) for the
// AES variants (beads fpga-aq3).
//
// Leakage model: noiseless Hamming distance. Every cycle, for every internal signal of the
// design (registers, nets and memories; built with --public-flat-rw), the number of bits
// that changed since the previous cycle is one sample point (signal, cycle). The sum over
// all signals is one more point per cycle ("<total>").
//
// Each trace encrypts under the fixed FIPS-197 key. A random bit puts the trace in the
// "fixed" group (FIPS plaintext) or the "random" group (random plaintext). Countermeasure
// randomness is fresh and uniform per trace: masks (aes_mask) and fake keys (aes_hiding).
// The designs have no RNG; this harness plays the TRNG.
//
// As in Goodwill et al. (NIST NIAT 2011), traces alternate between two independent sets,
// and a point counts as leaking only if |t| > 4.5 in both sets with the same sign.
//
// The window starts after the inputs are applied, and the top-level ports are not
// sample points: the interface carries unmasked plaintext and the (public) ciphertext
// for every variant, which this test would trivially flag. The test therefore asks
// whether the core's internals leak beyond its interface.
//
// Usage: Vtvla_<variant> <expect: leak|clean> [traces] [seed]
#include "Vaes.h"
#include "verilated.h"
#include "verilated_syms.h"
#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#if defined(TVLA_FIXED_MASK)  // control: aes_mask with the same mask on every trace
#define TVLA_MASK
static const char *kDesign = "aes_mask (fixed mask)";
#elif defined(TVLA_MASK)
static const char *kDesign = "aes_mask";
#elif defined(TVLA_HIDING)
static const char *kDesign = "aes_hiding";
#elif defined(TVLA_FAULT)
static const char *kDesign = "aes_fault";
#else
static const char *kDesign = "aes_basic";
#endif

static const uint32_t kKey[4] = {0x09cf4f3c, 0xabf71588, 0x28aed2a6, 0x2b7e1516};
static const uint32_t kPt[4] = {0xe0370734, 0x313198a2, 0x885a308d, 0x3243f6a8};
static const uint32_t kCt[4] = {0x196a0b32, 0xdc118597, 0x02dc09fb, 0x3925841d};
static const double kThreshold = 4.5;

static uint64_t g_rng;
static uint64_t rng64() {  // splitmix64
    uint64_t z = (g_rng += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}
static uint32_t rng32() { return (uint32_t)rng64(); }

static void tick(Vaes *tb) {
    tb->clk = 0;
    tb->eval();
    tb->clk = 1;
    tb->eval();
}

struct Signal {
    std::string name;
    const uint8_t *data;
    size_t bytes;
    size_t offset;  // into the snapshot buffer, 8-byte aligned
};

// Welford accumulator for one sample point in one (set, group).
struct Acc {
    double n = 0, mean = 0, m2 = 0;
    void add(double x) {
        n += 1;
        double d = x - mean;
        mean += d / n;
        m2 += d * (x - mean);
    }
    double var() const { return n > 1 ? m2 / (n - 1) : 0; }
};

static double welch_t(const Acc &a, const Acc &b) {
    double se2 = a.var() / a.n + b.var() / b.n;
    double diff = a.mean - b.mean;
    if (se2 <= 0) {
        // Noiseless simulation: zero variance in both groups. Equal means carry no
        // information; different means are a perfect distinguisher.
        if (std::fabs(diff) < 1e-12) return 0;
        return diff > 0 ? 1e9 : -1e9;
    }
    return diff / std::sqrt(se2);
}

static void format_t(double t, char *buf) {
    if (std::fabs(t) >= 1e9) snprintf(buf, 32, "%sinf", t < 0 ? "-" : "");
    else snprintf(buf, 32, "%.1f", t);
}

// Internal signals: every non-parameter variable, except the ports of the top module.
static std::vector<Signal> collect_signals(size_t *total_bytes) {
    std::vector<Signal> sigs;
    size_t off = 0;
    const VerilatedScopeNameMap *scopes = Verilated::scopeNameMap();
    // Port names, from the TOP scope (inside `aes`, an output reg is not tagged as a port).
    std::vector<std::string> ports;
    for (const auto &sp : *scopes) {
        std::string scope = sp.first;
        if ((scope == "TOP" || scope == "TOP.TOP") && sp.second->varsp())
            for (const auto &vp : *sp.second->varsp()) ports.push_back(vp.first);
    }
    for (const auto &sp : *scopes) {
        std::string scope = sp.first;
        if (scope.compare(0, 4, "TOP.") == 0) scope = scope.substr(4);
        const VerilatedVarNameMap *vars = sp.second->varsp();
        if (!vars || scope == "TOP") continue;  // the TOP scope holds only port copies
        bool top = scope == "aes";
        for (const auto &vp : *vars) {
            const VerilatedVar &v = vp.second;
            if (v.isParam() || !v.datap()) continue;
            int dir = v.vldir();
            if (top && (dir == VLVD_IN || dir == VLVD_OUT || dir == VLVD_INOUT)) continue;
            if (top && std::find(ports.begin(), ports.end(), vp.first) != ports.end()) continue;
            size_t bytes = v.totalSize();
            if (bytes == 0) continue;
            Signal s;
            s.name = scope + "." + vp.first;
            s.data = static_cast<const uint8_t *>(v.datap());
            s.bytes = bytes;
            s.offset = off;
            off += (bytes + 7) & ~size_t(7);
            sigs.push_back(s);
        }
    }
    *total_bytes = off;
    return sigs;
}

static void snapshot(const std::vector<Signal> &sigs, std::vector<uint64_t> &buf) {
    uint8_t *base = reinterpret_cast<uint8_t *>(buf.data());
    for (const Signal &s : sigs) memcpy(base + s.offset, s.data, s.bytes);
}

static int hd(const Signal &s, const std::vector<uint64_t> &a, const std::vector<uint64_t> &b) {
    size_t w0 = s.offset / 8, nw = (s.bytes + 7) / 8;
    int h = 0;
    for (size_t i = 0; i < nw; i++) h += __builtin_popcountll(a[w0 + i] ^ b[w0 + i]);
    return h;
}

static void set_inputs(Vaes *tb, const uint32_t pt[4]) {
    for (int i = 0; i < 4; i++) {
        tb->key[i] = kKey[i];
        tb->plaintext[i] = pt[i];
    }
#if defined(TVLA_FIXED_MASK)
    tb->mask = 0x6d2c;
#elif defined(TVLA_MASK)
    tb->mask = (uint16_t)rng32();
#elif defined(TVLA_HIDING)
    for (int i = 0; i < 4; i++) tb->fake_key[i] = rng32();
#elif defined(TVLA_FAULT)
    for (int i = 0; i < 4; i++) {
        tb->fault_inject[i] = 0;
        tb->fault_key[i] = 0;
    }
    tb->fault_round = 0;
#endif
}

int main(int argc, char **argv) {
    if (argc < 2 || (strcmp(argv[1], "leak") && strcmp(argv[1], "clean"))) {
        fprintf(stderr, "usage: %s leak|clean [traces] [seed]\n", argv[0]);
        return 2;
    }
    bool expect_leak = !strcmp(argv[1], "leak");
    int traces = argc > 2 ? atoi(argv[2]) : 20000;
    g_rng = argc > 3 ? strtoull(argv[3], nullptr, 0) : 0x5eed5eedULL;
    Verilated::commandArgs(argc, argv);
    Vaes *tb = new Vaes;

    size_t total_bytes = 0;
    std::vector<Signal> sigs = collect_signals(&total_bytes);
    std::vector<uint64_t> prev(total_bytes / 8 + 1, 0), cur(total_bytes / 8 + 1, 0);

    // Reset, then measure the latency once (it is constant for every variant).
    tb->rst_n = 0;
    tb->start = 0;
    set_inputs(tb, kPt);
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
        printf("%s TVLA: core never became ready\n", kDesign);
        return 1;
    }
    const int window = latency + 1;  // the start edge plus `latency` cycles
    const size_t nsig = sigs.size() + 1;  // + <total>
    const size_t npoints = nsig * window;
    std::vector<Acc> acc(npoints * 4);  // [set][group][point]
    auto A = [&](int set, int grp, size_t p) -> Acc & { return acc[(set * 2 + grp) * npoints + p]; };

    int bad_runs = 0;
    for (int t = 0; t < traces; t++) {
        int set = t & 1;
        int grp = rng32() & 1;  // 0 = fixed, 1 = random
        uint32_t pt[4];
        for (int i = 0; i < 4; i++) pt[i] = grp ? rng32() : kPt[i];
        set_inputs(tb, pt);
        tb->clk = 0;
        tb->eval();
        snapshot(sigs, prev);
        tb->start = 1;
        for (int c = 0; c < window; c++) {
            tick(tb);
            tb->start = 0;
            snapshot(sigs, cur);
            int total = 0;
            for (size_t s = 0; s < sigs.size(); s++) {
                int h = hd(sigs[s], prev, cur);
                total += h;
                A(set, grp, s * window + c).add(h);
            }
            A(set, grp, sigs.size() * window + c).add(total);
            std::swap(prev, cur);
        }
        bool ok = tb->ready;
        if (!grp)
            for (int i = 0; i < 4; i++) ok = ok && tb->ciphertext[i] == kCt[i];
        if (!ok) bad_runs++;
    }

    struct Hit {
        std::string name;
        int cycle;
        double t0, t1;
    };
    std::vector<Hit> hits;
    double max_t = 0;
    for (size_t p = 0; p < npoints; p++) {
        double t0 = welch_t(A(0, 0, p), A(0, 1, p));
        double t1 = welch_t(A(1, 0, p), A(1, 1, p));
        max_t = std::max(max_t, std::min(std::fabs(t0), std::fabs(t1)));
        if (std::fabs(t0) > kThreshold && std::fabs(t1) > kThreshold && (t0 > 0) == (t1 > 0)) {
            size_t s = p / window;
            hits.push_back({s < sigs.size() ? sigs[s].name : "<total>", (int)(p % window), t0, t1});
        }
    }
    std::sort(hits.begin(), hits.end(), [](const Hit &a, const Hit &b) {
        return std::min(std::fabs(a.t0), std::fabs(a.t1)) > std::min(std::fabs(b.t0), std::fabs(b.t1));
    });

    printf("%s TVLA: %d traces, %zu signals x %d cycles = %zu points, %zu leaking (|t| > %.1f in both sets)\n",
           kDesign, traces, nsig, window, npoints, hits.size(), kThreshold);
    for (size_t i = 0; i < hits.size() && i < 8; i++) {
        const Hit &h = hits[i];
        char b0[32], b1[32];
        format_t(h.t0, b0);
        format_t(h.t1, b1);
        printf("  cycle %3d  %-40s t = %s / %s\n", h.cycle, h.name.c_str(), b0, b1);
    }
    if (bad_runs) printf("  %d runs did not finish or gave a wrong fixed-group ciphertext\n", bad_runs);

    bool leaks = !hits.empty();
    bool pass = !bad_runs && leaks == expect_leak;
    printf("%s TVLA: %s (expected %s): %s\n", kDesign, leaks ? "LEAKS" : "no first-order leakage detected",
           expect_leak ? "leak" : "clean", pass ? "PASS" : "FAIL");
    delete tb;
    return pass ? 0 : 1;
}
