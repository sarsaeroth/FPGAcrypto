// Testbench for designs/rsa_blind.v: blinded RSA decryption m = c^d mod n.
//
// 1. The 64 toy-RSA vectors from testbenches/rsa_vectors.h (expected m from Python
//    pow(), each with a blinding factor r with gcd(r, n) = 1; make rsa_vectors),
//    starting with the known answer n = 3233, d = 2753, c = 2790 -> m = 65.
// 2. Non-invertible r (beads fpga-k06): multiples of 61 or 53 for n = 3233, r = 0,
//    r = n and r = 2n. Must finish with done = 1, error = 1 and m = 0.
// 3. Timing vs d (beads fpga-8y5): with n, e, r and c fixed, d of very different
//    Hamming weight and length must give the same latency.
// All runs are back to back without reset, and the inputs are overwritten right
// after start (the core must capture them).
#include "Vrsa_blind.h"
#include "verilated.h"
#include "rsa_vectors.h"
#include <cstdio>
#include <cstdint>

static void tick(Vrsa_blind *tb) {
    tb->clk = 0;
    tb->eval();
    tb->clk = 1;
    tb->eval();
}

// One decryption. Returns the cycle count from start to done.
static int run(Vrsa_blind *tb, uint32_t n, uint32_t e, uint32_t d, uint32_t c, uint32_t r) {
    tb->n = n;
    tb->e = e;
    tb->d = d;
    tb->c = c;
    tb->rand_r = r;
    tb->start = 1;
    tick(tb);
    tb->start = 0;
    tb->n = 0xffffffffu;
    tb->e = 3;
    tb->d = 0x5a5a5a5au;
    tb->c = 12345;
    tb->rand_r = 61;
    int cycles = 0;
    while (cycles < 10000) {
        tick(tb);
        cycles++;
        if (tb->done) break;
    }
    return cycles;
}

int main(int argc, char **argv) {
    Verilated::commandArgs(argc, argv);
    Vrsa_blind *tb = new Vrsa_blind;

    tb->clk = 0;
    tb->rst_n = 0;
    tb->start = 0;
    tick(tb);
    tick(tb);
    tb->rst_n = 1;
    tick(tb);

    bool all_pass = true;

    // 1. Decryption vectors
    int failures = 0;
    int min_cycles = 1 << 30, max_cycles = 0;
    for (int v = 0; v < kNumRsaVectors; v++) {
        const RsaVector &x = kRsaVectors[v];
        const int cycles = run(tb, x.n, x.e, x.d, x.c, x.r);
        const bool pass = tb->done && !tb->error && tb->m == x.m;
        if (cycles < min_cycles) min_cycles = cycles;
        if (cycles > max_cycles) max_cycles = cycles;
        if (v == 0) {
            printf("RSA Blind known answer (n=3233, d=2753, c=2790, r=%u): %s (m=%u, expected %u, %d cycles)\n",
                   x.r, pass ? "PASS" : "FAIL", tb->m, x.m, cycles);
        }
        if (!pass && failures++ < 5) {
            printf("  vector %d: n=%u d=%u c=%u r=%u: m=%u error=%d, expected %u (Python pow)\n", v, x.n, x.d, x.c,
                   x.r, tb->m, tb->error, x.m);
        }
    }
    printf("RSA Blind: %d decryption vectors vs Python pow(), inputs changed after start: %s\n", kNumRsaVectors,
           failures ? "FAIL" : "PASS");
    all_pass &= failures == 0;

    // 2. Non-invertible blinding factors (n = 3233 = 61 * 53), interleaved with good runs
    const uint32_t bad_r[] = {61, 53, 122, 0, 3233, 6466};
    int bad_fail = 0;
    for (uint32_t r : bad_r) {
        run(tb, 3233, 17, 2753, 2790, r);
        const bool pass = tb->done && tb->error && tb->m == 0;
        if (!pass) {
            bad_fail++;
            printf("  r=%u: m=%u error=%d, expected error\n", r, tb->m, tb->error);
        }
        run(tb, 3233, 17, 2753, 2790, 7);
        if (!(tb->done && !tb->error && tb->m == 65)) {
            bad_fail++;
            printf("  good run after r=%u: m=%u error=%d, expected 65\n", r, tb->m, tb->error);
        }
    }
    printf("RSA Blind non-invertible r (61, 53, 122, 0, n, 2n) -> error, no sticky error: %s\n",
           bad_fail ? "FAIL" : "PASS");
    all_pass &= bad_fail == 0;

    // Edge cases (beads fpga-5c9): n = 1 gives 0 (Python pow(c, d, 1) == 0), n = 0 has no
    // answer (error = 1, m = 0), and a normal run afterwards must clear the error.
    struct Edge { uint32_t n, e, d, c, r, m; bool error; };
    const Edge edges[] = {{1, 17, 2753, 5, 7, 0, false}, {1, 0, 0, 5, 7, 0, false},
                          {0, 17, 2753, 2790, 7, 0, true}, {0, 17, 2753, 2790, 1, 0, true},
                          {3233, 17, 2753, 2790, 7, 65, false}};
    int edge_fail = 0;
    for (const Edge &x : edges) {
        run(tb, x.n, x.e, x.d, x.c, x.r);
        if (!tb->done || tb->m != x.m || tb->error != x.error) {
            edge_fail++;
            printf("  n=%u d=%u c=%u r=%u: m=%u error=%d, expected m=%u error=%d\n", x.n, x.d, x.c, x.r, tb->m,
                   tb->error, x.m, x.error);
        }
    }
    printf("RSA Blind edge cases (n=1, n=0 -> error, then a normal run): %s\n", edge_fail ? "FAIL" : "PASS");
    all_pass &= edge_fail == 0;

    // 3. Latency must not depend on d (only timing is checked here, not the value)
    const uint32_t ds[] = {1, 2753, 0x80000000u, 0xffffffffu, 0x55555555u};
    int first = -1;
    bool constant = true;
    for (uint32_t d : ds) {
        const int cycles = run(tb, 3233, 17, d, 2790, 7);
        if (first < 0) first = cycles;
        else if (cycles != first) constant = false;
    }
    printf("RSA Blind latency independent of d (5 exponents, fixed n, e, r, c): %s (%d cycles)\n",
           constant ? "PASS" : "FAIL", first);
    all_pass &= constant;

    // The latency does not depend on d (checked above) but does depend on the public
    // n and e and on r (extended Euclid for r^-1, square-and-multiply for r^e).
    printf("CYCLES rsa_blind %d %d\n", min_cycles, max_cycles);

    printf("RSA Blind overall: %s\n", all_pass ? "PASS" : "FAIL");

    delete tb;
    return all_pass ? 0 : 1;
}
