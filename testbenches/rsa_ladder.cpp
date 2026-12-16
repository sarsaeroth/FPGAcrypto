// Testbench for designs/rsa_ladder.v: RSA decryption m = c^d mod n (Montgomery ladder).
//
// Runs the 64 toy-RSA vectors from testbenches/rsa_vectors.h (expected m from Python
// pow(); make rsa_vectors) back to back without reset, starting with the project's
// known-answer key: n = 3233, d = 2753, c = 2790 -> m = 65. Inputs are overwritten
// right after start (the core must capture them). The latency must be the same for
// every vector: the ladder's timing must not depend on d or c.
#include "Vrsa_ladder.h"
#include "verilated.h"
#include "rsa_vectors.h"
#include <cstdio>
#include <cstdint>

static void tick(Vrsa_ladder *tb) {
    tb->clk = 0;
    tb->eval();
    tb->clk = 1;
    tb->eval();
}

int main(int argc, char **argv) {
    Verilated::commandArgs(argc, argv);
    Vrsa_ladder *tb = new Vrsa_ladder;

    tb->clk = 0;
    tb->rst_n = 0;
    tb->start = 0;
    tick(tb);
    tick(tb);
    tb->rst_n = 1;
    tick(tb);

    int failures = 0;
    int latency = -1;
    bool constant = true;
    for (int v = 0; v < kNumRsaVectors; v++) {
        const RsaVector &x = kRsaVectors[v];
        tb->n = x.n;
        tb->d = x.d;
        tb->c = x.c;
        tb->start = 1;
        tick(tb);
        tb->start = 0;
        tb->n = 0xffffffffu;
        tb->d = 0x5a5a5a5au;
        tb->c = 12345;

        int cycles = 0;
        while (cycles < 10000) {
            tick(tb);
            cycles++;
            if (tb->done) break;
        }
        if (latency < 0) latency = cycles;
        else if (cycles != latency) constant = false;

        const bool pass = tb->done && !tb->error && tb->m == x.m;
        if (v == 0) {
            printf("RSA Ladder known answer (n=3233, d=2753, c=2790): %s (m=%u, expected %u, %d cycles)\n",
                   pass ? "PASS" : "FAIL", tb->m, x.m, cycles);
        }
        if (!pass && failures++ < 5) {
            printf("  vector %d: n=%u d=%u c=%u: m=%u, expected %u (Python pow)\n", v, x.n, x.d, x.c, tb->m, x.m);
        }
    }
    printf("RSA Ladder: %d decryption vectors vs Python pow(), inputs changed after start: %s\n",
           kNumRsaVectors, failures ? "FAIL" : "PASS");
    printf("RSA Ladder constant latency across d and c: %s (%d cycles)\n", constant ? "PASS" : "FAIL", latency);

    // Edge cases (beads fpga-5c9): n = 1 gives 0 for any d (Python pow(c, d, 1) == 0), d = 0
    // gives 1 for n > 1, and n = 0 has no answer: error = 1, m = 0, after the usual latency.
    // A normal run afterwards must clear the error.
    struct Edge { uint32_t n, d, c, m; bool error; };
    const Edge edges[] = {{1, 0, 5, 0, false}, {1, 2753, 5, 0, false}, {3233, 0, 2790, 1, false},
                          {0, 2753, 2790, 0, true}, {3233, 2753, 2790, 65, false}};
    int edge_fail = 0;
    for (const Edge &x : edges) {
        tb->n = x.n;
        tb->d = x.d;
        tb->c = x.c;
        tb->start = 1;
        tick(tb);
        tb->start = 0;
        int cycles = 0;
        while (cycles < 10000 && !tb->done) {
            tick(tb);
            cycles++;
        }
        if (!tb->done || tb->m != x.m || tb->error != x.error || cycles != latency) {
            edge_fail++;
            printf("  n=%u d=%u c=%u: m=%u error=%d (%d cycles), expected m=%u error=%d (%d cycles)\n", x.n, x.d,
                   x.c, tb->m, tb->error, cycles, x.m, x.error, latency);
        }
    }
    printf("RSA Ladder edge cases (n=1, d=0, n=0 -> error, then a normal run): %s\n", edge_fail ? "FAIL" : "PASS");

    const bool all_pass = failures == 0 && constant && edge_fail == 0;
    printf("CYCLES rsa_ladder %d\n", latency);
    printf("RSA Ladder overall: %s\n", all_pass ? "PASS" : "FAIL");

    delete tb;
    return all_pass ? 0 : 1;
}
