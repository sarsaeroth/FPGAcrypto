// Testbench for designs/rsa_basic.v: unprotected square-and-multiply modexp.
//
// 1. Known answer: n = 3233, e = 17, message 65 -> 2790.
// 2. The 64 toy-RSA vectors from testbenches/rsa_vectors.h (Python pow(); make
//    rsa_vectors), used both ways: encryption m^e = c and decryption c^d = m.
// Runs are back to back without reset, with inputs overwritten right after start.
// A run that never raises done is reported as a timeout, separately from a wrong value.
// The latency depends on the exponent by design (this is the leaky baseline), so the
// CYCLES line gives the observed min and max.
#include "Vrsa_basic.h"
#include "verilated.h"
#include "rsa_vectors.h"
#include <cstdio>
#include <cstdint>

static const int kMaxCycles = 10000;

static void tick(Vrsa_basic *tb) {
    tb->clk = 0;
    tb->eval();
    tb->clk = 1;
    tb->eval();
}

// Returns the cycle count, or -1 on timeout.
static int run(Vrsa_basic *tb, uint32_t n, uint32_t exp, uint32_t base) {
    tb->n = n;
    tb->e = exp;
    tb->message = base;
    tb->start = 1;
    tick(tb);
    tb->start = 0;
    tb->n = 0xffffffffu;
    tb->e = 0x5a5a5a5au;
    tb->message = 12345;
    for (int cycles = 1; cycles <= kMaxCycles; cycles++) {
        tick(tb);
        if (tb->done) return cycles;
    }
    return -1;
}

int main(int argc, char **argv) {
    Verilated::commandArgs(argc, argv);
    Vrsa_basic *tb = new Vrsa_basic;

    tb->clk = 0;
    tb->rst_n = 0;
    tb->start = 0;
    tick(tb);
    tick(tb);
    tb->rst_n = 1;
    tick(tb);

    bool all_pass = true;

    const int kat_cycles = run(tb, 3233, 17, 65);
    const bool kat = kat_cycles > 0 && tb->cipher == 2790;
    printf("RSA known answer (n=3233, e=17, m=65): %s (cipher=%u, expected 2790, %d cycles)\n",
           kat ? "PASS" : (kat_cycles < 0 ? "TIMEOUT" : "FAIL"), tb->cipher, kat_cycles);
    all_pass &= kat;

    int wrong = 0, timeouts = 0;
    int min_cycles = kat_cycles, max_cycles = kat_cycles;
    for (int v = 0; v < kNumRsaVectors; v++) {
        const RsaVector &x = kRsaVectors[v];
        for (int dir = 0; dir < 2; dir++) {
            const uint32_t exp = dir ? x.d : x.e;
            const uint32_t base = dir ? x.c : x.m;
            const uint32_t want = dir ? x.m : x.c;
            const int cycles = run(tb, x.n, exp, base);
            if (cycles > 0) {
                if (cycles < min_cycles) min_cycles = cycles;
                if (cycles > max_cycles) max_cycles = cycles;
            }
            if (cycles < 0) {
                if (timeouts++ < 3) printf("  vector %d %s: timeout\n", v, dir ? "decrypt" : "encrypt");
            } else if (tb->cipher != want || tb->error) {
                if (wrong++ < 5) {
                    printf("  vector %d %s: n=%u exp=%u base=%u: got %u, expected %u (Python pow)\n", v,
                           dir ? "decrypt" : "encrypt", x.n, exp, base, tb->cipher, want);
                }
            }
        }
    }
    printf("RSA: %d vectors vs Python pow(), encrypt and decrypt, inputs changed after start: %s "
           "(%d wrong, %d timeouts)\n",
           kNumRsaVectors, (wrong || timeouts) ? "FAIL" : "PASS", wrong, timeouts);
    all_pass &= wrong == 0 && timeouts == 0;

    // Edge cases (beads fpga-5c9): n = 1 gives 0 for any e (Python pow(m, e, 1) == 0), e = 0
    // gives 1 for n > 1, and n = 0 has no answer: error = 1, cipher = 0. A normal run
    // afterwards must clear the error.
    struct Edge { uint32_t n, e, m, c; bool error; };
    const Edge edges[] = {{1, 0, 5, 0, false}, {1, 17, 5, 0, false}, {3233, 0, 65, 1, false},
                          {0, 17, 65, 0, true}, {3233, 17, 65, 2790, false}};
    int edge_fail = 0;
    for (const Edge &x : edges) {
        const int cycles = run(tb, x.n, x.e, x.m);
        if (cycles < 0 || tb->cipher != x.c || tb->error != x.error) {
            edge_fail++;
            printf("  n=%u e=%u m=%u: cipher=%u error=%d (%d cycles), expected %u error=%d\n", x.n, x.e, x.m,
                   tb->cipher, tb->error, cycles, x.c, x.error);
        }
    }
    printf("RSA edge cases (n=1, e=0, n=0 -> error, then a normal run): %s\n", edge_fail ? "FAIL" : "PASS");
    all_pass &= edge_fail == 0;

    // Square-and-multiply: latency depends on the exponent, so report the observed range.
    printf("CYCLES rsa_basic %d %d\n", min_cycles, max_cycles);

    printf("RSA overall: %s\n", all_pass ? "PASS" : "FAIL");

    delete tb;
    return all_pass ? 0 : 1;
}
