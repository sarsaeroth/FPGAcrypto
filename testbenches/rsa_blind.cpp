// Testbench for designs/rsa_blind.v (message blinding).
//
// n = 3233 = 61 * 53, e = 17, m = 65: expected 2790 (CLAUDE.md known-answer vector).
// 1. Invertible r (gcd(r, n) = 1): cipher = 2790, error = 0.
// 2. Non-invertible r (beads fpga-k06): multiples of 61 or 53, r = 0 and r = n.
//    Must finish with done = 1, error = 1 and cipher = 0. The old design returned
//    wrong ciphertexts (r=61 -> 1342, r=53 -> 265) with no error.
// Runs are back to back without reset, alternating good and bad r, and the inputs
// are overwritten right after start (the core must capture them).
#include "Vrsa_blind.h"
#include "verilated.h"
#include <cstdio>
#include <cstdint>

static void tick(Vrsa_blind *tb) {
    tb->clk = 0;
    tb->eval();
    tb->clk = 1;
    tb->eval();
}

int main(int argc, char **argv) {
    Verilated::commandArgs(argc, argv);
    Vrsa_blind *tb = new Vrsa_blind;

    const uint32_t kN = 3233, kE = 17, kMsg = 65, kExpected = 2790;
    struct Case { uint32_t r; bool invertible; };
    const Case cases[] = {
        {7, true}, {61, false}, {13, true}, {53, false}, {101, true}, {0, false},
        {1000, true}, {3233, false}, {3232, true}, {6466, false}, {122, false}, {3234, true},
    };
    const int kCases = sizeof(cases) / sizeof(cases[0]);

    tb->clk = 0;
    tb->rst_n = 0;
    tb->start = 0;
    tick(tb);
    tick(tb);
    tb->rst_n = 1;
    tick(tb);

    bool all_pass = true;
    for (int t = 0; t < kCases; t++) {
        tb->n = kN;
        tb->e = kE;
        tb->message = kMsg;
        tb->rand_r = cases[t].r;
        tb->start = 1;
        tick(tb);
        tb->start = 0;
        // Clobber the inputs the core should already have captured (n is only read on start).
        tb->message = 0;
        tb->e = 3;
        tb->rand_r = 61;

        int cycles = 0;
        while (cycles < 10000) {
            tick(tb);
            cycles++;
            if (tb->done) break;
        }

        bool pass;
        if (cases[t].invertible) {
            pass = tb->done && !tb->error && tb->cipher == kExpected;
        } else {
            pass = tb->done && tb->error && tb->cipher == 0;
        }
        printf("RSA Blind (r=%u, %s): %s (%d cycles, cipher=%u, error=%d)\n", cases[t].r,
               cases[t].invertible ? "invertible" : "not invertible: expect error", pass ? "PASS" : "FAIL",
               cycles, tb->cipher, tb->error);
        all_pass &= pass;
    }

    printf("RSA Blind overall: %s\n", all_pass ? "PASS" : "FAIL");

    delete tb;
    return all_pass ? 0 : 1;
}
