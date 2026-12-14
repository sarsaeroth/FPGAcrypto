#include "Vrsa_ladder.h"
#include "verilated.h"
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

    // RSA test: n=3233, e=17, message=65, expected cipher=2790
    tb->n = 3233;
    tb->e = 17;
    tb->message = 65;
    tb->clk = 0;
    tb->rst_n = 0;
    tb->start = 0;

    // Reset
    tick(tb);
    tick(tb);

    // Release reset
    tb->rst_n = 1;
    tick(tb);

    // Start computation
    tb->start = 1;
    tick(tb);
    tb->start = 0;

    // Wait for done
    int cycles = 0;
    const int max_cycles = 10000;
    while (cycles < max_cycles) {
        tick(tb);
        cycles++;
        if (tb->done) break;
    }

    uint32_t expected = 2790;
    bool pass = tb->done && (tb->cipher == expected);

    printf("RSA Ladder: %s (%d cycles)\n", pass ? "PASS" : "FAIL", cycles);
    printf("  cipher: %u (expected: %u)\n", tb->cipher, expected);

    printf("CYCLES rsa_ladder %d\n", cycles);

    delete tb;
    return pass ? 0 : 1;
}
