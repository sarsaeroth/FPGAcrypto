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

    // RSA test: n=3233, e=17, message=65, expected cipher=2790
    // Test with different blinding values
    const uint32_t rand_values[] = {7, 13, 101, 1000};
    const int num_tests = 4;
    const uint32_t expected = 2790;

    bool all_pass = true;

    for (int t = 0; t < num_tests; t++) {
        tb->n = 3233;
        tb->e = 17;
        tb->message = 65;
        tb->rand_r = rand_values[t];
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

        bool pass = tb->done && (tb->cipher == expected);

        printf("RSA Blind (r=%u): %s (%d cycles)\n", rand_values[t], pass ? "PASS" : "FAIL", cycles);
        printf("  cipher: %u (expected: %u)\n", tb->cipher, expected);
        if (!pass) all_pass = false;
    }

    printf("RSA Blind overall: %s\n", all_pass ? "PASS" : "FAIL");

    delete tb;
    return all_pass ? 0 : 1;
}
