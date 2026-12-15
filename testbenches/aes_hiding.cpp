#include "Vaes.h"
#include "verilated.h"
#include "aes_tb_common.h"
#include <cstdio>
#include <cstdint>

static void tick(Vaes *tb) {
    tb->clk = 0;
    tb->eval();
    tb->clk = 1;
    tb->eval();
}

int main(int argc, char **argv) {
    Verilated::commandArgs(argc, argv);
    Vaes *tb = new Vaes;

    // NIST FIPS-197 Appendix B test vector
    const uint32_t key[4]       = {0x09cf4f3c, 0xabf71588, 0x28aed2a6, 0x2b7e1516};
    const uint32_t plaintext[4] = {0xe0370734, 0x313198a2, 0x885a308d, 0x3243f6a8};
    const uint32_t expected[4]  = {0x196a0b32, 0xdc118597, 0x02dc09fb, 0x3925841d};

    // Test with different fake keys to verify real ciphertext is unaffected
    const uint32_t fake_keys[][4] = {
        {0xDEADBEEF, 0xCAFEBABE, 0x12345678, 0x9ABCDEF0},
        {0x00000000, 0x00000000, 0x00000000, 0x00000000},
        {0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF},
    };
    const char *fk_names[] = {"random", "zeros", "ones"};
    const int num_fk = 3;

    bool all_pass = true;
    int latency = -1;  // must be identical for every run

    for (int f = 0; f < num_fk; f++) {
        // Reset
        tb->rst_n = 0;
        tb->start = 0;
        tb->clk = 0;
        for (int i = 0; i < 4; i++) {
            tb->key[i] = key[i];
            tb->plaintext[i] = plaintext[i];
            tb->fake_key[i] = fake_keys[f][i];
        }
        tick(tb);
        tick(tb);

        // Release reset
        tb->rst_n = 1;
        tick(tb);

        // Start encryption
        tb->start = 1;
        tick(tb);
        tb->start = 0;

        // Wait for ready
        int cycles = 0;
        const int max_cycles = 50;
        while (cycles < max_cycles) {
            tick(tb);
            cycles++;
            if (tb->ready) break;
        }

        if (latency < 0) latency = cycles;
        else if (latency != cycles) all_pass = false;

        // Verify
        bool pass = true;
        for (int i = 0; i < 4; i++) {
            if (tb->ciphertext[i] != expected[i]) pass = false;
        }

        printf("AES Hiding (fake_key=%s): %s (%d cycles)\n", fk_names[f], pass ? "PASS" : "FAIL", cycles);
        if (!pass) {
            printf("  CT: %08x%08x%08x%08x\n",
                   tb->ciphertext[3], tb->ciphertext[2], tb->ciphertext[1], tb->ciphertext[0]);
            printf("  EX: %08x%08x%08x%08x\n",
                   expected[3], expected[2], expected[1], expected[0]);
            all_pass = false;
        }
    }

    // Random vectors vs OpenSSL with a different fake key per run
    all_pass &= aes_check_vectors(tb, "AES Hiding random", [](Vaes *t, int v) {
        for (int i = 0; i < 4; i++) t->fake_key[i] = 0x85ebca6bu * (uint32_t)(4 * v + i + 7);
    }, 50, latency) == 0;

    printf("AES Hiding overall: %s\n", all_pass ? "PASS" : "FAIL");

    printf("CYCLES aes_hiding %d\n", latency);

    delete tb;
    return all_pass ? 0 : 1;
}
