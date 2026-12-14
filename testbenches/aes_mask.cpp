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

    // Same NIST FIPS-197 Appendix B test vector as basic
    // Masking should be transparent to the result
    const uint32_t key[4]       = {0x09cf4f3c, 0xabf71588, 0x28aed2a6, 0x2b7e1516};
    const uint32_t plaintext[4] = {0xe0370734, 0x313198a2, 0x885a308d, 0x3243f6a8};
    const uint32_t expected[4]  = {0x196a0b32, 0xdc118597, 0x02dc09fb, 0x3925841d};

    // Test with multiple mask values
    const uint32_t masks[][4] = {
        {0x5A5A5A5A, 0x5A5A5A5A, 0x5A5A5A5A, 0x5A5A5A5A},  // uniform mask
        {0xA5A5A5A5, 0xA5A5A5A5, 0xA5A5A5A5, 0xA5A5A5A5},  // complement
        {0x01020304, 0x05060708, 0x090A0B0C, 0x0D0E0F10},  // varied per-byte
        {0x00000000, 0x00000000, 0x00000000, 0x00000000},  // zero mask (should still work)
    };
    const char *mask_names[] = {"0x5A...", "0xA5...", "varied", "zero"};
    const int num_masks = 4;

    bool all_pass = true;
    int latency = -1;  // must be identical for every run

    for (int m = 0; m < num_masks; m++) {
        // Reset
        tb->rst_n = 0;
        tb->start = 0;
        tb->clk = 0;
        for (int i = 0; i < 4; i++) {
            tb->key[i] = key[i];
            tb->plaintext[i] = plaintext[i];
            tb->mask[i] = masks[m][i];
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
        const int max_cycles = 100;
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

        printf("AES Masked (mask=%s): %s (%d cycles)\n", mask_names[m], pass ? "PASS" : "FAIL", cycles);
        if (!pass) {
            printf("  CT: %08x%08x%08x%08x\n",
                   tb->ciphertext[3], tb->ciphertext[2], tb->ciphertext[1], tb->ciphertext[0]);
            printf("  EX: %08x%08x%08x%08x\n",
                   expected[3], expected[2], expected[1], expected[0]);
            all_pass = false;
        }
    }

    // Random vectors vs OpenSSL with a fresh pseudo-random mask per run
    all_pass &= aes_check_vectors(tb, "AES Masked random", [](Vaes *t, int v) {
        for (int i = 0; i < 4; i++) t->mask[i] = 0x9e3779b9u * (uint32_t)(4 * v + i + 1);
    }, 100, nullptr) == 0;

    printf("AES Masked overall: %s\n", all_pass ? "PASS" : "FAIL");

    printf("CYCLES aes_mask %d\n", latency);

    delete tb;
    return all_pass ? 0 : 1;
}
