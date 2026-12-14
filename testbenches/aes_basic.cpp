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
    // Key: 2b7e151628aed2a6abf7158809cf4f3c
    // PT:  3243f6a8885a308d313198a2e0370734
    // CT:  3925841d02dc09fbdc118597196a0b32
    const uint32_t key[4]       = {0x09cf4f3c, 0xabf71588, 0x28aed2a6, 0x2b7e1516};
    const uint32_t plaintext[4] = {0xe0370734, 0x313198a2, 0x885a308d, 0x3243f6a8};
    const uint32_t expected[4]  = {0x196a0b32, 0xdc118597, 0x02dc09fb, 0x3925841d};

    // Reset
    tb->rst_n = 0;
    tb->start = 0;
    tb->clk = 0;
    for (int i = 0; i < 4; i++) { tb->key[i] = key[i]; tb->plaintext[i] = plaintext[i]; }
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

    // Verify
    bool pass = true;
    for (int i = 0; i < 4; i++) {
        if (tb->ciphertext[i] != expected[i]) pass = false;
    }

    printf("AES Basic: %s (%d cycles)\n", pass ? "PASS" : "FAIL", cycles);
    printf("  CT: %08x%08x%08x%08x\n",
           tb->ciphertext[3], tb->ciphertext[2], tb->ciphertext[1], tb->ciphertext[0]);
    printf("  EX: %08x%08x%08x%08x\n",
           expected[3], expected[2], expected[1], expected[0]);

    // Random vectors vs OpenSSL, with key/plaintext changed right after start
    pass &= aes_check_vectors(tb, "AES Basic random", [](Vaes *, int) {}, 50, nullptr) == 0;

    printf("CYCLES aes_basic %d\n", cycles);

    delete tb;
    printf("AES Basic overall: %s\n", pass ? "PASS" : "FAIL");
    return pass ? 0 : 1;
}
