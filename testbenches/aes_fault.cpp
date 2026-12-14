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

    bool all_pass = true;
    int latency = -1;  // fault-free latency; detected faults abort early

    // ===== Test 1: Normal operation (no fault) =====
    {
        tb->rst_n = 0;
        tb->start = 0;
        tb->clk = 0;
        tb->fault_round = 0;  // No fault
        for (int i = 0; i < 4; i++) {
            tb->key[i] = key[i];
            tb->plaintext[i] = plaintext[i];
            tb->fault_inject[i] = 0;
        }
        tick(tb);
        tick(tb);

        tb->rst_n = 1;
        tick(tb);

        tb->start = 1;
        tick(tb);
        tb->start = 0;

        int cycles = 0;
        while (cycles < 50) {
            tick(tb);
            cycles++;
            if (tb->ready) break;
        }

        bool pass = true;
        for (int i = 0; i < 4; i++) {
            if (tb->ciphertext[i] != expected[i]) pass = false;
        }
        pass = pass && !tb->error;
        latency = cycles;

        printf("AES Fault (no fault): %s (%d cycles, error=%d)\n", pass ? "PASS" : "FAIL", cycles, tb->error);
        if (!pass) {
            printf("  CT: %08x%08x%08x%08x\n",
                   tb->ciphertext[3], tb->ciphertext[2], tb->ciphertext[1], tb->ciphertext[0]);
            printf("  EX: %08x%08x%08x%08x\n",
                   expected[3], expected[2], expected[1], expected[0]);
            all_pass = false;
        }
    }

    // ===== Test 2: Fault injection at round 5 (should detect) =====
    {
        tb->rst_n = 0;
        tb->start = 0;
        tb->clk = 0;
        tb->fault_round = 5;  // Inject fault at round 5
        for (int i = 0; i < 4; i++) {
            tb->key[i] = key[i];
            tb->plaintext[i] = plaintext[i];
            tb->fault_inject[i] = 0;
        }
        // Flip one bit in first word
        tb->fault_inject[0] = 0x00000001;
        tick(tb);
        tick(tb);

        tb->rst_n = 1;
        tick(tb);

        tb->start = 1;
        tick(tb);
        tb->start = 0;

        int cycles = 0;
        while (cycles < 50) {
            tick(tb);
            cycles++;
            if (tb->ready) break;
        }

        // Should detect fault: error=1, ciphertext=0
        bool pass = tb->error == 1;

        printf("AES Fault (inject round 5): %s (%d cycles, error=%d)\n", pass ? "PASS" : "FAIL", cycles, tb->error);
        if (!pass) {
            printf("  Expected error=1, got error=%d\n", tb->error);
            all_pass = false;
        }
    }

    // ===== Test 3: Odd-bit fault at round 8 (detectable by parity) =====
    {
        tb->rst_n = 0;
        tb->start = 0;
        tb->clk = 0;
        tb->fault_round = 8;
        for (int i = 0; i < 4; i++) {
            tb->key[i] = key[i];
            tb->plaintext[i] = plaintext[i];
            tb->fault_inject[i] = 0;
        }
        // Flip odd number of bits in a byte (3 bits) - always detectable by parity
        tb->fault_inject[3] = 0x07000000;
        tick(tb);
        tick(tb);

        tb->rst_n = 1;
        tick(tb);

        tb->start = 1;
        tick(tb);
        tb->start = 0;

        int cycles = 0;
        while (cycles < 50) {
            tick(tb);
            cycles++;
            if (tb->ready) break;
        }

        bool pass = tb->error == 1;

        printf("AES Fault (inject round 8, odd-bit): %s (%d cycles, error=%d)\n",
               pass ? "PASS" : "FAIL", cycles, tb->error);
        if (!pass) all_pass = false;
    }

    // Random vectors vs OpenSSL, fault injection off: must match and never flag an error
    bool any_error = false;
    all_pass &= aes_check_vectors(tb, "AES Fault random (no fault)", [&any_error](Vaes *t, int v) {
        if (v > 0) any_error |= t->error;
        t->fault_round = 0;
        for (int i = 0; i < 4; i++) t->fault_inject[i] = 0;
    }, 50, nullptr) == 0;
    any_error |= tb->error;
    if (any_error) { printf("  unexpected error flag on a fault-free run\n"); all_pass = false; }

    printf("AES Fault overall: %s\n", all_pass ? "PASS" : "FAIL");

    printf("CYCLES aes_fault %d\n", latency);

    delete tb;
    return all_pass ? 0 : 1;
}
