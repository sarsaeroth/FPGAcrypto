// Shared checks for the AES testbenches (every variant's model class is Vaes).
#pragma once
#include "Vaes.h"
#include "aes_vectors.h"
#include <cstdio>
#include <cstdint>

static inline void aes_tick(Vaes *tb) {
    tb->clk = 0;
    tb->eval();
    tb->clk = 1;
    tb->eval();
}

// Runs every vector in aes_vectors.h back to back (no reset in between).
// Right after the start edge, `key` and `plaintext` are overwritten with garbage: the
// core must have captured them on start (beads fpga-q3l). `set_extra(tb, i)` sets any
// variant-specific inputs (mask, fake_key, fault controls) before each start.
// Also checks that ready drops on start and returns within max_cycles.
// Returns the number of failing vectors and stores the latency of the last run.
template <class F>
static int aes_check_vectors(Vaes *tb, const char *name, F set_extra, int max_cycles,
                             int *latency_out) {
    int fails = 0;
    int latency = -1;
    for (int v = 0; v < kNumAesVectors; v++) {
        const AesVector &t = kAesVectors[v];
        for (int i = 0; i < 4; i++) {
            tb->key[i] = t.key[i];
            tb->plaintext[i] = t.pt[i];
        }
        set_extra(tb, v);
        tb->start = 1;
        aes_tick(tb);
        tb->start = 0;
        bool dropped = !tb->ready;
        for (int i = 0; i < 4; i++) {
            tb->key[i] = ~t.key[i] ^ 0x5a5a5a5au;
            tb->plaintext[i] = ~t.pt[i];
        }
        int cycles = 0;
        while (cycles < max_cycles) {
            aes_tick(tb);
            cycles++;
            if (tb->ready) break;
        }
        bool ok = dropped && tb->ready;
        for (int i = 0; i < 4; i++) ok = ok && tb->ciphertext[i] == t.ct[i];
        if (latency < 0) latency = cycles;
        else if (cycles != latency) ok = false;
        if (!ok) {
            if (fails < 3) {
                printf("  %s vector %d: %s (ready dropped=%d, cycles=%d) CT=%08x%08x%08x%08x expected %08x%08x%08x%08x\n",
                       name, v, tb->ready ? "FAIL" : "TIMEOUT", dropped, cycles, tb->ciphertext[3], tb->ciphertext[2],
                       tb->ciphertext[1], tb->ciphertext[0], t.ct[3], t.ct[2], t.ct[1], t.ct[0]);
            }
            fails++;
        }
    }
    printf("%s: %d vectors vs OpenSSL, inputs changed after start, constant latency: %s\n",
           name, kNumAesVectors, fails ? "FAIL" : "PASS");
    if (latency_out) *latency_out = latency;
    return fails;
}
