// Testbench for designs/aes_mask.v (first-order masked AES, table recomputation).
//
// 1. FIPS-197 App. B vector with several (m, m') mask pairs, including zero masks
// 2. 64 OpenSSL vectors with a fresh mask pair per run, inputs changed after start
//    (testbenches/aes_tb_common.h)
// 3. Leakage check (beads fpga-shh): with a fixed plaintext and key and random masks,
//    no byte of the state register, the sub_q register or the S-box address, nor any
//    cycle-to-cycle transition of one, may be the same nonzero value in every run. The
//    old design indexed its S-box with the unmasked byte, so that address was constant.
#include "Vaes.h"
#include "Vaes___024root.h"
#include "verilated.h"
#include "aes_tb_common.h"
#include <cstdio>
#include <cstdint>
#include <random>

static const int kMaxCycles = 400;
static const int kLeakRuns = 256;

static void reset(Vaes *tb) {
    tb->rst_n = 0;
    tb->start = 0;
    tb->clk = 0;
    aes_tick(tb);
    aes_tick(tb);
    tb->rst_n = 1;
    aes_tick(tb);
}

static void load_fips(Vaes *tb) {
    for (int i = 0; i < 4; i++) {
        tb->key[i] = kAesVectors[0].key[i];
        tb->plaintext[i] = kAesVectors[0].pt[i];
    }
}

// Byte b (0 = bits [7:0]) of a 4-word, 128-bit value.
static uint8_t byte_of(const uint32_t *w, int b) {
    return static_cast<uint8_t>(w[b / 4] >> (8 * (b % 4)));
}

int main(int argc, char **argv) {
    Verilated::commandArgs(argc, argv);
    Vaes *tb = new Vaes;
    bool all_pass = true;
    int latency = -1;

    // 1. FIPS vector with fixed mask pairs (m' << 8 | m)
    const uint16_t masks[] = {0xa55a, 0x8001, 0x0000, 0x00ff, 0x5a5a};
    const char *names[] = {"m=5a m'=a5", "m=01 m'=80", "zero", "m=ff m'=00", "m=m'=5a"};
    reset(tb);
    for (int k = 0; k < 5; k++) {
        load_fips(tb);
        tb->mask = masks[k];
        tb->start = 1;
        aes_tick(tb);
        tb->start = 0;
        int cycles = 0;
        while (cycles < kMaxCycles) {
            aes_tick(tb);
            cycles++;
            if (tb->ready) break;
        }
        bool pass = tb->ready;
        for (int i = 0; i < 4; i++) pass = pass && tb->ciphertext[i] == kAesVectors[0].ct[i];
        if (latency < 0) latency = cycles;
        else if (latency != cycles) pass = false;
        printf("AES Masked FIPS (%s): %s (%d cycles)\n", names[k], pass ? "PASS" : "FAIL", cycles);
        all_pass &= pass;
    }

    // 2. Random vectors vs OpenSSL with a fresh mask pair per run
    all_pass &= aes_check_vectors(tb, "AES Masked random", [](Vaes *t, int v) {
        t->mask = static_cast<uint16_t>(0x9e37u * static_cast<uint32_t>(v + 1) + 0x79b9u);
    }, kMaxCycles, latency) == 0;

    // 3. Leakage (fixed FIPS plaintext and key, random masks with m != m'): trace the
    //    state register, the sub_q register and the S-box address bus every cycle. In a
    //    first-order masked design, no byte of any of them, nor the XOR between two
    //    consecutive values of a byte (Hamming-distance model), may take the same
    //    nonzero value in every run. A byte that is the same in every run does not
    //    depend on the mask, so it is unmasked data. Constant 0 (cleared registers,
    //    idle bus) is data-independent and allowed.
    struct Sig { const char *name; const uint32_t *(*get)(Vaes *); };
    const Sig sigs[] = {
        {"state", [](Vaes *t) { return (const uint32_t *)t->rootp->aes__DOT__state.data(); }},
        {"sub_q", [](Vaes *t) { return (const uint32_t *)t->rootp->aes__DOT__sub_q.data(); }},
        {"sbox_addr", [](Vaes *t) { return (const uint32_t *)t->rootp->aes__DOT__sbox_addr.data(); }},
    };
    const int kSigs = 3;
    const int kTrace = kMaxCycles;
    // first[c][s][b][0] = value, [1] = transition; same[...] = equal in every run so far
    static uint8_t first[kMaxCycles][3][16][2];
    static bool same[kMaxCycles][3][16][2];
    std::mt19937 rng(5810);
    int trace_len = -1;
    for (int r = 0; r < kLeakRuns; r++) {
        uint8_t m, mp;
        do {
            m = static_cast<uint8_t>(rng());
            mp = static_cast<uint8_t>(rng());
        } while (m == mp);
        load_fips(tb);
        tb->mask = static_cast<uint16_t>((mp << 8) | m);
        uint8_t prev[3][16];
        for (int s = 0; s < kSigs; s++)
            for (int b = 0; b < 16; b++) prev[s][b] = byte_of(sigs[s].get(tb), b);
        tb->start = 1;
        int c = 0;
        for (; c < kTrace; c++) {
            aes_tick(tb);
            tb->start = 0;
            for (int s = 0; s < kSigs; s++) {
                for (int b = 0; b < 16; b++) {
                    const uint8_t v = byte_of(sigs[s].get(tb), b);
                    const uint8_t obs[2] = {v, static_cast<uint8_t>(v ^ prev[s][b])};
                    prev[s][b] = v;
                    for (int k = 0; k < 2; k++) {
                        if (r == 0) {
                            first[c][s][b][k] = obs[k];
                            same[c][s][b][k] = true;
                        } else if (obs[k] != first[c][s][b][k]) {
                            same[c][s][b][k] = false;
                        }
                    }
                }
            }
            if (c > 0 && tb->ready) break;
        }
        trace_len = c + 1;
    }
    int leaks = 0;
    for (int c = 0; c < trace_len; c++)
        for (int s = 0; s < kSigs; s++)
            for (int b = 0; b < 16; b++)
                for (int k = 0; k < 2; k++)
                    if (same[c][s][b][k] && first[c][s][b][k] != 0 && leaks++ < 5)
                        printf("  unmasked %s of %s byte %d at cycle %d: 0x%02x in all %d runs\n",
                               k ? "transition" : "value", sigs[s].name, b, c, first[c][s][b][k], kLeakRuns);
    printf("AES Masked leakage (%d runs x %d cycles, fixed pt/key; state, sub_q, S-box address; "
           "values and transitions): %d unmasked: %s\n",
           kLeakRuns, trace_len, leaks, leaks ? "FAIL" : "PASS");
    all_pass &= leaks == 0;

    printf("CYCLES aes_mask %d\n", latency);
    printf("AES Masked overall: %s\n", all_pass ? "PASS" : "FAIL");

    delete tb;
    return all_pass ? 0 : 1;
}
