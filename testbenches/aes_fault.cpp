// Testbench for designs/aes_fault.v (duplication-and-comparison fault detection).
//
// 1. FIPS-197 App. B vector, no fault: correct ciphertext, error = 0
// 2. 64 OpenSSL vectors, no fault, inputs changed after start: correct, never error
// 3. Fault sweep (beads fpga-306): for every round 1..10, inject faults of several
//    bit weights into lane A's state and, separately, its round key. Every one must
//    raise error and leave ciphertext = 0. This includes the 2-bit-in-one-byte fault
//    (0x03) that the old byte-parity design missed, releasing a wrong ciphertext.
//    Every run, faulty or not, must take the same number of cycles.
#include "Vaes.h"
#include "verilated.h"
#include "aes_tb_common.h"
#include <cstdio>
#include <cstdint>

static const int kMaxCycles = 50;

static void clear_faults(Vaes *tb) {
    tb->fault_round = 0;
    tb->glitch_cycle = 0;
    for (int i = 0; i < 4; i++) {
        tb->fault_inject[i] = 0;
        tb->fault_key[i] = 0;
        tb->glitch_state[i] = 0;
        tb->glitch_key[i] = 0;
    }
}

// Runs the FIPS vector with the fault hooks as currently set. Returns the cycle count.
static int run_fips(Vaes *tb) {
    for (int i = 0; i < 4; i++) {
        tb->key[i] = kAesVectors[0].key[i];
        tb->plaintext[i] = kAesVectors[0].pt[i];
    }
    tb->start = 1;
    aes_tick(tb);
    tb->start = 0;
    int cycles = 0;
    while (cycles < kMaxCycles) {
        aes_tick(tb);
        cycles++;
        if (tb->ready) break;
    }
    return cycles;
}

int main(int argc, char **argv) {
    Verilated::commandArgs(argc, argv);
    Vaes *tb = new Vaes;
    bool all_pass = true;

    tb->rst_n = 0;
    tb->start = 0;
    tb->clk = 0;
    clear_faults(tb);
    aes_tick(tb);
    aes_tick(tb);
    tb->rst_n = 1;
    aes_tick(tb);

    // 1. FIPS vector, no fault
    const int latency = run_fips(tb);
    {
        bool pass = tb->ready && !tb->error;
        for (int i = 0; i < 4; i++) pass = pass && tb->ciphertext[i] == kAesVectors[0].ct[i];
        printf("AES Fault (no fault): %s (%d cycles, error=%d)\n", pass ? "PASS" : "FAIL", latency, tb->error);
        all_pass &= pass;
    }

    // 2. Random vectors vs OpenSSL, fault hooks off: must match and never flag an error
    bool any_error = false;
    all_pass &= aes_check_vectors(tb, "AES Fault random (no fault)", [&any_error](Vaes *t, int v) {
        if (v > 0) any_error |= t->error;
        clear_faults(t);
    }, kMaxCycles, latency) == 0;
    any_error |= tb->error;
    if (any_error) {
        printf("  unexpected error flag on a fault-free run\n");
        all_pass = false;
    }

    // 3. Fault sweep. Patterns as 4 little-endian words (word 0 = bits [31:0]).
    struct Pat { const char *name; uint32_t w[4]; };
    const Pat pats[] = {
        {"1 bit", {0x00000001, 0, 0, 0}},
        {"2 bits, one byte", {0x00000003, 0, 0, 0}},
        {"2 bits, two bytes", {0x00000101, 0, 0, 0}},
        {"full byte", {0, 0, 0, 0xff000000}},
        {"4 bits, top byte", {0, 0, 0, 0x0f000000}},
        {"all 128 bits", {0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff}},
        {"column", {0, 0, 0xffffffff, 0}},
    };
    const int kPats = sizeof(pats) / sizeof(pats[0]);
    int missed = 0, runs = 0;
    for (int target = 0; target < 2; target++) {          // 0 = state, 1 = round key
        for (int round = 1; round <= 10; round++) {
            for (int p = 0; p < kPats; p++) {
                clear_faults(tb);
                tb->fault_round = round;
                for (int i = 0; i < 4; i++) {
                    if (target == 0) tb->fault_inject[i] = pats[p].w[i];
                    else tb->fault_key[i] = pats[p].w[i];
                }
                const int cycles = run_fips(tb);
                bool zero_ct = true;
                for (int i = 0; i < 4; i++) zero_ct = zero_ct && tb->ciphertext[i] == 0;
                const bool ok = tb->ready && tb->error && zero_ct && cycles == latency;
                runs++;
                if (!ok && missed++ < 5) {
                    const char *why = !tb->error ? "undetected, ciphertext released"
                                      : !zero_ct ? "detected, but ciphertext not cleared"
                                                 : "detected, but latency differs (timing reveals the fault)";
                    printf("  %s fault \"%s\" at round %d: %s: error=%d ct=%08x%08x%08x%08x cycles=%d\n",
                           target ? "round-key" : "state", pats[p].name, round, why, tb->error,
                           tb->ciphertext[3], tb->ciphertext[2], tb->ciphertext[1], tb->ciphertext[0], cycles);
                }
            }
        }
    }
    printf("AES Fault sweep (%d faults: state and round key, rounds 1-10, 1 to 128 bits): %s\n", runs,
           missed ? "FAIL" : "PASS");
    all_pass &= missed == 0;

    // 4. Global glitch (beads fpga-49n): the same fault hits BOTH lanes in the same clock
    //    cycle, as a clock or voltage glitch would. Duplication alone cannot see it: both
    //    lanes compute the same wrong ciphertext. Swept over every cycle of the run.
    int g_missed = 0, g_runs = 0;
    for (int target = 0; target < 2; target++) {
        for (int cyc = 1; cyc <= latency; cyc++) {
            for (int p = 0; p < kPats; p++) {
                clear_faults(tb);
                tb->glitch_cycle = cyc;
                for (int i = 0; i < 4; i++) {
                    if (target == 0) tb->glitch_state[i] = pats[p].w[i];
                    else tb->glitch_key[i] = pats[p].w[i];
                }
                const int cycles = run_fips(tb);
                bool zero_ct = true, correct = true;
                for (int i = 0; i < 4; i++) {
                    zero_ct = zero_ct && tb->ciphertext[i] == 0;
                    correct = correct && tb->ciphertext[i] == kAesVectors[0].ct[i];
                }
                // A glitch after the last round that touches nothing is harmless: the correct
                // ciphertext may then be released. Anything else must be caught.
                const bool ok = tb->ready && cycles == latency &&
                                ((tb->error && zero_ct) || (!tb->error && correct));
                g_runs++;
                if (!ok && g_missed++ < 5) {
                    printf("  glitch on both lanes' %s \"%s\" in cycle %d: %s: ct=%08x%08x%08x%08x cycles=%d\n",
                           target ? "round key" : "state", pats[p].name, cyc,
                           !tb->error ? "wrong ciphertext released" : "detected, but not cleared or latency differs",
                           tb->ciphertext[3], tb->ciphertext[2], tb->ciphertext[1], tb->ciphertext[0], cycles);
                }
            }
        }
    }
    printf("AES Fault global glitch (%d glitches on both lanes, every cycle, state and round key): %s\n", g_runs,
           g_missed ? "FAIL" : "PASS");
    all_pass &= g_missed == 0;

    // A fault-free run after the sweep must be correct again (no sticky error).
    clear_faults(tb);
    run_fips(tb);
    {
        bool pass = tb->ready && !tb->error;
        for (int i = 0; i < 4; i++) pass = pass && tb->ciphertext[i] == kAesVectors[0].ct[i];
        printf("AES Fault (recovery after faults): %s\n", pass ? "PASS" : "FAIL");
        all_pass &= pass;
    }

    printf("CYCLES aes_fault %d\n", latency);
    printf("AES Fault overall: %s\n", all_pass ? "PASS" : "FAIL");

    delete tb;
    return all_pass ? 0 : 1;
}
