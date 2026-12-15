// Fault injection for differential fault analysis of the AES cores (beads fpga-3qk.3).
//
// Faults are writes into the core's registers through --public-flat-rw, between clock edges,
// so the RTL needs no fault hooks and aes_basic and aes_fault are attacked the same way.
// Each experiment encrypts a random plaintext under one secret key twice: once clean, once
// with a fault, and records what the core releases (ciphertext, and `error` if it has one).
//
// Fault models (argument 2):
//   byte    one random byte of one state register is XORed with a random nonzero value
//           when that register holds the round-9 input (round counter == 9): the
//           Piret-Quisquater fault, as from a laser or EM pulse. aes_fault: lane A.
//   glitch  a clock glitch: the same byte fault hits every lane's state register in the
//           same clock cycle (lane A's round-9 input). aes_fault's lane B runs one cycle
//           behind, so it is hit in round 8.
//   double  two separately timed faults: every lane's state register gets the same byte
//           fault when that lane holds its own round-9 input (the attack aes_fault
//           documents as undetected).
//
// Output: one line per experiment, hex FIPS byte order: "pt ct_clean released_faulty error".
// First line: "key <hex>" (for scoring only; the attack does not read it).
//
// Usage: Vdfa <out-file> byte|glitch|double [experiments] [seed]
#include "Vaes.h"
#include "verilated.h"
#include "verilated_syms.h"
#include "sca_trace.h"
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#if defined(DFA_FAULT)
static const char *kLanes[] = {"aes.u_lane_a", "aes.u_lane_b"};
static const int kNumLanes = 2;
#else
static const char *kLanes[] = {"aes"};
static const int kNumLanes = 1;
#endif

static uint64_t g_rng;
static uint64_t rng64() {  // splitmix64
    uint64_t z = (g_rng += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static void tick(Vaes *tb) {
    tb->clk = 0;
    tb->eval();
    tb->clk = 1;
    tb->eval();
}

static void set_bytes(uint32_t w[4], const uint8_t b[16]) {
    for (int k = 0; k < 4; k++)
        w[3 - k] = (uint32_t)b[4 * k] << 24 | (uint32_t)b[4 * k + 1] << 16 | (uint32_t)b[4 * k + 2] << 8 | b[4 * k + 3];
}
static uint8_t get_byte(const uint32_t w[4], int i) { return (uint8_t)(w[3 - i / 4] >> (24 - 8 * (i % 4))); }

struct Lane {
    uint32_t *state;  // 128 bits as 4 little-endian words
    uint8_t *round;
};

// XOR value v into FIPS byte `pos` of a 128-bit register
static void fault_byte(uint32_t *w, int pos, uint8_t v) { w[3 - pos / 4] ^= (uint32_t)v << (24 - 8 * (pos % 4)); }

// One encryption. mode: 0 none, 1 byte, 2 glitch, 3 double. Returns false if the core
// never finished.
static bool encrypt(Vaes *tb, std::vector<Lane> &lanes, const uint8_t key[16], const uint8_t pt[16], int mode,
                    int pos, uint8_t val, uint8_t ct[16], int *err) {
    uint32_t k[4], p[4];
    set_bytes(k, key);
    set_bytes(p, pt);
    for (int i = 0; i < 4; i++) {
        tb->key[i] = k[i];
        tb->plaintext[i] = p[i];
    }
#if defined(DFA_FAULT)
    for (int i = 0; i < 4; i++) {
        tb->fault_inject[i] = 0;
        tb->fault_key[i] = 0;
        tb->glitch_state[i] = 0;
        tb->glitch_key[i] = 0;
    }
    tb->fault_round = 0;
    tb->glitch_cycle = 0;
#endif
    tb->start = 1;
    tick(tb);
    tb->start = 0;
    std::vector<bool> hit(lanes.size(), false);
    for (int c = 0; c < 64 && !tb->ready; c++) {
        // Between edges: registers hold this cycle's values
        if (mode == 1 && !hit[0] && *lanes[0].round == 9) {
            fault_byte(lanes[0].state, pos, val);
            hit[0] = true;
        } else if (mode == 2 && !hit[0] && *lanes[0].round == 9) {
            for (auto &l : lanes) fault_byte(l.state, pos, val);
            hit[0] = true;
        } else if (mode == 3) {
            for (size_t i = 0; i < lanes.size(); i++)
                if (!hit[i] && *lanes[i].round == 9) {
                    fault_byte(lanes[i].state, pos, val);
                    hit[i] = true;
                }
        }
        tb->eval();
        tick(tb);
    }
    if (!tb->ready) return false;
    uint32_t w[4];
    for (int i = 0; i < 4; i++) w[i] = tb->ciphertext[i];
    for (int i = 0; i < 16; i++) ct[i] = get_byte(w, i);
#if defined(DFA_FAULT)
    *err = tb->error;
#else
    *err = 0;
#endif
    return true;
}

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: %s out-file byte|glitch|double [experiments] [seed]\n", argv[0]);
        return 2;
    }
    int mode = !strcmp(argv[2], "byte") ? 1 : !strcmp(argv[2], "glitch") ? 2 : !strcmp(argv[2], "double") ? 3 : 0;
    if (!mode) {
        fprintf(stderr, "unknown fault model %s\n", argv[2]);
        return 2;
    }
    int n = argc > 3 ? atoi(argv[3]) : 32;
    g_rng = argc > 4 ? strtoull(argv[4], nullptr, 0) : 0xdfa5eedULL;
    Verilated::commandArgs(argc, argv);
    Vaes *tb = new Vaes;

    std::vector<Lane> lanes;
    for (int i = 0; i < kNumLanes; i++) {
        size_t sb = 0, rb = 0;
        Lane l;
        l.state = static_cast<uint32_t *>(find_var(kLanes[i], "state", &sb));
        l.round = static_cast<uint8_t *>(find_var(kLanes[i], "round", &rb));
        if (!l.state || !l.round || sb != 16 || rb != 1) {
            fprintf(stderr, "%s: state/round registers not found\n", kLanes[i]);
            return 1;
        }
        lanes.push_back(l);
    }

    uint8_t key[16];
    for (int i = 0; i < 16; i++) key[i] = (uint8_t)rng64();
    tb->rst_n = 0;
    tb->start = 0;
    tick(tb);
    tb->rst_n = 1;
    tick(tb);

    FILE *f = fopen(argv[1], "w");
    if (!f) {
        perror(argv[1]);
        return 1;
    }
    fprintf(f, "key ");
    for (int i = 0; i < 16; i++) fprintf(f, "%02x", key[i]);
    fprintf(f, "\n");
    int released = 0, detected = 0;
    for (int e = 0; e < n; e++) {
        uint8_t pt[16], ct[16], ctf[16];
        for (int i = 0; i < 16; i++) pt[i] = (uint8_t)rng64();
        int pos = (int)(rng64() % 16);
        uint8_t val = (uint8_t)(1 + rng64() % 255);
        int err0 = 0, err1 = 0;
        if (!encrypt(tb, lanes, key, pt, 0, 0, 0, ct, &err0) || err0 ||
            !encrypt(tb, lanes, key, pt, mode, pos, val, ctf, &err1)) {
            fprintf(stderr, "experiment %d: core did not finish, or flagged an error without a fault\n", e);
            return 1;
        }
        bool differs = memcmp(ct, ctf, 16) != 0;
        if (err1) detected++;
        else if (differs) released++;
        for (int i = 0; i < 16; i++) fprintf(f, "%02x", pt[i]);
        fprintf(f, " ");
        for (int i = 0; i < 16; i++) fprintf(f, "%02x", ct[i]);
        fprintf(f, " ");
        for (int i = 0; i < 16; i++) fprintf(f, "%02x", ctf[i]);
        fprintf(f, " %d\n", err1);
    }
    fclose(f);
    printf("%s fault: %d experiments, %d faulty ciphertexts released, %d detected\n", argv[2], n, released, detected);
    delete tb;
    return 0;
}
