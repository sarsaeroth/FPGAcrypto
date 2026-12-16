// Software AES-128 for leakage traces on gem5 (beads fpga-3qk.1, fpga-mu9).
//
// Two implementations, chosen at compile time:
//   default    the "naive" software baseline: byte-oriented, S-box table lookups, xtime
//              MixColumns, round keys expanded once per key.
//   AES_TTABLE the usual software baseline for AES ISE comparisons (OpenSSL's portable C,
//              aes_core.c style): four 1 KiB tables Te0..Te3 combining SubBytes, ShiftRows and
//              MixColumns, 32-bit columns; S-box table in the last round. Tables built at start.
//   AES_ZKNE   the RISC-V scalar crypto extension (Zkne), the round-level ISE comparable to
//              AES-NI: per round two aes64esm (aes64es in the last round) on the state held in
//              two 64-bit registers. GCC 11 lacks Zkne, so the instructions are .insn encodings;
//              gem5 implements them (one-cycle integer ALU ops).
//   AES_UNIT   a block-level AES unit as custom instructions (custom-0 funct3 3, gem5 patch;
//              beads fpga-mu9): the key is written once, then per block two aes.wr, aes.enc,
//              two aes.rd. Its latency is the RTL core's (configs/riscv_se.py --ise-aes).
//   AES_DUP    (with AES_ZKNE) the software fault countermeasure: encrypt twice, compare, and
//              release nothing (error) if the results differ; the software analogue of
//              designs/aes_fault.v's duplicated lanes.
//
// Fault mode (beads fpga-3qk.3; AES_ZKNE or AES_UNIT builds): aes_x N SEED byte|double runs N
// experiments, each a clean encryption and a faulted one of the same random plaintext, and
// prints DFAKEY <key> and DFA <pt> <ct> <faulty ct> <error> lines (scripts/dfa_aes.py input).
// The fault comes from gem5's simulation-only fault.arm instruction (the attacker, not the
// victim): a random byte XORed into the state entering round 9 (Zkne: into the result of a
// round-8 aes64esm). "double": the same fault in both copies (AES_DUP) or both lanes
// (aes_fault behind the unit), the two separately timed faults the RTL also uses. Encrypts `n` random plaintexts under one random key, each
// encryption (one noinline call, so the cost does not depend on the harness around it)
// bracketed by sca_begin()/sca_end() so scripts/gem5_leakage.py can cut one trace
// window per encryption out of gem5's instruction trace. After the last one it prints
//   SKIP <n>     (leading marker windows that are not encryptions)
//   KEY <hex>
//   PT <hex> CT <hex>     (one line per encryption, in order)
// so the analysis knows the inputs; the key is for scoring only. Printing happens after all
// windows, outside them. Last line: "TIMING cycles=<median> instret=<median>" per encryption
// (rdcycle / rdinstret around each one, minus the same measurement around the bare markers).
//
// Usage: aes_sw [n] [seed]
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SCA_MARKERS_IMPL
#include "sca_markers.h"

static const uint8_t SBOX[256] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
};

__attribute__((unused)) static uint8_t xtime(uint8_t x) { return (uint8_t)((x << 1) ^ ((x >> 7) * 0x1b)); }

static void expand_key(const uint8_t key[16], uint8_t rk[176]) {
    static const uint8_t rcon[10] = {0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36};
    for (int i = 0; i < 16; i++) rk[i] = key[i];
    for (int i = 4; i < 44; i++) {
        uint8_t t[4] = {rk[4 * i - 4], rk[4 * i - 3], rk[4 * i - 2], rk[4 * i - 1]};
        if (i % 4 == 0) {
            uint8_t u = t[0];
            t[0] = SBOX[t[1]] ^ rcon[i / 4 - 1];
            t[1] = SBOX[t[2]];
            t[2] = SBOX[t[3]];
            t[3] = SBOX[u];
        }
        for (int j = 0; j < 4; j++) rk[4 * i + j] = rk[4 * i - 16 + j] ^ t[j];
    }
}

#if !defined(AES_ZKNE) && !defined(AES_TTABLE) && !defined(AES_UNIT)
// State in FIPS byte order: s[r + 4c]
__attribute__((noinline)) static void encrypt(const uint8_t rk[176], const uint8_t in[16], uint8_t out[16]) {
    uint8_t s[16], t[16];
    for (int i = 0; i < 16; i++) s[i] = in[i] ^ rk[i];
    for (int round = 1; round <= 10; round++) {
        for (int i = 0; i < 16; i++) t[i] = SBOX[s[i]];                        // SubBytes
        for (int r = 0; r < 4; r++)                                             // ShiftRows
            for (int c = 0; c < 4; c++) s[r + 4 * c] = t[r + 4 * ((c + r) & 3)];
        if (round < 10)
            for (int c = 0; c < 4; c++) {                                       // MixColumns
                uint8_t *col = s + 4 * c;
                uint8_t a0 = col[0], a1 = col[1], a2 = col[2], a3 = col[3], all = a0 ^ a1 ^ a2 ^ a3;
                col[0] = a0 ^ all ^ xtime(a0 ^ a1);
                col[1] = a1 ^ all ^ xtime(a1 ^ a2);
                col[2] = a2 ^ all ^ xtime(a2 ^ a3);
                col[3] = a3 ^ all ^ xtime(a3 ^ a0);
            }
        for (int i = 0; i < 16; i++) s[i] ^= rk[16 * round + i];               // AddRoundKey
    }
    for (int i = 0; i < 16; i++) out[i] = s[i];
}
#endif

#ifdef AES_TTABLE
static uint32_t Te[4][256];

static void build_tables(void) {
    for (int x = 0; x < 256; x++) {
        uint8_t s = SBOX[x], s2 = xtime(s), s3 = s2 ^ s;
        // Column contribution of byte x in row 0: (2s, s, s, 3s), packed big-endian
        uint32_t w = (uint32_t)s2 << 24 | (uint32_t)s << 16 | (uint32_t)s << 8 | s3;
        for (int r = 0; r < 4; r++) Te[r][x] = (w >> (8 * r)) | (w << (32 - 8 * r));
    }
}

static uint32_t load32be(const uint8_t *p) {
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

__attribute__((noinline)) static void encrypt_ttable(const uint32_t rk[44], const uint8_t in[16], uint8_t out[16]) {
    uint32_t s0 = load32be(in) ^ rk[0], s1 = load32be(in + 4) ^ rk[1];
    uint32_t s2 = load32be(in + 8) ^ rk[2], s3 = load32be(in + 12) ^ rk[3], t0, t1, t2, t3;
    for (int r = 1; r < 10; r++) {
        t0 = Te[0][s0 >> 24] ^ Te[1][(s1 >> 16) & 0xff] ^ Te[2][(s2 >> 8) & 0xff] ^ Te[3][s3 & 0xff] ^ rk[4 * r];
        t1 = Te[0][s1 >> 24] ^ Te[1][(s2 >> 16) & 0xff] ^ Te[2][(s3 >> 8) & 0xff] ^ Te[3][s0 & 0xff] ^ rk[4 * r + 1];
        t2 = Te[0][s2 >> 24] ^ Te[1][(s3 >> 16) & 0xff] ^ Te[2][(s0 >> 8) & 0xff] ^ Te[3][s1 & 0xff] ^ rk[4 * r + 2];
        t3 = Te[0][s3 >> 24] ^ Te[1][(s0 >> 16) & 0xff] ^ Te[2][(s1 >> 8) & 0xff] ^ Te[3][s2 & 0xff] ^ rk[4 * r + 3];
        s0 = t0, s1 = t1, s2 = t2, s3 = t3;
    }
    uint32_t c[4] = {s0, s1, s2, s3};
    for (int j = 0; j < 4; j++) {
        uint32_t w = (uint32_t)SBOX[c[j] >> 24] << 24 | (uint32_t)SBOX[(c[(j + 1) & 3] >> 16) & 0xff] << 16 |
                     (uint32_t)SBOX[(c[(j + 2) & 3] >> 8) & 0xff] << 8 | SBOX[c[(j + 3) & 3] & 0xff];
        w ^= rk[40 + j];
        out[4 * j] = (uint8_t)(w >> 24);
        out[4 * j + 1] = (uint8_t)(w >> 16);
        out[4 * j + 2] = (uint8_t)(w >> 8);
        out[4 * j + 3] = (uint8_t)w;
    }
}
#endif

#ifdef AES_UNIT
#define AES_WR(i, v) __asm__ volatile(".insn r CUSTOM_0, 3, 0, x0, %0, %1" ::"r"((uint64_t)(i)), "r"(v))
#define AES_ENC() __asm__ volatile(".insn r CUSTOM_0, 3, 1, x0, x0, x0" ::: "memory")
#define AES_RD(rd, i) __asm__ volatile(".insn r CUSTOM_0, 3, 2, %0, %1, x0" : "=r"(rd) : "r"((uint64_t)(i)))

__attribute__((noinline)) static void encrypt_unit(const uint8_t in[16], uint8_t out[16]) {
    uint64_t lo, hi;
    AES_WR(2, *(const uint64_t *)(const void *)in);
    AES_WR(3, *(const uint64_t *)(const void *)(in + 8));
    AES_ENC();
    AES_RD(lo, 0);
    AES_RD(hi, 1);
    *(uint64_t *)(void *)out = lo;
    *(uint64_t *)(void *)(out + 8) = hi;
}

static int unit_error(void) {  // aes.rd 2: aes_fault's lanes disagreed (ciphertext withheld)
    uint64_t err;
    AES_RD(err, 2);
    return (int)err;
}
#endif

#ifdef AES_ZKNE
// aes64esm rd, rs1, rs2: ShiftRows, SubBytes, MixColumns of the state (rs1 = columns 0-1,
// rs2 = columns 2-3, little-endian bytes); the low half of the result. Swap rs1/rs2 for the
// high half. aes64es: the same without MixColumns.
#define AES64ESM(rd, a, b) __asm__ volatile(".insn r 0x33, 0, 0x1b, %0, %1, %2" : "=r"(rd) : "r"(a), "r"(b))
#define AES64ES(rd, a, b) __asm__ volatile(".insn r 0x33, 0, 0x19, %0, %1, %2" : "=r"(rd) : "r"(a), "r"(b))

static uint64_t load64(const uint8_t *p) {  // p is 8-byte aligned: one ld (RISC-V is little-endian)
    return *(const uint64_t *)(const void *)p;
}

__attribute__((noinline)) static void encrypt_zkne(const uint64_t rk[22], const uint8_t in[16], uint8_t out[16]) {
    uint64_t s0 = load64(in) ^ rk[0], s1 = load64(in + 8) ^ rk[1], n0, n1;
    for (int round = 1; round < 10; round++) {
        AES64ESM(n0, s0, s1);
        AES64ESM(n1, s1, s0);
        s0 = n0 ^ rk[2 * round];
        s1 = n1 ^ rk[2 * round + 1];
    }
    AES64ES(n0, s0, s1);
    AES64ES(n1, s1, s0);
    s0 = n0 ^ rk[20];
    s1 = n1 ^ rk[21];
    *(uint64_t *)(void *)out = s0;
    *(uint64_t *)(void *)(out + 8) = s1;
}

#ifdef AES_DUP
__attribute__((noinline)) static int encrypt_dup(const uint64_t rk[22], const uint8_t in[16], uint8_t out[16]) {
    uint64_t a[2], b[2];
    encrypt_zkne(rk, in, (uint8_t *)a);
    encrypt_zkne(rk, in, (uint8_t *)b);
    uint64_t bad = (a[0] ^ b[0]) | (a[1] ^ b[1]);
    uint64_t keep = (uint64_t)0 - (bad == 0);  // all ones if the copies agree
    *(uint64_t *)(void *)out = a[0] & keep;
    *(uint64_t *)(void *)(out + 8) = a[1] & keep;
    return bad != 0;
}
#endif
#endif

#if defined(AES_ZKNE) || defined(AES_UNIT)
// fault.arm rs1, rs2 (custom-0 funct3 7): rs1 = target | lanes << 4 | k << 8 | pos << 16
#define FAULT_ARM(a, v) __asm__ volatile(".insn r CUSTOM_0, 7, 0, x0, %0, %1" ::"r"((uint64_t)(a)), "r"((uint64_t)(v)))
#endif

static inline uint64_t rdcycle(void) {
    uint64_t v;
    __asm__ volatile("rdcycle %0" : "=r"(v));
    return v;
}
static inline uint64_t rdinstret(void) {
    uint64_t v;
    __asm__ volatile("rdinstret %0" : "=r"(v));
    return v;
}
static int cmp_u64(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return x < y ? -1 : x > y;
}

static uint64_t g_rng;
static uint8_t rnd8(void) {  // xorshift64*
    g_rng ^= g_rng >> 12;
    g_rng ^= g_rng << 25;
    g_rng ^= g_rng >> 27;
    return (uint8_t)((g_rng * 0x2545f4914f6cdd1dULL) >> 56);
}

static void hex(const uint8_t *b, int n) {
    for (int i = 0; i < n; i++) printf("%02x", b[i]);
}

static void hex(const uint8_t *b, int n);
static uint8_t rnd8(void);

#if defined(AES_ZKNE) || defined(AES_UNIT)
// One experiment's faulted encryption. Returns the error flag.
#ifdef AES_ZKNE
static int encrypt_faulted(const uint64_t *rk64, const uint8_t *pt, uint8_t *ctf, int dbl) {
    uint64_t k = 14 + (rnd8() & 1);                  // aes64esm #14/#15: round 8, half 0/1
    uint64_t v = (uint64_t)(rnd8() | 1) << (8 * (rnd8() & 7));  // nonzero byte, random position
    FAULT_ARM(0 | k << 8, v);
#ifdef AES_DUP
    if (dbl) FAULT_ARM(0 | (k + 18) << 8, v);       // the same fault in the second copy
    return encrypt_dup(rk64, pt, ctf);
#else
    (void)dbl;
    encrypt_zkne(rk64, pt, ctf);
    return 0;
#endif
}
#else
static int encrypt_faulted(const uint64_t *rk64, const uint8_t *pt, uint8_t *ctf, int dbl) {
    (void)rk64;
    uint64_t pos = rnd8() & 15, v = rnd8() | 1;
    FAULT_ARM(1 | (dbl ? 3 : 1) << 4 | pos << 16, v);  // lane A, or both lanes
    encrypt_unit(pt, ctf);
    return unit_error();
}
#endif

static int dfa_main(int n, const uint8_t key[16], const uint64_t *rk64, int dbl) {
    uint8_t pt[16] __attribute__((aligned(8))), ct[16] __attribute__((aligned(8))), ctf[16] __attribute__((aligned(8)));
    printf("DFAKEY ");
    hex(key, 16);
    printf("\n");
    for (int e = 0; e < n; e++) {
        for (int i = 0; i < 16; i++) pt[i] = rnd8();
#if defined(AES_DUP)
        if (encrypt_dup(rk64, pt, ct)) return 1;    // no fault armed: must agree
#elif defined(AES_ZKNE)
        encrypt_zkne(rk64, pt, ct);
#else
        encrypt_unit(pt, ct);
        if (unit_error()) return 1;
#endif
        int err = encrypt_faulted(rk64, pt, ctf, dbl);
        printf("DFA ");
        hex(pt, 16);
        printf(" ");
        hex(ct, 16);
        printf(" ");
        hex(ctf, 16);
        printf(" %d\n", err);
    }
    return 0;
}
#endif

int main(int argc, char **argv) {
    int n = argc > 1 ? atoi(argv[1]) : 100;
    g_rng = argc > 2 ? strtoull(argv[2], NULL, 0) : 0x5ca5eedULL;
    if (!g_rng) g_rng = 1;
    uint8_t key[16];
    static uint8_t rk[176] __attribute__((aligned(8)));
    for (int i = 0; i < 16; i++) key[i] = rnd8();
    expand_key(key, rk);
#ifdef AES_ZKNE
    uint64_t rk64[22];
    for (int i = 0; i < 22; i++) rk64[i] = load64(rk + 8 * i);
#endif
#ifdef AES_UNIT
    {
        uint64_t k0 = 0, k1 = 0;
        for (int i = 7; i >= 0; i--) {
            k0 = (k0 << 8) | key[i];
            k1 = (k1 << 8) | key[8 + i];
        }
        AES_WR(0, k0);
        AES_WR(1, k1);
    }
#endif
#if defined(AES_ZKNE) || defined(AES_UNIT)
    if (argc > 3) {
        int dbl = !strcmp(argv[3], "double");
        if (!dbl && strcmp(argv[3], "byte")) return 2;
#if defined(AES_ZKNE) && !defined(AES_DUP)
        if (dbl) return 2;                          // one copy: nothing to fault twice
#endif
#ifdef AES_ZKNE
        return dfa_main(n, key, rk64, dbl);
#else
        return dfa_main(n, key, NULL, dbl);
#endif
    }
#endif
#ifdef AES_TTABLE
    uint32_t rk32[44];
    build_tables();
    for (int i = 0; i < 44; i++) rk32[i] = load32be(rk + 4 * i);
#endif
    uint8_t *pt = malloc(16 * (size_t)n), *ct = malloc(16 * (size_t)n);  // malloc: 16-byte aligned
    uint64_t *cyc = malloc(8 * (size_t)n), *ins = malloc(8 * (size_t)n);
    if (!pt || !ct || !cyc || !ins) return 1;
    uint64_t c0, i0, base_c = ~0ULL, base_i = ~0ULL;
    for (int t = 0; t < 16; t++) {  // overhead of the measurement and the bare markers
        c0 = rdcycle();
        i0 = rdinstret();
        sca_begin();
        sca_end();
        uint64_t dc = rdcycle() - c0, di = rdinstret() - i0;
        if (dc < base_c) base_c = dc;
        if (di < base_i) base_i = di;
    }
    for (int t = 0; t < n; t++) {
        for (int i = 0; i < 16; i++) pt[16 * t + i] = rnd8();
        c0 = rdcycle();
        i0 = rdinstret();
        sca_begin();
#if defined(AES_DUP)
        if (encrypt_dup(rk64, pt + 16 * t, ct + 16 * t)) return 1;
#elif defined(AES_ZKNE)
        encrypt_zkne(rk64, pt + 16 * t, ct + 16 * t);
#elif defined(AES_TTABLE)
        encrypt_ttable(rk32, pt + 16 * t, ct + 16 * t);
#elif defined(AES_UNIT)
        encrypt_unit(pt + 16 * t, ct + 16 * t);
#else
        encrypt(rk, pt + 16 * t, ct + 16 * t);
#endif
        sca_end();
        cyc[t] = rdcycle() - c0 - base_c;
        ins[t] = rdinstret() - i0 - base_i;
    }
    printf("SKIP 16\n");  // marker windows of the overhead loop, before the encryptions
    printf("KEY ");
    hex(key, 16);
    printf("\n");
    for (int t = 0; t < n; t++) {
        printf("PT ");
        hex(pt + 16 * t, 16);
        printf(" CT ");
        hex(ct + 16 * t, 16);
        printf("\n");
    }
    qsort(cyc, (size_t)n, 8, cmp_u64);
    qsort(ins, (size_t)n, 8, cmp_u64);
    printf("TIMING cycles=%llu instret=%llu\n", (unsigned long long)cyc[n / 2], (unsigned long long)ins[n / 2]);
    return 0;
}
