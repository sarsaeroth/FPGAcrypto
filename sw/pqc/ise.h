/* The FPGAcrypto PQC instruction-set extension (beads fpga-q3u), as seen from C.
 *
 * custom-0 opcode, R-type. The semantics, and the gem5 model of them, are in
 * gem5/src/arch/riscv/pqc_ise.hh (patches/gem5-pqc-ise.patch); the hardware is
 * designs/keccak.v, designs/ntt_bf.v, designs/ntt_poly.v and designs/pwm.v.
 *
 *   kc.wr  rs1, rs2    funct3 0, funct7 0   Keccak unit lane[rs1] = rs2
 *   kc.perm            funct3 0, funct7 1   Keccak-f[1600] on the unit's 25 lanes
 *   kc.rd  rd, rs1     funct3 0, funct7 2   rd = lane[rs1] (rs1 = 25: keccak_dup error flag)
 *   ntt.bf rd, rs1, rs2 funct3 1, funct7 m  one butterfly: rs1 = a | b << 32, rs2 = zeta,
 *                                           rd = a' | b' << 32, all canonical in [0, q).
 *                                           m bit 0: 0 Cooley-Tukey (a + zeta b, a - zeta b),
 *                                           1 Gentleman-Sande (a + b, (a - b) zeta);
 *                                           m bit 1: 0 q = 3329, 1 q = 8380417.
 *   np.wr  rs1, rs2    funct3 2, funct7 0|d<<1   polynomial NTT unit (designs/ntt_poly.v):
 *                                           coefficients 2 rs1, 2 rs1 + 1 = rs2 low, high
 *                                           (canonical for modulus d)
 *   np.rd  rd, rs1     funct3 2, funct7 4   rd = coefficient 2 rs1 | coefficient 2 rs1 + 1 << 32
 *   np.ntt             funct3 2, funct7 8|d<<1|inv  whole forward (inv 0) or unscaled inverse
 *                                           (inv 1) NTT of the unit's 256 coefficients
 *   pw.mul rd, rs1, rs2 funct3 4, funct7 f  pointwise multiplication unit (designs/pwm.v, beads
 *                                           fpga-6n1.4). Signed coefficients in (-q, q) in,
 *                                           canonical out, Montgomery factor as the reference:
 *                                           f < 64, ML-KEM: four 16-bit fields (rd likewise),
 *                                           two base multiplications, root index f (pair 0
 *                                           with zeta = 17^brv7(64 + f), pair 1 with -zeta),
 *                                           each product times 2^-16;
 *                                           f = 64, ML-DSA: two 32-bit fields, a_i b_i 2^-32
 *
 * With -DPQC_ISE_EMU the same operations are plain C, so the conversion code around them
 * can be checked natively against ACVP before running on gem5.
 *
 * With -DPQC_ISE_MMIO (beads fpga-3qk.8) the same units sit behind a memory-mapped register
 * file instead (gem5 PqcMmio, configs/riscv_se.py --mmio, mapped at ISE_MMIO_VA): operands
 * move by uncached loads and stores, a command register starts an operation, and the
 * software polls a status register. Only the polynomial-level units: a bus round trip per
 * butterfly or per pw.mul word would be pointless, so ISE_PW_POLY moves whole polynomials.
 */
#ifndef PQC_ISE_H
#define PQC_ISE_H

#include <stdint.h>

/* Root-of-unity tables for the butterfly: canonical zeta^brv(k) mod q, without the
 * reference code's Montgomery factor. Computed here from the primitive root rather
 * than converted from the reference tables. */
static inline uint32_t ise_powmod(uint64_t b, unsigned e, uint64_t q) {
    uint64_t r = 1;
    b %= q;
    while (e) {
        if (e & 1) r = r * b % q;
        b = b * b % q;
        e >>= 1;
    }
    return (uint32_t)r;
}
static inline unsigned ise_brv(unsigned k, unsigned bits) {
    unsigned r = 0;
    for (unsigned i = 0; i < bits; i++) r |= ((k >> i) & 1) << (bits - 1 - i);
    return r;
}


#ifdef PQC_ISE_EMU
#include <stdio.h>
#include <stdlib.h>

extern uint64_t ise_emu_lanes[25];
void ise_emu_permute(uint64_t lanes[25]);

static inline void ise_kc_wr(uint64_t i, uint64_t v) { ise_emu_lanes[i] = v; }
static inline void ise_kc_perm(void) { ise_emu_permute(ise_emu_lanes); }
static inline uint64_t ise_kc_rd(uint64_t i) { return ise_emu_lanes[i]; }
static inline uint64_t ise_kc_err(void) { return 0; } /* the emulation has one lane */

static inline uint64_t ise_ntt_bf(unsigned m, uint64_t x, uint64_t zeta) {
    const uint64_t q = (m & 2) ? 8380417 : 3329;
    const uint64_t a = x & 0xffffffffu, b = x >> 32;
    uint64_t a2, b2;
    if (a >= q || b >= q || zeta >= q) {
        fprintf(stderr, "ntt.bf: operand not in [0, q): a=%llu b=%llu zeta=%llu q=%llu\n",
                (unsigned long long)a, (unsigned long long)b, (unsigned long long)zeta,
                (unsigned long long)q);
        abort();
    }
    if (m & 1) {
        a2 = (a + b) % q;
        b2 = (a + q - b) % q * zeta % q;
    } else {
        const uint64_t t = b * zeta % q;
        a2 = (a + t) % q;
        b2 = (a + q - t) % q;
    }
    return a2 | b2 << 32;
}
#define ISE_NTT_BF(m, x, z) ise_ntt_bf((m), (x), (z))
#define ISE_NTT_BF8(m, x, z) \
    do { for (unsigned ise_u_ = 0; ise_u_ < 8; ise_u_++) (x)[ise_u_] = ise_ntt_bf((m), (x)[ise_u_], (z)[ise_u_]); } while (0)

/* Polynomial NTT unit: same layer order and roots as designs/ntt_poly.v. */
extern uint64_t ise_emu_poly[256];
void ise_emu_poly_ntt(unsigned dsa, unsigned inverse);
static inline void ise_np_wr(unsigned dsa, uint64_t p, uint64_t v) {
    const uint64_t q = dsa ? 8380417 : 3329;
    if (p >= 128 || (v & 0xffffffffu) >= q || (v >> 32) >= q) {
        fprintf(stderr, "np.wr: index or coefficient out of range\n");
        abort();
    }
    ise_emu_poly[2 * p] = v & 0xffffffffu;
    ise_emu_poly[2 * p + 1] = v >> 32;
}
static inline uint64_t ise_np_rd(uint64_t p) { return ise_emu_poly[2 * p] | ise_emu_poly[2 * p + 1] << 32; }
#define ISE_NP_WR(dsa, p, v) ise_np_wr((dsa), (p), (v))
#define ISE_NP_NTT(dsa, inv) ise_emu_poly_ntt((dsa), (inv))

/* Pointwise multiplication unit, as pqc_ise.hh pwMul. */
static inline uint64_t ise_pw_mul(unsigned f, uint64_t x, uint64_t y) {
    const int dsa = f == 64;
    const int64_t q = dsa ? 8380417 : 3329;
    const unsigned fields = dsa ? 2 : 4, width = dsa ? 32 : 16;
    int64_t a[4], b[4];
    uint64_t c[4], r = 0;
    for (unsigned i = 0; i < fields; i++) {
        a[i] = dsa ? (int32_t)(uint32_t)(x >> (32 * i)) : (int16_t)(uint16_t)(x >> (16 * i));
        b[i] = dsa ? (int32_t)(uint32_t)(y >> (32 * i)) : (int16_t)(uint16_t)(y >> (16 * i));
        if (f > 64 || a[i] <= -q || a[i] >= q || b[i] <= -q || b[i] >= q) {
            fprintf(stderr, "pw.mul: root index or coefficient out of range: f=%u a=%lld b=%lld\n", f,
                    (long long)a[i], (long long)b[i]);
            abort();
        }
        a[i] = (a[i] + q) % q;
        b[i] = (b[i] + q) % q;
    }
    const uint64_t rinv = ise_powmod(dsa ? (1ull << 32) % q : (1ull << 16) % q, (unsigned)q - 2, q);
    if (dsa) {
        for (unsigned i = 0; i < 2; i++) c[i] = (uint64_t)(a[i] * b[i] % q) * rinv % q;
    } else {
        const uint64_t z = ise_powmod(17, ise_brv(64 + f, 7), q);
        for (unsigned p = 0; p < 2; p++) {
            const uint64_t zp = p ? (q - z) % q : z;
            const uint64_t a0 = a[2 * p], a1 = a[2 * p + 1], b0 = b[2 * p], b1 = b[2 * p + 1];
            c[2 * p] = (a0 * b0 + (a1 * b1 % q) * zp) % q * rinv % q;
            c[2 * p + 1] = (a0 * b1 + a1 * b0) % q * rinv % q;
        }
    }
    for (unsigned i = 0; i < fields; i++) r |= c[i] << (width * i);
    return r;
}
#define ISE_PW_MUL(f, x, y) ise_pw_mul((f), (x), (y))

#elif defined(PQC_ISE_MMIO)

#define ISE_MMIO_VA 0x200000000ULL
#define ISE_MMIO ((volatile uint64_t *)ISE_MMIO_VA)
/* word offsets (register map: gem5/src/dev/riscv/pqc_mmio.hh) */
#define ISE_MMIO_CMD 32
#define ISE_MMIO_STATUS 33
#define ISE_MMIO_PWERR 34
#define ISE_MMIO_NP 512
#define ISE_MMIO_PWA 1024
#define ISE_MMIO_PWB 1152
#define ISE_MMIO_PWR 1280
#define ISE_MMIO_AESIN 1536
#define ISE_MMIO_AESOUT 1540
#define ISE_MMIO_AESERR 1542

/* Start a command and wait for it: the fence orders the command store before the status
 * loads (RISC-V device I/O: fence o,i), then poll. */
static inline void ise_mmio_cmd(uint64_t c) {
    ISE_MMIO[ISE_MMIO_CMD] = c;
    __asm__ volatile("fence o,i" ::: "memory");
    while (ISE_MMIO[ISE_MMIO_STATUS]) {
    }
}
static inline void ise_kc_wr(uint64_t i, uint64_t v) { ISE_MMIO[i] = v; }
static inline void ise_kc_perm(void) { ise_mmio_cmd(0x01); }
static inline uint64_t ise_kc_rd(uint64_t i) { return ISE_MMIO[i]; }
static inline uint64_t ise_kc_err(void) { return ISE_MMIO[25]; }
#define ISE_NP_WR(dsa, p, v) (ISE_MMIO[ISE_MMIO_NP + (p)] = (v))
static inline uint64_t ise_np_rd(uint64_t p) { return ISE_MMIO[ISE_MMIO_NP + p]; }
#define ISE_NP_NTT(dsa, inv) ise_mmio_cmd(0x10 | (dsa) << 1 | (inv))
/* Whole polynomial: 4 * groups words (16 groups: ML-KEM, root index = word; 32: ML-DSA) */
static inline void ise_mmio_pw_poly(uint64_t *r, const uint64_t *a, const uint64_t *b, unsigned n) {
    for (unsigned k = 0; k < n; k++) {
        ISE_MMIO[ISE_MMIO_PWA + k] = a[k];
        ISE_MMIO[ISE_MMIO_PWB + k] = b[k];
    }
    ise_mmio_cmd(0x20 | (n == 128));
    for (unsigned k = 0; k < n; k++) r[k] = ISE_MMIO[ISE_MMIO_PWR + k];
}
#define ISE_PW_POLY(r, a, b, groups, F0, F1, F2, F3) ise_mmio_pw_poly((r), (a), (b), 4 * (groups))
/* AES-128 block unit: halves 0 key lo, 1 key hi, 2 pt lo, 3 pt hi; out 0 lo, 1 hi, 2 error */
static inline void ise_aes_wr(uint64_t i, uint64_t v) { ISE_MMIO[ISE_MMIO_AESIN + i] = v; }
static inline void ise_aes_enc(void) { ise_mmio_cmd(0x30); }
static inline uint64_t ise_aes_rd(uint64_t i) { return ISE_MMIO[ISE_MMIO_AESOUT + i]; }

#else /* real instructions */

/* volatile + "memory": the Keccak unit's state is invisible to the compiler, so these
 * must stay in program order relative to each other. */
static inline void ise_kc_wr(uint64_t i, uint64_t v) {
    __asm__ volatile(".insn r CUSTOM_0, 0, 0, x0, %0, %1" : : "r"(i), "r"(v) : "memory");
}
static inline void ise_kc_perm(void) {
    __asm__ volatile(".insn r CUSTOM_0, 0, 1, x0, x0, x0" : : : "memory");
}
static inline uint64_t ise_kc_rd(uint64_t i) {
    uint64_t v;
    __asm__ volatile(".insn r CUSTOM_0, 0, 2, %0, %1, x0" : "=r"(v) : "r"(i) : "memory");
    return v;
}
/* kc.rd of lane 25: keccak_dup's sticky error flag (lanes disagreed), cleared by the read.
 * Always 0 behind the single-lane keccak core. */
static inline uint64_t ise_kc_err(void) { return ise_kc_rd(25); }
/* ntt.bf is a pure function of its registers, so the compiler may schedule it freely. */
#define ISE_NTT_BF(m, x, z) ({                                                    \
    uint64_t ise_r_;                                                              \
    __asm__(".insn r CUSTOM_0, 1, %3, %0, %1, %2" : "=r"(ise_r_) : "r"(x), "r"(z), "i"(m)); \
    ise_r_; })
/* Eight butterflies in place on x[0..7] with roots z[0..7], from one asm statement so they
 * issue back to back: the compiler would otherwise store each result as soon as it is
 * produced, and on an in-order core that store waits out the unit's whole latency. */
#define ISE_NTT_BF8(m, x, z)                                                      \
    __asm__(                                                                      \
        ".insn r CUSTOM_0, 1, %16, %0, %0, %8\n\t"  \
        ".insn r CUSTOM_0, 1, %16, %1, %1, %9\n\t"  \
        ".insn r CUSTOM_0, 1, %16, %2, %2, %10\n\t"  \
        ".insn r CUSTOM_0, 1, %16, %3, %3, %11\n\t"  \
        ".insn r CUSTOM_0, 1, %16, %4, %4, %12\n\t"  \
        ".insn r CUSTOM_0, 1, %16, %5, %5, %13\n\t"  \
        ".insn r CUSTOM_0, 1, %16, %6, %6, %14\n\t"  \
        ".insn r CUSTOM_0, 1, %16, %7, %7, %15\n\t"  \
        : "+r"((x)[0]), "+r"((x)[1]), "+r"((x)[2]), "+r"((x)[3]),                 \
          "+r"((x)[4]), "+r"((x)[5]), "+r"((x)[6]), "+r"((x)[7])                  \
        : "r"((z)[0]), "r"((z)[1]), "r"((z)[2]), "r"((z)[3]),                     \
          "r"((z)[4]), "r"((z)[5]), "r"((z)[6]), "r"((z)[7]), "i"(m))

/* AES-128 block unit (aes.wr / aes.enc / aes.rd, funct3 3): halves 0 key lo, 1 key hi,
 * 2 pt lo, 3 pt hi; out 0 lo, 1 hi, 2 error (aes_fault) */
static inline void ise_aes_wr(uint64_t i, uint64_t v) {
    __asm__ volatile(".insn r CUSTOM_0, 3, 0, x0, %0, %1" : : "r"(i), "r"(v) : "memory");
}
static inline void ise_aes_enc(void) { __asm__ volatile(".insn r CUSTOM_0, 3, 1, x0, x0, x0" ::: "memory"); }
static inline uint64_t ise_aes_rd(uint64_t i) {
    uint64_t v;
    __asm__ volatile(".insn r CUSTOM_0, 3, 2, %0, %1, x0" : "=r"(v) : "r"(i) : "memory");
    return v;
}

/* Polynomial NTT unit. np.wr/np.rd are volatile like the Keccak ones: the unit's memory is
 * invisible to the compiler. */
#define ISE_NP_WR(dsa, p, v) \
    __asm__ volatile(".insn r CUSTOM_0, 2, %2, x0, %0, %1" : : "r"(p), "r"(v), "i"((dsa) << 1) : "memory")
static inline uint64_t ise_np_rd(uint64_t p) {
    uint64_t v;
    __asm__ volatile(".insn r CUSTOM_0, 2, 4, %0, %1, x0" : "=r"(v) : "r"(p) : "memory");
    return v;
}
#define ISE_NP_NTT(dsa, inv) \
    __asm__ volatile(".insn r CUSTOM_0, 2, %0, x0, x0, x0" : : "i"(8 | (dsa) << 1 | (inv)) : "memory")

/* pw.mul is a pure function of its registers. */
#define ISE_PW_MUL(f, x, y) ({                                                    \
    uint64_t ise_r_;                                                              \
    __asm__(".insn r CUSTOM_0, 4, %3, %0, %1, %2" : "=r"(ise_r_) : "r"(x), "r"(y), "i"(f)); \
    ise_r_; })

/* A whole polynomial through pw.mul: 4 * groups instructions on 64-bit words a[], b[] -> r[]
 * (8-byte aligned; r may alias a or b). The assembler unrolls it (.rept), because the root
 * index is an immediate: F0..F3 are the funct7 of the four instructions in group ise_g, as
 * assembler expressions. Each group loads its eight operands, issues its four instructions
 * back to back (the unit is pipelined) and then stores. */
#define ISE_PW_POLY(r, a, b, groups, F0, F1, F2, F3) do {                         \
    uint64_t t0_, t1_, t2_, t3_, t4_, t5_, t6_, t7_;                              \
    __asm__ volatile(                                                             \
        ".set ise_g, 0\n\t"                                                       \
        ".rept " #groups "\n\t"                                                  \
        "ld %[t0], 32*ise_g+0(%[pa])\n\t"                                         \
        "ld %[t1], 32*ise_g+0(%[pb])\n\t"                                         \
        "ld %[t2], 32*ise_g+8(%[pa])\n\t"                                         \
        "ld %[t3], 32*ise_g+8(%[pb])\n\t"                                         \
        "ld %[t4], 32*ise_g+16(%[pa])\n\t"                                        \
        "ld %[t5], 32*ise_g+16(%[pb])\n\t"                                        \
        "ld %[t6], 32*ise_g+24(%[pa])\n\t"                                        \
        "ld %[t7], 32*ise_g+24(%[pb])\n\t"                                        \
        ".insn r CUSTOM_0, 4, " F0 ", %[t0], %[t0], %[t1]\n\t"                   \
        ".insn r CUSTOM_0, 4, " F1 ", %[t2], %[t2], %[t3]\n\t"                   \
        ".insn r CUSTOM_0, 4, " F2 ", %[t4], %[t4], %[t5]\n\t"                   \
        ".insn r CUSTOM_0, 4, " F3 ", %[t6], %[t6], %[t7]\n\t"                   \
        "sd %[t0], 32*ise_g+0(%[pr])\n\t"                                         \
        "sd %[t2], 32*ise_g+8(%[pr])\n\t"                                         \
        "sd %[t4], 32*ise_g+16(%[pr])\n\t"                                        \
        "sd %[t6], 32*ise_g+24(%[pr])\n\t"                                        \
        ".set ise_g, ise_g+1\n\t"                                                 \
        ".endr"                                                                   \
        : [t0] "=&r"(t0_), [t1] "=&r"(t1_), [t2] "=&r"(t2_), [t3] "=&r"(t3_),     \
          [t4] "=&r"(t4_), [t5] "=&r"(t5_), [t6] "=&r"(t6_), [t7] "=&r"(t7_)      \
        : [pr] "r"(r), [pa] "r"(a), [pb] "r"(b)                                   \
        : "memory");                                                              \
} while (0)

#endif

/* Butterflies issued together (ISE_NTT_BF8). The unit is pipelined, so on an in-order
 * core a batch costs about 7 * issue interval + latency instead of 8 * latency. */
#define ISE_NTT_BATCH 8

#define ISE_NTT_KEM_CT 0
#define ISE_NTT_KEM_GS 1
#define ISE_NTT_DSA_CT 2
#define ISE_NTT_DSA_GS 3

#endif
