// Cycle and instruction counters. On RISC-V these are the rdcycle/rdinstret CSRs, which
// gem5 implements (simulated cycles of the configured CPU). On x86, the TSC (no instret).
#pragma once
#include <stdint.h>

__attribute__((no_instrument_function)) static inline uint64_t pqc_cycles(void) {
#if defined(__riscv)
    uint64_t c;
    __asm__ volatile("rdcycle %0" : "=r"(c));
    return c;
#elif defined(__x86_64__)
    uint32_t lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | lo;
#else
    return 0;
#endif
}

__attribute__((no_instrument_function)) static inline uint64_t pqc_instret(void) {
#if defined(__riscv)
    uint64_t c;
    __asm__ volatile("rdinstret %0" : "=r"(c));
    return c;
#else
    return 0;
#endif
}
