// Window markers for gem5 leakage traces (beads fpga-3qk.1).
//
// scripts/gem5_leakage.py cuts gem5's instruction trace into one window per operation: from
// the first instruction after sca_begin() returns to the call of sca_end(). The markers are
// out-of-line, do nothing, and must keep these names (the parser matches the trace's symbol
// column). Every operation to be traced must be bracketed exactly once.
#pragma once

__attribute__((noinline)) void sca_begin(void);
__attribute__((noinline)) void sca_end(void);

#ifdef SCA_MARKERS_IMPL
__attribute__((noinline)) void sca_begin(void) { __asm__ volatile("" ::: "memory"); }
__attribute__((noinline)) void sca_end(void) { __asm__ volatile("" ::: "memory"); }
#endif
