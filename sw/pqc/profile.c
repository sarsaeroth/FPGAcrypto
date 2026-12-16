// Function-level cycle profiler for -finstrument-functions builds (beads fpga-474).
// Exclusive cycles: time is charged to the function on top of the call stack. Prints
// "PROF <address> <calls> <cycles>"; scripts/pqc_profile.py maps addresses to names.
#include <stdint.h>
#include <stdio.h>
#include "timing.h"

#define NI __attribute__((no_instrument_function))
#define SLOTS 1024
#define DEPTH 256

static struct { void *fn; uint64_t calls, cycles; } g_tab[SLOTS];
static int g_stack[DEPTH];
static int g_sp;
static uint64_t g_last;
static int g_on;

NI static int slot(void *fn) {
    unsigned h = (unsigned)(((uintptr_t)fn >> 2) * 2654435761u) % SLOTS;
    while (g_tab[h].fn && g_tab[h].fn != fn) h = (h + 1) % SLOTS;
    g_tab[h].fn = fn;
    return (int)h;
}

NI void pqc_profile_start(void) {
    for (int i = 0; i < SLOTS; i++) g_tab[i].fn = 0, g_tab[i].calls = g_tab[i].cycles = 0;
    g_sp = 0;
    g_on = 1;
    g_last = pqc_cycles();
}

NI void pqc_profile_stop(const char *label) {
    g_on = 0;
    for (int i = 0; i < SLOTS; i++)
        if (g_tab[i].fn) printf("PROF %s %p %llu %llu\n", label, g_tab[i].fn, (unsigned long long)g_tab[i].calls,
                                (unsigned long long)g_tab[i].cycles);
}

NI void __cyg_profile_func_enter(void *fn, void *site) {
    (void)site;
    if (!g_on) return;
    uint64_t now = pqc_cycles();
    if (g_sp > 0) g_tab[g_stack[g_sp - 1]].cycles += now - g_last;
    int s = slot(fn);
    g_tab[s].calls++;
    if (g_sp < DEPTH) g_stack[g_sp++] = s;
    g_last = pqc_cycles();
}

NI void __cyg_profile_func_exit(void *fn, void *site) {
    (void)fn;
    (void)site;
    if (!g_on) return;
    uint64_t now = pqc_cycles();
    if (g_sp > 0) g_tab[g_stack[--g_sp]].cycles += now - g_last;
    g_last = pqc_cycles();
}
