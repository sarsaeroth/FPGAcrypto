#!/usr/bin/env python3
"""Summarize the per-function cycle profile of the PQC baseline (beads fpga-474).

Usage: pqc_profile.py <nm output of the *_prof binary> <program output> [more outputs...] [--percall]

The program output holds "PROF <label> <address> <calls> <cycles>" lines (sw/pqc/profile.c)
and "BENCH ..." lines. Addresses are mapped to function names with the symbol table, and
functions are grouped into the kernels a hardware accelerator would target. Writes a
Markdown table to stdout.
"""
import re
import sys
from collections import defaultdict

# First match wins. Names are matched after the pqcrystals_<scheme>_ref_ prefix is removed.
CATEGORIES = [
    ("Keccak (SHA3/SHAKE)", r"keccak|shake|sha3|absorb|squeeze|stream(128|256)|^xof|^prf|^rkprf|^hash_[hgj]"),
    ("NTT / pointwise mult", r"ntt|basemul|pointwise|tomont|montgomery"),
    ("sampling", r"rej_|cbd|getnoise|uniform|gen_matrix|challenge|expand"),
    ("packing / compression", r"pack|compress|tobytes|frombytes|tomsg|frommsg|_t[01]|^poly(vec)?(z|w1|eta)"),
    ("reduction / rounding", r"reduce|caddq|freeze|power2round|decompose|hint|chknorm|csubq|shiftl"),
    ("add / sub", r"_add$|_sub$|add$|sub$"),
]


KERNELS = r"KeccakF1600_StatePermute|ntt|invntt|invntt_tomont|poly_basemul_montgomery|poly_pointwise_montgomery"


def short(name):
    return re.sub(r"^pqcrystals_[a-z0-9]+_(ref|fips202_ref)_", "", name)


def category(name):
    for cat, pat in CATEGORIES:
        if re.search(pat, name, re.IGNORECASE):
            return cat
    return "other"


def main():
    syms = {}
    for line in open(sys.argv[1]):
        parts = line.split()
        if len(parts) >= 3 and parts[1].lower() in ("t", "w"):
            syms[int(parts[0], 16)] = parts[2]

    prof = defaultdict(lambda: defaultdict(lambda: [0, 0]))  # label -> name -> [calls, cycles]
    bench = []
    for path in [a for a in sys.argv[2:] if not a.startswith("--")]:
        for line in open(path):
            m = re.match(r"PROF (\S+) (0x[0-9a-f]+) (\d+) (\d+)", line)
            if m:
                label, addr, calls, cyc = m.group(1), int(m.group(2), 16), int(m.group(3)), int(m.group(4))
                name = short(syms.get(addr, hex(addr)))
                prof[label][name][0] += calls
                prof[label][name][1] += cyc
            elif line.startswith("BENCH "):
                bench.append(line.split(None, 1)[1].strip())

    cats = [c for c, _ in CATEGORIES] + ["other"]
    print("| operation | " + " | ".join(cats) + " | top functions (share of cycles) |")
    print("|---" * (len(cats) + 2) + "|")
    for label, funcs in prof.items():
        total = sum(c for _, c in funcs.values()) or 1
        by_cat = defaultdict(int)
        for name, (_, cyc) in funcs.items():
            by_cat[category(name)] += cyc
        top = sorted(funcs.items(), key=lambda kv: -kv[1][1])[:4]
        top_s = ", ".join(f"{n} {100 * c / total:.0f}%" for n, (_, c) in top)
        print(f"| {label} | " + " | ".join(f"{100 * by_cat[c] / total:.0f}%" for c in cats) + f" | {top_s} |")
    # Cost per call of the kernels an accelerator would replace (compare with the RTL CYCLES).
    if "--percall" in sys.argv:
        print()
        print("| operation | kernel | calls | cycles per call |")
        print("|---|---|---|---|")
        for label, funcs in prof.items():
            # ML-KEM's poly_basemul_montgomery calls basemul() (another file, not inlined) per
            # coefficient pair; charge those cycles to it, so baseline and pw.mul builds compare
            # whole polynomials. Each of the 128 instrumented basemul calls adds its own
            # instrumentation overhead to the baseline figure.
            if "basemul" in funcs and "poly_basemul_montgomery" in funcs:
                funcs = dict(funcs)
                pb = funcs["poly_basemul_montgomery"]
                funcs["poly_basemul_montgomery"] = [pb[0], pb[1] + funcs["basemul"][1]]
            for name, (calls, cyc) in sorted(funcs.items()):
                if calls and re.fullmatch(KERNELS, name):
                    print(f"| {label} | {name} | {calls} | {cyc // calls} |")
    if bench:
        print()
        for b in bench:
            print(f"    {b}")


if __name__ == "__main__":
    main()
