#!/usr/bin/env python3
"""Summarize ECP5 synthesis results, plus hardware latency where cycle counts are known.

Usage: synth_report.py SYNTH_DIR [TEST_LOG] [--json OUT] [--cpu-mhz F] > results/synth_ecp5.md

SYNTH_DIR holds the *.report.json files from scripts/synth_ecp5.sh.
TEST_LOG (optional) is `make test` output. Lines of the form
"CYCLES <name> <n>" give each design's start->done latency in cycles, and the
hardware latency is then n / f_max. "ISSUE <name> <n>" gives the issue interval of a
pipelined core (cycles between accepted inputs, checked by its testbench); without one,
the core is busy for its whole latency.

This is the hardware layer of the timing method (beads fpga-9dd). --json writes the
same numbers, plus their cost in CPU cycles at --cpu-mhz under two coupling models,
for the gem5 custom-instruction models to read, so gem5 never times RTL itself.

It also checks that each countermeasure survived synthesis (COUNTERMEASURE_FF) and
exits non-zero if one did not, after printing the table. A countermeasure whose logic
never reaches an output (a fake datapath, a duplicate lane) is dead code to Yosys and
can be deleted without any simulation test noticing (beads fpga-r9q).
"""
import argparse
import json
import math
import pathlib
import re
import sys

# design -> (naive core, minimum extra flip-flops over it, what they are). The AES wrappers
# differ only in the extra input registers, which are included in the minimum.
COUNTERMEASURE_FF = {
    "aes_hiding": ("aes_basic", 128 + 256, "fake_key input register + fake state and round key"),
    "aes_fault": ("aes_basic", 128 + 4 + 1 + 128, "lane B state, round key, round counter, busy + fault_key input register"),
    "keccak_dup": ("keccak", 1600 + 1600, "lane B state + lane B input copy"),
}

RESOURCES = [
    ("TRELLIS_COMB", "LUT4"),
    ("TRELLIS_FF", "FF"),
    ("MULT18X18D", "DSP 18x18"),
    ("DP16KD", "EBR"),
]


def log_estimate(log):
    """(f_max, utilization) from a nextpnr log that stopped before routing finished."""
    if not log.exists():
        return None, {}
    text = log.read_text(errors="replace")
    f = re.findall(r"Max frequency for clock '[^']*': ([\d.]+) MHz", text)
    util = {m[1]: {"used": int(m[2]), "available": int(m[3])}
            for m in re.finditer(r"^Info:\s+(\w+):\s+(\d+)/\s*(\d+)", text, re.M)}
    util = {k: v for k, v in util.items()}
    return (float(f[-1]) if f else None), util


def cpu_cycles(hw_cycles, fmax_mhz, cpu_mhz):
    """CPU cycles covering hw_cycles of a core clocked at fmax_mhz."""
    return math.ceil(hw_cycles * cpu_mhz / fmax_mhz - 1e-9)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("synth_dir", type=pathlib.Path)
    ap.add_argument("test_log", type=pathlib.Path, nargs="?")
    ap.add_argument("--json", type=pathlib.Path, help="write per-design latency for gem5 here")
    ap.add_argument("--cpu-mhz", type=float, default=1000.0,
                    help="CPU clock for the CPU-cycle columns (configs/riscv_se.py default: 1 GHz)")
    args = ap.parse_args()
    synth_dir = args.synth_dir
    cycles = {}
    issue = {}
    if args.test_log:
        for line in args.test_log.read_text().splitlines():
            # "CYCLES <name> <n>", or "CYCLES <name> <min> <max>" for data-dependent latency
            m = re.match(r"CYCLES (\S+) (\d+)(?: (\d+))?\s*$", line.strip())
            if m:
                lo = int(m.group(2))
                cycles[m.group(1)] = (lo, int(m.group(3)) if m.group(3) else lo)
            m = re.match(r"ISSUE (\S+) (\d+)\s*$", line.strip())
            if m:
                issue[m.group(1)] = int(m.group(2))

    rows = []
    ffs = {}
    units = {}
    estimated = set()
    for name in sorted({p.name.split(".")[0] for p in synth_dir.glob("*.report.json")}
                       | {p.name.split(".")[0] for p in synth_dir.glob("*.pnr.log")}):
        rep = synth_dir / f"{name}.report.json"
        if rep.exists():
            r = json.loads(rep.read_text())
            fmax = min((c["achieved"] for c in r.get("fmax", {}).values()), default=None)
            util = r.get("utilization", {})
        else:
            # nextpnr did not finish routing: its log holds the utilization and the f_max the
            # placer estimated, which routing usually lowers. Reported, but marked.
            fmax, util = log_estimate(synth_dir / f"{name}.pnr.log")
            if fmax is None:
                continue
            estimated.add(name)
        cells = [str(util.get(k, {}).get("used", 0)) for k, _ in RESOURCES]
        ffs[name] = util.get("TRELLIS_FF", {}).get("used", 0)
        n = cycles.get(name)
        if n is not None and fmax:
            lo, hi = n
            ii = issue.get(name, hi)
            units[name] = {
                "fmax_mhz": round(fmax, 2),
                **({"fmax_estimate": "placement only: routing did not converge"} if name in estimated else {}),
                "cycles_min": lo,
                "cycles_max": hi,
                "issue_interval": ii,
                "ns_min": round(lo / fmax * 1000, 1),
                "ns_max": round(hi / fmax * 1000, 1),
                # io: one transfer through the core's host port (a Keccak lane, a coefficient
                # pair), which takes one core cycle
                "same_clock": {"latency": hi, "issue": ii, "io": 1},
                "own_clock": {"latency": cpu_cycles(hi, fmax, args.cpu_mhz),
                              "issue": cpu_cycles(ii, fmax, args.cpu_mhz),
                              "io": cpu_cycles(1, fmax, args.cpu_mhz)},
            }
        if n is not None:
            lo, hi = n
            span = str(lo) if lo == hi else f"{lo}-{hi}"
            if fmax:
                ns = f"{lo / fmax * 1000:.1f}" if lo == hi else f"{lo / fmax * 1000:.1f}-{hi / fmax * 1000:.1f}"
            else:
                ns = "n/a"
            lat = f"{span} | {ns}"
        else:
            lat = "see note | n/a"
        mark = " (est.)" if name in estimated else ""
        rows.append(f"| {name} | {fmax:.1f}{mark} | " if fmax else f"| {name} | n/a | ")
        rows[-1] += " | ".join(cells) + f" | {lat} |"

    lut_total = 83640
    print("# ECP5 synthesis results\n")
    print("Device LFE5U-85F (83,640 LUT4), speed grade 6 (slowest), out of context, "
          "nextpnr seed 1. f_max varies by a few percent with the seed. The AES and NTT "
          "cores are synthesized inside input-register wrappers (designs/synth_wrappers/) so "
          "the logic on their input paths is timed, and their FF counts include those registers. "
          "Keccak needs no wrapper because its inputs go straight into its state register.\n")
    print("| design | f_max (MHz) | " + " | ".join(lbl for _, lbl in RESOURCES)
          + " | latency (cycles) | latency (ns) |")
    print("|---|---|" + "---|" * len(RESOURCES) + "---|---|")
    for row in rows:
        print(row)
    print(f"\nThe LFE5U-85F has {lut_total:,} LUT4s. Latency is in cycles from `start` "
          "to `ready`/`done`, taken from the `CYCLES` lines in `make test` output. "
          "\"see note\" means no `CYCLES` line was found for that design. "
          "For rsa_basic and rsa_blind the latency depends on the data by design.")
    if estimated:
        print("\n(est.): nextpnr did not finish routing " + ", ".join(sorted(estimated)) + ". The f_max is "
              "the placer's estimate, which routing usually lowers, and the area is after packing.")

    if units:
        mhz = args.cpu_mhz
        print(f"\n## Cost as a custom instruction on a {mhz:g} MHz CPU\n")
        print("What gem5 should charge for one use of each core (beads fpga-9dd). gem5 never times "
              "the RTL; it takes these numbers. Two coupling models bracket the cost, and neither "
              "counts moving operands between registers and the unit:\n")
        print("- **same clock**: the unit runs at the CPU clock and takes its RTL cycle count. This "
              "is the ASIC / hard-macro view; it assumes the logic would close timing at the CPU "
              "clock without extra pipeline stages, which these ECP5 results do not show.")
        print(f"- **own clock**: the unit runs at its ECP5 f_max, so its latency in ns is rounded "
              f"up to whole {mhz:g} MHz CPU cycles. This is an FPGA soft accelerator beside a "
              "fast core, ignoring clock-crossing cost.\n")
        print("Moving one operand through a unit's host port (a Keccak lane, an NTT coefficient pair) "
              "takes one unit cycle: 1 CPU cycle under same clock, one f_max period rounded up under "
              "own clock (`io` in hw_latency.json).\n")
        print("Issue interval is the number of cycles before the unit accepts its next input: 1 for "
              "the pipelined NTT butterfly (checked by its testbench), the full latency for the "
              "others. For data-dependent cores the worst case is used.\n")
        print("| design | RTL cycles | issue interval | same clock: latency / issue | own clock: latency / issue |")
        print("|---|---|---|---|---|")
        for name, u in sorted(units.items()):
            print(f"| {name} | {u['cycles_max']} | {u['issue_interval']} | "
                  f"{u['same_clock']['latency']} / {u['same_clock']['issue']} | "
                  f"{u['own_clock']['latency']} / {u['own_clock']['issue']} |")
    if args.json:
        args.json.write_text(json.dumps({"cpu_mhz": args.cpu_mhz, "units": units}, indent=2) + "\n")

    failed = []
    if any(base in ffs for base, _, _ in COUNTERMEASURE_FF.values()):
        print("\n## Countermeasure survival checks\n")
        print("A countermeasure that never reaches an output can be deleted by synthesis. "
              "These checks require its registers to be present after place and route.\n")
        for name, (base, extra, what) in sorted(COUNTERMEASURE_FF.items()):
            if name not in ffs or base not in ffs:
                continue
            need = ffs[base] + extra
            ok = ffs[name] >= need
            print(f"- {name}: {ffs[name]} FF, needs >= {need} ({base} {ffs[base]} + {extra}: {what}): "
                  + ("PASS" if ok else "FAIL"))
            if not ok:
                failed.append(name)
    if failed:
        print(f"synth_report: countermeasure logic removed by synthesis in: {', '.join(failed)}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
