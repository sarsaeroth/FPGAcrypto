#!/usr/bin/env python3
"""Summarize ECP5 synthesis results, plus hardware latency where cycle counts are known.

Usage: synth_report.py SYNTH_DIR [TEST_LOG] > results/synth_ecp5.md

SYNTH_DIR holds the *.report.json files from scripts/synth_ecp5.sh.
TEST_LOG (optional) is `make test` output. Lines of the form
"CYCLES <name> <n>" give each design's start->done latency in cycles, and the
hardware latency is then n / f_max.

It also checks that each countermeasure survived synthesis (COUNTERMEASURE_FF) and
exits non-zero if one did not, after printing the table. A countermeasure whose logic
never reaches an output (a fake datapath, a duplicate lane) is dead code to Yosys and
can be deleted without any simulation test noticing (beads fpga-r9q).
"""
import json
import pathlib
import re
import sys

# design -> (minimum extra flip-flops over aes_basic, what they are). The wrappers
# differ only in the extra input registers, which are included in the minimum.
COUNTERMEASURE_FF = {
    "aes_hiding": (128 + 256, "fake_key input register + fake state and round key"),
    "aes_fault": (128 + 4 + 1 + 128, "lane B state, round key, round counter, busy + fault_key input register"),
}

RESOURCES = [
    ("TRELLIS_COMB", "LUT4"),
    ("TRELLIS_FF", "FF"),
    ("MULT18X18D", "DSP 18x18"),
    ("DP16KD", "EBR"),
]


def main():
    synth_dir = pathlib.Path(sys.argv[1])
    cycles = {}
    if len(sys.argv) > 2:
        for line in pathlib.Path(sys.argv[2]).read_text().splitlines():
            # "CYCLES <name> <n>", or "CYCLES <name> <min> <max>" for data-dependent latency
            m = re.match(r"CYCLES (\S+) (\d+)(?: (\d+))?\s*$", line.strip())
            if m:
                lo = int(m.group(2))
                cycles[m.group(1)] = (lo, int(m.group(3)) if m.group(3) else lo)

    rows = []
    ffs = {}
    for rep in sorted(synth_dir.glob("*.report.json")):
        name = rep.name[: -len(".report.json")]
        r = json.loads(rep.read_text())
        fmax = min((c["achieved"] for c in r.get("fmax", {}).values()), default=None)
        util = r.get("utilization", {})
        cells = [str(util.get(k, {}).get("used", 0)) for k, _ in RESOURCES]
        ffs[name] = util.get("TRELLIS_FF", {}).get("used", 0)
        n = cycles.get(name)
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
        rows.append(f"| {name} | {fmax:.1f} | " if fmax else f"| {name} | n/a | ")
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
          "\"see note\" means the testbench does not report a fixed latency yet (beads fpga-l8n). "
          "For rsa_basic and rsa_blind the latency depends on the data by design.")

    failed = []
    if "aes_basic" in ffs:
        print("\n## Countermeasure survival checks\n")
        print("A countermeasure that never reaches an output can be deleted by synthesis. "
              "These checks require its registers to be present after place and route.\n")
        for name, (extra, what) in sorted(COUNTERMEASURE_FF.items()):
            if name not in ffs:
                continue
            need = ffs["aes_basic"] + extra
            ok = ffs[name] >= need
            print(f"- {name}: {ffs[name]} FF, needs >= {need} (aes_basic {ffs['aes_basic']} + {extra}: {what}): "
                  + ("PASS" if ok else "FAIL"))
            if not ok:
                failed.append(name)
    if failed:
        print(f"synth_report: countermeasure logic removed by synthesis in: {', '.join(failed)}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
