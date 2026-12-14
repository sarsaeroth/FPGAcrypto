#!/usr/bin/env python3
"""Summarize ECP5 synthesis results, plus hardware latency where cycle counts are known.

Usage: synth_report.py SYNTH_DIR [TEST_LOG] > results/synth_ecp5.md

SYNTH_DIR holds the *.report.json files from scripts/synth_ecp5.sh.
TEST_LOG (optional) is `make test` output. Lines of the form
"CYCLES <name> <n>" give each design's start->done latency in cycles, and the
hardware latency is then n / f_max.
"""
import json
import pathlib
import re
import sys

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
            m = re.match(r"CYCLES (\S+) (\d+)\s*$", line.strip())
            if m:
                cycles[m.group(1)] = int(m.group(2))

    rows = []
    for rep in sorted(synth_dir.glob("*.report.json")):
        name = rep.name[: -len(".report.json")]
        r = json.loads(rep.read_text())
        fmax = min((c["achieved"] for c in r.get("fmax", {}).values()), default=None)
        util = r.get("utilization", {})
        cells = [str(util.get(k, {}).get("used", 0)) for k, _ in RESOURCES]
        n = cycles.get(name)
        if n is not None and fmax:
            lat = f"{n} | {n / fmax * 1000:.1f}"
        elif n is not None:
            lat = f"{n} | n/a"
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


if __name__ == "__main__":
    main()
