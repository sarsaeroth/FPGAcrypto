#!/usr/bin/env python3
"""Leakage traces of software on gem5 from its instruction trace (beads fpga-3qk.1).

gem5 does not model power. This derives a register-level leakage trace from the committed
instruction stream, in the spirit of instruction-level leakage simulators (ELMO and
similar): gem5 runs the program with --debug-flags=ExecEnable,ExecUser,ExecResult,ExecSymbol
and writes one line per committed instruction with its result value (D=..., for a store the
stored data, for a load the loaded value). One sample per instruction:

  hd  (default) Hamming distance between this result and the previous one on the result
      bus: the register-write / bypass bus toggling of an in-order pipeline.
  hw  Hamming weight of the result.

Instructions without a result (branches, jumps) leave the bus unchanged: sample 0.
A line that repeats the previous one exactly (PC, instruction, result) is dropped: in SE mode
gem5 allocates a page on its first touch and re-executes the faulting access, and the trace
logs both attempts. Real code cannot commit the same non-branch instruction twice in a row.
Windows are cut at the program's markers (sw/sca/sca_markers.h): from the first instruction
after sca_begin() to the call of sca_end(). Custom instructions leak only through their
result value here; the unit's internal switching is the RTL's (make cpa on the RTL).

Writes the trace file format of testbenches/cpa_aes.cpp ("CPA1": key, then per window the
plaintext, ciphertext and samples), so scripts/cpa_aes.py attacks software and RTL alike.
The inputs come from the program's stdout (KEY / PT ... CT ... lines, sw/sca/aes_sw.c).
Every window must have the same number of instructions (constant-time control flow); if
not, the script stops and reports the lengths, which is itself a timing leak.

With --format pwm it writes the ML-KEM format of testbenches/cpa_pwm.cpp instead ("PWM1":
the secret polynomial, then per window u_hat and the samples), from "PASSES", "SECRET" and "U"
lines (sw/sca/kem_pwm.c; values are taken modulo q = 3329). --select REGEX keeps only the
samples of instructions whose disassembly matches (e.g. the pw.mul results: the attacker knows
the code, so knows which instructions they are).

Usage: gem5_leakage.py TRACE.gz SIMOUT OUT [--model hd|hw] [--sigma S] [--seed N]
                       [--format cpa|pwm] [--select REGEX]
"""
import argparse
import gzip
import re
import struct
import sys

import numpy as np

LINE = re.compile(r"^\s*\d+: \S+: (0x[0-9a-f]+) @(\S+)\s*: (.*?)\s*:(?:\s+D=0x([0-9a-f]+))?\s*$")
DROPPED = [0]


def windows(path, insns=None):
    """Yields, per window, the list of result values (None = no result). If `insns` is a list,
    the first window's disassembly is appended to it."""
    inside, cur, prev = False, [], None
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rt", errors="replace") as f:
        for line in f:
            m = LINE.match(line)
            if not m:
                continue
            pc, sym, val = m.group(1), m.group(2), m.group(4)
            if (pc, m.group(3), val) == prev:
                DROPPED[0] += 1
                continue
            prev = (pc, m.group(3), val)
            fn = sym.split("+")[0]
            if fn == "sca_begin":
                if inside:
                    sys.exit("sca_begin inside an open window")
                inside, cur = True, []
            elif fn == "sca_end":
                if inside:
                    yield cur
                    insns = None
                inside = False
            elif inside:
                # The call into sca_end is the window's last instruction; it is recorded like any other
                cur.append(int(val, 16) if val is not None else None)
                if insns is not None:
                    insns.append(m.group(3))
    if inside:
        sys.exit("trace ended inside a window")


def samples(vals, model):
    out = np.zeros(len(vals))
    bus = 0
    for i, v in enumerate(vals):
        if v is None:
            continue
        out[i] = bin(v).count("1") if model == "hw" else bin(v ^ bus).count("1")
        bus = v
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("trace")
    ap.add_argument("simout")
    ap.add_argument("out")
    ap.add_argument("--model", choices=["hd", "hw"], default="hd")
    ap.add_argument("--sigma", type=float, default=0.0, help="Gaussian noise, in bit flips")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--format", choices=["cpa", "pwm"], default="cpa")
    ap.add_argument("--select", help="keep only instructions whose disassembly matches this regex")
    a = ap.parse_args()
    if a.format == "pwm":
        return main_pwm(a)

    key, pts, cts, skip = None, [], [], 0
    for line in open(a.simout):
        f = line.split()
        if f[:1] == ["SKIP"]:
            skip = int(f[1])
        elif f[:1] == ["KEY"]:
            key = bytes.fromhex(f[1])
        elif f[:1] == ["PT"] and len(f) == 4:
            pts.append(bytes.fromhex(f[1]))
            cts.append(bytes.fromhex(f[3]))
    if key is None:
        sys.exit(f"{a.simout}: no KEY line")
    rows = [samples(v, a.model) for v in windows(a.trace)][skip:]
    if len(rows) != len(pts):
        sys.exit(f"{len(rows)} windows in the trace but {len(pts)} inputs in {a.simout}")
    lengths = sorted({len(r) for r in rows})
    if len(lengths) != 1:
        sys.exit(f"window lengths differ (data-dependent control flow): {lengths[:10]}")
    x = np.array(rows, dtype=np.float32)
    if a.sigma > 0:
        x += np.random.default_rng(a.seed).normal(0, a.sigma, x.shape).astype(np.float32)
    with open(a.out, "wb") as f:
        f.write(b"CPA1" + struct.pack("<II", len(rows), x.shape[1]) + key)
        for p, c, r in zip(pts, cts, x):
            f.write(p + c + r.astype("<f4").tobytes())
    print(f"{a.out}: {len(rows)} windows x {x.shape[1]} instructions ({a.model} model, sigma {a.sigma}); "
          f"{DROPPED[0]} repeated trace lines dropped")
    return 0


def main_pwm(a):
    passes, secret, us, skip = 1, None, [], 0
    for line in open(a.simout):
        f = line.split()
        if f[:1] == ["PASSES"]:
            passes = int(f[1])
        elif f[:1] == ["SKIP"]:
            skip = int(f[1])
        elif f[:1] == ["SECRET"]:
            secret = np.frombuffer(bytes.fromhex(f[1]), dtype="<i2").astype(np.int64) % 3329
        elif f[:1] == ["U"]:
            us.append(np.frombuffer(bytes.fromhex(f[1]), dtype="<i2").astype(np.int64) % 3329)
    if secret is None:
        sys.exit(f"{a.simout}: no SECRET line")
    insns = []
    rows = [samples(v, a.model) for v in windows(a.trace, insns)][skip:]
    if len(rows) != len(us):
        sys.exit(f"{len(rows)} windows in the trace but {len(us)} inputs in {a.simout}")
    lengths = sorted({len(r) for r in rows})
    if len(lengths) != 1:
        sys.exit(f"window lengths differ (data-dependent control flow): {lengths[:10]}")
    x = np.array(rows, dtype=np.float32)
    if a.select:
        keep = [i for i, d in enumerate(insns) if re.search(a.select, d)]
        if not keep:
            sys.exit(f"no instruction matches {a.select!r}")
        x = x[:, keep]
    if a.sigma > 0:
        x += np.random.default_rng(a.seed).normal(0, a.sigma, x.shape).astype(np.float32)
    with open(a.out, "wb") as f:
        f.write(b"PWM1" + struct.pack("<III", len(rows), x.shape[1], passes))
        f.write(secret.astype("<u2").tobytes())
        for u, r in zip(us, x):
            f.write(u.astype("<u2").tobytes() + r.astype("<f4").tobytes())
    print(f"{a.out}: {len(rows)} windows x {x.shape[1]} samples ({a.model} model, sigma {a.sigma}"
          f"{', select ' + a.select if a.select else ''}); {DROPPED[0]} repeated trace lines dropped")
    return 0


if __name__ == "__main__":
    sys.exit(main())
