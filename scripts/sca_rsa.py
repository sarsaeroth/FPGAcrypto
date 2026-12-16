#!/usr/bin/env python3
"""Power-analysis attacks on the RSA exponentiation cores (beads fpga-3qk.4).

Reads testbenches/sca_rsa.cpp traces (sample j = the clock edge of exponent step j) and runs:

  spa  Simple power analysis: average the first k traces (the operation pattern depends only
       on d, so averaging removes measurement noise but keeps it), and read the step samples
       as exponent bits two ways: by level (two clusters, 1-D two-means) and by jumps (a large
       change between consecutive steps, again split by two-means, toggles the bit; this
       survives a drifting baseline such as rsa_basic's shrinking exponent register). Both
       labelings, in the order the core processes the bits (rsa_basic: LSB first, one step per bit up to d's top
       bit, a number the attacker reads off the latency; the ladders: MSB first, 32 steps).
       Reports the smallest k (1, 2, 4, ...) that gives d.
  cpa  Correlation power analysis on the Montgomery ladder, MSB first, bit by bit: with the
       known ciphertext c and the bits found so far (value a), the ladder holds
       (R0, R1) = (c^a, c^(a+1)) mod n. Sample j is the edge of step j: the registers flip
       from (R0, R1) to the next pair, and the combinational swap / multiply / square nets
       switch from bit j's operands to bit j+1's. The model is the Hamming distance of all of
       them (rsa_ladder's swap_R0, swap_R1, mult_result, sqr_result), so it depends on bit j
       and, through the nets, on bit j+1: each bit j hypothesis scores its better lookahead.
       A hypothesis whose model is constant (bit 0 in d's leading zeros: nothing switches)
       predicts no data-dependent leakage; it stands unless the other one's correlation is
       significant (> 4.5 / sqrt(N), as TVLA's threshold). Base blinding (rsa_blind) runs the ladder on
       c * r^e with an unknown fresh r, so the model no longer predicts the registers.

Success: the recovered exponent d' satisfies (x^e)^d' = x mod n for random x (Python pow();
the stored d is used only for reporting the number of correct leading bits).

Usage: sca_rsa.py FILE --core basic|ladder [--name NAME] [--expect-spa ..] [--expect-cpa ..] [--json OUT]
       sca_rsa.py --report RESULTS.jsonl
"""
import argparse
import json
import random
import struct
import sys

import numpy as np


def load(path):
    data = open(path, "rb").read()
    if data[:4] != b"RSA1":
        sys.exit(f"{path}: not an sca_rsa trace file")
    nt, ns, n, e, d = struct.unpack_from("<5I", data, 4)
    rec = np.dtype([("c", "<u4"), ("m", "<u4"), ("x", "<f4", ns)])
    t = np.frombuffer(data, rec, nt, 24)
    return n, e, d, t["c"].astype(np.int64), t["m"].astype(np.int64), t["x"].astype(np.float64)


def is_private_exponent(dg, n, e):
    rng = random.Random(1)
    return dg > 0 and all(pow(pow(x, e, n), dg, n) == x for x in (rng.randrange(2, n) for _ in range(8)))


def two_means(v):
    lo, hi = v.min(), v.max()
    for _ in range(50):
        mid = (lo + hi) / 2
        a, b = v[v <= mid], v[v > mid]
        if len(a) == 0 or len(b) == 0:
            break
        lo, hi = a.mean(), b.mean()
    return v > (lo + hi) / 2


def spa(x, core, steps, n, e):
    k = 1
    while k <= len(x):
        av = x[:k, :steps].mean(axis=0)
        level = two_means(av)
        jumps = np.concatenate([[False], two_means(np.abs(np.diff(av)))])
        toggled = np.logical_xor.accumulate(jumps)
        for bits in (level, ~level, toggled, ~toggled):
            if core == "basic":
                dg = sum(int(b) << j for j, b in enumerate(bits))       # LSB first
            else:
                dg = sum(int(b) << (31 - j) for j, b in enumerate(bits))  # MSB first
            if is_private_exponent(dg, n, e):
                return dg, k
        k *= 2
    return None, None


def HW64(v):
    v = v.astype(np.uint64)
    return np.unpackbits(v.view(np.uint8).reshape(-1, 8), axis=1).sum(axis=1).astype(np.float64)


def ladder_nets(r0, r1, b, n):
    """Combinational nets of one ladder step (bit b) and the registers it produces."""
    s0 = np.where(b, r1, r0)
    s1 = np.where(b, r0, r1)
    mul = (s0 * s1) % n
    sqr = (s0 * s0) % n
    nr0 = np.where(b, mul, sqr)
    nr1 = np.where(b, sqr, mul)
    return (s0, s1, mul, sqr), (nr0, nr1)


def corr(m, x):
    """Pearson correlation; a constant model gets the significance threshold (see cpa)."""
    m = m - m.mean()
    x = x - x.mean()
    if not (m * m).sum():
        return 4.5 / np.sqrt(len(x))
    den = np.sqrt((m * m).sum() * (x * x).sum())
    return 0.0 if den == 0 else float((m * x).sum() / den)


def cpa_ladder(c, x, n):
    r0 = np.ones_like(c) % n
    r1 = c % n
    dg = 0
    for j in range(32):
        score = {}
        for b in (0, 1):
            nets, (nr0, nr1) = ladder_nets(r0, r1, b, n)
            regs = HW64(r0 ^ nr0) + HW64(r1 ^ nr1)
            best = None
            for b2 in ((0, 1) if j < 31 else (b,)):     # after the last step the bit stays
                nets2, _ = ladder_nets(nr0, nr1, b2, n)
                model = regs + sum(HW64(u ^ v) for u, v in zip(nets, nets2)) + (b != b2)
                r = corr(model, x[:, j])
                best = r if best is None else max(best, r)
            score[b] = best
        b = 1 if score[1] > score[0] else 0
        dg = (dg << 1) | b
        _, (r0, r1) = ladder_nets(r0, r1, b, n)
    return dg


def leading_correct(dg, d):
    for j in range(31, -1, -1):
        if (dg >> j) & 1 != (d >> j) & 1:
            return 31 - j
    return 32


def report(path):
    rows = [json.loads(line) for line in open(path) if line.strip()]
    print("# Power analysis of the RSA exponentiation cores (simulated)\n")
    print("Generated by `make sca_rsa` (testbenches/sca_rsa.cpp, scripts/sca_rsa.py; beads fpga-3qk.4).")
    print("Toy key n = 848925767 (30 bits), e = 65537, secret d of 29 bits. Leakage: per-cycle sum of")
    print("internal Hamming distances, plus Gaussian noise of standard deviation sigma bit flips. Each trace")
    print("decrypts a random known ciphertext. SPA: two-cluster bit read-out of the averaged traces. CPA: MSB-first")
    print("bit-by-bit correlation on the ladder registers. Success = the recovered d inverts the public key")
    print("(Python pow()). Not a timing attack: every core's latency is independent of d's value (rsa_basic's")
    print("depends only on d's bit length), so the cycle count gives nothing more.\n")
    print("| design | sigma | traces | SPA (traces averaged) | CPA | CPA traces to disclosure | CPA: correct leading bits of d |")
    print("|---|---|---|---|---|---|---|")
    for r in rows:
        print(f"| {r['design']} | {r['sigma']} | {r['traces']} | {('d recovered (' + str(r['spa_traces']) + ')') if r['spa'] else 'fails'} | "
              f"{'-' if r['cpa'] is None else ('d recovered' if r['cpa'] else 'fails')} | "
              f"{r['cpa_ttd'] or '-'} | {'-' if r['cpa_bits'] is None else str(r['cpa_bits']) + ' / 32'} |")


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "--report":
        report(sys.argv[2])
        return 0
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("file")
    ap.add_argument("--core", choices=["basic", "ladder"], required=True)
    ap.add_argument("--name")
    ap.add_argument("--sigma", type=float, default=0)
    ap.add_argument("--expect-spa", choices=["recover", "fail"])
    ap.add_argument("--expect-cpa", choices=["recover", "fail"])
    ap.add_argument("--json")
    a = ap.parse_args()
    name = a.name or a.file
    n, e, d, c, m, x = load(a.file)
    bad = int((np.array([pow(int(ci), d, n) for ci in c]) != m).sum())
    if bad:
        sys.exit(f"{name}: {bad} of {len(c)} decryptions are wrong")
    # rsa_basic's latency gives the number of steps (d's bit length); the ladders always run 32
    steps = d.bit_length() if a.core == "basic" else 32
    dg, used = spa(x, a.core, steps, n, e)
    spa_ok = dg is not None
    print(f"{name}: SPA: " + (f"d recovered from {used} averaged trace(s)" if spa_ok else f"fails with up to {len(x)} traces averaged"))
    cpa_ok, bits, ttd = None, None, None
    if a.core == "ladder":
        # Checkpoints about 25% apart; traces to disclosure = first one from which every later
        # checkpoint also recovers d
        cps, k = [], 5
        while k < len(c):
            cps.append(k)
            k = max(k + 1, int(round(k * 1.25)))
        cps.append(len(c))
        oks = []
        for k in cps:
            dc = cpa_ladder(c[:k], x[:k], n)
            oks.append(is_private_exponent(dc, n, e))
        cpa_ok = oks[-1]
        bits = leading_correct(dc, d)
        for k, ok in zip(reversed(cps), reversed(oks)):
            if not ok:
                break
            ttd = k
        print(f"{name}: CPA with {len(c)} traces: " +
              (f"d recovered; traces to disclosure {ttd}" if cpa_ok else f"fails ({bits} leading bits right)"))
    if a.json:
        with open(a.json, "a") as f:
            f.write(json.dumps({"design": name, "sigma": a.sigma, "traces": len(c), "spa": spa_ok, "spa_traces": used,
                                "cpa": cpa_ok, "cpa_bits": bits, "cpa_ttd": ttd}) + "\n")
    ok = True
    for what, got, exp in (("SPA", spa_ok, a.expect_spa), ("CPA", cpa_ok, a.expect_cpa)):
        if exp:
            good = got == (exp == "recover")
            ok = ok and good
            print(f"{name}: {what} expected {exp}: {'PASS' if good else 'FAIL'}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
