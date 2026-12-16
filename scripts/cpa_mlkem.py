#!/usr/bin/env python3
"""Correlation power analysis of ML-KEM decapsulation's s_hat * u_hat (beads fpga-3qk.5).

Attacks traces from testbenches/cpa_pwm.cpp (the pointwise unit designs/pwm.v, file format
there): s_hat is the secret key in the NTT domain, u_hat the known ciphertext. The unit
multiplies one degree-1 pair (a0, a1) of s_hat by (b0, b1) of u_hat per base multiplication,
and its stage-2 registers hold the raw products a0 b0, a0 b1, a1 b1, a1 b0.

Two steps per pair, in the window of cycles where the pair's operation is in the pipeline
(the schedule is public: one operation per cycle, in coefficient order):

  1. For every guess g in [0, q), model the Hamming distances of the two registers that would
     hold g b0 and g b1 (for a0: p00, p01; for a1: p11, p10), and keep the TOP guesses per
     coefficient. Each list also holds multiples of the coefficient and of its partner (the
     models differ only in which registers they assume), so this step only narrows the search
     from q^2 to TOP^2 pairs.
  2. For every ordered pair of candidates, model the Hamming distance of each register that
     holds a reduced value (pwm.v: red(a1 b1), a0 b0 + zeta red(a1 b1), and the outputs c0, c1),
     score each at its own cycle, add the correlations, and keep the best pair.

Before both steps, each sample has the leakage of the input registers (public u_hat)
regressed out.

The traces record Hamming distances, so a register's leakage is relative to the previous
operation's value: the attack goes in issue order, modelling each operation against the one
before as already recovered (the unit idles with zero operands before a trace, so the first
operation is against 0). With a Hamming-weight model instead, the previous value acts as an
independent random mask and the attack recovers nothing.

With two passes (masked traces) each pass is attacked for a constant share and the shares
are added mod q: that recovers s_hat when the mask is fixed (the positive control) and
nothing when it is fresh per trace. Success is judged against the true s_hat in the file
(the simulation knows it), coefficient by coefficient.

--gem5 attacks software on gem5 instead (sw/sca/kem_pwm.c; scripts/gem5_leakage.py --format pwm
turns its instruction trace into the same file format, with one Hamming-weight sample per
committed instruction):

  --gem5 ref  the pq-crystals reference basemul(): every fqmul() product and its Montgomery
              reduction pass through registers, so each coefficient is attacked alone (all q
              guesses against all instructions of its basemul() call), then pairs are settled
              among the best candidates with the pair's results, as on the RTL.
  --gem5 ise  pw.mul: the program sees only the instruction's result, two output coefficients
              per secret pair, so the attack scores all q^2 guesses of a pair jointly against
              the pw.mul result (scripts/cpa_pair.c, build/sca/cpa_pair). The file must hold
              only the pw.mul samples (gem5_leakage.py --select pw_mul), one per operation.

Usage: cpa_mlkem.py FILE [--name N] [--sigma S] [--expect recover|fail] [--json OUT [--json-new]]
                    [--gem5 ref|ise] [--counts N,N,...]
       cpa_mlkem.py --report RESULTS.jsonl [RESULTS.jsonl ...]
"""
import argparse
import json
import struct
import subprocess
import sys

import numpy as np

Q = 3329
OPS = 64
LATENCY = 9
TOP = 32
REF_TOP = 64  # the reference model is symmetric in the sign of a guess, so +-g share the list
RINV = pow(1 << 16, -1, Q)


def brv7(k):
    return int(format(k, "07b")[::-1], 2)


# zeta (plain, not Montgomery) of pair 0 of operation k; pair 1 uses -zeta (pwm.v)
ZETA = [pow(17, brv7(64 + k), Q) for k in range(OPS)]


def load(path):
    with open(path, "rb") as f:
        if f.read(4) != b"PWM1":
            sys.exit(f"{path}: not a PWM1 trace file")
        traces, window, passes = np.frombuffer(f.read(12), dtype=np.uint32)
        secret = np.frombuffer(f.read(512), dtype=np.uint16).astype(np.int64)
        rec = np.dtype([("u", np.uint16, 256), ("s", np.float32, int(window))])
        data = np.frombuffer(f.read(), dtype=rec, count=int(traces))
    return int(passes), secret, data["u"].astype(np.int64), data["s"].astype(np.float64)


def hw(x):
    return np.bitwise_count(np.asarray(x, dtype=np.uint64)).astype(np.float64)


def zscore(m, axis):
    m = m - m.mean(axis=axis, keepdims=True)
    sd = m.std(axis=axis, keepdims=True)
    sd[sd == 0] = 1
    return m / sd


def best_corr(model, samples):
    """model: (guesses, n), samples: (n, cols) -> max over cols of the correlation, per guess."""
    n = samples.shape[0]
    return (zscore(model, 1) @ zscore(samples, 0) / n).max(axis=1)


def pair_regs(a0, a1, b0, b1, z):
    """Values of pwm.v's per-pair registers for one operation (arrays broadcast)."""
    p00, p11, p01, p10 = a0 * b0, a1 * b1, a0 * b1, a1 * b0
    u11 = p11 % Q * RINV % Q
    s6 = p00 + u11 * (z * (1 << 16) % Q)  # a0 b0 + red(a1 b1) * (zeta 2^16 mod q)
    c0 = (p00 + p11 % Q * z) % Q * RINV % Q
    c1 = (p01 + p10) % Q * RINV % Q
    return [p00, p11, p01, p10, u11, s6, c0, c1]


def hd(a, b):
    return np.bitwise_count(np.asarray(a, dtype=np.uint64) ^ np.asarray(b, dtype=np.uint64)).astype(np.float32)


def with_zero(cand):
    return cand if (cand == 0).any() else np.append(cand, 0)


def attack_pass(u, samples, base, prev):
    """Recover the constant share processed in the pass whose first operation is driven at
    cycle `base`. The traces hold Hamming distances, so each register's leakage depends on the
    previous operation's value in the same register: the attack goes in issue order and models
    operation k against operation k - 1 as recovered (prev[j]: the register values of lane j,
    per trace; all 0 after the idle flush). Returns 256 guesses and the final register values."""
    out = np.zeros(256, dtype=np.int64)
    n = u.shape[0]
    g = np.arange(Q, dtype=np.int64)[:, None]
    for k in range(OPS):
        cols = samples[:, base + k: base + k + LATENCY + 1]
        # The registers' previous values are known (recovered): their Hamming weights are a
        # known part of every Hamming distance. Regress them out too, or guess 0, whose model
        # HD(prev, 0) is exactly that part, wins.
        known = [np.broadcast_to(hd(r, 0), (1, n))[0] for lane in prev for r in lane]
        f = np.column_stack([np.ones(n)] + known)
        beta, *_ = np.linalg.lstsq(f, cols, rcond=None)
        cols = cols - f @ beta
        cols[:, cols.std(axis=0) < 1e-6] = 0.0
        for j in range(2):
            i0 = 4 * k + 2 * j
            b0, b1 = u[:, i0][None, :], u[:, i0 + 1][None, :]
            z = ZETA[k] if j == 0 else (Q - ZETA[k]) % Q
            pv = prev[j]
            # step 1: the registers holding a guess times b0 and times b1 (p00, p01 for a0;
            # p11, p10 for a1), one candidate list per coefficient
            m_a0 = hd(g * b0, pv[0]) + hd(g * b1, pv[2])
            m_a1 = hd(g * b1, pv[1]) + hd(g * b0, pv[3])
            # A zero coefficient makes every product it enters constant: after the known part is
            # regressed out its step-1 model has no signal, so it never ranks. Always keep 0 in the
            # lists; step 2 can still score it (c0, c1 depend on the other coefficient).
            cand0 = with_zero(np.argsort(-best_corr(m_a0, cols))[:TOP])
            cand1 = with_zero(np.argsort(-best_corr(m_a1, cols))[:TOP])
            a0 = np.repeat(cand0, len(cand1))[:, None]
            a1 = np.tile(cand1, len(cand0))[:, None]
            # step 2: the registers holding reduced values (red(a1 b1), the stage-6 sum, c0, c1),
            # each scored at its own cycle and the correlations added. The raw products are left
            # out: doubling a guess shifts them without changing their Hamming distances much,
            # and in a summed model they let multiples of the key win.
            regs = pair_regs(a0, a1, b0, b1, z)
            score2 = sum(best_corr(hd(r, q), cols) for r, q in zip(regs[4:], pv[4:]))
            best = int(np.argmax(score2))
            out[i0], out[i0 + 1] = a0[best, 0], a1[best, 0]
            prev[j] = [np.broadcast_to(r, (1, u.shape[0])) for r in
                       pair_regs(out[i0], out[i0 + 1], b0, b1, z)]
    return out


def remove_public(passes, u, samples):
    """Regress out of each sample the leakage of the unit's input registers, which hold the
    public u_hat: in cycle c they change from operation c - 1's coefficients to operation c's.
    Without this, guesses g = 2^i win step 1: HD(0, 2^i b) = HW(b) is exactly that public
    leakage."""
    n, window = samples.shape
    out = samples.copy()
    for c in range(min(window, OPS * passes)):
        k = c % OPS
        cur = u[:, 4 * k: 4 * k + 4]
        old = u[:, 4 * (k - 1): 4 * k] if k else (u[:, 4 * (OPS - 1):] if c else np.zeros_like(cur))
        f = np.column_stack([np.ones(n)] + [hd(cur[:, i], old[:, i]) for i in range(4)])
        beta, *_ = np.linalg.lstsq(f, samples[:, c], rcond=None)
        r = samples[:, c] - f @ beta
        # A sample that is all public leakage leaves rounding noise, which correlation would
        # rescale into spurious peaks
        out[:, c] = r if r.std() > 1e-6 * (samples[:, c].std() + 1) else 0.0
    return out


def attack(passes, u, samples):
    samples = remove_public(passes, u, samples)
    zero = np.zeros((1, u.shape[0]), dtype=np.int64)
    prev = [[zero] * 8, [zero] * 8]
    total = np.zeros(256, dtype=np.int64)
    for p in range(passes):
        total = (total + attack_pass(u, samples, OPS * p, prev)) % Q
    return total


# ---- software on gem5 ----------------------------------------------------------------------

QINV = -3327  # q^-1 mod 2^16, signed, as the reference
ZETA_M = [(z * (1 << 16)) % Q for z in ZETA]  # Montgomery form, as the reference zetas[64 + k]
ZETA_M = [z - Q if z > Q // 2 else z for z in ZETA_M]
MASK64 = (1 << 64) - 1


def to16(x):
    x = np.asarray(x, dtype=np.int64) & 0xFFFF
    return (x ^ 0x8000) - 0x8000


def fqmul(a, b):
    """The reference fqmul / montgomery_reduce, on int64 arrays with int16/int32 semantics."""
    p = np.asarray(a, dtype=np.int64) * b
    t = to16(p * QINV)
    return (p - t * Q) >> 16


def hw64(x):
    return np.bitwise_count(np.asarray(x, dtype=np.int64).astype(np.uint64)).astype(np.float32)


def centered(x):
    x = np.asarray(x, dtype=np.int64) % Q
    return np.where(x > Q // 2, x - Q, x)


def ref_regs(a0, a1, b0, b1, zm):
    """Register values of one reference basemul() call (sign-extended, as RV64 holds them)."""
    t11 = fqmul(a1, b1)
    t11z = fqmul(t11, zm)
    t00 = fqmul(a0, b0)
    r0 = to16(t11z + t00)
    t01 = fqmul(a0, b1)
    t10 = fqmul(a1, b0)
    r1 = to16(t01 + t10)
    return [t11, t11z, t00, r0, t01, t10, r1]


def attack_ref(u, samples):
    """Reference software: per call, candidates per coefficient, then the best pair."""
    n, width = samples.shape
    u = centered(u)
    seg = width / 128
    g = np.arange(-(Q // 2), Q // 2 + 1, dtype=np.int64)[:, None]
    out = np.zeros(256, dtype=np.int64)
    for k in range(OPS):
        for j in range(2):
            c = 2 * k + j
            cols = samples[:, max(0, int(c * seg) - 8): min(width, int((c + 1) * seg) + 8)]
            i0 = 4 * k + 2 * j
            b0, b1 = u[:, i0][None, :], u[:, i0 + 1][None, :]
            zm = ZETA_M[k] if j == 0 else -ZETA_M[k]
            # each coefficient meets b0 and b1 in a product and its reduction
            m = hw64(g * b0) + hw64(g * b1) + hw64(fqmul(g, b0)) + hw64(fqmul(g, b1))
            cand = with_zero(g[np.argsort(-best_corr(m, cols))[:REF_TOP], 0])
            a0 = np.repeat(cand, len(cand))[:, None]
            a1 = np.tile(cand, len(cand))[:, None]
            score = sum(best_corr(hw64(r), cols) for r in ref_regs(a0, a1, b0, b1, zm))
            best = int(np.argmax(score))
            out[i0], out[i0 + 1] = a0[best, 0] % Q, a1[best, 0] % Q
    return out


PAIR_KERNEL = "build/sca/cpa_pair"


def attack_ise(u, samples, base):
    """pw.mul: all q^2 guesses per pair against the pair's pw.mul result sample."""
    out = np.zeros(256, dtype=np.int64)
    for k in range(OPS):
        y = samples[:, base + k].astype("<f4")
        for j in range(2):
            i0 = 4 * k + 2 * j
            z = ZETA[k] if j == 0 else (Q - ZETA[k]) % Q
            inp = (struct.pack("<ii", len(y), z) + u[:, i0].astype("<i4").tobytes()
                   + u[:, i0 + 1].astype("<i4").tobytes() + y.tobytes())
            res = subprocess.run([PAIR_KERNEL], input=inp, capture_output=True, check=True).stdout
            a0, a1, _ = res.decode().split("\n")[0].split()
            out[i0], out[i0 + 1] = int(a0), int(a1)
    return out


def attack_gem5(mode, passes, u, samples):
    if mode == "ref":
        return attack_ref(u, samples)
    total = np.zeros(256, dtype=np.int64)
    for p in range(passes):
        total = (total + attack_ise(u, samples, OPS * p)) % Q
    return total


def report(paths):
    rows = [json.loads(line) for path in paths for line in open(path)]
    print("# ML-KEM decapsulation CPA on the pointwise multiplication unit\n")
    print("Generated by `make cpa_pwm` (scripts/cpa_mlkem.py, beads fpga-3qk.5). Target: the")
    print("multiplication of the secret key s_hat by the ciphertext's u_hat in decapsulation, on")
    print("designs/pwm.v (ML-KEM, 64 pw.mul operations per polynomial, one per cycle). Traces: per-cycle")
    print("sum of the Hamming distances of every internal signal (testbenches/cpa_pwm.cpp), plus")
    print("Gaussian noise of standard deviation sigma; u_hat uniform per trace. The attack recovers")
    print("one polynomial of s_hat (256 coefficients, 12 bits each) and is scored against the true")
    print("s_hat. Masked: s_hat split into two arithmetic shares mod q, fresh per trace, each")
    print("multiplied in its own pass; fixed mask: the same shares on every trace (positive control).\n")
    print("| design | sigma | traces | coefficients recovered | traces to recover all | expected | result |")
    print("|---|---|---|---|---|---|---|")
    for r in [r for r in rows if not r.get("gem5") and "max_t" not in r]:
        t2a = r["traces_to_all"] if r["traces_to_all"] else "not recovered"
        print(f"| {r['name']} | {r['sigma']:g} | {r['traces']} | {r['recovered']} / 256 | {t2a} | "
              f"{r['expect']} | {'as expected' if r['ok'] else 'UNEXPECTED'} |")
    print()
    print("Traces to recover all: the smallest of the tried trace counts from which every larger")
    print("count also recovers all 256 coefficients.")
    tv = [r for r in rows if "max_t" in r]
    if tv:
        print("\n### Fixed-vs-random-secret t-test\n")
        print("scripts/tvla_pwm.py: Welch's t per sample between traces with one fixed s_hat and traces")
        print("with a fresh s_hat each, u_hat uniform in both. |t| > 4.5 means first-order dependence on")
        print("the secret. Noiseless, glitch-free, first-order model: passing is necessary, not sufficient.\n")
        print("| design | traces (fixed + random) | max abs t | samples over 4.5 | expected | result |")
        print("|---|---|---|---|---|---|")
        for r in tv:
            print(f"| {r['name']} | {r['traces'][0]} + {r['traces'][1]} | {r['max_t']} | {r['samples_over']} | "
                  f"{r['expect']} | {'as expected' if r['ok'] else 'UNEXPECTED'} |")
    soft = [r for r in rows if r.get("gem5")]
    if soft:
        print("\n## Software on gem5\n")
        print("make sca_kem_gem5 (scripts/run_sca_kem_gem5.sh): sw/sca/kem_pwm.c on gem5's MinorCPU, one")
        print("Hamming-weight sample per committed instruction (scripts/gem5_leakage.py), no noise.")
        print("Reference: the pq-crystals basemul(), attacked one coefficient at a time. pw.mul: only")
        print("the instruction's results are visible, attacked with all q^2 guesses per pair")
        print("(scripts/cpa_pair.c). Masked: two arithmetic shares of s_hat, fresh per trace, one")
        print("pw.mul pass each (twice the instructions); fixed mask: the positive control.\n")
        print("| software | traces | coefficients recovered | traces to recover all | expected | result |")
        print("|---|---|---|---|---|---|")
        for r in soft:
            t2a = r["traces_to_all"] if r["traces_to_all"] else "not recovered"
            print(f"| {r['name']} | {r['traces']} | {r['recovered']} / 256 | {t2a} | {r['expect']} | "
                  f"{'as expected' if r['ok'] else 'UNEXPECTED'} |")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file", nargs="?")
    ap.add_argument("--name", default="pwm")
    ap.add_argument("--sigma", type=float, default=0.0)
    ap.add_argument("--expect", choices=["recover", "fail"], default="recover")
    ap.add_argument("--json")
    ap.add_argument("--json-new", action="store_true", help="start a new results file")
    ap.add_argument("--report", nargs="+", help="results files (RTL, then gem5)")
    ap.add_argument("--gem5", choices=["ref", "ise"])
    ap.add_argument("--counts", help="comma-separated trace counts to try (default: doubling from 50)")
    a = ap.parse_args()
    if a.report:
        report(a.report)
        return 0
    passes, secret, u, samples = load(a.file)
    n_all = len(u)
    if a.counts:
        counts = sorted({min(int(c), n_all) for c in a.counts.split(",")})
    else:
        counts = []
        n = 50
        while n < n_all:
            counts.append(n)
            n *= 2
        counts.append(n_all)
    results = []
    for n in counts:
        if a.gem5:
            got = attack_gem5(a.gem5, passes, u[:n], samples[:n])
        else:
            got = attack(passes, u[:n], samples[:n])
        ok = int((got == secret).sum())
        results.append((n, ok))
        print(f"{a.name} sigma={a.sigma:g}: {n} traces -> {ok} / 256 coefficients", flush=True)
    recovered = results[-1][1]
    t2a = None
    for n, ok in reversed(results):
        if ok != 256:
            break
        t2a = n
    success = recovered == 256
    good = success == (a.expect == "recover")
    print(f"{a.name} sigma={a.sigma:g}: {'RECOVERED' if success else 'not recovered'} "
          f"({recovered} / 256 with {n_all} traces); expected {a.expect}: {'OK' if good else 'UNEXPECTED'}")
    if a.json:
        with open(a.json, "w" if a.json_new else "a") as f:
            f.write(json.dumps({"name": a.name, "sigma": a.sigma, "traces": n_all, "recovered": recovered,
                                "traces_to_all": t2a, "expect": a.expect, "ok": good,
                                "gem5": a.gem5}) + "\n")
    return 0 if good else 1


if __name__ == "__main__":
    sys.exit(main())
