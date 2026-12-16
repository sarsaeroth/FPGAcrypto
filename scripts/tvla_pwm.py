#!/usr/bin/env python3
"""Fixed-vs-random-secret t-test on the pointwise unit's traces (beads fpga-3qk.5).

Welch's t per sample between traces with one fixed s_hat and traces with a fresh s_hat each
(both with uniform u_hat; testbenches/cpa_pwm.cpp, "random-secret" mode). |t| > 4.5 at any
sample means the leakage depends on the secret at first order. A fixed-vs-random-input test
would flag even a perfectly masked unit here, because the public u_hat itself leaks; varying
only the secret isolates what masking is meant to hide. Like make tvla: a noiseless,
glitch-free, first-order model, so passing is necessary, not sufficient.

Usage: tvla_pwm.py FIXED.pwm RANDOM.pwm --name N --expect leak|pass [--json OUT [--json-new]]
"""
import argparse
import json
import sys

import numpy as np

sys.path.insert(0, __file__.rsplit("/", 1)[0])
from cpa_mlkem import load  # noqa: E402

THRESHOLD = 4.5


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("fixed")
    ap.add_argument("random")
    ap.add_argument("--name", default="pwm")
    ap.add_argument("--expect", choices=["leak", "pass"], required=True)
    ap.add_argument("--json")
    ap.add_argument("--json-new", action="store_true")
    a = ap.parse_args()
    _, _, _, x = load(a.fixed)
    _, _, _, y = load(a.random)
    vx, vy = x.var(axis=0, ddof=1), y.var(axis=0, ddof=1)
    den = np.sqrt(vx / len(x) + vy / len(y))
    t = np.where(den > 0, (x.mean(axis=0) - y.mean(axis=0)) / np.where(den > 0, den, 1), 0.0)
    worst = float(np.abs(t).max())
    leaks = int((np.abs(t) > THRESHOLD).sum())
    verdict = "leak" if leaks else "pass"
    ok = verdict == a.expect
    print(f"{a.name}: max |t| = {worst:.1f} over {t.size} samples, {leaks} above {THRESHOLD} "
          f"({len(x)} fixed + {len(y)} random traces): {verdict.upper()}; expected {a.expect}: "
          f"{'OK' if ok else 'UNEXPECTED'}")
    if a.json:
        with open(a.json, "w" if a.json_new else "a") as f:
            f.write(json.dumps({"name": a.name, "max_t": round(worst, 1), "samples_over": leaks,
                                "traces": [len(x), len(y)], "expect": a.expect, "ok": ok}) + "\n")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
