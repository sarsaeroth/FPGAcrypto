#!/usr/bin/env python3
"""Check that designs/ntt_bf.v's Barrett reduction needs only ONE conditional subtraction.

ntt_bf's Barrett multiplier uses K = 2W and M = floor(2^K / Q). For p = x*y with x, y in [0, Q), the
quotient estimate floor(p*M / 2^K) undershoots floor(p/Q) by at most
floor(p_max * eps / (Q * 2^K)) + 1, where eps = 2^K - M*Q. If that is 1, then
r = p - qhat*Q < 2Q and one subtraction gives the canonical result.

Usage: check_barrett_bound.py Q W [Q W ...]   (default: ML-KEM and ML-DSA)
Exit status 1 if any modulus needs more than one subtraction.
"""
import sys

def max_undershoot(q, w):
    k = 2 * w
    m = (1 << k) // q
    eps = (1 << k) - m * q
    return ((q - 1) ** 2 * eps) // (q << k) + 1

args = [int(a) for a in sys.argv[1:]] or [3329, 12, 8380417, 23]
ok = True
for q, w in zip(args[::2], args[1::2]):
    assert (1 << (w - 1)) < q < (1 << w), f"need 2^(W-1) < Q < 2^W (Q={q}, W={w})"
    e = max_undershoot(q, w)
    print(f"Q={q} W={w}: r < {e + 1}Q -> {e} subtraction(s) needed")
    ok &= e == 1
sys.exit(0 if ok else 1)
