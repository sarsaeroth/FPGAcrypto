#!/usr/bin/env python3
"""Differential fault attack on deterministic ML-DSA-44 (beads fpga-3qk.7): recover s1 from a
correct and a faulty signature of the same message (sw/sca/mldsa_fault.c on gem5).

With the same mask y, z = y + c s1 and z' = y + c' s1, so z - z' = (c - c') s1 in
Z_q[X]/(X^256 + 1). The attacker parses both public signatures, recomputes c and c' from their
c_tilde with SampleInBall (FIPS 204, Algorithm 29, from hashlib's SHAKE256) and divides: in
the evaluation (NTT) domain at the odd powers of zeta = 1753, a primitive 512th root of unity
mod q, the ring is a product of fields. The result counts only if every coefficient is in
[-eta, eta], and it is scored against the true s1. Expected values here come from hashlib and
the FIPS 204 definitions, not from the reference C code.

Usage: mldsa_fault.py OUT --name N --expect recover|fail [--json F [--json-new]]
       mldsa_fault.py --report F...
"""
import argparse
import hashlib
import json
import sys

Q = 8380417
N = 256
ZETA = 1753
L, K, ETA, TAU, GAMMA1, OMEGA, CT = 4, 4, 2, 39, 1 << 17, 80, 32  # ML-DSA-44
Z_BYTES = 576  # 18 bits per coefficient
ROOTS = [pow(ZETA, 2 * i + 1, Q) for i in range(N)]


def sample_in_ball(ct):
    stream = hashlib.shake_256(ct).digest(8 + 1024)
    signs = int.from_bytes(stream[:8], "little")
    pos = 8
    c = [0] * N
    for i in range(N - TAU, N):
        while True:
            j = stream[pos]
            pos += 1
            if j <= i:
                break
        c[i] = c[j]
        c[j] = 1 - 2 * (signs & 1)
        signs >>= 1
    return c


def unpack_sig(sig):
    ct = sig[:CT]
    z = []
    for p in range(L):
        bits = int.from_bytes(sig[CT + p * Z_BYTES: CT + (p + 1) * Z_BYTES], "little")
        z.append([GAMMA1 - ((bits >> (18 * i)) & 0x3FFFF) for i in range(N)])
    return ct, z


def evaluate(a):
    return [sum(a[k] * pow(r, k, Q) for k in range(N) if a[k]) % Q for r in ROOTS]


def interpolate(ev):
    inv_n = pow(N, -1, Q)
    inv = [pow(r, -1, Q) for r in ROOTS]
    out = []
    for k in range(N):
        v = sum(e * pow(ri, k, Q) for e, ri in zip(ev, inv)) * inv_n % Q
        out.append(v - Q if v > Q // 2 else v)
    return out


def recover(clean, faulty):
    """s1 from two signatures, or None if (c - c') is not invertible or s1 is out of range."""
    ct, z = unpack_sig(clean)
    ct2, z2 = unpack_sig(faulty)
    if ct == ct2:
        return None
    c, c2 = sample_in_ball(ct), sample_in_ball(ct2)
    dc = evaluate([(x - y) % Q for x, y in zip(c, c2)])
    if any(v == 0 for v in dc):
        return None
    inv_dc = [pow(v, -1, Q) for v in dc]
    s1 = []
    for p in range(L):
        dz = evaluate([(x - y) % Q for x, y in zip(z[p], z2[p])])
        s1.append(interpolate([a * b % Q for a, b in zip(dz, inv_dc)]))
    if any(abs(v) > ETA for poly in s1 for v in poly):
        return None
    return s1


def load(path):
    sigs, cyc, secret = {}, {}, None
    for line in open(path, errors="replace"):
        f = line.split()
        if not f:
            continue
        if f[0] == "SIG":
            sigs.setdefault(int(f[1]), {})[f[2]] = f[3:]
        elif f[0] == "CYC":
            cyc[int(f[1])] = {"sign": int(f[3]), "release": int(f[5]), "iterations": int(f[7])}
        elif f[0] == "SECRET":
            v = [int(x) for x in f[1:]]
            secret = [v[p * N:(p + 1) * N] for p in range(L)]
    return sigs, cyc, secret


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("--name", required=True)
    ap.add_argument("--expect", choices=["recover", "fail"], required=True)
    ap.add_argument("--json")
    ap.add_argument("--json-new", action="store_true")
    a = ap.parse_args()
    sigs, cyc, secret = load(a.out)
    released = withheld = rejected = attempts = 0
    recovered_from = None
    for t in sorted(sigs):
        attempts += 1
        f = sigs[t].get("faulty", [])
        c = sigs[t].get("clean", [])
        if not f or f[0] == "WITHHELD":
            withheld += 1
            continue
        if f[0] == "REJECTED":
            rejected += 1
            continue
        released += 1
        if recovered_from is None and c and c[0] != "WITHHELD":
            s1 = recover(bytes.fromhex(c[0]), bytes.fromhex(f[0]))
            if s1 is not None and s1 == secret:
                recovered_from = t + 1
    verdict = "recover" if recovered_from else "fail"
    ok = verdict == a.expect
    sign = sorted(v["sign"] for v in cyc.values())
    rel = sorted(v["release"] for v in cyc.values())
    med = lambda v: v[len(v) // 2] if v else 0  # noqa: E731
    print(f"{a.name}: {attempts} faulted signings: {released} faulty signatures released, {withheld} withheld, "
          f"{rejected} rejected by signing; s1 {'RECOVERED after ' + str(recovered_from) + ' signing pair(s)' if recovered_from else 'not recovered'}; "
          f"expected {a.expect}: {'OK' if ok else 'UNEXPECTED'}; median cycles sign {med(sign)}, with release checks {med(rel)}")
    if a.json:
        with open(a.json, "w" if a.json_new else "a") as fh:
            fh.write(json.dumps({"name": a.name, "attempts": attempts, "released": released, "withheld": withheld,
                                 "rejected": rejected, "recovered_after": recovered_from,
                                 "sign_cycles": med(sign), "release_cycles": med(rel),
                                 "expect": a.expect, "ok": ok}) + "\n")
    return 0 if ok else 1


def report(paths):
    rows = [json.loads(l) for p in paths for l in open(p)]
    print("# ML-DSA fault attack on deterministic signing\n")
    print("Generated by `make mldsa_fault_gem5` (sw/sca/mldsa_fault.c, scripts/mldsa_fault.py, beads")
    print("fpga-3qk.7). ML-DSA-44 on gem5 MinorCPU, every SHAKE permutation on the Keccak unit. Each")
    print("attempt signs one message twice; in the second signing, fault.arm XORs a random 64-bit value")
    print("into one lane of the permutation absorbing the challenge hash's first block, in the")
    print("iteration whose result is released. With the same y, z - z' = (c - c') s1 gives s1 (all")
    print("1,024 coefficients), checked against the true key. Cycles: median signing, and signing plus")
    print("the release checks (error flag, verification), on the same-clock model.\n")
    print("| signer | Keccak unit | faulty signatures released | s1 recovered | sign cycles | with release checks | expected | result |")
    print("|---|---|---|---|---|---|---|---|")
    for r in rows:
        signer, unit = r["name"].split("/")
        rec = f"after {r['recovered_after']} pair(s)" if r["recovered_after"] else "no"
        print(f"| {signer} | {unit} | {r['released']} / {r['attempts']} | {rec} | {r['sign_cycles']:,} | "
              f"{r['release_cycles']:,} | {r['expect']} | {'as expected' if r['ok'] else 'UNEXPECTED'} |")


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--report":
        report(sys.argv[2:])
        sys.exit(0)
    sys.exit(main())
