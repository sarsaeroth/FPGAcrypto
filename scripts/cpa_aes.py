#!/usr/bin/env python3
"""Correlation power analysis on simulated AES traces (beads fpga-3qk.2).

Reads a trace file from testbenches/cpa_aes.cpp and runs two standard attacks, each scoring
every key byte guess by its best Pearson correlation (max |rho| over the samples):

  last:  the iterative cores hold the state in one register, which goes from the round-9
         output s9 to the ciphertext in the final round. ct[i] = SBOX[s9[p]] ^ k10[i], with p
         the position ShiftRows moves into i, so the register byte at p flips
         HD(s9[p], ct[p]) bits. Model HW(INV_SBOX[ct[i] ^ k] ^ ct[p]); recovering all of k10
         and running the key schedule backwards gives the AES key.
  first: the round-1 S-box outputs. The S-box input is the state register, which still holds
         the previous trace's ciphertext when pt ^ k is loaded, so the S-box output wires
         switch from SBOX[ct_prev[i]] to SBOX[pt[i] ^ k]: model
         HW(SBOX[pt[i] ^ k] ^ SBOX[ct_prev[i]]). Gives the key directly; skips trace 0.
  bit:   single-bit DPA on the round-1 S-box outputs: each bit of SBOX[pt[i] ^ k] on its own.
         A register that switches between SBOX[pt ^ k] ^ c and some value c' fixed across
         traces (aes_mask with a fixed mask: c = m', c' = T[0]) flips that bit iff it differs
         from a constant, which only changes the sign of the correlation. Fresh random masks
         make it uncorrelated.
  hw:    HW(SBOX[pt[i] ^ k]), the S-box output value itself: what software leaks when it
         loads or stores the looked-up byte (gem5 traces from scripts/gem5_leakage.py).
  lasthw: HW(ct[i] ^ k): the last-round S-box output before the final AddRoundKey, as a
         value. Software holds it in a register: T-table code loads it from the S-box table,
         Zkne's aes64es returns it (8 bytes at once). Linear in k, so k ^ 0xff correlates as
         strongly with the opposite sign: ranked by signed correlation (more power for more
         ones, as in a Hamming-weight trace), not |rho|. Gives k10, like 'last'. Sample points
         that the public ciphertext alone explains (|rho| > 0.9 with the Hamming weight of a ct
         byte, 32-bit word, 64-bit half or the whole block: the program storing ct) carry no key
         information and are ignored; otherwise guess 0, whose model is HW(ct[i]), ties with the
         right key.

The key counts as recovered if any attack yields it.

Checks that do not rely on this script's AES code:
  * every recorded ciphertext is checked against OpenSSL (Python `cryptography`) under the
    secret key stored in the file, before the attack;
  * success means the recovered key encrypts recorded plaintexts to their ciphertexts
    under OpenSSL. The stored key is otherwise only used to report key ranks.

Reports traces to disclosure (the smallest prefix of the traces from which the attack gets
every key byte right, and stays right at every larger checkpoint), or, if it never does,
the rank of the right k10 byte under each budget and the guessing entropy.

Usage: cpa_aes.py TRACES [--name NAME] [--expect recover|fail] [--json OUT]
"""
import argparse
import json
import struct
import sys

import numpy as np
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def gf_mul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else a << 1
        b >>= 1
    return r


def make_sbox():
    inv = [0] * 256
    for x in range(1, 256):
        for y in range(1, 256):
            if gf_mul(x, y) == 1:
                inv[x] = y
                break
    sbox = []
    for x in range(256):
        b = inv[x]
        s = b ^ ((b << 1) | (b >> 7)) ^ ((b << 2) | (b >> 6)) ^ ((b << 3) | (b >> 5)) ^ ((b << 4) | (b >> 4))
        sbox.append((s ^ 0x63) & 0xFF)
    return sbox


SBOX = make_sbox()
INV_SBOX = [0] * 256
for _x, _y in enumerate(SBOX):
    INV_SBOX[_y] = _x
HW = np.array([bin(x).count("1") for x in range(256)], dtype=np.float64)
# FIPS state byte i = row r + 4 * column c. ShiftRows: out[r + 4c] = in[r + 4((c + r) mod 4)].
SR_SRC = [(i % 4) + 4 * (((i // 4) + (i % 4)) % 4) for i in range(16)]


def aes_encrypt(key, pt):
    enc = Cipher(algorithms.AES(bytes(key)), modes.ECB()).encryptor()
    return enc.update(bytes(pt)) + enc.finalize()


def invert_key_schedule(k10):
    """AES-128 round key 10 -> cipher key, by running the key expansion backwards."""
    rcon = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]
    w = [list(k10[4 * j:4 * j + 4]) for j in range(4)]  # words 40..43
    for rnd in range(10, 0, -1):
        prev = [None] * 4
        for j in (3, 2, 1):
            prev[j] = [a ^ b for a, b in zip(w[j], w[j - 1])]
        t = prev[3][1:] + prev[3][:1]
        t = [SBOX[b] for b in t]
        t[0] ^= rcon[rnd - 1]
        prev[0] = [a ^ b for a, b in zip(w[0], t)]
        w = prev
    return bytes(sum(w, []))


def load(path):
    with open(path, "rb") as f:
        data = f.read()
    if data[:4] != b"CPA1":
        sys.exit(f"{path}: not a cpa_aes trace file")
    n, ns = struct.unpack_from("<II", data, 4)
    key = np.frombuffer(data, np.uint8, 16, 12)
    rec = np.dtype([("pt", np.uint8, 16), ("ct", np.uint8, 16), ("x", "<f4", ns)])
    t = np.frombuffer(data, rec, n, 28)
    return key, t["pt"], t["ct"], t["x"].astype(np.float64)


MODELS = ("last", "first", "bit", "hw", "lasthw")
SIGNED = ("lasthw",)


def model_columns(model_name, i, pt, ct, ct_prev):
    """Model values of key byte i for every guess: (n, 256) or, for 'bit', (n, 256 * 8)."""
    guesses = np.arange(256)
    inv = np.array(INV_SBOX, dtype=np.uint8)
    fwd = np.array(SBOX, dtype=np.uint8)
    if model_name == "lasthw":
        return HW[ct[:, i:i + 1] ^ guesses[None, :]]
    if model_name == "last":
        p = SR_SRC[i]
        v = inv[ct[:, i:i + 1] ^ guesses[None, :]]          # s9[p] for each guess
        return HW[v ^ ct[:, p:p + 1]]                       # register flips s9[p] -> ct[p]
    out = fwd[pt[:, i:i + 1] ^ guesses[None, :]]            # SBOX[pt ^ k]
    if model_name == "first":
        return HW[out ^ fwd[ct_prev[:, i:i + 1]]]
    if model_name == "hw":
        return HW[out]
    bits = (out[:, :, None] >> np.arange(8)[None, None, :]) & 1
    return bits.reshape(len(pt), 256 * 8).astype(np.float64)


class Corr:
    """Running sums for the Pearson correlation of G model columns with S sample points."""

    def __init__(self, g, s):
        self.n = 0
        self.sm, self.smm = np.zeros(g), np.zeros(g)
        self.sx, self.sxx = np.zeros(s), np.zeros(s)
        self.smx = np.zeros((g, s))

    def add(self, m, x):
        self.n += len(m)
        self.sm += m.sum(axis=0)
        self.smm += (m * m).sum(axis=0)
        self.sx += x.sum(axis=0)
        self.sxx += (x * x).sum(axis=0)
        self.smx += m.T @ x

    def rho(self):
        n = self.n
        cov = self.smx - np.outer(self.sm, self.sx) / n
        vm = self.smm - self.sm ** 2 / n
        vx = self.sxx - self.sx ** 2 / n
        den = np.sqrt(np.outer(vm, vx))
        with np.errstate(invalid="ignore", divide="ignore"):
            return np.where(den > 1e-9, cov / den, 0.0)


def public_columns(ct):
    """Hamming weights of the ciphertext at every width software may hold it: (n, 23)."""
    hw = HW[ct].astype(np.float64)
    cols = [hw[:, i] for i in range(16)]
    cols += [hw[:, w:w + 4].sum(axis=1) for w in range(0, 16, 4)]
    cols += [hw[:, h:h + 8].sum(axis=1) for h in (0, 8)] + [hw.sum(axis=1)]
    return np.stack(cols, axis=1)


def run_attacks(pt, ct, x, checkpoints):
    """Yields (checkpoint, {model: scores (16, 256)}), scores = max |rho| over samples (and bits)."""
    ct_prev = np.vstack([ct[:1] * 0, ct[:-1]])              # trace 0 has no known predecessor
    acc = {(m, i): Corr(256 * (8 if m == "bit" else 1), x.shape[1]) for m in MODELS for i in range(16)}
    pub = Corr(23, x.shape[1])
    done = 0
    for c in checkpoints:
        for lo in range(done, c, 4096):
            hi = min(c, lo + 4096)
            pub.add(public_columns(ct[lo:hi]), x[lo:hi])
            for m in MODELS:
                s0 = max(lo, 1) if m == "first" else lo     # 'first' needs the previous trace
                if s0 >= hi:
                    continue
                for i in range(16):
                    acc[(m, i)].add(model_columns(m, i, pt[s0:hi], ct[s0:hi], ct_prev[s0:hi]), x[s0:hi])
        done = c
        public = (np.abs(pub.rho()) > 0.9).any(axis=0)     # samples the ciphertext explains
        scores = {}
        for m in MODELS:
            sc = np.zeros((16, 256))
            for i in range(16):
                rho = acc[(m, i)].rho()
                if m in SIGNED:
                    rho = np.where(public[None, :], -np.inf, rho)
                r = (rho if m in SIGNED else np.abs(rho)).max(axis=1)
                sc[i] = r.reshape(256, 8).max(axis=1) if m == "bit" else r
            scores[m] = sc
        yield c, scores


def true_k10(key):
    """Round key 10 of the secret key, for scoring only (the attack never uses it)."""
    rcon = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]
    w = [list(key[4 * j:4 * j + 4]) for j in range(4)]
    for rnd in range(10):
        t = w[-1][1:] + w[-1][:1]
        t = [SBOX[b] for b in t]
        t[0] ^= rcon[rnd]
        nw = [[a ^ b for a, b in zip(w[-4], t)]]
        for j in range(1, 4):
            nw.append([a ^ b for a, b in zip(w[-4 + j], nw[-1])])
        w += nw
    return bytes(sum(w[40:44], []))


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("traces")
    ap.add_argument("--name", default=None)
    ap.add_argument("--expect", choices=["recover", "fail"])
    ap.add_argument("--json", help="append the result as one JSON line to this file")
    ap.add_argument("--sigma", type=float, default=0, help="noise level of the traces, for the record")
    a = ap.parse_args()
    name = a.name or a.traces
    key, pt, ct, x = load(a.traces)
    n = len(pt)

    # The traces must be of a correct AES (independent reference)
    bad = sum(aes_encrypt(key, pt[t]) != bytes(ct[t]) for t in range(n))
    if bad:
        sys.exit(f"{name}: {bad} of {n} recorded ciphertexts are wrong under the secret key")
    k10 = np.frombuffer(true_k10(bytes(key)), np.uint8)
    assert invert_key_schedule(bytes(k10)) == bytes(key), "key schedule inversion is wrong"

    # Checkpoints about 25% apart
    checkpoints, c = [], 10
    while c < n:
        checkpoints.append(c)
        c = max(c + 1, int(round(c * 1.25)))
    checkpoints.append(n)
    right = {"last": k10, "first": key, "bit": key, "hw": key, "lasthw": k10}
    history = []
    for c, scores in run_attacks(pt, ct, x, checkpoints):
        h = {"traces": c, "recovered": False}
        for m in MODELS:
            sc = scores[m]
            best = bytes(sc.argmax(axis=1).astype(np.uint8))
            cand = invert_key_schedule(best) if m in ("last", "lasthw") else best
            ok = all(aes_encrypt(cand, pt[t]) == bytes(ct[t]) for t in range(min(n, 8)))
            h["ranks_" + m] = [int((sc[i] > sc[i, right[m][i]]).sum()) + 1 for i in range(16)]
            h["recovered_" + m] = ok
            h["recovered"] = h["recovered"] or ok
        history.append(h)
    ttd = None
    for h in reversed(history):
        if not h["recovered"]:
            break
        ttd = h["traces"]
    final = history[-1]
    recovered = final["recovered"]
    print(f"{name}: {n} traces x {x.shape[1]} samples")
    for h in history:
        print(f"  {h['traces']:6d} traces: key {'RECOVERED' if h['recovered'] else 'not recovered'}; "
              "mean rank of the right byte: " +
              ", ".join(f"{m} {np.mean(h['ranks_' + m]):5.1f}" for m in MODELS))
    if ttd is not None:
        print(f"{name}: key recovered; traces to disclosure {ttd}")
    else:
        print(f"{name}: key NOT recovered with {n} traces; mean rank of the right key byte " +
              ", ".join(f"{m} {np.mean(final['ranks_' + m]):.1f}" for m in MODELS) +
              "; random guessing gives 128.5")
    if a.json:
        with open(a.json, "a") as f:
            f.write(json.dumps({"design": name, "sigma": a.sigma, "traces": n, "samples": int(x.shape[1]),
                                "recovered": recovered, "traces_to_disclosure": ttd,
                                "history": history}) + "\n")
    if a.expect:
        ok = recovered == (a.expect == "recover")
        print(f"{name}: expected {a.expect}: {'PASS' if ok else 'FAIL'}")
        return 0 if ok else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
