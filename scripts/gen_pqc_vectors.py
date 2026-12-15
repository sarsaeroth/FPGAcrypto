#!/usr/bin/env python3
"""Generate C headers of ML-KEM / ML-DSA test vectors from NIST ACVP-Server JSON (beads fpga-474).

Usage: gen_pqc_vectors.py <acvp_dir> <out_dir>

<acvp_dir> holds the internalProjection.json files fetched by `make pqc_vectors` from
usnistgov/ACVP-Server at a pinned commit (sha256-checked). Writes one header per parameter
set: <out_dir>/vectors_mlkem512.h ... vectors_mldsa87.h.

Large outputs (keys, ciphertexts, signatures) are stored as their SHA3-256 (Python hashlib),
to keep the headers small; the C harness hashes its output with the library's sha3_256 and
compares. Inputs are stored whole. A few vectors are taken per test type, preferring short
messages, and covering both outcomes of every validation test.
"""
import hashlib
import json
import pathlib
import sys

KEM_SETS = {"ML-KEM-512": "mlkem512", "ML-KEM-768": "mlkem768", "ML-KEM-1024": "mlkem1024"}
DSA_SETS = {"ML-DSA-44": "mldsa44", "ML-DSA-65": "mldsa65", "ML-DSA-87": "mldsa87"}


def load(d, name):
    return json.loads((d / f"{name}.json").read_text())["testGroups"]


def b(hexstr):
    return bytes.fromhex(hexstr)


def c_bytes(name, data):
    body = ",".join(f"0x{x:02x}" for x in data)
    lines = [body[i:i + 100] for i in range(0, len(body), 100)] or [""]
    # A zero-length array is not valid C; keep one byte and the real length separately.
    if not data:
        lines = ["0x00"]
    return f"static const uint8_t {name}[] = {{\n" + "\n".join(lines) + "\n};\n"


def sha3(data):
    return hashlib.sha3_256(data).digest()


class Header:
    def __init__(self):
        self.parts = []
        self.n = 0

    def blob(self, data):
        name = f"v{self.n}"
        self.n += 1
        self.parts.append(c_bytes(name, data))
        return name

    def table(self, ctype, name, rows):
        self.parts.append(f"static const {ctype} {name}[] = {{\n" + "".join(f"    {{{r}}},\n" for r in rows) + "};\n")
        self.parts.append(f"static const int {name}_n = {len(rows)};\n")


def pick(tests, count, key=None, cond=None):
    tests = [t for t in tests if cond is None or cond(t)]
    if key:
        tests = sorted(tests, key=key)
    return tests[:count]


def kem(acvp, out):
    keygen = load(acvp, "ML-KEM-keyGen-FIPS203")
    encdec = load(acvp, "ML-KEM-encapDecap-FIPS203")
    for pset, short in KEM_SETS.items():
        h = Header()
        rows = []
        for g in keygen:
            if g["parameterSet"] == pset:
                for t in pick(g["tests"], 2):
                    coins = b(t["d"]) + b(t["z"])
                    rows.append(f"{t['tcId']}, {h.blob(coins)}, {h.blob(sha3(b(t['ek'])))}, {h.blob(sha3(b(t['dk'])))}")
        h.table("KemKeygenVec", "kKemKeygen", rows)
        enc_rows, dec_rows = [], []
        for g in encdec:
            if g["parameterSet"] != pset:
                continue
            if g["function"] == "encapsulation":
                for t in pick(g["tests"], 2):
                    enc_rows.append(f"{t['tcId']}, {h.blob(b(t['ek']))}, {h.blob(b(t['m']))}, "
                                    f"{h.blob(sha3(b(t['c'])))}, {h.blob(b(t['k']))}")
            elif g["function"] == "decapsulation":
                for want in (True, False):
                    for t in pick(g["tests"], 2, cond=lambda t: t["testPassed"] == want):
                        dec_rows.append(f"{t['tcId']}, {h.blob(b(t['dk']))}, {h.blob(b(t['c']))}, {h.blob(b(t['k']))}")
        h.table("KemEncVec", "kKemEnc", enc_rows)
        h.table("KemDecVec", "kKemDec", dec_rows)
        write(out / f"vectors_{short}.h", pset, h)


def dsa(acvp, out):
    keygen = load(acvp, "ML-DSA-keyGen-FIPS204")
    siggen = load(acvp, "ML-DSA-sigGen-FIPS204")
    sigver = load(acvp, "ML-DSA-sigVer-FIPS204")
    msglen = lambda t: len(t.get("message", ""))
    for pset, short in DSA_SETS.items():
        h = Header()
        rows = []
        for g in keygen:
            if g["parameterSet"] == pset:
                for t in pick(g["tests"], 2):
                    rows.append(f"{t['tcId']}, {h.blob(b(t['seed']))}, {h.blob(sha3(b(t['pk'])))}, {h.blob(sha3(b(t['sk'])))}")
        h.table("DsaKeygenVec", "kDsaKeygen", rows)

        # Signing: kind 0 = internal (ML-DSA.Sign_internal on M' = message), kind 1 = external
        # pure ML-DSA.Sign with a context string. rnd is all-zero for deterministic signing.
        rows = []
        for g in siggen:
            if g["parameterSet"] != pset or g["externalMu"]:
                continue
            internal = g["signatureInterface"] == "internal"
            if not internal and g["preHash"] != "pure":
                continue
            if not internal and not g["deterministic"]:
                continue
            for t in pick(g["tests"], 1, key=msglen):
                rnd = b(t["rnd"]) if not g["deterministic"] else bytes(32)
                ctx = b(t.get("context", ""))
                msg = b(t["message"])
                rows.append(f"{t['tcId']}, {0 if internal else 1}, {h.blob(b(t['sk']))}, {h.blob(msg)}, {len(msg)}, "
                            f"{h.blob(ctx)}, {len(ctx)}, {h.blob(rnd)}, {h.blob(sha3(b(t['signature'])))}")
        h.table("DsaSignVec", "kDsaSign", rows)

        # Verification (external, pure): one valid signature and every kind of invalid one.
        rows = []
        for g in sigver:
            if g["parameterSet"] != pset or g["signatureInterface"] != "external" or g["preHash"] != "pure":
                continue
            seen = set()
            for t in sorted(g["tests"], key=msglen):
                if t["reason"] in seen:
                    continue
                seen.add(t["reason"])
                msg, ctx, sig = b(t["message"]), b(t["context"]), b(t["signature"])
                rows.append(f"{t['tcId']}, {1 if t['testPassed'] else 0}, {h.blob(b(t['pk']))}, {h.blob(msg)}, {len(msg)}, "
                            f"{h.blob(ctx)}, {len(ctx)}, {h.blob(sig)}, {len(sig)}")
        h.table("DsaVerifyVec", "kDsaVerify", rows)
        write(out / f"vectors_{short}.h", pset, h)


def write(path, pset, h):
    text = (f"// {pset} test vectors from NIST ACVP-Server (generated by scripts/gen_pqc_vectors.py; do not edit).\n"
            "#pragma once\n#include \"pqc_vector_types.h\"\n\n" + "".join(h.parts))
    path.write_text(text)


def main():
    acvp, out = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
    out.mkdir(parents=True, exist_ok=True)
    kem(acvp, out)
    dsa(acvp, out)


if __name__ == "__main__":
    main()
