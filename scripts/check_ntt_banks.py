#!/usr/bin/env python3
"""Check the bank mapping of designs/ntt_poly.v for LANES = 1, 2, 4 (beads fpga-6n1.5).

For every layer and every cycle's group of LANES butterflies, all 2 * LANES operands must be
in different banks (each bank has one read and one write port). The (bank, address) mapping
must be a bijection on the 256 indices, and a host pair (2p, 2p + 1) must span two banks at
one address. The tables here are copied from the RTL (bank_of, addr_of, layer_bits); keep
them in sync. The testbench catches a conflict too (one of the two writes would be lost),
but only for the layers and lanes it builds.
"""


def par(x):
    return bin(x).count("1") & 1


CFG = {
    1: dict(bank=lambda i: par(i), drop=[0], m={lg: [] for lg in range(8)}),
    2: dict(bank=lambda i: par(i) | par(i & 0x0F) << 1, drop=[0, 4],
            m={lg: [7] if lg < 4 else [0] for lg in range(8)}),
    4: dict(bank=lambda i: par(i) | par(i & 0xF0) << 1 | par(i & 0xCC) << 2, drop=[0, 2, 4],
            m={0: [5, 7], 1: [5, 7], 2: [1, 6], 3: [1, 6], 4: [1, 7], 5: [1, 7], 6: [1, 3], 7: [1, 3]}),
}


def addr(i, drop):
    return int("".join(b for k, b in enumerate(format(i, "08b")[::-1]) if k not in drop)[::-1], 2)


def main():
    for lanes, c in CFG.items():
        assert len({(c["bank"](i), addr(i, c["drop"])) for i in range(256)}) == 256, f"{lanes}: not a bijection"
        for p in range(128):
            assert c["bank"](2 * p) != c["bank"](2 * p + 1), f"{lanes}: host pair {p} in one bank"
            assert addr(2 * p, c["drop"]) == addr(2 * p + 1, c["drop"]), f"{lanes}: host pair {p} addresses"
        for lg in range(8):
            pos = sorted([lg] + c["m"][lg])
            assert len(set(pos)) == len(pos), f"{lanes}: layer {lg} lane bit equals lg"
            covered = set()
            for g in range(128 // lanes):
                x = g
                for q in pos:  # insert zeros, lowest position first (as the RTL's ins0 chain)
                    x = ((x >> q) << (q + 1)) | (x & ((1 << q) - 1))
                ops = []
                for v in range(lanes):
                    j = x
                    for k, m in enumerate(c["m"][lg]):
                        if v >> k & 1:
                            j |= 1 << m
                    ops += [j, j | 1 << lg]
                    covered.add(j)
                assert len({c["bank"](o) for o in ops}) == 2 * lanes, f"{lanes}: bank conflict, layer {lg} group {g}"
            assert len(covered) == 128, f"{lanes}: layer {lg} does not cover every butterfly once"
        print(f"LANES={lanes}: conflict-free in every layer, bijective, host pairs OK")


if __name__ == "__main__":
    main()
