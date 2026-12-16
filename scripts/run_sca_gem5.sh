#!/usr/bin/env bash
# Power analysis of AES software on gem5 (beads fpga-3qk.1, fpga-3qk.2 ISE half): run each
# build of sw/sca/aes_sw.c with instruction tracing, turn every marked encryption into a
# leakage trace (scripts/gem5_leakage.py, Hamming weight of each committed result), and attack
# it with the same CPA as the RTL traces (scripts/cpa_aes.py). Writes results/sca_gem5.md.
#
#   byte-oriented software, T-table software, Zkne: the key or round keys pass through the
#     register file, so these must leak (positive controls, --expect recover).
#   AES block unit (aes.wr / aes.enc / aes.rd): the program holds only plaintext and
#     ciphertext, so its trace must not give the key (--expect fail). Zkne is the control
#     for that "fail": it stores the ciphertext the same way, as 64-bit words. The unit's own
#     leakage is the RTL core's (make cpa: aes_basic leaks, aes_mask does not).
# Needs build/sca/aes_{sw,ttable,zkne,unit} (make aes_sw_rv64) and gem5 patched and rebuilt.
set -euo pipefail
GEM5=${GEM5:-gem5/build/RISCV/gem5.opt}
FLAGS="--debug-flags=ExecEnable,ExecUser,ExecResult,ExecSymbol --debug-file=trace.out.gz"
results=build/sca/results.jsonl
: > "$results"

# name|binary|traces|gem5 config args|expectation
while IFS='|' read -r name bin n args expect; do
    out=build/sca/run_$bin
    # shellcheck disable=SC2086  # FLAGS and args are word lists
    $GEM5 -re --outdir="$out" $FLAGS configs/riscv_se.py --cpu minor $args "build/sca/$bin" "$n" > /dev/null
    python3 -I scripts/gem5_leakage.py --model hw "$out/trace.out.gz" "$out/simout.txt" "build/sca/$bin.cpa"
    python3 -I scripts/cpa_aes.py "build/sca/$bin.cpa" --name "$name" --expect "$expect" --json "$results"
done <<'EOF'
byte-oriented software|aes_sw|500|--ise=none|recover
T-table software|aes_ttable|1000|--ise=none|recover
Zkne (aes64esm / aes64es)|aes_zkne|3000|--ise=none|recover
AES block unit (aes.enc)|aes_unit|2000|--ise=same|fail
EOF

python3 -I scripts/cpa_report.py "$results" --platform gem5 > results/sca_gem5.md
cat results/sca_gem5.md
