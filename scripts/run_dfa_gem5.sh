#!/usr/bin/env bash
# Differential fault analysis of AES instructions on gem5 (beads fpga-3qk.3, ISE half): the same
# Piret-Quisquater attack as make dfa, on faulted Zkne software and the AES block unit.
#
#   Zkne, unprotected, byte fault             -> key recovered (positive control)
#   Zkne + AES_DUP (encrypt twice, compare):
#     byte fault in one copy                  -> detected, nothing released
#     the same fault in both copies           -> key recovered (the countermeasure's limit)
#   AES block unit behind aes_basic, byte     -> key recovered
#   AES block unit behind aes_fault:
#     byte fault in lane A                    -> detected
#     the same fault in both lanes            -> key recovered
# Faults come from gem5's simulation-only fault.arm instruction (patches/gem5-pqc-ise.patch).
# Needs build/sca/aes_{zkne,zkne_dup,unit} (make aes_sw_rv64) and gem5 patched and rebuilt.
set -euo pipefail
GEM5=${GEM5:-gem5/build/RISCV/gem5.opt}
n=${DFA_GEM5_EXPERIMENTS:-32}
results=build/dfa/gem5_results.jsonl
mkdir -p build/dfa
: > "$results"
failed=""
i=0

# name|binary|fault model|gem5 config args|expectation
while IFS='|' read -r name bin model args expect; do
    i=$((i + 1))
    out=build/dfa/gem5_${i}_${bin}_$model
    # shellcheck disable=SC2086  # args is a word list
    $GEM5 -re --outdir="$out" configs/riscv_se.py --cpu minor $args "build/sca/$bin" "$n" 0x5ca5eed "$model" > /dev/null
    # DFAKEY / DFA lines -> the key / pt ct ctf err format of testbenches/dfa_aes.cpp
    sed -n -e 's/^DFAKEY /key /p' -e 's/^DFA //p' "$out/simout.txt" > "$out/faults.txt"
    python3 -I scripts/dfa_aes.py "$out/faults.txt" --name "$name:$model" --expect "$expect" \
        --json "$results" || failed="$failed $name/$model"
done <<'EOF'
Zkne software|aes_zkne|byte|--ise=none|recover
Zkne software, encrypt twice and compare|aes_zkne_dup|byte|--ise=none|fail
Zkne software, encrypt twice and compare|aes_zkne_dup|double|--ise=none|recover
AES block unit, aes_basic|aes_unit|byte|--ise=same --ise-aes=aes_basic|recover
AES block unit, aes_fault|aes_unit|byte|--ise=same --ise-aes=aes_fault|fail
AES block unit, aes_fault|aes_unit|double|--ise=same --ise-aes=aes_fault|recover
EOF

python3 -I scripts/dfa_aes.py --report "$results" gem5 > results/dfa_gem5.md
cat results/dfa_gem5.md
if [ -n "$failed" ]; then
    echo "DFA on gem5 FAILED:$failed"
    exit 1
fi
