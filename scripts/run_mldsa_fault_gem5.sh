#!/usr/bin/env bash
# ML-DSA fault attack on gem5 (beads fpga-3qk.7): fault the challenge hash of deterministic
# ML-DSA-44 signing (sw/sca/mldsa_fault.c) under each countermeasure, in parallel, and try to
# recover s1 from the released signatures (scripts/mldsa_fault.py).
#
#   deterministic, keccak:               faulty signature released, s1 recovered (recover)
#   deterministic, keccak_dup:           mismatch flagged, signature withheld (fail)
#   same fault in both lanes, keccak_dup: the duplication's blind spot (recover, positive control)
#   verify before release, keccak:       faulty signature invalid, withheld (fail)
#   hedged, keccak:                      released, but y differs between the signings (fail)
# Needs build/sca/mldsa_fault_* (make mldsa_fault_rv64) and gem5 patched and rebuilt.
set -euo pipefail
GEM5=${GEM5:-gem5/build/RISCV/gem5.opt}
ATTEMPTS=${ATTEMPTS:-4}
results=build/sca/mldsa_fault.jsonl

# name|binary|Keccak core|expectation
RUNS='deterministic|det|keccak|recover
deterministic|det|keccak_dup|fail
deterministic, same fault in both lanes|both|keccak_dup|recover
verify before release|verify|keccak|fail
hedged|hedged|keccak|fail'

while IFS='|' read -r name bin core expect; do
    # shellcheck disable=SC2086  # GEM5 may be a docker command line
    $GEM5 -re --outdir="build/sca/run_mldsa_${bin}_$core" configs/riscv_se.py --cpu minor --ise same \
        --ise-set mldsa --ise-keccak "$core" "build/sca/mldsa_fault_$bin" "$ATTEMPTS" > /dev/null &
done <<< "$RUNS"
wait

new=--json-new
status=0
while IFS='|' read -r name bin core expect; do
    python3 -I scripts/mldsa_fault.py "build/sca/run_mldsa_${bin}_$core/simout.txt" --name "$name/$core" \
        --expect "$expect" --json "$results" $new || status=1
    new=
done <<< "$RUNS"
python3 -I scripts/mldsa_fault.py --report "$results" > results/mldsa_fault.md
exit $status
