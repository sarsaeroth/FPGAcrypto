#!/usr/bin/env bash
# KyberSlash timing attack on gem5 (beads fpga-3qk.6): run sw/sca/kyberslash.c's builds under
# both dividers (in parallel) and attack the decapsulation times (scripts/kyberslash.py).
#
#   pre-fix reference, early-out divider: the division by q in poly_tomsg leaks (recover)
#   fixed reference (multiply and shift), early-out divider: no divide on secret data (fail)
#   pre-fix reference, fixed-latency divider: the divide is there but constant-time (fail)
# Needs build/sca/kyberslash_{slash,fixed} (make kyberslash_rv64) and gem5 patched and rebuilt.
# About 5 s of host time per query (four decapsulations); NCOEF overrides the coefficient counts.
set -euo pipefail
GEM5=${GEM5:-gem5/build/RISCV/gem5.opt}
results=build/sca/kyberslash.jsonl

# name|binary|divider|coefficients|expectation|jitter sigmas
RUNS='pre-fix|slash|early-out|256|recover|1,2,4,8,16
fixed|fixed|early-out|64|fail|
pre-fix|slash|fixed|64|fail|'

# ANALYZE_ONLY=1: attack the output of earlier runs again without simulating
if [ -z "${ANALYZE_ONLY:-}" ]; then
    while IFS='|' read -r name bin div n expect jitter; do
        # shellcheck disable=SC2086  # GEM5 may be a docker command line
        $GEM5 -re --outdir="build/sca/run_ks_${bin}_$div" configs/riscv_se.py --cpu minor --div "$div" \
            "build/sca/kyberslash_$bin" "${NCOEF:-$n}" > /dev/null &
    done <<< "$RUNS"
    wait
fi

new=--json-new
status=0
while IFS='|' read -r name bin div n expect jitter; do
    jarg=()
    [ -n "$jitter" ] && jarg=(--jitter "$jitter")
    python3 -I scripts/kyberslash.py "build/sca/run_ks_${bin}_$div/simout.txt" --name "$name/$div" \
        --expect "$expect" "${jarg[@]}" --json "$results" $new || status=1
    new=
done <<< "$RUNS"
python3 -I scripts/kyberslash.py --report "$results" > results/kyberslash.md
exit $status
