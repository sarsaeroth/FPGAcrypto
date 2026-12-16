#!/usr/bin/env bash
# Power analysis of ML-KEM decapsulation's s_hat * u_hat in software on gem5 (beads fpga-3qk.5,
# ISE half): run each build of sw/sca/kem_pwm.c with instruction tracing, turn every marked
# multiplication into a Hamming-weight leakage trace (scripts/gem5_leakage.py --format pwm) and
# attack it (scripts/cpa_mlkem.py --gem5). Adds the software rows to results/cpa_mlkem.md.
#
#   reference basemul(): every product and reduction passes through registers (recover)
#   pw.mul: only the results are visible, but they are a function of the secret pair and the
#     known u_hat, so a joint guess still works (recover)
#   pw.mul on two arithmetic shares, fixed: positive control for the masked runs (recover)
#   pw.mul on two arithmetic shares, fresh per trace (fail)
# Needs build/sca/kem_pw_* (make kem_pw_rv64), build/sca/cpa_pair, gem5 patched and rebuilt.
set -euo pipefail
GEM5=${GEM5:-gem5/build/RISCV/gem5.opt}
FLAGS="--debug-flags=ExecEnable,ExecUser,ExecResult,ExecSymbol --debug-file=trace.out.gz"
results=build/sca/kem_results.jsonl
new=--json-new

# name|binary|traces|gem5 config args|attack|select|counts|expectation
while IFS='|' read -r name bin n args mode sel counts expect; do
    out=build/sca/run_$bin
    # shellcheck disable=SC2086  # FLAGS and args are word lists
    $GEM5 -re --outdir="$out" $FLAGS configs/riscv_se.py --cpu minor $args "build/sca/$bin" "$n" > /dev/null
    selarg=()
    [ -n "$sel" ] && selarg=(--select "$sel")
    python3 -I scripts/gem5_leakage.py --format pwm --model hw "${selarg[@]}" "$out/trace.out.gz" "$out/simout.txt" "build/sca/$bin.pwm"
    python3 -I scripts/cpa_mlkem.py "build/sca/$bin.pwm" --gem5 "$mode" --name "$name" --counts "$counts" \
        --expect "$expect" --json "$results" $new
    new=
done <<'LIST'
reference basemul()|kem_pw_ref|1500|--ise=none|ref||100,200,400,800,1500|recover
pw.mul|kem_pw_ise|1000|--ise=same --ise-set=mlkem|ise|pw_mul|250,500,1000|recover
pw.mul, masked, fixed mask|kem_pw_mask_fixed|1000|--ise=same --ise-set=mlkem|ise|pw_mul|250,500,1000|recover
pw.mul, masked|kem_pw_mask|1000|--ise=same --ise-set=mlkem|ise|pw_mul|1000|fail
LIST

reports=$results
[ -f build/cpa_pwm/results.jsonl ] && reports="build/cpa_pwm/results.jsonl $results"
# shellcheck disable=SC2086
python3 -I scripts/cpa_mlkem.py --report $reports > results/cpa_mlkem.md
cat results/cpa_mlkem.md
