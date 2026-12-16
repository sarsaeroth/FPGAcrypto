#!/usr/bin/env bash
# Accelerators as custom instructions vs as a memory-mapped device on gem5 (beads fpga-3qk.8).
# The same units (RTL-derived latencies, results/hw_latency.json) and the same software
# (sw/pqc/ise.h, built with -DPQC_ISE_MMIO for the device); only the interface differs.
#   1. per operation (sw/pqc/unit_bench.c): ISE vs MMIO, both clock models, the plain and the
#      protected cores (keccak_dup; aes_mask, aes_fault; masked pointwise = two passes), and
#      the device's per-access latency swept (--mmio-latency)
#   2. end to end: NIST ACVP through the device, then keygen / encaps / decaps / sign / verify
#      for all six parameter sets, against the baseline and the ISE builds (polynomial NTT unit,
#      one lane) from scripts/run_pqc_gem5.sh and scripts/run_pqc_ise_gem5.sh
# Writes results/mmio_gem5.md and results/mmio_gem5.json.
# Needs build/pqc/rv64/*_ise_mmio and unit_bench_{ise,mmio} (make mmio_rv64), gem5 patched and
# rebuilt, and the ISE results under build/pqc/gem5_ise (make pqc_ise_gem5).
set -euo pipefail
GEM5=${GEM5:-gem5/build/RISCV/gem5.opt}
JOBS=${JOBS:-4}
iters=${1:-3}
log=build/pqc/gem5_mmio
mkdir -p "$log"
sets="mlkem512 mlkem768 mlkem1024 mldsa44 mldsa65 mldsa87"

# job lines: outdir|binary args|config args
jobs=$log/jobs.txt
: > "$jobs"
for set_ in mlkem mldsa; do
    for m in same own; do
        for c in "plain:" "keccak_dup:--ise-keccak keccak_dup" "aes_mask:--ise-aes aes_mask" "aes_fault:--ise-aes aes_fault"; do
            tag=${c%%:*}
            core=${c#*:}
            echo "$log/unit_ise_${set_}_${m}_$tag|build/pqc/rv64/unit_bench_ise $set_|--ise $m --ise-set $set_ $core" >> "$jobs"
            echo "$log/unit_mmio_${set_}_${m}_$tag|build/pqc/rv64/unit_bench_mmio $set_|--ise $m --ise-set $set_ --mmio $core" >> "$jobs"
        done
    done
done
for lat in 2ns 5ns 10ns 20ns 50ns; do
    echo "$log/unit_mmio_mlkem_same_lat$lat|build/pqc/rv64/unit_bench_mmio mlkem|--ise same --ise-set mlkem --mmio --mmio-latency $lat" >> "$jobs"
done
for s in $sets; do
    case $s in mlkem*) set_=mlkem ;; *) set_=mldsa ;; esac
    echo "$log/${s}_kat|build/pqc/rv64/${s}_ise_mmio kat|--ise same --ise-set $set_ --mmio" >> "$jobs"
    for m in same own; do
        echo "$log/${s}_$m|build/pqc/rv64/${s}_ise_mmio bench $iters|--ise $m --ise-set $set_ --mmio" >> "$jobs"
    done
done

export GEM5
# shellcheck disable=SC2016  # expanded by the inner shell
xargs -P "$JOBS" -d '\n' -I{} bash -c 'IFS="|" read -r out bin args <<< "{}"; \
    $GEM5 -re --outdir="$out" configs/riscv_se.py --cpu minor $args $bin > /dev/null 2>&1 || echo "FAILED: $out"' < "$jobs"

for s in $sets; do
    if ! grep -q 'ACVP.*: PASS' "$log/${s}_kat/simout.txt"; then
        echo "$s: ACVP check through the device failed, see $log/${s}_kat/simout.txt" >&2
        exit 1
    fi
done
python3 -I scripts/mmio_report.py "$log" build/pqc/gem5_minor build/pqc/gem5_ise "$iters" \
    --json results/mmio_gem5.json > results/mmio_gem5.md
