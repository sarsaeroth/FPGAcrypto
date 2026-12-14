#!/usr/bin/env bash
# Synthesize and place-and-route one design for Lattice ECP5 (LFE5U-85F), out of context.
#
# Usage: scripts/synth_ecp5.sh NAME TOP "FILE [FILE ...]" [PARAM=VALUE ...]
#   e.g. scripts/synth_ecp5.sh ntt_mlkem ntt_bf_reg "designs/ntt_bf.v designs/synth_wrappers.v" Q=3329 W=12
#
# Writes build/synth/NAME.{json,yosys.log,pnr.log,report.json}. The report JSON
# holds the achieved f_max and the utilization.
#
# Out-of-context: no IO buffers or pin placement. Several cores have more
# port bits than any ECP5 package has pins (keccak has 3200). The result is the
# core's own logic and timing, which is what feeds the ISE latency model; a real
# integration would add register or bus interfaces around it.
#
# Tools: native yosys + nextpnr-ecp5, or the pip-installable YoWASP builds
# (pip install yowasp-yosys yowasp-nextpnr-ecp5) via YOSYS=yowasp-yosys
# NEXTPNR=yowasp-nextpnr-ecp5. YoWASP runs in a WebAssembly sandbox that can only
# see the current directory, so run this from the repo root; all paths stay relative.
set -euo pipefail

if [ "$#" -lt 3 ]; then
    echo "usage: $0 NAME TOP FILE [PARAM=VALUE ...]" >&2
    exit 2
fi

name=$1
top=$2
file=$3
shift 3

YOSYS=${YOSYS:-yosys}
NEXTPNR=${NEXTPNR:-nextpnr-ecp5}
DEVICE=${DEVICE:---85k}
PACKAGE=${PACKAGE:-CABGA381}
SPEED=${SPEED:-6}
FREQ=${FREQ:-50}
SEED=${SEED:-1}
OUT=${OUT:-build/synth}

mkdir -p "$OUT"

chparam=""
for kv in "$@"; do
    chparam="$chparam -set ${kv%%=*} ${kv#*=}"
done
if [ -n "$chparam" ]; then
    chparam="chparam$chparam $top;"
fi

echo "[synth] $name: yosys"
"$YOSYS" -q -l "$OUT/$name.yosys.log" \
    -p "read_verilog -sv $file; $chparam synth_ecp5 -top $top -json $OUT/$name.json"

echo "[synth] $name: nextpnr-ecp5 ($DEVICE speed $SPEED, seed $SEED)"
"$NEXTPNR" "$DEVICE" --package "$PACKAGE" --speed "$SPEED" --out-of-context \
    --freq "$FREQ" --seed "$SEED" --timing-allow-fail -q \
    --json "$OUT/$name.json" --report "$OUT/$name.report.json" -l "$OUT/$name.pnr.log"
