#!/usr/bin/env bash
# Fetch the NIST ACVP-Server ML-KEM / ML-DSA test vectors at a pinned commit and check their
# SHA-256 (beads fpga-474). Usage: scripts/fetch_acvp.sh <out_dir>
set -euo pipefail
out=$1
commit=c719d09ba78c58c8a2083f0967c23fafb2e088bc
mkdir -p "$out"
while read -r sum name; do
    f="$out/$name.json"
    if [ ! -f "$f" ] || ! echo "$sum  $f" | sha256sum -c --quiet - 2>/dev/null; then
        curl -sfL -o "$f" "https://raw.githubusercontent.com/usnistgov/ACVP-Server/$commit/gen-val/json-files/$name/internalProjection.json"
        echo "$sum  $f" | sha256sum -c --quiet -
    fi
done <<'SUMS'
1708c2d54d17a53577cd56694c002ef7a6687baaf05d567a077fee770a56d713 ML-KEM-keyGen-FIPS203
42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055 ML-KEM-encapDecap-FIPS203
d4f2771fcb883f8cb77503b6e10416b0e2d4f7c20f5cd4998fa387a3b8ac9c8c ML-DSA-keyGen-FIPS204
ba88872cab864233a00a440bd8702fc6592ab28c46f556d608c82e36a6b0d3b6 ML-DSA-sigGen-FIPS204
4854f7925098fab1a5d934ad9d18c7173588257fded326749977630d5fe9173a ML-DSA-sigVer-FIPS204
SUMS
