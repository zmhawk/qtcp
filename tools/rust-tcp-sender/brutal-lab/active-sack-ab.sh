#!/usr/bin/env bash
# Default: negotiate with the controlled peer and enable repair copies in both Rust arms.
set -euo pipefail
d=$(cd "$(dirname "$0")" && pwd)
sender=${1:?usage: active-sack-ab.sh SENDER OUTPUT_DIR [SEED...]}
out=${2:?output directory required}
shift 2
if (($# == 0)); then set -- 9301 9313 9337; fi
export BBR_CONTROLLED_BASELINE=1 BBR_TEST_STATIC_NEIGH=1 BBR_TEST_MEASURE_SECS=8
export BBR_TEST_RTT_MS=300 LINK_MBIT=120 LOSSES=2 PC_RX_MIB=10
export BBR_TEST_TX_MIB=${BBR_TEST_TX_MIB:-8}
[[ "$BBR_TEST_TX_MIB" == 4 || "$BBR_TEST_TX_MIB" == 8 ]] || { echo "BBR_TEST_TX_MIB must be 4 or 8" >&2; exit 2; }
unset SMOL_PC_RETAIN_SACKED
args=()
case "${BBR_TEST_SACK_ONLY:-0}" in
    0) n=bbr-controlled-next-clock-combined; f=bbr-controlled-next-clock-fallback-copies;;
    1) n=bbr-controlled-next-clock-negotiated; f=bbr-controlled-next-clock-fallback; args+=(--sack-only);;
    *) echo "BBR_TEST_SACK_ONLY must be 0 or 1" >&2; exit 2;;
esac
k=linux-bbr
i=0
for seed in "$@"; do
    [[ "$seed" =~ ^[1-9][0-9]{0,8}$ ]]
    case $((i % 3)) in
        0) order="$n $f $k";;
        1) order="$k $f $n";;
        2) order="$f $n $k";;
    esac
    SEED="$seed" BBR_TEST_FLOW_SEED="$seed" MODES="$order" bash "$d/compare.sh" "$sender" "$out/$seed"
    i=$((i + 1))
done
python3 "$d/verify-active-sack.py" --tx-mib "$BBR_TEST_TX_MIB" "${args[@]}" "$out" "$@" | tee "$out/RESULTS.json"
