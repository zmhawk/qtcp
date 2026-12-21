#!/usr/bin/env bash
# Run on an isolated Linux host as root, with a sender built with
# SMOLTCP_ASSEMBLER_MAX_SEGMENT_COUNT=512. compare.sh owns namespace cleanup.
set -euo pipefail
d=$(cd "$(dirname "$0")" && pwd)
sender=$(realpath "${1:?usage: sparse-span-ab.sh SENDER OUTPUT_DIR}")
out=${2:?output directory required}
mkdir -p "$out"
out=$(cd "$out" && pwd)

run() {
    local seed=$1 span=$2 rx=$3 mode=$4 loss=$5 prefill=${6:-}
    local suffix=""
    [[ -z "$prefill" ]] || suffix="-prefill$prefill"
    printf 'RUN seed=%s span=%s rx=%s mode=%s loss=%s\n' "$seed" "$span" "$rx" "$mode" "$loss"
    env SMOL_LAB_UNSENT_KIB="$prefill" KEEP_FAILED=1 LINK_MBIT=100 QUEUE_PACKETS=1800 RATE=100 GAIN=15 SEED="$seed" LOSSES="$loss" \
        PC_TX_MIB=8 PC_TX_SPAN_MIB="$span" PC_RX_MIB="$rx" SMOL_PC_RACK_RECORDS=32768 MODES="$mode" \
        bash "$d/compare.sh" "$sender" "$out/$seed-$span-$rx-$mode-$loss$suffix"
}

rust=rust-brutal-sparse-enabled
# Reverse the treatment order for seed 11203. Kernel baselines are contextual:
# they use the standard receiver, not the controlled Rust receiver.
run 9271 10 10 linux-bbr 10
run 9271 10 10 "$rust" 10
run 9271 16 10 "$rust" 10
run 9271 16 16 "$rust" 10
run 9271 10 16 "$rust" 10
run 11203 10 16 "$rust" 10
run 11203 16 16 "$rust" 10
run 11203 16 10 "$rust" 10
run 11203 10 10 "$rust" 10
run 11203 10 10 linux-bbr 10
run 11203 16 16 "$rust" 0
run 11203 10 10 linux-bbr 0

# Check whether a fully occupied allocation budget was just application prefill.
run 9271 16 16 "$rust" 10 1400
run 11203 16 16 "$rust" 10 1400
