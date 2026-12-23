#!/usr/bin/env bash
# Run on a dedicated Linux host with BBR loaded and cgroup v2 CPU/memory accounting.
set -euo pipefail
d=$(cd "$(dirname "$0")" && pwd)
sender=$(realpath "${1:?usage: local-benchmark.sh SENDER NEW_OUTPUT_DIRECTORY}")
mkdir -- "${2:?provide a new output directory}"
out=$(cd "$2" && pwd)
group="/sys/fs/cgroup/qtcp-benchmark-$$"
mkdir "$group"
cleanup() {
    for child in "$group"/*/; do
        [[ -d "$child" ]] || continue
        echo 1 > "$child/cgroup.kill"
        rmdir "$child"
    done
    rmdir "$group"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
echo '+cpu +memory' > "$group/cgroup.subtree_control"
uname -a > "$out/kernel.txt"
lscpu > "$out/cpu.txt"
sha256sum "$sender" > "$out/sender.sha256"
measure=${BENCH_MEASURE_SECS:-30}
qtcp_mode=${BENCH_QTCP_MODE:-qtcp-dual}
[[ "$qtcp_mode" == qtcp-dual || "$qtcp_mode" == qtcp-auto ]]
round=0
for seed in ${BENCH_SEEDS:-9271 9272 9273}; do
    modes="linux-bbr $qtcp_mode"
    if ((round % 2)); then modes="$qtcp_mode linux-bbr"; fi
    env LOSSES=10 SEED="$seed" MODES="$modes" KEEP_FAILED=1 \
        LINK_MBIT=2000 QUEUE_PACKETS=100000 BENCH_REVERSE_QUEUE_PACKETS=100000 \
        BBR_TEST_STATIC_NEIGH=1 BBR_TEST_RTT_MS=300 BBR_TEST_FORWARD_JITTER_MS=5 \
        BBR_TEST_MEASURE_SECS="$measure" BENCH_POST_SHAPER_LOSS=1 BENCH_REORDER_PCT=1 \
        TX_SOCKET_MIB=128 TX_SOCKET_TIMEOUT=15 TX_BLOCKING_SEND=1 \
        RX_SOCKET_MIB=128 RX_WINDOW_MIB=128 RX_FIXED_INTERVAL=1 SMOL_LAB_TX_MIB=128 \
        BENCH_RESOURCE_ROOT="$group" \
        bash "$d/compare.sh" "$sender" "$out" > "$out/round-$seed.log"
    round=$((round + 1))
done
python3 "$d/local-benchmark-report.py" "$out" | tee "$out/summary.json"
