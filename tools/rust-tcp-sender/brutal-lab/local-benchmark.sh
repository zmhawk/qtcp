#!/usr/bin/env bash
# Run on a dedicated Linux host with the selected kernel CC loaded and cgroup v2 accounting.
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
cat /proc/sys/net/ipv4/tcp_mem > "$out/tcp-mem.txt"
sha256sum "$sender" > "$out/sender.sha256"
measure=${BENCH_MEASURE_SECS:-30}
qtcp_mode=${BENCH_QTCP_MODE:-qtcp-dual}
linux_mode=${BENCH_LINUX_MODE:-linux-bbr}
rate=${BENCH_RATE_MBPS:-500}
linux_rate=${BENCH_LINUX_RATE_MBPS:-$rate}
qtcp_rate=${BENCH_QTCP_RATE_MBPS:-$rate}
gain=${BENCH_GAIN:-20}
loss=${BENCH_LOSS_PCT:-10}
jitter=${BENCH_JITTER_MS:-5}
reorder=${BENCH_REORDER_PCT:-1}
[[ "$loss" =~ ^(0|[1-9][0-9]?|100)$ && "$jitter" =~ ^([0-9]|10)$ && "$reorder" =~ ^(0|[1-9][0-9]?|100)$ ]]
[[ "$qtcp_mode" == qtcp-dual || "$qtcp_mode" == qtcp-auto || "$qtcp_mode" == qtcp-dual-fixed ]]
[[ "$linux_mode" == linux-bbr || "$linux_mode" == linux-brutal ]]
[[ "$rate" =~ ^[1-9][0-9]*$ && "$linux_rate" =~ ^[1-9][0-9]*$ && "$qtcp_rate" =~ ^[1-9][0-9]*$ && "$gain" =~ ^[1-9][0-9]*$ ]]
if [[ "$linux_mode" == linux-brutal ]]; then
    [[ "$qtcp_mode" == qtcp-dual-fixed ]]
    grep -qw brutal /proc/sys/net/ipv4/tcp_available_congestion_control
fi
printf '{"linux_mode":"%s","qtcp_mode":"%s","target_mbps":%s,"linux_target_mbps":%s,"qtcp_target_mbps":%s,"window_gain_tenths":%s,"measure_seconds":%s,"loss_pct":%s,"jitter_ms":%s,"reorder_pct":%s}\n' \
    "$linux_mode" "$qtcp_mode" "$rate" "$linux_rate" "$qtcp_rate" "$gain" "$measure" "$loss" "$jitter" "$reorder" > "$out/benchmark-config.json"
round=0
for seed in ${BENCH_SEEDS:-9271 9272 9273}; do
    modes="$linux_mode $qtcp_mode"
    if ((round % 2)); then modes="$qtcp_mode $linux_mode"; fi
    env LOSSES="$loss" SEED="$seed" MODES="$modes" KEEP_FAILED=1 RATE="$rate" LINUX_RATE="$linux_rate" QTCP_RATE="$qtcp_rate" GAIN="$gain" \
        LINK_MBIT=2000 QUEUE_PACKETS=100000 BENCH_REVERSE_QUEUE_PACKETS=100000 \
        BBR_TEST_STATIC_NEIGH=1 BBR_TEST_RTT_MS=300 BBR_TEST_FORWARD_JITTER_MS="$jitter" \
        BBR_TEST_MEASURE_SECS="$measure" BENCH_POST_SHAPER_LOSS=1 BENCH_REORDER_PCT="$reorder" \
        TX_SOCKET_MIB=128 TX_SOCKET_TIMEOUT=15 TX_BLOCKING_SEND=1 \
        RX_SOCKET_MIB=128 RX_WINDOW_MIB=128 RX_FIXED_INTERVAL=1 SMOL_LAB_TX_MIB=128 \
        BENCH_RESOURCE_ROOT="$group" \
        bash "$d/compare.sh" "$sender" "$out" > "$out/round-$seed.log"
    round=$((round + 1))
done
python3 "$d/local-benchmark-report.py" "$out" | tee "$out/summary.json"
