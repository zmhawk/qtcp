#!/usr/bin/env bash
# Run as root on the isolated 100 Mbps, 300 ms RTT netem fixture.
set -euo pipefail
d=$(cd "$(dirname "$0")" && pwd)
sender=$(realpath "${1:?usage: pc-goodput-gate.sh SENDER OUTPUT_DIR}")
mkdir -p "${2:?output directory}"
out=$(cd "$2" && pwd)
loss=${TEST_LOSS:-10}
queue_packets=${GATE_QUEUE_PACKETS:-1800}
[[ "$queue_packets" =~ ^[1-9][0-9]*$ ]]
[[ "$loss" =~ ^[0-9]+$ ]] && ((loss >= 0 && loss <= 10))
run() {
  local seed=$1 arm=$2 mode=rust-brutal-sparse-enabled span=16 rx=16
  local tune=()
  case "$arm" in
    kernel) mode=linux-bbr ;;
    base) ;;
    cache) tune+=(SMOL_RACK_CACHE_PIPE=1) ;;
    cap) tune+=(SMOL_BRUTAL_WIRE_CAP_MBPS=100) ;;
    both) tune+=(SMOL_RACK_CACHE_PIPE=1 SMOL_BRUTAL_WIRE_CAP_MBPS=100) ;;
    indexed) tune+=(SMOL_RACK_CACHE_PIPE=1 SMOL_LAB_INDEXED_RACK=1) ;;
    paced) tune+=(SMOL_RACK_CACHE_PIPE=1 BRUTAL_PACE_QUANTUM_US=1600) ;;
    staged) tune+=(SMOL_RACK_CACHE_PIPE=1 BRUTAL_PACE_QUANTUM_US=1600 SMOL_BRUTAL_STAGED_HEAD_COPY_MS=5) ;;
    paced2500) tune+=(SMOL_RACK_CACHE_PIPE=1 BRUTAL_PACE_QUANTUM_US=2500) ;;
    debt3200) tune+=(SMOL_RACK_CACHE_PIPE=1 BRUTAL_PACE_QUANTUM_US=1600 SMOL_PACE_DEBT_CAP_US=3200) ;;
    debt3200-bitmap) tune+=(SMOL_RACK_CACHE_PIPE=1 BRUTAL_PACE_QUANTUM_US=1600 SMOL_PACE_DEBT_CAP_US=3200 SMOL_LAB_BITMAP_RACK=1) ;;
    debt3200-bitmap-cursor) tune+=(SMOL_RACK_CACHE_PIPE=1 BRUTAL_PACE_QUANTUM_US=1600 SMOL_PACE_DEBT_CAP_US=3200 SMOL_LAB_BITMAP_RACK=1 SMOL_LAB_SACK_CURSOR=1) ;;
    debt3200-bitmap-delta|delta-cap100|delta-staged|delta-wide24|delta-wide24-staged|delta-wide24-second-iid|delta-wide24-second-20|delta-wide24-second-40|delta-wide24-late-40|delta-wide24-late-one-40|delta-wide24-every-one-40|delta-wide24-every-five-40|delta-wide24-every-target10-40|delta-wide24-every-feedback-40)
      tune+=(SMOL_RACK_CACHE_PIPE=1 BRUTAL_PACE_QUANTUM_US=1600 SMOL_PACE_DEBT_CAP_US=3200 SMOL_LAB_BITMAP_RACK=1 SMOL_LAB_SACK_CURSOR=1 SMOL_LAB_SACK_DELTA=1)
      case "$arm" in
        delta-cap100) tune+=(SMOL_BRUTAL_WIRE_CAP_MBPS=100) ;;
        delta-staged) tune+=(SMOL_BRUTAL_STAGED_HEAD_COPY_MS=5) ;;
        delta-wide24) span=24; rx=24 ;;
        delta-wide24-staged) span=24; rx=24; tune+=(SMOL_BRUTAL_STAGED_HEAD_COPY_MS=5) ;;
        delta-wide24-second-iid|delta-wide24-second-20|delta-wide24-second-40|delta-wide24-late-40|delta-wide24-late-one-40|delta-wide24-every-one-40|delta-wide24-every-five-40|delta-wide24-every-target10-40|delta-wide24-every-feedback-40) span=24; rx=24
          local spacing=5
          if [[ "$arm" == delta-wide24-late*-40 ]]; then
            tune+=(SMOL_BRUTAL_SECOND_COPY_LATE_HEAD=1)
          fi
          if [[ "$arm" == delta-wide24-every*-40 ]]; then
            tune+=(SMOL_BRUTAL_EVERY_REPAIR_COPY=1)
          fi
          if [[ "$arm" == delta-wide24-every-target10-40 || "$arm" == delta-wide24-every-feedback-40 ]]; then
            tune+=(SMOL_BRUTAL_SECOND_COPY_TARGET_PPM=10)
          fi
          if [[ "$arm" == delta-wide24-*-one-40 ]]; then
            tune+=(SMOL_BRUTAL_SECOND_COPY_CAP=1)
          fi
          case "$arm" in *-20) spacing=20;; *-40) spacing=40;; esac
          local estimate="$((loss * 10000))"
          if [[ "$arm" == delta-wide24-every-feedback-40 ]]; then
            estimate=0
            tune+=(SMOL_BRUTAL_REPAIR_LOSS_FEEDBACK=1)
          fi
          tune+=(SMOL_BRUTAL_SECOND_COPY_LOSS_PPM="$estimate" SMOL_BRUTAL_SECOND_COPY_SPACING_MS="$spacing")
          if [[ -n "${SECOND_COPY_LIFETIME_MS:-}" ]]; then
            tune+=(SMOL_BRUTAL_SECOND_COPY_LIFETIME_MS="$SECOND_COPY_LIFETIME_MS")
          fi ;;
      esac ;;
    debt6400) tune+=(SMOL_RACK_CACHE_PIPE=1 BRUTAL_PACE_QUANTUM_US=1600 SMOL_PACE_DEBT_CAP_US=6400) ;;
    ingress16) tune+=(SMOL_RACK_CACHE_PIPE=1 BRUTAL_PACE_QUANTUM_US=1600 SMOL_LAB_FRESH_INGRESS_QUOTA=16) ;;
    debt3200-ingress16) tune+=(SMOL_RACK_CACHE_PIPE=1 BRUTAL_PACE_QUANTUM_US=1600 SMOL_PACE_DEBT_CAP_US=3200 SMOL_LAB_FRESH_INGRESS_QUOTA=16) ;;
    *) exit 2 ;;
  esac
  echo "RUN $seed $arm"
  env -u SMOL_RACK_CACHE_PIPE -u SMOL_BRUTAL_WIRE_CAP_MBPS -u SMOL_LAB_UNSENT_KIB -u SMOL_LAB_INDEXED_RACK -u BRUTAL_PACE_QUANTUM_US -u SMOL_BRUTAL_STAGED_HEAD_COPY_MS -u SMOL_PACE_DEBT_CAP_US -u SMOL_LAB_FRESH_INGRESS_QUOTA -u SMOL_LAB_BITMAP_RACK -u SMOL_LAB_SACK_CURSOR -u SMOL_LAB_SACK_DELTA -u SMOL_BRUTAL_SECOND_COPY_LOSS_PPM -u SMOL_BRUTAL_SECOND_COPY_SPACING_MS -u SMOL_BRUTAL_SECOND_COPY_LIFETIME_MS -u SMOL_BRUTAL_SECOND_COPY_LATE_HEAD -u SMOL_BRUTAL_SECOND_COPY_CAP -u SMOL_BRUTAL_EVERY_REPAIR_COPY -u SMOL_BRUTAL_SECOND_COPY_TARGET_PPM -u SMOL_BRUTAL_REPAIR_LOSS_FEEDBACK \
      "${tune[@]}" LINK_MBIT=100 QUEUE_PACKETS="$queue_packets" SEED="$seed" LOSSES="$loss" RATE=100 GAIN=15 \
      PC_TX_MIB=8 PC_TX_SPAN_MIB="$span" PC_RX_MIB="$rx" SMOL_PC_RACK_RECORDS=32768 SMOL_ACK_RCVBUF=1 SMOL_LAB_FRESH_CLOCK=1 \
      MODES="$mode" KEEP_FAILED=1 bash "$d/compare.sh" "$sender" "$out/$seed-$arm"
}
for seed in ${SEEDS:-9271 11203 2601}; do
  if [[ "$seed" == 11203 ]]; then arms=${REVERSE_ARMS:-"paced2500 staged paced indexed both cap cache base kernel"}
  else arms=${ARMS:-"kernel base cache cap both indexed paced staged paced2500"}; fi
  for arm in $arms; do run "$seed" "$arm"; done
done
