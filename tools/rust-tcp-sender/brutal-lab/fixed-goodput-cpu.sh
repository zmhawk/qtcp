#!/usr/bin/env bash
# Compare CPU at similar delivered throughput on isolated namespace links.
set -euo pipefail
d=$(cd "$(dirname "$0")" && pwd)
sender=$(realpath "${1:?usage: fixed-goodput-cpu.sh SENDER NEW_OUTPUT_DIRECTORY}")
out="${2:?provide a new output directory}"
mkdir -- "$out"
out=$(cd "$out" && pwd)
seed=${SEED:-9271}
for loss in 0 2; do
    rate=${CLEAN_RATE:-210}
    ((loss == 0)) || rate=${LOSSY_RATE:-220}
    # Rate is an input setting, not a measurement. Report delivered goodput
    # and do not compare the CPU totals if the two rates diverge materially.
    [[ "$rate" =~ ^[0-9]{1,3}$ ]] && ((rate >= 100 && rate <= 300))
    env LOSSES="$loss" SEED="$seed" MODES=rust-brutal-sparse-enabled \
        RATE="$rate" LINK_MBIT=340 QUEUE_PACKETS=16000 \
        BBR_TEST_STATIC_NEIGH=1 BBR_TEST_RTT_MS=300 BBR_TEST_MEASURE_SECS=8 \
        PC_TX_MIB=16 PC_TX_SPAN_MIB=24 PC_RX_MIB=24 SMOL_LAB_FRESH_CLOCK=1 SMOL_ACK_RCVBUF=1 \
        SMOL_PC_RACK_RECORDS=32768 SMOL_RACK_CACHE_PIPE=1 SMOL_LAB_BITMAP_RACK=1 \
        SMOL_LAB_SACK_CURSOR=1 SMOL_LAB_SACK_DELTA=1 BRUTAL_PACE_QUANTUM_US=1600 \
        SMOL_PACE_DEBT_CAP_US=3200 SMOL_BRUTAL_WIRE_CAP_MBPS=330 \
        SMOL_BRUTAL_SECOND_COPY_LOSS_PPM=0 SMOL_BRUTAL_SECOND_COPY_TARGET_PPM=10 \
        SMOL_BRUTAL_SECOND_COPY_SPACING_MS=40 SMOL_BRUTAL_EVERY_REPAIR_COPY=1 \
        SMOL_BRUTAL_REPAIR_LOSS_FEEDBACK=1 SMOL_LAB_ACK_PROFILE=1 \
        bash "$d/compare.sh" "$sender" "$out" >"$out/loss-$loss.log"
done
python3 - "$d" "$out" "$seed" <<'PY' | tee "$out/cpu-summary.json"
import json
from pathlib import Path
import runpy
import sys

source, out = map(Path, sys.argv[1:3])
read_pair = runpy.run_path(str(source / "cpu-goodput-gate.py"))["read_pair"]
rows = []
for loss in (0, 2):
    prefix = out / f"rust-brutal-sparse-enabled-{loss}-{sys.argv[3]}"
    row = read_pair(prefix)
    data = json.loads(Path(f"{prefix}.tx").read_text())
    window = [x for x in data["trace"] if 2 <= x["T"] < 8]
    first, last = window[0], window[-1]
    p, q = first["ack_profile"], last["ack_profile"]
    wall = last["T"] - first["T"]
    # One in 64 ACKs is sampled. Only ACK-triggered RACK work is included.
    row.update(
        loss_pct=loss, ack_rack_cpu_sampled_cores=64 * (q[2][2] - p[2][2]) / 1e9 / wall,
        ack_samples=q[1] - p[1],
        gso_frames=data["batch"]["gso_frames"],
    )
    rows.append(row)
rate_delta = abs(rows[0]["app_mbps"] - rows[1]["app_mbps"])
matched = rate_delta <= 0.05 * max(rows[0]["app_mbps"], rows[1]["app_mbps"])
valid = all(r["app_mbps"] >= 200 and not (r["sender_drops"] or r["receiver_drops"]
            or r["receiver_rejected"]) for r in rows)
print(json.dumps({"comparable_at_200_mbps": matched and valid, "runs": rows}, indent=2))
PY
