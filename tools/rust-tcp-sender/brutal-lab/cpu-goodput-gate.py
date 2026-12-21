#!/usr/bin/env python3
"""Check application goodput and sender CPU for paired .tx/.rx files."""
import argparse
import json
import math
from pathlib import Path


def read_pair(prefix: Path) -> dict:
    tx = json.loads(Path(f"{prefix}.tx").read_text())
    rx = json.loads(Path(f"{prefix}.rx").read_text())
    samples = [s for s in tx["trace"] if 2 <= s["T"] < 8]
    if len(samples) < 45 or samples[-1]["T"] - samples[0]["T"] < 5.5:
        raise ValueError(f"{prefix}: incomplete sender sample")
    if (not rx["complete_sample"] or len(rx["bins_mbps"]) != 8
            or not rx["checked_bytes"] or not rx["verified_total_bytes"]):
        raise ValueError(f"{prefix}: incomplete receiver sample")
    if not (tx["brutal"] and tx["sparse_tx"][0] and rx["offered_irrevocable"]):
        raise ValueError(f"{prefix}: expected Brutal with negotiated irreversible SACK")
    if tx.get("adaptive_copy_budgets") is None or tx.get("active_ecn") is not None:
        raise ValueError(f"{prefix}: expected configured repair copies and no experimental ECN")
    lo, hi = samples[0], samples[-1]
    cpu_cores = (hi["CPU"] - lo["CPU"]) / (hi["T"] - lo["T"])
    app_mbps = sum(rx["bins_mbps"][2:8]) / 6
    if not (math.isfinite(cpu_cores) and cpu_cores > 0
            and math.isfinite(app_mbps) and app_mbps >= 0):
        raise ValueError(f"{prefix}: invalid CPU or goodput")
    return {
        "run": prefix.name, "app_mbps": app_mbps, "sender_cores": cpu_cores,
        "gbps_per_sender_core": app_mbps / (1_000 * cpu_cores),
        "sender_drops": tx["packet_socket_drops"], "receiver_drops": rx["packet_socket_drops"],
        "receiver_rejected": rx["io"]["rx_rejected"],
        "sender_assembler_max_segment_count": tx.get("assembler_max_segment_count"),
        "receiver_assembler_max_segment_count": rx.get("assembler_max_segment_count"),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("prefix", nargs="+", type=Path, help="path without .tx/.rx")
    parser.add_argument("--app-mbps", type=float, default=200)
    parser.add_argument("--cpu-cores", type=float, default=0.1)
    parser.add_argument("--min-runs", type=int, default=3)
    args = parser.parse_args()
    if (args.min_runs < 1 or not math.isfinite(args.app_mbps)
            or not math.isfinite(args.cpu_cores) or args.app_mbps <= 0 or args.cpu_cores <= 0):
        parser.error("thresholds and minimum sample count must be positive")
    if len({p.resolve() for p in args.prefix}) != len(args.prefix):
        parser.error("each run must be a distinct recording")
    rows = [read_pair(p) for p in args.prefix]
    for row in rows:
        row["pass"] = (row["app_mbps"] >= args.app_mbps and row["sender_cores"] < args.cpu_cores
                       and not (row["sender_drops"] or row["receiver_drops"] or row["receiver_rejected"]))
    passed = len(rows) >= args.min_runs and all(r["pass"] for r in rows)
    print(json.dumps({"pass": passed, "runs": rows}, ensure_ascii=False, indent=2))
    raise SystemExit(0 if passed else 1)


if __name__ == "__main__":
    main()
