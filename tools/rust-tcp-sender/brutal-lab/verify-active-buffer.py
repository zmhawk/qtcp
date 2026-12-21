#!/usr/bin/env python3
"""Check a 4/8 MiB active-sender A/B against paired Linux BBR."""
import argparse
import json
from pathlib import Path
from statistics import median

MODES = {
    "kernel": "linux-bbr",
    "4mib": "bbr-controlled-next-clock-bounded",
    "8mib": "bbr-controlled-next-clock-bounded-8mib",
}


def report(run, label, seed):
    base = run / f"{MODES[label]}-2-{seed}"

    def read(suffix):
        return json.loads(base.with_suffix(suffix).read_text())

    assert read(".status") == {"receiver_exit": 0, "sender_exit": 0}
    rx, tx = read(".rx"), read(".tx")
    assert rx["complete_sample"] and rx["checked_bytes"] > 0
    assert rx["receiver_buffer_mib"] == 10 and len(rx["bins_mbps"]) == 8
    assert not rx["offered_irrevocable"]
    row = {
        "rx_2to8_mbps": rx["steady_mbps"],
        "rx_5to8_mbps": round(sum(rx["bins_mbps"][5:8]) / 3, 3),
        "gaps_ge_500ms": rx["delivery_gaps"]["ge_500ms"],
        "bytes_verified": rx["checked_bytes"],
    }
    if label == "kernel":
        assert tx["sent"] >= rx["checked_bytes"]
        return row
    mib = int(label[0])
    cap = mib << 20
    assert tx["bbr_profile"] == "Next" and tx["tx_mib"] == mib
    assert not tx["packet_socket_drops"], f"{base.name}: local packet socket drops"
    assert not tx["delivery_fifo_active"]
    # This is relative to the sender, not the receiver's goodput clock.
    trace = [r for r in tx["trace"] if 4 <= r["T"] < 8]
    assert len(trace) >= 36
    j = len(trace)
    first, last = trace[0], trace[-1]
    dt = last["mono_us"] - first["mono_us"]
    assert dt > 3_500_000
    waits = [end - begin for begin, end in zip(first["wait_us"], last["wait_us"])]
    row.update(
        sender_4to8_cap_pct=100 * sum(r["tx_credit"][0] >= cap - 1460 for r in trace) / j,
        sender_4to8_cap_with_credit_pct=100 * sum(
            f >= cap - 1460 and cw >= 1460 and rw >= 1460
            for f, _, cw, rw in (r["tx_credit"] for r in trace)
        ) / j,
        sender_4to8_no_unsent_wait_pct=100 * waits[0] / dt,
        sender_4to8_cwnd_only_wait_pct=100 * waits[2] / dt,
        sender_4to8_rwnd_only_wait_pct=100 * waits[3] / dt,
        sender_4to8_model_mbps=median(r["bbr"][1] for r in trace) / 1e6,
        sender_4to8_pss_mib=median(r["PSS"] for r in trace if r["PSS"] > 0) / 1024,
    )
    return row


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("evidence", type=Path)
    ap.add_argument("seeds", nargs="+", type=int)
    args = ap.parse_args()
    assert len(args.seeds) == len(set(args.seeds))
    runs = {
        seed: {label: report(args.evidence / str(seed), label, seed) for label in MODES}
        for seed in args.seeds
    }
    for rows in runs.values():
        for label in ("4mib", "8mib"):
            rows[label]["pct_of_kernel"] = (
                100 * rows[label]["rx_2to8_mbps"] / rows["kernel"]["rx_2to8_mbps"]
            )
    medians = {
        label: {k: median(run[label][k] for run in runs.values())
                for k in runs[args.seeds[0]][label]}
        for label in MODES
    }
    print(json.dumps({"paired_runs": runs, "medians": medians}, indent=2))


if __name__ == "__main__":
    main()
