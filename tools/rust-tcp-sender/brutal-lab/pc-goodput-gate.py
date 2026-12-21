#!/usr/bin/env python3
"""Summarize the controlled 75/80 Mbps experiment and its paired tail gate."""
import argparse
import json
import statistics
from pathlib import Path


def evaluate(root, reference_arm="base", loss=10):
    rows = []
    for path in sorted(root.glob("*/*.status")):
        seed, arm = path.parent.name.split("-", 1)
        result = json.loads(path.read_text())
        row = {"seed": int(seed), "arm": arm, "exit": result}
        if any(result.values()):
            rows.append(row)
            continue
        rx = json.loads(path.with_suffix(".rx").read_text())
        tx = json.loads(path.with_suffix(".tx").read_text())
        qdisc = json.loads(path.with_suffix(".tc").read_text())[0]
        row.update(steady_mbps=rx["steady_mbps"], receiver_gaps=rx["delivery_gaps"],
                   checked_bytes=rx["checked_bytes"], qdisc_packets=qdisc["packets"],
                   qdisc_drops=qdisc["drops"])
        if arm != "kernel":
            assert rx["complete_sample"] and rx["offered_irrevocable"]
            d = tx["last"]["T"] - tx["idle"]["T"]
            samples = [x for x in tx["trace"] if 2 <= x["T"] < 8]
            wait = ([round((b - a) / 1e6, 4) for a, b in
                     zip(samples[0]["wait_us"], samples[-1]["wait_us"])]
                    if len(samples) >= 2 else None)
            if len(samples) >= 2 and "pacing_clock" in samples[0]:
                first, last = samples[0], samples[-1]
                dt = last["T"] - first["T"]
                clock = [b - a for a, b in zip(first["pacing_clock"], last["pacing_clock"])]
                row.update(sender_steady_seconds=round(dt, 4),
                           sender_steady_wire_mbps=round(8e-6 * (last["pacing"][1] - first["pacing"][1]) / dt, 3),
                           sender_steady_pacing_clock_us=clock,
                           sender_steady_median_tx_credit_bytes=list(map(statistics.median,
                                                                        zip(*(x["tx_credit"] for x in samples)))),
                           sender_steady_gate_samples={
                               "samples":len(samples),
                               "no_unsent":sum(x["tx_credit"][1] == 0 for x in samples),
                               "no_cwnd_with_unsent":sum(x["tx_credit"][1] > 0 and x["tx_credit"][2] == 0 for x in samples),
                               "no_rwnd_with_unsent":sum(x["tx_credit"][1] > 0 and x["tx_credit"][3] == 0 for x in samples),
                               "repair_pending":sum(bool(x.get("sparse_gate") and x["sparse_gate"][1]) for x in samples),
                           })
            if len(samples) >= 2 and "ack_profile" in samples[0]:
                x, y = samples[0]["ack_profile"], samples[-1]["ack_profile"]
                ack_count, n = y[0] - x[0], y[1] - x[1]
                if n:
                    ns = [q - p for p, q in zip(x[2], y[2])]
                    row["sampled_ack_cpu"] = {
                        "seen": ack_count, "samples": n,
                        "cpu_us_per_ack": [round(t / n / 1000, 2) for t in ns],
                        "estimated_cpu_seconds": [round(t * ack_count / n / 1e9, 4) for t in ns],
                        "sender_cpu_seconds": round(samples[-1]["CPU"] - samples[0]["CPU"], 4),
                    }
            row.update(sender_wire_mbps=round(8e-6 * tx["pacing"][1] / d, 3),
                       sender_wire_total_bytes=tx["pacing"][1],
                       sender_steady_ppoll_seconds=wait,
                       sender_pss_kib_end=tx["last"]["PSS"],
                       sender_cpu_pct=round(100 * (tx["last"]["CPU"] - tx["idle"]["CPU"]) / d, 2),
                       host_busy_pct=round(100 * (tx["last"]["Busy"] - tx["idle"]["Busy"]) /
                                           (tx["last"]["Total"] - tx["idle"]["Total"]), 2),
                       sender_packet_socket_drops=tx["packet_socket_drops"],
                       rack_fallbacks=tx["mature"][6],
                       extra_head_copies=tx["head_copies"],
                       staged_copy_counts=tx.get("staged_head_copies", [0, 0]),
                       second_head_copy_plan=tx.get("second_head_copy"),
                       late_head_copy_counts=tx.get("second_copy_late_head"),
                       every_repair_copy=tx.get("every_repair_copy"),
                       copy_probability_ppm=tx.get("second_copy_probability_ppm"))
        rows.append(row)
    good = {(r["seed"], r["arm"]): r for r in rows if "steady_mbps" in r}
    for r in good.values():
        kernel = good.get((r["seed"], "kernel"))
        if kernel and kernel["steady_mbps"] > 0:
            r["pct_of_contextual_kernel"] = round(100 * r["steady_mbps"] / kernel["steady_mbps"], 1)
    gates = {}
    seeds = sorted({r["seed"] for r in rows})
    for arm in sorted({r["arm"] for r in rows} - {"kernel"}):
        candidate = [good.get((s, arm)) for s in seeds]
        reference = [good.get((s, reference_arm)) for s in seeds]
        if not all(candidate) or not all(reference):
            continue
        speed = statistics.median(r["steady_mbps"] for r in candidate)
        gaps = sum(r["receiver_gaps"]["ge_500ms"] for r in candidate)
        reference_gaps = sum(r["receiver_gaps"]["ge_500ms"] for r in reference)
        valid = all(r["rack_fallbacks"] == 0 and r["sender_packet_socket_drops"] == 0
                    for r in candidate + reference)
        gates[arm] = {"rounds": len(candidate), "median_mbps": round(speed, 3),
                      "no_local_ack_drops_or_rack_fallback": valid,
                      "completed_gaps_ge_500ms": gaps, "base_gaps_ge_500ms": reference_gaps, "tail_reference_arm":reference_arm,
                      "pass_75": valid and len(candidate) >= 3 and speed >= 75 and gaps <= reference_gaps,
                      "pass_80": valid and len(candidate) >= 3 and speed >= 80 and gaps <= reference_gaps}
    staged_vs_paced = [{"seed": seed,
                        "paced_mbps": good[seed, "paced"]["steady_mbps"],
                        "staged_mbps": good[seed, "staged"]["steady_mbps"],
                        "paced_500ms_gaps": good[seed, "paced"]["receiver_gaps"]["ge_500ms"],
                        "staged_500ms_gaps": good[seed, "staged"]["receiver_gaps"]["ge_500ms"]}
                       for seed in seeds if (seed, "paced") in good and (seed, "staged") in good]
    return {"staged_vs_paced": staged_vs_paced, "fixture": {"link_mbps": 100, "rtt_ms": 300, "forward_loss_pct": loss,
                        "queue_packets": 1800, "sender_payload_mib": 8,
                        "sender_span_and_receiver_window_mib": 16,
                        "kernel_baseline_is_contextual": True},
            "notes": ["Receiver steady window is 2 to 8 seconds from first delivery.",
                      "Only completed inter-delivery intervals wholly inside that window count.",
                      "Shared netem seeds do not force identical TCP sequence losses.",
                      "Sender wire includes IP/TCP headers, repairs and copies and is whole-run; receiver steady goodput is not.",
                      "Sampled ACK CPU columns: RACK ACK total (inclusive), SACK receipt scan, and RACK loss mark scan.",
                      "Pacing clock ledger [scheduled send microseconds, discarded send-clock microseconds, discard events]. Discarded time includes gaps from any cause, not just scheduler wake latency.",
                      "Sender wait bins are snapshots at ppoll entry: empty unsent data, both cwnd/rwnd, cwnd or repair priority, rwnd, pacing, other.",
                      "Linux-to-Linux uses its standard receiver and is not used as the 500 ms A/B reference."],
            "gates": gates, "runs": rows}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output_directory", type=Path)
    parser.add_argument("--reference", default="base", help="matched reference for the tail gate")
    parser.add_argument("--loss", default=10, type=int, help="forward loss metadata for this single-rate matrix")
    args = parser.parse_args()
    print(json.dumps(evaluate(args.output_directory, args.reference, args.loss), indent=2))
