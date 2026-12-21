#!/usr/bin/env python3
"""Verify actual bilateral SACK negotiation before summarizing paired runs."""
import argparse
import json
from pathlib import Path
from statistics import median

SACK_ONLY_MODES = {
    "negotiated": "bbr-controlled-next-clock-negotiated",
    "fallback": "bbr-controlled-next-clock-fallback",
    "kernel": "linux-bbr",
}

COMBINED_MODES = {
    "negotiated": "bbr-controlled-next-clock-combined",
    "fallback": "bbr-controlled-next-clock-fallback-copies",
    "kernel": "linux-bbr",
}


def report(run, mode, seed, modes, copies_expected, tx_mib):
    base = run / f"{modes[mode]}-2-{seed}"

    def read(suffix):
        return json.loads(base.with_suffix(suffix).read_text())

    assert read(".status") == {"receiver_exit": 0, "sender_exit": 0}, base.name
    rx, tx = read(".rx"), read(".tx")
    assert rx["complete_sample"] and rx["checked_bytes"] > 0, base.name
    assert rx["receiver_buffer_mib"] == 10 and len(rx["bins_mbps"]) == 8, base.name
    expected = mode == "negotiated"
    assert rx["offered_irrevocable"] is expected, f"{base.name}: unexpected peer offer"
    row = {
        "rx_2to8_mbps": rx["steady_mbps"],
        "rx_5to8_mbps": round(sum(rx["bins_mbps"][5:8]) / 3, 3),
        "gaps_ge_500ms": rx["delivery_gaps"]["ge_500ms"],
        "bytes_verified": rx["checked_bytes"],
    }
    if mode == "kernel":
        assert tx["sent"] >= rx["checked_bytes"], base.name
        return row
    assert tx["bbr_profile"] == "Next", base.name
    assert tx["tx_mib"] == tx_mib, f'{base.name}: expected {tx_mib} MiB, measured {tx["tx_mib"]} MiB'
    trace = [r for r in tx["trace"] if 4 <= r["T"] < 8]
    assert len(trace) >= 36, f"{base.name}: trace incomplete"
    row["sender_pss_mib"] = median(r["PSS"] for r in trace if r["PSS"] > 0) / 1024
    row["max_sent_seq_span_bytes"] = max(r["tx_credit"][0] for r in trace)
    row["no_unsent_with_credit_sample_pct"] = 100 * sum(
        unsent == 0 and cw >= 1460 and rw >= 1460
        for _, unsent, cw, rw in (r["tx_credit"] for r in trace)
    ) / len(trace)
    sparse = tx["sparse_tx"]
    if expected:
        assert sparse and sparse[0] is True, f"{base.name}: no negotiated reclamation"
        assert 0 < sparse[1] <= tx_mib << 20 and sparse[2] > 0, f"{base.name}: no early release"
        row.update(resident_peak_bytes=sparse[1], sack_reclaimed_bytes=sparse[2])
        samples = [r["sparse_gate"][0] for r in trace]
        row.update(
            resident_full_sample_pct=100 * sum(mem < 1460 for mem, _ in samples) / len(samples),
            span_full_sample_pct=100 * sum(span < 1460 for _, span in samples) / len(samples),
        )
    else:
        assert sparse is None, f"{base.name}: did not fall back to normal buffering"
    assert (tx["adaptive_copy_budgets"] is not None) is copies_expected, (
        f"{base.name}: unexpected repair-copy strategy"
    )
    row["tx_mib"] = tx_mib
    row["copies_enabled"] = copies_expected
    row["copy_packets_sent"] = tx["head_copies"][0]
    row["copy_wire_bytes"] = tx["head_copies"][1]
    row["local_packet_drops"] = tx["packet_socket_drops"]
    return row


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sack-only", action="store_true")
    ap.add_argument("--tx-mib", type=int, choices=(4, 8), default=8)
    ap.add_argument("evidence", type=Path)
    ap.add_argument("seeds", nargs="+", type=int)
    args = ap.parse_args()
    assert len(args.seeds) == len(set(args.seeds)), "duplicate seeds"
    modes = SACK_ONLY_MODES if args.sack_only else COMBINED_MODES
    runs, excluded, primary_pairs = {}, {}, {}
    for seed in args.seeds:
        rows = {mode: report(args.evidence / str(seed), mode, seed, modes, not args.sack_only, args.tx_mib) for mode in modes}
        base = rows["kernel"]["rx_2to8_mbps"]
        assert base > 0
        for mode in ("negotiated", "fallback"):
            rows[mode]["pct_of_paired_kernel"] = 100 * rows[mode]["rx_2to8_mbps"] / base
        # A local drop in the fallback does not invalidate the separate
        # primary-vs-kernel comparison. Keep the triple excluded nonetheless.
        if rows["negotiated"]["local_packet_drops"] == 0:
            primary_pairs[seed] = {mode: rows[mode] for mode in ("negotiated", "kernel")}
        if any(row.get("local_packet_drops", 0) for row in rows.values()):
            excluded[seed] = rows
        else:
            runs[seed] = rows
    summary = {
        mode: {key: median(row[mode][key] for row in runs.values())
               for key in ("rx_2to8_mbps", "rx_5to8_mbps", "gaps_ge_500ms")}
        for mode in modes
    } if runs else None
    if summary:
        for mode in ("negotiated", "fallback"):
            summary[mode]["pct_of_paired_kernel"] = median(
                row[mode]["pct_of_paired_kernel"] for row in runs.values()
            )
    primary_summary = {
        "count": len(primary_pairs),
        "negotiated_mbps": median(row["negotiated"]["rx_2to8_mbps"] for row in primary_pairs.values()),
        "kernel_mbps": median(row["kernel"]["rx_2to8_mbps"] for row in primary_pairs.values()),
        "pct_of_paired_kernel": median(
            row["negotiated"]["pct_of_paired_kernel"] for row in primary_pairs.values()
        ),
    } if primary_pairs else None
    print(json.dumps({"clean_pairs": runs, "excluded_local_drops": excluded,
                      "median": summary, "clean_primary_kernel_pairs": primary_pairs,
                      "primary_kernel_summary": primary_summary}, indent=2))
    if not primary_pairs:
        raise SystemExit("No clean primary-vs-kernel pairs")


if __name__ == "__main__":
    main()
