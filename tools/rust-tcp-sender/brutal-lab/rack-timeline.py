#!/usr/bin/env python3
"""Join exact lab loss decisions to two endpoint captures of synthetic TCP."""
import argparse
import bisect
import importlib.util
import json
import re
from pathlib import Path

spec = importlib.util.spec_from_file_location("ack_gaps", Path(__file__).with_name("ack-gaps.py"))
capture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(capture)
CAUSE = {1: "RACK", 2: "RTO", 3: "RTO escalation", 4: "head rescue"}


def ms(seconds):
    return round(seconds * 1000, 2)


def ack_edges(packets):
    high = -1
    for t, src, _, _, ack, flags, _ in packets:
        if src == capture.PORT and flags & 16 and ack > high:
            high = ack
            yield t, ack


def contents(packets):
    return [(t, seq, seq + size) for t, _, dst, seq, _, _, size in packets
            if dst == capture.PORT and size > 0]


def analyze(prefix, *, min_gap_ms=450.0, max_owd_ms=375.0):
    def file(suffix):
        return Path(str(prefix) + suffix)

    status = json.loads(file(".status").read_text())
    if any(status.values()):
        raise ValueError(f"incomplete transfer: {status}")
    drops = {}
    for side in ("tx", "rx"):
        match = re.search(r"(\d+) packets? dropped by kernel", file(f".{side}.capture").read_text())
        if not match or int(match[1]):
            raise ValueError(f"{side} capture is incomplete")
        drops[side] = int(match[1])
    tx_packets = list(capture.read_pcap(file(".tx.pcap")))
    rx_packets = list(capture.read_pcap(file(".rx.pcap")))
    tx, rx = contents(tx_packets), contents(rx_packets)
    if not tx or not rx:
        raise ValueError("missing data")
    base, first, _ = tx[0]
    if any(seq < first for _, seq, _ in tx):
        raise ValueError("wrapped TCP sequence number")
    summary = json.loads(file(".tx").read_text())
    trace = summary["loss_trace"]
    if trace["dropped"]:
        raise ValueError("incomplete internal journal")
    offsets = [wall - (lo + hi) / 2 for lo, wall, hi in trace["clock_anchors"]]
    if max(offsets) - min(offsets) > 1000:
        raise ValueError("monotonic/realtime anchors disagree by >1 ms")
    offset = sum(offsets) / len(offsets)
    walltime = lambda mono: (mono + offset) / 1e6
    marks = [(walltime(at), lo & 0xffffffff, hi & 0xffffffff, walltime(previous), CAUSE[cause])
             for at, lo, hi, previous, cause in trace["events"]]
    tx_times = [t for t, _, _ in tx]
    high_end = first
    new_counts = [0]
    for _, _, hi in tx:
        new_counts.append(new_counts[-1] + int(hi > high_end))
        high_end = max(high_end, hi)
    reverse_ack_times = [t for t, src, _, _, _, flags, _ in tx_packets
                         if src == capture.PORT and flags & 16]
    tx_edges = list(ack_edges(tx_packets))
    rx_edges = dict((edge, t) for t, edge in ack_edges(rx_packets))
    gaps = []
    for (start, edge), (end, next_edge) in zip(tx_edges, tx_edges[1:]):
        if start < base + 2 or ms(end - start) < min_gap_ms:
            continue
        attempts = [t for t, lo, hi in tx if lo <= edge < hi and t < end]
        arrivals = [t for t, lo, hi in rx if lo <= edge < hi and t < end]
        if not attempts or not arrivals:
            continue
        arrival = min(arrivals)
        later = sum(start <= t < arrival and lo > edge for t, lo, _ in rx)
        if not later:
            continue
        candidates = [i for i, send in enumerate(attempts) if .149 <= arrival - send <= max_owd_ms / 1000]
        repairs = []
        for i, (previous, sent) in enumerate(zip(attempts, attempts[1:]), 1):
            # The stack can stamp a TX-ring submission before it reaches the
            # veth. Join by the interval and require one unambiguous loss mark.
            prior_wire = attempts[i - 2] if i >= 2 else previous - .05
            eligible = [m for m in marks if m[1] <= edge < m[2]
                        and previous < m[0] <= sent + .001
                        and prior_wire - .001 <= m[3] <= previous + .001]
            row = {"repair": i, "previous_send_ms": ms(previous - base),
                   "wire_send_ms": ms(sent - base)}
            if len(eligible) == 1:
                at, _, _, sample_send, cause = eligible[0]
                mark_index = bisect.bisect_left(tx_times, at)
                send_index = bisect.bisect_left(tx_times, sent)
                pending_samples = [sample["tx_credit"] for sample in summary.get("trace", [])
                                   if at < walltime(sample["mono_us"]) < sent and "tx_credit" in sample]
                row.update(cause=cause, loss_mark_ms=ms(at - base),
                           reverse_ack_packets_between_mark_and_wire=(
                               bisect.bisect_left(reverse_ack_times, sent)
                               - bisect.bisect_left(reverse_ack_times, at)
                           ),
                           data_packets_between_mark_and_wire=send_index - mark_index,
                           new_data_packets_between_mark_and_wire=new_counts[send_index] - new_counts[mark_index],
                           sampled_sender_credits_while_pending=pending_samples,
                           preceding_send_to_mark_ms=ms(at - sample_send),
                           mark_to_wire_ms=ms(sent - at),
                           mark_before_current_head_ms=ms(start - at))
            repairs.append(row)
        rx_start, rx_end = rx_edges.get(edge), rx_edges.get(next_edge)
        gap = {"head_offset_bytes": edge - first,
               "sender_cumulative_head_start_ms": ms(start - base),
               "sender_ack_stall_ms": ms(end - start),
               "receiver_ack_stall_ms": ms(rx_end - rx_start) if rx_start and rx_end else None,
               "later_packets_received_before_gap_repaired": later,
               "first_head_send_ms": ms(attempts[0] - base),
               "first_head_arrival_ms": ms(arrival - base),
               "first_head_arrival_to_sender_ack_ms": ms(end - arrival),
               "bytes_released_by_sender_ack": next_edge - edge,
               "possible_arrived_attempts_0_is_original": candidates,
               "repairs": repairs}
        if len(candidates) == 1:
            landed = candidates[0]
            gap.update(landed_attempt=landed, inferred_one_way_ms=ms(arrival - attempts[landed]))
        gaps.append(gap)
    return {"receiver": json.loads(file(".rx").read_text()), "capture_kernel_drops": drops,
            "sender_input_socket_drops": summary["packet_socket_drops"],
            "max_clock_anchor_difference_ms": round((max(offsets) - min(offsets)) / 1000, 4),
            "events": len(marks),
            "tx_payload_size_buckets": {
                "under_700": sum(hi - lo < 700 for _, lo, hi in tx),
                "700_to_1399": sum(700 <= hi - lo < 1400 for _, lo, hi in tx),
                "1400_or_more": sum(hi - lo >= 1400 for _, lo, hi in tx),
            },
            "completed_ack_gaps": sorted(gaps, key=lambda x: -x["sender_ack_stall_ms"])}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("prefix", help="path without .tx/.rx/.status suffix")
    parser.add_argument("--min-gap-ms", type=float, default=450)
    args = parser.parse_args()
    print(json.dumps(analyze(args.prefix, min_gap_ms=args.min_gap_ms), indent=2))
