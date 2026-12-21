#!/usr/bin/env python3
"""Attribute queue-head release to tagged duplicate packets, isolated IPv4 lab only."""
import argparse
import bisect
from collections import Counter
import importlib.util
import json
from pathlib import Path
import re

_spec = importlib.util.spec_from_file_location("ack_gaps", Path(__file__).with_name("ack-gaps.py"))
pcap = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(pcap)

TAG = 0x5843


def receive_gaps(packets):
    """Capture must be complete. Only classify a copy covering the active cumulative ACK edge."""
    data = [(t, seq, seq + n, ident) for t, _, dst, seq, _, _, n, ident in packets
            if dst == pcap.PORT and n > 0]
    if not data:
        raise ValueError("missing captured data")
    edges = []
    high = -1
    for t, src, _, _, ack, flags, _, _ in packets:
        if src == pcap.PORT and flags & 16 and ack > high:
            edges.append((t, ack))
            high = ack
    if not edges:
        raise ValueError("missing advancing ACKs")
    first = min(seq for _, seq, _, _ in data)
    if max(hi for _,_,hi,_ in data)-first > (1 << 31):
        raise ValueError("wrapped TCP sequence number in this capture")
    tagged = [(i,t,lo,hi) for i,(t,lo,hi,ident) in enumerate(data) if ident == TAG]
    edge_times = [t for t, _ in edges]
    out = []
    already = set()
    for idx, at, lo, hi in tagged:
        e = bisect.bisect_right(edge_times, at) - 1
        if not 0 <= e < len(edges)-1:
            continue
        start, head = edges[e]
        ack_at, next_head = edges[e+1]
        if head in already or not lo <= head < hi or next_head < hi:
            continue
        # A delayed ACK alone does not mean data was missing. Reject a
        # prior arrival of the head at any point, or another copy of that
        # range between the tagged arrival and the advancing ACK.
        if any(a <= head < b for _,a,b,_ in data[:idx]):
            continue
        if any(a <= head < b for t,a,b,_ in data[idx+1:] if t < ack_at):
            continue
        late_data = sum(start <= t <= at and a >= hi for t,a,_,_ in data[:idx])
        if late_data == 0 or next_head <= hi:
            continue
        already.add(head)
        out.append(dict(head_offset_bytes=head-first,
                        receiver_cumulative_ack_gap_ms=round(1000*(ack_at-start),3),
                        copy_arrival_to_advancing_ack_ms=round(1000*(ack_at-at),3),
                        later_packets_seen_during_gap=late_data,
                        cumulative_bytes_released=next_head-head,
                        cumulative_bytes_released_beyond_copy=next_head-hi))
    return out


def analyze(prefix):
    path = lambda ext: Path(str(prefix)+ext)
    result = json.loads(path(".status").read_text())
    if any(result.values()):
        raise ValueError("transfer did not finish")
    for side in ("tx", "rx"):
        m = re.search(r"(\d+) packets? dropped by kernel",path(f".{side}.capture").read_text())
        if not m or int(m[1]):
            raise ValueError(f"incomplete {side} capture")
    tx = list(pcap.read_pcap(path(".tx.pcap"),with_ip_id=True))
    rx = list(pcap.read_pcap(path(".rx.pcap"),with_ip_id=True))
    s = json.loads(path(".tx").read_text())
    def count(packets):
        if not all(ident in (0,TAG) for _, _, dst, _, _, _, n, ident in packets if dst==pcap.PORT and n>0):
            raise ValueError("unexpected IP identification in the Rust fixture")
        return Counter((seq,n) for _, _, dst, seq, _, _, n, ident in packets
                       if dst==pcap.PORT and n>0 and ident==TAG)
    sent, received = count(tx),count(rx)
    if sum(sent.values())!=s["head_copies"][0] or received-sent:
        raise ValueError("wire marks do not match sender copy counters")
    if s["packet_socket_drops"] or s["mature"][6]:
        raise ValueError("unexpected local loss/resource fallback")
    rescues = receive_gaps(rx)
    if len(rescues)>sum(received.values()):
        raise AssertionError("more confirmed events than received tags")
    return dict(sender_copy_plan=s.get("second_head_copy"),
                detected_late_head=s.get("second_copy_late_head"),
                marked_sent=sum(sent.values()),marked_received=sum(received.values()),
                confirmed_rescues=rescues,
                unobserved_or_ambiguous_events_not_counted=True)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("prefix", help="fixture path without .tx/.rx/.status suffix")
    print(json.dumps(analyze(ap.parse_args().prefix),indent=2))
