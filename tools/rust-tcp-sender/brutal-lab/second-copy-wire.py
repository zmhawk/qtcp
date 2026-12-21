#!/usr/bin/env python3
"""Find short same-sequence send trains in a synthetic dual-veth capture."""
import collections
import importlib.util
import json
import re
import sys
from pathlib import Path

helper = Path(__file__).with_name("ack-gaps.py")
spec = importlib.util.spec_from_file_location("ack_gaps", helper)
pcap = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pcap)

prefix = sys.argv[1]


def file(suffix):
    return Path(prefix + suffix)


def payloads(side):
    by_seq = collections.defaultdict(list)
    for stamp, _, dst, seq, _, _, size in pcap.read_pcap(file(f".{side}.pcap")):
        if dst == pcap.PORT and size > 0:
            by_seq[seq, size].append(stamp)
    return by_seq


drops = {}
for side in ("tx", "rx"):
    match = re.search(r"(\d+) packets? dropped by kernel", file(f".{side}.capture").read_text())
    if not match or int(match[1]):
        raise ValueError(f"{side} capture incomplete")
    drops[side] = int(match[1])

sender = json.loads(file(".tx").read_text())
acks = [(t, ack) for t, src, _, _, ack, flags, _ in pcap.read_pcap(file(".tx.pcap"))
        if src == pcap.PORT and flags & 16]
first_head = {}
highest = -1
for t, ack in acks:
    if ack > highest:
        first_head[ack] = t
        highest = ack

tx, rx = payloads("tx"), payloads("rx")
base = min(t[0] for t in tx.values())
plan = sender["second_head_copy"]
spacing_limit = .035001  # 5 ms experiment, (5 extras + 2) * 5 ms expiry
groups = []
for key, stamps in tx.items():
    # Match the candidate train only at the third actual send of this range
    # (original + first retry + second retry), once it is cumulative head.
    if len(stamps) < 4 or key[0] not in first_head or first_head[key[0]] > stamps[2]:
        continue
    if not (stamps[1] - stamps[0] > spacing_limit and stamps[2] - stamps[1] > spacing_limit):
        continue
    train = [stamps[2]]
    for ts in stamps[3:]:
        if ts - train[0] > spacing_limit:
            break
        train.append(ts)
    if len(train) <= 1:
        continue
    arrivals = [t for t in rx.get(key, []) if train[0] + .149 <= t <= train[-1] + .375]
    groups.append({
        "head_sequence": key[0], "payload_bytes": key[1],
        "wire_send_ms_relative": [round((t-base)*1000, 3) for t in train],
        "wire_gaps_ms": [round((b-a)*1000, 3) for a,b in zip(train,train[1:])],
        "receiver_matching_arrival_count": len(arrivals),
    })
n = sum(len(g["wire_gaps_ms"]) for g in groups)
print(json.dumps({"capture_drops":drops,"sender_input_socket_drops":sender["packet_socket_drops"],
                  "sender_second_copy_plan":plan,"sender_extra_packets":sender["head_copies"][0],
                  "candidate_extra_packets":n,"count_agrees":n==sender["head_copies"][0],
                  "notes":["Wire grouping is heuristic; close duplicate arrivals are not assigned to individual attempts.",
                           "Capture run is diagnostic only; use untraced pairs for goodput comparison."],
                  "candidate_trains":groups},indent=2))
