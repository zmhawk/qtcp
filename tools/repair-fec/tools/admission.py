#!/usr/bin/env python3
"""Correlate one client reactor's no-GSO events with receiver.bin (short runs only)."""

import collections
import json
import pathlib
import sys

from trace_analysis import ACK, data, read


def analyze(directory):
    arrivals = {}
    replies = {}
    for r in read(directory / "receiver.bin"):
        if data(r):
            key = (r[1], r[3])
            arrivals[key] = None if key in arrivals else r[0]
        elif r[7] == 41000 and r[10] & ACK:
            key = (r[2], r[12], r[13])
            replies[key] = None if key in replies else r[0]
    # Repeated sequence ranges and repeated ACK tuples cannot be assigned
    # to an individual occurrence when a capture block is missing.
    stats = collections.Counter()
    delays = collections.defaultdict(list)
    pending = collections.deque()
    ack = None
    last = None
    raw = (directory / "events").read_bytes()
    lines = raw.split(b"\n")[:-1]
    occurrences = collections.Counter()
    for line in lines:
        _, kind, seq, a, b = line.decode().split()
        if kind in ("R", "A"):
            occurrences[kind, int(seq), int(a), int(b) if kind == "A" else 0] += 1
    for line in lines:
        t, kind, seq, a, b = line.decode().split()
        t, seq, a, b = map(int, (t, seq, a, b))
        stats[kind] += 1
        if kind == "R":
            at = arrivals.get((seq, a))
            if at is not None and at <= t and occurrences[kind, seq, a, 0] == 1:
                delays["wire_to_process"].append(t - at)
            else:
                stats["ambiguous_or_missing"] += 1
            last = t
        elif kind == "I":
            stats["peak"] = max(stats["peak"], b)
            if last is not None:
                delays["process_to_admit"].append(t - last)
        elif kind == "D":
            stats["rejected_bytes"] += a
        elif kind == "O":
            stats["old" if (seq - b) % 2**32 >= 2**31 else "ahead"] += a
        elif kind == "A":
            ack = t
            at = replies.get((seq, a, b))
            if at is not None and at >= t and occurrences[kind, seq, a, b] == 1:
                delays["ack_to_wire"].append(at - t)
        elif kind == "T":
            pending.append(ack)
            ack = None
        elif kind == "S":
            for _ in range(a):
                built = pending.popleft()
                if built is not None:
                    delays["ack_to_syscall_return"].append(t - built)
    result = {"counts": stats}
    for key, samples in delays.items():
        samples.sort()
        stats[key + "_samples"] = len(samples)
        result[key + "_us_p50_p99_max"] = [
            samples[int(q * (len(samples) - 1))] / 1000 for q in (0.5, 0.99, 1)
        ]
    return result


if __name__ == "__main__":
    for arg in sys.argv[1:]:
        print(arg, json.dumps(analyze(pathlib.Path(arg))))
