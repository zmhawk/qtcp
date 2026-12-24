#!/usr/bin/env python3
"""Correlate one client reactor's no-GSO events with receiver.bin (short runs only)."""

import collections
import json
import pathlib
import sys

from trace_analysis import ACK, data, read


def analyze(directory):
    arrivals = collections.defaultdict(collections.deque)
    replies = collections.defaultdict(collections.deque)
    for r in read(directory / "receiver.bin"):
        if data(r):
            arrivals[r[1], r[3]].append(r[0])
        elif r[7] == 41000 and r[10] & ACK:
            replies[r[2], r[12], r[13]].append(r[0])
    stats = collections.Counter()
    delays = collections.defaultdict(list)
    pending = collections.deque()
    ack = None
    last = None
    raw = (directory / "events").read_bytes()
    for line in raw.split(b"\n")[:-1]:
        t, kind, seq, a, b = line.decode().split()
        t, seq, a, b = map(int, (t, seq, a, b))
        stats[kind] += 1
        if kind == "R":
            times = arrivals[seq, a]
            if len(times) == 1:
                delays["wire_to_process"].append(t - times[0])
            else:
                stats["ambiguous_or_missing"] += 1
            if times:
                times.popleft()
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
            times = replies[seq, a, b]
            while times and times[0] < t:
                times.popleft()
            if times:
                delays["ack_to_wire"].append(times.popleft() - t)
        elif kind == "T":
            pending.append(ack)
            ack = None
        elif kind == "S":
            for _ in range(a):
                built = pending.popleft()
                if built is not None:
                    delays["ack_to_syscall_return"].append(t - built)
    result = {"counts": dict(stats)}
    for key, samples in delays.items():
        samples.sort()
        result[key + "_us_p50_p99_max"] = [
            samples[int(q * (len(samples) - 1))] / 1000 for q in (0.5, 0.99, 1)
        ]
    return result


if __name__ == "__main__":
    for arg in sys.argv[1:]:
        print(arg, json.dumps(analyze(pathlib.Path(arg))))
