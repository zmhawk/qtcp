#!/usr/bin/env python3
"""Join metadata-only staging capture/terminal events to first RACK repair.
Single-flow, <2GiB, same-clock trace. An S capture immediately precedes its
corresponding J; accept only a close preceding capture covering the byte.
H is handoff, not parity emission. The separate row timeline covers emission
and receiver solvability. Missing/truncated events remain unknown.
"""
import argparse
import bisect
import collections
import json
import pathlib


def analyze(events, details):
    captures = collections.defaultdict(list)
    terminal = {}
    all_bytes = collections.Counter()
    live = {}
    live_bytes = peak_bytes = 0
    for line in events:
        fields = line.split()
        if len(fields) != 6 or fields[1] != "S":
            continue
        try:
            t, kind, batch, off, n = (int(fields[0]), fields[2], *map(int, fields[3:]))
        except ValueError:
            continue
        all_bytes[kind] += n
        key = (batch, off, n)
        if kind == "C":
            captures[off].append((t, key))
            if key not in live:
                live[key] = n
                live_bytes += n
                peak_bytes = max(peak_bytes, live_bytes)
        elif kind in "HQEA":
            terminal[key] = (t, kind)
            live_bytes -= live.pop(key, 0)
    offsets = sorted(captures)
    counts = collections.Counter()
    out = []
    for d in details:
        off, n = d["seq"], d["bytes"]
        first, second = d["first_ns"], d["second_ns"]
        candidates = []
        # Max possible encoded source is u16 length. Capture is metadata
        # immediately before J, not necessarily identical J range.
        if first is not None:
            for start in offsets[bisect.bisect_left(offsets, max(0, off-65535)):bisect.bisect_right(offsets, off)]:
                candidates.extend((t, key) for t, key in captures[start]
                                  if start + key[2] >= off+n and 0 <= first-t <= 10_000_000)
        label = "no_close_capture"
        capture = end = None
        if candidates:
            capture, key = max(candidates)
            event = terminal.get(key)
            if event is None:
                label = "no_terminal"
            else:
                end, k = event
                label = {"H":"handed", "Q":"queue_drop", "E":"expired", "A":"ack_pruned"}[k]
                if end >= second:
                    label += "_after_second"
        counts[label] += n
        out.append(dict(seq=off, bytes=n, stage=label, capture_to_first_us=None if capture is None else (first-capture)/1000,
                        capture_to_terminal_ms=None if end is None else (end-capture)/1e6,
                        reason=d["reason"], joint=d["joint"], admission_after_second_ms=d["admission_after_second_ms"]))
    return dict(stage_bytes=dict(counts), all_stage_bytes=dict(all_bytes), peak_staged_payload_bytes=peak_bytes, remaining_staged_payload_bytes=live_bytes, detail=out)


def test():
    rows = ["100 S C 0 100 8", "200 S H 0 100 8",
            "100 S C 1 200 8", "300 S E 1 200 8",
            "100 S C 2 300 8", "10000 S Q 2 300 8",
            "101 S C 3 400 8", "200 S A 3 400 8",
            "20000 S C 4 100 8", "20001 S Q 4 100 8"]
    ds = [dict(seq=x,bytes=4,first_ns=110,second_ns=9000,reason="no_group_emitted",joint="timely_sent_joint_insufficient",admission_after_second_ms=1) for x in (102,200,300,400,500)]
    result=analyze(rows,ds)
    assert result["peak_staged_payload_bytes"]==8 and result["remaining_staged_payload_bytes"]==0,result
    assert result["stage_bytes"]=={"handed":4,"expired":4,"queue_drop_after_second":4,"ack_pruned":4,"no_close_capture":4},result


if __name__ == "__main__":
    p=argparse.ArgumentParser()
    p.add_argument("directory",type=pathlib.Path,nargs="?")
    p.add_argument("--test",action="store_true")
    a=p.parse_args()
    if a.test:
        test()
        print("staging trace correlation test passed")
    else:
        details=json.loads((a.directory/"row-analysis.json").read_text())["detail"]
        with (a.directory/"sender-events").open() as f:
            print(json.dumps(analyze(f,details),indent=2))
