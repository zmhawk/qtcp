#!/usr/bin/env python3
"""Isolated capacity diagnostics alongside actual verified body goodput.

Socket gate snapshots are taken after service passes. They are not a
time-weighted occupancy histogram. Pacing-discard reasons are the gate
at entry into an idle interval, not a measurement of every instant in it.
Netem is a separate impairment stage: its configured drops must not be
confused with local packet-socket drops.
"""
import argparse
import json
import pathlib
import re
import statistics
import unittest

from long_compare import parse

PACE = re.compile(
    r'^PACE-STATS state=Established gates=\(\[([^\]]+)\], (\d+)\)'
    r'.*?clock=\[([^\]]+)\] idle_by_gate=\[([^\]]+)\]', re.M)
NETEM = re.compile(r'^qdisc netem [^\n]* dev (\S+) .*?\n'
                   r' Sent (\d+) bytes (\d+) pkt \(dropped (\d+),', re.M)


def ints(s):
    return list(map(int, s.split(', ')))


def gates(tx):
    rows = [(ints(a), int(b), ints(c), ints(d))
            for a, b, c, d in PACE.findall(tx)]
    if not rows:
        return None
    # Exclude opening and closing snapshots from steady gate sampling.
    steady = rows[4:-2]
    if not steady:
        return None
    return dict(samples=len(steady),
                median_bytes=[statistics.median(r[0][i] for r in steady)
                              for i in range(4)],
                minimum_bytes=[min(r[0][i] for r in steady) for i in range(4)],
                gate_counts=[sum(r[1] == i for r in steady) for i in range(6)],
                last_pacing_clock=rows[-1][2], last_idle_by_gate=rows[-1][3])


def netem(text):
    return {dev: dict(bytes=int(b), delivered_packets=int(p), drops=int(d),
                      loss_pct=100*int(d)/(int(p)+int(d)) if int(p)+int(d) else None)
            for dev, b, p, d in NETEM.findall(text)}


def last_device(side):
    rows = re.findall(r'^TX-STATS .*?tx=LinuxTcpTxStats \{([^}]+)\}', side, re.M)
    return {k: int(v) for k, v in re.findall(r'(\w+): (\d+)', rows[-1])} if rows else None


def analyze(text):
    tx, rx = text.split('=== client diagnostics ===', 1)
    return dict(performance=parse(text), sender_gate=gates(tx),
                sender_device=last_device(tx), receiver_device=last_device(rx),
                impairment=netem(text))


class Tests(unittest.TestCase):
    def test_independent_drops_and_gate_samples(self):
        lines = '\n'.join('PACE-STATS state=Established gates=([10, 20, 30, 40], 5) '
                          'wire=[1, 2] clock=[10, 20, 30] idle_by_gate=[0, 0, 0, 0, 0, 20]'
                          for _ in range(9))
        a = gates(lines)
        self.assertEqual(a['samples'], 3)
        self.assertEqual(a['median_bytes'], [10, 20, 30, 40])
        self.assertEqual(a['gate_counts'], [0, 0, 0, 0, 0, 3])
        t = 'qdisc netem 1: dev jl root refcnt 3 delay 20ms loss 10%\n Sent 9000 bytes 90 pkt (dropped 10, overlimits 0)'
        self.assertEqual(netem(t)['jl']['loss_pct'], 10)


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('directory', type=pathlib.Path, nargs='?')
    p.add_argument('--test', action='store_true')
    a = p.parse_args()
    if a.test:
        unittest.main(argv=['capacity_compare'])
    else:
        out = {f.parent.name: analyze(f.read_text())
               for f in sorted(a.directory.glob('*/run.log'))}
        print(json.dumps(out, indent=2))
