#!/usr/bin/env python3
"""Rank by the older Dok calibration, then check on fresh disjoint IID traces."""
import csv
import math
import statistics as st
import sys
from bisect import bisect_left
from collections import defaultdict
from pathlib import Path

NAMES = {
    "fec-local-classic": "RS",
    "fec-local-leopard8": "L8",
    "fec-local-leopard16": "L16",
}


def binomial(n, p):
    return [math.comb(n, j) * p**j * (1-p)**(n-j) for j in range(n+1)]


def predicted(k, r, p, points):
    data, repair = binomial(k, p), binomial(r, p)
    anchors = sorted(points)
    rx = 0.0
    for m in range(1, min(k, r)+1):
        i = bisect_left(anchors, m)
        if i == 0:
            cost = points[anchors[0]]
        elif i == len(anchors):
            cost = points[anchors[-1]]
        else:
            lo, hi = anchors[i-1:i+1]
            cost = points[lo] + (points[hi]-points[lo]) * (m-lo)/(hi-lo)
        # No decoder invocation for no missing data or insufficient symbols.
        rx += data[m] * sum(repair[:r-m+1]) * cost
    return rx


def read_calibration(path):
    enc, rec = defaultdict(list), defaultdict(lambda: defaultdict(list))
    for row in csv.DictReader(path.open()):
        assert int(row["payload_bytes"]) == 1350
        if row["backend"] not in NAMES:
            continue
        k, r = int(row["k"]), int(row["r"])
        key = (k, r, NAMES[row["backend"]])
        t = float(row["ns_group"])
        if row["method"] == "encode":
            enc[key].append(t)
        elif row["method"] == "recover" and int(row["lost_repair"]) == 0:
            rec[key][int(row["lost_data"])].append(t)
    return {key: (st.median(times), {m: st.median(samples) for m, samples in rec[key].items()})
            for key, times in enc.items()}


def read_validation(path):
    raw, meta = defaultdict(lambda: defaultdict(list)), defaultdict(set)
    for row in csv.DictReader(path.open()):
        case = tuple(int(row[key]) for key in ("k", "r", "loss_bp"))
        b = NAMES[row["backend"]]
        raw[case][b].append(tuple(float(row[key]) for key in ("encode_ns", "rx_ns")))
        meta[case].add(tuple(int(row[key]) for key in
                           ("round", "groups", "failed_groups", "repaired_groups", "residual_data")))
    for case, groups in meta.items():
        assert len(groups) == 5
        assert all(len(all_rounds) == 5 for all_rounds in raw[case].values())
    return {
        case: {b: tuple(map(st.median, zip(*pairs))) for b, pairs in values.items()}
        for case, values in raw.items()
    }, meta


def scenario(cal, measured, meta, rx_load):
    def score(pair):
        return max(pair[0], rx_load * pair[1])

    common = []
    misses = []
    totals = defaultdict(float)
    wins = ties = 0
    for (k, r, p), samples in measured.items():
        keys = sorted(b for a, z, b in cal if (a, z) == (k, r))
        assert set(keys) == samples.keys()
        model = {
            b: (cal[k, r, b][0], predicted(k, r, p/10000, cal[k, r, b][1]))
            for b in keys
        }
        chosen = min(model, key=lambda b: score(model[b]))
        enc_only = min(model, key=lambda b: model[b][0])
        best = min(samples, key=lambda b: score(samples[b]))
        ratio = score(samples[chosen])/score(samples[best])
        wins += int(chosen == best)
        ties += int(ratio <= 1.05)
        if chosen != best:
            misses.append((ratio, k, r, p, chosen, best))
        if len(keys) == 3:
            common.append((k,r,p))
            for b in keys:
                totals[b] += score(samples[b])
            totals["adaptive"] += score(samples[chosen])
            totals["encode_only"] += score(samples[enc_only])
            totals["oracle"] += score(samples[best])
        stats = meta[k, r, p]
        residual = 100 * sum(s[4] for s in stats) / (k * sum(s[1] for s in stats))
        print(f"{rx_load:g},{k},{r},{p},{residual:.5f},{chosen},{enc_only},{best},"
              f"{100*(ratio-1):.2f}," + ",".join(
                  f"{samples[b][0]/1000:.2f},{samples[b][1]/1000:.2f},{score(samples[b])/1000:.2f}"
                  if b in samples else ",," for b in ("RS","L8","L16")))
    print(f"rx_factor={rx_load:g} exact={wins}/{len(measured)} within5%={ties}/{len(measured)} "
          f"common_profiles={len(common)} relative_cost="
          + ",".join(f"{b}:{t/totals['oracle']:.4f}" for b,t in sorted(totals.items()))
          + f" misses={sorted(misses, reverse=True)}", file=sys.stderr)


def main():
    if len(sys.argv) != 3:
        sys.exit("usage: codec-selector-eval.py dok-kr-grid.csv dok-codec-selector.csv")
    cal = read_calibration(Path(sys.argv[1]))
    measured, meta = read_validation(Path(sys.argv[2]))
    print("rx_factor,k,r,loss_bp,residual_pct,chosen,encode_only,measured_best,regret_pct,"
          "rs_enc_us,rs_rx_us,rs_score_us,l8_enc_us,l8_rx_us,l8_score_us,"
          "l16_enc_us,l16_rx_us,l16_score_us")
    for factor in (1.0, 2.0):
        scenario(cal, measured, meta, factor)


if __name__ == "__main__":
    main()
