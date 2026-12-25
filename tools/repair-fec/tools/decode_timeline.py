#!/usr/bin/env python3
"""Correlate receiver group lifecycle and sampled AF_PACKET drops with the
actual second-dispatch misses. A drop interval intersecting an expected
arrival window is circumstantial, not packet-identity evidence. Offline rank
assumes all previously admitted source bytes are still known.
"""
import argparse
import collections
import json
import pathlib
from repair_timeline import read

def analyze(events, phases, details):
    groups=collections.defaultdict(list)
    for line in events:
        v=line.split()
        if len(v)!=6 or v[1]!="R":continue
        try:t,k,g,a,b=int(v[0]),v[2],int(v[3]),int(v[4]),int(v[5])
        except ValueError:continue
        groups[g].append((t,k,a,b))
    drops=[]
    prev=None
    for t,k,_,n,d in sorted(phases):
        if k!="D":continue
        if d:drops.append((prev,t,n,d))
        prev=t
    counts=collections.Counter(); evidence=[]; drop_overlap=collections.Counter()
    for x in details:
        first,second=x["first_ns"],x["second_ns"]
        n=x["bytes"]
        if first is not None:
            overlaps=[d for d in drops if d[0] is not None and d[0]<=first+170_000_000 and d[1]>=first+130_000_000]
            drop_overlap[(x["joint"],bool(overlaps))]+=n
        else:overlaps=[]
        if x["joint"]!="received_joint_sufficient":continue
        # Only groups which actually registered at least one row before the deadline.
        ids={g[0] for g in x["groups"] if g[6]>0}
        traces={g:[e for e in groups[g] if e[0]<second] for g in sorted(ids)}
        kinds={e[1] for ts in traces.values() for e in ts}
        counts["with_any_joint_search" if "J" in kinds else "without_direct_joint_search"]+=n
        counts["joint_submitted" if "s" in kinds else "no_joint_submit"]+=n
        if "X" in kinds:counts["some_equations_retired_before_deadline"]+=n
        if "B" in kinds:counts["busy_component_search"]+=n
        if "L" in kinds:counts["bounded_component_search"]+=n
        if "s" in kinds and "d" not in kinds:counts["joint_submit_not_drained"]+=n
        if "d" in kinds:counts["joint_result_drained"]+=n
        if "S" in kinds:counts["individual_submit"]+=n
        if "Z" in kinds:counts["individual_retire"]+=n
        evidence.append(dict(seq=x["seq"],bytes=n,first_ns=first,second_ns=second,final_admission_after_second_ms=x["admission_after_second_ms"],groups={str(g):[(round((t-first)/1e6,3) if first is not None else t,k,a,b) for t,k,a,b in es] for g,es in traces.items()},rx_drop_samples=overlaps))
    return dict(group_lifecycle_counts=dict(collections.Counter(e[1] for es in groups.values() for e in es)),drop_intervals=len(drops),socket_drops=sum(e[3] for e in drops),drop_overlap_bytes={f"{k}:{overlap}":v for (k,overlap),v in drop_overlap.items()},received_joint_sufficient_bytes=dict(counts),detail=evidence)

def test():
    d=dict(seq=0,bytes=960,first_ns=0,second_ns=350_000_000,joint="received_joint_sufficient",groups=[[1,3,2,1,1,1,1]],admission_after_second_ms=100)
    v=analyze(["170000000 R W 1 2 1","175000000 R J 1 2 3","176000000 R s 1 9 2","360000000 R d 1 9 2"],[(130_000_000,"D",0,100,0),(150_000_000,"D",0,200,10)],[d])
    assert v["drop_overlap_bytes"]=={"received_joint_sufficient:True":960}
    assert v["received_joint_sufficient_bytes"]=={"with_any_joint_search":960,"joint_submitted":960,"joint_submit_not_drained":960}

if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("directory",type=pathlib.Path,nargs="?");p.add_argument("--test",action="store_true");a=p.parse_args()
    if a.test:test();print("decode lifecycle/drop interval correlation test passed")
    else:
        d=a.directory
        with (d/"events").open() as f:
            print(json.dumps(analyze(f,read(d/"events.phases"),json.loads((d/"row-analysis.json").read_text())["detail"]),indent=2))
