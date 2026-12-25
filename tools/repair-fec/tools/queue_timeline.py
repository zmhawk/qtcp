#!/usr/bin/env python3
"""Relate sampled packet socket drops to kernel FIFO residence and reactor
phase intervals. U = first accepted record in each nonblocking RX batch,
only ages >=1ms logged (GRO record, not individual TCP segment). D counts
kernel packet socket drops since last query. These are interval correlations,
not identities of dropped packets or evidence of a particular source range.
"""
import argparse, collections, json, pathlib, re
from repair_timeline import read

def analyze(phases, log):
    phases=sorted(phases)
    ages=[(t,a,b) for t,k,_,a,b in phases if k=="U"]
    drops=[];prev=None
    for t,k,_,a,b in phases:
        if k!="D":continue
        if b:drops.append((prev,t,a,b))
        prev=t
    # receiver is client in the controlled download experiment
    client=log.split("=== client diagnostics ===",1)[-1]
    spans=[]
    for m in re.finditer(r"SSD-REACTOR-TRACE phase=(\S+) start_us=\d+ end_us=\d+ wall_us=(\d+) cpu_us=(\d+) end_unix_ns=(\d+)",client):
        phase,wall,cpu,end=m[1],int(m[2]),int(m[3]),int(m[4])
        spans.append((end-wall*1000,end,phase,wall,cpu))
    out=[]
    for start,end,packets,n in drops:
        if start is None:continue
        closest=[(t,a,b) for t,a,b in ages if start<=t<=end+20_000_000]
        overlap=[(a,b,p,w,c) for a,b,p,w,c in spans if a<end and b>start]
        out.append(dict(start_ns=start,end_ns=end,interval_ms=(end-start)/1e6,packets=packets,dropped=n,
            queue_age_max_ms=max((a/1000 for _,a,_ in closest),default=None),
            sampled_dequeued_records=sum(n for t,_,n in closest if t<=end),
            reactor_phases=[dict(phase=p,wall_ms=w/1000,cpu_ms=c/1000,
                                 end_relative_ms=(b-end)/1e6) for _,b,p,w,c in sorted(overlap,key=lambda x:x[3],reverse=True)[:8]]))
    age_values=sorted(a for _,a,_ in ages)
    return dict(samples_ge_1ms=len(ages),sampled_max_ms=max(age_values,default=0)/1000,
                sample_counts_ge_ms={str(x):sum(a>=1000*x for a in age_values) for x in [5,10,20,50,100,200,300]},
                drop_intervals=len(drops),drops=sum(d[3] for d in drops),
                longest_phases=[dict(phase=p,wall_ms=w/1000,cpu_ms=c/1000) for _,_,p,w,c in sorted(spans,key=lambda x:x[3],reverse=True)[:10]],
                intervals=out)

def test():
    phases=[(0,"D",0,100,0),(10_000_000,"U",0,5000,32),(20_000_000,"D",0,200,12)]
    s="=== client diagnostics ===\nSSD-REACTOR-TRACE phase=lock start_us=0 end_us=10000 wall_us=10000 cpu_us=0 end_unix_ns=20000000"
    a=analyze(phases,s)
    assert a["drops"]==12 and a["intervals"][0]["queue_age_max_ms"]==5
    assert a["intervals"][0]["reactor_phases"][0]["phase"]=="lock"

if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("directory",type=pathlib.Path,nargs="?");p.add_argument("--test",action="store_true");a=p.parse_args()
    if a.test:test();print("RX FIFO age/drop correlation test passed")
    else:print(json.dumps(analyze(read(a.directory/"events.phases"),(a.directory/"run.log").read_text()),indent=2))
