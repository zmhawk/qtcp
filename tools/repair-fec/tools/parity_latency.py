#!/usr/bin/env python3
"""Exact kernel arrival vs authenticated parity processing for Linux RX.
T is sender device acceptance (not guaranteed physical wire departure),
Y is kernel packet timestamp; P is actual processing entry. Same-host clock.
"""
import argparse,collections,json,pathlib,math

def analyze(tx,rx,details):
    sent={};arrived={};processed={}
    for line in tx:
        f=line.split()
        if len(f)==5 and f[1]=='T':
            t,g,r,_=map(int,(f[0],*f[2:]));sent[g,r]=t
    for line in rx:
        f=line.split()
        if len(f)==5 and f[1]=='Y':
            t,g,r,k=map(int,(f[0],*f[2:]));arrived[g,r]=k
        elif len(f)==5 and f[1]=='P' and f[4]=='0':
            t,g,r=map(int,(f[0],*f[2:4]));processed[g,r]=t
    samples={k:((arrived[k]-sent[k])/1e6,(processed[k]-arrived[k])/1e6)
        for k in sent.keys()&arrived.keys()&processed.keys()
        if sent[k]<=arrived[k]<=processed[k]}
    def stat(v):
        v=sorted(v)
        if not v:return None
        return dict(n=len(v),p50=v[math.ceil(len(v)*.5)-1],p95=v[math.ceil(len(v)*.95)-1],p99=v[math.ceil(len(v)*.99)-1],
            p999=v[math.ceil(len(v)*.999)-1],max=v[-1])
    by_group=collections.defaultdict(list)
    for (g,r),(wire,queue) in samples.items():by_group[g].append(dict(row=r,sender_to_kernel_ms=wire,kernel_to_process_ms=queue))
    out=[]
    for d in details:
        out.append(dict(seq=d['seq'],bytes=d['bytes'],groups={str(g):sorted(by_group[g],key=lambda v:v['row']) for g,*_ in d['groups'] if g in by_group}))
    return dict(rows_sent=len(sent),rows_processed=len(processed),rows_timestamped=len(arrived),matched=len(samples),
        pre_kernel=stat(v[0] for v in samples.values()),rx_queue=stat(v[1] for v in samples.values()),
        total=stat(sum(v) for v in samples.values()),detail=out)

def test():
    a=analyze(['0 T 1 0 0'],['200000000 P 1 0 0','200000001 Y 1 0 150000000'],[dict(seq=0,bytes=4,groups=[[1,0]])])
    assert a['matched']==1 and a['pre_kernel']['max']==150 and a['rx_queue']['max']==50
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('directory',type=pathlib.Path,nargs='?');p.add_argument('--test',action='store_true');a=p.parse_args()
    if a.test:test();print('parity timestamp correlation test passed')
    else:
        d=a.directory
        with (d/'sender-events').open() as tx,(d/'events').open() as rx:
            detail=json.loads((d/'row-analysis.json').read_text())['detail'] if (d/'row-analysis.json').exists() else []
            print(json.dumps(analyze(tx,rx,detail),indent=2))
