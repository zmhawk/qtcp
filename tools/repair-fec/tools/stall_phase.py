#!/usr/bin/env python3
"""Relate application full-64KiB read stalls to socket frontiers and the
network HOL/cold-head intervals on a same-host, single-stream experiment.
No exact TLS-to-HTTP byte correspondence is assumed. Quantized 64KiB
frontier samples and last buffered trace data have limited resolution.
"""
import argparse,bisect,collections,json,pathlib,re
from repair_timeline import read

def union_ms(intervals,start,end):
    clipped=sorted((max(a,start),min(b,end)) for a,b in intervals if a<end and b>start)
    total=0; last=start
    for a,b in clipped:
        total+=max(0,b-max(a,last));last=max(last,b)
    return total/1e6

def analyze(d):
    log=(d/'run.log').read_text()
    stalls=json.loads(re.search(r'^STALLS (.*)',log,re.M)[1])
    origin=next(s for _,k,s,n,r in read(d/'sender-events') if k=='J' and r==0)
    cv=lambda s:(s-origin)&0xffffffff
    phases=sorted(read(d/'events.phases'))
    n=[(t,cv(s),a,b) for t,k,s,a,b in phases if k=='N' and cv(s)<2**31]
    q=[(t,cv(s),a,b) for t,k,s,a,b in phases if k=='Q' and cv(s)<2**31]
    h=[(t-a*1000,t,s,a,b) for t,k,s,a,b in phases if k=='H']
    z=[(t-a*1000,t,s,a,b) for t,k,s,a,b in phases if k=='Z']
    def samples(v,start,end):
        times=[x[0] for x in v]
        a=bisect.bisect_right(times,start);b=bisect.bisect_right(times,end)
        prev=v[a-1] if a else None; last=v[b-1] if b else None
        increment=max(0,last[1]-prev[1]) if prev and last else None
        first=(v[a][0]-start)/1e6 if a<b else None
        last_before=(start-prev[0])/1e6 if prev else None
        return dict(progress=increment,first_ms=first,last_before_ms=last_before,prev_seq=prev[1] if prev else None,last_seq=last[1] if last else None,events=b-a,ready_before=prev[3] if prev else None)
    result=[]
    for s in stalls:
        a,b=s['start_ns'],s['end_ns']
        hol=union_ms([(x[0],x[1]) for x in h],a,b)
        cold=union_ms([(x[0],x[1]) for x in z],a,b)
        np=samples(n,a,b);qp=samples(q,a,b)
        result.append(dict(**s,hol_overlap_ms=hol,cold_overlap_ms=cold,network_frontier=np,socket_read=qp,
            overlapping_holes=[dict(ms=x[3]/1000,recovered=bool(x[4]),end_after_start_ms=(x[1]-a)/1e6,frontier=cv(x[2])) for x in h if x[0]<b and x[1]>a],
            overlapping_cold=[dict(ms=x[3]/1000,end_after_start_ms=(x[1]-a)/1e6,base=x[2]) for x in z if x[0]<b and x[1]>a]))
    return {'phase_counts':dict(collections.Counter(k for _,k,*_ in phases)),'stalls':result}

def test():
    import tempfile
    ms=1_000_000
    with tempfile.TemporaryDirectory() as tmp:
        d=pathlib.Path(tmp)
        (d/'sender-events').write_text('0 J 100 4 0\n')
        (d/'events.phases').write_text(f'0 N 100 1 0\n0 Q 100 1 0\n{450*ms} H 65636 350000 1\n{450*ms} N 65636 65536 65536\n{500*ms} Z 0 20000 65536\n{510*ms} Q 65636 65536 0\n')
        (d/'run.log').write_text('STALLS '+json.dumps([dict(start_ns=100*ms,end_ns=600*ms,ms=500,body_end=65536)])+'\n')
        a=analyze(d)['stalls'][0]
        assert a['hol_overlap_ms']==350
        assert a['cold_overlap_ms']==20
        assert a['network_frontier']['progress']==65536
        assert a['socket_read']['first_ms']==410
        assert union_ms([(0,20*ms),(10*ms,30*ms)],0,50*ms)==30

if __name__=='__main__':
    import sys
    if '--test' in sys.argv:test();print('phase overlap and progress synthetic checks passed');sys.exit(0)
    p=argparse.ArgumentParser();p.add_argument('directory',type=pathlib.Path);a=p.parse_args();print(json.dumps(analyze(a.directory),indent=2))
