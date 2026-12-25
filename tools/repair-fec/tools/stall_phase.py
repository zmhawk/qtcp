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

MASK=(1<<32)-1

def unwrap_progress(phases, kind, origin):
    """Monotonic independently sampled frontiers. Consecutive observations
    must be less than half the TCP sequence space apart; an ambiguous jump
    is an error, never silently alias a long flow to an earlier 4GiB epoch.
    """
    result=[];last_raw=None;absolute=0
    for t,k,s,a,b in phases:
        if k!=kind:continue
        if last_raw is None:
            absolute=(s-origin)&MASK
            if absolute>=1<<31:
                continue # pre-origin control traffic is not bulk progress
        else:
            advance=(s-last_raw)&MASK
            if advance>=1<<31:raise ValueError(f'ambiguous/non-monotonic {kind} sequence at {t}')
            absolute+=advance
        last_raw=s
        result.append((t,absolute,a,b))
    return result

def near_frontier(seq, reference, origin):
    raw=(seq-origin)&MASK
    if reference is None:return raw
    # Anchor event to the nearest observed epoch, not a guessed wrap count.
    epoch=reference//(1<<32)
    candidates=[raw+(epoch+i)*(1<<32) for i in (-1,0,1) if epoch+i>=0]
    return min(candidates,key=lambda x:abs(x-reference))

def analyze(d):
    log=(d/'run.log').read_text()
    stalls=json.loads(re.search(r'^STALLS (.*)',log,re.M)[1])
    phases=sorted(read(d/'events.phases'))
    sender_path=d/'sender-events.phases'
    sender=sorted(read(sender_path)) if sender_path.exists() else []
    origin=next((s for _,k,s,n,r in read(d/'sender-events') if k=='J' and r==0),None)
    origin_exact=origin is not None
    if origin is None:
        # A killed phase-only reactor may lose its one buffered origin line.
        # Use first quantized bulk write/send's interval start as a common
        # approximate origin. Relative progress and elapsed time remain
        # valid; initial pre-origin events are skipped, not aliased.
        first=next((e for e in sender if e[1] in ('E','S')),None)
        if first is None:raise ValueError('no sender origin or phase samples')
        origin=(first[2]-first[3])&MASK
    n=unwrap_progress(phases,'N',origin)
    q=unwrap_progress(phases,'Q',origin)
    sent=unwrap_progress(sender,'S',origin)
    acked=unwrap_progress(sender,'A',origin)
    enqueued=unwrap_progress(sender,'E',origin)
    n_times=[x[0] for x in n]
    def cv_h(s,t):
        i=bisect.bisect_right(n_times,t)
        return near_frontier(s,n[i-1][1] if i else None,origin)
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
        np=samples(n,a,b);qp=samples(q,a,b);sp=samples(sent,a,b);ap=samples(acked,a,b);ep=samples(enqueued,a,b)
        result.append(dict(**s,hol_overlap_ms=hol,cold_overlap_ms=cold,network_frontier=np,socket_read=qp,sender_emitted=sp,sender_acked=ap,sender_enqueued=ep,
            overlapping_holes=[dict(ms=x[3]/1000,recovered=bool(x[4]),end_after_start_ms=(x[1]-a)/1e6,frontier=cv_h(x[2],x[1])) for x in h if x[0]<b and x[1]>a],
            overlapping_cold=[dict(ms=x[3]/1000,end_after_start_ms=(x[1]-a)/1e6,base=x[2]) for x in z if x[0]<b and x[1]>a]))
    return {'origin_exact':origin_exact,'phase_counts':dict(collections.Counter(k for _,k,*_ in phases)),'sender_phase_counts':dict(collections.Counter(k for _,k,*_ in sender)), 'last_frontiers':{k:(v[-1][1] if v else None) for k,v in [('N',n),('Q',q),('S',sent),('A',acked),('E',enqueued)]},'stalls':result}

def test():
    import tempfile
    # Two wraps, including the initial wrap from a large random ISN.
    origin=(1<<32)-50
    positions=[10,100,1<<30,(1<<31)+100,3<<30,(1<<32)+100,5<<30,6<<30,7<<30,(2<<32)+100]
    events=[(i,'N',(origin+x)&MASK,1,0) for i,x in enumerate(positions)]
    assert [e[1] for e in unwrap_progress(events,'N',origin)]==positions
    assert near_frontier((origin+positions[-1])&MASK,positions[-1]-16,origin)==positions[-1]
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
        (d/'sender-events').write_text('')
        (d/'sender-events.phases').write_text('0 S 104 4 0\n')
        a=analyze(d)
        assert not a['origin_exact'] and a['stalls'][0]['network_frontier']['progress']==65536
        try:
            unwrap_progress([(0,'N',100,1,0),(1,'N',99,1,0)],'N',100)
        except ValueError:pass
        else:raise AssertionError('backward/ambiguous sequence silently accepted')

if __name__=='__main__':
    import sys
    if '--test' in sys.argv:test();print('phase overlap and progress synthetic checks passed');sys.exit(0)
    p=argparse.ArgumentParser();p.add_argument('directory',type=pathlib.Path);a=p.parse_args();print(json.dumps(analyze(a.directory),indent=2))
