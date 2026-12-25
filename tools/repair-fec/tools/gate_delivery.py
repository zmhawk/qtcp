#!/usr/bin/env python3
"""Sampled FEC dispatch gates over expired staging lifetimes and direct
H2 DATA/local-socket progress during app read stalls. Same-host single flow.
H2 stream IDs are local, independent of the on-wire IDs. No payload recorded.
"""
import argparse,bisect,collections,json,pathlib,re

GATES=('not_due','storage','pacing','ordinary_repair','ack_control','credit','idle','no_plan','emit')

def gates(lines):
    samples=[]; expired={}; opened={}
    for line in lines:
        f=line.split()
        if len(f)==7 and f[1]=='V':
            t,reason,staged,pending,credit,extra=map(int,(f[0],*f[2:]))
            samples.append((t,reason,staged,pending,credit,extra))
        elif len(f)==6 and f[1]=='S':
            t,batch,off,n=map(int,(f[0],*f[3:]))
            if f[2]=='C':opened.setdefault(batch,t)
            elif f[2]=='E':
                if batch not in expired:expired[batch]=[t,0]
                expired[batch][1]+=n
    times=[x[0] for x in samples]
    results=[]
    for batch,(end,n) in expired.items():
        if batch not in opened:continue
        start=opened[batch]
        a,b=bisect.bisect_left(times,start),bisect.bisect_right(times,end)
        window=samples[a:b]
        counts=collections.Counter(GATES[x[1]] for x in window)
        results.append(dict(batch=batch,bytes=n,age_ms=(end-start)/1e6,samples=dict(counts),
            max_sample_gap_ms=max((y-x for x,y in zip([start]+times[a:b],times[a:b]+[end])),default=0)/1e6,
            last_state=window[-1][1:] if window else None,
            peak_staged=max((x[2] for x in window),default=0),peak_pending=max((x[3] for x in window),default=0)))
    return results

def h2_progress(lines,stalls):
    groups=collections.defaultdict(list)
    for line in lines:
        f=line.split()
        if len(f)!=6 or f[1] not in ('D','W'):continue
        t,i,total,n,wait=map(int,(f[0],*f[2:]))
        groups[(i,f[1])].append((t,total,n,wait))
    stream=max((i for i,k in groups if k=='D'), key=lambda i:max(x[1] for x in groups[i,'D']),default=None)
    result=[]
    for s in stalls:
        a,b=s['start_ns'],s['end_ns']
        entry=dict(ms=s['ms'],body_end=s['body_end'],socket_read=s['socket_read']['progress'])
        for k in ('D','W'):
            v=sorted(groups.get((stream,k),[]))
            times=[x[0] for x in v]
            lo,hi=bisect.bisect_right(times,a),bisect.bisect_right(times,b)
            before=v[lo-1][1] if lo else 0
            last=v[hi-1][1] if hi else 0
            entry[k]=dict(before=before,progress=last-before,
                first_ms=(v[lo][0]-a)/1e6 if lo<hi else None,
                max_wait_ms=max((x[3] for x in v[lo:hi]),default=0)/1000)
        result.append(entry)
    return dict(stream=stream,final={k:max((x[1] for x in groups.get((stream,k),[])),default=0) for k in ('D','W')},stalls=result)

def local_writes(lines,stalls,app_reads):
    """A long await can be unpolled, or polled while socket not writable.
    Snapshot POLLOUT and queue length do not prove continuous state."""
    writes=[]
    for line in lines:
        f=line.split()
        if len(f)!=14 or f[1]!='B':continue
        end,i,frontier,wait,polls,gap,execution,first_ready,first_outq,last_ready,last_outq,end_ready,end_outq=map(int,(f[0],*f[2:]))
        writes.append(dict(end_ns=end,start_ns=end-wait*1000,id=i,frontier=frontier,wait_ms=wait/1000,polls=polls,
            max_poll_gap_ms=gap/1000,max_poll_execution_ms=execution/1000,first_ready=first_ready,
            first_outq=first_outq,last_ready=last_ready,last_outq=last_outq,end_ready=end_ready,end_outq=end_outq))
    by_end={x['body_end']:x for x in app_reads}
    return dict(writes=writes,stalls=[dict(ms=s['ms'],body_end=s['body_end'],app_read=by_end.get(s['body_end']),
        writes=[dict(**w,overlap_ms=(min(w['end_ns'],s['end_ns'])-max(w['start_ns'],s['start_ns']))/1e6)
          for w in writes if w['start_ns']<s['end_ns'] and w['end_ns']>s['start_ns']]) for s in stalls])

def test():
    g=gates(['0 S C 2 10 8','1000000 V 5 4 2 100 1000','2000000 V 3 4 2 2000 1000','3000000 S E 2 10 8'])
    assert g[0]['samples']=={'credit':1,'ordinary_repair':1} and g[0]['age_ms']==3
    a=h2_progress(['100 D 0 1000 1000 1','100 W 0 1000 1000 1','300 D 0 2000 1000 1','400 W 0 2000 1000 5'],[dict(start_ns=200,end_ns=500,ms=1,body_end=1,socket_read={'progress':1000})])
    assert a['stalls'][0]['D']['progress']==1000 and a['stalls'][0]['W']['progress']==1000
    v=local_writes(['21000000 B 0 1000 20000 2 19999 1 1 0 1 0 1 0'],
        [dict(ms=20,body_end=65536,start_ns=0,end_ns=20000000)],[])
    assert v['stalls'][0]['writes'][0]['overlap_ms']==19 and v['writes'][0]['first_ready']==1

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('directory',type=pathlib.Path,nargs='?');p.add_argument('--test',action='store_true');a=p.parse_args()
    if a.test:test();print('gate and delivery correlation tests passed')
    else:
        d=a.directory
        with (d/'sender-events').open() as f:g=gates(f)
        stalls=json.loads((d/'stall-analysis.json').read_text())['stalls']
        with (d/'events.h2').open() as f:h=h2_progress(f,stalls)
        m=re.search(r'^APPREADS (.*)',(d/'run.log').read_text(),re.M)
        with (d/'events.h2').open() as f:w=local_writes(f,stalls,json.loads(m[1]) if m else [])
        print(json.dumps(dict(expired=g,delivery=h,local_write=w),indent=2))
