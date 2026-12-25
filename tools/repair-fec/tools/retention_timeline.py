#!/usr/bin/env python3
"""Replay bounded decoder group registration and an optimistic per-group
rank-ready time. No payload or actual online decoder state is reconstructed.
Compare lifetime to full-source admissions, not only the second deadline.
"""
import argparse,bisect,collections,json,pathlib
from repair_timeline import read

def lifetime(geometry, events, max_groups, max_sources, ttl_ns):
    active={};refs=collections.Counter();result={};high=-1
    def remove(g,t,why):
        del active[g]
        for s in geometry[g]:
            refs[s]-=1
            if not refs[s]:del refs[s]
        result[g]['end_ns']=t;result[g]['why']=why
    for t,g in events:
        for old,at in list(active.items()):
            if t-at>=ttl_ns:remove(old,at+ttl_ns,'ttl')
        if g in active:continue
        if g not in geometry:continue
        high=max(high,g)
        if high-g>=max_groups:continue
        active[g]=t;result[g]=dict(start_ns=t,end_ns=None,why=None)
        refs.update(geometry[g])
        while active:
            old=min(active)
            if high-old>=max_groups:why='group_horizon'
            elif len(active)>max_groups:why='group_count'
            elif len(refs)>max_sources:why='source_count'
            else:break
            remove(old,t,why)
    return result

def earliest_possible(ss, source_done, rows, deadline):
    cut=sorted(set(t for s in ss if (t:=source_done.get(s)) is not None and t<deadline) |
        {t for t in rows if t<deadline})
    for t in cut:
        unknown=sum(source_done.get(s) is None or source_done[s]>t for s in ss)
        count=sum(r<=t for r in rows)
        if unknown and count>=unknown:return t
    return None

def analyze(d,groups_n,sources_n,ttl):
    tx=d/'sender-events';rx=d/'events'
    origin=next(s for _,k,s,n,r in read(tx) if k=='J' and r==0)
    cv=lambda s:(s-origin)&0xffffffff
    geometry={}
    for line in tx.open():
        if not line.endswith('\n'):break
        f=line.split()
        if len(f)>=5 and f[1]=='G':
            gid,r,n,*desc=map(int,f[2:]);assert len(desc)==2*n
            geometry[gid]=tuple((cv(s),l) for s,l in zip(desc[::2],desc[1::2]))
    detail=json.loads((d/'row-analysis.json').read_text())['detail']
    interest={g[0] for x in detail for g in x['groups'] if g[6]>0}
    wanted={s for g in interest for s in geometry[g]}
    # Build exact interval coverage for only interesting source descriptors.
    # Each admission has a sequence extent; first complete time is max of
    # first admission times of its elementary subranges.
    cuts=sorted({x for s,n in wanted for x in (s,s+n)})
    if not cuts:return {'detail':[]}
    admissions=[];registrations=[];rows=collections.defaultdict(dict)
    for t,k,s,n,r in read(rx):
        if k=='P' and r==1:
            registrations.append((t,s))
            rows[s][n]=t
        elif k in ('I','F') and n and cv(s)<cuts[-1] and cv(s)+n>cuts[0]:
            admissions.append((t,max(cuts[0],cv(s)),min(cuts[-1],cv(s)+n)))
    life=lifetime(geometry,registrations,groups_n,sources_n,ttl)
    cuts=sorted(set(cuts)|{x for _,s,e in admissions for x in (s,e)})
    idx={x:i for i,x in enumerate(cuts)};times=[None]*(len(cuts)-1)
    for t,s,e in admissions:
        for j in range(idx[s],idx[e]):
            if times[j] is None:times[j]=t
    source_done={}
    for s,n in wanted:
        ts=times[idx[s]:idx[s+n]]
        source_done[s,n]=None if any(t is None for t in ts) else max(ts)
    result=[]
    for x in detail:
        first=x['first_ns'];deadline=x['second_ns'];items=[]
        for g,*_ in x['groups']:
            if g not in interest or g not in life:continue
            l=life[g];start=l['start_ns'];end=l['end_ns']
            if start>=deadline:continue
            enough=earliest_possible(geometry[g],source_done,list(rows[g].values()),deadline)
            items.append(dict(group=g,first_row_ms=(start-first)/1e6,
                retire_ms=None if end is None else (end-first)/1e6,why=l['why'],
                ideal_ready_ms=None if enough is None else (enough-first)/1e6,
                ideal_ready_after_retire=enough is not None and end is not None and enough>=end,
                deadline_ms=(deadline-first)/1e6))
        result.append(dict(seq=x['seq'],bytes=x['bytes'],groups=items))
    return dict(detail=result)

def test():
    geo={1:((10,1),(20,1)),2:((20,1),(30,1)),3:((30,1),(40,1))}
    l=lifetime(geo,[(10,1),(20,2),(30,3)],8,3,1000)
    assert l[1]['why']=='source_count' and l[1]['end_ns']==30
    assert earliest_possible(geo[1],{(10,1):40},[11],100)==40
    assert earliest_possible(geo[1],{(10,1):10},[11],100)==11
    assert earliest_possible(geo[1],{},[11],100) is None

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('directory',type=pathlib.Path,nargs='?');p.add_argument('--groups',type=int,default=256);p.add_argument('--sources',type=int,default=1024);p.add_argument('--ttl-us',type=int,default=1000000);p.add_argument('--test',action='store_true');a=p.parse_args()
    if a.test:test();print('retention replay synthetic checks passed')
    else:print(json.dumps(analyze(a.directory,a.groups,a.sources,a.ttl_us*1000),indent=2))
