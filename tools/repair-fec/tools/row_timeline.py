#!/usr/bin/env python3
"""Single-flow opt-in metadata; correlate emitted/processed parity with actual
missing admission at ordinary second repair time. Potential per-group RS
solvability assumes all previously admitted bytes remain available to decoder;
it is not direct evidence that the online receiver had that state.
"""
import argparse, bisect, collections, functools, json, pathlib
from repair_timeline import read


# The bundled classic codec uses systematic Vandermonde over GF(256),
# polynomial 0x11d. Lagrange basis evaluated at k+row is exactly Vp*Vd^-1.
def mul(a,b):
    v=0
    while b:
        if b&1:v^=a
        a<<=1
        if a&256:a^=0x11d
        b>>=1
    return v
MUL=tuple(bytes(mul(a,b) for b in range(256)) for a in range(256))
INV=tuple(next((b for b in range(1,256) if MUL[a][b]==1),0) for a in range(256))

@functools.lru_cache(maxsize=None)
def coefficients(k,row):
    x=k+row; result=[]
    for i in range(k):
        a=b=1
        for j in range(k):
            if i!=j:a=MUL[a][x^j]; b=MUL[b][i^j]
        result.append(MUL[a][INV[b]])
    return tuple(result)


def unique_source(rows,target):
    # Sparse row echelon. Determine if e_target is in the row space.
    basis={}
    def reduce(row):
        while row:
            p=min(row)
            if p not in basis:break
            scale=row[p]
            for c,v in basis[p].items():
                n=row.get(c,0)^MUL[scale][v]
                if n:row[c]=n
                else:row.pop(c,None)
        return row
    for row in rows:
        r=reduce(dict(row))
        if r:
            p=min(r); inv=INV[r[p]]
            basis[p]={c:MUL[v][inv] for c,v in r.items()}
    return not reduce({target:1})


def analyze(tx_path, rx_path, ow_ms=150):
    tx=list(read(tx_path)); rx=list(read(rx_path))
    origin=next(s for _,k,s,n,r in tx if k=='J' and r==0)
    cv=lambda s:(s-origin)&0xffffffff
    repairs=[(t,cv(s),n,r) for t,k,s,n,r in tx if k=='J' and r>=1 and n]
    groups={}; outgoing=collections.defaultdict(dict); incoming=collections.defaultdict(dict)
    ingress=collections.defaultdict(dict); outcomes=collections.Counter()
    with open(tx_path) as f:
        for line in f:
            if not line.endswith('\n'): break  # killed reactor: final buffer can be partial
            t,k,*v=line.split()
            if k=='G':
                gid,r,n,*desc=map(int,v)
                assert len(desc)==n*2
                sources=tuple((cv(s),l) for s,l in zip(desc[::2],desc[1::2]))
                if gid in groups: assert groups[gid]==sources
                groups[gid]=sources
            elif k=='T':
                gid,row,age=map(int,v)
                outgoing[gid][row]=(int(t),age)
    for t,k,gid,row,status in rx:
        if k=='P':
            if status==0: ingress[gid][row]=t
            else:
                outcomes[status]+=1
                if status==1: incoming[gid][row]=t
    # Track only ranges referenced by first/second repair or group source.
    cuts=sorted({p for _,s,n,_ in repairs for p in (s,s+n)} |
                {p for ss in groups.values() for s,n in ss for p in (s,s+n)})
    if not cuts: raise ValueError('no tracked repairs')
    # Need exact splitting at receive admission boundaries, including partial
    # RX overlaps; restrict cut additions to the tracked coordinate span.
    lo,hi=cuts[0],cuts[-1]
    admissions=[(t,max(lo,cv(s)),min(hi,cv(s)+n)) for t,k,s,n,r in rx
                if k in ('I','F') and n and cv(s)<hi and cv(s)+n>lo]
    cuts=sorted(set(cuts)|{p for _,s,e in admissions for p in (s,e)})
    idx={x:i for i,x in enumerate(cuts)}
    arr=[None]*(len(cuts)-1); first=[None]*len(arr)
    for t,s,e in sorted(admissions):
        for j in range(idx[s],idx[e]):
            if arr[j] is None: arr[j]=t
    # Only build source/group reverse index for genuinely missing second
    # intervals, not every byte. Exact elementary boundaries handle overlap.
    misses=[]; total_first=0
    for t,s,n,r in sorted(repairs):
        for j in range(idx[s],idx[s+n]):
            length=cuts[j+1]-cuts[j]
            if r==1:
                total_first+=length
                if first[j] is None:first[j]=t
            elif r==2 and (arr[j] is None or arr[j]>=t):
                misses.append((j,t,length))
    interest={j for j,_,_ in misses}
    mapping=collections.defaultdict(set)
    if interest:
        targets=sorted(interest)
        for gid,sources in groups.items():
            for s,n in sources:
                a,b=idx[s],idx[s+n]
                for j in targets[bisect.bisect_left(targets,a):bisect.bisect_left(targets,b)]:
                    mapping[j].add(gid)
    source_groups=collections.defaultdict(set)
    for gid,ss in groups.items():
        for source in ss:source_groups[source].add(gid)
    classification=collections.Counter(); joint=collections.Counter(); detail=[]
    def joint_recoverable(source, deadline, mode):
        # Retain all processed equations and assume previously admitted
        # complete sources are available. Optimistic across actual eviction;
        # conservative about partially known or overlapping distinct sources.
        visited=set(); todo=[source]; reached={source}; equations=[]
        def unknown(src):
            s,n=src
            return any(arr[z] is None or arr[z]>=deadline for z in range(idx[s],idx[s+n]))
        while todo:
            current=todo.pop()
            for gid in source_groups[current]:
                if gid in visited:continue
                visited.add(gid)
                if mode=='received':
                    rows=[r for r,t in incoming[gid].items() if t<deadline]
                else:
                    rows=[r for r,(t,_) in outgoing[gid].items() if t<deadline-ow]
                if not rows:continue
                ss=groups[gid]; unknowns=[(i,src) for i,src in enumerate(ss) if unknown(src)]
                for _,u in unknowns:
                    if u not in reached:reached.add(u);todo.append(u)
                for r in rows:
                    co=coefficients(len(ss),r)
                    equations.append({u:co[i] for i,u in unknowns if co[i]})
        return unique_source(equations,source),len(reached),len(equations)

    ow=int(ow_ms*1e6)
    for j,deadline,length in misses:
        gs=mapping.get(j,set()); first_t=first[j]
        best=0; reasons=[]; first_tx=None; max_queue=0
        for gid in gs:
            sent=outgoing[gid]
            rows=[v for v in sent.values() if v[0]<deadline]
            if rows:
                earliest=min(v[0] for v in rows)
                first_tx=earliest if first_tx is None else min(first_tx,earliest)
                max_queue=max(max_queue,max(v[1] for v in rows))
            soon=sum(t<deadline-ow for t,_ in sent.values())
            entered=sum(t<deadline for t in ingress[gid].values())
            accepted=sum(t<deadline for t in incoming[gid].values())
            missing=sum(any(arr[z] is None or arr[z]>=deadline for z in range(idx[s],idx[s+n])) for s,n in groups[gid])
            if accepted>=missing and missing:
                rank=6 # ideal independent group could decode by deadline
            elif entered>=missing and missing:
                rank=5 # enough authenticated entries, not fresh admissions
            elif soon>=missing and missing:
                rank=4 # timely sent enough, fewer actually processed
            elif len(rows)>=missing and missing:
                rank=3 # enough sent by deadline, but late vs one-way estimate
            elif rows:
                rank=2 # fewer emitted equations than missing, even ignoring transit
            else:rank=1 # group exists, but no row emitted before deadline
            best=max(best,rank)
            reasons.append((gid,len(groups[gid]),missing,len(rows),soon,entered,accepted))
        labels=['no_group_emitted','only_emitted_after_deadline','insufficient_emitted_rows','enough_emitted_but_late','timely_sent_but_fewer_processed','enough_entered_not_registered','ideal_group_sufficient_not_admitted']
        classification[labels[best]]+=length
        targets={src for gid in gs for src in groups[gid] if src[0]<=cuts[j] and cuts[j+1]<=src[0]+src[1]}
        actual=[joint_recoverable(src,deadline,'received') for src in targets]
        ideal=[joint_recoverable(src,deadline,'sent') for src in targets]
        label='received_joint_sufficient' if any(v[0] for v in actual) else 'timely_sent_joint_sufficient' if any(v[0] for v in ideal) else 'timely_sent_joint_insufficient'
        joint[label]+=length
        detail.append(dict(seq=cuts[j],bytes=length,first_ns=first_t,second_ns=deadline,first_to_second_ms=None if first_t is None else (deadline-first_t)/1e6,first_parity_after_first_ms=None if first_t is None or first_tx is None else (first_tx-first_t)/1e6,max_plan_queue_us=max_queue,reason=labels[best],admission_after_second_ms=None if arr[j] is None else (arr[j]-deadline)/1e6,joint=label,joint_actual=actual,joint_ideal=ideal,groups=reasons))
    return dict(first_repair_bytes=total_first,second_before_admission_bytes=sum(classification.values()),classification_bytes=dict(classification),joint_bytes=dict(joint),groups=len(groups),rows_sent=sum(map(len,outgoing.values())),rows_processed=sum(map(len,ingress.values())),register_outcomes=dict(outcomes),detail=detail)

def test_synthetic():
    import tempfile
    # Verify exact Vandermonde evaluation on every basis monomial for
    # representative K, parity rows; polynomial 0x11d matches Rust codec.
    for k in (2,8,16,32):
        for row in (0,1,3,7):
            c=coefficients(k,row)
            powers=[1]*k; p=1
            for _ in range(k):
                v=0
                for a,b in zip(c,powers):v^=MUL[a][b]
                assert v==p
                powers=[MUL[b][i] for i,b in enumerate(powers)]
                p=MUL[p][k+row]
    assert unique_source([{(0,4):1,(4,4):1},{(0,4):1,(4,4):2}],(0,4))
    assert not unique_source([{(0,4):1,(4,4):1}],(0,4))
    # Each source has 4 bytes, first repair x=100 at 0ms, second at
    # 350ms. The other source is already admitted by deadline.
    ms=1_000_000
    for kind, events, expected in (
        ("no", [], "no_group_emitted"),
        ("late", [(360,'T',1,0,10)], "only_emitted_after_deadline"),
        ("timely", [(20,'T',1,0,10)], "timely_sent_but_fewer_processed"),
        ("near", [(250,'T',1,0,10)], "enough_emitted_but_late"),
        ("registered", [(20,'T',1,0,10)], "ideal_group_sufficient_not_admitted"),
        ("rejected", [(20,'T',1,0,10)], "enough_entered_not_registered"),
    ):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d); tx=p/'sender-events'; rx=p/'events'
            lines=['0 J 100 4 0','0 J 100 4 1',f'{350*ms} J 100 4 2']
            if events: lines.append('0 G 1 1 2 100 4 104 4')
            lines.extend(f'{t*ms} {k} {a} {b} {c}' for t,k,a,b,c in events)
            tx.write_text('\n'.join(lines)+'\n')
            lines=['100000000 I 104 4 0','400000000 I 100 4 0']
            if kind in ('registered','rejected'):
                lines+=['170000000 P 1 0 0',f'171000000 P 1 0 {1 if kind=="registered" else 3}']
            rx.write_text('\n'.join(lines)+'\n')
            a=analyze(tx,rx)
            assert a['classification_bytes']=={expected:4},a

if __name__=='__main__':
    import sys
    if '--test' in sys.argv: test_synthetic(); print('6 timing cases, GF8 coefficient and rank checks passed'); sys.exit(0)
    p=argparse.ArgumentParser();p.add_argument('directory',type=pathlib.Path);p.add_argument('--one-way-ms',type=float,default=150); args=p.parse_args()
    print(json.dumps(analyze(args.directory/'sender-events',args.directory/'events',args.one_way_ms),indent=2))
