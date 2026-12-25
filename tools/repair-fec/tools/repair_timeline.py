#!/usr/bin/env python3
"""Byte-interval analysis of actual sender RACK round and receiver admission.
Same-host clock. J=successful device acceptance, I/F=actual socket admission;
not wire packet identity. Receiver timestamps are metadata only. Excludes
untracked/fallback records, final partial trace buffers may censor late events.
"""
import argparse, collections, json, pathlib, unittest

def read(p):
    with pathlib.Path(p).open() as stream:
        for line in stream:
            try:
                t,k,s,n,r=line.split();yield int(t),k,int(s),int(n),int(r)
            except ValueError:continue

def analyze(tx,rx):
    tx=list(tx);rx=list(rx)
    ordinary_wire=[e for e in rx if e[1]=='V']
    sender_acks=[e for e in tx if e[1] in ('K','W','L')]
    receiver_acks=[e for e in rx if e[1] in ('A','B')]
    tx=[e for e in tx if e[1]=='J' and e[3]>0]
    # Both journals may end in a partially buffered write when the
    # benchmark stops. Limit the fully observed cohort to a shared endpoint.
    common_end=min(max((e[0] for e in tx),default=0),
                   max((e[0] for e in rx if e[1] in ('I','F')),default=0))
    if not tx:raise ValueError('missing sender J events')
    origin=next(e[2] for e in tx if e[4]==0)
    cv=lambda s:(s-origin)&0xffffffff
    limit=max(cv(e[2])+e[3] for e in tx)
    if limit>=2**31:raise ValueError('outside half-space')
    # Sparse repair-only traces need not cover the stream tail; clip an
    # admission overlapping the final tracked repair, do not discard it.
    def tracked(events):
        return [(t,k,s,min(n,limit-cv(s)),r)
                for t,k,s,n,r in events if n>0 and cv(s)<limit]
    rx=tracked(e for e in rx if e[1] in ('I','F'))
    ordinary_wire=tracked(ordinary_wire)
    events=sorted(tx+rx+ordinary_wire+receiver_acks+sender_acks,key=lambda e:(e[0],{'J':0,'V':1,'F':2,'I':3,'A':4,'B':5,'W':6,'L':7,'K':8}[e[1]]))
    points={0,limit}
    for _,k,s,n,r in events:
        if k in ('A','B','W','L','K'):
            if cv(s)<=limit:points.add(cv(s))
            if (n or r) and cv(n)<cv(r)<=limit:points.update((cv(n),cv(r)))
        else:points.update((cv(s),cv(s)+n))
    cuts=sorted(points);idx={x:i for i,x in enumerate(cuts)}
    admitted=[None]*(len(cuts)-1);kind=[None]*len(admitted);repair1=[None]*len(admitted);c=collections.Counter();ages=collections.Counter()
    wire_data_at=[None]*len(admitted)
    reports={k:[None]*len(admitted) for k in ('A','B','W','L','K')};acked={k:0 for k in reports};report_age=collections.Counter();wire_age=collections.Counter();wire_to_process=collections.Counter();second_at=[None]*len(admitted)
    have_phase={k:any(e[1]==k for e in sender_acks+receiver_acks) for k in ('A','B','W','L','K')}
    for t,k,seq,n,round_no in events:
        lo=cv(seq);hi=lo+n
        if k in ('A','B','W','L','K'):
            ranges=[]
            if lo<=limit and lo>acked[k]:ranges.append((acked[k],lo));acked[k]=lo
            if (n or round_no) and cv(n)<cv(round_no)<=limit:ranges.append((cv(n),cv(round_no)))
            for a,b in ranges:
                for i in range(idx[a],idx[b]):
                    if reports[k][i] is None:reports[k][i]=t
            continue
        for i in range(idx[lo],idx[hi]):
            size=cuts[i+1]-cuts[i]
            if k=='V':
                if wire_data_at[i] is None:wire_data_at[i]=t
            elif k in ('I','F'):
                if admitted[i] is None:admitted[i]=t;kind[i]=k
            elif round_no==1:
                c['first_repair_bytes']+=size
                if repair1[i] is None:repair1[i]=t
                if admitted[i] is not None and admitted[i]<t:c['first_after_admission_bytes']+=size
            elif round_no==2:
                c['second_repair_bytes']+=size
                if second_at[i] is None:second_at[i]=t
                if admitted[i] is not None and admitted[i]<t:
                    c['second_after_admission_bytes']+=size
                    c['second_after_'+('fec' if kind[i]=='F' else 'ordinary')+'_admission_bytes']+=size
                    rt=reports['A'][i];st=reports['K'][i]
                    if rt is None:
                        if have_phase['A']:c['second_admitted_not_reported_bytes']+=size
                    else:
                        c['second_admitted_reported_bytes']+=size
                        gap=(t-rt)/1e6
                        report_age[next((f'<{v}ms' for v in (50,100,150,200,250,300,450) if gap<v),'>=450ms')]+=size
                    if have_phase['K']:
                        c['second_admitted_sender_saw_ack_bytes' if st is not None else 'second_admitted_sender_no_ack_bytes']+=size
                    for phase,label in [('B','receiver_wire'),('W','sender_wire'),('L','sender_raw_process')]:
                        if have_phase[phase]:c['second_admitted_'+label+('_ack_bytes' if reports[phase][i] is not None else '_no_ack_bytes')]+=size
                    delta=(t-admitted[i])/1e6
                    ages[next((f'<{v}ms' for v in (10,50,100,150,250,300,450,600,1000) if delta<v),'>=1000ms')]+=size
                else:c['second_before_admission_bytes']+=size
            elif round_no>=3:
                c['third_plus_repair_bytes']+=size
                if admitted[i] is not None and admitted[i]<t:
                    c['third_plus_after_admission_bytes']+=size
                    c['third_plus_after_'+('fec' if kind[i]=='F' else 'ordinary')+'_admission_bytes']+=size
                else:c['third_plus_before_admission_bytes']+=size
    repair_intervals=collections.defaultdict(collections.Counter)
    ack_path=collections.defaultdict(collections.Counter)
    def hist(counter,ns,size,bounds=(1,5,10,20,50,100,150,200,250,300,350,400,450,600,900)):
        ms=ns/1e6
        label='negative' if ms<0 else next((f'<{v}ms' for v in bounds if ms<v),f'>={bounds[-1]}ms')
        counter[label]+=size
    for i,t in enumerate(second_at):
        if t is None:continue
        w=reports['W'][i];k=reports['K'][i];size=cuts[i+1]-cuts[i]
        outcome=('not_admitted' if admitted[i] is None or admitted[i]>=t
            else ('admitted_no_wire_trace' if not have_phase['W']
                  else ('wire_pending' if w is None or w>=t
                        else ('raw_pending' if reports['L'][i] is None or reports['L'][i]>=t
                              else ('validated_pending' if k is None or k>=t else 'validated')))))
        if repair1[i] is not None:
            hist(repair_intervals[outcome],t-repair1[i],size)
        if admitted[i] is not None and admitted[i]<t:
            if kind[i]=='I' and wire_data_at[i] is not None:
                hist(ack_path['ordinary_wire_to_admission'],admitted[i]-wire_data_at[i],size)
            if reports['A'][i] is not None:
                hist(ack_path['admission_to_report'],reports['A'][i]-admitted[i],size)
            if repair1[i] is not None:
                hist(ack_path['first_repair_to_admission_'+str(kind[i])],admitted[i]-repair1[i],size)
            for lhs,rhs in [('A','B'),('B','W'),('W','L'),('L','K')]:
                start,end=reports[lhs][i],reports[rhs][i]
                if start is not None and end is not None:
                    hist(ack_path[lhs+rhs],end-start,size)
            if w is not None and w>=t:
                hist(ack_path['second_to_wire'],w-t,size)
        if w is not None and w<t:
            ms=(t-w)/1e6;wire_age[next((f'<{v}ms' for v in (1,5,10,20,50,100,150,250) if ms<v),'>=250ms')]+=size
            if k is not None:
                ms=(k-w)/1e6;wire_to_process[next((f'<{v}ms' for v in (1,5,10,20,50,100,150,250,500) if ms<v),'>=500ms')]+=size
            else:wire_to_process['censored']+=size
    first_age=collections.Counter()
    cohort=collections.Counter()
    for i,t in enumerate(repair1):
        if t is None:continue
        size=cuts[i+1]-cuts[i]
        # A conservative 1s observation margin is not a protocol timer.
        # Exclude the unmatched tail; a known second dispatch before admission
        # is an observed miss, regardless of later successful delivery.
        a=admitted[i]; second=second_at[i]
        if t>common_end-1_000_000_000:
            cohort['excluded_end_margin_bytes']+=size
        elif a is not None and a<t:
            cohort['excluded_already_admitted_bytes']+=size
        elif second is not None and second<=common_end and (a is None or a>=second):
            cohort['observed_second_before_admission_bytes']+=size
        elif a is not None and a<=common_end:
            cohort['observed_admitted_before_second_bytes']+=size
        else:
            cohort['unresolved_bytes']+=size
        if admitted[i] is None:first_age['censored']+=size;continue
        if admitted[i]<t:first_age['already_admitted']+=size;continue
        delta=(admitted[i]-t)/1e6
        label=next((f'<{v}ms' for v in (150,200,250,300,450,600,900) if delta<v),'>=900ms')
        first_age[label]+=size
        c['first_resolved_by_'+('fec' if kind[i]=='F' else 'ordinary')+'_bytes']+=size
    return {'counts':dict(c),'one_second_margin_cohort':dict(cohort),'first_repair_to_admission_hist_bytes':dict(first_age),'second_after_admission_pct':100*c['second_after_admission_bytes']/c['second_repair_bytes'] if c['second_repair_bytes'] else None,'age_hist_bytes':dict(ages),'receiver_report_age_hist_bytes':dict(report_age),'sender_wire_ack_before_second_age_bytes':dict(wire_age),'sender_wire_to_valid_ack_processing_bytes':dict(wire_to_process),'first_to_second_repair_hist_bytes':dict(repair_intervals),'ack_path_hist_bytes':dict(ack_path),'sender_ack_trace_present':have_phase['K'],'wire_ack_trace_present':have_phase['B'] and have_phase['W']}

def wire_data(path):
    from trace_analysis import read as read_wire, data
    return [(r[0],'V',r[1],r[3],0) for r in read_wire(path) if data(r)] if path.exists() else []

def wire_acks(path,kind):
    from trace_analysis import read as read_wire, ACK
    if not path.exists(): return []
    out=[]
    for r in read_wire(path):
        if r[7]!=41000 or not r[10]&ACK:continue
        if r[11]==0:out.append((r[0],kind,r[2],0,0))
        else:
            for i in range(r[11]):out.append((r[0],kind,r[2],r[12+2*i],r[13+2*i]))
    return out

class Tests(unittest.TestCase):
    def test_common_end_cohort_excludes_truncated_tail(self):
        ms=1_000_000
        tx=[(0,'J',100,12,0),(100*ms,'J',100,8,1),
            (450*ms,'J',104,4,2),(1400*ms,'J',108,4,1)]
        rx=[(250*ms,'F',100,4,0),(600*ms,'I',104,4,0),
            (1450*ms,'I',108,4,0)]
        result=analyze(tx,rx)['one_second_margin_cohort']
        self.assertEqual(result,{'observed_admitted_before_second_bytes':4,
            'observed_second_before_admission_bytes':4,'excluded_end_margin_bytes':4})
    def test_partial_and_fec_precedes_second(self):
        tx=[(0,'J',0xfffffff8,16,0),(100,'J',0xfffffff8,16,1),(300,'J',0xfffffff8,16,2)]
        rx=[(200,'F',0xfffffff8,4,0),(201,'I',0xfffffff8,4,0),(220,'I',0xfffffffc,4,0),(400,'I',0,8,0)]
        a=analyze(tx,rx);self.assertEqual(a['second_after_admission_pct'],50);self.assertEqual(a['counts']['second_after_fec_admission_bytes'],4);self.assertEqual(a['counts']['second_before_admission_bytes'],8)
    def test_sparse_new_origin_and_third_round_admission(self):
        tx=[(0,'J',0xfffffff8,8,0),(100,'J',0,8,1),(200,'J',0,8,2),(300,'J',0,8,3)]
        rx=[(150,'I',0,4,0),(250,'F',4,2,0),(350,'I',6,2,0)]
        a=analyze(tx,rx)['counts']
        self.assertEqual(a['second_before_admission_bytes'],4)
        self.assertEqual(a['third_plus_after_admission_bytes'],6)
        self.assertEqual(a['third_plus_after_fec_admission_bytes'],2)
        self.assertEqual(a['third_plus_before_admission_bytes'],2)
        self.assertNotIn('second_admitted_not_reported_bytes',a)
    def test_separate_wire_admission_and_ack_delays(self):
        ms=1_000_000
        tx=[(0,'J',10,10,0),(100*ms,'J',10,10,1),(475*ms,'J',10,10,2),
            (490*ms,'W',20,0,0),(491*ms,'L',20,0,0),(491*ms,'K',20,0,0)]
        rx=[(250*ms,'V',10,10,0),(310*ms,'I',10,10,0),
            (311*ms,'A',20,0,0),(312*ms,'B',20,0,0),
            (50*ms,'D',10,10,0)] # actual assembler rejection is not wire data
        x=analyze(tx,rx)
        self.assertEqual(x['first_to_second_repair_hist_bytes'],{'wire_pending':{'<400ms':10}})
        self.assertEqual(x['ack_path_hist_bytes']['ordinary_wire_to_admission'],{'<100ms':10})
        self.assertEqual(x['ack_path_hist_bytes']['second_to_wire'],{'<20ms':10})
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('directory',nargs='?');p.add_argument('--test',action='store_true');a=p.parse_args()
    if a.test:unittest.main(argv=['repair_timeline'])
    else:
        d=pathlib.Path(a.directory);print(json.dumps(analyze(list(read(d/'sender-events'))+wire_acks(d/'sender.bin','W'),list(read(d/'events'))+wire_acks(d/'receiver.bin','B')+wire_data(d/'receiver.bin')),indent=2))
