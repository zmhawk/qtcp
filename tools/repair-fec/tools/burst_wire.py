#!/usr/bin/env python3
"""Correlate late repair intervals with forward-only NIC headers.

Ordinary packet matches require exact stable header identity and unique
candidate within the test path. No payload, no reconstruction of stream.
Receiver status is packet observation, not socket admission.
"""
import argparse, bisect, collections, json, pathlib, struct
from repair_timeline import read

RECORD=struct.Struct('<QII7HBB')
def packets(path):
    raw=path.read_bytes()
    if len(raw)%RECORD.size: raise ValueError('truncated wire metadata')
    return RECORD.iter_unpack(raw)

def key(r):
    # checksum survives forwarding; IP header checksum/TTL do not.
    return tuple(r[1:4])+tuple(r[5:11])

def analyze(directory):
    a=json.loads((directory/'joint-analysis.json').read_text())
    origin=next(s for _,k,s,n,r in read(directory/'sender-events') if k=='J' and r==0)
    cv=lambda s:(s-origin)&0xffffffff
    reverse=next((s for _,k,s,n,r in read(directory/'events') if k=='J' and r==0),None) if (directory/'events').exists() else None
    detail=a['detail']; points=sorted({d['seq'] for d in detail})
    # For sparse missing intervals track only candidate packets covering
    # their start; require whole interval coverage before classifying.
    tx=collections.defaultdict(list); rx=collections.defaultdict(list)
    for name,store in [('sender.bin',tx),('receiver.bin',rx)]:
        ack_high=0
        for r in packets(directory/name):
            if r[6]!=41000 or r[3]==0 or (r[10]&0x30)==0x20: continue
            ack=(r[2]-reverse)&0xffffffff if reverse is not None else None
            if ack is not None and ack<2**31:ack_high=max(ack_high,ack)
            stale=ack is not None and ack<ack_high
            start=cv(r[1]);end=start+r[3]
            for x in points[bisect.bisect_left(points,start):bisect.bisect_left(points,end)]:
                store[x].append((r[0],end,key(r),stale))
    totals=collections.Counter(); phases=collections.Counter(); old_ack=collections.Counter(); table=[]
    for d in detail:
        x=d['seq']; n=d['bytes']; first=d['first_ns']; deadline=d['second_ns']
        if first is None: continue
        ts=[r for r in tx[x] if r[1]>=x+n]
        rs=[r for r in rx[x] if r[1]>=x+n]
        # Exact first attempt device acceptance can precede actual interface
        # send (deferred batch), so include 1ms clock tolerance at first and exclude 1ms before second
        # (second device acceptance can occur after the actual interface send). When multiple
        # sends appear before second, report ambiguity rather than select.
        candidates=[r for r in ts if first-1_000_000<=r[0]<deadline-1_000_000]
        before=[r for r in rs if r[0]<deadline]
        matching=[]
        for sent in candidates:
            got=[r for r in rs if r[2]==sent[2] and r[0]>=sent[0]]
            same=[r for r in ts if r[2]==sent[2]]
            if len(got)==1 and len(same)==1: matching.append((sent,got[0]))
        if before:
            if reverse is None: old_ack['unknown']+=n
            elif all(r[3] for r in before): old_ack['all_acks_below_prior_observed_ack']+=n
            elif any(r[3] for r in before): old_ack['mixed']+=n
            else:old_ack['no_old_ack_evidence']+=n
            reason='wire_arrived_before_second_not_admitted'
        elif not candidates:
            reason='no_forward_send_before_second'
        elif len(candidates)>1:
            reason='multiple_forward_candidates'
        elif matching:
            reason='matching_first_arrived_after_second'
        elif any(r[2]==candidates[0][2] for r in rs):
            reason='ambiguous_identity'
        else:
            reason='first_wire_send_no_matching_receive'
        totals[reason]+=n
        phases[d['joint'],reason]+=n
        t=d.copy()
        t.update(wire_reason=reason,tx_after_first_ms=[(r[0]-first)/1e6 for r in candidates],
                 rx_before_second_ms=[(deadline-r[0])/1e6 for r in before],
                 matched_forward_ms=[(r[0]-s[0])/1e6 for s,r in matching],
                 first_rx_after_second_ms=min(((r[0]-deadline)/1e6 for r in rs if r[0]>=deadline),default=None))
        table.append(t)
    return dict(total_bytes=sum(totals.values()),wire_classification=dict(totals),
                joint_wire={f'{a}/{b}':n for (a,b),n in phases.items()},wire_before_second_reverse_ack=dict(old_ack),detail=table)

def test():
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        p=pathlib.Path(tmp)
        p.joinpath('sender-events').write_text('0 J 100 4 0\n')
        rows=[dict(seq=i*4,bytes=4,first_ns=100_000_000,second_ns=450_000_000,joint='test') for i in range(4)]
        p.joinpath('joint-analysis.json').write_text(json.dumps({'detail':rows}))
        def rec(t,seq,ipid):
            return RECORD.pack(t,seq,0,4,44,ipid,41000,55555,5,64,16,0)
        # prior observed, delayed path, no matching receive, no send.
        p.joinpath('sender.bin').write_bytes(b''.join(rec(101_000_000,100+i*4,i+1) for i in range(3)))
        p.joinpath('receiver.bin').write_bytes(rec(251_000_000,100,1)+rec(500_000_000,104,2))
        assert analyze(p)['wire_classification']=={
            'wire_arrived_before_second_not_admitted':4,
            'matching_first_arrived_after_second':4,
            'first_wire_send_no_matching_receive':4,
            'no_forward_send_before_second':4,
        }

if __name__=='__main__':
    import sys
    if '--test' in sys.argv: test(); print('4 synthetic packet-path cases passed'); sys.exit(0)
    p=argparse.ArgumentParser();p.add_argument('directory',type=pathlib.Path);args=p.parse_args()
    print(json.dumps(analyze(args.directory),indent=2))
