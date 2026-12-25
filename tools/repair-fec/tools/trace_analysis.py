#!/usr/bin/env python3
"""Analyse paired header-only traces from the isolated QTCP netns lab.
Counts exact byte coordinates despite different segment boundaries. A repeat
is not necessarily spurious: a receiver wire observation is not socket
admission, and a sender-side wire ACK may still be queued. Legacy optional
copies count as repeated ordinary-format packets; parity has separate flags.
"""
import argparse, collections, json, struct, pathlib, unittest
RECORD=struct.Struct('<QII7HBB8I')
SYN=2; ACK=16; URG=32

def read(path):
    raw=pathlib.Path(path).read_bytes()
    if len(raw)%RECORD.size: raise ValueError(f'misaligned trace: {path}')
    return list(RECORD.iter_unpack(raw))

# layout: ns seq ack payload iplen ipid src dst checksum win flags sack_n sacks...
def data(r):return r[6]==41000 and r[3]>0 and not (r[10]&URG and not r[10]&ACK)
def fec(r):return r[6]==41000 and r[3]>0 and bool(r[10]&URG) and not bool(r[10]&ACK)
def ident(r):return (r[1],r[2],r[3],r[5],r[6],r[7],r[8],r[9],r[10])
def analyze(tx,rx):
    syns={r[1] for r in tx if r[6]==41000 and r[10]&SYN}
    if len(syns)!=1:raise ValueError(f'expected one server sequence origin; got {len(syns)}')
    origin=(next(iter(syns))+1)&0xffffffff
    cv=lambda x:(x-origin)&0xffffffff
    data_tx=[r for r in tx if data(r)]
    maxend=max((cv(r[1])+r[3] for r in data_tx),default=0)
    if maxend>=2**31:raise ValueError('trace must be inside one TCP half-space')
    def bounds(r):
        lo=cv(r[1]);hi=lo+r[3];return (lo,hi) if hi<=maxend else None
    cut={0,maxend}
    for r in data_tx+[r for r in rx if data(r)]:
        b=bounds(r)
        if b:cut.update(b)
    for r in tx+rx:
        if r[7]!=41000 or not r[10]&ACK:continue
        ack=cv(r[2]);
        if ack<=maxend:cut.add(ack)
        for i in range(r[11]):
            lo,hi=cv(r[12+2*i]),cv(r[13+2*i]);
            if lo<hi<=maxend:cut.update((lo,hi))
    pts=sorted(cut);idx={v:i for i,v in enumerate(pts)};lens=[b-a for a,b in zip(pts,pts[1:])]
    sent=[0]*len(lens);received=bytearray(len(lens));acked=bytearray(len(lens));ack_hi=0
    counters=collections.Counter();packet_classes=collections.Counter();by_key=collections.defaultdict(list)
    received_at=[0]*len(lens);ack_at=[0]*len(lens);rx_ack_at=[0]*len(lens);rx_acked=bytearray(len(lens));rx_ack_hi=0;retry_ages=collections.Counter();ack_delays=collections.Counter();rx_ack_delays=collections.Counter();reverse_path_delays=collections.Counter()
    def hist(counter,ns,n):
        ms=ns/1e6
        bucket=next((f"<{k}ms" for k in (5,20,50,100,150,200,300,500,1000) if ms<k),">=1000ms")
        counter[bucket]+=n
    def ack_range(a,z,t,at_receiver=False):
        seen,times=(rx_acked,rx_ack_at) if at_receiver else (acked,ack_at)
        for i in range(a,z):
            if not seen[i]:seen[i]=1;times[i]=t
    # Capture timestamp order is shared across namespaces. For equal timestamps,
    # put TX before RX/ACK (do not invent an earlier receive observation).
    events=sorted([(r[0],0,r) for r in tx if data(r) or fec(r)]+[(r[0],1,r) for r in rx if data(r) or fec(r)]+[(r[0],2,r) for r in tx if r[7]==41000 and r[10]&ACK]+[(r[0],3,r) for r in rx if r[7]==41000 and r[10]&ACK],key=lambda e:(e[0],e[1]))
    rx_keys=collections.Counter(ident(r) for r in rx if data(r))
    for t,typ,r in events:
        if typ==2 or typ==3:
            ack=cv(r[2]);
            old=rx_ack_hi if typ==3 else ack_hi
            if ack<=maxend and ack>old:
                a,z=idx[old],idx[ack];ack_range(a,z,t,typ==3)
                if typ==3:rx_ack_hi=ack
                else:ack_hi=ack
            for i in range(r[11]):
                lo,hi=cv(r[12+2*i]),cv(r[13+2*i]);
                if lo<hi<=maxend:
                    a,z=idx[lo],idx[hi];ack_range(a,z,t,typ==3)
            continue
        if fec(r):
            counters['parity_tx_packets' if typ==0 else 'parity_rx_packets']+=1
            counters['parity_tx_ip_bytes' if typ==0 else 'parity_rx_ip_bytes']+=r[4]
            continue
        b=bounds(r)
        if not b:continue
        a,z=idx[b[0]],idx[b[1]]
        if typ==1:
            counters['ordinary_rx_packets']+=1
            counters['ordinary_rx_payload']+=r[3]
            for i in range(a,z):
                if received[i]:counters['duplicate_rx_payload']+=lens[i]
                else:received[i]=1;received_at[i]=t;counters['unique_rx_payload']+=lens[i]
            continue
        counters['ordinary_tx_packets']+=1;counters['ordinary_tx_payload']+=r[3];counters['ordinary_tx_ip_bytes']+=r[4]
        classes=set()
        for i in range(a,z):
            cls='new' if sent[i]==0 else ('first_retry' if sent[i]==1 else 'repeat_retry')
            classes.add(cls);n=lens[i];counters[cls+'_payload']+=n
            if sent[i]:
                if received[i]:
                    counters['retry_after_wire_receive']+=n
                    hist(retry_ages,t-received_at[i],n)
                    if t-received_at[i]>=150_000_000:counters['retry_after_receive_150ms']+=n
                    if t-received_at[i]>=300_000_000:counters['retry_after_receive_300ms']+=n
                if acked[i]:counters['retry_after_wire_ack']+=n
                if received[i] and not acked[i]:
                    counters['retry_after_receive_before_ack']+=n
                    if rx_acked[i]:
                        counters['retry_after_receiver_ack_sent']+=n
                        if t-rx_ack_at[i]>=150_000_000:counters['retry_after_receiver_ack_sent_150ms']+=n
                    else:counters['retry_before_receiver_ack_sent']+=n
            sent[i]+=1
        cls=next(iter(classes)) if len(classes)==1 else 'mixed'
        packet_classes[cls]+=1
        by_key[ident(r)].append(cls)
    # Exact matching keys have TCP checksum + IP ID + header coordinates.
    # If multiple identical transmissions lose some instances, assignment to
    # a particular attempt is ambiguous; report, never guess.
    matches=collections.Counter();ambiguous=0;unmatched_rx=0
    for key,classes in by_key.items():
        got=rx_keys.pop(key,0);total=len(classes)
        if got>total:unmatched_rx+=got-total;got=total
        if got==0 or got==total or len(set(classes))==1:
            if got==total:
                for c in classes:matches[c+'_delivered']+=1
            elif got==0:
                for c in classes:matches[c+'_not_observed']+=1
            else:matches[classes[0]+'_delivered']+=got;matches[classes[0]+'_not_observed']+=total-got
        else:ambiguous+=total
    unmatched_rx+=sum(rx_keys.values())
    for i,n in enumerate(lens):
        if received_at[i] and ack_at[i] and ack_at[i]>=received_at[i]:hist(ack_delays,ack_at[i]-received_at[i],n)
        if received_at[i] and rx_ack_at[i] and rx_ack_at[i]>=received_at[i]:hist(rx_ack_delays,rx_ack_at[i]-received_at[i],n)
        if rx_ack_at[i] and ack_at[i] and ack_at[i]>=rx_ack_at[i]:hist(reverse_path_delays,ack_at[i]-rx_ack_at[i],n)
    counters['trace_rx_missing_payload']=maxend-counters['unique_rx_payload']
    counters['trace_end_seq_offset']=maxend
    retry=counters['first_retry_payload']+counters['repeat_retry_payload']
    pct=lambda x,y:round(100*x/y,4) if y else None
    return {'counts':dict(counters),'ordinary_tx_packet_classes':dict(packet_classes),'matching':dict(matches),'ambiguous_tx_packet_matches':ambiguous,'unmatched_rx_packets':unmatched_rx,'retry_age_after_receive_bytes':dict(retry_ages),'receive_to_sender_ack_bytes':dict(ack_delays),'receive_to_receiver_ack_bytes':dict(rx_ack_delays),'receiver_ack_to_sender_ack_bytes':dict(reverse_path_delays),
            'percent':{'retry_over_unique':pct(retry,counters['new_payload']),'repeat_of_retry':pct(counters['repeat_retry_payload'],retry),'retry_after_wire_receive':pct(counters['retry_after_wire_receive'],retry),'retry_after_wire_ack':pct(counters['retry_after_wire_ack'],retry),'retry_after_recv_150ms':pct(counters['retry_after_receive_150ms'],retry),'retry_after_recv_300ms':pct(counters['retry_after_receive_300ms'],retry),'retry_after_receiver_ack_sent':pct(counters['retry_after_receiver_ack_sent'],retry),'retry_before_receiver_ack_sent':pct(counters['retry_before_receiver_ack_sent'],retry),'retry_after_receiver_ack_sent_150ms':pct(counters['retry_after_receiver_ack_sent_150ms'],retry),'parity_ip_over_unique':pct(counters['parity_tx_ip_bytes'],counters['new_payload'])}}

def rec(t,seq,payload,src=41000,dst=55555,flags=ACK,ack=0,ipid=1,checksum=1,sacks=()):
    sacks=tuple(a for s in sacks for a in s);return (t,seq,ack,payload,payload+40,ipid,src,dst,checksum,64,flags,len(sacks)//2,*sacks,*([0]*(8-len(sacks))))
class Tests(unittest.TestCase):
    def test_partial_overlap_and_wire_ack(self):
        syn=rec(0,99,0,flags=SYN|ACK)
        a=rec(10,100,10,ipid=2); b=rec(30,105,10,ipid=3);c=rec(40,100,5,ipid=4)
        got=rec(20,100,10,ipid=2); ack=rec(25,0,0,src=55555,dst=41000,ack=105)
        p=rec(50,12345,20,flags=URG,ipid=5)
        d=analyze([syn,a,b,c,p,ack],[got,p]);x=d['counts'];self.assertEqual(x['new_payload'],15);self.assertEqual(x['first_retry_payload'],10);self.assertEqual(x['retry_after_wire_receive'],10);self.assertEqual(x['retry_after_wire_ack'],5);self.assertEqual(x['parity_tx_packets'],1)
    def test_repeat_and_sequence_wrap(self):
        syn=rec(0,0xfffffff9,0,flags=SYN|ACK);a=rec(1,0xfffffffa,10,ipid=2);b=rec(2,0xfffffffa,10,ipid=3);c=rec(3,0xfffffffa,10,ipid=4);d=analyze([syn,a,b,c],[]);self.assertEqual(d['counts']['repeat_retry_payload'],10)
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('directory',nargs='?');p.add_argument('--test',action='store_true');a=p.parse_args()
    if a.test:unittest.main(argv=['trace_analysis'])
    else:
        directory=pathlib.Path(a.directory);print(json.dumps(analyze(read(directory/'sender.bin'),read(directory/'receiver.bin')),indent=2))
