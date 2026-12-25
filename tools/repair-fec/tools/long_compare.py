#!/usr/bin/env python3
"""Comparable isolated single-flow benchmark logs. Application SHA and
size are verified by the generator; counters from diagnostics are last
periodic snapshots, not exact final packet identities."""
import argparse,json,pathlib,re

def parse(text):
    verified=re.findall(r'^\{"verified_bytes"[^\n]+$',text,re.M)
    if len(verified)!=1:raise ValueError('missing/ambiguous verified transfer')
    result=json.loads(verified[0]);body=result['body']
    tail=json.loads(re.search(r'^TAIL (.+)$',text,re.M)[1])
    if '=== client diagnostics ===' not in text:raise ValueError('missing receiver diagnostics')
    tx,rx=text.split('=== client diagnostics ===',1)
    def last_json(label,side):
        v=re.findall(r'^'+re.escape(label)+r'\s*(.+)$',side,re.M)
        return json.loads(v[-1]) if v else None
    def wire(iface):
        m=re.findall(r'^qdisc netem [^\n]* dev '+iface+r' [^\n]*\n Sent (\d+) bytes (\d+) pkt',text,re.M)
        if not m:return None
        return dict(bytes=int(m[-1][0]),packets=int(m[-1][1]))
    def drops(side):
        d=re.findall(r'LinuxPacketRxQueueStats \{ buffer_bytes: (\d+), packets: (\d+), dropped: (\d+) \}',side)
        return max((int(x[2]) for x in d),default=None)
    h=last_json('RX-HOL',rx)
    rounds=last_json('REPAIR-ROUNDS',tx)
    forward=wire('mj');reverse=wire('rs')
    return dict(bytes=result['verified_bytes'],body_mbps=body['mbps'],
        full_mbps=result['full']['mbps'],steady=result.get('steady_10_60'),steady_10_end=result.get('steady_10_to_end'),
        tx_cpu_gib=body['tx_cpu_seconds_per_gib'],rx_cpu_gib=body['rx_cpu_seconds_per_gib'],
        p95_ms=tail['p95_ms'],p99_ms=tail['p99_ms'],p999_ms=tail['p999_ms'],max_ms=tail['max_ms'],
        first_64k_ms=tail['first_64k_ms'],counts=tail['counts_ge_ms'],sum_stalls_ms=tail['sum_stall_ge_ms'],
        hol_max_ms=max(x[2] for x in h)/1000 if h else None,
        hol_ge300=sum(x[7] for x in h) if h else None,hol_ge600=sum(x[9] for x in h) if h else None,
        ordinary_dispatch_counts=rounds[0] if rounds else None,ordinary_dispatch_bytes=rounds[1] if rounds else None,
        forward_wire=forward,reverse_wire=reverse,forward_wire_ratio=forward['bytes']/result['verified_bytes'] if forward else None,
        tx_drop=drops(tx),rx_drop=drops(rx),
        fec_tx=last_json('FEC-STATS parity_copy_wire_rx_recovered=',tx),
        fec_rx=last_json('FEC-STATS parity_copy_wire_rx_recovered=',rx))

def analyze(root,seeds=(9271,9272)):
    out={}
    for seed in seeds:
        out[str(seed)]={}
        for mode in ('base','fec'):
            p=root/f'{seed}-{mode}'/'run.log'
            if p.exists():out[str(seed)][mode]=parse(p.read_text())
        values=list(out[str(seed)].values())
        if len(values)==2 and values[0]['bytes']!=values[1]['bytes']:raise ValueError('mismatched verified sizes')
    return out

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('directory',type=pathlib.Path);a=p.parse_args()
    print(json.dumps(analyze(a.directory),indent=2))
