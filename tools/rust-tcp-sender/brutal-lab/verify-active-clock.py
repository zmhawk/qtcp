#!/usr/bin/env python3
"""Paired BBR Next clock check on the regular active sender and Linux BBR."""
import argparse
import json
from pathlib import Path
from statistics import median


def report(run, label, loss, seed):
    name = "linux-bbr" if label=="kernel" else f"bbr-controlled-next-clock-{label}"
    base = run / f"{name}-{loss}-{seed}"
    def read(suffix):
        return json.loads(base.with_suffix(suffix).read_text())
    assert all(x == 0 for x in read(".status").values())
    rx, tx = read(".rx"), read(".tx")
    assert rx["complete_sample"] and rx["checked_bytes"]>0 and rx["steady_mbps"]>0
    row={"goodput_mbps":rx["steady_mbps"], "bytes_verified":rx["checked_bytes"],
         "gaps_ge_500ms":rx["delivery_gaps"]["ge_500ms"],
         "last_second_mbps":rx["bins_mbps"][-1]}
    if label=="kernel":
        assert tx["sent"]>=rx["checked_bytes"]
        row["kernel_retransmissions"]=tx["retransmissions"]
        return row
    assert tx["bbr_profile"] == "Next" and not tx["packet_socket_drops"]
    trace=[x for x in tx["trace"] if 2<=x["T"]<=len(rx["bins_mbps"]) and "bbr" in x]
    assert len(trace)>=15
    first,last=trace[0],trace[-1]
    s=max(1,last["mono_us"]-first["mono_us"])
    p0,p1=first["pacing_clock"],last["pacing_clock"]
    q0,q1=first["pacing"],last["pacing"]
    row.update(
        pacing_target_mbps=median(x["bbr"][4] for x in trace)/1e6,
        pacing_wire_mbps=8*(q1[1]-q0[1])/s,
        clock_discard_share=(p1[1]-p0[1])/s,
        window_open_pct=100*sum(bool(x["tx_credit"][2] and x["tx_credit"][3]) for x in trace)/len(trace),
        pacing_wait_pct=100*(last["wait_us"][4]-first["wait_us"][4])/s,
        cpu_fraction=(last["CPU"]-first["CPU"])*1e6/s,
        est_mbps=median(x["bbr"][1] for x in trace)/1e6,
    )
    return row


if __name__=="__main__":
    ap=argparse.ArgumentParser()
    ap.add_argument("evidence",type=Path)
    a=ap.parse_args()
    res={}
    for prefix,label,loss in (("a","40ms-40mbps-clean",0),("b","300ms-120mbps-loss2",2)):
        table=res[label]={}
        for mode in ("kernel","stock","bounded","batch"):
            rows=[report(a.evidence/f"{prefix}{i}",mode,loss,seed)
                  for i,seed in ((1,9271),(2,9277))]
            metrics={k:median(x[k] for x in rows) for k in rows[0]}
            table[mode]={"runs":rows,"median":metrics}
        for mode in ("stock","bounded","batch"):
            table[mode]["pct_kernel"] = 100*table[mode]["median"]["goodput_mbps"]/table["kernel"]["median"]["goodput_mbps"]
    if (a.evidence/"high-long").is_dir():
        # Keep a longer third seed as its own check; do not combine it
        # statistically with runs measured over a different interval.
        ext=res["300ms-120mbps-loss2-long-check"]={}
        for mode in ("kernel","stock","bounded","batch"):
            ext[mode]=report(a.evidence/"high-long",mode,2,9301)
        for mode in ("stock","bounded","batch"):
            ext[mode]["pct_kernel"]=100*ext[mode]["goodput_mbps"]/ext["kernel"]["goodput_mbps"]
    print(json.dumps(res,indent=2))
