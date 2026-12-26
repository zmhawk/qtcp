#!/usr/bin/env python3
"""Compare matching bare-transport or EasyTier overlay trials; never mix profiles."""
import argparse
import hashlib
import json
import math
from html import escape
import statistics
from pathlib import Path


def device_loss_ok(run):
    """Reject lab-device loss above 0.1% per direction (or >10 for tiny samples).
    Keep protocol-local receive queue drops as measured implementation behavior.
    """
    links=run.get("netdev_stats",{})
    return bool(links) and all(not stats[d]["errors"] and
                               stats[d]["dropped"]<=max(10,(stats[d]["packets"]+stats[d]["dropped"])*.001)
                               for stats in links.values() for d in ("rx","tx"))


def compatible_reference_provenance(a, b):
    """A kernel payload run only uses qtcp's binary to read default capacities.
    Identical runner code permits reuse across qtcp revisions; paired() still
    verifies the environment, topology, actual buffers, settings and run data.
    Older records without a runner digest require identical source/binary.
    """
    left, right = a.get("benchmark_harness_sha256"), b.get("benchmark_harness_sha256")
    if left and right:
        return left == right
    # Audited legacy kernel reference. The exact reference record is bound
    # by a canonical digest and the later runner by its actual source hash.
    # The measured two-veth path, buffer setup and timestamps are unchanged;
    # the extra confirmation occurs only *after* the final measurement.
    # See docs/benchmarks/fec-send-cohort/README.md for the runner audit.
    if (left == "24683e5e84e88d67875326180705a23dfc0a28e082f6905e20e84a5f33ee7d0a"
            and not right
            and a.get("settings",{}).get("backend") == "direct-qtcp"
            and b.get("settings",{}).get("backend") == "tcp-brutal"
            and hashlib.sha256(json.dumps(b,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()).hexdigest()
                == "52807088a14b174dc0eb5a830753c7e92efa43a813aefd9f9eb9878174c97485"):
        return True
    return (a["source_commit"] == b["source_commit"] and
            a["binary_sha256"] == b["binary_sha256"])


def paired(a,b):
    if not a.get("complete") or not b.get("complete") or a["schema"] not in (1,2,3) or b["schema"] not in (1,2,3):
        raise ValueError("both results must be complete with a supported schema")
    # Schema 2 removes artificial kernel buffer forcing and adds host TCP
    # memory/netdev diagnostics. A schema-1 *qtcp* trial is unchanged by the
    # removal; allow it to pair with schema 2's default kernel only after
    # verifying the same fixture, topology, machine and source revision.
    mixed = a["schema"] != b["schema"]
    if mixed and not (a["schema"]==1 and b["schema"]==2 and
                      b["settings"].get("tuning","").startswith("kernel default autotuning;") and
                      a["source_commit"]==b["source_commit"]):
        raise ValueError("incompatible comparison schemas")
    x,y=a["settings"],b["settings"]
    pair=(x["backend"],y["backend"])
    et=pair==("et-qtcp","et-bbr")
    if not et and pair not in (("direct-qtcp","tcp-brutal"),("direct-qtcp","linux-bbr")):
        raise ValueError("expected raw qtcp vs kernel or EasyTier qtcp vs EasyTier BBR")
    if et:
        if a["schema"]!=3 or b["schema"]!=3 or x.get("rate_mbps")!="auto":
            raise ValueError("EasyTier comparison requires duration-based automatic profiles")
        for key in ("easytier_upstream","inner_tcp_cc","profile","diagnostics"):
            if x.get(key) is None or x.get(key)!=y.get(key):
                raise ValueError(f"mismatched EasyTier {key}")
        # Historical pairs with neither field remain renderable, but cannot
        # mix with the patched runtime or a different patch.
        if x.get("easytier_patch_sha256")!=y.get("easytier_patch_sha256"):
            raise ValueError("mismatched EasyTier patch")
        if x.get("profile")!="easytier-auto" or x.get("measurement")!="duration":
            raise ValueError("unexpected EasyTier profile")
    if a["schema"]==3 or b["schema"]==3:
        if a["schema"]!=3 or b["schema"]!=3:
            raise ValueError("duration/matched buffer schema cannot mix with legacy measurements")
        if (x.get("measurement")!=y.get("measurement") or
            x.get("warmup_seconds")!=y.get("warmup_seconds") or
            x.get("measure_seconds")!=y.get("measure_seconds") or
            not x.get("matched_buffers") or x["matched_buffers"]!=y.get("matched_buffers") or
            not compatible_reference_provenance(a,b)):
            raise ValueError("measurement mode, buffers or benchmark runner differ")
    for key in ("topology","rtt_ms","link_mtu","bottleneck_mbps","payload_mib",
                "rate_mbps","protocol","tls","cases","seeds"):
        if x[key]!=y[key]:
            raise ValueError(f"mismatched {key}")
    if x["native_gso"] or y["native_gso"]:
        raise ValueError("experimental Native GSO is not the default comparator profile")
    ae,be=a["environment"],b["environment"]
    if mixed:
        # Schema-1 raw qtcp does not use kernel TCP sockets for the payload.
        # Do not synthesize the host_tcp_mem_pages field for the old trial.
        be={k:v for k,v in be.items() if k!="host_tcp_mem_pages"}
    if ae!=be:
        raise ValueError("mismatched environment")
    if pair[1]=="linux-bbr" and x["rate_mbps"]!="auto":
        raise ValueError("BBR must be compared with automatic qtcp")
    if pair[1]=="tcp-brutal" and x["rate_mbps"]=="auto":
        raise ValueError("Brutal must be compared with fixed qtcp")
    aa={(r["case"],r["seed"]):r for r in a["runs"]}
    bb={(r["case"],r["seed"]):r for r in b["runs"]}
    if aa.keys()!=bb.keys() or set(aa)!={(c,s) for c in x["cases"] for s in x["seeds"]}:
        raise ValueError("mismatched case matrix")
    for key in aa:
        duration=x.get("measurement")=="duration"
        if a["schema"]==3:
            for run in (aa[key],bb[key]):
                if not device_loss_ok(run):
                    raise ValueError(f"material test-device loss or missing counters in {key}")
            if not aa[key].get("matched_buffers_verified") or not bb[key].get("matched_buffers_verified"):
                raise ValueError(f"actual buffers not verified in {key}")
            if bb[key].get("comparison_memory_pressure",True):
                raise ValueError(f"kernel memory pressure invalidates comparison in {key}")
            from tunnel import verify_matched_buffers,verify_duration_result,verify_et_kernel_state
            check=x["matched_buffers"]
            if et:
                q,k=aa[key],bb[key]
                if (not q.get("et_virtual_links") or q["et_virtual_links"]!=k.get("et_virtual_links")
                    or not q.get("et_virtual_mtu") or q["et_virtual_mtu"]!=k.get("et_virtual_mtu")
                    or not all(r.get("et_tun_stats") for r in (q,k))
                    or any("diagnostic_tun_txqueuelen" in r for r in (q,k))):
                    raise ValueError(f"mismatched or diagnostic EasyTier virtual links in {key}")
                if k.get("et_tcp_cc")!="bbr" or not q.get("native_gso_trains",{}).get("tx"):
                    raise ValueError("EasyTier default Native GSO or BBR not observed")
                verify_matched_buffers(q,check["tx_bytes"],check["rx_bytes"])
                for field in ("et_tcp_initial","et_tcp_final"):
                    states=k.get(field,[])
                    if len(states)!=2:raise ValueError("missing EasyTier outer socket state")
                    for state in states:
                        verify_et_kernel_state(state,"bbr",check["tx_bytes"],check["rx_bytes"])
                # Both overlay modes carry an inner TCP workload. Reject host
                # memory pressure, but preserve measured local TUN drops.
                if q.get("comparison_memory_pressure",True):
                    raise ValueError("EasyTier qtcp inner TCP memory pressure")
            else:
                for run in (aa[key],bb[key]):
                    verify_matched_buffers(run,check["tx_bytes"],check["rx_bytes"])
            for run in (aa[key],bb[key]):
                if duration:verify_duration_result(run,x["warmup_seconds"],x["measure_seconds"])
        fields=("loss_percent","jitter_ms","reorder_percent","verification","netdev_offloads")
        if not duration:fields+=("verified_bytes",)
        for field in fields:
            if aa[key][field]!=bb[key][field]:
                raise ValueError(f"mismatched {field} in {key}")
    return [{ "case":case, "qtcp_mbps":statistics.mean(aa[case,s]["body"]["mbps"] for s in x["seeds"]),
             "reference_mbps":statistics.mean(bb[case,s]["body"]["mbps"] for s in x["seeds"]),
             "qtcp_p999_ms":statistics.mean(aa[case,s]["p999_delivery_gap_ms"] for s in x["seeds"]),
             "reference_p999_ms":statistics.mean(bb[case,s]["p999_delivery_gap_ms"] for s in x["seeds"])}
            for case in x["cases"]]


def chart(rows,settings,reference):
    """One bar per protocol and impairment, using the same paired means."""
    labels={"clean":("无损伤",""),"loss":("10% 丢包",""),
            "harsh":("10% 丢包","5 ms 抖动 · 1% 乱序")}
    fixed=reference=="tcp-brutal"
    title=("固定速率：qtcp vs TCP Brutal" if fixed else
           "EasyTier 自动探速：qtcp vs Linux BBR" if reference=="et-bbr" else
           "自动探速：qtcp Smart Brutal vs Linux BBR")
    legends=("qtcp","TCP Brutal") if fixed else ("qtcp Smart Brutal","Linux BBR")
    peak=max(max(r["qtcp_mbps"],r["reference_mbps"]) for r in rows)
    nominal=settings["rate_mbps"] if fixed else settings["bottleneck_mbps"]
    unit=250 if fixed else 125
    scale=math.ceil(max(peak,nominal)/unit)*unit
    height=160+62*len(rows)
    out=[f'<svg xmlns="http://www.w3.org/2000/svg" width="930" height="{height}" viewBox="0 0 930 {height}" role="img" aria-labelledby="title desc">',
         f'<title id="title">{escape(title)}</title>',
         '<desc id="desc">有效实收吞吐（Mbps），每条柱为相同链路条件下两端协议的测量均值。</desc>',
         f'<rect x="0.5" y="0.5" width="929" height="{height-1}" rx="12" fill="#ffffff" stroke="#d3dbe6"/>',
         '<g font-family="system-ui,-apple-system,BlinkMacSystemFont,PingFang SC,Microsoft YaHei,Noto Sans CJK SC,sans-serif">']
    def txt(x,y,word,size=14,color="#243248",weight=400,align="start"):
        out.append(f'<text x="{x:.2f}" y="{y:.2f}" font-size="{size}" fill="{color}" font-weight="{weight}" text-anchor="{align}">{escape(str(word))}</text>')
    def rect(x,y,w,h,color):
        out.append(f'<rect x="{x:.2f}" y="{y:.2f}" width="{w:.2f}" height="{h:.2f}" rx="2" fill="{color}"/>')
    colors=("#1d64b5","#bb651b")
    txt(24,35,title,23,weight=700)
    window=(f'预热 {settings["warmup_seconds"]:g}s + 测量 {settings["measure_seconds"]:g}s' if settings.get("measurement")=="duration" else f'每轮 {settings["payload_mib"]/1024:g} GiB')
    txt(24,60,f'正向瓶颈 {settings["bottleneck_mbps"]} Mbps · RTT {settings["rtt_ms"]} ms · {window}',13,"#5c677a")
    for i,(label,color) in enumerate(zip(legends,colors)):
        rect(24+210*i,79,15,12,color)
        txt(47+210*i,90,label,14,weight=600)
    txt(901,90,"每条柱：实收均值",12,"#5c677a",align="end")
    for tick in range(0,scale+1,unit):
        x=200+610*tick/scale
        out.append(f'<line x1="{x:.2f}" y1="111" x2="{x:.2f}" y2="{height-47}" stroke="#d6dee9"/>')
        txt(x,height-24,tick,12,"#5c677a",align="middle")
    for i,row in enumerate(rows):
        y=116+62*i
        first,second=labels[row["case"]]
        txt(24,y+24 if not second else y+16,first,15,weight=600)
        if second:txt(24,y+35,second,12,"#5c677a")
        for j,key in enumerate(("qtcp_mbps","reference_mbps")):
            value=row[key]; width=610*value/scale
            rect(200,y+25*j,width,21,colors[j])
            txt(208+width,y+15+25*j,f"{value:.1f}",14,weight=600)
        if i<len(rows)-1:out.append(f'<line x1="24" x2="906" y1="{y+56}" y2="{y+56}" stroke="#e9edf3"/>')
    txt(906,height-24,"实收 Mbps",12,"#5c677a",align="end")
    return "\n".join(out+["</g>","</svg>",""])


if __name__ == "__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("qtcp",type=Path)
    p.add_argument("reference",type=Path)
    p.add_argument("--svg",type=Path,help="write a paired mean throughput chart")
    args=p.parse_args()
    a,b=json.loads(args.qtcp.read_text()),json.loads(args.reference.read_text())
    rows=paired(a,b)
    if args.svg:args.svg.write_text(chart(rows,a["settings"],b["settings"]["backend"]))
    print(json.dumps(rows,indent=2))
