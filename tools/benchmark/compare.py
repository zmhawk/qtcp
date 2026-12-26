#!/usr/bin/env python3
"""Compare matching bare-transport trials; never mix tunnel and raw scores."""
import argparse
import json
import statistics
from pathlib import Path


def paired(a,b):
    if not a.get("complete") or not b.get("complete") or a["schema"]!=b["schema"]:
        raise ValueError("both results must be complete, with the same schema")
    x,y=a["settings"],b["settings"]
    pair=(x["backend"],y["backend"])
    if pair not in (("direct-qtcp","tcp-brutal"),("direct-qtcp","linux-bbr")):
        raise ValueError("expected direct-qtcp then tcp-brutal or linux-bbr")
    for key in ("topology","rtt_ms","link_mtu","bottleneck_mbps","payload_mib",
                "rate_mbps","protocol","tls","cases","seeds"):
        if x[key]!=y[key]:
            raise ValueError(f"mismatched {key}")
    if x["native_gso"] or y["native_gso"]:
        raise ValueError("experimental Native GSO is not the default comparator profile")
    if a["environment"]!=b["environment"]:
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
        for field in ("loss_percent","jitter_ms","reorder_percent","verified_bytes","verification","netdev_offloads"):
            if aa[key][field]!=bb[key][field]:
                raise ValueError(f"mismatched {field} in {key}")
    return [{ "case":case, "qtcp_mbps":statistics.mean(aa[case,s]["body"]["mbps"] for s in x["seeds"]),
             "reference_mbps":statistics.mean(bb[case,s]["body"]["mbps"] for s in x["seeds"]),
             "qtcp_p999_ms":statistics.mean(aa[case,s]["p999_delivery_gap_ms"] for s in x["seeds"]),
             "reference_p999_ms":statistics.mean(bb[case,s]["p999_delivery_gap_ms"] for s in x["seeds"])}
            for case in x["cases"]]


if __name__ == "__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("qtcp",type=Path)
    p.add_argument("reference",type=Path)
    args=p.parse_args()
    print(json.dumps(paired(json.loads(args.qtcp.read_text()),json.loads(args.reference.read_text())),indent=2))
