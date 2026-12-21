import json, statistics, sys
from pathlib import Path

root = Path(sys.argv[1])
report = {"fixture":"Sandbox single-vCPU dual-veth; sender target and link each 100 Mbps; 300 ms RTT; forward IID loss; 1800 packet queue; offloads disabled",
          "shared_rust_settings":{"resident_payload_budget_mib":8,"rack_record_budget":32768,"assembler_segments":512,"irrevocable_sack":True},
          "units":{"cpu_pct":"one core = 100%","ppoll_seconds":"overlapping conditions at entry, sender seconds 2–8","goodput":"receiver seconds 2–8"},
          "notes":["Linux-to-Linux is a contextual baseline; all window A/B comparisons are Rust-to-Rust.","Shared netem seeds do not lock individual TCP sequence losses.","RX-window waits require pending unsent bytes; small recorded values do not establish absence of receive-window pressure."],
          "runs":[]}
for path in sorted(root.glob('*/*.status')):
    seed, span, rx_window, tagloss = path.parent.name.split('-', 3)
    lane, sep, prefill = tagloss.partition("-prefill")
    mode, loss = lane.rsplit("-", 1)
    status = json.loads(path.read_text())
    row = {"seed":int(seed),"forward_loss_pct":int(loss),"mode":mode,"tx_span_mib":int(span) if mode.startswith("rust") else None,
           "rx_window_mib":int(rx_window) if mode.startswith("rust") else None,
           "prefill_cap_kib":int(prefill) if sep else None,"status":status}
    for ext in ('.rx','.tx'):
        try:
            obj=json.loads(path.with_suffix(ext).read_text())
        except (ValueError, FileNotFoundError):
            continue
        if ext == '.rx':
            row["receiver"]=obj
        elif 'trace' in obj:
            rows=[x for x in obj['trace'] if 2 <= x['T'] < 8]
            if len(rows)>=2:
                a,b=rows[0],rows[-1]
                dt=b['T']-a['T']
                def diffs(k):
                    return [round((y-x)/1e6,4) for x,y in zip(a[k],b[k])]
                ws=diffs('wait_us')
                ss=diffs('sparse_wait_us')
                full = [x['tx_credit'][1]/2**20 for x in rows if x.get('sparse_gate', [[-1]])[0][0] == 0]
                row["sender"]={"sample_seconds":round(dt,4),"cpu_pct":round(100*(b['CPU']-a['CPU'])/dt,2),
                               "host_busy_pct":round(100*(b["Busy"]-a["Busy"])/max(1,b["Total"]-a["Total"]),2),
                               "ppoll_seconds":dict(zip(["physical_full","logical_full","repair_pending","repair_pending_with_other_credit"],ss))|
                                   {"receive_window_no_credit_with_unsent":round(ws[1]+ws[3],4)},
                               "seconds_with_zero_receive_window_credit_sampled":round(dt*sum(x['tx_credit'][3]==0 for x in rows)/len(rows),4),
                               "max_logical_tx_span_mib_sampled":round(max(x['tx_credit'][0]+x['tx_credit'][1] for x in rows)/2**20,3),
                               "max_time_since_latest_head_send_ms_sampled":round(max((x["head"][0] for x in rows if x.get("head")), default=0)/1000,2),
                               "samples_at_full_resident_budget":len(full),"median_unsent_mib_while_full":round(statistics.median(full),3) if full else None,
                               "pss_kib_peak_sampled":max(x["PSS"] for x in rows),
                               "pss_kib_end":obj['last']['PSS'],"sparse_tx":obj['sparse_tx'],
                               "packet_socket_drops":obj['packet_socket_drops'],"rack_fallback":obj['mature'][6],
                               "rack_rto":obj['rack_rto'],"rack_late_retries":obj['rack_late_retries']}
    try:
        row['qdisc']=json.loads(path.with_suffix('.tc').read_text())[0]
    except (ValueError,FileNotFoundError,IndexError):
        pass
    report["runs"].append(row)
baselines={(r["seed"],r["forward_loss_pct"]):r["receiver"]["steady_mbps"] for r in report["runs"]
           if r["mode"]=="linux-bbr" and not any(r["status"].values())}
for row in report["runs"]:
    baseline=baselines.get((row["seed"],row["forward_loss_pct"]))
    if baseline and "receiver" in row and not any(row["status"].values()):
        row["percent_of_paired_linux_bbr"]=round(100*row["receiver"]["steady_mbps"]/baseline,1)
print(json.dumps(report,indent=2))
