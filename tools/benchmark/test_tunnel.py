import copy
import contextlib
import io
import socket
import threading
import time
from unittest.mock import patch
from pathlib import Path
import tempfile
import tomllib
import types
import unittest
from tunnel import easytier_configs, configs, fixture, quantile, reference_check, SCHEMA, CHUNK, duration_block, duration_serve, duration_receive, verify_duration_result, verify_matched_buffers


class BenchmarkProfileTests(unittest.TestCase):
    def test_production_profile_inherits_real_tunnel_defaults(self):
        with tempfile.TemporaryDirectory() as path:
            work = Path(path)
            for side in ("server", "client"):
                (work / side).mkdir()
            args = types.SimpleNamespace(rate="1000", protocol="h2", native_gso=False)
            configs(work, args, "a"*64, "server-fp", "client-fp")
            server, client = [tomllib.loads((work / side / "qtcp.toml").read_text()) for side in ("server","client")]
            for cfg in (server,client):
                self.assertEqual(cfg["defaults"],{"fec_key":"a"*64,"rate_mbps":1000})
            self.assertEqual(server["listen"],{"protocol":"h2","port":41000,"interface":"eth0"})
            self.assertEqual(client["peers"]["benchmark"]["tls"],{"server_fingerprint":"server-fp"})
            self.assertEqual(server["clients"]["benchmark"]["fingerprint"],"client-fp")
            args.rate="auto"
            configs(work,args,"a"*64,"server-fp","client-fp")
            self.assertEqual(tomllib.loads((work/"server"/"qtcp.toml").read_text())["defaults"],{"fec_key":"a"*64})
            args.native_gso=True
            configs(work,args,"a"*64,"server-fp","client-fp")
            cfg=tomllib.loads((work/"server"/"qtcp.toml").read_text())
            self.assertIn("peer",cfg["listen"])

    def test_easytier_comparison_switches_only_outer_transport(self):
        with tempfile.TemporaryDirectory() as path:
            work=Path(path)
            for side in ("server","client"):
                (work/side).mkdir()
            qtcp=types.SimpleNamespace(backend="et-qtcp")
            easytier_configs(work,qtcp)
            q=[tomllib.loads((work/side/"et.toml").read_text()) for side in ("server","client")]
            self.assertEqual(q[0]["listeners"],["qtcp://192.0.2.2:41000"])
            self.assertEqual(q[1]["listeners"],[])
            self.assertEqual(q[1]["peer"],[{"uri":"qtcp://192.0.2.2:41000"}])
            self.assertEqual(q[0]["network_identity"],q[1]["network_identity"])
            self.assertFalse((work/"server"/"links.toml").exists())
            easytier_configs(work,types.SimpleNamespace(backend="et-bbr"))
            k=[tomllib.loads((work/side/"et.toml").read_text()) for side in ("server","client")]
            self.assertEqual(k[0]["listeners"],["tcp://192.0.2.2:41000"])
            self.assertEqual(k[1]["peer"],[{"uri":"tcp://192.0.2.2:41000"}])
            for a,b in zip(q,k):
                for key in ("ipv4","flags","secure_mode"):
                    self.assertEqual(a[key],b[key])

    def test_reference_rejects_mismatched_profiles_or_environment(self):
        old={"schema":SCHEMA,"settings":{"profile":"production-defaults"},"environment":{"kernel":"test"},
             "complete":True,"runs":[{"case":"harsh","seed":9271,"body":{"mbps":100},"netdev_offloads":{"sender":{"gso":"on"}}}]}
        new=copy.deepcopy(old)
        new["runs"][0]["body"]["mbps"]=89
        self.assertFalse(reference_check(new,old,10)[0]["pass"])
        new["runs"][0]["body"]["mbps"]=91
        self.assertTrue(reference_check(new,old,10)[0]["pass"])
        new["settings"]["profile"]="experimental-native-gso"
        with self.assertRaises(ValueError): reference_check(new,old,10)
        new=copy.deepcopy(old)
        new["environment"]["kernel"]="other"
        with self.assertRaises(ValueError): reference_check(new,old,10)
        new=copy.deepcopy(old)
        new["runs"][0]["netdev_offloads"]["sender"]["gso"]="off"
        with self.assertRaises(ValueError): reference_check(new,old,10)
        new=copy.deepcopy(old)
        new["runs"][0]["seed"]=9272
        with self.assertRaises(ValueError): reference_check(new,old,10)

    def test_fixture_quantiles(self):
        blocks=fixture()
        self.assertEqual(len(set(blocks)),64)
        self.assertTrue(all(len(block)==65536-8 for block in blocks))
        self.assertEqual(quantile([1,2,3,4],.999),4)


class PairTests(unittest.TestCase):
    def test_reference_provenance_reuses_unchanged_runner_across_qtcp_versions(self):
        from compare import compatible_reference_provenance
        old={"source_commit":"old","binary_sha256":"old-bin"}
        new={"source_commit":"new","binary_sha256":"new-bin"}
        self.assertFalse(compatible_reference_provenance(old,new))
        self.assertTrue(compatible_reference_provenance(old,old))
        old["benchmark_harness_sha256"]=new["benchmark_harness_sha256"]="same-script"
        self.assertTrue(compatible_reference_provenance(old,new))
        new["benchmark_harness_sha256"]="changed-script"
        self.assertFalse(compatible_reference_provenance(old,new))

    def test_audited_historical_reference_bound_to_exact_record(self):
        import json
        from compare import compatible_reference_provenance, paired
        base=Path(__file__).resolve().parents[2]/"docs"/"benchmarks"
        new=json.loads((base/"fec-send-cohort"/"fixed.json").read_text())
        old=json.loads((base/"2026-12-26-tcp-brutal-fixed.json").read_text())
        self.assertTrue(compatible_reference_provenance(new,old))
        self.assertEqual(len(paired(new,old)),3)
        changed=copy.deepcopy(old)
        changed["runs"][0]["body"]["mbps"]+=1
        self.assertFalse(compatible_reference_provenance(new,changed))
        changed=copy.deepcopy(new)
        changed["benchmark_harness_sha256"]="unknown"
        self.assertFalse(compatible_reference_provenance(changed,old))

    def test_pair_easytier_only_identical_overlay_and_real_outer_bbr(self):
        import json
        from compare import paired
        base=Path(__file__).resolve().parents[2]/"docs"/"benchmarks"/"fec-send-cohort"
        q=json.loads((base/"fixed.json").read_text())
        q["settings"].update(backend="et-qtcp", rate_mbps="auto", profile="easytier-auto",
                             protocol="EasyTier virtual IPv4 TCP",tls="EasyTier secure mode and encryption",
                             easytier_upstream="pinned",inner_tcp_cc="cubic",diagnostics="QTCP_TX_STATS=1")
        q["benchmark_harness_sha256"]="same-test"
        for r in q["runs"]:
            r.update(et_virtual_links=[{"mtu":1352,"txqlen":500,"qdisc":"fq_codel"}]*2,
                     et_virtual_mtu=[1352,1352], et_tun_stats={"1":{},"2":{}},
                     comparison_memory_pressure=False)
        k=copy.deepcopy(q)
        k["settings"]["backend"]="et-bbr"
        check=q["settings"]["matched_buffers"]
        state=f"ESTAB 0 0 skmem:(r0,rb{2*check['rx_bytes']},t0,tb{2*check['tx_bytes']}) bbr wscale:14,14"
        for r in k["runs"]:
            r.update(et_tcp_initial=[state,state],et_tcp_final=[state,state],et_tcp_cc="bbr")
        self.assertEqual(len(paired(q,k)),3)
        q["settings"]["easytier_patch_sha256"]="a"*64
        with self.assertRaises(ValueError):paired(q,k)
        k["settings"]["easytier_patch_sha256"]="b"*64
        with self.assertRaises(ValueError):paired(q,k)
        k["settings"]["easytier_patch_sha256"]="a"*64
        self.assertEqual(len(paired(q,k)),3)
        k["runs"][0]["et_virtual_links"][0]["txqlen"]=4096
        with self.assertRaises(ValueError):paired(q,k)
        k=copy.deepcopy(q)
        k["settings"]["backend"]="et-cubic-smoke"
        with self.assertRaises(ValueError):paired(q,k)

    def test_pair_only_identical_raw_profiles(self):
        from compare import paired, chart
        import xml.etree.ElementTree as ET
        x={"schema":2,"complete":True,"environment":{"cpu":"test"},
           "settings":{"backend":"direct-qtcp","topology":"one","rtt_ms":300,"link_mtu":1500,
                       "bottleneck_mbps":2000,"payload_mib":2048,"rate_mbps":1000,
                       "protocol":"bare","tls":"none","cases":["clean"],"seeds":[9271],
                       "native_gso":False},
           "runs":[{"case":"clean","seed":9271,"loss_percent":0,"jitter_ms":0,"reorder_percent":0,
                    "verified_bytes":2147483648,"verification":"exact","netdev_offloads":{},
                    "body":{"mbps":800},"p999_delivery_gap_ms":5}]}
        y=copy.deepcopy(x)
        y["settings"]["backend"]="tcp-brutal"
        y["runs"][0]["body"]["mbps"]=700
        rows=paired(x,y)
        self.assertEqual(rows[0]["reference_mbps"],700)
        rendered=ET.fromstring(chart(rows,x["settings"],"tcp-brutal"))
        ns={"svg":"http://www.w3.org/2000/svg"}
        self.assertEqual(len(rendered.findall(".//svg:rect",ns)),5) # background, legend, two bars
        self.assertIn("700.0",[e.text for e in rendered.findall(".//svg:text",ns)])
        y["settings"]["rate_mbps"]=900
        with self.assertRaises(ValueError):paired(x,y)
        y["settings"]["rate_mbps"]=1000
        y["settings"]["backend"]="tunnel"
        with self.assertRaises(ValueError):paired(x,y)
        y["settings"]["backend"]="tcp-brutal"
        x["schema"]=1
        x["source_commit"]=y["source_commit"]="same"
        y["environment"]["host_tcp_mem_pages"]=[21057,28079,42114]
        y["settings"]["tuning"]="kernel default autotuning; TCP_NODELAY"
        self.assertEqual(paired(x,y)[0]["reference_mbps"],700)
        y["source_commit"]="different"
        with self.assertRaises(ValueError):paired(x,y)


class DurationTests(unittest.TestCase):
    @staticmethod
    def snapshot(total,*_):
        now=time.monotonic()
        return (now,total,0,0,0)

    def test_duration_protocol_verifies_drain_and_partial_boundaries(self):
        blob=b"".join(i.to_bytes(8,"big")+b for i,b in enumerate(fixture()[:2]))
        a,b=socket.socketpair()
        a.settimeout(3);b.settimeout(3)
        errors=[]
        def server():
            try:
                with a:duration_serve(a,blob)
            except BaseException as exc:errors.append(exc)
        thread=threading.Thread(target=server)
        thread.start()
        with b, patch("tunnel.snap",self.snapshot),patch("tunnel.rss",lambda _:0),patch("tunnel.os.sysconf",lambda _:100),contextlib.redirect_stdout(io.StringIO()):
            result=duration_receive(b,blob,.02,.05,1,2,self.snapshot(0))
        thread.join(3)
        self.assertFalse(thread.is_alive())
        self.assertFalse(errors)
        verify_duration_result(result,.02,.05)
        self.assertGreater(result["body"]["bytes"],0)
        self.assertGreaterEqual(result["duration"]["drain_bytes"],0)
        self.assertEqual(result["verified_bytes"]%CHUNK,0)
        invalid=copy.deepcopy(result)
        invalid["measurement_window_complete"]=False
        with self.assertRaises(RuntimeError):verify_duration_result(invalid,.02,.05)

    def test_duration_rejects_premature_eof(self):
        blob=b"".join(i.to_bytes(8,"big")+b for i,b in enumerate(fixture()[:2]))
        a,b=socket.socketpair()
        def server():
            with a:
                a.recv(1)
                a.sendall(duration_block(blob,0)[:CHUNK//2])
        thread=threading.Thread(target=server);thread.start()
        with b,patch("tunnel.snap",self.snapshot),patch("tunnel.rss",lambda _:0):
            with self.assertRaisesRegex(RuntimeError,"premature EOF"):
                duration_receive(b,blob,.1,.1,1,2,self.snapshot(0))
        thread.join(3)

    def test_matched_buffer_checks_actual_values(self):
        tx,rx=128*1024**2,256*1024**2
        q={"qtcp_buffers":{role:{"tx_bytes":tx,"rx_bytes":rx} for role in ("tx","rx")}}
        verify_matched_buffers(q,tx,rx)
        self.assertTrue(q["matched_buffers_verified"])
        k={role:{"tx_accounted_bytes":2*tx,"rx_accounted_bytes":2*rx,"rx_window_clamp_bytes":rx}
           for role in ("kernel_tx_buffers","kernel_tx_buffers_initial","kernel_rx_buffers","kernel_rx_buffers_initial")}
        verify_matched_buffers(k,tx,rx)
        k["kernel_rx_buffers"]["rx_window_clamp_bytes"]=rx+rx//4
        verify_matched_buffers(k,tx,rx) # Linux can evolve its clamp after establishment.
        k["kernel_rx_buffers_initial"]["rx_window_clamp_bytes"]+=1
        with self.assertRaises(RuntimeError):verify_matched_buffers(k,tx,rx)
        k["kernel_rx_buffers_initial"]["rx_window_clamp_bytes"]=rx
        k["kernel_rx_buffers"]["rx_accounted_bytes"]//=2
        with self.assertRaises(RuntimeError):verify_matched_buffers(k,tx,rx)


if __name__=="__main__":
    unittest.main()
