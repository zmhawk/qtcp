import copy
from pathlib import Path
import tempfile
import tomllib
import types
import unittest
from tunnel import configs, fixture, quantile, reference_check, SCHEMA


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
    def test_pair_only_identical_raw_profiles(self):
        from compare import paired, chart
        import xml.etree.ElementTree as ET
        x={"schema":SCHEMA,"complete":True,"environment":{"cpu":"test"},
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


if __name__=="__main__":
    unittest.main()
