#!/bin/sh
set -eu
# Run only in an isolated privileged container with --network none.
# Do not run this network-namespace test in a production namespace.
test "$(id -u)" = 0
test "$(ip -o link show | wc -l | tr -d ' ')" = 1
test -z "$(ip netns list)"
bin=${QTCP_BIN:-/qtcp}
test -x "$bin"
mode=${1:-direct}
case "$mode" in direct|fallback|mixed) ;; *) echo 'usage: nat-smoke.sh [direct|fallback|mixed]' >&2; exit 2;; esac
d=$(mktemp -d)
pa= pb= pr= ps= ph=
cleanup() {
 for p in "$pa" "$pb" "$pr" "$ps" "$ph"; do [ -z "$p" ] || kill -TERM "$p" 2>/dev/null || true; done
 for p in "$pa" "$pb" "$pr" "$ps" "$ph"; do [ -z "$p" ] || wait "$p" 2>/dev/null || true; done
 for f in "$d"/*.log; do [ ! -f "$f" ] || { echo "==== $f"; tail -40 "$f"; }; done
 for ns in A B RA RB R; do ip netns del "$ns" || true; done
 ip link del wan || true
 rm -rf "$d"
}
trap cleanup EXIT
for ns in A B RA RB R; do ip netns add "$ns"; ip -n "$ns" link set lo up; done
ip link add wan type bridge; ip link set wan up
wanlink() {
 ns=$1; addr=$2
 ip link add "w$ns" type veth peer name "e$ns"
 ip link set "e$ns" netns "$ns"
 ip link set "w$ns" master wan; ip link set "w$ns" up
 ip -n "$ns" link set "e$ns" name wan0
 ip -n "$ns" link set wan0 up; ip -n "$ns" addr add "$addr" dev wan0
}
wanlink RA 198.51.100.11/24; wanlink RB 198.51.100.12/24; wanlink R 198.51.100.1/24
lanlink() {
 ns=$1; rt=$2; subnet=$3; wanip=$4
 ip link add "l$ns" type veth peer name "l$rt"
 ip link set "l$ns" netns "$ns"; ip link set "l$rt" netns "$rt"
 ip -n "$ns" link set "l$ns" name eth0; ip -n "$rt" link set "l$rt" name lan0
 ip -n "$ns" link set eth0 up; ip -n "$rt" link set lan0 up
 ip -n "$ns" addr add "$subnet.2/24" dev eth0; ip -n "$rt" addr add "$subnet.1/24" dev lan0
 ip -n "$ns" route add default via "$subnet.1"
 ip netns exec "$rt" sysctl -q -w net.ipv4.ip_forward=1
 if [ "$mode" = direct ]; then
  ip netns exec "$rt" iptables -A INPUT -i wan0 -p tcp -m conntrack --ctstate NEW -j DROP
 fi
 ip netns exec "$rt" iptables -P FORWARD DROP
 if [ "$mode" = fallback ]; then
  # Force direct punching to fail independently of handshake timing, while
  # allowing the reachable relay and TCP STUN routes unchanged.
  case "$rt" in RA) other=198.51.100.12;; RB) other=198.51.100.11;; esac
  ip netns exec "$rt" iptables -A FORWARD -i lan0 -o wan0 -d "$other" -p tcp -j REJECT --reject-with tcp-reset
 fi
 ip netns exec "$rt" iptables -A FORWARD -i lan0 -o wan0 -j ACCEPT
 ip netns exec "$rt" iptables -A FORWARD -i wan0 -o lan0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
 ip netns exec "$rt" iptables -t nat -A POSTROUTING -o wan0 -s "$subnet.0/24" -j SNAT --to-source "$wanip"
}
lanlink A RA 192.168.101 198.51.100.11; lanlink B RB 192.168.102 198.51.100.12
python3 - "$d" "$mode" <<'PY'
import pathlib, secrets, sys
d=pathlib.Path(sys.argv[1]);mode=sys.argv[2];secret=secrets.token_hex(32)
for name,num in [('A',1),('B',2),('R',3)]:
 listeners='["qtcp://0.0.0.0:41000", "tcp://198.51.100.1:41001"]' if name=='R' and mode=='mixed' else ('["qtcp://198.51.100.1:41000"]' if name=='R' else '[]')
 config=f'''hostname="{name}"
ipv4="10.77.0.{num}/24"
listeners={listeners}
tcp_stun_servers=["198.51.100.1:3478"]
[network_identity]
network_name="qtcp-nat-test"
network_secret="{secret}"
'''
 if mode!='mixed':config+='\n[secure_mode]\nenabled=true\n'
 if name!='R':
  scheme,port=('tcp',41001) if name=='B' and mode=='mixed' else ('qtcp',41000)
  config+=f'\n[[peer]]\nuri="{scheme}://198.51.100.1:{port}"\n'
 (d/f'{name}.toml').write_text(config)
PY
# Local test-only TCP STUN service. No special qtcp configuration or public STUN.
ip netns exec R python3 -u - >"$d/stun.log" 2>&1 <<'PY_STUN' &
import socketserver, struct, ipaddress
MAGIC=0x2112A442
class Handler(socketserver.StreamRequestHandler):
 def handle(self):
  self.connection.settimeout(30)
  header=self.rfile.read(20)
  if len(header)!=20:return
  typ,n,magic,tid=struct.unpack("!HHI12s",header)
  if typ!=1 or magic!=MAGIC or n>4096 or n%4:return
  if len(self.rfile.read(n))!=n:return
  host,port=self.client_address
  attr=struct.pack("!HHBBHI",0x0020,8,0,1,port^(MAGIC>>16),int(ipaddress.IPv4Address(host))^MAGIC)
  self.wfile.write(struct.pack("!HHI12s",0x0101,len(attr),MAGIC,tid)+attr)
  try:self.rfile.read(1)
  except (TimeoutError,OSError):pass
class Server(socketserver.ThreadingTCPServer):
 daemon_threads=True
 allow_reuse_address=True
with Server(("198.51.100.1",3478),Handler) as server:
 print("TCP STUN listening",flush=True)
 server.serve_forever()
PY_STUN
ps=$!
for i in $(seq 1 15); do grep -q "TCP STUN listening" "$d/stun.log" && break; sleep 1; done
grep -q "TCP STUN listening" "$d/stun.log"
ip netns exec R "$bin" "$d/R.toml" >"$d/R.log" 2>&1 & pr=$!
for i in $(seq 1 15); do grep -q "qtcp listening" "$d/R.log" && break; sleep 1; done
grep -q "qtcp listening" "$d/R.log"
ip netns exec A "$bin" "$d/A.toml" >"$d/A.log" 2>&1 & pa=$!
ip netns exec B "$bin" "$d/B.toml" >"$d/B.log" 2>&1 & pb=$!
if [ "$mode" = mixed ]; then
 for i in $(seq 1 30); do
  kill -0 "$pa"; kill -0 "$pb"; kill -0 "$pr"
  grep -q 'qtcp connected authenticated EasyTier peer' "$d/A.log" && ip netns exec R ss -Htn 'sport = :41001' | grep -q ESTAB && break
  sleep 1
 done
 grep -q 'qtcp connected authenticated EasyTier peer' "$d/A.log"
 ip netns exec R ss -Htn 'sport = :41001' | grep -q ESTAB
 ip netns exec A ping -c 3 -W 2 10.77.0.2
 ip netns exec B ping -c 3 -W 2 10.77.0.1
 echo 'MIXED NATIVE AND QTCP SINGLE CONFIG PASS'
 exit 0
fi
if [ "$mode" = fallback ]; then
 for i in $(seq 1 25); do
  kill -0 "$pa"; kill -0 "$pb"; kill -0 "$pr"
  if grep -q 'retain relay' "$d/A.log" "$d/B.log"; then break; fi
  sleep 1
 done
 grep 'retain relay' "$d/A.log" "$d/B.log"
 if grep -q 'automatic punch connected' "$d/A.log" "$d/B.log"; then
  echo 'unexpected direct path'; exit 1
 fi
 ip netns exec A ping -c 3 -W 2 10.77.0.2
 ip netns exec B ping -c 3 -W 2 10.77.0.1
 echo 'NAT PUNCH FAILURE RELAY FALLBACK PASS'
 exit 0
fi
for i in $(seq 1 70); do
 kill -0 "$pa";kill -0 "$pb";kill -0 "$pr"
 if grep -q 'automatic punch accepted' "$d/A.log" "$d/B.log" && grep -q 'automatic punch connected' "$d/A.log" "$d/B.log"; then break; fi
 sleep 1
done
grep -q 'automatic punch accepted' "$d/A.log" "$d/B.log"
grep -q 'automatic punch connected' "$d/A.log" "$d/B.log"
grep 'automatic punch' "$d/A.log" "$d/B.log"
ip netns exec A ping -c 3 -W 2 10.77.0.2
ip netns exec B ping -c 3 -W 2 10.77.0.1
# Cut only the relay path; direct NAT traversal should survive.
for rt in RA RB; do ip netns exec "$rt" iptables -I FORWARD 1 -d 198.51.100.1 -p tcp --dport 41000 -j DROP; ip netns exec "$rt" iptables -I FORWARD 1 -s 198.51.100.1 -p tcp --sport 41000 -j DROP; done
sleep 2
ip netns exec A ping -c 3 -W 2 10.77.0.2
ip netns exec B ping -c 3 -W 2 10.77.0.1
python3 - "$d" <<'PY2'
import os,pathlib,sys
(pathlib.Path(sys.argv[1])/'payload').write_bytes(os.urandom(16*1024*1024))
PY2
ip netns exec A python3 -m http.server 8080 --bind 10.77.0.1 --directory "$d" >"$d/http.log" 2>&1 & ph=$!
for i in $(seq 1 10); do ip netns exec A ss -lnt | grep -q ":8080 " && break; sleep 1; done
ip netns exec B python3 - "$d" <<'PY2'
import urllib.request,hashlib,pathlib,sys
actual=urllib.request.build_opener(urllib.request.ProxyHandler({})).open('http://10.77.0.1:8080/payload',timeout=15).read()
assert actual==(pathlib.Path(sys.argv[1])/'payload').read_bytes()
print('direct NAT SHA256',hashlib.sha256(actual).hexdigest())
PY2
# Diagnostics are optional; no GSO capability or route override is injected.
if [ "${QTCP_TX_STATS:-}" = 1 ]; then
 sleep 2
 python3 - "$d" <<'PY3'
import pathlib,re,sys
root=pathlib.Path(sys.argv[1])
for name in ('A','B','R'):
 text=(root/f'{name}.log').read_text()
 trains=max([int(x) for x in re.findall(r'native_gso_trains: (\d+)',text)] or [0])
 print(name, 'native route starts',text.count('native link GSO route monitor started'),'native trains',trains)
 assert 'native link GSO route monitor started' in text
 if name=='A': assert trains>0
PY3
fi
echo 'NAT DIRECT PUNCH PASS (relay blocked)'
