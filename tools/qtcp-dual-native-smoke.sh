#!/bin/bash
set -euo pipefail
binary=$(realpath "$1")
if [[ "$(readlink /proc/self/ns/net)" = "$(readlink /proc/1/ns/net)" ]]; then
  echo "Run only inside separate network namespace" >&2; exit 1
fi
policy=$2
work=$(mktemp -d)
export XDG_STATE_HOME="$work/state"
pids=()
cleanup() {
 for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
 for pid in "${pids[@]}"; do wait "$pid" 2>/dev/null || true; done
 for ns in S C; do ip netns del "$ns" || true; done
 for f in "$work"/*.log; do echo "==== ${f##*/} ===="; grep -E 'qtcp native link GSO route monitor started|qtcp native GSO fallback|authenticated qtcp client|qtcp_tunnel \[' "$f" | head -20 || true; done
 rm -rf "$work"
}
trap cleanup EXIT
mkdir -p /run/netns; mount -t tmpfs tmpfs /run/netns
for ns in S C; do ip netns add "$ns"; ip -n "$ns" link set lo up; done
ip -n S link add eth0 type veth peer name eth0 netns C
for ns in S C; do ip -n "$ns" link set eth0 up; done
ip -n S addr add 192.0.2.1/24 dev eth0
ip -n C addr add 192.0.2.2/24 dev eth0
ip -n S addr add 2001:db8:1::1/64 dev eth0 nodad
ip -n C addr add 2001:db8:1::2/64 dev eth0 nodad
server_fp=$("$binary" keygen "$work/server.key")
client_fp=$("$binary" keygen "$work/client.key")
fec_key=$(python3 -c 'import secrets; print(secrets.token_hex(32))')
line=
if [[ "$policy" = off ]]; then line='native_gso = false'; fi
cat >"$work/server.toml" <<EOF
[defaults]
fec_key="$fec_key"
$line
[listen]
protocol="h2"
port=41000
[listen.tls]
key="server.key"
[clients.smoke]
fingerprint="$client_fp"
services=["echo"]
[services.echo]
target="127.0.0.1:18081"
EOF
cat >"$work/client.toml" <<EOF
[defaults]
fec_key="$fec_key"
$line
[peers.v4]
protocol="h2"
peer="192.0.2.1"
port=41000
[peers.v4.tls]
key="client.key"
server_fingerprint="$server_fp"
[peers.v6]
protocol="h2"
peer="2001:db8:1::1"
port=41000
[peers.v6.tls]
key="client.key"
server_fingerprint="$server_fp"
[forwards.v4]
peer="v4"
service="echo"
listen="127.0.0.1:18080"
[forwards.v6]
peer="v6"
service="echo"
listen="127.0.0.1:18082"
EOF
cat >"$work/echo.py" <<'PY'
import socketserver
class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        while data:=self.request.recv(65536): self.request.sendall(data)
class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address=True
    daemon_threads=True
with Server(("127.0.0.1",18081),Echo) as server: server.serve_forever()
PY
ip netns exec S python3 "$work/echo.py" >"$work/echo.log" 2>&1 & pids+=("$!")
ip netns exec S env QTCP_TX_STATS=1 "$binary" -c "$work/server.toml" >"$work/server.log" 2>&1 & pids+=("$!")
ip netns exec C env QTCP_TX_STATS=1 "$binary" -c "$work/client.toml" >"$work/client.log" 2>&1 & pids+=("$!")
sleep 2
ip netns exec C python3 - <<'PY'
import socket,threading,hashlib
p=bytes(range(256))*(4*1024*1024//256)
for port in (18080,18082):
 with socket.create_connection(("127.0.0.1",port),timeout=10) as s:
    s.settimeout(10)
    def send(): s.sendall(p);s.shutdown(socket.SHUT_WR)
    t=threading.Thread(target=send);t.start();data=b""
    while x:=s.recv(65536):data+=x
    t.join()
    assert data==p,(port,len(data))
    print(port,"exact",hashlib.sha256(data).hexdigest())
PY
sleep 2
python3 - "$work" "$policy" <<'PY'
import sys,pathlib,re
for role in ("server","client"):
 s=(pathlib.Path(sys.argv[1])/f"{role}.log").read_text()
 count=s.count("native link GSO route monitor started")
 trains=max([int(x) for x in re.findall(r"native_gso_trains: (\d+)",s)] or [0])
 print(role,"route monitors",count,"native trains",trains)
 if sys.argv[2]=="off": assert count==0 and trains==0
 else: assert count==2 and trains>0
PY
echo "DUAL STACK $policy PASS"
