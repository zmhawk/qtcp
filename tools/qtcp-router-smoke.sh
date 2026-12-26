#!/usr/bin/env bash
# Exercise qtcp's actual tunnel over a private routed/NAT topology.
set -euo pipefail
here=$(cd -- "$(dirname -- "$0")" && pwd -P)
if [[ ${1:-} != --isolated ]]; then
    binary=$(realpath "${1:?usage: sudo tools/qtcp-router-smoke.sh /path/to/qtcp_tunnel}")
    exec unshare --mount --net --propagation private "$0" --isolated "$binary" "${2:-ipv4-nat}"
fi
[[ $(readlink /proc/self/ns/net) != $(readlink /proc/1/ns/net) ]] || exit 1
binary=$2
work=$(mktemp -d)
chmod 700 "$work"
# Avoid persisting experiment bandwidth history in the operator's state directory.
export XDG_STATE_HOME="$work/state"
protocol=${QTCP_SMOKE_PROTOCOL:-tcp}
[[ "$protocol" == tcp || "$protocol" == h2 ]] || exit 2
pids=()
cleanup() {
    for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || :; done
    for pid in "${pids[@]}"; do wait "$pid" 2>/dev/null || :; done
    ip netns del qtcp-client 2>/dev/null || :
    ip netns del qtcp-server 2>/dev/null || :
    if [[ ${QTCP_KEEP_SMOKE_LOGS:-0} == 1 ]]; then
        echo "logs: $work"
    else
        rm -rf -- "$work"
    fi
}
trap cleanup EXIT
mkdir -p /run/netns
mount -t tmpfs tmpfs /run/netns
ip link set lo up
mode=${3:-ipv4-nat}
case "$mode" in
    ipv4-nat)
        sysctl -qw net.ipv4.ip_forward=1
        family=ip
        firewall=iptables
        client=192.0.2.2
        client_gateway=192.0.2.1
        server=198.51.100.2
        public=198.51.100.1
        prefix=30
        ;;
    ipv6-routed|ipv6-nat|ipv6-masquerade)
        sysctl -qw net.ipv6.conf.all.forwarding=1
        family=ip6
        firewall=ip6tables
        client=2001:db8:1::2
        client_gateway=2001:db8:1::1
        server=2001:db8:2::2
        public=2001:db8:2::1
        prefix=64
        ;;
    *) echo "unknown test mode: $mode" >&2; exit 1 ;;
esac
"$here/qtcp-router.py" create --namespace qtcp-client --host-if qc-host --transport-if qc-net \
    --host-address "$client_gateway/$prefix" --transport-address "$client/$prefix"
"$here/qtcp-router.py" create --namespace qtcp-server --host-if qs-host --transport-if qs-net \
    --host-address "$public/$prefix" --transport-address "$server/$prefix"
if [[ $mode == ipv6-routed ]]; then
    destination=$server
    peer_port=41000
    source=$client
    reply_source=$server
    source_ports=24000-24999
    client_policy=(--peer "[$server]:41000")
    server_policy=(--listen-port 41000)
else
    destination=$public
    peer_port=42000
    source=$public
    reply_source=$public
    source_ports=35000-35100
    if [[ $family == ip6 ]]; then
        nat_address="[$public]"
    else
        nat_address=$public
    fi
    if [[ $mode == ipv6-masquerade ]]; then
        source_ports=24000-24999
        client_policy=(--peer "$nat_address:42000" --masquerade)
    else
        client_policy=(--peer "$nat_address:42000" --snat "$nat_address:35000-35100")
    fi
    server_policy=(--publish "$nat_address:42000:41000")
fi
"$here/qtcp-router.py" policy --table qtcp_client --host-if qc-host --wan-if qs-host \
    --transport-ip "$client" "${client_policy[@]}"
"$here/qtcp-router.py" policy --table qtcp_server --host-if qs-host --wan-if qc-host \
    --transport-ip "$server" "${server_policy[@]}"
nft -f - <<NFT
table inet qtcp_probe {
    counter translated_c2s {}
    counter translated_s2c {}
    chain postrouting {
        type filter hook postrouting priority 101; policy accept;
        oifname "qs-host" $family saddr $source $family daddr $server tcp sport $source_ports tcp dport 41000 counter name translated_c2s
        oifname "qc-host" $family saddr $reply_source $family daddr $client tcp sport $peer_port tcp dport 24000-24999 counter name translated_s2c
    }
}
NFT
server_fp=$("$binary" keygen "$work/server.key")
client_fp=$("$binary" keygen "$work/client.key")
fec_key=$(python3 -c 'import secrets; print(secrets.token_hex(32))')
cat > "$work/server.toml" <<TOML
[defaults]
rate_mbps = 100
receive_mib = 8
send_mib = 8
fec_key = "$fec_key"
[listen]
protocol = "$protocol"
port = 41000
interface = "qs-net"
local_ip = "$server"
transport_namespace = "qtcp-server"
max_connections = 4
[listen.tls]
key = "server.key"
[clients.smoke]
fingerprint = "$client_fp"
services = ["echo"]
[services.echo]
target = "127.0.0.1:18081"
TOML
cat > "$work/client.toml" <<TOML
[defaults]
rate_mbps = 100
receive_mib = 8
send_mib = 8
fec_key = "$fec_key"
[peers.server]
protocol = "$protocol"
peer = "$destination"
port = $peer_port
interface = "qc-net"
local_ip = "$client"
transport_namespace = "qtcp-client"
max_connections = 4
[peers.server.tls]
server_fingerprint = "$server_fp"
key = "client.key"
[forwards.echo]
peer = "server"
service = "echo"
listen = "127.0.0.1:18080"
TOML
cat > "$work/echo.py" <<'PY'
import socketserver


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        while data := self.request.recv(65536):
            self.request.sendall(data)


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


with Server(("127.0.0.1", 18081), Handler) as server:
    server.serve_forever()
PY
python3 "$work/echo.py" > "$work/echo.log" 2>&1 & pids+=("$!")
QTCP_TX_STATS=1 "$binary" -c "$work/server.toml" > "$work/server.log" 2>&1 & pids+=("$!")
QTCP_TX_STATS=1 "$binary" -c "$work/client.toml" > "$work/client.log" 2>&1 & pids+=("$!")
for _ in {1..50}; do
    if grep -q 'qtcp_tunnel \[peers.server\]' "$work/client.log" && grep -q 'qtcp_tunnel \[listen\]' "$work/server.log"; then break; fi
    for pid in "${pids[@]}"; do
        if ! kill -0 "$pid" 2>/dev/null; then cat "$work/server.log" "$work/client.log"; exit 1; fi
    done
    sleep 0.1
done
cat > "$work/transfer.py" <<'PY'
import socket
import sys
import threading

size = int(sys.argv[1])
payload = bytes(range(256)) * (size // 256)
with socket.create_connection(("127.0.0.1", 18080), timeout=5) as conn:
    conn.settimeout(5)
    def send():
        conn.sendall(payload)
        conn.shutdown(socket.SHUT_WR)

    sender = threading.Thread(target=send)
    sender.start()
    received = bytearray()
    while data := conn.recv(65536):
        received.extend(data)
    sender.join()
    if received != payload:
        raise RuntimeError(f"echo mismatch: {len(received)} != {len(payload)}")
PY
python3 "$work/transfer.py" 1048576
sleep 1.2
python3 - "$work" <<'PY'
import json
import pathlib
import re
import subprocess
import sys

work = pathlib.Path(sys.argv[1])
for side in ("client", "server"):
    log = (work / f"{side}.log").read_text()
    values = [int(value) for value in re.findall(r"native_gso_trains: (\d+)", log)]
    assert values and max(values) > 0, log
    print(f"{side} kernel-accepted native GSO trains: {max(values)}")
data = json.loads(subprocess.check_output(["nft", "-j", "list", "table", "inet", "qtcp_probe"]))
for item in data["nftables"]:
    if counter := item.get("counter"):
        assert counter["packets"] > 0, counter
        print(counter["name"], counter["packets"], "packets")
PY
# Drop an established flow in each direction, after a successful echo. This
# exercises actual GSO payloads, not only the SYN handshake.
cat > "$work/blocked.py" <<'PYBLOCK'
import pathlib
import socket
import sys
import time

work = pathlib.Path(sys.argv[1])
with socket.create_connection(("127.0.0.1", 18080), timeout=5) as conn:
    conn.settimeout(5)
    payload = b"a" * 65536
    conn.sendall(payload)
    received = bytearray()
    while len(received) < len(payload):
        data = conn.recv(len(payload) - len(received))
        if not data:
            raise RuntimeError("connection closed before firewall test")
        received.extend(data)
    assert received == payload
    (work / "ready").touch()
    deadline = time.monotonic() + 10
    while not (work / "go").exists():
        if time.monotonic() > deadline:
            raise TimeoutError("firewall test coordination timed out")
        time.sleep(0.02)
    conn.settimeout(3)
    # Small TCP ACKs and H2 control records must still be allowed, or
    # HTTP/2 flow control can prevent large test data from reaching the
    # FORWARD hook in the direction being tested. Success is impossible
    # while large packets are blocked, even if a short fragment arrives.
    echoed = 0
    try:
        conn.sendall(b"b" * 1048576)
        while echoed < 1048576:
            chunk = conn.recv(65536)
            if not chunk:
                break
            echoed += len(chunk)
    except TimeoutError:
        pass
    assert echoed < 1048576, "entire blocked payload was echoed"
PYBLOCK
for direction in 'iifname "qc-host"' 'oifname "qc-host"'; do
    rm -f -- "$work/ready" "$work/go"
    python3 "$work/blocked.py" "$work" > "$work/blocked.log" 2>&1 & pids+=("$!")
    blocked_pid=$!
    for _ in {1..100}; do
        if [[ -f "$work/ready" ]]; then break; fi
        if ! kill -0 "$blocked_pid" 2>/dev/null; then cat "$work/blocked.log"; exit 1; fi
        sleep 0.05
    done
    [[ -f "$work/ready" ]] || { cat "$work/blocked.log"; exit 1; }
    nft -f - <<NFT
table inet qtcp_block {
    counter blocked_payload {}
    chain forward {
        type filter hook forward priority -10; policy accept;
        $direction meta l4proto tcp meta length > 1000 counter name blocked_payload drop
    }
}
NFT
    touch "$work/go"
    wait "$blocked_pid" || { cat "$work/blocked.log"; exit 1; }
    unset 'pids[-1]'
    nft -j list table inet qtcp_block | python3 -c 'import sys,json; c=next(x["counter"] for x in json.load(sys.stdin)["nftables"] if "counter" in x); assert c["bytes"] > 16384, c; print("blocked established payload:", c["packets"], "packets,", c["bytes"], "bytes")'
    nft delete table inet qtcp_block
done
python3 "$work/transfer.py" 1048576
# Normal termination must clean the INPUT guards in both transport namespaces.
kill "${pids[1]}" "${pids[2]}"
wait "${pids[1]}" "${pids[2]}"
unset 'pids[1]' 'pids[2]'
for namespace in qtcp-client qtcp-server; do
    if ip netns exec "$namespace" "$firewall" -S INPUT | grep -q qtcp-tunnel; then
        echo "leaked qtcp INPUT rule in $namespace" >&2
        exit 1
    fi
done
grep -q 'authenticated qtcp client \[smoke\]' "$work/server.log"
echo "$mode $protocol: routed GSO, mutually pinned TLS, bidirectional tuple verification, FORWARD drops and cleanup passed"
