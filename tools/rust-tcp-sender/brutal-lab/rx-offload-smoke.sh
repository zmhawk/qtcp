#!/usr/bin/env bash
# Exercise the real AF_PACKET receive path. Leave all link offloads at defaults.
set -euo pipefail
bin=$(realpath "${1:?usage: $0 /path/to/smoltcp-cost /path/to/output}")
out=${2:?output directory required}
[[ $EUID == 0 && -x $bin ]]
mkdir -p "$out"
a=smol-gro-tx-$$
b=smol-gro-rx-$$
l=gt$$
r=gr$$
rx=
clean() {
    if [[ -n "$rx" ]]; then kill "$rx" 2>/dev/null || :; wait "$rx" 2>/dev/null || :; fi
    ip netns del "$b" 2>/dev/null || :
    ip netns del "$a" 2>/dev/null || :
}
trap clean EXIT
ip netns add "$a"
ip netns add "$b"
ip link add "$l" netns "$a" type veth peer name "$r" netns "$b"
ip -n "$a" link set "$l" up
ip -n "$b" link set "$r" up
ip -n "$a" addr add 198.18.136.1/30 dev "$l"
mac=$(ip netns exec "$b" cat "/sys/class/net/$r/address")
ip -n "$a" neigh add 198.18.136.2 lladdr "$mac" nud permanent dev "$l"
bytes=8388625
for mode in single batch; do
    config=()
    if [[ $mode == batch ]]; then config+=(SMOL_RX_BATCH=1); fi
    ip netns exec "$b" env -u SMOL_RX_BATCH -u SMOL_LAB_PACKET_RX_KIB "${config[@]}" SMOL_PC_RECEIVER=standard BBR_TEST_EXACT_BYTES="$bytes" \
        timeout 22 "$bin" "$r" "$mac" gro-smoke 0 >"$out/$mode.json" &
    rx=$!
    ip netns exec "$a" timeout 15 python3 - "$bytes" <<'PY'
import socket, sys, time
for attempt in range(25):
    try:
        sock = socket.create_connection(("198.18.136.2", 39325), timeout=1)
        break
    except OSError:
        if attempt == 24:
            raise
        time.sleep(.1)
with sock:
    payload = b"9" * 65536
    remaining = int(sys.argv[1])
    while remaining:
        n = min(remaining, len(payload))
        sock.sendall(payload[:n])
        remaining -= n
    sock.shutdown(socket.SHUT_WR)
PY
    wait "$rx"
    rx=
    python3 - "$out/$mode.json" "$bytes" "$mode" "${RX_SMOKE_EXPECT_PACKET_BYTES:-0}" <<'PY'
import json, sys
path, size, mode, minimum = sys.argv[1:]
data = json.load(open(path))
io = data["io"]
assert data["verified_total_bytes"] == int(size)
assert io["rx_vnet"] and io["rx_gro_records"] > 0
assert io["rx_gro_segments"] > io["rx_gro_records"]
assert io["rx_rejected"] == 0
assert io["rx_batch"] == (mode == "batch")
assert data["packet_rcvbuf_bytes"] >= int(minimum)
print(f'{mode}: {size} verified bytes; {io["rx_gro_records"]} GRO records → {io["rx_gro_segments"]} TCP segments')
PY
done
