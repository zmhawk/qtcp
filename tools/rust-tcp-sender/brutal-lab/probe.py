import json
import os
import socket
import struct
import sys
import time

TARGET = ("198.18.136.2", 39325)
PATTERN = b"\x39" * 131072
mode = sys.argv[1]
measure = int(os.environ.get("BBR_TEST_MEASURE_SECS", "8"))
assert 4 <= measure <= 8
tail = measure + 5 if os.environ.get("BBR_TEST_MEASURE_SECS") is None else measure + 3

with socket.socket() as s:
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    if mode == "receive":
        if mib := int(os.environ.get("RX_SOCKET_MIB", "0")):
            # Linux SO_RCVBUFFORCE bypasses the system default for this socket only.
            # The kernel doubles the request; record the actual option value.
            s.setsockopt(socket.SOL_SOCKET, 33, mib * 1024 * 1024)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(TARGET)
        s.listen(1)
        with s.accept()[0] as conn:
            conn.settimeout(15)
            payload = conn.recv(len(PATTERN))
            assert payload
            start = time.monotonic()
            last = start
            max_gap = gaps_300 = gaps_600 = 0
            bins = [0] * measure
            while payload:
                assert payload == PATTERN[: len(payload)], "bad payload"
                now = time.monotonic()
                interval = int(now - start)
                if interval >= len(bins):
                    break
                # Count completed inter-delivery gaps in the goodput window.
                if now - start >= 2 and last - start >= 2:
                    gap = now - last
                    max_gap = max(max_gap, gap)
                    gaps_300 += gap >= .300
                    gaps_600 += gap >= .600
                last = now
                bins[interval] += len(payload)
                payload = conn.recv(len(PATTERN))
            assert payload, "sender stopped before measurement ended"
            print(json.dumps({
                "rx_socket_buffer_bytes": conn.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF),
                "checked_bytes": sum(bins),
                "steady_mbps": round(sum(bins[2:]) * 8 / ((measure-2)*1e6), 3),
                "delivery_gaps": {"max_ms": round(max_gap * 1000, 1), "ge_300ms": gaps_300, "ge_600ms": gaps_600},
                "bins_mbps": [round(n * 8 / 1e6, 3) for n in bins],
            }), flush=True)
            # Keep the socket open until the sender finishes its data phase.
            while time.monotonic() - start < tail:
                conn.settimeout(1)
                try:
                    payload = conn.recv(len(PATTERN))
                except TimeoutError:
                    continue
                if not payload:
                    break
                assert payload == PATTERN[: len(payload)], "bad payload"
    else:
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_CONGESTION, mode.encode())
        s.settimeout(3)
        s.connect(TARGET)
        if mode == "brutal":
            config = struct.pack("=QIQ", int(sys.argv[2]) * 125000, int(sys.argv[3]), 0)
            s.setsockopt(socket.IPPROTO_TCP, 23301, config)
            assert s.getsockopt(socket.IPPROTO_TCP, 23301, 20) == config
        end = time.monotonic() + (12 if os.environ.get("BBR_TEST_MEASURE_SECS") is None else measure + 2)
        exact = int(os.environ.get("BBR_TEST_EXACT_BYTES", "0"))
        if exact < 0:
            raise ValueError("BBR_TEST_EXACT_BYTES must be nonnegative")
        sent = 0
        if exact:
            while sent < exact:
                sent += s.send(PATTERN[:exact - sent])
            s.shutdown(socket.SHUT_WR)
        else:
            while time.monotonic() < end:
                sent += s.send(PATTERN)
        info = s.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 104)
        print(json.dumps({"sent": sent, "retransmissions": struct.unpack_from("=I", info, 100)[0]}))
