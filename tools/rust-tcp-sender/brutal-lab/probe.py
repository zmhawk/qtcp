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
assert 4 <= measure <= 48
tail = measure + 5 if os.environ.get("BBR_TEST_MEASURE_SECS") is None else measure + 3

with socket.socket() as s:
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    if mode == "receive":
        if mib := int(os.environ.get("RX_SOCKET_MIB", "0")):
            # Linux SO_RCVBUFFORCE bypasses the system default for this socket only.
            # The kernel doubles the request; record the actual option value.
            s.setsockopt(socket.SOL_SOCKET, 33, mib * 1024 * 1024)
        window_mib = int(os.environ.get("RX_WINDOW_MIB", "0"))
        if window_mib:
            s.setsockopt(
                socket.IPPROTO_TCP, socket.TCP_WINDOW_CLAMP, window_mib * 1024 * 1024
            )
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(TARGET)
        s.listen(1)
        with s.accept()[0] as conn:
            if window_mib:
                conn.setsockopt(
                    socket.IPPROTO_TCP,
                    socket.TCP_WINDOW_CLAMP,
                    window_mib * 1024 * 1024,
                )
            conn.settimeout(15)
            payload = conn.recv(len(PATTERN))
            assert payload
            start = time.monotonic()
            last = start
            max_gap = gaps_300 = gaps_600 = 0
            bins = [0] * measure
            fixed_interval = os.environ.get("RX_FIXED_INTERVAL") == "1"
            if fixed_interval:
                conn.settimeout(0.25)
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
                    gaps_300 += gap >= 0.300
                    gaps_600 += gap >= 0.600
                last = now
                bins[interval] += len(payload)
                while True:
                    try:
                        payload = conn.recv(len(PATTERN))
                        break
                    except TimeoutError:
                        if not fixed_interval:
                            raise
                        if time.monotonic() - start >= measure:
                            payload = None
                            break
            if fixed_interval:
                elapsed = time.monotonic() - start
                assert elapsed >= measure, "sender stopped before measurement ended"
                # A stall extending through the end of the sample also counts.
                gap = max(0, start + measure - max(last, start + 2))
                max_gap = max(max_gap, gap)
                gaps_300 += gap >= 0.300
                gaps_600 += gap >= 0.600
            else:
                assert payload, "sender stopped before measurement ended"
            print(
                json.dumps(
                    {
                        "rx_socket_buffer_bytes": conn.getsockopt(
                            socket.SOL_SOCKET, socket.SO_RCVBUF
                        ),
                        "rx_window_clamp_bytes": conn.getsockopt(
                            socket.IPPROTO_TCP, socket.TCP_WINDOW_CLAMP
                        ),
                        "checked_bytes": sum(bins),
                        "steady_mbps": round(
                            sum(bins[2:]) * 8 / ((measure - 2) * 1e6), 3
                        ),
                        "delivery_gaps": {
                            "max_ms": round(max_gap * 1000, 1),
                            "ge_300ms": gaps_300,
                            "ge_600ms": gaps_600,
                        },
                        "bins_mbps": [round(n * 8 / 1e6, 3) for n in bins],
                    }
                ),
                flush=True,
            )
            # Keep the socket open until the sender finishes its data phase.
            while time.monotonic() - start < tail:
                conn.settimeout(1)
                try:
                    payload = conn.recv(len(PATTERN))
                except TimeoutError:
                    continue
                except ConnectionResetError:
                    # A timed sender discards its unmeasured queued suffix
                    # after the sample; this is not a data-phase success.
                    if not fixed_interval:
                        raise
                    break
                if not payload:
                    break
                assert payload == PATTERN[: len(payload)], "bad payload"
    else:
        if mib := int(os.environ.get("TX_SOCKET_MIB", "0")):
            # Linux doubles SO_SNDBUFFORCE for socket memory accounting.
            s.setsockopt(socket.SOL_SOCKET, 32, mib * 1024 * 1024 // 2)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_CONGESTION, mode.encode())
        s.settimeout(int(os.environ.get("TX_SOCKET_TIMEOUT", "3")))
        s.connect(TARGET)
        brutal_version = None
        if mode == "brutal":
            config = struct.pack("=QIQ", int(sys.argv[2]) * 125000, int(sys.argv[3]), 0)
            s.setsockopt(socket.IPPROTO_TCP, 23301, config)
            assert s.getsockopt(socket.IPPROTO_TCP, 23301, 20) == config
            brutal_version = struct.unpack("=I", s.getsockopt(socket.IPPROTO_TCP, 23302, 4))[0]
        blocking_send = os.environ.get("TX_BLOCKING_SEND") == "1"
        if blocking_send:
            # A kernel send timeout keeps the timed load generator blocking
            # inside send(), including under socket memory pressure.
            s.setblocking(True)
            s.setsockopt(
                socket.SOL_SOCKET, socket.SO_SNDTIMEO, struct.pack("@ll", 1, 0)
            )
        end = time.monotonic() + (
            12 if os.environ.get("BBR_TEST_MEASURE_SECS") is None else measure + 2
        )
        exact = int(os.environ.get("BBR_TEST_EXACT_BYTES", "0"))
        if exact < 0:
            raise ValueError("BBR_TEST_EXACT_BYTES must be nonnegative")
        sent = 0
        if exact:
            while sent < exact:
                sent += s.send(PATTERN[: exact - sent])
            s.shutdown(socket.SHUT_WR)
        else:
            while time.monotonic() < end:
                try:
                    n = s.send(PATTERN)
                except BlockingIOError:
                    if not blocking_send:
                        raise
                    continue
                assert n > 0, "zero-byte send"
                sent += n
        info = s.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 104)
        print(
            json.dumps(
                {
                    "sent": sent,
                    "tcp_congestion": s.getsockopt(socket.IPPROTO_TCP, socket.TCP_CONGESTION, 16).rstrip(b"\0").decode(),
                    "tcp_brutal_version": brutal_version,
                    "tcp_brutal_params": list(struct.unpack("=QIQ", config)) if mode == "brutal" else None,
                    "tx_socket_buffer_bytes": s.getsockopt(
                        socket.SOL_SOCKET, socket.SO_SNDBUF
                    ),
                    "retransmissions": struct.unpack_from("=I", info, 100)[0],
                }
            )
        )
        if not exact and os.environ.get("RX_FIXED_INTERVAL") == "1":
            # A timed load generator has no obligation to finish bytes beyond
            # the measurement window. Abort only at close, after statistics
            # are captured, so orphan retransmissions cannot keep hundreds
            # of MiB of kernel TCP memory or the congestion module referenced.
            s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
