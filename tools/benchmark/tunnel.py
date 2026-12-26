#!/usr/bin/env python3
"""Reproducible qtcp tunnel benchmark; one isolated lab, real production entrypoint."""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import socket
import statistics
import struct
import subprocess
import sys
import tempfile
import time

CHUNK = 64 * 1024
CASES = {"clean": (0, 0, 0), "loss": (10, 0, 0), "harsh": (10, 5, 1)}
SCHEMA = 3
ET_BACKENDS = ("et-qtcp", "et-bbr", "et-cubic-smoke")
ET_UPSTREAM = "f7d6fc8787a89407ea69a82c8570928bce96fc5f"
HERE = Path(__file__).resolve()


def cmd(*args, capture=False, env=None):
    return subprocess.run([str(a) for a in args], check=True, text=True,
                          stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
                          env=env).stdout


def fixture():
    # Deterministic, distinct chunks; absolute chunk index makes repetition
    # position-sensitive. Every received byte is checked, not only the length.
    return [hashlib.shake_256(i.to_bytes(8, "big")).digest(CHUNK - 8) for i in range(64)]


def serve(size):
    blocks = fixture()
    with socket.socket() as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 18080))
        listener.listen(1)
        connection, _ = listener.accept()
        with connection:
            connection.settimeout(120)
            if connection.recv(1) != b"\x01":
                raise RuntimeError("incorrect benchmark request")
            for i in range(size // CHUNK):
                connection.sendall(i.to_bytes(8, "big") + blocks[i % 64])
            if connection.recv(1) != b"\x02":
                raise RuntimeError("receiver did not verify payload")


def recv_exact(connection, view):
    while view:
        n = connection.recv_into(view)
        if not n:
            raise RuntimeError("premature EOF")
        view = view[n:]


def ticks(pid):
    s = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return int(s[11]) + int(s[12])


def host_ticks():
    row = [int(n) for n in Path("/proc/stat").read_text().splitlines()[0].split()[1:]]
    return sum(row[i] for i in (0, 1, 2, 5, 6))


def rss(pid):
    return int(re.search(r"^VmHWM:\s+(\d+)", Path(f"/proc/{pid}/status").read_text(), re.M)[1])


def snap(total, tx, rx):
    return (time.monotonic(), total, ticks(tx), ticks(rx), host_ticks())


def metric(a, b):
    seconds, count = b[0] - a[0], b[1] - a[1]
    if count <= 0:
        return None
    hz = os.sysconf("SC_CLK_TCK")
    gib = count / 2**30
    return {"seconds": seconds, "bytes": count, "mbps": count * 8 / seconds / 1e6,
            **{f"{name}_cpu_seconds_per_gib": (b[i] - a[i]) / hz / gib
               for i, name in ((2, "tx"), (3, "rx"), (4, "whole_vm"))}}


def quantile(sorted_values, p):
    return sorted_values[max(0, math.ceil(p * len(sorted_values)) - 1)]


def receive(size, tx, rx):
    blocks = fixture()
    buf = bytearray(CHUNK)
    view = memoryview(buf)
    gaps = []
    start = steady = last = None
    begin = snap(0, tx, rx)
    with socket.create_connection(("127.0.0.1", 10821), timeout=120) as connection:
        connection.sendall(b"\x01")
        for i in range(size // CHUNK):
            recv_exact(connection, view)
            if buf[:8] != i.to_bytes(8, "big") or buf[8:] != blocks[i % 64]:
                raise RuntimeError(f"byte mismatch at chunk {i}")
            now = time.monotonic()
            if last is not None:
                gaps.append((now - last) * 1000)
            last = now
            total = (i + 1) * CHUNK
            if start is None:
                start = snap(total, tx, rx)
            if steady is None and now - start[0] >= 10:
                steady = snap(total, tx, rx)
        end = snap(size, tx, rx)
        peak = [rss(tx), rss(rx)]
        connection.sendall(b"\x02")
    gaps.sort()
    print(json.dumps({"verified_bytes": size, "verification": "exact",
          "full": metric(begin, end), "body": metric(start, end),
          "steady_after_10s": metric(steady, end) if steady else None,
          "p999_delivery_gap_ms": quantile(gaps, .999),
          "max_delivery_gap_ms": gaps[-1], "delivery_gaps_ge_300ms": sum(x >= 300 for x in gaps),
          "tx_peak_rss_kib": peak[0], "rx_peak_rss_kib": peak[1]}), flush=True)


def direct_fixture(work):
    # Match qtcp_stream_bench's cycle marker and chunk oracle. One MiB is
    # enough to verify all bytes independently of a large RAM test fixture.
    data = b"".join(i.to_bytes(8,"big")+block for i,block in enumerate(fixture()[:16]))
    path = work/"direct.bin"
    path.write_bytes(data)
    return path


# Duration mode has its own benchmark-only framing. No transport behavior is
# changed. STOP is a reverse control byte, not a socket reset; the sender
# completes its current block, emits a full, unambiguous end record and waits
# for the byte-for-byte verification acknowledgement.
DURATION_START = b"\x03"
DURATION_STOP = b"\x04"
DURATION_ACK = b"\x02"
END_INDEX = 2**64 - 1


def duration_block(blob, index):
    if not blob or len(blob) % CHUNK or not 0 <= index < END_INDEX:
        raise ValueError("invalid duration fixture or block index")
    at = (index % (len(blob) // CHUNK)) * CHUNK
    return index.to_bytes(8, "big") + blob[at+8:at+CHUNK]


def duration_end(total):
    return END_INDEX.to_bytes(8, "big") + total.to_bytes(8, "big") + bytes(CHUNK-16)


def duration_serve(connection, blob):
    import threading
    if connection.recv(1) != DURATION_START:
        raise RuntimeError("invalid duration START")
    stop = threading.Event()
    errors = []

    def control():
        try:
            if connection.recv(1) != DURATION_STOP:
                raise RuntimeError("missing duration STOP")
        except BaseException as error:
            errors.append(error)
        finally:
            stop.set()

    thread = threading.Thread(target=control, daemon=True)
    thread.start()
    index = 0
    while not stop.is_set():
        connection.sendall(duration_block(blob, index))
        index += 1
    thread.join()
    if errors:
        raise errors[0]
    total = index * CHUNK
    connection.sendall(duration_end(total))
    reply = bytearray(9)
    recv_exact(connection, memoryview(reply))
    if reply != DURATION_ACK + total.to_bytes(8, "big"):
        raise RuntimeError("duration verification ACK mismatch")
    connection.sendall(reply)
    print(f"DURATION_VERIFIED {total}", flush=True)


def duration_listener(blob_path, address="127.0.0.1", cc=None):
    with socket.socket() as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if cc:
            listener.setsockopt(socket.IPPROTO_TCP,socket.TCP_CONGESTION,cc.encode())
        listener.bind((address, 18080))
        listener.listen(1)
        connection, _ = listener.accept()
        with connection:
            connection.settimeout(600)
            duration_serve(connection, Path(blob_path).read_bytes())


def duration_metric(a, b):
    if b[1] > a[1]:
        return metric(a, b)
    if b[1] != a[1] or b[0] <= a[0]:
        raise RuntimeError("invalid duration measurement")
    return {"seconds": b[0]-a[0], "bytes": 0, "mbps": 0.0,
            **{f"{name}_cpu_seconds_per_gib": None for name in ("tx","rx","whole_vm")}}


def duration_receive(connection, blob, warmup, measure, tx, rx, begin, kernel=False,kernel_initial=None):
    """Verify all delivered data, including partial boundary blocks and drain.

    Actual user-space read completion timestamps define delivery, not packet
    arrival. A read waking after a boundary is accounted on its later side.
    Fixed deadlines wake even when the transport delivers no payload.
    """
    connection.sendall(DURATION_START)
    buf = bytearray(CHUNK)
    view = memoryview(buf)
    total = pos = index = 0
    first = start = end = None
    last_delivery = None
    gaps = []
    ended = False

    def advance(now):
        nonlocal start, end, last_delivery
        if first is None:
            return
        if start is None and now >= first + warmup:
            start = snap(total, tx, rx)
            last_delivery = start[0]
        if end is None and now >= first + warmup + measure:
            end = snap(total, tx, rx)
            if start is None or end[0]-start[0] < measure-0.05 or end[0]-start[0] > measure+0.5:
                raise RuntimeError("duration measurement deadlines were not reached accurately")
            gaps.append(max(0.0, (end[0]-last_delivery)*1000))
            connection.settimeout(120)
            connection.sendall(DURATION_STOP)

    while not ended:
        now = time.monotonic()
        advance(now)
        if end is None:
            if first is None:
                connection.settimeout(120)
            else:
                deadline = first + warmup + (measure if start is not None else 0)
                connection.settimeout(max(0.000001, deadline-now))
        else:
            connection.settimeout(120)
        try:
            count = connection.recv_into(view[pos:])
        except socket.timeout:
            if first is None or end is not None:
                raise
            advance(time.monotonic())
            continue
        if not count:
            raise RuntimeError("premature EOF before duration END")
        now = time.monotonic()
        if first is None:
            first = now
        advance(now)
        total += count
        pos += count
        if pos != CHUNK:
            continue
        if buf[:8] == END_INDEX.to_bytes(8,"big"):
            if end is None:
                raise RuntimeError("duration END before measurement cutoff")
            total -= CHUNK
            if buf != duration_end(total):
                raise RuntimeError("duration END or byte count mismatch")
            ended = True
            continue
        if buf != duration_block(blob,index):
            raise RuntimeError(f"duration byte mismatch at block {index}")
        if start is not None and end is None:
            gaps.append(max(0.0,(now-last_delivery)*1000))
            last_delivery = now
        index += 1
        pos = 0
    if total != index*CHUNK or start is None or end is None or total < end[1]:
        raise RuntimeError("duration delivery accounting mismatch")
    finish = snap(total,tx,rx)
    peak=[rss(tx),rss(rx)]
    confirmation = DURATION_ACK+total.to_bytes(8,"big")
    connection.sendall(confirmation)
    echoed = bytearray(len(confirmation))
    recv_exact(connection, memoryview(echoed))
    if echoed != confirmation:
        raise RuntimeError("duration sender confirmation mismatch")
    gaps.sort()
    result={"verified_bytes":total,"verification":"exact","full":duration_metric(begin,finish),
            "body":duration_metric(start,end),"measurement_window_complete":True,
            "duration":{"warmup_seconds":warmup,"measure_seconds":measure,
                        "actual_measure_seconds":end[0]-start[0],"first_payload_seconds":first-begin[0],
                        "warmup_bytes":start[1],"measured_bytes":end[1]-start[1],
                        "drain_bytes":total-end[1],"actual_total_seconds":finish[0]-begin[0]},
            "p999_delivery_gap_ms":quantile(gaps,.999),"max_delivery_gap_ms":gaps[-1],
            "delivery_gaps_ge_300ms":sum(x>=300 for x in gaps),
            "tx_peak_rss_kib":peak[0],"rx_peak_rss_kib":peak[1]}
    if kernel:
        result.update(rx_socket_buffer_bytes=connection.getsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF),
                      rx_window_clamp_bytes=connection.getsockopt(socket.IPPROTO_TCP,socket.TCP_WINDOW_CLAMP),
                      kernel_rx_buffers=kernel_buffer_state(connection),kernel_rx_buffers_initial=kernel_initial)
    print(json.dumps(result),flush=True)
    return result


def duration_client(blob_path,warmup,measure,tx,rx,kernel=False,send_bytes=0,receive_bytes=0,address_override=None,cc=None):
    blob=Path(blob_path).read_bytes()
    begin=snap(0,tx,rx)
    address=address_override or (("192.0.2.2",41000) if kernel else ("127.0.0.1",10821))
    with socket.socket() as connection:
        connection.settimeout(120)
        if cc:
            connection.setsockopt(socket.IPPROTO_TCP,socket.TCP_CONGESTION,cc.encode())
        if kernel:
            connection.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1)
            kernel_buffers(connection,send_bytes,receive_bytes)
        connection.connect(address)
        if kernel:kernel_buffers(connection,send_bytes,receive_bytes)
        initial=kernel_buffer_state(connection) if kernel else None
        duration_receive(connection,blob,warmup,measure,tx,rx,begin,kernel,initial)


def kernel_buffers(connection, send_bytes, receive_bytes):
    """Match nominal payload budget; Linux reports twice the requested bytes."""
    if send_bytes and receive_bytes:
        connection.setsockopt(socket.SOL_SOCKET,32,send_bytes) # SO_SNDBUFFORCE
        connection.setsockopt(socket.SOL_SOCKET,33,receive_bytes) # SO_RCVBUFFORCE
        connection.setsockopt(socket.IPPROTO_TCP,socket.TCP_WINDOW_CLAMP,receive_bytes)


def kernel_buffer_state(connection):
    return {"tx_accounted_bytes":connection.getsockopt(socket.SOL_SOCKET,socket.SO_SNDBUF),
            "rx_accounted_bytes":connection.getsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF),
            "rx_window_clamp_bytes":connection.getsockopt(socket.IPPROTO_TCP,socket.TCP_WINDOW_CLAMP)}


def kernel_serve(cc, rate, blob_path, size, send_bytes=0, receive_bytes=0):
    blob = Path(blob_path).read_bytes()
    addr=("192.0.2.2",41000)
    with socket.socket() as listener:
        listener.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        listener.setsockopt(socket.IPPROTO_TCP,socket.TCP_CONGESTION,cc.encode())
        kernel_buffers(listener,send_bytes,receive_bytes)
        listener.bind(addr)
        listener.listen(1)
        connection,_=listener.accept()
        with connection:
            connection.settimeout(120)
            connection.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1)
            kernel_buffers(connection,send_bytes,receive_bytes)
            if cc=="brutal":
                config=struct.pack("=QIQ",int(rate)*125000,20,0)
                connection.setsockopt(socket.IPPROTO_TCP,23301,config)
                assert connection.getsockopt(socket.IPPROTO_TCP,23301,20)==config
                version=struct.unpack("=I",connection.getsockopt(socket.IPPROTO_TCP,23302,4))[0]
                if version!=0x20002:
                    raise RuntimeError(f"expected TCP Brutal 2.0.2, got {version:#x}")
                print("BRUTAL_VERSION 2.0.2",flush=True)
            if connection.getsockopt(socket.IPPROTO_TCP,socket.TCP_CONGESTION,16).rstrip(b"\0")!=cc.encode():
                raise RuntimeError("requested congestion controller not active")
            print("KERNEL_TX "+json.dumps(kernel_buffer_state(connection)),flush=True)
            if size=="duration":
                connection.settimeout(600)
                duration_serve(connection,blob)
            else:
                size=int(size)
                if connection.recv(1)!=b"\x01":raise RuntimeError("missing start")
                view=memoryview(blob)
                for i in range(size//len(blob)):
                    connection.sendall(i.to_bytes(8,"big")+blob[8:CHUNK])
                    for j in range(CHUNK,len(blob),CHUNK): connection.sendall(view[j:j+CHUNK])
                if connection.recv(1)!=b"\x02":raise RuntimeError("missing verification ack")
            print("KERNEL_TX "+json.dumps(kernel_buffer_state(connection)),flush=True)


def kernel_receive(blob_path,size,tx,send_bytes=0,receive_bytes=0):
    blob=Path(blob_path).read_bytes()
    buf=bytearray(CHUNK);view=memoryview(buf)
    rx=os.getpid();begin=snap(0,tx,rx)
    gaps=[];start=steady=last=None
    with socket.socket() as connection:
        connection.settimeout(120)
        connection.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1)
        kernel_buffers(connection,send_bytes,receive_bytes)
        connection.connect(("192.0.2.2",41000))
        kernel_buffers(connection,send_bytes,receive_bytes)
        initial=kernel_buffer_state(connection)
        connection.sendall(b"\x01")
        for offset in range(0,size,CHUNK):
            recv_exact(connection,view)
            at=offset%len(blob)
            if at==0:
                good=buf[:8]==(offset//len(blob)).to_bytes(8,"big") and buf[8:]==blob[8:CHUNK]
            else:
                good=buf==blob[at:at+CHUNK]
            if not good:raise RuntimeError(f"byte mismatch at {offset}")
            now=time.monotonic()
            if last is not None:gaps.append((now-last)*1000)
            last=now
            total=offset+CHUNK
            if start is None:start=snap(total,tx,rx)
            if steady is None and now-start[0]>=10:steady=snap(total,tx,rx)
        end=snap(size,tx,rx)
        peak=[rss(tx),rss(rx)]
        connection.sendall(b"\x02")
        gaps.sort()
        print(json.dumps({"verified_bytes":size,"verification":"exact","full":metric(begin,end),"body":metric(start,end),
                          "steady_after_10s":metric(steady,end) if steady else None,
                          "p999_delivery_gap_ms":quantile(gaps,.999),"max_delivery_gap_ms":gaps[-1],
                          "delivery_gaps_ge_300ms":sum(x>=300 for x in gaps),
                          "tx_peak_rss_kib":peak[0],"rx_peak_rss_kib":peak[1],
                          "rx_socket_buffer_bytes":connection.getsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF),
                          "rx_window_clamp_bytes":connection.getsockopt(socket.IPPROTO_TCP,socket.TCP_WINDOW_CLAMP),
                          "kernel_rx_buffers":kernel_buffer_state(connection),"kernel_rx_buffers_initial":initial}),flush=True)


def verify_duration_result(result,warmup,measure):
    d=result.get("duration",{})
    if (not result.get("measurement_window_complete") or result["verification"]!="exact"
        or d.get("warmup_seconds")!=warmup or d.get("measure_seconds")!=measure
        or not measure-0.05<=d.get("actual_measure_seconds",-1)<=measure+0.5
        or result["body"]["bytes"]!=d.get("measured_bytes")
        or not math.isclose(result["body"]["seconds"],d.get("actual_measure_seconds",-1),abs_tol=1e-6)
        or not math.isclose(result["body"]["mbps"],result["body"]["bytes"]*8/result["body"]["seconds"]/1e6,rel_tol=1e-6,abs_tol=1e-6)
        or not result["verified_bytes"]>0 or result["verified_bytes"]%CHUNK!=0
        or result["verified_bytes"]!=sum(d.get(k,-1) for k in ("warmup_bytes","measured_bytes","drain_bytes"))
        or any(d.get(k,-1)<0 for k in ("warmup_bytes","measured_bytes","drain_bytes"))):
        raise RuntimeError("incomplete or inconsistent duration measurement")


def verify_matched_buffers(result,tx_bytes,rx_bytes):
    expected={"tx_bytes":tx_bytes,"rx_bytes":rx_bytes}
    if "qtcp_buffers" in result:
        if any(result["qtcp_buffers"][role]!=expected for role in ("tx","rx")):
            raise RuntimeError("actual qtcp buffers differ from compiled defaults")
    else:
        for role in ("kernel_tx_buffers","kernel_tx_buffers_initial","kernel_rx_buffers","kernel_rx_buffers_initial"):
            actual=result[role]
            if actual["tx_accounted_bytes"]!=2*tx_bytes or actual["rx_accounted_bytes"]!=2*rx_bytes:
                raise RuntimeError(f"{role}: kernel socket buffer does not match qtcp default (double accounting)")
            # The two endpoints request the same nominal receive capacity.
            # Linux may evolve window_clamp as the receive queue autotunes
            # (including when SO_RCVBUF was explicitly set). Record this
            # behavior rather than forcing the congestion/window machinery.
            clamp=actual["rx_window_clamp_bytes"]
            if not 0<clamp<=actual["rx_accounted_bytes"]:
                raise RuntimeError(f"{role}: unexpected receive window clamp")
            if role.endswith("_initial") and clamp!=rx_bytes:
                raise RuntimeError(f"{role}: initial nominal window request not applied")
    result["matched_buffers_verified"]=True


def direct_configs(work,args):
    common=f'[defaults]\nfec_key = "{secrets.token_hex(32)}"\n'
    if args.rate!="auto":common+=f"rate_mbps = {args.rate}\n"
    server=common+"""
[listen]
protocol = "tcp"
port = 41000
interface = "eth0"
local_ip = "192.0.2.2"
peer = "198.18.3.2"
max_connections = 1
[listen.tls]
enabled = false
[services.payload]
target = "127.0.0.1:18080"
"""
    client=common+"""
[peers.benchmark]
protocol = "tcp"
port = 41000
interface = "eth0"
local_ip = "198.18.3.2"
peer = "192.0.2.2"
max_connections = 1
[peers.benchmark.tls]
enabled = false
[forwards.payload]
peer = "benchmark"
service = "payload"
listen = "127.0.0.1:10821"
"""
    for side, text in (("server",server),("client",client)):
        (work/side/"qtcp.toml").write_text(text)
        (work/side/"qtcp.toml").chmod(0o600)


def easytier_configs(work, args):
    """Same pinned ET instance, TUN, security, and application for both transports."""
    secret = secrets.token_hex(32)
    scheme = "qtcp" if args.backend == "et-qtcp" else "tcp"
    for i, side in enumerate(("server", "client"), 1):
        listen = f'["{scheme}://192.0.2.2:41000"]' if i == 1 else "[]"
        text = f'''hostname="{side}"
ipv4="10.77.0.{i}/24"
listeners={listen}
[network_identity]
network_name="qtcp-et-benchmark"
network_secret="{secret}"
[secure_mode]
enabled=true
[flags]
enable_encryption=true
disable_p2p=true
disable_tcp_hole_punching=true
disable_udp_hole_punching=true
disable_upnp=true
'''
        if i == 2:
            text += f'\n[[peer]]\nuri="{scheme}://192.0.2.2:41000"\n'
        path = work / side / "et.toml"
        path.write_text(text)
        path.chmod(0o600)


def et_kernel_state(ns, cc, tx_bytes, rx_bytes):
    # Only the outer EasyTier TCP connection, not the virtual-network payload.
    state = cmd("ip", "netns", "exec", ns, "ss", "-Htinm",
                "( sport = :41000 or dport = :41000 )", capture=True)
    return verify_et_kernel_state(state,cc,tx_bytes,rx_bytes)


def verify_et_kernel_state(state, cc, tx_bytes, rx_bytes):
    if not state or not re.search(r"\b" + re.escape(cc) + r"\s+wscale:", state):
        raise RuntimeError(f"EasyTier outer connection is not using {cc}: {state}")
    memory = re.search(r"skmem:\([^)]*rb(\d+),[^)]*tb(\d+)", state)
    if not memory or tuple(map(int, memory.groups())) != (2*rx_bytes, 2*tx_bytes):
        raise RuntimeError(f"EasyTier outer socket buffer capacity differs: {state}")
    if len(re.findall(r"\bESTAB\b", state)) != 1:
        raise RuntimeError(f"expected exactly one direct EasyTier TCP connection: {state}")
    return state.strip()


def et_virtual_link(ns, address, ethtool):
    interfaces = json.loads(cmd("ip","-n",ns,"-j","addr","show",capture=True))
    matching = [i for i in interfaces if any(a.get("local")==address for a in i.get("addr_info",[]))]
    if len(matching)!=1 or matching[0]["ifname"] in ("lo","eth0"):
        raise RuntimeError("EasyTier virtual interface missing")
    link=matching[0]
    result={k:link[k] for k in ("mtu","txqlen","qdisc")}
    features=cmd("ip","netns","exec",ns,ethtool,"-k",link["ifname"],capture=True)
    result["tun_offload"]=dict(re.findall(
        r"^(tx-checksumming|tcp-segmentation-offload|generic-segmentation-offload|generic-receive-offload|tx-tcp-segmentation|tx-tcp6-segmentation): (on|off)",
        features,re.M))
    return result


def qdisc(netns, dev):
    data = json.loads(cmd("ip", "netns", "exec", netns, "tc", "-j", "-s", "qdisc", "show", "dev", dev, capture=True))
    return next(x for x in data if x["kind"] == "netem")


def netem_stats(q):
    # Current iproute2 emits bytes/packets/drops as top-level counters.
    for field in ("bytes", "packets", "drops"):
        if field not in q:
            raise RuntimeError(f"tc JSON missing {field}")
    return {k: q[k] for k in ("bytes", "packets", "drops")}


def configs(work, args, fec_key, server_fp, client_fp):
    # Only mandatory identity/service fields and the fixed-rate test variable.
    # Do not duplicate the production tuning defaults here.
    common = f'[defaults]\nfec_key = "{fec_key}"\n'
    if args.rate != "auto":
        common += f"rate_mbps = {args.rate}\n"
    server = common + f'''
[listen]
protocol = "{args.protocol}"
port = 41000
interface = "eth0"
'''
    # Native GSO is a distinct experimental profile. The current direct-link
    # implementation needs an explicitly scoped IPv4 peer.
    if args.native_gso:
        server += 'local_ip = "192.0.2.2"\npeer = "198.18.3.2"\n'
    server += f'''
[clients.benchmark]
fingerprint = "{client_fp}"
services = ["payload"]
[services.payload]
target = "127.0.0.1:18080"
'''
    client = common + f'''
[peers.benchmark]
protocol = "{args.protocol}"
peer = "192.0.2.2"
port = 41000
[peers.benchmark.tls]
server_fingerprint = "{server_fp}"
[forwards.payload]
peer = "benchmark"
service = "payload"
listen = "127.0.0.1:10821"
'''
    (work / "server" / "qtcp.toml").write_text(server)
    (work / "client" / "qtcp.toml").write_text(client)
    for side in ("server", "client"):
        (work / side / "qtcp.toml").chmod(0o600)


def max_stat(log, key):
    return max((int(v) for v in re.findall(rf"\b{re.escape(key)}: (\d+)", log)), default=0)


def rx_drops(log):
    return max((int(v) for v in re.findall(r"rx_queue=Ok\(Some\(LinuxPacketRxQueueStats \{[^}]*dropped: (\d+)", log)), default=0)


def run_case(args, case, seed):
    loss, jitter, reorder = CASES[case]
    token = secrets.token_hex(3)
    R, J, M, L = ("qb" + role + token for role in "rjml")
    namespaces = []
    procs = []
    with tempfile.TemporaryDirectory(prefix="qtcp-benchmark-") as directory:
        work = Path(directory)
        try:
            two = args.topology == "two-veth"
            ns_list = (R,M,L) if two else (R,J,M,L)
            for ns in ns_list:
                cmd("ip", "netns", "add", ns)
                namespaces.append(ns)
                cmd("ip", "-n", ns, "link", "set", "lo", "up")
            edges = [(R,"eth0",M,"rs"),(M,"ml",L,"eth0")] if two else [(R,"eth0",J,"rs"),(J,"jm",M,"rs"),(M,"ml",L,"eth0")]
            for ns, a, peer, b in edges:
                cmd("ip", "-n", ns, "link", "add", a, "type", "veth", "peer", "name", b, "netns", peer)
            pairs = [(R,"eth0","192.0.2.2/30"),(M,"rs","192.0.2.1/30"),(M,"ml","198.18.3.1/30"),(L,"eth0","198.18.3.2/30")] if two else [
                     (R,"eth0","192.0.2.2/30"),(J,"rs","192.0.2.1/30"),(J,"jm","198.19.0.1/30"),
                     (M,"rs","198.19.0.2/30"),(M,"ml","198.18.3.1/30"),(L,"eth0","198.18.3.2/30")]
            for ns, dev, ip in pairs:
                cmd("ip", "-n", ns, "addr", "add", ip, "dev", dev)
                cmd("ip", "-n", ns, "link", "set", dev, "mtu", "1500", "up")
                if two or ns in (J, M):
                    # Wire-packet impairment; two-veth avoids the surplus
                    # forwarding/segmentation bursts of the experimental
                    # three-veth lab. The same settings apply to both stacks.
                    cmd("ip","netns","exec",ns,args.ethtool,"-K",dev,"tso","off","gso","off","gro","off","tx","off")
                    if two:
                        cmd("ip","netns","exec",ns,args.ethtool,"-K",dev,"gro","on")
                        cmd("ip","-n",ns,"link","set",dev,"gro_max_size","64","gro_ipv4_max_size","64")
            routes = [(R,"198.18.3.0/30","192.0.2.1"),(L,"192.0.2.0/30","198.18.3.1")] if two else [
                      (R,"198.18.3.0/30","192.0.2.1"),(J,"198.18.3.0/30","198.19.0.2"),
                      (M,"192.0.2.0/30","198.19.0.1"),(L,"192.0.2.0/30","198.18.3.1")]
            for ns,dest,via in routes:
                cmd("ip","-n",ns,"route","add",dest,"via",via)
            for ns in ((M,) if two else (J,M)):
                cmd("ip","netns","exec",ns,"sysctl","-qw","net.ipv4.ip_forward=1")
            for ns in ((L,) if two else (R,L)):
                cmd("ip","netns","exec",ns,"tc","qdisc","add","dev","eth0","root","fq")
            shaper_ns,shaper_dev=(R,"eth0") if two else (J,"jm")
            cmd("ip","netns","exec",M,"tc","qdisc","add","dev","rs","root","netem","limit","100000","delay","150ms")
            cmd("ip","netns","exec",shaper_ns,"tc","qdisc","add","dev",shaper_dev,"root","netem","limit","100000","delay","130ms","rate",f"{args.bottleneck}mbit")
            impairment = ["delay","20ms"]
            if jitter:
                impairment += [f"{jitter}ms"]
            impairment += ["loss",f"{loss}%","seed",str(seed)]
            if reorder:
                impairment += ["reorder",f"{reorder}%","0%"]
            cmd("ip","netns","exec",M,"tc","qdisc","add","dev","ml","root","netem","limit","100000",*impairment)
            offloads = {}
            for role, ns, dev in [("sender",R,"eth0"),("receiver",L,"eth0"),("shaper",shaper_ns,shaper_dev),("impairment",M,"ml")]:
                features = cmd("ip","netns","exec",ns,args.ethtool,"-k",dev,capture=True)
                offloads[role] = dict(re.findall(r"^(tx-checksumming|tcp-segmentation-offload|generic-segmentation-offload|generic-receive-offload): (on|off)", features,re.M))

            for role in ("shaper","impairment"):
                keys=("tcp-segmentation-offload","generic-segmentation-offload") if two else ("tcp-segmentation-offload","generic-segmentation-offload","generic-receive-offload")
                if any(offloads[role].get(k) != "off" for k in keys):
                    raise RuntimeError(f"{role} did not disable aggregate offloads")
            for side in ("server","client"):
                (work / side).mkdir(mode=0o700)
            base_env = {k:v for k,v in os.environ.items() if not k.startswith("QTCP_")}
            base_env.update(XDG_STATE_HOME=str(work/"state"), QTCP_TX_STATS="1")
            if args.native_gso:
                hops = [json.loads(cmd("ip","-n",ns,"-j","link","show","dev",dev,capture=True))[0]["address"]
                        for ns,dev in ((J,"rs"),(M,"ml"))]
            else:
                hops = [None,None]
            def spawn(ns, argv, logfile, env):
                with (work/logfile).open("w") as log:
                    process = subprocess.Popen(["ip","netns","exec",ns,*map(str,argv)], stdout=log, stderr=subprocess.STDOUT, env=env)
                procs.append(process)
                return process
            def env_for(hop):
                env=base_env.copy()
                if hop: env["QTCP_NATIVE_LINK_GSO_NEXT_HOP"]=hop
                return env
            timed=args.size_mib is None
            size=None if timed else args.size_mib*1024*1024
            blob=direct_fixture(work) if timed or args.backend!="tunnel" else None
            timing=[args.warmup_seconds,args.measure_seconds]
            host_start=host_ticks()
            if args.backend=="tunnel":
                fp=[cmd(args.binary,"keygen",work/side/"qtcp.key",capture=True).strip() for side in ("server","client")]
                configs(work,args,secrets.token_hex(32),*fp)
                sender=spawn(R,[sys.executable,HERE,"_duration_serve",blob] if timed else [sys.executable,HERE,"_serve",size],"backend.log",base_env)
                tunnels=[spawn(ns,[args.binary,"-c",work/side/"qtcp.toml"],side+".log",env_for(hop))
                         for ns,side,hop in zip((R,L),("server","client"),hops)]
                for _ in range(100):
                    if any(p.poll() is not None for p in procs):
                        raise RuntimeError("backend/tunnel exited before listener ready")
                    if cmd("ip","netns","exec",L,"ss","-H","-ltn","sport = :10821",capture=True) and cmd("ip","netns","exec",R,"ss","-H","-ltn","sport = :18080",capture=True):
                        break
                    time.sleep(.1)
                else:raise RuntimeError("listeners did not start")
                receiver=spawn(L,[sys.executable,HERE,"_duration_receive",blob,*timing,*(p.pid for p in tunnels)] if timed else [sys.executable,HERE,"_receive",size,*(p.pid for p in tunnels)],"result.log",base_env)
            elif args.backend in ET_BACKENDS:
                easytier_configs(work,args)
                # Limit changes to the two isolated endpoint namespaces. The
                # inner application uses cubic explicitly in both modes; outer
                # TCP inherits the selected controller and equal nominal limits.
                txb,rxb=(args.matched_buffers[k] for k in ("tx_bytes","rx_bytes"))
                et_cc="bbr" if args.backend=="et-bbr" else "cubic"
                for ns in (R,L):
                    for key,value in (("tcp_wmem",f"4096 {2*txb} {2*txb}"),
                                      ("tcp_rmem",f"4096 {2*rxb} {2*rxb}"),
                                      ("tcp_congestion_control",et_cc)):
                        cmd("ip","netns","exec",ns,"sysctl","-qw",f"net.ipv4.{key}={value}")
                tunnels=[spawn(ns,[args.binary,work/side/"et.toml"],
                               side+".log",base_env) for ns,side in zip((R,L),("server","client"))]
                for _ in range(60):
                    if any(p.poll() is not None for p in tunnels):
                        raise RuntimeError("EasyTier node terminated before peer connection")
                    ready=subprocess.run(["ip","netns","exec",L,"ping","-c","1","-W","1","10.77.0.1"],
                                         stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode==0
                    if ready:break
                    time.sleep(.2)
                else:raise RuntimeError("EasyTier virtual-IP peer not reachable")
                et_links=[et_virtual_link(ns,f"10.77.0.{i}",args.ethtool) for i,ns in enumerate((R,L),1)]
                if et_links[0]!=et_links[1]:raise RuntimeError("virtual link configuration differs")
                et_mtu=[link["mtu"] for link in et_links]
                if args.backend!="et-qtcp":
                    et_initial=[et_kernel_state(ns,et_cc,txb,rxb) for ns in (R,L)]
                sender=spawn(R,[sys.executable,HERE,"_et_duration_serve",blob],"backend.log",base_env)
                for _ in range(100):
                    if sender.poll() is not None:raise RuntimeError("ET payload server failed")
                    if cmd("ip","netns","exec",R,"ss","-H","-ltn","sport = :18080",capture=True):break
                    time.sleep(.1)
                else:raise RuntimeError("ET payload listener did not start")
                receiver=spawn(L,[sys.executable,HERE,"_et_duration_receive",blob,*timing,*(p.pid for p in tunnels)],"result.log",base_env)
            elif args.backend=="direct-qtcp":
                direct_configs(work,args)
                sender=spawn(R,[args.binary,work/"server"/"qtcp.toml","server-duration" if timed else "server",blob,"duration" if timed else args.size_mib],"server.log",env_for(hops[0]))
                time.sleep(1)
                if sender.poll() is not None:raise RuntimeError("direct qtcp sender failed")
                env=env_for(hops[1]);env.update(QTCP_BENCH_EXPECT_BLOB=str(blob),QTCP_BENCH_SERVER_PID=str(sender.pid))
                receiver=spawn(L,[args.binary,work/"client"/"qtcp.toml","client-duration" if timed else "client","exact",f"{timing[0]},{timing[1]}" if timed else size],"result.log",env)
            else:
                cc="bbr" if args.backend=="linux-bbr" else "brutal"
                sender=spawn(R,[sys.executable,HERE,"_kernel_serve",cc,args.rate,blob,"duration" if timed else size,args.matched_buffers["tx_bytes"],args.matched_buffers["rx_bytes"]],"server.log",base_env)
                for _ in range(100):
                    if sender.poll() is not None:raise RuntimeError(f"{cc} sender failed; kernel module must be loaded before running")
                    if cmd("ip","netns","exec",R,"ss","-H","-ltn","sport = :41000",capture=True):break
                    time.sleep(.1)
                else:raise RuntimeError("kernel listener did not start")
                receiver=spawn(L,[sys.executable,HERE,"_kernel_duration_receive",blob,*timing,sender.pid,args.matched_buffers["tx_bytes"],args.matched_buffers["rx_bytes"]] if timed else [sys.executable,HERE,"_kernel_receive",blob,size,sender.pid,args.matched_buffers["tx_bytes"],args.matched_buffers["rx_bytes"]],"result.log",base_env)
            receiver.wait(timeout=args.timeout)
            if receiver.returncode:raise RuntimeError("payload transfer verification failed")
            if args.backend!="direct-qtcp":
                sender.wait(timeout=10)
                if sender.returncode:raise RuntimeError("backend did not receive confirmation")
            text=(work/"result.log").read_text()
            result=next(json.loads(line) for line in text.splitlines() if line.startswith('{"verified_bytes"'))
            if args.backend=="direct-qtcp" and not timed:
                tail=next(json.loads(line[5:]) for line in text.splitlines() if line.startswith("TAIL "))
                result.update(p999_delivery_gap_ms=tail["p999_ms"],max_delivery_gap_ms=tail["max_ms"],
                              delivery_gaps_ge_300ms=tail["counts_ge_ms"]["300"])
                result["whole_vm_cpu_seconds_per_gib_full"]=(host_ticks()-host_start)/os.sysconf("SC_CLK_TCK")/(size/2**30)
            if result["verification"]!="exact":raise RuntimeError("wrong verification mode")
            if timed:
                marker=f"DURATION_VERIFIED {result['verified_bytes']}"
                source_log=work/("backend.log" if args.backend=="tunnel" or args.backend in ET_BACKENDS else "server.log")
                for _ in range(300):
                    if marker in source_log.read_text().splitlines():break
                    if sender.poll() is not None:raise RuntimeError("sender did not acknowledge verified duration transfer")
                    time.sleep(.1)
                else:raise RuntimeError("sender duration ACK not observed")
                verify_duration_result(result,args.warmup_seconds,args.measure_seconds)
            elif result["verified_bytes"]!=size:raise RuntimeError("wrong verified byte count")
            # Make sure the optional device diagnostic sample has been emitted.
            # This sleep is outside the measured application transfer.
            time.sleep(1.1)
            logs = [(work/"server.log").read_text(),(work/("client.log" if args.backend=="tunnel" or args.backend in ET_BACKENDS else "result.log")).read_text()]
            if args.backend in ("linux-bbr","tcp-brutal"):
                buffers=[json.loads(line[10:]) for line in logs[0].splitlines() if line.startswith("KERNEL_TX ")]
                result["kernel_tx_buffers_initial"],result["kernel_tx_buffers"]=buffers[0],buffers[-1]
                result["tx_socket_buffer_initial_bytes"],result["tx_socket_buffer_bytes"]=buffers[0]["tx_accounted_bytes"],buffers[-1]["tx_accounted_bytes"]
                if args.backend=="tcp-brutal": result["tcp_brutal_version"]="2.0.2"
            if args.backend=="direct-qtcp":
                result["qtcp_buffers"]={role:next(json.loads(line.split(" ",1)[1]) for line in log.splitlines() if line.startswith("QTCP_BUFFERS "))
                                        for role,log in zip(("tx","rx"),logs)}
            if args.backend in ET_BACKENDS:
                result["et_virtual_mtu"]=et_mtu
                result["et_virtual_links"]=et_links
                if et_links!=[et_virtual_link(ns,f"10.77.0.{i}",args.ethtool) for i,ns in enumerate((R,L),1)]:
                    raise RuntimeError("virtual link configuration changed during trial")
                result["et_send_queue_full_drops"]={role:max([int(n) for n in re.findall(r"ET-SEND-QUEUE-FULL (\d+)",log)] or [0])
                                                     for role,log in zip(("tx","rx"),logs)}
                result["et_tun_stats"]={}
                for ns,i in ((R,1),(L,2)):
                    entries=json.loads(cmd("ip","-n",ns,"-s","-j","addr","show",capture=True))
                    dev=next(x for x in entries if any(a.get("local")==f"10.77.0.{i}" for a in x.get("addr_info",[])))
                    result["et_tun_stats"][str(i)]=dev.get("stats64",dev.get("stats"))

                if args.backend=="et-qtcp":
                    if "qtcp accepted authenticated EasyTier peer" not in logs[0] or "qtcp connected authenticated EasyTier peer" not in logs[1]:
                        raise RuntimeError("EasyTier qtcp peer admission not observed")
                    result["qtcp_buffers"]={role:next(json.loads(line.split(" ",1)[1]) for line in log.splitlines() if line.startswith("QTCP_BUFFERS "))
                                            for role,log in zip(("tx","rx"),logs)}
                    verify_matched_buffers(result,txb,rxb)
                else:
                    result["et_tcp_initial"]=et_initial
                    result["et_tcp_final"]=[et_kernel_state(ns,et_cc,txb,rxb) for ns in (R,L)]
                    result["et_tcp_cc"]=et_cc
                result["matched_buffers_verified"]=True
            elif args.backend!="tunnel":
                verify_matched_buffers(result,args.matched_buffers["tx_bytes"],args.matched_buffers["rx_bytes"])
            if args.backend=="tunnel" and "authenticated qtcp client [benchmark]" not in logs[0]:
                raise RuntimeError("mutual-authentication not observed")
            counts = [max_stat(log,"native_gso_trains") for log in logs]
            if args.backend in ("tunnel","direct-qtcp","et-qtcp") and counts[0] == 0:
                raise RuntimeError("default Native GSO did not transmit any aggregate")
            # The default profile inherits runtime defaults, including future GSO changes.
            # Actual counters are recorded; never force a default feature off.
            if args.keep_logs:
                out = Path(args.keep_logs)
                out.mkdir(exist_ok=True,parents=True)
                for side in ("server","client","result","backend"):
                    if (work/(side+".log")).exists():
                        shutil.copyfile(work/(side+".log"),out/f"{case}-{seed}-{side}.log")
            links={}
            paths=[("sender",R,"eth0"),("router2_ingress",M,"rs"),("impairment",M,"ml"),("receiver",L,"eth0")]
            if not two:paths.extend([("router1_ingress",J,"rs"),("shaper",J,"jm")])
            for role,ns,dev in paths:
                link=json.loads(cmd("ip","-n",ns,"-s","-j","link","show","dev",dev,capture=True))[0]
                stats=link.get("stats64",link.get("stats"))
                if stats is None:raise RuntimeError(f"ip link statistics unavailable: {role}")
                links[role]={direction:{field:int(stats[direction].get(field,0)) for field in ("bytes","packets","errors","dropped")}
                             for direction in ("rx","tx")}
            if args.backend in ("linux-bbr","tcp-brutal",*ET_BACKENDS):
                names=("TcpExtTCPMemoryPressures","TcpExtTCPMemoryPressuresChrono","TcpExtTCPAbortOnMemory",
                       "TcpExtTCPRcvCollapsed","TcpExtTCPRcvQDrop","TcpExtTCPBacklogDrop","TcpExtTCPZeroWindowDrop")
                result["kernel_tcp_counters"]={}
                for role,ns in (("tx",R),("rx",L)):
                    stats=cmd("ip","netns","exec",ns,"nstat","-az",capture=True)
                    result["kernel_tcp_counters"][role]={k:int(v) for k,v in re.findall(r"^(TcpExt\w+)\s+(\d+)",stats,re.M) if k in names}
                required={"TcpExtTCPMemoryPressures","TcpExtTCPAbortOnMemory"}
                if any(not required.issubset(v) for v in result["kernel_tcp_counters"].values()):
                    raise RuntimeError("kernel memory pressure counters unavailable")
                result["comparison_memory_pressure"]=any(v["TcpExtTCPMemoryPressures"]>0 or v["TcpExtTCPAbortOnMemory"]>0 for v in result["kernel_tcp_counters"].values())
            result.update(case=case,seed=seed,loss_percent=loss,jitter_ms=jitter,reorder_percent=reorder,
                          forward_shaper=netem_stats(qdisc(shaper_ns,shaper_dev)),
                          forward_impairment=netem_stats(qdisc(M,"ml")),
                          native_gso_trains={"tx":counts[0],"rx":counts[1]},
                          packet_socket_drops={"tx":rx_drops(logs[0]),"rx":rx_drops(logs[1])},
                          netdev_offloads=offloads,netdev_stats=links)
            wire=result["forward_impairment"]
            offered=wire["packets"]+wire["drops"]
            result["observed_forward_drop_percent"]=100*wire["drops"]/max(1,offered)
            result["observed_forward_mean_packet_bytes"]=wire["bytes"]/max(1,wire["packets"])
            if args.topology=="two-veth" and offered>=10000:
                tolerance=max(0.35,100*5*math.sqrt((loss/100)*(1-loss/100)/offered))
                if abs(result["observed_forward_drop_percent"]-loss)>tolerance:
                    raise RuntimeError("observed wire loss does not match configured packet loss")
                if result["observed_forward_mean_packet_bytes"]>1500:
                    raise RuntimeError("impairment appears to operate on aggregated packets")
            return result
        except BaseException:
            for name in ("result","server","client","backend"):
                log = work/(name+".log")
                if log.exists():
                    print(f"=== {name} ===", log.read_text()[-4000:],file=sys.stderr)
            raise
        finally:
            for process in reversed(procs):
                if process.poll() is None:
                    process.terminate()
            for process in reversed(procs):
                try: process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
            cleanup_errors = []
            for ns in reversed(namespaces):
                try:
                    cmd("ip","netns","del",ns)
                except subprocess.CalledProcessError as error:
                    cleanup_errors.append(str(error))
            if cleanup_errors:
                raise RuntimeError("namespace cleanup failed: " + "; ".join(cleanup_errors))
            # Check normal scope cleanup, not just successful transfer.
            listing = cmd("ip","netns","list",capture=True)
            if any(re.search(rf"^{re.escape(ns)}(?:\s|$)",listing,re.M) for ns in namespaces):
                raise RuntimeError("test namespace leaked")


def environment():
    cpu = re.search(r"^(?:model name|Hardware)\s*:\s*(.+)$",Path("/proc/cpuinfo").read_text(),re.M)
    return {"kernel":os.uname().release,"architecture":os.uname().machine,
            "cpu":cpu[1] if cpu else "unknown", "logical_cpus":len(os.sched_getaffinity(0)),
            "ram_kib":int(re.search(r"^MemTotal:\s+(\d+)", Path("/proc/meminfo").read_text(),re.M)[1])}


def reference_check(result, previous, maximum):
    # Forbid silent mixing of profile, machine, topology, sizes or seeds.
    for field in ("schema","settings","environment"):
        if previous[field] != result[field]:
            raise ValueError(f"reference {field} differs; comparisons require matching runs")
    prior = {(x["case"],x["seed"]):x for x in previous["runs"]}
    current = {(x["case"],x["seed"]):x for x in result["runs"]}
    if previous.get("complete") is not True or prior.keys() != current.keys():
        raise ValueError("reference is incomplete or test matrix differs")
    checks = []
    for key, sample in current.items():
        old = prior[key]
        if old["netdev_offloads"] != sample["netdev_offloads"]:
            raise ValueError("reference netdev offloads differ")
        prior_mbps=old["body"]["mbps"]
        if prior_mbps==0:raise ValueError("zero-throughput reference cannot define a percentage regression")
        delta = (sample["body"]["mbps"]/prior_mbps-1)*100
        checks.append({"case":key[0],"seed":key[1],"body_mbps_change_percent":delta,
                       "pass":delta >= -maximum})
    return checks


def parser():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--backend",choices=("tunnel","direct-qtcp","linux-bbr","tcp-brutal",*ET_BACKENDS),default="tunnel")
    p.add_argument("--binary",type=lambda v:str(Path(v).resolve()),help="qtcp_tunnel for tunnel; qtcp-easytier for ET; qtcp_stream_bench for raw backends / real qtcp default capacities")
    p.add_argument("--output",required=True,type=lambda v:str(Path(v).resolve()))
    p.add_argument("--ethtool",default=shutil.which("ethtool") or "ethtool",help="ethtool executable (for isolated test links)")
    p.add_argument("--source-commit",help="commit used to build the binary; otherwise current checkout HEAD")
    p.add_argument("--size-mib",type=int,help="fixed-size legacy transfer; by default measure duration")
    p.add_argument("--warmup-seconds",type=float,default=10)
    p.add_argument("--measure-seconds",type=float,default=30)
    p.add_argument("--rate",default="1000",help="effective received Mbps, or auto")
    p.add_argument("--bottleneck",type=int,default=2000)
    p.add_argument("--cases",nargs="+",choices=CASES,default=list(CASES))
    p.add_argument("--seeds",nargs="+",type=int,default=[9271,9272])
    p.add_argument("--protocol",choices=("h2","tcp"),default="h2")
    p.add_argument("--native-gso",action="store_true",help="explicit experimental profile, not production defaults")
    p.add_argument("--topology",choices=("two-veth","three-veth"),default="two-veth",
                   help="wire-packet impairment after software segmentation; three-veth diagnostic")
    p.add_argument("--timeout",type=int,default=300)
    p.add_argument("--keep-logs",type=lambda v:str(Path(v).resolve()))
    p.add_argument("--reference",type=lambda v:str(Path(v).resolve()))
    p.add_argument("--max-regression-percent",type=float,default=10)
    p.add_argument("--_isolated",action="store_true",help=argparse.SUPPRESS)
    p.add_argument("--_host-tcp-mem",help=argparse.SUPPRESS)
    return p


def main():
    args = parser().parse_args()
    if (args.size_mib is not None and args.size_mib <= 0 or args.timeout <= 0 or args.bottleneck <= 0 or
        not math.isfinite(args.warmup_seconds) or not math.isfinite(args.measure_seconds) or
        args.warmup_seconds<0 or args.measure_seconds<=0 or
        args.size_mib is None and args.warmup_seconds+args.measure_seconds+1>=args.timeout or
        args.rate != "auto" and (not args.rate.isdecimal() or int(args.rate)<=0) or
        len(set(args.seeds)) != len(args.seeds) or not all(0 < n < 2**32 for n in args.seeds) or
        len(set(args.cases)) != len(args.cases) or not math.isfinite(args.max_regression_percent) or
        not 0 <= args.max_regression_percent <= 100):
        raise ValueError("invalid benchmark parameters")
    if not args.binary:
        raise ValueError("--binary required: qtcp_tunnel, qtcp-easytier, or qtcp_stream_bench matching the backend")
    if args.backend!="tunnel":
        # Read the exact library defaults from the same compiled qtcp binary
        # instead of copying them into the harness. Kernel peer nominal buffer
        # requests are identical to the qtcp endpoint payload capacities.
        args.matched_buffers=json.loads(cmd(args.binary,"--print-default-buffers",capture=True))
        for field in ("tx_bytes","rx_bytes"):
            n=args.matched_buffers[field]
            if not isinstance(n,int) or not 0<n<2**30:raise ValueError("invalid qtcp default buffer capacity")
    if args.backend in ET_BACKENDS:
        args.easytier_patch_sha256=cmd(args.binary,"--print-easytier-patch-sha256",capture=True).strip()
        if not re.fullmatch(r"[0-9a-f]{64}",args.easytier_patch_sha256):
            raise ValueError("EasyTier binary must report its applied patch digest")
        patch=HERE.parents[2]/"examples"/"easytier"/"patches"/"easytier-qtcp.patch"
        if patch.is_file() and hashlib.sha256(patch.read_bytes()).hexdigest()!=args.easytier_patch_sha256:
            raise ValueError("EasyTier binary was not built with the current example patch")
    if args.backend in ET_BACKENDS and (args.rate!="auto" or args.size_mib is not None or args.native_gso):
        raise ValueError("EasyTier requires automatic bandwidth and duration test with default GSO")
    if args.backend=="linux-bbr" and args.rate!="auto":
        raise ValueError("Linux BBR requires --rate auto")
    if args.backend=="tcp-brutal" and args.rate=="auto":
        raise ValueError("TCP Brutal requires a fixed effective receive rate")
    if args.backend in ("linux-bbr","tcp-brutal","et-bbr") and sys.platform=="linux":
        cc = "brutal" if args.backend=="tcp-brutal" else "bbr"
        available = Path("/proc/sys/net/ipv4/tcp_available_congestion_control").read_text().split()
        if cc not in available:
            raise RuntimeError(f"{cc} is not loaded; this benchmark never loads host kernel modules")
    if args.native_gso and args.topology!="three-veth":
        raise ValueError("Native GSO experiment requires --topology three-veth")
    if args.backend not in ("tunnel","direct-qtcp") and args.native_gso:
        raise ValueError("--native-gso is only a qtcp variant")
    if args.backend!="tunnel" and args.protocol!="h2":
        raise ValueError("direct backends are bare; --protocol only selects tunnel protocol")
    if not shutil.which(args.ethtool):
        raise RuntimeError("ethtool is required (or specify --ethtool PATH)")
    if os.geteuid() != 0 or sys.platform != "linux":
        raise RuntimeError("benchmark requires isolated Linux root")
    if not args._isolated:
        # Create a dedicated network and mount namespace; never edit the host
        # forwarding, firewall or qdisc. Explicit args replayed with absolute paths.
        tcp_mem=" ".join(Path("/proc/sys/net/ipv4/tcp_mem").read_text().split())
        argv = ["unshare","--mount","--net","--propagation","private",sys.executable,str(HERE),*sys.argv[1:],"--_isolated","--_host-tcp-mem",tcp_mem]
        os.execvp(argv[0],argv)
    if os.readlink("/proc/self/ns/net") == os.readlink("/proc/1/ns/net"):
        raise RuntimeError("refusing to operate in the system network namespace")
    if os.readlink("/proc/self/ns/mnt") == os.readlink("/proc/1/ns/mnt"):
        raise RuntimeError("refusing to operate in the system mount namespace")
    Path("/run/netns").mkdir(exist_ok=True)
    cmd("mount","-t","tmpfs","tmpfs","/run/netns")
    cmd("ip","link","set","lo","up")
    def interrupted(*_):
        raise KeyboardInterrupt()
    for sig in (signal.SIGTERM,signal.SIGINT):
        signal.signal(sig, interrupted)
    source = args.source_commit or cmd("git","-C",HERE.parents[2],"rev-parse","HEAD",capture=True).strip()
    settings = {"topology":"3-veth / endpoint fq / per-packet netem","rtt_ms":300,"link_mtu":1500,
                "bottleneck_mbps":args.bottleneck,"payload_mib":args.size_mib,
                "rate_mbps":args.rate if args.rate=="auto" else int(args.rate),
                "backend":args.backend,"protocol":args.protocol if args.backend=="tunnel" else "bare",
                "tls":"TLS 1.3 mutually pinned raw public key" if args.backend=="tunnel" else "none",
                "storage":"production defaults" if args.backend in ("tunnel","direct-qtcp") else "kernel socket",
                "tuning":"production defaults except rate and FEC credential" if args.backend in ("tunnel","direct-qtcp") else "kernel default autotuning; TCP_NODELAY; selected CC; TCP Brutal 2.0.2 gain 2 where applicable",
                "profile":("experimental-native-gso" if args.native_gso else "production-defaults") if args.backend=="tunnel" else ("direct-native-gso" if args.native_gso else "direct-transport"),
                "native_gso":args.native_gso, # explicit manual-MAC override, not observed capability
                "native_gso_policy":("manual-mac" if args.native_gso else "auto") if args.backend in ("tunnel","direct-qtcp") else "kernel",
                "diagnostics":"QTCP_TX_STATS=1",
                "cases":list(args.cases),"seeds":list(args.seeds)}
    if args.topology=="two-veth":
        settings["topology"]="2-veth / sender netem / per-packet (GRO cap 64)"
    settings.update(measurement="duration" if args.size_mib is None else "fixed-size")
    if args.size_mib is None:
        settings.update(warmup_seconds=args.warmup_seconds,measure_seconds=args.measure_seconds)
    if args.backend!="tunnel":
        settings["matched_buffers"]={**args.matched_buffers,"linux_accounting_factor":2}
        settings["tuning"]="production defaults" if args.backend=="direct-qtcp" else "matched qtcp default nominal buffers; Linux double accounting; TCP_NODELAY; requested CC"
    if args.backend in ET_BACKENDS:
        settings.update(protocol="EasyTier virtual IPv4 TCP",tls="EasyTier secure mode and encryption",
                        easytier_upstream=ET_UPSTREAM,easytier_patch_sha256=args.easytier_patch_sha256,inner_tcp_cc="cubic",
                        storage="production defaults" if args.backend=="et-qtcp" else "kernel socket",
                        tuning="production defaults" if args.backend=="et-qtcp" else "matched qtcp nominal buffers; Linux double accounting; selected outer CC",
                        native_gso_policy="auto" if args.backend=="et-qtcp" else "kernel",
                        profile="easytier-auto")
    result = {"schema":SCHEMA,"source_commit":source,"binary_sha256":hashlib.sha256(Path(args.binary).read_bytes()).hexdigest() if args.binary else None,
              "benchmark_harness_sha256":hashlib.sha256(HERE.read_bytes()).hexdigest(),
              "environment":{**environment(),"host_tcp_mem_pages":[int(x) for x in args._host_tcp_mem.split()]},
              "settings":settings,"complete":False,"runs":[]}
    out = Path(args.output)
    out.parent.mkdir(exist_ok=True,parents=True)
    def save():
        temp=out.with_name(out.name+".tmp")
        temp.write_text(json.dumps(result,indent=2)+"\n")
        temp.replace(out)
    save()
    for case in args.cases:
        for seed in args.seeds:
            sample=run_case(args,case,seed)
            result["runs"].append(sample)
            print(f"{case} seed={seed}: {sample['body']['mbps']:.1f} Mbps, exact {sample['verified_bytes']} bytes",flush=True)
            save()
    result["summary"] = {case:{
        key:statistics.mean(x["body"]["mbps"] if key=="body_mbps" else x[key] for x in result["runs"] if x["case"]==case)
        for key in ("body_mbps","p999_delivery_gap_ms","max_delivery_gap_ms")}
        for case in args.cases}
    result["complete"]=True
    if args.reference:
        try:
            result["regression_checks"]=reference_check(result,json.loads(Path(args.reference).read_text()),args.max_regression_percent)
        except (ValueError, KeyError) as error:
            result["reference_error"]=str(error)
            save()
            raise
    save()
    if not all(x["pass"] for x in result.get("regression_checks",[])):
        return 1
    return 0


if __name__ == "__main__":
    if len(sys.argv)>1 and sys.argv[1]=="_serve":
        serve(int(sys.argv[2]))
    elif len(sys.argv)>1 and sys.argv[1]=="_receive":
        receive(*map(int,sys.argv[2:]))
    elif len(sys.argv)>1 and sys.argv[1]=="_duration_serve":
        duration_listener(sys.argv[2])
    elif len(sys.argv)>1 and sys.argv[1]=="_duration_receive":
        duration_client(sys.argv[2],float(sys.argv[3]),float(sys.argv[4]),int(sys.argv[5]),int(sys.argv[6]))
    elif len(sys.argv)>1 and sys.argv[1]=="_et_duration_serve":
        duration_listener(sys.argv[2],"10.77.0.1","cubic")
    elif len(sys.argv)>1 and sys.argv[1]=="_et_duration_receive":
        duration_client(sys.argv[2],float(sys.argv[3]),float(sys.argv[4]),int(sys.argv[5]),int(sys.argv[6]),address_override=("10.77.0.1",18080),cc="cubic")
    elif len(sys.argv)>1 and sys.argv[1]=="_kernel_duration_receive":
        duration_client(sys.argv[2],float(sys.argv[3]),float(sys.argv[4]),int(sys.argv[5]),os.getpid(),True,int(sys.argv[6]),int(sys.argv[7]))
    elif len(sys.argv)>1 and sys.argv[1]=="_kernel_serve":
        kernel_serve(*sys.argv[2:6],int(sys.argv[6]),int(sys.argv[7]))
    elif len(sys.argv)>1 and sys.argv[1]=="_kernel_receive":
        kernel_receive(sys.argv[2],int(sys.argv[3]),int(sys.argv[4]),int(sys.argv[5]),int(sys.argv[6]))
    else:
        sys.exit(main())
