#!/usr/bin/env python3
"""Correlate two Ethernet/IPv4 lab header captures using a common host clock."""
import argparse
import bisect
import json
import struct

PORT = 39325


def read_pcap(path, *, with_ip_id=False):
    with open(path, "rb") as f:
        hdr = f.read(24)
        fmt, scale = {
            b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),
            b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
            b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),
            b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
        }[hdr[:4]]
        if struct.unpack_from(fmt + "I", hdr, 20)[0] & 0xffff != 1:
            raise ValueError("expected Ethernet")
        while h := f.read(16):
            sec, sub, cap, _ = struct.unpack(fmt + "IIII", h)
            p = f.read(cap)
            if len(p) < 54 or p[12:14] != b"\x08\x00" or p[23] != 6:
                continue
            ih = (p[14] & 15) * 4
            off = 14 + ih
            th = (p[off + 12] >> 4) * 4
            src, dst, seq, ack = struct.unpack_from("!HHII", p, off)
            flags = p[off + 13]
            length = struct.unpack_from("!H", p, 16)[0] - ih - th
            item = sec + sub / scale, src, dst, seq, ack, flags, length
            yield (*item, struct.unpack_from("!H", p, 18)[0]) if with_ip_id else item


def summarize(tx_file, rx_file, gap_ms=500):
    tx = list(read_pcap(tx_file))
    rx = list(read_pcap(rx_file))
    data = [(t, seq, seq + n) for t, src, dst, seq, ack, flags, n in tx if dst == PORT and n > 0]
    received = [(t, seq, seq + n) for t, src, dst, seq, ack, flags, n in rx if dst == PORT and n > 0]
    advances = []
    max_ack = -1
    for t, src, dst, seq, ack, flags, n in tx:
        if src == PORT and flags & 16 and ack > max_ack:
            advances.append((t, ack, flags))
            max_ack = ack
    if not data or not received or not advances:
        raise ValueError("no complete TCP data flow")
    base, first, _ = data[0]
    if any(seq < first for _, seq, _ in data):
        raise ValueError("wrapped TCP sequence number; use shorter fixture")
    ms = lambda seconds: round(seconds * 1000, 2)
    gaps = []
    for (start, edge, _), (end, next_edge, flags) in zip(advances, advances[1:]):
        if start < base or ms(end - start) < gap_ms:
            continue
        sends = [(t, seq, hi) for t, seq, hi in data if seq <= edge < hi and t < end]
        hits = [(t, seq, hi) for t, seq, hi in received if seq <= edge < hi and t < end]
        if not sends or not hits:
            continue  # application idle, teardown, or an unclosed/censored gap
        arrival_times = [t for t, _, _ in hits]
        # Latest plausible send under the fixture's ~150-ms minimum
        # one-way delay; closely spaced attempts cannot be disambiguated.
        arrival = hits[0][0]
        arrival_idx = bisect.bisect_right([t for t, _, _ in sends], arrival - .149) - 1
        waits = [ms(b[0] - a[0]) for a, b in zip(sends, sends[1:])]
        gaps.append({
            "head_offset_bytes": edge - first,
            "start_ms": ms(start - base), "ack_stall_ms": ms(end - start),
            "bytes_released_by_ack": next_edge - edge - bool(flags & 1),
            "attempt_times_ms": [ms(t - base) for t, _, _ in sends],
            "attempt_spacing_ms": waits,
            "received_copies_by_ack": len(hits),
            "first_head_arrival_ms": ms(arrival_times[0] - base),
            "first_arrival_to_advancing_ack_ms": ms(end - arrival),
            "latest_eligible_attempt_at_first_arrival": arrival_idx + 1 if arrival_idx >= 0 else None,
            "later_segments_received_during_gap": sum(start <= t <= arrival and seq > edge for t, seq, _ in received),
        })
    return {"tx_data_segments": len(data), "rx_data_segments": len(received),
            "capture_start_to_first_data_ms": ms(base - tx[0][0]),
            "completed_ack_gaps": sorted(gaps, key=lambda v: -v["ack_stall_ms"])}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tx", help="sender view, classic Ethernet pcap")
    parser.add_argument("rx", help="receiver view, same clock")
    parser.add_argument("--gap-ms", type=float, default=500)
    args = parser.parse_args()
    print(json.dumps(summarize(args.tx, args.rx, args.gap_ms), indent=2))
