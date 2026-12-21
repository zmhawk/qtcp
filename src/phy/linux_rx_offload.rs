//! Normalize Linux AF_PACKET virtio RX records before passing them to smoltcp.
pub const VNET_LEN: usize = 10;
pub const RECORD_LEN: usize = VNET_LEN + 14 + 40 + u16::MAX as usize;

#[derive(Clone, Copy)]
pub struct Virtio {
    kind: u8,
    mss: usize,
    pub partial: bool,
    start: usize,
    offset: usize,
}

impl Virtio {
    pub fn parse(record: &[u8]) -> Option<Self> {
        let h = record.get(..VNET_LEN)?;
        // AF_PACKET uses the legacy virtio ABI (native endianness).
        let field = |i| u16::from_ne_bytes([h[i], h[i + 1]]) as usize;
        Some(Self {
            kind: h[1] & 0x7f, // VIRTIO_NET_HDR_GSO_ECN is a modifier.
            mss: field(4),
            partial: h[0] & 1 != 0,
            start: field(6),
            offset: field(8),
        })
    }
    pub fn is_gso(self) -> bool {
        self.kind != 0
    }
    pub fn is_tcp_gso(self) -> bool {
        matches!(self.kind, 1 | 4)
    }
    pub fn complete_tcp(self, frame: &mut [u8]) -> bool {
        let Some(tcp) = Tcp::parse(frame) else {
            return false;
        };
        if self.start != tcp.start || self.offset != 16 {
            return false;
        }
        tcp.checksum(frame);
        true
    }
}

#[derive(Clone, Copy)]
struct Tcp {
    start: usize,
    header: usize,
    end: usize,
    v6: bool,
}

impl Tcp {
    fn parse(f: &[u8]) -> Option<Self> {
        let (start, end, v6) = match f.get(12..14)? {
            [8, 0] if f.len() >= 34 && f[14] >> 4 == 4 && f[23] == 6 => {
                if be16(f, 20) & 0x3fff != 0 {
                    return None;
                }
                let ihl = (f[14] as usize & 15) * 4;
                if ihl < 20 {
                    return None;
                }
                (14 + ihl, 14 + be16(f, 16) as usize, false)
            }
            [0x86, 0xdd] if f.len() >= 54 && f[14] >> 4 == 6 && f[20] == 6 => {
                (54, 54 + be16(f, 18) as usize, true)
            }
            _ => return None,
        };
        if end > f.len() || end < start + 20 {
            return None;
        }
        let thl = ((f[start + 12] >> 4) as usize) * 4;
        if thl < 20 || start + thl > end {
            return None;
        }
        Some(Self {
            start,
            header: start + thl,
            end,
            v6,
        })
    }

    fn checksum(self, frame: &mut [u8]) {
        let tcp_len = self.end - self.start;
        let addresses = if self.v6 {
            &frame[22..54]
        } else {
            &frame[26..34]
        };
        let pseudo = words(addresses) + 6 + tcp_len as u32;
        put16(frame, self.start + 16, 0);
        let checksum = finalize(pseudo + words(&frame[self.start..self.end]));
        put16(frame, self.start + 16, checksum);
    }
}

pub fn complete_tcp_partial(frame: &mut [u8]) -> bool {
    let Some(tcp) = Tcp::parse(frame) else {
        return false;
    };
    tcp.checksum(frame);
    true
}

fn be16(f: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([f[i], f[i + 1]])
}

fn put16(f: &mut [u8], i: usize, x: u16) {
    f[i..i + 2].copy_from_slice(&x.to_be_bytes());
}

fn words(b: &[u8]) -> u32 {
    let mut chunks = b.chunks_exact(2);
    let sum = chunks.by_ref().map(|w| be16(w, 0) as u32).sum::<u32>();
    sum + chunks.remainder().first().map_or(0, |x| (*x as u32) << 8)
}

fn finalize(mut sum: u32) -> u16 {
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

pub struct Split {
    tcp: Tcp,
    mss: usize,
    offset: usize,
}
impl Split {
    pub fn new(v: Virtio, frame: &[u8], mtu: usize) -> Option<Self> {
        let tcp = Tcp::parse(frame)?;
        // Do not infer segmentation from packet size or hdr_len. On receive,
        // Linux hdr_len can describe the skb's linear area, not header size.
        if v.kind != if tcp.v6 { 4 } else { 1 }
            || v.mss == 0
            || tcp.header + v.mss > mtu
            || tcp.end <= tcp.header
            || (v.partial && (v.start != tcp.start || v.offset != 16))
            || frame[tcp.start + 13] & 0x26 != 0
        // URG, RST, SYN are not coalesced.
        {
            return None;
        }
        Some(Self {
            tcp,
            mss: v.mss,
            offset: 0,
        })
    }

    pub fn next(&mut self, src: &[u8], out: &mut [u8]) -> Option<usize> {
        let t = self.tcp;
        let pos = t.header + self.offset;
        if pos >= t.end {
            return None;
        }
        let n = self.mss.min(t.end - pos);
        let end = t.header + n;
        out[..t.header].copy_from_slice(&src[..t.header]);
        out[t.header..end].copy_from_slice(&src[pos..pos + n]);
        let seq = u32::from_be_bytes(src[t.start + 4..t.start + 8].try_into().unwrap());
        out[t.start + 4..t.start + 8]
            .copy_from_slice(&seq.wrapping_add(self.offset as u32).to_be_bytes());
        if self.offset != 0 {
            out[t.start + 13] &= !0x80; // CWR applies to the first segment.
        }
        if pos + n != t.end {
            out[t.start + 13] &= !0x09; // FIN and PSH apply to the last segment.
        }
        if t.v6 {
            put16(out, 18, (end - 54) as u16);
        } else {
            put16(out, 16, (end - 14) as u16);
            if be16(src, 20) & 0x4000 == 0 {
                let id = be16(src, 18).wrapping_add((self.offset / self.mss) as u16);
                put16(out, 18, id);
            }
            put16(out, 24, 0);
            let check = finalize(words(&out[14..t.start]));
            put16(out, 24, check);
        }
        Tcp { end, ..t }.checksum(out);
        self.offset += n;
        Some(end)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(v6: bool) -> (Vec<u8>, Vec<u8>, usize) {
        let start = if v6 { 54 } else { 34 };
        let header = start + 24;
        let mut frame = vec![0; header + 21];
        if v6 {
            frame[12..14].copy_from_slice(&[0x86, 0xdd]);
            frame[14] = 0x60;
            frame[20] = 6;
            frame[22..54].fill(8);
            put16(&mut frame, 18, 45);
        } else {
            frame[12..14].copy_from_slice(&[8, 0]);
            frame[14] = 0x45;
            frame[23] = 6;
            frame[26..34].fill(4);
            put16(&mut frame, 16, 65);
            put16(&mut frame, 18, 59);
        }
        frame[start + 4..start + 8].copy_from_slice(&(u32::MAX - 6).to_be_bytes());
        frame[start + 12] = 0x60;
        frame[start + 13] = 0x99;
        frame[start + 20..header].copy_from_slice(&[1, 1, 1, 1]);
        for (i, v) in frame[header..].iter_mut().enumerate() {
            *v = i as u8;
        }
        let mut meta = vec![1, if v6 { 0x84 } else { 0x81 }];
        for n in [0, 8, start, 16] {
            meta.extend_from_slice(&(n as u16).to_ne_bytes());
        }
        (meta, frame, header)
    }

    #[cfg(all(feature = "proto-ipv4", feature = "proto-ipv6", feature = "socket-tcp"))]
    #[test]
    fn reconstructs_ipv4_and_ipv6_and_checksums() {
        for v6 in [false, true] {
            let (meta, frame, header) = record(v6);
            let mut split = Split::new(Virtio::parse(&meta).unwrap(), &frame, 1500).unwrap();
            let mut out = [0; 1500];
            let mut recovered = Vec::new();
            for (i, n) in [8, 8, 5].into_iter().enumerate() {
                let end = split.next(&frame, &mut out).unwrap();
                assert_eq!(end, header + n);
                let tcp = Tcp::parse(&out[..end]).unwrap();
                assert_eq!(tcp.end, end);
                assert_eq!(&out[tcp.start + 20..header], &[1, 1, 1, 1]);
                let seq = u32::from_be_bytes(out[tcp.start + 4..tcp.start + 8].try_into().unwrap());
                assert_eq!(seq, (u32::MAX - 6).wrapping_add((i * 8) as u32));
                assert_eq!(out[tcp.start + 13], [0x90, 0x10, 0x19][i]);
                let (src, dst) = if v6 {
                    (
                        crate::wire::IpAddress::Ipv6(crate::wire::Ipv6Address::from_octets(
                            out[22..38].try_into().unwrap(),
                        )),
                        crate::wire::IpAddress::Ipv6(crate::wire::Ipv6Address::from_octets(
                            out[38..54].try_into().unwrap(),
                        )),
                    )
                } else {
                    assert_eq!(finalize(words(&out[14..34])), 0);
                    assert_eq!(be16(&out, 18), 59 + i as u16);
                    (
                        crate::wire::IpAddress::Ipv4(crate::wire::Ipv4Address::from_octets(
                            out[26..30].try_into().unwrap(),
                        )),
                        crate::wire::IpAddress::Ipv4(crate::wire::Ipv4Address::from_octets(
                            out[30..34].try_into().unwrap(),
                        )),
                    )
                };
                assert!(
                    crate::wire::TcpPacket::new_checked(&out[tcp.start..end])
                        .unwrap()
                        .verify_checksum(&src, &dst)
                );
                recovered.extend_from_slice(&out[header..end]);
            }
            assert_eq!(split.next(&frame, &mut out), None);
            assert_eq!(recovered, frame[header..]);
        }
    }

    #[test]
    fn rejects_truncated_mismatched_or_oversized_metadata() {
        let (mut meta, frame, _) = record(false);
        let v = Virtio::parse(&meta).unwrap();
        assert!(Split::new(v, &frame[..frame.len() - 1], 1500).is_none());
        assert!(Split::new(v, &frame, 59).is_none());
        meta[1] = 4;
        assert!(Split::new(Virtio::parse(&meta).unwrap(), &frame, 1500).is_none());
        meta[1] = 1;
        meta[8] = 0;
        assert!(Split::new(Virtio::parse(&meta).unwrap(), &frame, 1500).is_none());
        assert!(Virtio::parse(&meta[..9]).is_none());
    }
}
