#![allow(unsafe_code)]

//! Linux IPv4/IPv6 TCP device scoped to local addresses and a port set.
use super::linux_rx_offload::{RECORD_LEN, Split, VNET_LEN, Virtio};
#[cfg(feature = "segmentation-offload")]
use crate::phy::PacketMeta;
#[cfg(all(feature = "segmentation-offload", feature = "socket-tcp"))]
use crate::{phy::Checksum, wire::{IpAddress, IpProtocol, Ipv4Packet, Ipv6Packet, TcpPacket}};

use crate::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use crate::time::Instant;
// These Linux socket calls are the only platform-specific part of the backend.

use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

/// Which ports are accepted from the configured peer or listener.
#[derive(Clone, Copy, Debug)]
pub enum LinuxTcpPorts {
    /// Reply traffic from one peer port to an inclusive local port range.
    Dial {
        peer_port: u16,
        local_first: u16,
        local_last: u16,
    },
    /// Incoming traffic from the peer to one local listener.
    Accept { local_port: u16 },
}

impl LinuxTcpPorts {
    fn fields(self) -> (bool, u16, u16, u16) {
        match self {
            Self::Dial {
                peer_port,
                local_first,
                local_last,
            } => (true, peer_port, local_first, local_last),
            Self::Accept { local_port } => (false, local_port, 1, u16::MAX),
        }
    }
}

/// Receive backend policy.
#[derive(Clone, Copy, Debug, Default)]
pub enum LinuxTcpRxMode {
    /// Require Linux packet metadata and normalize GRO/checksum offloads.
    #[default]
    OffloadAware,
    /// Explicit compatibility mode with no GRO metadata.
    LegacyIpv4,
}

/// Linux ingress normalization counters.
#[derive(Clone, Copy, Debug)]
pub struct LinuxTcpRxStats {
    pub offload_aware: bool,
    pub gro_records: u64,
    pub decoded_segments: u64,
    pub coalesced_records: u64,
    pub rejected_records: u64,
    pub batch_calls: u64,
    pub batch_records: u64,
    pub full_batches: u64,
    pub batch_slots: usize,
}

/// AF_PACKET receive queue telemetry. Linux resets packet statistics on
/// each read; the device maintains cumulative counters.
#[derive(Clone, Copy, Debug, Default)]
pub struct LinuxPacketRxQueueStats {
    pub buffer_bytes: usize,
    pub packets: u64,
    pub dropped: u64,
}

/// IP raw transmit counters. Batching segments in software is not native TSO.
#[derive(Clone, Copy, Debug, Default)]
pub struct LinuxTcpTxStats {
    pub software_batching: bool,
    pub trains: u64,
    pub batch_calls: u64,
    pub single_calls: u64,
    pub batch_errors: u64,
    pub partial_batches: u64,
    pub accepted_segments: u64,
    pub dropped_segments: u64,
    pub invalid_trains: u64,
    pub backpressure_events: u64,
    /// Datagrams staged for batching or deferred due to TX backpressure.
    pub deferred_segments: u64,
    pub deferred_sent: u64,
    pub deferred_batch_calls: u64,
    pub ingress_sack_superseded: u64,
    /// Successful in-place SACK unions and recycled small deferred buffers.
    pub ingress_sack_inplace: u64,
    pub small_deferred_reused: u64,
    pub last_send_errno: i32,
    pub timed_segments: u64,
    /// Kernel-accepted GSO aggregates (one sendmsg per aggregate).
    pub native_gso_trains: u64,
    pub native_gso_fallbacks: u64,
    pub native_gso_last_errno: i32,
    pub native_gso_backpressure: u64,
    pub native_plain_segments: u64,
    pub native_plain_batches: u64,
    pub native_plain_fallbacks: u64,
    /// Aggregates routed in software while automatic link resolution is unavailable.
    pub native_gso_route_fallbacks: u64,
    pub native_gso_route_ready: bool,
    pub native_gso_cached_routes: usize,
    pub native_gso_ready_routes: usize,
    pub native_gso_timed_trains: u64,
    pub native_gso_timed_segments: u64,
    pub native_gso_timing_fallbacks: u64,
}

#[derive(Default)]
struct LinuxTcpTx {
    ingress_ack_batch: bool,
    ingress_ack_span_recv: bool,
    ingress_sack_coalesce: bool,
    ingress_sack_union: bool,
    ingress_sack_inplace: bool,
    small_deferred_pool: bool,
    recycled_small: Vec<Vec<u8>>,
    unconnected: bool,
    stats: LinuxTcpTxStats,
    pending: VecDeque<(Vec<u8>, Option<u64>)>,
    kernel_txtime_offset: Option<i128>,
    retry_at: Option<std::time::Instant>,
    #[cfg(feature = "segmentation-offload")]
    native_gso: Option<NativeGso>,
    #[cfg(feature = "segmentation-offload")]
    route_service: Option<super::linux_link_route::RouteService>,
    #[cfg(feature = "segmentation-offload")]
    work: Vec<u8>,
}

const TX_BATCH: usize = 32;
// A software train may cover the full IPv4 datagram length; the common
// pacer still decides how many wire segments are due. sendmmsg splits into
// bounded syscall batches and each packet traverses normal IP routing.
const MAX_TX_TRAIN_VALUE: usize = u16::MAX as usize;
#[cfg(feature = "segmentation-offload")]
const MAX_NATIVE_TX_TRAIN_VALUE: usize = u16::MAX as usize;

#[repr(C, align(8))]
#[derive(Clone, Copy)]
struct TxtimeControl([u8; 32]);

fn monotonic_ns() -> u64 {
    let mut ts: libc::timespec = unsafe { core::mem::zeroed() };
    assert_eq!(unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) }, 0);
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

fn enable_socket_txtime(fd: RawFd) -> io::Result<()> {
    #[repr(C)]
    struct SockTxtime {
        clockid: libc::clockid_t,
        flags: u32,
    }
    let conf = SockTxtime {
        clockid: libc::CLOCK_MONOTONIC,
        flags: 0,
    };
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_TXTIME,
            (&conf as *const SockTxtime).cast(),
            core::mem::size_of_val(&conf) as _,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

// One aligned control message per packet, including per-segment sendmmsg.
fn attach_txtime(msg: &mut libc::msghdr, ctrl: &mut TxtimeControl, due: u64) {
    unsafe {
        msg.msg_control = ctrl.0.as_mut_ptr().cast();
        msg.msg_controllen = libc::CMSG_SPACE(8) as _;
        let c = libc::CMSG_FIRSTHDR(msg);
        (*c).cmsg_len = libc::CMSG_LEN(8) as _;
        (*c).cmsg_level = libc::SOL_SOCKET;
        (*c).cmsg_type = libc::SCM_TXTIME;
        core::ptr::write_unaligned(libc::CMSG_DATA(c).cast::<u64>(), due);
    }
}

#[derive(Clone, Copy)]
struct WireSchedule {
    origin: u64,
    rate: u64,
    bytes: u64,
}
impl WireSchedule {
    fn new(plan: (i64, u64), offset: i128) -> Self {
        let origin = (offset + i128::from(plan.0) * 1000).clamp(0, i128::from(u64::MAX)) as u64;
        Self {
            origin,
            rate: plan.1.max(1),
            bytes: 0,
        }
    }
    fn deadline(&self, bytes: u64) -> u64 {
        (u128::from(self.origin) + u128::from(bytes) * 8_000_000_000 / u128::from(self.rate))
            .min(u128::from(u64::MAX)) as u64
    }

    fn next(&mut self, len: usize) -> u64 {
        let due = self.deadline(self.bytes);
        self.bytes = self.bytes.saturating_add(len as u64);
        due
    }

    #[cfg(feature = "segmentation-offload")]
    fn gso_due(&self, segments: usize, full_segment_len: usize) -> Option<u64> {
        if segments < 2 || segments > super::timed_gso_segment_limit(self.rate, full_segment_len) {
            return None;
        }
        // A single SCM_TXTIME applies to the entire aggregate. Launch at
        // the last segment's slot, so no segment is scheduled prematurely.
        let preceding = (segments - 1).saturating_mul(full_segment_len) as u64;
        Some(self.deadline(self.bytes.saturating_add(preceding)))
    }
}

// Explicit link-layer backend. It sends only an already selected Ethernet
// next hop; ordinary IP routing is the default. Never enable this implicitly
// on an arbitrary interface (AF_PACKET is not the IP output firewall path).
#[cfg(feature = "segmentation-offload")]
struct NativeGso {
    fd: OwnedFd,
    destination: libc::sockaddr_ll,
    ethernet: [u8; 14],
    // Separate explicit opt-in; exact IPv4 pair only.
    plain_pair: Option<([u8;4],[u8;4])>,
    txtime_enabled: bool,
}
#[cfg(feature = "segmentation-offload")]
impl NativeGso {
    fn new(interface: &str, source: [u8; 6], next_hop: [u8; 6], ipv6: bool) -> io::Result<Self> {
        let name = std::ffi::CString::new(interface)?;
        let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
        if index == 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = unsafe {
            libc::socket(
                libc::AF_PACKET,
                libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let on = 1i32;
        if unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_PACKET,
                libc::PACKET_VNET_HDR,
                (&on as *const i32).cast(),
                core::mem::size_of_val(&on) as _,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        let mut destination: libc::sockaddr_ll = unsafe { core::mem::zeroed() };
        destination.sll_family = libc::AF_PACKET as _;
        let ethertype = if ipv6 {
            libc::ETH_P_IPV6
        } else {
            libc::ETH_P_IP
        } as u16;
        destination.sll_protocol = ethertype.to_be();
        destination.sll_ifindex = index as _;
        destination.sll_halen = 6;
        destination.sll_addr[..6].copy_from_slice(&next_hop);
        let mut ethernet = [0; 14];
        ethernet[..6].copy_from_slice(&next_hop);
        ethernet[6..12].copy_from_slice(&source);
        ethernet[12..14].copy_from_slice(&ethertype.to_be_bytes());
        Ok(Self { fd, destination, ethernet, plain_pair:None, txtime_enabled:false })
    }

    fn plain_eligible(bytes:&[u8], pair:([u8;4],[u8;4])) -> bool {
        bytes.len()>=40 && bytes[0]==0x45 && bytes[9]==6
            && bytes[6]&0x3f==0 && bytes[7]==0
            && usize::from(u16::from_be_bytes([bytes[2],bytes[3]]))==bytes.len()
            && bytes[12..16]==pair.0 && bytes[16..20]==pair.1
            && usize::from(bytes[32]>>4)*4>=20
            && 20+usize::from(bytes[32]>>4)*4<=bytes.len()
            // Keep SYN/FIN/RST/URG on the ordinary routed control path.
            && bytes[33]&0x27==0
    }

    fn eligible(&self, bytes:&[u8], due:Option<u64>)->bool {
        due.is_none() && self.plain_pair.is_some_and(|pair|Self::plain_eligible(bytes,pair))
    }

    /// Send already complete IPv4 TCP datagrams over the same explicitly
    /// selected native link as GSO. No checksum rewriting, aggregation or
    /// segmentation for these packets. Kernel acceptance remains per
    /// datagram and the caller retains a partial suffix on backpressure.
    fn send_plain_batch<'a,const N:usize>(&self, input:impl Iterator<Item=&'a [u8]>, count:usize)->Result<usize,i32> {
        debug_assert!(count>0 && count<=N);
        let vnet=[0u8;VNET_LEN];
        let mut iov:[[libc::iovec;3];N]=unsafe{core::mem::zeroed()};
        let mut msgs:[libc::mmsghdr;N]=unsafe{core::mem::zeroed()};
        for (i,bytes) in input.take(count).enumerate() {
            iov[i]=[
                libc::iovec{iov_base:vnet.as_ptr().cast_mut().cast(),iov_len:vnet.len()},
                libc::iovec{iov_base:self.ethernet.as_ptr().cast_mut().cast(),iov_len:self.ethernet.len()},
                libc::iovec{iov_base:bytes.as_ptr().cast_mut().cast(),iov_len:bytes.len()},
            ];
            let msg=&mut msgs[i].msg_hdr;
            msg.msg_name=(&self.destination as *const libc::sockaddr_ll).cast_mut().cast();
            msg.msg_namelen=core::mem::size_of_val(&self.destination) as _;
            msg.msg_iov=iov[i].as_mut_ptr();
            msg.msg_iovlen=3;
        }
        loop {
            let n=unsafe{libc::sendmmsg(self.fd.as_raw_fd(),msgs.as_mut_ptr(),count as _,libc::MSG_DONTWAIT as _)};
            if n>=0{return Ok(n as usize);}
            let errno=io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO);
            if errno!=libc::EINTR{return Err(errno);}
        }
    }

    fn prepare(frame: &mut [u8], mss: u16, ethernet: &[u8; 14]) -> Option<([u8; VNET_LEN], u64)> {
        if frame.len() < 54 || mss == 0 || frame.len() > 14 + u16::MAX as usize {
            return None;
        }
        let (_, _, ip_header) = packet_tuple(&frame[14..])?;
        let ipv6 = frame[14] >> 4 == 6;
        let tcp_start = 14 + ip_header;
        let tcp_header = usize::from(frame[tcp_start + 12] >> 4) * 4;
        let header = tcp_start + tcp_header;
        if tcp_header < 20 || header >= frame.len() {
            return None;
        }
        let count = (frame.len() - header).div_ceil(usize::from(mss));
        if count < 2 {
            return None;
        }
        frame[..14].copy_from_slice(ethernet);
        // CHECKSUM_PARTIAL seed: folded IP pseudo header without complement.
        let mut pseudo = 6 + (frame.len() - tcp_start) as u32;
        let addresses = if ipv6 { &frame[22..54] } else { &frame[26..34] };
        for word in addresses.chunks_exact(2) {
            pseudo += u32::from(u16::from_be_bytes([word[0], word[1]]));
        }
        while pseudo > 0xffff {
            pseudo = (pseudo & 0xffff) + (pseudo >> 16);
        }
        frame[tcp_start + 16..tcp_start + 18].copy_from_slice(&(pseudo as u16).to_be_bytes());
        let mut vnet = [0; VNET_LEN];
        vnet[0] = 1; // NEEDS_CSUM
        vnet[1] = if ipv6 { 4 } else { 1 }; // TCPv6 or TCPv4
        for (i, val) in [(2, header as u16), (4, mss), (6, tcp_start as u16), (8, 16)] {
            vnet[i..i + 2].copy_from_slice(&val.to_ne_bytes());
        }
        Some((vnet, count as u64))
    }

    fn enable_txtime(&mut self) {
        self.txtime_enabled = enable_socket_txtime(self.fd.as_raw_fd()).is_ok();
    }

    // On error the original aggregate can still be split and sent by the routed backend.
    fn send(&self, frame: &mut [u8], mss: u16, due: Option<u64>) -> io::Result<u64> {
        let (mut vnet, count) = Self::prepare(frame, mss, &self.ethernet)
            .ok_or_else(|| io::Error::from_raw_os_error(libc::EINVAL))?;
        let mut iov = [
            libc::iovec {
                iov_base: vnet.as_mut_ptr().cast(),
                iov_len: vnet.len(),
            },
            libc::iovec {
                iov_base: frame.as_mut_ptr().cast(),
                iov_len: frame.len(),
            },
        ];
        let mut msg: libc::msghdr = unsafe { core::mem::zeroed() };
        msg.msg_name = (&self.destination as *const libc::sockaddr_ll)
            .cast_mut()
            .cast();
        msg.msg_namelen = core::mem::size_of_val(&self.destination) as _;
        msg.msg_iov = iov.as_mut_ptr();
        msg.msg_iovlen = iov.len() as _;
        let mut control = TxtimeControl([0; 32]);
        if let Some(due) = due {
            if !self.txtime_enabled {
                return Err(io::Error::from_raw_os_error(libc::EOPNOTSUPP));
            }
            attach_txtime(&mut msg, &mut control, due);
        }
        loop {
            let n = unsafe { libc::sendmsg(self.fd.as_raw_fd(), &msg, libc::MSG_DONTWAIT) };
            if n == (frame.len() + vnet.len()) as isize {
                return Ok(count);
            }
            let error = if n < 0 {
                io::Error::last_os_error()
            } else {
                io::Error::from_raw_os_error(libc::EIO)
            };
            if error.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(error);
        }
    }
}

// A generated pure TCP ACK carrying no application data and no control
// flags except ACK. Only these responses are eligible for syscall batching.
fn ingress_pure_ack(bytes: &[u8]) -> bool {
    let tcp = match bytes.first().map(|x| x >> 4) {
        Some(4) if bytes.len() >= 20 && bytes[9] == 6
            && bytes[6] & 0x3f == 0 && bytes[7] == 0
            && usize::from(u16::from_be_bytes([bytes[2], bytes[3]])) == bytes.len() => {
                let h = usize::from(bytes[0] & 15) * 4;
                if h < 20 { return false; }
                bytes.get(h..)
            }
        Some(6) if bytes.len() >= 40 && bytes[6] == 6
            && usize::from(u16::from_be_bytes([bytes[4],bytes[5]])) + 40 == bytes.len() => {
                bytes.get(40..)
            }
        _ => None,
    };
    let Some(tcp) = tcp else { return false; };
    tcp.len() >= 20 && tcp[13] == 0x10 && tcp[12] & 0xf == 0
        && usize::from(tcp[12] >> 4) * 4 == tcp.len()
}

/// Very conservative ACK receipt coalescing for controlled laboratory peers.
/// Only identical cumulative ACK/SEQ/window with a single strictly
/// expanding, above-ACK SACK range, within an existing ingress syscall
/// batch. Never fold different holes, DSACK, timestamps, control, window
/// updates or identical duplicate ACKs. The surviving packet is unchanged.
#[derive(Clone,Copy)]
struct AckSacks<'a>{
    addresses:&'a [u8],
    tcp:&'a [u8],
    ranges:[(u32,u32);3],
    count:usize,
}
fn parse_ack_sacks(packet:&[u8])->Option<AckSacks<'_>> {
    if !ingress_pure_ack(packet){return None;}
    let (ip,tcp,addresses)=match packet[0]>>4 {
        4 if packet[0]&15==5 => (&packet[..20],&packet[20..],&packet[12..20]),
        6 => (&packet[..40],&packet[40..],&packet[8..40]),
        _=>return None
    };
    if (ip[0]>>4==4 && ip[1]!=0) || (ip[0]>>4==6 && (ip[0]&15!=0 || ip[1]&0xf0!=0)){return None;}
    let ack=u32::from_be_bytes(tcp[8..12].try_into().ok()?);
    if tcp[14..16]==[0,0]{return None;}
    let mut opt=&tcp[20..];
    let mut ranges=[(0u32,0u32);3];
    let mut count=0usize;
    while let Some(&kind)=opt.first(){
        match kind {
            0=>{if opt.iter().any(|&b|b!=0){return None;}break;},
            1=>opt=&opt[1..],
            5 if opt.len()>=10 && count==0=>{
                let size=usize::from(opt[1]);
                if !matches!(size,10|18|26)||size>opt.len(){return None;}
                for block in opt[2..size].chunks_exact(8){
                    let lo=u32::from_be_bytes(block[..4].try_into().ok()?).wrapping_sub(ack);
                    let hi=u32::from_be_bytes(block[4..].try_into().ok()?).wrapping_sub(ack);
                    if lo==0 || lo>=hi || hi>=1u32<<31
                        || ranges[..count].iter().any(|&(a,b)|lo<b && a<hi){return None;}
                    ranges[count]=(lo,hi);count+=1;
                }
                opt=&opt[size..];
            },
            _=>return None,
        }
    }
    (count!=0).then_some(AckSacks{addresses,tcp,ranges,count})
}
fn same_ack(a:&AckSacks<'_>,b:&AckSacks<'_>)->bool{
    a.addresses==b.addresses && a.tcp[..12]==b.tcp[..12] && a.tcp[14..16]==b.tcp[14..16]
}
fn extending_sack_ack(old:&[u8],new:&[u8])->bool {
    let (Some(a),Some(b))=(parse_ack_sacks(old),parse_ack_sacks(new))else{return false;};
    if !same_ack(&a,&b)||a.count!=1||b.count!=1{return false;}
    let (ol,oh)=a.ranges[0];let(nl,nh)=b.ranges[0];
    nl<=ol && oh<=nh && (nl<ol||oh<nh)
}
fn checksum_words(bytes:&[u8])->u32{
    let mut sum=0u32;let mut chunks=bytes.chunks_exact(2);
    for b in chunks.by_ref(){sum+=u32::from(u16::from_be_bytes([b[0],b[1]]));}
    if let Some(&b)=chunks.remainder().first(){sum+=u32::from(b)<<8;}
    sum
}
fn checksum_finish(mut sum:u32)->u16{
    while sum>>16!=0 {sum=(sum&0xffff)+(sum>>16);}
    !(sum as u16)
}

/// Union at most the three SACK blocks representable by QTCP's normal
/// decoder. Every prior receipt remains represented, newest reported block
/// first. Stop instead of dropping a fourth disjoint interval. No extra
/// timer, only the existing ingress batch. Recompute both wire checksums.
#[derive(Clone,Copy)]
struct SackUnion {
    ip_len: usize,
    ack: u32,
    ranges: [(u32,u32);6],
    count: usize,
}
fn union_sack_plan(old:&[u8],new:&[u8])->Option<SackUnion>{
    let (a,b)=(parse_ack_sacks(old)?,parse_ack_sacks(new)?);
    if !same_ack(&a,&b) || b.ranges[..b.count].iter().all(|&(l,r)|a.ranges[..a.count].iter().any(|&(x,y)|x<=l&&r<=y)){return None;}
    let mut ranges=[(0u32,0u32);6];
    let mut n=b.count;ranges[..n].copy_from_slice(&b.ranges[..n]);
    // Append old ranges, merging touching and overlapping ranges. Preserve
    // the earliest position of the merged intervals (latest packet first).
    for &(l,r) in &a.ranges[..a.count]{
        let mut lo=l;let mut hi=r;let mut first=None;let mut i=0;
        while i<n {
            let(x,y)=ranges[i];
            if lo<=y && x<=hi{
                lo=lo.min(x);hi=hi.max(y);
                first=Some(first.map_or(i,|j:usize|j.min(i)));
                ranges.copy_within(i+1..n,i);n-=1;i=0;
            }else{i+=1;}
        }
        let at=first.unwrap_or(n);ranges.copy_within(at..n,at+1);ranges[at]=(lo,hi);n+=1;
    }
    if n>3{return None;}
    let ip_len=new.len()-b.tcp.len();
    let ack=u32::from_be_bytes(b.tcp[8..12].try_into().ok()?);
    Some(SackUnion { ip_len, ack, ranges, count:n })
}

fn write_sack_union(out:&mut Vec<u8>, new:&[u8], plan:SackUnion) {
    let SackUnion { ip_len, ack, ranges, count:n }=plan;
    let tcp_len=24+8*n;
    out.clear();
    out.extend_from_slice(&new[..ip_len+20]);out.extend_from_slice(&[1,1,5,(2+8*n) as u8]);
    for &(lo,hi) in &ranges[..n]{
        out.extend_from_slice(&ack.wrapping_add(lo).to_be_bytes());out.extend_from_slice(&ack.wrapping_add(hi).to_be_bytes());
    }
    out[ip_len+12]=(tcp_len as u8/4)<<4;
    out[ip_len+16..ip_len+18].fill(0);
    let mut pseudo=6+tcp_len as u32;
    if ip_len==20{
        let total=out.len() as u16;out[2..4].copy_from_slice(&total.to_be_bytes());
        out[10..12].fill(0);let check=checksum_finish(checksum_words(&out[..20]));
        out[10..12].copy_from_slice(&check.to_be_bytes());pseudo+=checksum_words(&out[12..20]);
    }else{
        out[4..6].copy_from_slice(&(tcp_len as u16).to_be_bytes());pseudo+=checksum_words(&out[8..40]);
    }
    let check=checksum_finish(pseudo+checksum_words(&out[ip_len..]));
    out[ip_len+16..ip_len+18].copy_from_slice(&check.to_be_bytes());
}

fn union_sack_ack(old:&[u8],new:&[u8])->Option<Vec<u8>>{
    let plan=union_sack_plan(old,new)?;
    let mut out=Vec::with_capacity(plan.ip_len+24+8*plan.count);
    write_sack_union(&mut out,new,plan);
    Some(out)
}

/// Reuse the pending datagram allocation only after a complete valid
/// union has been planned. Failure leaves the original bytes untouched.
fn union_sack_ack_inplace(old:&mut Vec<u8>,new:&[u8])->bool{
    let Some(plan)=union_sack_plan(old,new) else { return false; };
    write_sack_union(old,new,plan);
    true
}

impl LinuxTcpTx {
    // false means the kernel has not accepted this packet yet. The caller
    // must retain it, and must not issue newer packets ahead of it.
    fn on_send_error(&mut self, errno: i32) -> bool {
        self.stats.last_send_errno = errno;
        if matches!(errno, libc::EAGAIN | libc::ENOBUFS) {
            self.stats.backpressure_events += 1;
            // ENOBUFS can occur while poll still reports writable. Retry it
            // shortly without spinning; EAGAIN uses normal POLLOUT readiness.
            if errno == libc::ENOBUFS {
                self.retry_at = Some(std::time::Instant::now() + std::time::Duration::from_micros(250));
            }
            false
        } else {
            self.stats.dropped_segments += 1;
            true
        }
    }

    fn try_send_one(&mut self, fd: RawFd, bytes: &[u8], due: Option<u64>) -> bool {
        #[cfg(feature = "segmentation-offload")]
        if let Some(native)=self.native_gso.as_ref().filter(|n|n.eligible(bytes,due)) {
            self.stats.single_calls+=1;
            if native.send_plain_batch::<1>(core::iter::once(bytes),1)==Ok(1) {
                self.stats.accepted_segments+=1;
                self.stats.native_plain_segments+=1;
                #[cfg(feature = "repair-fec-experiment")]
                crate::rx_trace::event('S',0,1,0);
                return true;
            }
            // No accepted datagram; the established raw route remains the
            // fallback. Never retry a kernel-accepted prefix.
            self.stats.native_plain_fallbacks+=1;
        }
        let destination = if self.unconnected {
            let Some(destination) = packet_destination(bytes) else {
                self.stats.invalid_trains += 1;
                return self.on_send_error(libc::EINVAL);
            };
            Some(destination)
        } else { None };
        loop {
            self.stats.single_calls += 1;
            let n = if let Some(due) = due {
                let mut iov = libc::iovec { iov_base: bytes.as_ptr().cast_mut().cast(), iov_len: bytes.len() };
                let mut msg: libc::msghdr = unsafe { core::mem::zeroed() };
                let mut ctrl = TxtimeControl([0;32]);
                msg.msg_iov = &mut iov;
                msg.msg_iovlen = 1;
                if let Some(destination) = &destination { attach_destination(&mut msg, destination); }
                attach_txtime(&mut msg, &mut ctrl, due);
                unsafe { libc::sendmsg(fd, &msg, 0) }
            } else if let Some(destination) = &destination {
                unsafe { libc::sendto(fd, bytes.as_ptr().cast(), bytes.len(), 0,
                    destination.ptr(), destination.len()) }
            } else { unsafe { libc::send(fd, bytes.as_ptr().cast(), bytes.len(), 0) } };
            if n == bytes.len() as isize {
                self.stats.accepted_segments += 1;
                #[cfg(feature = "repair-fec-experiment")]
                crate::rx_trace::event('S', 0, 1, 0);
                self.stats.timed_segments += u64::from(due.is_some());
                return true;
            }
            let errno = if n < 0 {
                io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)
            } else { libc::EIO };
            if errno != libc::EINTR { return self.on_send_error(errno); }
        }
    }

    // Retain only a small stash of already-accepted datagram buffers;
    // this is not a packet/drop limit or a new TX queue.
    const SMALL_DATAGRAM: usize = 88; // IPv6 + TCP + three SACK blocks
    fn defer(&mut self, bytes: &[u8], due: Option<u64>) {
        let owned=if self.small_deferred_pool && due.is_none() && bytes.len()<=Self::SMALL_DATAGRAM {
            match self.recycled_small.pop() {
                Some(mut buf)=>{
                    buf.clear();
                    buf.extend_from_slice(bytes);
                    self.stats.small_deferred_reused+=1;
                    buf
                }
                None=>Vec::from(bytes),
            }
        }else{Vec::from(bytes)};
        self.pending.push_back((owned,due));
        self.stats.deferred_segments += 1;
    }

    fn recycle_deferred(&mut self, mut bytes:Vec<u8>, due:Option<u64>) {
        if self.small_deferred_pool && due.is_none() && bytes.capacity()<=128
            && self.recycled_small.len()<TX_BATCH*2 {
            bytes.clear();
            self.recycled_small.push(bytes);
        }
    }

    fn stage_ingress_ack(&mut self,bytes:&[u8]) {
        if let Some((last,None))=self.pending.back_mut(){
            if self.ingress_sack_union {
                if self.ingress_sack_inplace {
                    if union_sack_ack_inplace(last,bytes) {
                        self.stats.ingress_sack_inplace+=1;
                        self.stats.ingress_sack_superseded+=1;
                        return;
                    }
                } else if let Some(merged)=union_sack_ack(last,bytes){
                    *last=merged;self.stats.ingress_sack_superseded+=1;return;
                }
            }
            if self.ingress_sack_coalesce && extending_sack_ack(last,bytes){
                last.clear();last.extend_from_slice(bytes);self.stats.ingress_sack_superseded+=1;return;
            }
        }
        self.defer(bytes,None);
    }

    fn send_one(&mut self, fd: RawFd, bytes: &[u8]) {
        self.send_one_at(fd,bytes,None);
    }

    fn send_one_at(&mut self, fd: RawFd, bytes: &[u8], due: Option<u64>) {
        if !self.pending.is_empty() || !self.try_send_one(fd, bytes, due) {
            self.defer(bytes, due);
        }
    }

    fn send_batch(&mut self, fd: RawFd, msgs: &mut [libc::mmsghdr]) -> Result<usize, i32> {
        loop {
            self.stats.batch_calls += 1;
            let n = unsafe { libc::sendmmsg(fd, msgs.as_mut_ptr(), msgs.len() as _, 0) };
            if n >= 0 {
                let n = n as usize;
                self.stats.partial_batches += u64::from(n > 0 && n < msgs.len());
                self.stats.accepted_segments += n as u64;
                return Ok(n);
            }
            let errno = io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO);
            if errno == libc::EINTR { continue; }
            self.stats.batch_errors += 1;
            self.stats.last_send_errno = errno;
            return Err(errno);
        }
    }

    fn flush_pending(&mut self, fd: RawFd) -> bool {
        if self.retry_at.is_some_and(|at| std::time::Instant::now() < at) { return false; }
        self.retry_at = None;
        while !self.pending.is_empty() {
            // Retry an accepted train prefix/suffix as a batch, not as one
            // syscall per segment. Keep order and retain any unaccepted suffix.
            if self.pending.len() > 1 {
                let count = self.pending.len().min(TX_BATCH);
                #[cfg(feature = "segmentation-offload")]
                if let Some(native)=self.native_gso.as_ref() {
                    let prefix=self.pending.iter().take(count).take_while(|(b,due)|native.eligible(b,*due)).count();
                    if prefix>=2 {
                        self.stats.batch_calls+=1;
                        self.stats.deferred_batch_calls+=1;
                        match native.send_plain_batch::<TX_BATCH>(self.pending.iter().map(|(b,_)|b.as_slice()),prefix) {
                            Ok(n) if n!=0=>{
                                self.stats.accepted_segments+=n as u64;
                                self.stats.deferred_sent+=n as u64;
                                self.stats.native_plain_segments+=n as u64;
                                self.stats.native_plain_batches+=1;
                                self.stats.partial_batches+=u64::from(n<prefix);
                                #[cfg(feature = "repair-fec-experiment")]
                                crate::rx_trace::event('S',0,n,self.pending.len());
                                for _ in 0..n {
                                    let (bytes,due)=self.pending.pop_front().unwrap();
                                    self.recycle_deferred(bytes,due);
                                }
                                if n<prefix{return false;}
                                continue;
                            }
                            _=>{self.stats.native_plain_fallbacks+=1;}
                        }
                    }
                }
                let mut iov: [libc::iovec; TX_BATCH] = unsafe { core::mem::zeroed() };
                let mut msgs: [libc::mmsghdr; TX_BATCH] = unsafe { core::mem::zeroed() };
                let mut controls = [TxtimeControl([0;32]); TX_BATCH];
                let mut destinations = [core::mem::MaybeUninit::<RawAddress>::uninit(); TX_BATCH];
                for (i, (bytes, due)) in self.pending.iter().take(count).enumerate() {
                    iov[i] = libc::iovec { iov_base: bytes.as_ptr().cast_mut().cast(), iov_len: bytes.len() };
                    msgs[i].msg_hdr.msg_iov = &mut iov[i];
                    msgs[i].msg_hdr.msg_iovlen = 1;
                    if self.unconnected {
                        // Any malformed deferred packet is subsequently
                        // classified by try_send_one on individual failure.
                        let dest = destinations[i].write(packet_destination(bytes).unwrap_or_else(|| addr(IpAddr::V4(Ipv4Addr::UNSPECIFIED))));
                        attach_destination(&mut msgs[i].msg_hdr, dest);
                    }
                    if let Some(due) = due {
                        attach_txtime(&mut msgs[i].msg_hdr, &mut controls[i], *due);
                    }
                }
                self.stats.deferred_batch_calls += 1;
                match self.send_batch(fd, &mut msgs[..count]) {
                    Ok(n) if n != 0 => {
                        self.stats.deferred_sent += n as u64;
                        #[cfg(feature = "repair-fec-experiment")]
                        crate::rx_trace::event('S', 0, n, self.pending.len());
                        for _ in 0..n {
                            let (bytes, due) = self.pending.pop_front().unwrap();
                            self.stats.timed_segments += u64::from(due.is_some());
                            self.recycle_deferred(bytes,due);
                        }
                        if n < count { return false; }
                        continue;
                    }
                    Err(errno) if matches!(errno, libc::EAGAIN | libc::ENOBUFS) => {
                        self.on_send_error(errno);
                        return false;
                    }
                    _ => {} // classify just the first invalid packet individually
                }
            }
            let (bytes,due) = self.pending.pop_front().unwrap();
            let accepted = self.stats.accepted_segments;
            if !self.try_send_one(fd, &bytes, due) {
                self.pending.push_front((bytes,due));
                return false;
            }
            self.stats.deferred_sent += self.stats.accepted_segments - accepted;
            self.recycle_deferred(bytes,due);
        }
        true
    }

    #[cfg(feature = "segmentation-offload")]
    fn send_train(&mut self, fd: RawFd, mtu: usize, len: usize, mss: u16, mut schedule: Option<WireSchedule>) {
        let mut work = std::mem::take(&mut self.work);
        let frame = &mut work[..len + 14];
        // Shared splitter is Ethernet-shaped; these bytes never leave userspace.
        let v6 = frame[14] >> 4 == 6;
        frame[12..14].copy_from_slice(if v6 { &[0x86, 0xdd] } else { &[8, 0] });
        let mut vnet = [0; VNET_LEN];
        vnet[1] = if v6 { 4 } else { 1 }; // TCPv6 or TCPv4
        vnet[4..6].copy_from_slice(&mss.to_ne_bytes());
        let Some(mut split) = Split::new(Virtio::parse(&vnet).unwrap(), frame, mtu + 14) else {
            self.stats.invalid_trains += 1;
            self.work = work;
            return;
        };
        self.stats.trains += 1;
        let destination = if self.unconnected {
            let Some(destination) = packet_destination(&frame[14..]) else {
                self.stats.invalid_trains += 1;
                self.work = work;
                return;
            };
            Some(destination)
        } else { None };
        // Pending raw packets may not be overtaken by a newly submitted
        // aggregate. Timed GSO is allowed only for a bounded batch.
        if self.pending.is_empty() {
            if let Some(native) = self.native_gso.as_mut() {
                let due = schedule.as_ref().and_then(|plan| {
                    if !native.txtime_enabled { return None; }
                    plan.gso_due(split.segment_count(), split.full_ip_segment_len())
                });
                if schedule.is_some() && due.is_none() {
                    self.stats.native_gso_timing_fallbacks += 1;
                } else {
                    let route_ready = match &self.route_service {
                        Some(service) => match packet_tuple(&frame[14..]).and_then(|(local, peer, _)| {
                            service.current(super::linux_link_route::RouteKey { local, peer })
                        }) {
                            Some(route) => {
                                native.ethernet[..6].copy_from_slice(&route.next_hop);
                                native.ethernet[6..12].copy_from_slice(&route.source);
                                native.destination.sll_addr[..6].copy_from_slice(&route.next_hop);
                                true
                            }
                            None => false,
                        },
                        None => true,
                    };
                    if !route_ready {
                        self.stats.native_gso_route_fallbacks += 1;
                    } else {
                        match native.send(frame, mss, due) {
                            Ok(count) => {
                                self.stats.native_gso_trains += 1;
                                if due.is_some() {
                                    self.stats.native_gso_timed_trains += 1;
                                    self.stats.native_gso_timed_segments += count;
                                    self.stats.timed_segments += count;
                                }
                                self.stats.accepted_segments += count;
                                self.work = work;
                                return;
                            }
                            Err(error) => {
                                let errno = error.raw_os_error().unwrap_or(libc::EIO);
                                self.stats.native_gso_last_errno = errno;
                                self.stats.native_gso_fallbacks += 1;
                                if matches!(errno, libc::EAGAIN | libc::ENOBUFS) {
                                    self.stats.native_gso_backpressure += 1;
                                }
                            }
                        }
                    }
                }
            }
        }
        // Build only per-packet headers. sendmmsg gathers each header and
        // its borrowed payload directly from the aggregate; the routed socket
        // still performs its normal kernel copy and firewall processing.
        const HEADER: usize = 14 + 60 + 60;
        loop {
            let mut headers = [[0u8; HEADER]; TX_BATCH];
            let mut iov: [[libc::iovec; 2]; TX_BATCH] = unsafe { std::mem::zeroed() };
            let mut msgs: [libc::mmsghdr; TX_BATCH] = unsafe { std::mem::zeroed() };
            let mut count = 0;
            let mut control = [TxtimeControl([0;32]);TX_BATCH];
            let mut times = [None;TX_BATCH];
            let mut parts = [(0usize, 0usize, 0usize); TX_BATCH];
            for header in &mut headers {
                let Some((n, payload)) = split.next_parts(frame, header) else { break; };
                let header_len = n - 14;
                let payload_len = payload.len();
                iov[count][0] = libc::iovec {
                    iov_base: header[14..n].as_ptr().cast_mut().cast(), iov_len: header_len,
                };
                iov[count][1] = libc::iovec {
                    iov_base: frame[payload.clone()].as_ptr().cast_mut().cast(), iov_len: payload_len,
                };
                parts[count] = (n, payload.start, payload.end);
                msgs[count].msg_hdr.msg_iov = iov[count].as_mut_ptr();
                msgs[count].msg_hdr.msg_iovlen = 2;
                if let Some(destination) = &destination { attach_destination(&mut msgs[count].msg_hdr, destination); }
                if let Some(schedule) = schedule.as_mut() {
                    let due = schedule.next(header_len + payload_len);
                    times[count] = Some(due);
                    attach_txtime(&mut msgs[count].msg_hdr, &mut control[count], due);
                }
                count += 1;
            }
            if count == 0 { break; }
            let mut sent = 0;
            let mut defer_suffix = !self.pending.is_empty();
            if !defer_suffix {
                match self.send_batch(fd, &mut msgs[..count]) {
                    Ok(n) => {
                        sent = n;
                        if schedule.is_some() { self.stats.timed_segments += n as u64; }
                        defer_suffix = n < count;
                    }
                    Err(errno) if matches!(errno, libc::EAGAIN | libc::ENOBUFS) => {
                        self.on_send_error(errno);
                        defer_suffix = true;
                    }
                    Err(_) => {} // classify a rare permanent error individually
                }
            }
            // Only unaccepted packets need owned, contiguous retry storage.
            for i in sent..count {
                let (header, lo, hi) = parts[i];
                let mut bytes = Vec::with_capacity(header - 14 + hi - lo);
                bytes.extend_from_slice(&headers[i][14..header]);
                bytes.extend_from_slice(&frame[lo..hi]);
                if defer_suffix {
                    self.pending.push_back((bytes, times[i]));
                    self.stats.deferred_segments += 1;
                } else {
                    self.send_one_at(fd, &bytes, times[i]);
                }
            }
        }
        self.work = work;
    }
}

#[derive(Clone, Copy)]
enum RawAddress {
    V4(libc::sockaddr_in),
    V6(libc::sockaddr_in6),
}
impl RawAddress {
    fn ptr(&self) -> *const libc::sockaddr {
        match self {
            Self::V4(a) => (a as *const libc::sockaddr_in).cast(),
            Self::V6(a) => (a as *const libc::sockaddr_in6).cast(),
        }
    }
    fn len(&self) -> libc::socklen_t {
        match self {
            Self::V4(a) => core::mem::size_of_val(a) as _,
            Self::V6(a) => core::mem::size_of_val(a) as _,
        }
    }
}
fn addr(ip: IpAddr) -> RawAddress {
    match ip {
        IpAddr::V4(ip) => RawAddress::V4(libc::sockaddr_in {
            sin_family: libc::AF_INET as _, sin_port: 0,
            sin_addr: libc::in_addr { s_addr: u32::from_ne_bytes(ip.octets()) },
            sin_zero: [0; 8],
        }),
        IpAddr::V6(ip) => RawAddress::V6(libc::sockaddr_in6 {
            sin6_family: libc::AF_INET6 as _, sin6_port: 0, sin6_flowinfo: 0,
            sin6_addr: libc::in6_addr { s6_addr: ip.octets() }, sin6_scope_id: 0,
        }),
    }
}
fn packet_destination(bytes: &[u8]) -> Option<RawAddress> {
    match bytes.first()? >> 4 {
        4 => Some(addr(Ipv4Addr::from(<[u8; 4]>::try_from(bytes.get(16..20)?).ok()?).into())),
        6 => Some(addr(Ipv6Addr::from(<[u8; 16]>::try_from(bytes.get(24..40)?).ok()?).into())),
        _ => None,
    }
}
fn attach_destination(msg: &mut libc::msghdr, destination: &RawAddress) {
    msg.msg_name = destination.ptr().cast_mut().cast();
    msg.msg_namelen = destination.len();
}

// Nonblocking batched ingress. Each slot can hold a full GRO record;
// bounds are a per-syscall batch size, not a byte-rate or receive-window cap.
const RX_BATCH: usize = 32;
const RX_BATCH_MAX: usize = 128;
struct RxBatch {
    slots: usize,
    calls: u64,
    received: u64,
    full: u64,
    records: Vec<u8>,
    lengths: [usize; RX_BATCH_MAX],
    next: usize,
    count: usize,
    #[cfg(feature = "repair-fec-experiment")]
    timestamp_sample: bool,
    #[cfg(feature = "repair-fec-experiment")]
    timestamp_controls: Option<Box<[[usize;8]]>>,
    #[cfg(feature = "repair-fec-experiment")]
    timestamps: [Option<u64>;RX_BATCH_MAX],
}
impl RxBatch {
    fn new() -> Self {
        let slots=match std::env::var("QTCP_LAB_RX_BATCH_SLOTS").as_deref() {
            Ok("64")=>64, Ok("128")=>128, _=>RX_BATCH,
        };
        Self::with_slots(slots)
    }
    fn with_slots(slots:usize)->Self {
        assert!(matches!(slots,32|64|128));
        Self {
            slots,calls:0,received:0,full:0,
            records: vec![0; slots * RECORD_LEN],
            lengths: [0; RX_BATCH_MAX],
            next: 0,
            count: 0,
            #[cfg(feature = "repair-fec-experiment")]
            timestamp_sample: std::env::var("QTCP_LAB_PACKET_RX_AGE").as_deref()==Ok("1"),
            #[cfg(feature = "repair-fec-experiment")]
            timestamp_controls: (std::env::var("QTCP_LAB_PACKET_RX_EXACT").as_deref()==Ok("1"))
                .then(||vec![[0usize;8];slots].into_boxed_slice()),
            #[cfg(feature = "repair-fec-experiment")]
            timestamps: [None;RX_BATCH_MAX],
        }
    }
    #[cfg(feature = "repair-fec-experiment")]
    fn last_timestamp(&self)->Option<u64> {
        self.timestamp_controls.as_ref()?;
        self.next.checked_sub(1).and_then(|i|self.timestamps.get(i).copied().flatten())
    }
    fn refill<const N:usize>(&mut self,fd:RawFd)->Option<()> {
        debug_assert_eq!(self.slots,N);
        let mut iov: [libc::iovec; N] = unsafe { core::mem::zeroed() };
        let mut msgs: [libc::mmsghdr; N] = unsafe { core::mem::zeroed() };
        for (i, slot) in self.records.chunks_exact_mut(RECORD_LEN).enumerate() {
            iov[i] = libc::iovec {
                iov_base: slot.as_mut_ptr().cast(),
                iov_len: slot.len(),
            };
            msgs[i].msg_hdr.msg_iov = &mut iov[i];
            msgs[i].msg_hdr.msg_iovlen = 1;
        }
        // Only the first record needs an ancillary timestamp to sample
        // FIFO residence. No control buffer or logging in normal mode.
        #[cfg(feature = "repair-fec-experiment")]
        let mut timestamp_control=[0usize; 8];
        #[cfg(feature = "repair-fec-experiment")]
        if let Some(controls)=self.timestamp_controls.as_mut() {
            for (msg,control) in msgs.iter_mut().zip(controls.iter_mut()) {
                msg.msg_hdr.msg_control=control.as_mut_ptr().cast();
                msg.msg_hdr.msg_controllen=core::mem::size_of_val(control) as _;
            }
        } else if self.timestamp_sample {
            msgs[0].msg_hdr.msg_control=timestamp_control.as_mut_ptr().cast();
            msgs[0].msg_hdr.msg_controllen=core::mem::size_of_val(&timestamp_control) as _;
        }
        // Never wait to fill a batch; one ready packet is sufficient.
        let n = loop {
            let n = unsafe {
                libc::recvmmsg(
                    fd, msgs.as_mut_ptr(), N as _,
                    libc::MSG_DONTWAIT as _, core::ptr::null_mut(),
                )
            };
            if n > 0 {
                break n as usize;
            }
            if n == 0 || io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
                return None;
            }
        };
        #[cfg(feature = "repair-fec-experiment")]
        if self.timestamp_sample {
            if let Some(age)=packet_queue_age_us(&msgs[0].msg_hdr) {
                if age>=1000 {crate::rx_trace::phase_event('U',0,age,n);}
            }
        }
        #[cfg(feature = "repair-fec-experiment")]
        if self.timestamp_controls.is_some() {
            for (slot,msg) in self.timestamps.iter_mut().zip(&msgs[..n]) {
                *slot=packet_arrival_ns(&msg.msg_hdr);
            }
        }
        self.calls+=1; self.received+=n as u64; self.full+=u64::from(n==N);
        self.next = 0;
        self.count = n;
        for (len, msg) in self.lengths.iter_mut().zip(&msgs[..n]) {
            *len = if msg.msg_hdr.msg_flags & libc::MSG_TRUNC != 0 {
                0
            } else {
                msg.msg_len as usize
            };
        }
        Some(())
    }
    fn advance(&mut self, fd: RawFd) -> Option<(usize, usize)> {
        if self.next == self.count {
            match self.slots {
                64=>self.refill::<64>(fd)?,
                128=>self.refill::<128>(fd)?,
                _=>self.refill::<RX_BATCH>(fd)?,
            }
        }
        let i = self.next;
        self.next += 1;
        let start = i * RECORD_LEN;
        Some((start, self.lengths[i]))
    }
}

/// Linux kernel RX timestamp, same realtime clock as the lab journal.
/// The kernel populates a bounded ancillary buffer; reject missing,
/// truncated or malformed control messages rather than inventing an age.
#[cfg(feature = "repair-fec-experiment")]
fn packet_queue_age_us(msg:&libc::msghdr)->Option<usize> {
    let arrived=std::time::UNIX_EPOCH.checked_add(std::time::Duration::from_nanos(packet_arrival_ns(msg)?))?;
    usize::try_from(std::time::SystemTime::now().duration_since(arrived).ok()?.as_micros()).ok()
}
#[cfg(feature = "repair-fec-experiment")]
fn packet_arrival_ns(msg:&libc::msghdr)->Option<u64> {
    if msg.msg_flags & libc::MSG_CTRUNC != 0 {return None;}
    let mut cmsg=unsafe{libc::CMSG_FIRSTHDR(msg)};
    while !cmsg.is_null() {
        let header=unsafe{&*cmsg};
        if header.cmsg_level==libc::SOL_SOCKET && header.cmsg_type==libc::SCM_TIMESTAMPNS
            && (header.cmsg_len as usize) >= unsafe{libc::CMSG_LEN(core::mem::size_of::<libc::timespec>() as u32)} as usize
        {
            let ts=unsafe{libc::CMSG_DATA(cmsg).cast::<libc::timespec>().read_unaligned()};
            if ts.tv_sec<0 || !(0..1_000_000_000).contains(&ts.tv_nsec){return None;}
            return (ts.tv_sec as u64).checked_mul(1_000_000_000)?.checked_add(ts.tv_nsec as u64);
        }
        cmsg=unsafe{libc::CMSG_NXTHDR(msg,cmsg)};
    }
    None
}

// The wildcard backend never accepts a transit packet merely because its
// TCP destination port matches. Only addresses assigned to this host qualify.
fn local_ip_addresses(interface: &str, family: IpAddr) -> io::Result<Vec<IpAddr>> {
    let mut head = core::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut head) } != 0 { return Err(io::Error::last_os_error()); }
    let mut out: Vec<IpAddr> = Vec::new();
    let mut it = head;
    while !it.is_null() {
        let entry = unsafe { &*it };
        let name = unsafe { std::ffi::CStr::from_ptr(entry.ifa_name) }.to_bytes();
        if (interface.is_empty() || name == interface.as_bytes()) && !entry.ifa_addr.is_null() {
            let af = unsafe { (*entry.ifa_addr).sa_family } as i32;
            if family.is_ipv4() && af == libc::AF_INET {
                let a = unsafe { &*entry.ifa_addr.cast::<libc::sockaddr_in>() };
                out.push(Ipv4Addr::from(a.sin_addr.s_addr.to_ne_bytes()).into());
            } else if family.is_ipv6() && af == libc::AF_INET6 {
                let a = unsafe { &*entry.ifa_addr.cast::<libc::sockaddr_in6>() };
                let ip = Ipv6Addr::from(a.sin6_addr.s6_addr);
                // Link-local IPv6 transmission would need an explicit scope ID.
                if !ip.is_unicast_link_local() { out.push(ip.into()); }
            }
        }
        it = entry.ifa_next;
    }
    unsafe { libc::freeifaddrs(head); }
    out.retain(|a| !a.is_unspecified() && !a.is_multicast());
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

fn packet_tuple(b: &[u8]) -> Option<(IpAddr, IpAddr, usize)> {
    match b.first()? >> 4 {
        4 if b.len() >= 40 && b[9] == 6 && u16::from_be_bytes([b[6], b[7]]) & 0x3fff == 0 => {
            let i = (b[0] as usize & 15) * 4;
            if i < 20 || b.len() < i + 20 { return None; }
            Some((Ipv4Addr::from(<[u8;4]>::try_from(&b[12..16]).ok()?).into(),
                  Ipv4Addr::from(<[u8;4]>::try_from(&b[16..20]).ok()?).into(), i))
        }
        6 if b.len() >= 60 && b[6] == 6 =>
            Some((Ipv6Addr::from(<[u8;16]>::try_from(&b[8..24]).ok()?).into(),
                  Ipv6Addr::from(<[u8;16]>::try_from(&b[24..40]).ok()?).into(), 40)),
        _ => None,
    }
}

/// An IPv4/IPv6 TCP device scoped to local addresses and a port policy.
/// A listener can accept any peer; TX uses the OS IP route. The caller must isolate the
/// selected tuple from host TCP; this device does not change firewall rules.
pub struct LinuxTcpDevice<const MTU: usize> {
    fd: OwnedFd,
    tx: LinuxTcpTx,
    rx: Option<OwnedFd>,
    rx_batch: RxBatch,
    rx_gro_cursor: Option<(Split, usize, usize)>,
    rx_segment: Vec<u8>,
    rx_gro: u64,
    rx_segments: u64,
    rx_coalesced: u64,
    rx_rejected: u64,
    rx_queue_stats: LinuxPacketRxQueueStats,
    local: IpAddr,
    peer: Option<IpAddr>,
    ports: LinuxTcpPorts,
    interface: String,
    local_addresses: Vec<IpAddr>,
    addresses_checked: std::time::Instant,
    #[cfg(feature = "socket-tcp")]
    history_key: String,
}
impl<const MTU: usize> LinuxTcpDevice<MTU> {
    /// Open the default offload-aware backend. Requires CAP_NET_RAW.
    pub fn new(
        interface: &str,
        local: Ipv4Addr,
        peer: Ipv4Addr,
        ports: LinuxTcpPorts,
    ) -> io::Result<Self> {
        Self::with_rx_mode(interface, local, peer, ports, LinuxTcpRxMode::OffloadAware)
    }

    /// Select a receive policy. Default mode does not silently downgrade.
    pub fn with_rx_mode(
        interface: &str,
        local: Ipv4Addr,
        peer: Ipv4Addr,
        ports: LinuxTcpPorts,
        mode: LinuxTcpRxMode,
    ) -> io::Result<Self> {
        Self::open(interface, local.into(), Some(peer.into()), ports, mode)
    }

    /// Open a dedicated local TCP listener for arbitrary IPv4 peers. The
    /// user-space TCP stack demultiplexes connections by their full tuple;
    /// each outgoing packet is routed to its own IPv4 destination.
    pub fn listen(interface: &str, local: Ipv4Addr, local_port: u16) -> io::Result<Self> {
        Self::listen_ip(interface, local.into(), local_port)
    }

    /// Open a routed IPv4 or IPv6 TCP device. A wildcard local address is
    /// valid only for a listener and tracks addresses assigned to the host.
    pub fn new_ip(interface: &str, local: IpAddr, peer: IpAddr, ports: LinuxTcpPorts) -> io::Result<Self> {
        Self::open(interface, local, Some(peer), ports, LinuxTcpRxMode::OffloadAware)
    }
    pub fn listen_ip(interface: &str, local: IpAddr, local_port: u16) -> io::Result<Self> {
        Self::open(interface, local, None, LinuxTcpPorts::Accept { local_port }, LinuxTcpRxMode::OffloadAware)
    }
    fn open(interface: &str, local: IpAddr, peer: Option<IpAddr>, ports: LinuxTcpPorts,
        mode: LinuxTcpRxMode) -> io::Result<Self> {
        let (_, wire_port, local_first, local_last) = ports.fields();
        if !(if local.is_ipv6() { 1280 } else { 68 }..=u16::MAX as usize).contains(&MTU)
            || peer.is_some_and(|p| p.is_ipv4() != local.is_ipv4() || local.is_unspecified())
            || (local.is_ipv6() && matches!(mode, LinuxTcpRxMode::LegacyIpv4))
            || wire_port == 0
            || local_first == 0
            || local_first > local_last
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid IP address family, MTU, or TCP ports",
            ));
        }
        let fd = unsafe {
            libc::socket(
                if local.is_ipv6() { libc::AF_INET6 } else { libc::AF_INET },
                libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                libc::IPPROTO_TCP,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let on: libc::c_int = 1;
        let ret = unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                if local.is_ipv6() { libc::IPPROTO_IPV6 } else { libc::IPPROTO_IP },
                if local.is_ipv6() { libc::IPV6_HDRINCL } else { libc::IP_HDRINCL },
                (&on as *const libc::c_int).cast(),
                std::mem::size_of_val(&on) as _,
            )
        };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }
        // Leave per-socket headroom for gigabit bursts. As with the receive
        // queue, normal SO_SNDBUF respects wmem_max. Only if the process
        // already has CAP_NET_ADMIN may it request the per-socket override;
        // CAP_NET_RAW alone still works with the ordinary kernel limit.
        let send_buffer: libc::c_int = 4 * 1024 * 1024;
        unsafe {
            libc::setsockopt(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_SNDBUF,
                (&send_buffer as *const libc::c_int).cast(),
                std::mem::size_of_val(&send_buffer) as _);
        }
        let mut actual: libc::c_int = 0;
        let mut cap_len = core::mem::size_of_val(&actual) as libc::socklen_t;
        if unsafe { libc::getsockopt(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_SNDBUF,
            (&mut actual as *mut libc::c_int).cast(), &mut cap_len) } == 0
            && actual < send_buffer * 2
        {
            unsafe { libc::setsockopt(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_SNDBUFFORCE,
                (&send_buffer as *const libc::c_int).cast(), core::mem::size_of_val(&send_buffer) as _); }
        }
        let local_addr = addr(local);
        let ret = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                local_addr.ptr(),
                local_addr.len(),
            )
        };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }
        if let Some(peer) = peer {
            let peer_addr = addr(peer);
            let ret = unsafe {
                libc::connect(
                    fd.as_raw_fd(),
                    peer_addr.ptr(),
                    peer_addr.len(),
                )
            };
            if ret < 0 { return Err(io::Error::last_os_error()); }
        }
        // An unconnected raw IPv4 socket otherwise receives copies of
        // unrelated local TCP. This fd is TX-only for the offload-aware
        // listener; AF_PACKET performs the scoped receive filtering.
        if matches!(mode, LinuxTcpRxMode::OffloadAware) {
            let mut drop_all = libc::sock_filter { code: 0x06, jt: 0, jf: 0, k: 0 };
            let filter = libc::sock_fprog { len: 1, filter: &mut drop_all };
            if unsafe { libc::setsockopt(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_ATTACH_FILTER,
                (&filter as *const libc::sock_fprog).cast(), core::mem::size_of_val(&filter) as _) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        let rx = match mode {
            LinuxTcpRxMode::OffloadAware => Some(Self::packet_rx(interface, local, peer, ports)?),
            LinuxTcpRxMode::LegacyIpv4 => None,
        };
        #[cfg(feature = "socket-tcp")]
        let history_key = Self::history_key(fd.as_raw_fd(), interface, local, peer);
        Ok(Self {
            fd,
            tx: LinuxTcpTx {
                ingress_ack_span_recv: std::env::var("QTCP_LAB_ACK_SPAN_RECV_BATCH").as_deref()==Ok("1"),
                ingress_sack_coalesce: std::env::var("QTCP_LAB_INGRESS_SACK_COALESCE").as_deref()==Ok("1"),
                ingress_sack_union: std::env::var("QTCP_LAB_INGRESS_SACK_UNION").as_deref()==Ok("1"),
                ingress_sack_inplace: std::env::var("QTCP_LAB_SACK_INPLACE").as_deref()==Ok("1"),
                small_deferred_pool: std::env::var("QTCP_LAB_SMALL_DEFER_POOL").as_deref()==Ok("1"),
                unconnected: peer.is_none(),
                stats: LinuxTcpTxStats {
                    software_batching: cfg!(all(
                        feature = "segmentation-offload",
                        feature = "socket-tcp"
                    )) && MTU < MAX_TX_TRAIN_VALUE,
                    ..Default::default()
                },
                ..Default::default()
            },
            rx,
            rx_batch: RxBatch::new(),
            rx_gro_cursor: None,
            rx_segment: vec![0; MTU + 14],
            rx_gro: 0,
            rx_segments: 0,
            rx_coalesced: 0,
            rx_rejected: 0,
            rx_queue_stats: LinuxPacketRxQueueStats::default(),
            local,
            peer,
            ports,
            interface: interface.to_owned(),
            local_addresses: if local.is_unspecified() { local_ip_addresses(interface, local)? } else { vec![local] },
            addresses_checked: std::time::Instant::now(),
            #[cfg(feature = "socket-tcp")]
            history_key,
        })
    }
    #[cfg(feature = "socket-tcp")]
    fn history_key(fd: RawFd, interface: &str, local: IpAddr, peer: Option<IpAddr>) -> String {
        use std::fmt::Write;
        let mut name = String::new();
        for byte in interface.as_bytes() {
            let _ = write!(&mut name, "{byte:02x}");
        }
        // Query the socket's actual network namespace. A sysfs mount can
        // expose interfaces from the application namespace instead.
        let mut mac = String::new();
        if !interface.is_empty() && interface.len() < libc::IFNAMSIZ {
            let mut request: libc::ifreq = unsafe { core::mem::zeroed() };
            for (dst, &byte) in request.ifr_name.iter_mut().zip(interface.as_bytes()) {
                *dst = byte as _;
            }
            if unsafe { libc::ioctl(fd, libc::SIOCGIFHWADDR as _, &mut request) } == 0 {
                let hardware = unsafe { request.ifr_ifru.ifru_hwaddr };
                if matches!(hardware.sa_family, libc::ARPHRD_ETHER | libc::ARPHRD_LOOPBACK) {
                    for &byte in &hardware.sa_data[..6] {
                        let _ = write!(&mut mac, "{:02x}", byte as u8);
                    }
                }
            }
        }
        let mac = if mac.is_empty() { "nomac" } else { &mac };
        let suffix = peer.map(crate::socket::brutal_history::ip_key).unwrap_or_default();
        let local = crate::socket::brutal_history::ip_key(local);
        format!("l{name}-{mac}-{local}-{suffix}")
    }

    /// Resolve and enable an explicitly selected native link backend, without
    /// manually configuring Ethernet addresses. The caller must authorize
    /// link-layer TX for this path; resolving a route does not certify IP
    /// OUTPUT, NAT or other L3 security policy equivalence.
    #[cfg(feature = "segmentation-offload")]
    pub fn enable_native_link_gso_auto(&mut self, interface: &str) -> io::Result<()> {
        let initial = self.peer.map(|peer| super::linux_link_route::RouteKey {
            local: self.local,
            peer,
        });
        if interface.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "native link GSO requires an explicitly scoped Ethernet interface",
            ));
        }
        // The link socket is installed only after the monitor starts. Its
        // placeholder addresses are never used without a resolved route.
        let mut native = NativeGso::new(interface, [0; 6], [0; 6], self.local.is_ipv6())?;
        self.check_native_rx(&native, true)?;
        if self.tx.kernel_txtime_offset.is_some() {
            native.enable_txtime();
        }
        let service = super::linux_link_route::RouteService::start(
            self.fd.try_clone()?,
            interface.to_owned(),
            native.destination.sll_ifindex as u32,
            initial,
            MTU,
        )?;
        self.tx.native_gso = Some(native);
        self.tx.route_service = Some(service);
        Ok(())
    }

    /// Opt-in native GSO on a dedicated, explicitly selected Ethernet link.
    /// AF_PACKET TX bypasses the IP route and IP OUTPUT firewall; the caller
    /// must own the interface, select the actual next-hop MAC, and arrange
    /// routing and policy. The ordinary routed backend remains the default.
    #[cfg(feature = "segmentation-offload")]
    pub fn enable_native_link_gso(
        &mut self,
        interface: &str,
        source: [u8; 6],
        next_hop: [u8; 6],
    ) -> io::Result<()> {
        if self.peer.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "native link GSO requires one explicitly configured peer",
            ));
        }
        if source == [0; 6] || next_hop == [0; 6] || source[0] & 1 != 0 || next_hop[0] & 1 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unicast Ethernet addresses required",
            ));
        }
        let mut native = NativeGso::new(interface, source, next_hop, self.local.is_ipv6())?;
        if std::env::var("QTCP_LAB_NATIVE_PLAIN").as_deref()==Ok("1")
            && let (IpAddr::V4(local),Some(IpAddr::V4(peer)))=(self.local,self.peer)
        {
            native.plain_pair=Some((local.octets(),peer.octets()));
        }
        self.check_native_rx(&native, false)?;
        if self.tx.kernel_txtime_offset.is_some() {
            native.enable_txtime();
        }
        self.tx.route_service = None;
        self.tx.native_gso = Some(native);
        Ok(())
    }

    #[cfg(feature = "segmentation-offload")]
    fn check_native_rx(&self, native: &NativeGso, allow_unscoped: bool) -> io::Result<()> {
        let rx = self.rx.as_ref().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "native link GSO requires the scoped Ethernet receive backend",
            )
        })?;
        let mut bound: libc::sockaddr_ll = unsafe { core::mem::zeroed() };
        let mut len = core::mem::size_of_val(&bound) as libc::socklen_t;
        if unsafe {
            libc::getsockname(
                rx.as_raw_fd(),
                (&mut bound as *mut libc::sockaddr_ll).cast(),
                &mut len,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        if bound.sll_family != libc::AF_PACKET as _
            || (bound.sll_ifindex != native.destination.sll_ifindex
                && !(allow_unscoped && self.interface.is_empty() && bound.sll_ifindex == 0))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "GSO link differs from scoped receive interface",
            ));
        }
        Ok(())
    }

    /// Opt-in after verifying the egress qdisc is fq. This never edits qdisc
    /// or host configuration; failure leaves the normal user-space path intact.
    /// The caller must pass its current monotonic stack time and continue using
    /// that same clock for subsequent interface polls.
    pub fn enable_kernel_txtime(&mut self, current_stack_time: Instant) -> io::Result<()> {
        enable_socket_txtime(self.fd.as_raw_fd())?;
        let offset =
            i128::from(monotonic_ns()) - i128::from(current_stack_time.total_micros()) * 1000;
        self.tx.kernel_txtime_offset = Some(offset);
        #[cfg(feature = "segmentation-offload")]
        if let Some(native) = self.tx.native_gso.as_mut() {
            native.enable_txtime();
        }
        Ok(())
    }

    /// Descriptor to wait on for ingress readiness.
    pub fn rx_fd(&self) -> RawFd {
        self.rx.as_ref().unwrap_or(&self.fd).as_raw_fd()
    }

    /// Wait on this descriptor for POLLOUT if a train is pending and
    /// `tx_retry_delay()` is None.
    pub fn tx_fd(&self) -> RawFd { self.fd.as_raw_fd() }

    /// True when ingress records have already been copied from the kernel.
    /// A caller using single-packet polling must drain them before sleeping on
    /// the receive fd. As with kernel readiness, this is only a hint: an
    /// exhausted GRO cursor or rejected record may yield no packet.
    pub fn rx_buffered(&self) -> bool {
        self.rx_gro_cursor.is_some() || self.rx_batch.next < self.rx_batch.count
    }

    pub fn tx_pending(&self) -> bool { !self.tx.pending.is_empty() }

    /// Combine adjacent generated SACK ACKs without omitting any advertised range.
    /// Only affects the scoped synchronous ingress ACK batch.
    pub fn enable_ingress_sack_union(&mut self) { self.tx.ingress_sack_union = true; }
    /// Only within a caller's synchronous ingress poll, stage pure
    /// ACK datagrams for sendmmsg. Call end_ingress_ack_syscall_batch before
    /// returning or yielding the device. Single-packet polling is immediate.
    pub fn begin_ingress_ack_syscall_batch(&mut self) {
        self.tx.ingress_ack_batch = true;
    }

    /// End the scoped optimization and flush the already generated packets.
    /// In case of kernel backpressure the normal pending/retry path retains
    /// the unaccepted suffix; the caller must continue polling TX.
    pub fn end_ingress_ack_syscall_batch(&mut self) {
        self.tx.ingress_ack_batch = false;
        if !self.tx.pending.is_empty() {
            self.tx.flush_pending(self.fd.as_raw_fd());
        }
    }

    pub fn tx_retry_delay(&self) -> Option<std::time::Duration> {
        self.tx.retry_at.map(|at| at.saturating_duration_since(std::time::Instant::now()))
    }

    pub fn rx_stats(&self) -> LinuxTcpRxStats {
        LinuxTcpRxStats {
            offload_aware: self.rx.is_some(),
            gro_records: self.rx_gro,
            decoded_segments: self.rx_segments,
            coalesced_records: self.rx_coalesced,
            rejected_records: self.rx_rejected,
            batch_calls: self.rx_batch.calls,
            batch_records: self.rx_batch.received,
            full_batches: self.rx_batch.full,
            batch_slots: self.rx_batch.slots,
        }
    }

    /// Query the actual kernel packet receive queue size and cumulative drops.
    /// Neither these counters nor SO_RCVBUF include TCP's receive window.
    pub fn packet_rx_queue_stats(&mut self) -> io::Result<Option<LinuxPacketRxQueueStats>> {
        let Some(rx) = self.rx.as_ref() else { return Ok(None); };
        let fd = rx.as_raw_fd();
        let mut buffer = 0i32;
        let mut buffer_len = core::mem::size_of::<i32>() as libc::socklen_t;
        if unsafe { libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_RCVBUF,
            (&mut buffer as *mut i32).cast(), &mut buffer_len) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut stats = [0u32; 2];
        let mut len = core::mem::size_of_val(&stats) as libc::socklen_t;
        if unsafe { libc::getsockopt(fd, libc::SOL_PACKET, libc::PACKET_STATISTICS,
            stats.as_mut_ptr().cast(), &mut len) } != 0 {
            return Err(io::Error::last_os_error());
        }
        #[cfg(feature = "repair-fec-experiment")]
        if crate::rx_trace::phases_enabled() {
            crate::rx_trace::phase_event('D', 0, stats[0] as usize, stats[1] as usize);
        }
        self.rx_queue_stats.buffer_bytes = buffer.max(0) as usize;
        self.rx_queue_stats.packets += u64::from(stats[0]);
        self.rx_queue_stats.dropped += u64::from(stats[1]);
        Ok(Some(self.rx_queue_stats))
    }

    /// Actual Linux send socket memory budget (Linux reports the doubled value).
    pub fn tx_socket_buffer_bytes(&self) -> io::Result<usize> {
        let mut bytes: libc::c_int = 0;
        let mut len = core::mem::size_of_val(&bytes) as libc::socklen_t;
        let rc = unsafe { libc::getsockopt(self.fd.as_raw_fd(), libc::SOL_SOCKET,
            libc::SO_SNDBUF, (&mut bytes as *mut libc::c_int).cast(), &mut len) };
        if rc != 0 { return Err(io::Error::last_os_error()); }
        Ok(bytes.max(0) as usize)
    }

    /// Observe the routed TX backend, including batches and kernel send failures.
    pub fn tx_stats(&self) -> LinuxTcpTxStats {
        let mut stats = self.tx.stats;
        #[cfg(feature = "segmentation-offload")]
        {
            if let Some(service) = &self.tx.route_service {
                let (cached, ready) = service.counts();
                stats.native_gso_cached_routes = cached;
                stats.native_gso_ready_routes = ready;
                stats.native_gso_route_ready = ready > 0;
            } else {
                stats.native_gso_route_ready = self.tx.native_gso.is_some();
            }
        }
        stats
    }

    fn packet_rx(
        name: &str,
        local: IpAddr,
        peer: Option<IpAddr>,
        ports: LinuxTcpPorts,
    ) -> io::Result<OwnedFd> {
        let (dial, wire_port, local_first, local_last) = ports.fields();
        let ethertype = if local.is_ipv6() { libc::ETH_P_IPV6 } else { libc::ETH_P_IP } as u16;
        let eth_ip = ethertype.to_be();
        // Receive only; the normal route and firewall remain on the IPv4 TX socket.
        let fd = unsafe {
            libc::socket(
                libc::AF_PACKET,
                libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let raw = fd.as_raw_fd();
        let ifname = std::ffi::CString::new(name)?;
        let ifindex = if name.is_empty() { 0 } else { unsafe { libc::if_nametoindex(ifname.as_ptr()) } };
        if ifindex == 0 && !name.is_empty() {
            return Err(io::Error::last_os_error());
        }
        let set = |level, opt, value: i32| {
            let rc = unsafe {
                libc::setsockopt(
                    raw,
                    level,
                    opt,
                    (&value as *const i32).cast(),
                    std::mem::size_of::<i32>() as _,
                )
            };
            if rc != 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        };
        set(libc::SOL_PACKET, libc::PACKET_IGNORE_OUTGOING, 1)?;
        set(libc::SOL_PACKET, libc::PACKET_VNET_HDR, 1)?;
        // Leave queue headroom for multi-gigabit bursts and scheduling jitter.
        // Linux charges skb overhead against this ceiling; it does not reserve
        // the full buffer's memory at socket creation.
        const RX_QUEUE_REQUEST: i32 = 32 * 1024 * 1024;
        let request=RX_QUEUE_REQUEST;
        #[cfg(feature = "repair-fec-experiment")]
        let request=match std::env::var("QTCP_LAB_PACKET_RX_QUEUE_MIB") {
            Ok(v)=>v.parse::<i32>().ok().filter(|&m|m>0)
                .and_then(|m|m.checked_mul(512*1024))
                .filter(|&n|n<=i32::MAX/2)
                .ok_or_else(||io::Error::new(io::ErrorKind::InvalidInput,"invalid lab RX queue MiB"))?,
            Err(_)=>request,
        };
        #[cfg(feature = "repair-fec-experiment")]
        if std::env::var("QTCP_LAB_PACKET_RX_AGE").as_deref()==Ok("1")
            || std::env::var("QTCP_LAB_PACKET_RX_EXACT").as_deref()==Ok("1") {
            set(libc::SOL_SOCKET,libc::SO_TIMESTAMPNS,1)?;
        }
        set(libc::SOL_SOCKET, libc::SO_RCVBUF, request)?;
        // SO_RCVBUF may silently clamp at the system limit. If the process
        // already holds CAP_NET_ADMIN, use the per-socket override. CAP_NET_RAW
        // alone still works, with the actual queue size visible via telemetry.
        let mut actual = 0i32;
        let mut len = core::mem::size_of::<i32>() as libc::socklen_t;
        if unsafe { libc::getsockopt(raw, libc::SOL_SOCKET, libc::SO_RCVBUF,
            (&mut actual as *mut i32).cast(), &mut len) } == 0 && actual < request * 2 {
            let _ = set(libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, request);
        }
        // This filter sees Ethernet bytes before Linux prepends the virtio metadata.
        // Filter the two configured IPs and the exact direction/port in the kernel.
        // Build checks with a common reject target. For wildcard local
        // address the exact destination is checked against getifaddrs below.
        let emit = |code, jt, jf, k| libc::sock_filter { code, jt, jf, k };
        let mut filter = Vec::new();
        let mut rejects = Vec::new();
        let mut check = |load, offset, value| {
            filter.push(emit(load, 0, 0, offset));
            rejects.push(filter.len());
            filter.push(emit(0x15, 0, 0, value)); // reject on mismatch
        };
        check(0x28, 12, u32::from(ethertype));
        check(0x30, if local.is_ipv6() { 20 } else { 23 }, 6);
        for (value, offset) in [(peer, if local.is_ipv6() { 22 } else { 26 }),
                               (Some(local), if local.is_ipv6() { 38 } else { 30 })] {
            match value.filter(|ip| !ip.is_unspecified()) {
                Some(IpAddr::V4(ip)) => check(0x20, offset, u32::from(ip)),
                Some(IpAddr::V6(ip)) => {
                    for (i, part) in ip.octets().chunks_exact(4).enumerate() {
                        check(0x20, offset + (i as u32) * 4, u32::from_be_bytes(part.try_into().unwrap()));
                    }
                }
                None => {}
            }
        }
        if local.is_ipv4() { filter.push(emit(0xb1, 0, 0, 14)); }
        let (load, tcp) = if local.is_ipv6() { (0x28, 54) } else { (0x48, 14) };
        filter.push(emit(load, 0, 0, tcp + if dial { 0 } else { 2 }));
        rejects.push(filter.len());
        filter.push(emit(0x15, 0, 0, u32::from(wire_port)));
        let mut high = None;
        if dial {
            filter.push(emit(load, 0, 0, tcp + 2));
            rejects.push(filter.len());
            filter.push(emit(0x35, 0, 0, u32::from(local_first)));
            high = Some(filter.len());
            filter.push(emit(0x25, 0, 0, u32::from(local_last)));
        }
        filter.push(emit(0x06, 0, 0, u32::MAX));
        let reject = filter.len();
        filter.push(emit(0x06, 0, 0, 0));
        for index in rejects { filter[index].jf = (reject - index - 1) as u8; }
        if let Some(index) = high { filter[index].jt = (reject - index - 1) as u8; }
        let fprog = libc::sock_fprog {
            len: filter.len() as _,
            filter: filter.as_mut_ptr(),
        };
        if unsafe {
            libc::setsockopt(
                raw,
                libc::SOL_SOCKET,
                libc::SO_ATTACH_FILTER,
                (&fprog as *const libc::sock_fprog).cast(),
                std::mem::size_of_val(&fprog) as _,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        let addr = libc::sockaddr_ll {
            sll_family: libc::AF_PACKET as _,
            sll_protocol: eth_ip,
            sll_ifindex: ifindex as _,
            sll_hatype: 0,
            sll_pkttype: 0,
            sll_halen: 0,
            sll_addr: [0; 8],
        };
        if unsafe {
            libc::bind(
                raw,
                (&addr as *const libc::sockaddr_ll).cast(),
                std::mem::size_of_val(&addr) as _,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(fd)
    }

    fn accepts(local: IpAddr, peer: Option<IpAddr>, ports: LinuxTcpPorts, b: &[u8]) -> bool {
        let Some((source, destination, i)) = packet_tuple(b) else { return false; };
        if source.is_ipv4() != local.is_ipv4()
            || (!local.is_unspecified() && destination != local)
            || peer.is_some_and(|peer| source != peer)
            || source.is_unspecified() || source.is_multicast()
            || source == destination || source == IpAddr::V4(Ipv4Addr::BROADCAST) {
            return false;
        }
        let src = u16::from_be_bytes([b[i], b[i + 1]]);
        let dst = u16::from_be_bytes([b[i + 2], b[i + 3]]);
        match ports {
            LinuxTcpPorts::Dial { peer_port, local_first, local_last } =>
                src == peer_port && (local_first..=local_last).contains(&dst),
            LinuxTcpPorts::Accept { local_port } => dst == local_port,
        }
    }

}
#[doc(hidden)]
pub struct Inbound<'a>(&'a [u8], bool, #[cfg(feature = "repair-fec-experiment")] Option<u64>);
#[doc(hidden)]
pub struct Outbound<'a, const MTU: usize> {
    fd: RawFd,
    tx: &'a mut LinuxTcpTx,
    ingress: bool,
    #[cfg(feature = "segmentation-offload")]
    mss: Option<u16>,
    #[cfg(feature = "segmentation-offload")]
    pace: Option<WireSchedule>,
}

impl<const MTU: usize> LinuxTcpDevice<MTU> {
    fn outbound_for(fd: RawFd, tx: &mut LinuxTcpTx, ingress: bool) -> Outbound<'_, MTU> {
        Outbound {
            fd,
            tx,
            ingress,
            #[cfg(feature = "segmentation-offload")]
            mss: None,
            #[cfg(feature = "segmentation-offload")]
            pace: None,
        }
    }
}
impl RxToken for Inbound<'_> {
    fn tcp_checksum_prevalidated(&self) -> bool { self.1 }
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        #[cfg(feature = "repair-fec-experiment")]
        let _arrival=crate::rx_trace::PacketArrivalGuard::new(self.2);
        f(self.0)
    }
}
impl<const MTU: usize> TxToken for Outbound<'_, MTU> {
    #[cfg(feature = "segmentation-offload")]
    fn set_meta(&mut self, meta: PacketMeta) {
        self.mss = meta.segmentation_offload_size.map(|n| n.get());
        self.pace = meta.tx_pacing.zip(self.tx.kernel_txtime_offset).map(|(plan, offset)| WireSchedule::new(plan, offset));
    }

    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        #[cfg(feature = "segmentation-offload")]
        if let Some(mss) = self.mss {
            assert!(len <= if self.tx.native_gso.is_some() { MAX_NATIVE_TX_TRAIN_VALUE } else { MAX_TX_TRAIN_VALUE });
            self.tx.work.resize(len + 14, 0);
            // The emitter is not required to initialize every byte.
            self.tx.work[14..].fill(0);
            let result = f(&mut self.tx.work[14..]);
            self.tx.send_train(self.fd, MTU, len, mss, self.pace);
            return result;
        }
        let mut bytes = [0; MTU];
        let result = f(&mut bytes[..len]);
        #[cfg(feature = "repair-fec-experiment")]
        crate::rx_trace::event('T', 0, len, 0);
        #[cfg(all(feature = "segmentation-offload", feature = "socket-tcp"))]
        if self.tx.stats.software_batching {
            if bytes[0] >> 4 == 6 {
                if let Ok(ip) = Ipv6Packet::new_checked(&bytes[..len]) {
                    if ip.next_header() == IpProtocol::Tcp {
                        let end = 40 + ip.payload_len() as usize;
                        let (src, dst) = (IpAddress::Ipv6(ip.src_addr()), IpAddress::Ipv6(ip.dst_addr()));
                        if let Ok(mut tcp) = TcpPacket::new_checked(&mut bytes[40..end]) {
                            tcp.fill_checksum(&src, &dst);
                        }
                    }
                }
            } else if let Ok(ip) = Ipv4Packet::new_checked(&bytes[..len]) {
                if ip.next_header() == IpProtocol::Tcp {
                    let header = ip.header_len() as usize;
                    let end = ip.total_len() as usize;
                    let (src, dst) = (IpAddress::Ipv4(ip.src_addr()), IpAddress::Ipv4(ip.dst_addr()));
                    if let Ok(mut tcp) = TcpPacket::new_checked(&mut bytes[header..end]) {
                        tcp.fill_checksum(&src, &dst);
                    }
                }
            }
        }
        #[cfg(feature = "segmentation-offload")]
        let due = self.pace.map(|mut plan| plan.next(len));
        #[cfg(not(feature = "segmentation-offload"))]
        let due = None;
        if self.ingress && self.tx.ingress_ack_batch && due.is_none()
            && ingress_pure_ack(&bytes[..len]) {
            // No waiting to fill: flush before another receive syscall or
            // in poll_tx. The opt-in receiver may supersede strictly covered
            // consecutive SACK reports rather than add another datagram.
            self.tx.stage_ingress_ack(&bytes[..len]);
            if self.tx.pending.len() >= TX_BATCH {
                self.tx.flush_pending(self.fd);
            }
        } else if due.is_some() {
            if self.ingress && self.tx.ingress_ack_batch {
                self.tx.flush_pending(self.fd);
            }
            self.tx.send_one_at(self.fd, &bytes[..len], due);
        } else {
            if self.ingress && self.tx.ingress_ack_batch {
                self.tx.flush_pending(self.fd);
            }
            self.tx.send_one(self.fd, &bytes[..len]);
        }
        result
    }
}
impl<const MTU: usize> Device for LinuxTcpDevice<MTU> {
    type RxToken<'a> = Inbound<'a>;
    type TxToken<'a> = Outbound<'a, MTU>;
    fn receive(&mut self, timestamp: Instant) -> Option<(Inbound<'_>, Outbound<'_, MTU>)> {
        self.receive_coalesced(timestamp, |_, _| false)
    }
    fn receive_coalesced(&mut self, _: Instant, mut accept: impl FnMut(&[u8], usize) -> bool)
        -> Option<(Inbound<'_>, Outbound<'_, MTU>)>
    {
        if self.local.is_unspecified() && self.addresses_checked.elapsed().as_secs() >= 1 {
            self.addresses_checked = std::time::Instant::now();
            if let Ok(addresses) = local_ip_addresses(&self.interface, self.local) {
                self.local_addresses = addresses;
            }
        }
        // RX must remain live while TX is backpressured, notably for SACKs
        // and cumulative ACKs that release the sender's window.
        if let Some((split, offset, len)) = self.rx_gro_cursor.as_mut() {
            if let Some(end) = split.next(
                &self.rx_batch.records[*offset..*offset + *len], &mut self.rx_segment
            ) {
                self.rx_segments += 1;
                return Some((
                    Inbound(&self.rx_segment[14..end], true, #[cfg(feature = "repair-fec-experiment")] None),
                    Self::outbound_for(self.fd.as_raw_fd(), &mut self.tx, true),
                ));
            }
            self.rx_gro_cursor = None;
        }
        let fd = self.rx_fd();
        let mut inspected = 0;
        let (offset, len, checksum_prevalidated) = loop {
            // Preserve the compatibility backend's limited scan of unrelated
            // packets, but never strand records already read from the kernel.
            if inspected >= 64 && self.rx_batch.next == self.rx_batch.count {
                if self.tx.ingress_ack_batch { self.tx.flush_pending(self.fd.as_raw_fd()); }
                return None;
            }
            inspected += 1;
            // Experiment: span consecutive immediately-ready recvmmsg batches
            // within the *same* caller-owned ACK scope. No extra wait, timer,
            // or packet limit: flush at TX_BATCH, control traffic, empty RX,
            // or scope end (cooperative poll yields).
            if self.tx.ingress_ack_batch && !self.tx.ingress_ack_span_recv
                && self.rx_batch.next == self.rx_batch.count {
                self.tx.flush_pending(self.fd.as_raw_fd());
            }
            let Some((start,n))=self.rx_batch.advance(fd) else {
                if self.tx.ingress_ack_batch && self.tx.ingress_ack_span_recv {
                    self.tx.flush_pending(self.fd.as_raw_fd());
                }
                return None;
            };
            let record = &mut self.rx_batch.records[start..start + n];
            if self.rx.is_none() {
                if Self::accepts(self.local, self.peer, self.ports, record) && (!self.local.is_unspecified() || packet_tuple(record).is_some_and(|(_,dst,_)| self.local_addresses.contains(&dst))) {
                    break (start, n, false);
                }
                continue;
            }
            let Some(meta) = Virtio::parse(record) else {
                continue;
            };
            let l3 = VNET_LEN + 14;
            if n < l3 || !Self::accepts(self.local, self.peer, self.ports, &record[l3..]) || (self.local.is_unspecified() && !packet_tuple(&record[l3..]).is_some_and(|(_,dst,_)| self.local_addresses.contains(&dst))) {
                continue;
            }
            let frame = &mut record[VNET_LEN..];
            if meta.is_gso() {
                let Some(mut split) = Split::new(meta, frame, MTU + 14) else {
                    self.rx_rejected += 1;
                    continue;
                };
                self.rx_gro += 1;
                if split.aggregate_candidate(frame) && accept(&frame[14..], split.segment_count()) {
                    let end = split.normalize_aggregate(frame);
                    self.rx_coalesced += 1;
                    self.rx_segments += split.segment_count() as u64;
                    break (start + l3, end - 14, true);
                }
                if let Some(end) = split.next(frame, &mut self.rx_segment) {
                    self.rx_segments += 1;
                    // Keep the original GRO record alive until its last
                    // segment has been consumed. No per-segment heap buffer.
                    self.rx_gro_cursor = Some((split, start + VNET_LEN, n - VNET_LEN));
                    return Some((
                        Inbound(&self.rx_segment[14..end], true, #[cfg(feature = "repair-fec-experiment")] None),
                        Self::outbound_for(self.fd.as_raw_fd(), &mut self.tx, true),
                    ));
                }
            } else {
                if n - l3 > MTU || (meta.partial && !meta.complete_tcp(frame)) {
                    self.rx_rejected += 1;
                    continue;
                }
                break (start + l3, n - l3, meta.partial);
            }
        };
        // The RX token borrows the slot until protocol processing finishes.
        // The TX token borrows only the disjoint transmit state.
        Some((
            Inbound(&self.rx_batch.records[offset..offset + len], checksum_prevalidated, #[cfg(feature = "repair-fec-experiment")] self.rx_batch.last_timestamp()),
            Self::outbound_for(self.fd.as_raw_fd(), &mut self.tx, true),
        ))
    }
    fn transmit(&mut self, _: Instant) -> Option<Outbound<'_, MTU>> {
        if !self.tx.flush_pending(self.fd.as_raw_fd()) { return None; }
        Some(Self::outbound_for(self.fd.as_raw_fd(), &mut self.tx, false))
    }
    fn poll_tx(&mut self) -> bool {
        self.tx.flush_pending(self.fd.as_raw_fd())
    }
    fn poll_rx_buffered(&self) -> bool { self.rx_buffered() }
    fn poll_rx_ready(&self) -> bool {
        if self.rx_buffered() { return true; }
        let mut fd = libc::pollfd { fd: self.rx_fd(), events: libc::POLLIN, revents: 0 };
        // Non-consuming probe only; errors never disable regular ingress.
        (unsafe { libc::poll(&mut fd, 1, 0) > 0 }) && fd.revents & libc::POLLIN != 0
    }
    fn poll_clock(&self) -> Option<fn() -> Instant> {
        Some(|| Instant::from(std::time::Instant::now()))
    }
    #[cfg(feature = "socket-tcp")]
    fn brutal_history_path(&self) -> Option<(crate::wire::IpAddress, crate::wire::IpAddress, String)> {
        self.peer.map(|peer| (self.local.into(), peer.into(),
              self.history_key.clone()))
    }
    #[cfg(feature = "socket-tcp")]
    fn brutal_history_namespace(&self) -> Option<(crate::wire::IpAddress, String)> {
        self.peer.is_none().then(|| (self.local.into(), self.history_key.clone()))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ip;
        c.max_transmission_unit = MTU;
        #[cfg(all(feature = "segmentation-offload", feature = "socket-tcp"))]
        if self.tx.stats.software_batching {
            let native = self.tx.native_gso.is_some();
            let size = core::num::NonZeroUsize::new(if native { MAX_NATIVE_TX_TRAIN_VALUE } else { MAX_TX_TRAIN_VALUE });
            if self.local.is_ipv6() { c.segmentation.tcpv6 = size; } else { c.segmentation.tcpv4 = size; }
            c.segmentation.sparse_train_bytes = core::num::NonZeroUsize::new(
                if native { MAX_NATIVE_TX_TRAIN_VALUE } else { MAX_TX_TRAIN_VALUE });
            c.segmentation.kernel_txtime = self.tx.kernel_txtime_offset.is_some();
            c.segmentation.native_gso_txtime = self.tx.native_gso.as_ref()
                .is_some_and(|native| native.txtime_enabled);
            // The device writes TCP checksums on both the ordinary path and
            // every split segment, while incoming data is still verified.
            c.checksum.tcp = Checksum::Rx;
        }
        c
    }
}

#[cfg(all(test, feature = "segmentation-offload", feature = "socket-tcp"))]
mod tx_tests {
    use super::*;
    use std::net::UdpSocket;

    #[test]
    fn unscoped_listener_accepts_distinct_sources_only_on_its_port() {
        let local = Ipv4Addr::new(192,0,2,1);
        let first = Ipv4Addr::new(192,0,2,2);
        let second = Ipv4Addr::new(198,51,100,5);
        let ports = LinuxTcpPorts::Accept { local_port: 41000 };
        let mut packet = [0;40];
        packet[0] = 0x45;
        packet[9] = 6;
        packet[12..16].copy_from_slice(&first.octets());
        packet[16..20].copy_from_slice(&local.octets());
        packet[22..24].copy_from_slice(&41000u16.to_be_bytes());
        assert!(LinuxTcpDevice::<1400>::accepts(local.into(), None, ports, &packet));
        assert!(LinuxTcpDevice::<1400>::accepts(local.into(), Some(first.into()), ports, &packet));
        packet[12..16].copy_from_slice(&second.octets());
        assert!(LinuxTcpDevice::<1400>::accepts(local.into(), None, ports, &packet));
        assert!(!LinuxTcpDevice::<1400>::accepts(local.into(), Some(first.into()), ports, &packet));
        packet[12..16].fill(0);
        assert!(!LinuxTcpDevice::<1400>::accepts(local.into(), None, ports, &packet));
        packet[12..16].copy_from_slice(&second.octets());
        packet[22..24].copy_from_slice(&41001u16.to_be_bytes());
        assert!(!LinuxTcpDevice::<1400>::accepts(local.into(), None, ports, &packet));
        // Transmission is routed to the emitted destination, not the last
        // received peer or a globally configured address.
        packet[16..20].copy_from_slice(&first.octets());
        let a = packet_destination(&packet).unwrap();
        packet[16..20].copy_from_slice(&second.octets());
        let b = packet_destination(&packet).unwrap();
        assert!(matches!(a, RawAddress::V4(v) if v.sin_addr.s_addr.to_ne_bytes() == first.octets()));
        assert!(matches!(b, RawAddress::V4(v) if v.sin_addr.s_addr.to_ne_bytes() == second.octets()));
    }

    #[test]
    fn ipv6_listener_checks_family_addresses_and_ports() {
        let local: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let peer: Ipv6Addr = "2001:db8::2".parse().unwrap();
        let ports = LinuxTcpPorts::Accept { local_port: 41000 };
        let mut packet = [0u8;60];
        packet[0] = 0x60;
        packet[6] = 6;
        packet[8..24].copy_from_slice(&peer.octets());
        packet[24..40].copy_from_slice(&local.octets());
        packet[42..44].copy_from_slice(&41000u16.to_be_bytes());
        assert!(LinuxTcpDevice::<1400>::accepts(local.into(), Some(peer.into()), ports, &packet));
        assert!(LinuxTcpDevice::<1400>::accepts(Ipv6Addr::UNSPECIFIED.into(), None, ports, &packet));
        assert!(!LinuxTcpDevice::<1400>::accepts(Ipv4Addr::UNSPECIFIED.into(), None, ports, &packet));
        assert!(matches!(packet_destination(&packet).unwrap(), RawAddress::V6(v) if v.sin6_addr.s6_addr == local.octets()));
        packet[42..44].copy_from_slice(&41001u16.to_be_bytes());
        assert!(!LinuxTcpDevice::<1400>::accepts(local.into(), None, ports, &packet));
    }

    fn pure_v4_ack(marker: u32, flags: u8) -> [u8;40] {
        let mut b=[0u8;40];
        b[0]=0x45; b[2..4].copy_from_slice(&40u16.to_be_bytes());
        b[6]=0x40; b[9]=6; b[12..20].copy_from_slice(&[192,0,2,1,192,0,2,2]);
        b[28..32].copy_from_slice(&marker.to_be_bytes()); b[32]=0x50; b[33]=flags;
        b
    }

    #[test]
    fn ingress_ack_classifier_rejects_payload_control_and_fragmentation() {
        let base=pure_v4_ack(123,0x10);
        assert!(ingress_pure_ack(&base));
        for flags in [0,0x11,0x12,0x14,0x18,0x30,0x50,0x90] {
            assert!(!ingress_pure_ack(&pure_v4_ack(123,flags)));
        }
        let mut b=base;
        b[6]=0x20; assert!(!ingress_pure_ack(&b));
        b=base; b[7]=1; assert!(!ingress_pure_ack(&b));
        b=base; b[32]=0x51; assert!(!ingress_pure_ack(&b));
        for n in 0..40 { assert!(!ingress_pure_ack(&base[..n])); }
        let mut b=base.to_vec(); b.push(17); b[2..4].copy_from_slice(&41u16.to_be_bytes());
        assert!(!ingress_pure_ack(&b));
        let mut options=base.to_vec(); options.extend_from_slice(&[1,1,1,1]);
        options[2..4].copy_from_slice(&44u16.to_be_bytes()); options[32]=0x60;
        assert!(ingress_pure_ack(&options));
        let mut v6=[0u8;60]; v6[0]=0x60; v6[4..6].copy_from_slice(&20u16.to_be_bytes());
        v6[6]=6; v6[52]=0x50; v6[53]=0x10;
        assert!(ingress_pure_ack(&v6));
        v6[6]=44; assert!(!ingress_pure_ack(&v6));
    }

    #[test]
    fn sack_coalescing_only_replaces_strictly_superseded_receipts() {
        fn ack(cum:u32,lo:u32,hi:u32)->Vec<u8>{
            let mut v=pure_v4_ack(cum,0x10).to_vec();
            v.extend_from_slice(&[1,1,5,10]);
            v.extend_from_slice(&lo.to_be_bytes());v.extend_from_slice(&hi.to_be_bytes());
            v[2..4].copy_from_slice(&52u16.to_be_bytes());v[32]=0x80;
            v[34..36].copy_from_slice(&100u16.to_be_bytes());v
        }
        for cum in [100,u32::MAX-100]{
            let s=|lo:u32,hi:u32|ack(cum,cum.wrapping_add(lo),cum.wrapping_add(hi));
            let x=s(20,40);let y=s(20,60);
            assert!(extending_sack_ack(&x,&y));assert!(extending_sack_ack(&x,&s(10,40)));
            assert!(!extending_sack_ack(&y,&x));assert!(!extending_sack_ack(&x,&x));
            assert!(!extending_sack_ack(&x,&s(50,60)));assert!(!extending_sack_ack(&x,&s(0,60)));
            assert!(!extending_sack_ack(&x,&ack(cum,cum.wrapping_sub(5),cum.wrapping_add(60))));
            let mut changed=y.clone();changed[35]+=1;assert!(!extending_sack_ack(&x,&changed));
            let mut changed=y.clone();changed[23]+=1;assert!(!extending_sack_ack(&x,&changed));
            let mut changed=y.clone();changed[40]=8;assert!(!extending_sack_ack(&x,&changed));
            let mut tx=LinuxTcpTx{ingress_sack_coalesce:true,..Default::default()};
            tx.stage_ingress_ack(&x);tx.stage_ingress_ack(&y);
            assert_eq!(tx.pending.len(),1);assert_eq!(tx.pending[0].0,y);
            assert_eq!(tx.stats.ingress_sack_superseded,1);
            tx.stage_ingress_ack(&s(70,80));assert_eq!(tx.pending.len(),2);
            let mut u=LinuxTcpTx{ingress_sack_union:true,..Default::default()};
            u.stage_ingress_ack(&s(20,40));u.stage_ingress_ack(&s(60,80));
            u.stage_ingress_ack(&s(100,120));assert_eq!(u.pending.len(),1);
            let p=&u.pending[0].0;let sacks=parse_ack_sacks(p).unwrap();
            assert_eq!(sacks.ranges,[(100,120),(60,80),(20,40)]);
            assert_eq!(checksum_finish(checksum_words(&p[..20])),0);
            assert_eq!(checksum_finish(6+(p.len()-20)as u32+checksum_words(&p[12..20])+checksum_words(&p[20..])),0);
            u.stage_ingress_ack(&s(140,160));assert_eq!(u.pending.len(),2);
            // Bridging two disjoint ranges preserves the union in one block.
            let both=union_sack_ack(&s(20,40),&s(60,80)).unwrap();
            let merged=union_sack_ack(&both,&s(40,60)).unwrap();
            let a=parse_ack_sacks(&merged).unwrap();assert_eq!(a.count,1);assert_eq!(a.ranges[0],(20,80));
            assert!(union_sack_ack(&merged,&s(25,30)).is_none());
        }
    }

    #[test]
    fn small_deferred_pool_reuses_only_accepted_buffers() {
        let mut tx=LinuxTcpTx{small_deferred_pool:true,..Default::default()};
        let a=pure_v4_ack(10,0x10);
        tx.defer(&a,None);
        let (bytes,due)=tx.pending.pop_front().unwrap();
        let ptr=bytes.as_ptr();
        tx.recycle_deferred(bytes,due);
        let b=pure_v4_ack(20,0x10);
        tx.defer(&b,None);
        assert_eq!(tx.pending[0].0,b);
        assert_eq!(tx.pending[0].0.as_ptr(),ptr);
        assert_eq!(tx.stats.small_deferred_reused,1);
        assert!(tx.recycled_small.is_empty());
        tx.recycle_deferred(vec![0;1400],None);
        tx.recycle_deferred(vec![0;40],Some(1));
        assert!(tx.recycled_small.is_empty());
    }

    #[test]
    fn sack_union_matches_byte_receipt_oracle_and_ipv6_checksum() {
        fn runs(mask:u8)->Vec<(u32,u32)>{
            let mut out=Vec::new();let mut i=0u32;
            while i<8 {
                if mask&(1<<i)==0 {i+=1;continue;}
                let lo=i;i+=1;
                while i<8 && mask&(1<<i)!=0{i+=1;}
                out.push((lo+1,i+1));
            }
            out
        }
        fn packet(mask:u8,cum:u32,v6:bool)->Vec<u8>{
            let r=runs(mask);assert!(!r.is_empty()&&r.len()<=3);
            let mut p=if v6{
                let mut p=vec![0u8;60];p[0]=0x60;p[6]=6;p[8]=0x20;p[24]=0x30;
                p[48..52].copy_from_slice(&cum.to_be_bytes());p[53]=0x10;p
            }else{pure_v4_ack(cum,0x10).to_vec()};
            let ip=if v6{40}else{20};let tcp=24+8*r.len();
            p[ip+12]=((tcp/4)as u8)<<4;p[ip+14..ip+16].copy_from_slice(&100u16.to_be_bytes());
            p.extend_from_slice(&[1,1,5,(2+8*r.len())as u8]);
            for (a,b) in r{p.extend_from_slice(&cum.wrapping_add(a).to_be_bytes());p.extend_from_slice(&cum.wrapping_add(b).to_be_bytes());}
            if v6 {p[4..6].copy_from_slice(&(tcp as u16).to_be_bytes());}
            else {p[2..4].copy_from_slice(&((ip+tcp)as u16).to_be_bytes());}
            p
        }
        for v6 in [false,true]{
            let cum=u32::MAX-3;
            for old in 1u8..=255 {
                if runs(old).len()>3{continue;}
                let a=packet(old,cum,v6);
                for new in 1u8..=255 {
                    if runs(new).len()>3{continue;}
                    let b=packet(new,cum,v6);
                    let result=union_sack_ack(&a,&b);
                    let mut in_place=Vec::with_capacity(88);
                    in_place.extend_from_slice(&a);
                    let ptr=in_place.as_ptr();
                    assert_eq!(union_sack_ack_inplace(&mut in_place,&b),result.is_some());
                    assert_eq!(in_place.as_ptr(),ptr);
                    assert_eq!(&in_place,result.as_ref().unwrap_or(&a));
                    let union=old|new;let expected=union!=old && runs(union).len()<=3;
                    assert_eq!(result.is_some(),expected,"old={old:#x} new={new:#x}");
                    let Some(p)=result else{continue;};
                    let r=parse_ack_sacks(&p).unwrap();
                    let mut observed=0u8;
                    for &(l,h) in &r.ranges[..r.count]{for i in l..h{observed|=1<<(i-1);}}
                    assert_eq!(observed,union);
                    let ip=if v6{40}else{20};
                    let addresses=if v6{&p[8..40]}else{&p[12..20]};
                    assert_eq!(checksum_finish(6+(p.len()-ip)as u32+checksum_words(addresses)+checksum_words(&p[ip..])),0);
                    if !v6 {assert_eq!(checksum_finish(checksum_words(&p[..20])),0);}
                }
            }
        }
    }

    #[test]
    fn scoped_ingress_ack_batch_preserves_datagrams_order_and_control_priority() {
        let mut pair=[-1;2];
        assert_eq!(unsafe{libc::socketpair(libc::AF_UNIX,libc::SOCK_DGRAM|libc::SOCK_NONBLOCK,0,pair.as_mut_ptr())},0);
        let src=unsafe{OwnedFd::from_raw_fd(pair[0])};
        let dst=unsafe{OwnedFd::from_raw_fd(pair[1])};
        let local=Ipv4Addr::new(192,0,2,1);
        let peer=Ipv4Addr::new(192,0,2,2);
        let mut dev=LinuxTcpDevice::<1500>{
            fd:src,tx:LinuxTcpTx::default(),rx:None,rx_batch:RxBatch::new(),
            rx_gro_cursor:None,rx_segment:vec![0;1514],rx_gro:0,rx_segments:0,
            rx_coalesced:0,rx_rejected:0,rx_queue_stats:LinuxPacketRxQueueStats::default(),
            local:local.into(),peer:Some(peer.into()),ports:LinuxTcpPorts::Accept{local_port:443},
            interface:String::new(),local_addresses:vec![local.into()],addresses_checked:std::time::Instant::now(),
            history_key:String::from("test"),
        };
        let mut buf=[0u8;64];
        let mut recv=|| unsafe{libc::recv(dst.as_raw_fd(),buf.as_mut_ptr().cast(),buf.len(),0)};
        // Without an active scope a pure ACK is immediately accepted.
        let fd=dev.fd.as_raw_fd();
        let first=pure_v4_ack(1,0x10);
        LinuxTcpDevice::<1500>::outbound_for(fd,&mut dev.tx,true).consume(40,|b|b.copy_from_slice(&first));
        assert_eq!(recv(),40); assert_eq!(dev.tx.pending.len(),0);
        // The scope keeps distinct datagrams in arrival order and flushes
        // a partial batch as soon as the poll ends.
        dev.begin_ingress_ack_syscall_batch();
        for n in [2,3] {
            let ack=pure_v4_ack(n,0x10);
            LinuxTcpDevice::<1500>::outbound_for(fd,&mut dev.tx,true).consume(40,|b|b.copy_from_slice(&ack));
        }
        assert_eq!(dev.tx.pending.len(),2); assert_eq!(recv(),-1);
        dev.end_ingress_ack_syscall_batch();
        assert!(dev.tx.pending.is_empty());
        for expected in [2,3] {
            let n=unsafe{libc::recv(dst.as_raw_fd(),buf.as_mut_ptr().cast(),buf.len(),0)};
            assert_eq!(n,40); assert_eq!(&buf[..40],&pure_v4_ack(expected,0x10));
        }
        dev.begin_ingress_ack_syscall_batch();
        for (n,flags) in [(4,0x10),(5,0x14)] {
            let wire=pure_v4_ack(n,flags);
            LinuxTcpDevice::<1500>::outbound_for(fd,&mut dev.tx,true).consume(40,|b|b.copy_from_slice(&wire));
        }
        assert!(dev.tx.pending.is_empty());
        for (n,flags) in [(4,0x10),(5,0x14)] {
            assert_eq!(unsafe{libc::recv(dst.as_raw_fd(),buf.as_mut_ptr().cast(),buf.len(),0)},40);
            assert_eq!(&buf[..40],&pure_v4_ack(n,flags));
        }
        dev.end_ingress_ack_syscall_batch();
        assert!(!dev.tx.ingress_ack_batch);
        assert_eq!(dev.tx.stats.dropped_segments,0);

        // Exercise two distinct nonblocking receive syscalls. A waiting
        // ACK stays in the current scope while work is ready, then flushes
        // immediately when no further incoming packet is ready.
        dev.tx.ingress_ack_span_recv=true;
        dev.begin_ingress_ack_syscall_batch();
        let mut incoming=pure_v4_ack(8,0x10);
        incoming[12..20].copy_from_slice(&[192,0,2,2,192,0,2,1]);
        incoming[20..22].copy_from_slice(&12345u16.to_be_bytes());
        incoming[22..24].copy_from_slice(&443u16.to_be_bytes());
        for n in [6,7] {
            let ack=pure_v4_ack(n,0x10);
            LinuxTcpDevice::<1500>::outbound_for(fd,&mut dev.tx,true).consume(40,|b|b.copy_from_slice(&ack));
            assert_eq!(unsafe{libc::send(dst.as_raw_fd(),incoming.as_ptr().cast(),incoming.len(),0)},40);
            assert!(dev.receive(Instant::ZERO).is_some());
            assert_eq!(dev.tx.pending.len(),(n-5) as usize);
        }
        assert!(dev.receive(Instant::ZERO).is_none());
        assert!(dev.tx.pending.is_empty());
        for expected in [6,7] {
            assert_eq!(unsafe{libc::recv(dst.as_raw_fd(),buf.as_mut_ptr().cast(),buf.len(),0)},40);
            assert_eq!(&buf[..40],&pure_v4_ack(expected,0x10));
        }
        dev.end_ingress_ack_syscall_batch();
    }

    #[cfg(feature = "repair-fec-experiment")]
    #[test]
    fn timestamp_sample_parses_realtime_ancillary_and_rejects_truncation() {
        // Construct a kernel-format control message. A loopback UDP timestamp
        // may be synthesized at recvmsg rather than send, so deterministic
        // parser coverage must not assume loopback queue residence semantics.
        let mut control=[0usize;8];
        let mut msg:libc::msghdr=unsafe{core::mem::zeroed()};
        msg.msg_control=control.as_mut_ptr().cast();msg.msg_controllen=core::mem::size_of_val(&control) as _;
        let size=core::mem::size_of::<libc::timespec>() as u32;
        let header=unsafe{libc::CMSG_FIRSTHDR(&msg)};
        assert!(!header.is_null());
        let arrived=std::time::SystemTime::now().checked_sub(std::time::Duration::from_millis(10)).unwrap()
            .duration_since(std::time::UNIX_EPOCH).unwrap();
        let ts=libc::timespec{tv_sec:arrived.as_secs() as _,tv_nsec:arrived.subsec_nanos() as _};
        unsafe {
            (*header).cmsg_level=libc::SOL_SOCKET;
            (*header).cmsg_type=libc::SCM_TIMESTAMPNS;
            (*header).cmsg_len=libc::CMSG_LEN(size) as _;
            libc::CMSG_DATA(header).cast::<libc::timespec>().write_unaligned(ts);
            msg.msg_controllen=libc::CMSG_SPACE(size) as _;
        }
        assert_eq!(packet_arrival_ns(&msg),Some(arrived.as_nanos() as u64));
        assert!(packet_queue_age_us(&msg).is_some_and(|us|us>=5000));
        msg.msg_flags|=libc::MSG_CTRUNC;
        assert!(packet_queue_age_us(&msg).is_none());
        assert!(packet_arrival_ns(&msg).is_none());
    }
    #[test]
    fn expanded_receive_batches_preserve_order_and_do_not_wait() {
        for slots in [32,64,128] {
            let rx=UdpSocket::bind("127.0.0.1:0").unwrap();
            let tx=UdpSocket::bind("127.0.0.1:0").unwrap();
            let mut batch=RxBatch::with_slots(slots);
            let target=rx.local_addr().unwrap();
            for i in 0..slots+3 {
                tx.send_to(&(i as u16).to_be_bytes(),target).unwrap();
            }
            for i in 0..slots+3 {
                let (start,len)=batch.advance(rx.as_raw_fd()).unwrap();
                assert_eq!(&batch.records[start..start+len],&(i as u16).to_be_bytes());
            }
            assert!(batch.advance(rx.as_raw_fd()).is_none());
            assert_eq!((batch.calls,batch.received,batch.full),(2,(slots+3)as u64,1));
            tx.send_to(b"ready",target).unwrap();
            let(start,len)=batch.advance(rx.as_raw_fd()).unwrap();
            assert_eq!(&batch.records[start..start+len],b"ready");
        }
    }

    #[test]
    fn receive_batch_preserves_datagram_order_without_waiting_to_fill() {
        let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut batch = RxBatch::with_slots(RX_BATCH);
        for i in 0..(RX_BATCH + 3) {
            tx.send_to(&[i as u8], rx.local_addr().unwrap()).unwrap();
        }
        for i in 0..(RX_BATCH + 3) {
            let (start,len) = batch.advance(rx.as_raw_fd()).unwrap();
            assert_eq!(&batch.records[start..start+len], &[i as u8]);
        }
        assert!(batch.advance(rx.as_raw_fd()).is_none());
        tx.send_to(b"one", rx.local_addr().unwrap()).unwrap();
        let (start,len) = batch.advance(rx.as_raw_fd()).unwrap();
        assert_eq!(&batch.records[start..start+len], b"one");
    }

    #[test]
    fn lazy_gro_split_keeps_batch_order_and_payload() {
        let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        let local = Ipv4Addr::new(192, 0, 2, 2);
        let peer = Ipv4Addr::new(192, 0, 2, 1);
        let payload: Vec<u8> = (0..102).collect();
        let mut record = vec![0u8; VNET_LEN + 14 + 40 + payload.len()];
        record[1] = 1; // TCPv4 GSO
        record[4..6].copy_from_slice(&40u16.to_ne_bytes());
        let frame = &mut record[VNET_LEN..];
        frame[12..14].copy_from_slice(&[8, 0]);
        let ip = &mut frame[14..];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&(142u16).to_be_bytes());
        ip[8] = 64;
        ip[9] = 6;
        ip[12..16].copy_from_slice(&peer.octets());
        ip[16..20].copy_from_slice(&local.octets());
        ip[20..24].copy_from_slice(&[0x12, 0x34, 1, 0xbb]);
        ip[24..28].copy_from_slice(&100u32.to_be_bytes());
        ip[32] = 0x50;
        ip[33] = 0x10;
        ip[40..].copy_from_slice(&payload);
        sender.send_to(&record, rx.local_addr().unwrap()).unwrap();
        // Another record in the same batch must not overtake the remaining
        // segments or overwrite their source record.
        let mut next = record[..VNET_LEN+14+40].to_vec();
        next[1] = 0;
        let ip = &mut next[VNET_LEN+14..];
        ip[2..4].copy_from_slice(&40u16.to_be_bytes());
        ip[24..28].copy_from_slice(&202u32.to_be_bytes());
        sender.send_to(&next, rx.local_addr().unwrap()).unwrap();
        let mut pair = [-1; 2];
        assert_eq!(unsafe {
            libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK, 0, pair.as_mut_ptr())
        }, 0);
        let tx_fd = unsafe { OwnedFd::from_raw_fd(pair[0]) };
        let sink = unsafe { OwnedFd::from_raw_fd(pair[1]) };
        let filler = [0u8; 1024];
        while unsafe { libc::send(tx_fd.as_raw_fd(), filler.as_ptr().cast(), filler.len(), 0) } > 0 {}
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EAGAIN));
        let mut dev = LinuxTcpDevice::<1500> {
            fd: tx_fd, tx: LinuxTcpTx::default(),
            rx: Some(rx.into()), rx_batch: RxBatch::new(),
            rx_gro_cursor: None, rx_segment: vec![0; 1514],
            rx_gro: 0, rx_segments: 0, rx_coalesced: 0, rx_rejected: 0,
            rx_queue_stats: LinuxPacketRxQueueStats::default(),
            local: local.into(), peer: Some(peer.into()), ports: LinuxTcpPorts::Accept { local_port: 443 },
            interface: String::new(), local_addresses: vec![local.into()], addresses_checked: std::time::Instant::now(),
            history_key: String::from("test"),
        };
        dev.tx.defer(b"pending", None);
        assert!(!dev.poll_tx());
        let now = Instant::from_millis(0);
        let mut received = Vec::new();
        for (index, seq) in [100u32, 140, 180, 202].into_iter().enumerate() {
            if index != 0 {
                assert!(dev.rx_buffered());
            }
            let (token, _) = dev.receive(now).unwrap();
            assert_eq!(token.tcp_checksum_prevalidated(), index < 3);
            token.consume(|ip| {
                assert_eq!(u32::from_be_bytes(ip[24..28].try_into().unwrap()), seq);
                received.extend_from_slice(&ip[40..]);
            });
        }
        assert_eq!(received, payload);
        assert!(dev.receive(now).is_none());
        assert!(!dev.rx_buffered());
        assert_eq!(dev.rx_stats().decoded_segments, 3);
        assert_eq!(dev.tx.pending.len(), 1); // RX did not wait for or drop TX
        let mut bytes = [0u8; 1024];
        while unsafe { libc::recv(sink.as_raw_fd(), bytes.as_mut_ptr().cast(), bytes.len(), 0) } > 0 {}
        assert!(dev.poll_tx());
        assert_eq!(unsafe { libc::recv(sink.as_raw_fd(), bytes.as_mut_ptr().cast(), bytes.len(), 0) }, 7);
        assert_eq!(&bytes[..7], b"pending");
    }

    #[test]
    fn timed_gso_uses_last_slot_and_bounds_span_and_count() {
        let mut schedule = WireSchedule::new((1234, 100_000_000), 10_000_000);
        // 1,200 byte wire segments are separated by 96 microseconds.
        assert_eq!(schedule.gso_due(3, 1200), Some(11_426_000));
        assert_eq!(schedule.gso_due(4, 1200), None);
        assert_eq!(schedule.gso_due(1, 1200), None);
        // Planning a GSO attempt must not consume the original slots on failure.
        assert_eq!(schedule.next(1200), 11_234_000);
        assert_eq!(schedule.next(1200), 11_330_000);
        assert_eq!(schedule.next(1200), 11_426_000);
        let fast = WireSchedule::new((0, 10_000_000_000), 0);
        assert!(fast.gso_due(16, 1200).is_some());
        assert!(fast.gso_due(17, 1200).is_none());
    }

    #[test]
    fn txtime_schedule_uses_absolute_stack_slots_and_wire_byte_cost() {
        let mut schedule = WireSchedule::new((1234, 500_000_000), 10_000_000);
        assert_eq!(schedule.next(1400), 11_234_000);
        assert_eq!(schedule.next(1400), 11_256_400);
        assert_eq!(schedule.next(40), 11_278_800);
        assert_eq!(schedule.next(1400), 11_279_440);
    }

    #[test]
    fn backpressured_datagrams_are_retried_in_order_without_drops() {
        let mut pair = [-1; 2];
        assert_eq!(unsafe {
            libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK, 0, pair.as_mut_ptr())
        }, 0);
        let tx_fd = unsafe { OwnedFd::from_raw_fd(pair[0]) };
        let rx_fd = unsafe { OwnedFd::from_raw_fd(pair[1]) };
        let mut tx = LinuxTcpTx::default();
        let filler = [0u8; 1024];
        loop {
            let n = unsafe { libc::send(tx_fd.as_raw_fd(), filler.as_ptr().cast(), filler.len(), 0) };
            if n < 0 {
                assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EAGAIN));
                break;
            }
        }
        tx.send_one(tx_fd.as_raw_fd(), b"first");
        tx.send_one(tx_fd.as_raw_fd(), b"next");
        assert_eq!(tx.pending.len(), 2);
        assert!(!tx.flush_pending(tx_fd.as_raw_fd()));
        assert_eq!(tx.stats.dropped_segments, 0);

        let mut buf = [0u8; 1024];
        let mut recv = || unsafe {
            libc::recv(rx_fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0)
        };
        while recv() > 0 {}
        let prior_single = tx.stats.single_calls;
        assert!(tx.flush_pending(tx_fd.as_raw_fd()));
        assert_eq!(tx.stats.single_calls, prior_single);
        assert!(tx.stats.deferred_batch_calls > 0);
        for expected in [b"first".as_slice(), b"next".as_slice()] {
            let n = unsafe { libc::recv(rx_fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
            assert_eq!(n, expected.len() as isize);
            assert_eq!(&buf[..n as usize], expected);
        }
        assert_eq!(tx.stats.deferred_sent, 2);
        assert_eq!(tx.stats.dropped_segments, 0);
    }

    #[test]
    fn gathered_train_retries_multiple_batches_in_order() {
        let mut pair = [-1; 2];
        assert_eq!(unsafe {
            libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK, 0, pair.as_mut_ptr())
        }, 0);
        let source = unsafe { OwnedFd::from_raw_fd(pair[0]) };
        let sink = unsafe { OwnedFd::from_raw_fd(pair[1]) };
        let filler = [0u8; 1024];
        while unsafe { libc::send(source.as_raw_fd(), filler.as_ptr().cast(), filler.len(), 0) } > 0 {}
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EAGAIN));

        let payload: Vec<_> = (0..(43*40+3)).map(|i| i as u8).collect();
        let len = 40 + payload.len();
        let mut tx = LinuxTcpTx { work: vec![0; len+14], ..Default::default() };
        let ip = &mut tx.work[14..];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        ip[8] = 64; ip[9] = 6;
        ip[12..20].copy_from_slice(&[192,0,2,1,192,0,2,2]);
        ip[20..24].copy_from_slice(&[0x12,0x34,1,0xbb]);
        let first = u32::MAX - 19;
        ip[24..28].copy_from_slice(&first.to_be_bytes());
        ip[32] = 0x50; ip[33] = 0x99;
        ip[40..].copy_from_slice(&payload);
        tx.send_train(source.as_raw_fd(), 1500, len, 40, None);
        assert_eq!(tx.stats.accepted_segments, 0);
        assert_eq!(tx.pending.len(), 44);
        let mut buf = [0u8;1024];
        while unsafe { libc::recv(sink.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) } > 0 {}
        assert!(tx.flush_pending(source.as_raw_fd()));
        let mut checked = Vec::new();
        for i in 0..44 {
            let n = unsafe { libc::recv(sink.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
            assert_eq!(n, if i == 43 { 43 } else { 80 });
            assert_eq!(u32::from_be_bytes(buf[24..28].try_into().unwrap()), first.wrapping_add(i*40));
            assert_eq!(buf[33], if i == 0 { 0x90 } else if i == 43 { 0x19 } else { 0x10 });
            let src = crate::wire::IpAddress::Ipv4(Ipv4Addr::new(192,0,2,1));
            let dst = crate::wire::IpAddress::Ipv4(Ipv4Addr::new(192,0,2,2));
            assert!(crate::wire::TcpPacket::new_checked(&buf[20..n as usize]).unwrap().verify_checksum(&src,&dst));
            checked.extend_from_slice(&buf[40..n as usize]);
        }
        assert_eq!(checked, payload);
        assert_eq!(tx.stats.deferred_sent, 44);
        assert_eq!(tx.stats.deferred_batch_calls, 2);
        assert_eq!(tx.stats.dropped_segments, 0);
        assert!(tx.pending.is_empty());
    }

    #[test]
    fn native_plain_selection_is_scoped_to_pair_and_non_control_datagrams() {
        let pair=([192,0,2,1],[192,0,2,2]);
        let ack=pure_v4_ack(1,0x10);
        assert!(NativeGso::plain_eligible(&ack,pair));
        assert!(!NativeGso::plain_eligible(&ack,(pair.1,pair.0)));
        for flags in [0x11,0x12,0x14,0x30] {
            assert!(!NativeGso::plain_eligible(&pure_v4_ack(1,flags),pair));
        }
        let mut frag=ack;frag[6]=0x20;
        assert!(!NativeGso::plain_eligible(&frag,pair));
        let mut noack=ack;noack[33]=0;
        assert!(NativeGso::plain_eligible(&noack,pair));
        assert!(!NativeGso::plain_eligible(&ack[..39],pair));
    }

    #[test]
    #[ignore = "requires an isolated network namespace and CAP_NET_ADMIN"]
    fn native_gso_send_recovers_after_neighbor_loss() {
        use std::process::Command;
        use std::time::{Duration, Instant};

        assert_ne!(
            std::fs::read_link("/proc/self/ns/net").unwrap(),
            std::fs::read_link("/proc/1/ns/net").unwrap()
        );
        let ip = |args: &[&str]| {
            let output = Command::new("ip").args(args).output().unwrap();
            assert!(
                output.status.success(),
                "ip {args:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        };
        ip(&[
            "link",
            "add",
            "qtcp-test",
            "type",
            "veth",
            "peer",
            "name",
            "qtcp-peer",
        ]);
        ip(&["addr", "add", "192.0.2.1/24", "dev", "qtcp-test"]);
        ip(&["link", "set", "qtcp-test", "up"]);
        ip(&[
            "link",
            "set",
            "qtcp-peer",
            "address",
            "02:00:00:00:00:02",
            "up",
        ]);
        let mut device = LinuxTcpDevice::<1200>::new(
            "qtcp-test",
            Ipv4Addr::new(192, 0, 2, 1),
            Ipv4Addr::new(192, 0, 2, 2),
            LinuxTcpPorts::Accept { local_port: 12345 },
        )
        .unwrap();
        device.enable_native_link_gso_auto("qtcp-test").unwrap();
        let wait_ready = |device: &LinuxTcpDevice<1200>, expected| {
            let deadline = Instant::now() + Duration::from_secs(4);
            let mut matching_since = None;
            loop {
                if device.tx_stats().native_gso_route_ready == expected {
                    let since = matching_since.get_or_insert_with(Instant::now);
                    if since.elapsed() >= Duration::from_millis(200) {
                        break;
                    }
                } else {
                    matching_since = None;
                }
                assert!(
                    Instant::now() < deadline,
                    "route readiness did not reach {expected}"
                );
                std::thread::sleep(Duration::from_millis(20));
            }
        };
        let send_train = |device: &mut LinuxTcpDevice<1200>| {
            let len = 40 + 102;
            device.tx.work = vec![0; len + 14];
            let ip = &mut device.tx.work[14..];
            ip[0] = 0x45;
            ip[2..4].copy_from_slice(&(len as u16).to_be_bytes());
            ip[8] = 64;
            ip[9] = 6;
            ip[12..20].copy_from_slice(&[192, 0, 2, 1, 192, 0, 2, 2]);
            ip[20..24].copy_from_slice(&[0x30, 0x39, 0x30, 0x3a]);
            ip[32] = 0x50;
            ip[33] = 0x10;
            device
                .tx
                .send_train(device.fd.as_raw_fd(), 1200, len, 40, None);
        };
        let restore_neighbor = || {
            ip(&[
                "neigh",
                "replace",
                "192.0.2.2",
                "lladdr",
                "02:00:00:00:00:02",
                "nud",
                "permanent",
                "dev",
                "qtcp-test",
            ])
        };
        wait_ready(&device, false);
        send_train(&mut device);
        assert_eq!(device.tx_stats().native_gso_route_fallbacks, 1);
        restore_neighbor();
        wait_ready(&device, true);
        send_train(&mut device);
        assert_eq!(
            device.tx_stats().native_gso_trains,
            1,
            "{:?}",
            device.tx_stats()
        );
        ip(&["neigh", "del", "192.0.2.2", "dev", "qtcp-test"]);
        wait_ready(&device, false);
        send_train(&mut device);
        assert_eq!(device.tx_stats().native_gso_route_fallbacks, 2);
        assert_eq!(device.tx_stats().native_gso_trains, 1);
        restore_neighbor();
        wait_ready(&device, true);
        send_train(&mut device);
        assert_eq!(
            device.tx_stats().native_gso_trains,
            2,
            "{:?}",
            device.tx_stats()
        );
    }

    #[test]
    #[ignore = "requires an isolated network namespace and CAP_NET_ADMIN"]
    fn wildcard_native_gso_selects_each_peers_route() {
        wildcard_native_gso_routes("qtcp-test");
    }

    #[test]
    #[ignore = "requires an isolated network namespace and CAP_NET_ADMIN"]
    fn unscoped_wildcard_native_gso_keeps_other_interfaces_routed() {
        wildcard_native_gso_routes("");
    }

    fn wildcard_native_gso_routes(receive_interface: &str) {
        use super::super::linux_link_route::RouteKey;
        use std::process::Command;
        use std::time::{Duration, Instant};

        assert_ne!(
            std::fs::read_link("/proc/self/ns/net").unwrap(),
            std::fs::read_link("/proc/1/ns/net").unwrap()
        );
        let ip = |args: &[&str]| {
            let output = Command::new("ip").args(args).output().unwrap();
            assert!(
                output.status.success(),
                "ip {args:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        };
        ip(&[
            "link",
            "add",
            "qtcp-test",
            "type",
            "veth",
            "peer",
            "name",
            "qtcp-peer",
        ]);
        ip(&["addr", "add", "192.0.2.1/24", "dev", "qtcp-test"]);
        ip(&["addr", "add", "192.0.2.4/24", "dev", "qtcp-test"]);
        ip(&["link", "set", "qtcp-test", "up"]);
        ip(&["link", "set", "qtcp-peer", "up"]);
        let mut device =
            LinuxTcpDevice::<1200>::listen(receive_interface, Ipv4Addr::UNSPECIFIED, 12345).unwrap();
        device.enable_native_link_gso_auto("qtcp-test").unwrap();
        let first = RouteKey {
            local: Ipv4Addr::new(192, 0, 2, 1).into(),
            peer: Ipv4Addr::new(192, 0, 2, 2).into(),
        };
        let second = RouteKey {
            local: Ipv4Addr::new(192, 0, 2, 4).into(),
            peer: Ipv4Addr::new(192, 0, 2, 3).into(),
        };
        let first_mac = [2, 0, 0, 0, 0, 2];
        let second_mac = [2, 0, 0, 0, 0, 3];
        ip(&[
            "neigh",
            "replace",
            "192.0.2.2",
            "lladdr",
            "02:00:00:00:00:02",
            "nud",
            "permanent",
            "dev",
            "qtcp-test",
        ]);
        ip(&[
            "neigh",
            "replace",
            "192.0.2.3",
            "lladdr",
            "02:00:00:00:00:03",
            "nud",
            "permanent",
            "dev",
            "qtcp-test",
        ]);
        let wait_route = |device: &LinuxTcpDevice<1200>, key, expected| {
            let deadline = Instant::now() + Duration::from_secs(4);
            let mut matching_since = None;
            loop {
                let route = device
                    .tx
                    .route_service
                    .as_ref()
                    .unwrap()
                    .current(key)
                    .map(|route| route.next_hop);
                if route == expected {
                    let since = matching_since.get_or_insert_with(Instant::now);
                    if since.elapsed() >= Duration::from_millis(200) {
                        break;
                    }
                } else {
                    matching_since = None;
                }
                assert!(
                    Instant::now() < deadline,
                    "{key:?}: {route:?} did not reach {expected:?}"
                );
                std::thread::sleep(Duration::from_millis(20));
            }
        };
        let send_train = |device: &mut LinuxTcpDevice<1200>, key: RouteKey| {
            let len = 40 + 102;
            device.tx.work = vec![0; len + 14];
            let ip = &mut device.tx.work[14..];
            ip[0] = 0x45;
            ip[2..4].copy_from_slice(&(len as u16).to_be_bytes());
            ip[8] = 64;
            ip[9] = 6;
            let (IpAddr::V4(local), IpAddr::V4(peer)) = (key.local, key.peer) else { panic!("expected IPv4") };
            ip[12..16].copy_from_slice(&local.octets());
            ip[16..20].copy_from_slice(&peer.octets());
            ip[20..24].copy_from_slice(&[0x30, 0x39, 0x30, 0x3a]);
            ip[32] = 0x50;
            ip[33] = 0x10;
            device
                .tx
                .send_train(device.fd.as_raw_fd(), 1200, len, 40, None);
        };
        send_train(&mut device, first);
        send_train(&mut device, second);
        assert_eq!(device.tx_stats().native_gso_route_fallbacks, 2);
        wait_route(&device, first, Some(first_mac));
        wait_route(&device, second, Some(second_mac));
        for (key, mac) in [(first, first_mac), (second, second_mac), (first, first_mac)] {
            send_train(&mut device, key);
            assert_eq!(&device.tx.native_gso.as_ref().unwrap().ethernet[..6], &mac);
        }
        assert_eq!(
            device.tx_stats().native_gso_trains,
            3,
            "{:?}",
            device.tx_stats()
        );
        assert_eq!(device.tx_stats().native_gso_ready_routes, 2);
        // A route MTU smaller than the configured train's segment size must
        // disable GSO only for that address pair.
        ip(&[
            "route",
            "replace",
            "192.0.2.3/32",
            "dev",
            "qtcp-test",
            "mtu",
            "1000",
        ]);
        wait_route(&device, second, None);
        wait_route(&device, first, Some(first_mac));
        send_train(&mut device, second);
        send_train(&mut device, first);
        assert_eq!(device.tx_stats().native_gso_route_fallbacks, 3);
        assert_eq!(device.tx_stats().native_gso_trains, 4);
        ip(&["route", "del", "192.0.2.3/32", "dev", "qtcp-test"]);
        wait_route(&device, second, Some(second_mac));
        send_train(&mut device, second);
        assert_eq!(device.tx_stats().native_gso_trains, 5);
        assert_eq!(
            &device.tx.native_gso.as_ref().unwrap().ethernet[..6],
            &second_mac
        );
        if receive_interface.is_empty() {
            // A listener may receive and answer through another NIC. Never
            // transmit those packets on the first interface's GSO socket.
            ip(&["link","add","qtcp-other","type","veth","peer","name","qtcp-other-peer"]);
            ip(&["addr","add","198.51.100.1/24","dev","qtcp-other"]);
            ip(&["link","set","qtcp-other","up"]);
            ip(&["link","set","qtcp-other-peer","up"]);
            ip(&["neigh","replace","198.51.100.2","lladdr","02:00:00:00:00:04","nud","permanent","dev","qtcp-other"]);
            let other = RouteKey {
                local: Ipv4Addr::new(198, 51, 100, 1).into(),
                peer: Ipv4Addr::new(198, 51, 100, 2).into(),
            };
            wait_route(&device, other, None);
            send_train(&mut device, other);
            assert_eq!(device.tx_stats().native_gso_trains, 5);
            assert_eq!(device.tx_stats().native_gso_route_fallbacks, 4);
            wait_route(&device, first, Some(first_mac));
            send_train(&mut device, first);
            assert_eq!(device.tx_stats().native_gso_trains, 6);
        }
    }

    #[test]
    #[ignore = "requires an isolated Linux network namespace, fq and CAP_NET_ADMIN"]
    fn timed_native_gso_waits_for_last_slot_on_wire() {
        use std::process::Command;

        assert_ne!(
            std::fs::read_link("/proc/self/ns/net").unwrap(),
            std::fs::read_link("/proc/1/ns/net").unwrap()
        );
        let command = |program: &str, args: &[&str]| {
            let output = Command::new(program).args(args).output().unwrap();
            assert!(
                output.status.success(),
                "{program} {args:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        };
        command(
            "ip",
            &[
                "link",
                "add",
                "qtcp-test",
                "type",
                "veth",
                "peer",
                "name",
                "qtcp-peer",
            ],
        );
        command(
            "ip",
            &[
                "link",
                "set",
                "qtcp-test",
                "address",
                "02:00:00:00:00:01",
                "up",
            ],
        );
        command(
            "ip",
            &[
                "link",
                "set",
                "qtcp-peer",
                "address",
                "02:00:00:00:00:02",
                "up",
            ],
        );
        command("ip", &["addr", "add", "192.0.2.1/24", "dev", "qtcp-test"]);
        command(
            "ip",
            &[
                "neigh",
                "replace",
                "192.0.2.2",
                "lladdr",
                "02:00:00:00:00:02",
                "nud",
                "permanent",
                "dev",
                "qtcp-test",
            ],
        );
        command(
            "tc",
            &["qdisc", "replace", "dev", "qtcp-test", "root", "fq"],
        );
        let mut device = LinuxTcpDevice::<1200>::new(
            "qtcp-test",
            Ipv4Addr::new(192, 0, 2, 1),
            Ipv4Addr::new(192, 0, 2, 2),
            LinuxTcpPorts::Accept { local_port: 12345 },
        )
        .unwrap();
        device
            .enable_native_link_gso("qtcp-test", [2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2])
            .unwrap();
        device
            .enable_kernel_txtime(crate::time::Instant::from_micros(0))
            .unwrap();
        assert!(device.capabilities().segmentation.native_gso_txtime);
        let protocol = (libc::ETH_P_IP as u16).to_be();
        let rx = unsafe {
            libc::socket(
                libc::AF_PACKET,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                i32::from(protocol),
            )
        };
        assert!(rx >= 0, "{}", io::Error::last_os_error());
        let rx = unsafe { OwnedFd::from_raw_fd(rx) };
        let mut address: libc::sockaddr_ll = unsafe { core::mem::zeroed() };
        address.sll_family = libc::AF_PACKET as _;
        address.sll_protocol = protocol;
        address.sll_ifindex = unsafe { libc::if_nametoindex(c"qtcp-peer".as_ptr()) } as i32;
        assert_eq!(
            unsafe {
                libc::bind(
                    rx.as_raw_fd(),
                    (&address as *const libc::sockaddr_ll).cast(),
                    core::mem::size_of_val(&address) as _,
                )
            },
            0
        );
        let send_train = |device: &mut LinuxTcpDevice<1200>,
                          peer: Ipv4Addr,
                          seq: u32,
                          rate: u64,
                          origin: u64| {
            let len = 40 + 1200;
            device.tx.work = vec![0; len + 14];
            let ip = &mut device.tx.work[14..];
            ip[0] = 0x45;
            ip[2..4].copy_from_slice(&(len as u16).to_be_bytes());
            ip[8] = 64;
            ip[9] = 6;
            ip[12..16].copy_from_slice(&[192, 0, 2, 1]);
            ip[16..20].copy_from_slice(&peer.octets());
            ip[20..24].copy_from_slice(&[0x30, 0x39, 0x30, 0x3a]);
            ip[24..28].copy_from_slice(&seq.to_be_bytes());
            ip[32] = 0x50;
            ip[33] = 0x18;
            ip[40..].fill(42);
            device.tx.send_train(
                device.fd.as_raw_fd(),
                1200,
                len,
                400,
                Some(WireSchedule {
                    origin,
                    rate,
                    bytes: 0,
                }),
            );
        };
        let receive = |peer: Ipv4Addr, seq: u32, deadlines: [u64; 3]| {
            let mut index = 0;
            while index < deadlines.len() {
                let mut poll = libc::pollfd {
                    fd: rx.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                assert_eq!(unsafe { libc::poll(&mut poll, 1, 1000) }, 1);
                let mut frame = [0u8; 1600];
                let n = unsafe {
                    libc::recv(rx.as_raw_fd(), frame.as_mut_ptr().cast(), frame.len(), 0)
                };
                let arrival = monotonic_ns();
                // veth may deliver the GSO aggregate as one record or emit
                // individually segmented frames, depending on offload state.
                assert!(matches!(n, 454 | 854 | 1254), "unexpected frame size {n}");
                let segments = (n as usize - 54) / 400;
                assert!(index + segments <= deadlines.len());
                let deadline = deadlines[index + segments - 1];
                assert!(
                    arrival >= deadline,
                    "packet {index} arrived {} ns early",
                    deadline.saturating_sub(arrival)
                );
                assert!(
                    arrival - deadline < 200_000_000,
                    "packet {index} excessively late"
                );
                assert_eq!(&frame[30..34], &peer.octets());
                assert_eq!(
                    u32::from_be_bytes(frame[38..42].try_into().unwrap()),
                    seq + 400 * index as u32
                );
                assert!(frame[54..n as usize].iter().all(|&byte| byte == 42));
                index += segments;
            }
        };
        let peer = Ipv4Addr::new(192, 0, 2, 2);
        let origin = monotonic_ns() + 80_000_000;
        let last = origin + 70_400; // two 440-byte slots at 100 Mbps
        send_train(&mut device, peer, 1000, 100_000_000, origin);
        assert_eq!(
            device.tx_stats().native_gso_timed_trains,
            1,
            "{:?}",
            device.tx_stats()
        );
        receive(peer, 1000, [last; 3]);
        // Low-rate batch exceeds the time-span budget, so the routed path
        // must preserve all three independent original deadlines.
        let origin = monotonic_ns() + 80_000_000;
        send_train(&mut device, peer, 2200, 1_000_000, origin);
        assert_eq!(device.tx_stats().native_gso_timing_fallbacks, 1);
        receive(peer, 2200, [origin, origin + 3_520_000, origin + 7_040_000]);
        assert_eq!(device.tx_stats().timed_segments, 6);
        assert_eq!(device.tx_stats().native_gso_timed_segments, 3);
        // If AF_PACKET timing is unavailable, keep the existing timed IP path.
        device.tx.native_gso.as_mut().unwrap().txtime_enabled = false;
        let origin = monotonic_ns() + 80_000_000;
        send_train(&mut device, peer, 3400, 100_000_000, origin);
        assert_eq!(device.tx_stats().native_gso_timing_fallbacks, 2);
        receive(peer, 3400, [origin, origin + 35_200, origin + 70_400]);
        assert_eq!(device.tx_stats().timed_segments, 9);
        assert_eq!(device.tx_stats().native_gso_timed_trains, 1);
        // Reinstalling the link backend after kernel pacing is already enabled
        // must configure timing on its new socket as well.
        device
            .enable_native_link_gso("qtcp-test", [2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2])
            .unwrap();
        assert!(device.capabilities().segmentation.native_gso_txtime);
        // Multiple peers share one packet socket. Their deadlines may arrive
        // out of order, so verify that fq releases the earlier batch first.
        drop(device);
        let other = Ipv4Addr::new(192, 0, 2, 3);
        command(
            "ip",
            &[
                "neigh",
                "replace",
                "192.0.2.3",
                "lladdr",
                "02:00:00:00:00:03",
                "nud",
                "permanent",
                "dev",
                "qtcp-test",
            ],
        );
        let local = Ipv4Addr::new(192, 0, 2, 1);
        let mut device = LinuxTcpDevice::<1200>::listen("qtcp-test", local, 12345).unwrap();
        device
            .enable_kernel_txtime(crate::time::Instant::from_micros(0))
            .unwrap();
        device.enable_native_link_gso_auto("qtcp-test").unwrap();
        let service = device.tx.route_service.as_ref().unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(4);
        loop {
            let first = service.current(super::super::linux_link_route::RouteKey { local: local.into(), peer: peer.into() });
            let second =
                service.current(super::super::linux_link_route::RouteKey { local: local.into(), peer: other.into() });
            if first.is_some() && second.is_some() {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "multi-peer routes not resolved"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let early = monotonic_ns() + 80_000_000;
        let late = early + 80_000_000;
        send_train(&mut device, peer, 4600, 100_000_000, late);
        send_train(&mut device, other, 5800, 100_000_000, early);
        assert_eq!(
            device.tx_stats().native_gso_timed_trains,
            2,
            "{:?}",
            device.tx_stats()
        );
        receive(other, 5800, [early + 70_400; 3]);
        receive(peer, 4600, [late + 70_400; 3]);
    }

    #[test]
    fn native_ipv6_gso_metadata_and_partial_checksum_seed() {
        let mut frame = vec![0u8; 14 + 60 + 102];
        let ip = &mut frame[14..];
        ip[0] = 0x60;
        ip[4..6].copy_from_slice(&122u16.to_be_bytes());
        ip[6] = 6;
        ip[8..24].copy_from_slice(&"2001:db8::1".parse::<Ipv6Addr>().unwrap().octets());
        ip[24..40].copy_from_slice(&"2001:db8::2".parse::<Ipv6Addr>().unwrap().octets());
        ip[52] = 0x50;
        let ethernet = [2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x86, 0xdd];
        let (vnet, count) = NativeGso::prepare(&mut frame, 40, &ethernet).unwrap();
        assert_eq!(count, 3);
        assert_eq!(&frame[..14], &ethernet);
        assert_eq!(&vnet[..2], &[1, 4]);
        for (offset, expected) in [(2, 74), (4, 40), (6, 54), (8, 16)] {
            assert_eq!(u16::from_ne_bytes(vnet[offset..offset + 2].try_into().unwrap()), expected);
        }
        let seed = 2 * (0x2001u16 + 0x0db8) + 1 + 2 + 6 + 122;
        assert_eq!(u16::from_be_bytes(frame[70..72].try_into().unwrap()), seed);
    }

    #[test]
    fn native_gso_metadata_and_partial_checksum_seed() {
        let mut frame = vec![0u8; 14 + 40 + 102];
        let ip = &mut frame[14..];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&142u16.to_be_bytes());
        ip[9] = 6;
        ip[12..20].copy_from_slice(&[192,0,2,1,192,0,2,2]);
        ip[32] = 0x50;
        ip[33] = 0x10;
        let ethernet = [2,0,0,0,0,1,2,0,0,0,0,2,8,0];
        let (vnet, count) = NativeGso::prepare(&mut frame, 40, &ethernet).unwrap();
        assert_eq!(count, 3);
        assert_eq!(&frame[..14], &ethernet);
        assert_eq!(&vnet[..2], &[1,1]);
        for (i, expected) in [(2,54),(4,40),(6,34),(8,16)] {
            assert_eq!(u16::from_ne_bytes(vnet[i..i+2].try_into().unwrap()), expected);
        }
        let pseudo = 0xc000u32 + 0x0201 + 0xc000 + 0x0202 + 6 + 122;
        let folded = ((pseudo & 0xffff) + (pseudo >> 16)) as u16;
        assert_eq!(u16::from_be_bytes(frame[50..52].try_into().unwrap()), folded);
        assert!(NativeGso::prepare(&mut frame, 0, &ethernet).is_none());
        assert!(NativeGso::prepare(&mut frame, 1500, &ethernet).is_none());
    }

    #[test]
    fn routed_batch_splits_lengths_sequences_flags_and_checksums() {
        // No CAP_NET_RAW needed: UDP only carries the output bytes for inspection.
        let sink = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
        sink.set_read_timeout(Some(std::time::Duration::from_secs(1)))
            .unwrap();
        let source = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
        source.connect(sink.local_addr().unwrap()).unwrap();

        let payload: Vec<_> = (0..102).map(|i| i as u8).collect();
        let len = 40 + payload.len();
        let mut tx = LinuxTcpTx {
            work: vec![0; len + 14],
            ..Default::default()
        };
        let ip = &mut tx.work[14..];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        ip[8] = 64;
        ip[9] = 6;
        ip[12..20].copy_from_slice(&[192, 0, 2, 1, 192, 0, 2, 2]);
        ip[20..24].copy_from_slice(&[0x12, 0x34, 1, 0xbb]);
        let first = u32::MAX - 19;
        ip[24..28].copy_from_slice(&first.to_be_bytes());
        ip[32] = 0x50;
        ip[33] = 0x99; // ACK, CWR, PSH, FIN.
        ip[40..].copy_from_slice(&payload);
        tx.send_train(source.as_raw_fd(), 1500, len, 40, None);
        let mut checked = Vec::new();
        let mut bytes = [0; 100];
        for (i, flag) in [0x90, 0x10, 0x19].into_iter().enumerate() {
            let n = sink.recv(&mut bytes).unwrap();
            assert_eq!(n, if i == 2 { 62 } else { 80 });
            assert_eq!(
                u16::from_be_bytes(bytes[2..4].try_into().unwrap()) as usize,
                n
            );
            assert_eq!(
                u32::from_be_bytes(bytes[24..28].try_into().unwrap()),
                first.wrapping_add((i * 40) as u32)
            );
            assert_eq!(bytes[33], flag);
            let src = crate::wire::IpAddress::Ipv4(Ipv4Addr::new(192, 0, 2, 1));
            let dst = crate::wire::IpAddress::Ipv4(Ipv4Addr::new(192, 0, 2, 2));
            assert!(
                crate::wire::TcpPacket::new_checked(&bytes[20..n])
                    .unwrap()
                    .verify_checksum(&src, &dst)
            );
            checked.extend_from_slice(&bytes[40..n]);
        }
        assert_eq!(checked, payload);
        assert_eq!(tx.stats.trains, 1);
        assert_eq!(tx.stats.batch_calls, 1);
        assert_eq!(tx.stats.single_calls, 0);
        assert_eq!(tx.stats.accepted_segments, 3);
        assert_eq!(tx.stats.dropped_segments, 0);
        assert_eq!(tx.stats.invalid_trains, 0);
    }
}
