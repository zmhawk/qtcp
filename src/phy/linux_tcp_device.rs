#![allow(unsafe_code)]

//! Linux IPv4 TCP device scoped to an explicitly configured peer.
use super::linux_rx_offload::{RECORD_LEN, Split, VNET_LEN, Virtio};
#[cfg(feature = "segmentation-offload")]
use crate::phy::PacketMeta;
#[cfg(all(feature = "segmentation-offload", feature = "socket-tcp"))]
use crate::{phy::Checksum, wire::{IpAddress, IpProtocol, Ipv4Packet, TcpPacket}};

use crate::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use crate::time::Instant;
// These Linux socket calls are the only platform-specific part of the backend.

use std::collections::VecDeque;
use std::io;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

/// Which ports are accepted from the configured IPv4 peer.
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
    pub rejected_records: u64,
}

/// IPv4 raw transmit counters. Batching segments in software is not native TSO.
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
    pub deferred_segments: u64,
    pub deferred_sent: u64,
    pub last_send_errno: i32,
}

#[derive(Default)]
struct LinuxTcpTx {
    stats: LinuxTcpTxStats,
    pending: VecDeque<Vec<u8>>,
    retry_at: Option<std::time::Instant>,
    #[cfg(feature = "segmentation-offload")]
    work: Vec<u8>,
    #[cfg(feature = "segmentation-offload")]
    segments: Vec<u8>,
}

#[cfg(feature = "segmentation-offload")]
const TX_BATCH: usize = 32;
const MAX_TX_TRAIN_VALUE: usize = 16 * 1024;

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

    fn try_send_one(&mut self, fd: RawFd, bytes: &[u8]) -> bool {
        loop {
            self.stats.single_calls += 1;
            let n = unsafe { libc::send(fd, bytes.as_ptr().cast(), bytes.len(), 0) };
            if n == bytes.len() as isize {
                self.stats.accepted_segments += 1;
                return true;
            }
            let errno = if n < 0 {
                io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)
            } else { libc::EIO };
            if errno != libc::EINTR { return self.on_send_error(errno); }
        }
    }

    fn defer(&mut self, bytes: &[u8]) {
        self.pending.push_back(bytes.to_vec());
        self.stats.deferred_segments += 1;
    }

    fn send_one(&mut self, fd: RawFd, bytes: &[u8]) {
        if !self.pending.is_empty() || !self.try_send_one(fd, bytes) {
            self.defer(bytes);
        }
    }

    fn flush_pending(&mut self, fd: RawFd) -> bool {
        if self.retry_at.is_some_and(|at| std::time::Instant::now() < at) { return false; }
        self.retry_at = None;
        while let Some(bytes) = self.pending.pop_front() {
            let accepted = self.stats.accepted_segments;
            if !self.try_send_one(fd, &bytes) {
                self.pending.push_front(bytes);
                return false;
            }
            self.stats.deferred_sent += self.stats.accepted_segments - accepted;
        }
        true
    }

    #[cfg(feature = "segmentation-offload")]
    fn send_train(&mut self, fd: RawFd, mtu: usize, len: usize, mss: u16) {
        let mut work = std::mem::take(&mut self.work);
        let frame = &mut work[..len + 14];
        // Shared splitter is Ethernet-shaped; these bytes never leave userspace.
        frame[12..14].copy_from_slice(&[8, 0]);
        let mut vnet = [0; VNET_LEN];
        vnet[1] = 1; // TCPv4
        vnet[4..6].copy_from_slice(&mss.to_ne_bytes());
        let Some(mut split) = Split::new(Virtio::parse(&vnet).unwrap(), frame, mtu + 14) else {
            self.stats.invalid_trains += 1;
            self.work = work;
            return;
        };
        self.stats.trains += 1;
        let mut segments = std::mem::take(&mut self.segments);
        segments.resize(TX_BATCH * (mtu + 14), 0);
        loop {
            let mut iov: [libc::iovec; TX_BATCH] = unsafe { std::mem::zeroed() };
            let mut msgs: [libc::mmsghdr; TX_BATCH] = unsafe { std::mem::zeroed() };
            let mut count = 0;
            for chunk in segments.chunks_exact_mut(mtu + 14) {
                let Some(end) = split.next(frame, chunk) else {
                    break;
                };
                iov[count] = libc::iovec {
                    iov_base: chunk[14..end].as_mut_ptr().cast(),
                    iov_len: end - 14,
                };
                msgs[count].msg_hdr.msg_iov = &mut iov[count];
                msgs[count].msg_hdr.msg_iovlen = 1;
                count += 1;
            }
            if count == 0 {
                break;
            }
            // No AF_PACKET TX: every segment still goes through the connected
            // IPv4 raw socket and its normal routing/firewall processing.
            let mut sent = 0;
            if self.pending.is_empty() {
                let n = loop {
                    self.stats.batch_calls += 1;
                    let n = unsafe { libc::sendmmsg(fd, msgs.as_mut_ptr(), count as _, 0) };
                    if n >= 0 { break n; }
                    let errno = io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO);
                    if errno == libc::EINTR { continue; }
                    self.stats.batch_errors += 1;
                    // Send the remainder individually: this also finds the
                    // failing packet and errno when sendmmsg only returned a prefix.
                    self.stats.last_send_errno = errno;
                    break 0;
                };
                sent = n as usize;
                self.stats.accepted_segments += sent as u64;
                self.stats.partial_batches += u64::from(sent > 0 && sent < count);
            }
            // Do not duplicate the accepted prefix. On local backpressure
            // this and the rest of the train are retained in sequence.
            for i in &iov[sent..count] {
                let bytes = unsafe { std::slice::from_raw_parts(i.iov_base.cast::<u8>(), i.iov_len) };
                self.send_one(fd, bytes);
            }
        }
        self.segments = segments;
        self.work = work;
    }
}

fn addr(ip: Ipv4Addr) -> libc::sockaddr_in {
    libc::sockaddr_in {
        sin_family: libc::AF_INET as _,
        sin_port: 0,
        sin_addr: libc::in_addr {
            s_addr: u32::from_ne_bytes(ip.octets()),
        },
        sin_zero: [0; 8],
    }
}

/// An IPv4 TCP device scoped to one untagged Ethernet interface, two addresses,
/// and explicit ports. TX uses the OS IPv4 route. The caller must isolate the
/// selected tuple from host TCP; this device does not change firewall rules.
pub struct LinuxTcpDevice<const MTU: usize> {
    fd: OwnedFd,
    tx: LinuxTcpTx,
    rx: Option<OwnedFd>,
    rx_buf: Vec<u8>,
    rx_decoded: VecDeque<Vec<u8>>,
    rx_segment: Vec<u8>,
    rx_gro: u64,
    rx_segments: u64,
    rx_rejected: u64,
    local: Ipv4Addr,
    peer: Ipv4Addr,
    ports: LinuxTcpPorts,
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
        let (_, wire_port, local_first, local_last) = ports.fields();
        if !(68..=u16::MAX as usize).contains(&MTU)
            || wire_port == 0
            || local_first == 0
            || local_first > local_last
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid IPv4 MTU or TCP ports",
            ));
        }
        let fd = unsafe {
            libc::socket(
                libc::AF_INET,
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
                libc::IPPROTO_IP,
                libc::IP_HDRINCL,
                (&on as *const libc::c_int).cast(),
                std::mem::size_of_val(&on) as _,
            )
        };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }
        let local_addr = addr(local);
        let ret = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                (&local_addr as *const libc::sockaddr_in).cast(),
                std::mem::size_of_val(&local_addr) as _,
            )
        };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }
        let peer_addr = addr(peer);
        let ret = unsafe {
            libc::connect(
                fd.as_raw_fd(),
                (&peer_addr as *const libc::sockaddr_in).cast(),
                std::mem::size_of_val(&peer_addr) as _,
            )
        };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }
        let rx = match mode {
            LinuxTcpRxMode::OffloadAware => Some(Self::packet_rx(interface, local, peer, ports)?),
            LinuxTcpRxMode::LegacyIpv4 => None,
        };
        Ok(Self {
            fd,
            tx: LinuxTcpTx {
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
            rx_buf: vec![0; RECORD_LEN],
            rx_decoded: VecDeque::with_capacity(32),
            rx_segment: vec![0; MTU + 14],
            rx_gro: 0,
            rx_segments: 0,
            rx_rejected: 0,
            local,
            peer,
            ports,
        })
    }
    /// Descriptor to wait on for ingress readiness.
    pub fn rx_fd(&self) -> RawFd {
        self.rx.as_ref().unwrap_or(&self.fd).as_raw_fd()
    }

    /// Wait on this descriptor for POLLOUT if a train is pending and
    /// `tx_retry_delay()` is None.
    pub fn tx_fd(&self) -> RawFd { self.fd.as_raw_fd() }

    pub fn tx_pending(&self) -> bool { !self.tx.pending.is_empty() }

    pub fn tx_retry_delay(&self) -> Option<std::time::Duration> {
        self.tx.retry_at.map(|at| at.saturating_duration_since(std::time::Instant::now()))
    }

    pub fn rx_stats(&self) -> LinuxTcpRxStats {
        LinuxTcpRxStats {
            offload_aware: self.rx.is_some(),
            gro_records: self.rx_gro,
            decoded_segments: self.rx_segments,
            rejected_records: self.rx_rejected,
        }
    }

    /// Observe the routed TX backend, including batches and kernel send failures.
    pub fn tx_stats(&self) -> LinuxTcpTxStats {
        self.tx.stats
    }

    fn packet_rx(
        name: &str,
        local: Ipv4Addr,
        peer: Ipv4Addr,
        ports: LinuxTcpPorts,
    ) -> io::Result<OwnedFd> {
        let (dial, wire_port, local_first, local_last) = ports.fields();
        let eth_ip = (libc::ETH_P_IP as u16).to_be();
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
        let ifindex = unsafe { libc::if_nametoindex(ifname.as_ptr()) };
        if ifindex == 0 {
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
        set(libc::SOL_SOCKET, libc::SO_RCVBUF, 2 * 1024 * 1024)?;
        // This filter sees Ethernet bytes before Linux prepends the virtio metadata.
        // Filter the two configured IPs and the exact direction/port in the kernel.
        let emit = |code, jt, jf, k| libc::sock_filter { code, jt, jf, k };
        let mut filter = [
            emit(0x28, 0, 0, 12),
            emit(0x15, 0, 12, 0x0800),
            emit(0x30, 0, 0, 23),
            emit(0x15, 0, 10, 6),
            emit(0x20, 0, 0, 26),
            emit(0x15, 0, 8, u32::from(peer)),
            emit(0x20, 0, 0, 30),
            emit(0x15, 0, 6, u32::from(local)),
            emit(0xb1, 0, 0, 14),
            emit(0x48, 0, 0, if dial { 14 } else { 16 }),
            emit(0x15, 0, 3, u32::from(wire_port)),
            emit(0x48, 0, 0, if dial { 16 } else { 14 }),
            if dial {
                emit(0x35, 0, 1, u32::from(local_first))
            } else {
                emit(0x05, 0, 0, 2)
            },
            if dial {
                emit(0x25, 0, 1, u32::from(local_last))
            } else {
                emit(0x06, 0, 0, 0)
            },
            emit(0x06, 0, 0, 0),
            emit(0x06, 0, 0, u32::MAX),
        ];
        // All rejects go to the same zero-return instruction (index 14).
        // After the source-port check the accept side skips dial's range check.
        if dial {
            filter[13].jt = 0;
            filter[13].jf = 1;
        }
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

    fn accepts(&self, b: &[u8]) -> bool {
        if b.len() < 40
            || b[0] >> 4 != 4
            || b[9] != 6
            || b[12..16] != self.peer.octets()
            || b[16..20] != self.local.octets()
        {
            return false;
        }
        let i = (b[0] as usize & 15) * 4;
        if i < 20 || b.len() < i + 20 {
            return false;
        }
        let src = u16::from_be_bytes([b[i], b[i + 1]]);
        let dst = u16::from_be_bytes([b[i + 2], b[i + 3]]);
        match self.ports {
            LinuxTcpPorts::Dial {
                peer_port,
                local_first,
                local_last,
            } => src == peer_port && (local_first..=local_last).contains(&dst),
            LinuxTcpPorts::Accept { local_port } => dst == local_port,
        }
    }
}
#[doc(hidden)]
pub struct Inbound(Vec<u8>);
#[doc(hidden)]
pub struct Outbound<'a, const MTU: usize> {
    fd: RawFd,
    tx: &'a mut LinuxTcpTx,
    #[cfg(feature = "segmentation-offload")]
    mss: Option<u16>,
}

impl<const MTU: usize> LinuxTcpDevice<MTU> {
    fn outbound(&mut self) -> Outbound<'_, MTU> {
        Outbound {
            fd: self.fd.as_raw_fd(),
            tx: &mut self.tx,
            #[cfg(feature = "segmentation-offload")]
            mss: None,
        }
    }
}
impl RxToken for Inbound {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}
impl<const MTU: usize> TxToken for Outbound<'_, MTU> {
    #[cfg(feature = "segmentation-offload")]
    fn set_meta(&mut self, meta: PacketMeta) {
        self.mss = meta.segmentation_offload_size.map(|n| n.get());
    }

    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        #[cfg(feature = "segmentation-offload")]
        if let Some(mss) = self.mss {
            assert!(len <= MAX_TX_TRAIN_VALUE);
            self.tx.work.resize(len + 14, 0);
            // The emitter is not required to initialize every byte.
            self.tx.work[14..].fill(0);
            let result = f(&mut self.tx.work[14..]);
            self.tx.send_train(self.fd, MTU, len, mss);
            return result;
        }
        let mut bytes = [0; MTU];
        let result = f(&mut bytes[..len]);
        #[cfg(all(feature = "segmentation-offload", feature = "socket-tcp"))]
        if self.tx.stats.software_batching {
            if let Ok(ip) = Ipv4Packet::new_checked(&bytes[..len]) {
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
        self.tx.send_one(self.fd, &bytes[..len]);
        result
    }
}
impl<const MTU: usize> Device for LinuxTcpDevice<MTU> {
    type RxToken<'a> = Inbound;
    type TxToken<'a> = Outbound<'a, MTU>;
    fn receive(&mut self, _: Instant) -> Option<(Inbound, Outbound<'_, MTU>)> {
        if !self.tx.flush_pending(self.fd.as_raw_fd()) { return None; }
        if let Some(packet) = self.rx_decoded.pop_front() {
            return Some((Inbound(packet), self.outbound()));
        }
        for _ in 0..64 {
            let n = unsafe {
                libc::recv(
                    self.rx_fd(),
                    self.rx_buf.as_mut_ptr().cast(),
                    self.rx_buf.len(),
                    0,
                )
            };
            if n < 0 {
                return None;
            }
            let n = n as usize;
            if self.rx.is_none() {
                if self.accepts(&self.rx_buf[..n]) {
                    return Some((Inbound(self.rx_buf[..n].to_vec()), self.outbound()));
                }
                continue;
            }
            let Some(meta) = Virtio::parse(&self.rx_buf[..n]) else {
                continue;
            };
            let l3 = VNET_LEN + 14;
            if n < l3 || !self.accepts(&self.rx_buf[l3..n]) {
                continue;
            }
            let frame = &mut self.rx_buf[VNET_LEN..n];
            if meta.is_gso() {
                let Some(mut split) = Split::new(meta, frame, MTU + 14) else {
                    self.rx_rejected += 1;
                    continue;
                };
                self.rx_gro += 1;
                while let Some(end) = split.next(frame, &mut self.rx_segment) {
                    self.rx_segments += 1;
                    self.rx_decoded.push_back(self.rx_segment[14..end].to_vec());
                }
                if let Some(packet) = self.rx_decoded.pop_front() {
                    return Some((Inbound(packet), self.outbound()));
                }
            } else {
                if n - l3 > MTU || (meta.partial && !meta.complete_tcp(frame)) {
                    self.rx_rejected += 1;
                    continue;
                }
                return Some((Inbound(frame[14..].to_vec()), self.outbound()));
            }
        }
        None
    }
    fn transmit(&mut self, _: Instant) -> Option<Outbound<'_, MTU>> {
        if !self.tx.flush_pending(self.fd.as_raw_fd()) { return None; }
        Some(self.outbound())
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ip;
        c.max_transmission_unit = MTU;
        #[cfg(all(feature = "segmentation-offload", feature = "socket-tcp"))]
        if self.tx.stats.software_batching {
            c.segmentation.tcpv4 = core::num::NonZeroUsize::new(MAX_TX_TRAIN_VALUE);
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
        assert!(tx.flush_pending(tx_fd.as_raw_fd()));
        for expected in [b"first".as_slice(), b"next".as_slice()] {
            let n = unsafe { libc::recv(rx_fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
            assert_eq!(n, expected.len() as isize);
            assert_eq!(&buf[..n as usize], expected);
        }
        assert_eq!(tx.stats.deferred_sent, 2);
        assert_eq!(tx.stats.dropped_segments, 0);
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
        tx.send_train(source.as_raw_fd(), 1500, len, 40);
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
