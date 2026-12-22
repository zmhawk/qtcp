#![allow(unsafe_code)]
//! Resolve an explicitly authorized native Ethernet TX path using Linux's
//! actual IPv4 route and neighbor table. No shell commands, route edits or
//! probes. Resolution failure leaves the normal routed backend available.
use std::{
    io,
    net::Ipv4Addr,
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const REFRESH_INTERVAL: Duration = Duration::from_secs(1);
const MAX_ROUTE_AGE: Duration = Duration::from_secs(2);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct LinkRoute {
    pub source: [u8; 6],
    pub next_hop: [u8; 6],
}

#[derive(Default)]
struct RouteSnapshot {
    route: Option<(LinkRoute, Instant)>,
}

impl RouteSnapshot {
    fn current(&self, now: Instant) -> Option<LinkRoute> {
        self.route
            .filter(|(_, at)| now.saturating_duration_since(*at) < MAX_ROUTE_AGE)
            .map(|(route, _)| route)
    }
}

/// Per-device route monitor. Netlink notifications invalidate the published
/// route before re-resolution; periodic refresh also recovers from missed events
/// and unresolved neighbors. No route lookup runs on the transmit thread.
pub(super) struct RouteService {
    snapshot: Arc<RwLock<RouteSnapshot>>,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl RouteService {
    pub fn start(
        fd: OwnedFd,
        interface: String,
        index: u32,
        local: Ipv4Addr,
        peer: Ipv4Addr,
        mtu: usize,
    ) -> io::Result<Self> {
        let monitor = route_monitor()?;
        let snapshot = Arc::new(RwLock::new(RouteSnapshot::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let published = Arc::clone(&snapshot);
        let stopped = Arc::clone(&stop);
        let worker = thread::Builder::new()
            .name("qtcp-link-route".into())
            .spawn(move || {
                let mut refresh_at = Instant::now();
                while !stopped.load(Ordering::Relaxed) {
                    let mut poll = libc::pollfd {
                        fd: monitor.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    let timeout = refresh_at
                        .saturating_duration_since(Instant::now())
                        .min(Duration::from_millis(100))
                        .as_millis() as i32;
                    let result = unsafe { libc::poll(&mut poll, 1, timeout) };
                    if result < 0 {
                        if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                            continue;
                        }
                        break;
                    }
                    if poll.revents & (libc::POLLNVAL | libc::POLLHUP) != 0 {
                        break;
                    }
                    if poll.revents != 0 {
                        published.write().unwrap().route = None;
                        if drain_notifications(&monitor).is_err() {
                            break;
                        }
                        refresh_at = Instant::now();
                    }
                    if Instant::now() < refresh_at {
                        continue;
                    }
                    let route =
                        resolve_checked(fd.as_raw_fd(), &interface, index, local, peer, mtu).ok();
                    // Do not publish a result if the kernel reported another
                    // change during the lookup. Retry with the latest tables.
                    match drain_notifications(&monitor) {
                        Ok(false) => {
                            let now = Instant::now();
                            published.write().unwrap().route = route.map(|route| (route, now));
                            refresh_at = now + REFRESH_INTERVAL;
                        }
                        Ok(true) => {
                            published.write().unwrap().route = None;
                            refresh_at = Instant::now();
                        }
                        Err(_) => break,
                    }
                }
                published.write().unwrap().route = None;
            })?;
        Ok(Self {
            snapshot,
            stop,
            worker: Some(worker),
        })
    }

    pub fn current(&self) -> Option<LinkRoute> {
        self.snapshot.try_read().ok()?.current(Instant::now())
    }
}

impl Drop for RouteService {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

// Notifications only invalidate; each resolution reads the complete current
// route and neighbor state. A bounded drain prevents notification floods from
// indefinitely delaying shutdown. ENOBUFS means events were lost.
fn drain_notifications(monitor: &OwnedFd) -> io::Result<bool> {
    let mut changed = false;
    let mut bytes = [0u8; 8192];
    for _ in 0..64 {
        let n = unsafe {
            libc::recv(
                monitor.as_raw_fd(),
                bytes.as_mut_ptr().cast(),
                bytes.len(),
                libc::MSG_DONTWAIT,
            )
        };
        if n >= 0 {
            changed = true;
            continue;
        }
        let error = io::Error::last_os_error();
        match error.raw_os_error() {
            Some(libc::ENOBUFS) => changed = true,
            Some(libc::EINTR) => continue,
            Some(libc::EAGAIN) => return Ok(changed),
            _ => return Err(error),
        }
    }
    Ok(true)
}

fn route_monitor() -> io::Result<OwnedFd> {
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            libc::NETLINK_ROUTE,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut address: libc::sockaddr_nl = unsafe { core::mem::zeroed() };
    address.nl_family = libc::AF_NETLINK as _;
    address.nl_groups = (libc::RTMGRP_LINK
        | libc::RTMGRP_NEIGH
        | libc::RTMGRP_IPV4_IFADDR
        | libc::RTMGRP_IPV4_ROUTE
        | libc::RTMGRP_IPV4_RULE) as u32;
    if unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&address as *const libc::sockaddr_nl).cast(),
            core::mem::size_of_val(&address) as _,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

fn resolve_checked(
    fd: RawFd,
    interface: &str,
    index: u32,
    local: Ipv4Addr,
    peer: Ipv4Addr,
    mtu: usize,
) -> io::Result<LinkRoute> {
    let name = std::ffi::CString::new(interface)?;
    if unsafe { libc::if_nametoindex(name.as_ptr()) } != index {
        return Err(invalid("configured Ethernet interface changed"));
    }
    let mut route_mtu = 0i32;
    let mut size = core::mem::size_of_val(&route_mtu) as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            fd,
            libc::IPPROTO_IP,
            libc::IP_MTU,
            (&mut route_mtu as *mut i32).cast(),
            &mut size,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    if route_mtu < 0 || (route_mtu as usize) < mtu {
        return Err(invalid("route MTU below qtcp device MTU"));
    }
    let (source, next_hop) = resolve(fd, interface, local, peer)?;
    if source == [0; 6]
        || next_hop == [0; 6]
        || source[0] & 1 != 0
        || next_hop[0] & 1 != 0
        || unsafe { libc::if_nametoindex(name.as_ptr()) } != index
    {
        return Err(invalid("invalid Ethernet route"));
    }
    Ok(LinkRoute { source, next_hop })
}

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

fn attr(message: &mut Vec<u8>, kind: u16, value: &[u8]) {
    let len = 4 + value.len();
    message.extend_from_slice(&(len as u16).to_ne_bytes());
    message.extend_from_slice(&kind.to_ne_bytes());
    message.extend_from_slice(value);
    message.resize(message.len().next_multiple_of(4), 0);
}

fn route_request(local: Ipv4Addr, peer: Ipv4Addr, mark: u32) -> Vec<u8> {
    let mut data = vec![0; 28]; // nlmsghdr (16) + rtmsg (12)
    data[4..6].copy_from_slice(&libc::RTM_GETROUTE.to_ne_bytes());
    data[6..8].copy_from_slice(&(libc::NLM_F_REQUEST as u16).to_ne_bytes());
    data[8..12].copy_from_slice(&1u32.to_ne_bytes());
    data[16] = libc::AF_INET as u8;
    data[17] = 32; // dst prefix length
    data[18] = 32; // src prefix length
    attr(&mut data, libc::RTA_DST, &peer.octets());
    attr(&mut data, libc::RTA_SRC, &local.octets());
    attr(&mut data, libc::RTA_MARK, &mark.to_ne_bytes());
    // L3 policy route query for this TCP sender. RTA_IP_PROTO and RTA_UID
    // are documented Linux rtnetlink UAPI attribute numbers.
    attr(&mut data, 27, &[libc::IPPROTO_TCP as u8]);
    attr(&mut data, 25, &unsafe { libc::geteuid() }.to_ne_bytes());
    let len = data.len() as u32;
    data[..4].copy_from_slice(&len.to_ne_bytes());
    data
}

fn parse_route(message: &[u8], expected_ifindex: u32, peer: Ipv4Addr) -> io::Result<Ipv4Addr> {
    if message.len() < 16 {
        return Err(invalid("short route response"));
    }
    let len = u32::from_ne_bytes(message[..4].try_into().unwrap()) as usize;
    if len > message.len() || len < 16 {
        return Err(invalid("invalid route response length"));
    }
    let kind = u16::from_ne_bytes(message[4..6].try_into().unwrap());
    if u32::from_ne_bytes(message[8..12].try_into().unwrap()) != 1 {
        return Err(invalid("unexpected route response sequence"));
    }
    if kind == libc::NLMSG_ERROR as u16 && len >= 20 {
        let err = i32::from_ne_bytes(message[16..20].try_into().unwrap());
        return Err(if err < 0 {
            io::Error::from_raw_os_error(-err)
        } else {
            invalid("unexpected route ack")
        });
    }
    if kind != libc::RTM_NEWROUTE
        || len < 28
        || message[16] != libc::AF_INET as u8
        || message[23] != libc::RTN_UNICAST
    {
        return Err(invalid("not a simple IPv4 unicast route"));
    }
    let mut at = 28;
    let mut iface = None;
    let mut gateway = None;
    while at + 4 <= len {
        let n = u16::from_ne_bytes(message[at..at + 2].try_into().unwrap()) as usize;
        let kind = u16::from_ne_bytes(message[at + 2..at + 4].try_into().unwrap()) & 0x3fff;
        if n < 4 || at + n > len {
            return Err(invalid("invalid route attribute"));
        }
        let v = &message[at + 4..at + n];
        match kind {
            libc::RTA_OIF if v.len() == 4 => {
                iface = Some(u32::from_ne_bytes(v.try_into().unwrap()))
            }
            libc::RTA_GATEWAY if v.len() == 4 => {
                gateway = Some(Ipv4Addr::from(<[u8; 4]>::try_from(v).unwrap()))
            }
            // Multihop, encapsulated and cross-family routes need L3 handling.
            libc::RTA_MULTIPATH | 18 | 21 | 22 | 30 => {
                return Err(invalid("complex route requires routed backend"));
            }
            _ => (),
        }
        at += n.next_multiple_of(4);
    }
    if iface != Some(expected_ifindex) {
        return Err(invalid(
            "route egress differs from configured Ethernet link",
        ));
    }
    Ok(gateway.unwrap_or(peer))
}

fn next_hop(fd: RawFd, local: Ipv4Addr, peer: Ipv4Addr, index: u32) -> io::Result<Ipv4Addr> {
    let mut mark = 0u32;
    let mut mark_len = core::mem::size_of_val(&mark) as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_MARK,
            (&mut mark as *mut u32).cast(),
            &mut mark_len,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    // NETLINK_ROUTE returns the route selected by the kernel, including policy
    // routing. Read-only request; no interface or firewall changes.
    let nl = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if nl < 0 {
        return Err(io::Error::last_os_error());
    }
    let nl = unsafe { OwnedFd::from_raw_fd(nl) };
    let timeout = libc::timeval {
        tv_sec: 0,
        tv_usec: 100_000,
    };
    if unsafe {
        libc::setsockopt(
            nl.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&timeout as *const libc::timeval).cast(),
            core::mem::size_of_val(&timeout) as _,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    let mut kernel: libc::sockaddr_nl = unsafe { core::mem::zeroed() };
    kernel.nl_family = libc::AF_NETLINK as _;
    let request = route_request(local, peer, mark);
    let n = unsafe {
        libc::sendto(
            nl.as_raw_fd(),
            request.as_ptr().cast(),
            request.len(),
            0,
            (&kernel as *const libc::sockaddr_nl).cast(),
            core::mem::size_of_val(&kernel) as _,
        )
    };
    if n != request.len() as isize {
        return Err(io::Error::last_os_error());
    }
    let mut reply = [0u8; 8192];
    let n = unsafe { libc::recv(nl.as_raw_fd(), reply.as_mut_ptr().cast(), reply.len(), 0) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    parse_route(&reply[..n as usize], index, peer)
}

fn resolve(
    fd: RawFd,
    interface: &str,
    local: Ipv4Addr,
    peer: Ipv4Addr,
) -> io::Result<([u8; 6], [u8; 6])> {
    let name = std::ffi::CString::new(interface)?;
    if name.as_bytes().is_empty()
        || name.as_bytes().len() >= libc::IFNAMSIZ
        || interface.contains('/')
    {
        return Err(invalid("invalid Ethernet interface"));
    }
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    if index == 0 {
        return Err(io::Error::last_os_error());
    }
    let hop = next_hop(fd, local, peer, index)?;
    let mut req: libc::arpreq = unsafe { core::mem::zeroed() };
    let mut ip: libc::sockaddr_in = unsafe { core::mem::zeroed() };
    ip.sin_family = libc::AF_INET as _;
    ip.sin_addr.s_addr = u32::from_ne_bytes(hop.octets());
    unsafe {
        core::ptr::write_unaligned(
            (&mut req.arp_pa as *mut libc::sockaddr).cast::<libc::sockaddr_in>(),
            ip,
        );
    }
    for (dst, &byte) in req.arp_dev.iter_mut().zip(name.as_bytes()) {
        *dst = byte as _;
    }
    if unsafe { libc::ioctl(fd, libc::SIOCGARP as _, &mut req) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if req.arp_flags & libc::ATF_COM == 0 || req.arp_ha.sa_family != libc::ARPHRD_ETHER {
        return Err(invalid("next-hop neighbor is not resolved Ethernet"));
    }
    let destination = std::array::from_fn(|i| req.arp_ha.sa_data[i] as u8);
    // Query through the socket's network namespace instead of sysfs, which
    // may have been mounted in a different network namespace.
    let mut link: libc::ifreq = unsafe { core::mem::zeroed() };
    for (dst, &byte) in link.ifr_name.iter_mut().zip(name.as_bytes()) {
        *dst = byte as _;
    }
    if unsafe { libc::ioctl(fd, libc::SIOCGIFFLAGS as _, &mut link) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let flags = unsafe { link.ifr_ifru.ifru_flags } as i32;
    if flags & (libc::IFF_UP | libc::IFF_RUNNING) != (libc::IFF_UP | libc::IFF_RUNNING) {
        return Err(invalid("Ethernet link is down"));
    }
    if unsafe { libc::ioctl(fd, libc::SIOCGIFHWADDR as _, &mut link) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let hardware = unsafe { link.ifr_ifru.ifru_hwaddr };
    if hardware.sa_family != libc::ARPHRD_ETHER {
        return Err(invalid("not an Ethernet source MAC"));
    }
    let source = std::array::from_fn(|i| hardware.sa_data[i] as u8);
    Ok((source, destination))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn snapshot_expires_and_invalidates() {
        let now = Instant::now();
        let route = LinkRoute {
            source: [2, 0, 0, 0, 0, 1],
            next_hop: [2, 0, 0, 0, 0, 2],
        };
        let mut snapshot = RouteSnapshot {
            route: Some((route, now)),
        };
        assert_eq!(snapshot.current(now), Some(route));
        assert_eq!(snapshot.current(now + MAX_ROUTE_AGE), None);
        snapshot.route = None;
        assert_eq!(snapshot.current(now), None);
    }

    /// Run only as root in a disposable Linux network namespace.
    #[test]
    #[ignore = "requires an isolated network namespace and CAP_NET_ADMIN"]
    fn monitor_recovers_after_neighbor_and_route_changes() {
        use std::net::UdpSocket;
        use std::process::Command;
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
        ip(&["link", "set", "qtcp-peer", "up"]);
        let local = Ipv4Addr::new(192, 0, 2, 1);
        let peer = Ipv4Addr::new(192, 0, 2, 2);
        let socket = UdpSocket::bind((local, 0)).unwrap();
        socket.connect((peer, 12345)).unwrap();
        let index = unsafe { libc::if_nametoindex(c"qtcp-test".as_ptr()) };
        let monitor =
            RouteService::start(socket.into(), "qtcp-test".into(), index, local, peer, 1200)
                .unwrap();
        let wait_for = |expected: Option<[u8; 6]>| {
            let deadline = Instant::now() + Duration::from_secs(4);
            let mut matching_since = None;
            loop {
                if monitor.current().map(|route| route.next_hop) == expected {
                    let since = matching_since.get_or_insert_with(Instant::now);
                    if since.elapsed() >= Duration::from_millis(200) {
                        break;
                    }
                } else {
                    matching_since = None;
                }
                assert!(
                    Instant::now() < deadline,
                    "route did not reach {expected:?}: {:?}",
                    monitor.current()
                );
                thread::sleep(Duration::from_millis(20));
            }
        };
        wait_for(None);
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
        wait_for(Some([2, 0, 0, 0, 0, 2]));
        ip(&[
            "neigh",
            "replace",
            "192.0.2.2",
            "lladdr",
            "02:00:00:00:00:03",
            "nud",
            "permanent",
            "dev",
            "qtcp-test",
        ]);
        wait_for(Some([2, 0, 0, 0, 0, 3]));
        ip(&["neigh", "del", "192.0.2.2", "dev", "qtcp-test"]);
        wait_for(None);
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
        wait_for(Some([2, 0, 0, 0, 0, 2]));
        ip(&["route", "add", "blackhole", "192.0.2.2/32"]);
        wait_for(None);
        ip(&["route", "del", "blackhole", "192.0.2.2/32"]);
        wait_for(Some([2, 0, 0, 0, 0, 2]));
    }

    #[test]
    fn route_parser_accepts_only_matching_simple_ipv4_egress() {
        let mut msg = vec![0u8; 28];
        msg[4..6].copy_from_slice(&libc::RTM_NEWROUTE.to_ne_bytes());
        msg[8..12].copy_from_slice(&1u32.to_ne_bytes());
        msg[16] = libc::AF_INET as u8;
        msg[23] = libc::RTN_UNICAST;
        attr(&mut msg, libc::RTA_OIF, &7u32.to_ne_bytes());
        attr(&mut msg, libc::RTA_GATEWAY, &[192, 0, 2, 1]);
        let n = msg.len() as u32;
        msg[..4].copy_from_slice(&n.to_ne_bytes());
        let peer = Ipv4Addr::new(198, 51, 100, 2);
        assert_eq!(
            parse_route(&msg, 7, peer).unwrap(),
            Ipv4Addr::new(192, 0, 2, 1)
        );
        assert!(parse_route(&msg, 8, peer).is_err());
        msg[23] = 6; // blackhole
        assert!(parse_route(&msg, 7, peer).is_err());
    }
}
