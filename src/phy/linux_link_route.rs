#![allow(unsafe_code)]
//! Resolve an explicitly authorized native Ethernet TX path using Linux's
//! actual IP route and neighbor table. No shell commands, route edits or
//! probes. Resolution failure leaves the normal routed backend available.
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const REFRESH_INTERVAL: Duration = Duration::from_secs(1);
const MAX_ROUTE_AGE: Duration = Duration::from_secs(2);
const IDLE_ROUTE_AGE: Duration = Duration::from_secs(30);
const MAX_CACHED_ROUTES: usize = 256;
// Linux rtnetlink UAPI route metric attribute.
const RTAX_MTU: u16 = 2;
// RTNLGRP_IPV6_RULE (19) has no legacy RTMGRP constant.
const IPV6_RULE_GROUP: u32 = 1 << (19 - 1);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) struct RouteKey {
    pub local: IpAddr,
    pub peer: IpAddr,
}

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

struct RouteEntry {
    snapshot: RouteSnapshot,
    last_used: Instant,
    refresh_at: Instant,
}

#[derive(Default)]
struct RouteCache {
    entries: HashMap<RouteKey, RouteEntry>,
}

impl RouteCache {
    fn request(&mut self, key: RouteKey, now: Instant) -> (Option<LinkRoute>, bool) {
        if let Some(entry) = self.entries.get_mut(&key) {
            entry.last_used = now;
            return (entry.snapshot.current(now), false);
        }
        if self.entries.len() >= MAX_CACHED_ROUTES {
            if let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(key, _)| *key)
            {
                self.entries.remove(&oldest);
            }
        }
        self.entries.insert(
            key,
            RouteEntry {
                snapshot: RouteSnapshot::default(),
                last_used: now,
                refresh_at: now,
            },
        );
        (None, true)
    }

    fn invalidate(&mut self, now: Instant) {
        for entry in self.entries.values_mut() {
            entry.snapshot.route = None;
            entry.refresh_at = now;
        }
    }

    fn next_refresh(&mut self, now: Instant) -> Option<(RouteKey, Instant)> {
        self.entries
            .retain(|_, entry| now.saturating_duration_since(entry.last_used) < IDLE_ROUTE_AGE);
        self.entries
            .iter()
            .min_by_key(|(_, entry)| entry.refresh_at)
            .map(|(key, entry)| (*key, entry.refresh_at))
    }
}

/// A single background worker shares a bounded route cache across all peers
/// on this device. Routes are resolved independently using the packet's actual
/// source and destination; unresolved peers use ordinary routed transmission.
pub(super) struct RouteService {
    cache: Arc<Mutex<RouteCache>>,
    fixed: Option<RouteKey>,
    wake: Arc<OwnedFd>,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl RouteService {
    pub fn start(
        fd: OwnedFd,
        interface: String,
        index: u32,
        initial: Option<RouteKey>,
        mtu: usize,
    ) -> io::Result<Self> {
        let monitor = route_monitor()?;
        let wake = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
        if wake < 0 {
            return Err(io::Error::last_os_error());
        }
        let wake = Arc::new(unsafe { OwnedFd::from_raw_fd(wake) });
        let mut initial_cache = RouteCache::default();
        if let Some(key) = initial {
            initial_cache.request(key, Instant::now());
        }
        let cache = Arc::new(Mutex::new(initial_cache));
        let stop = Arc::new(AtomicBool::new(false));
        let published = Arc::clone(&cache);
        let stopped = Arc::clone(&stop);
        let wake_worker = Arc::clone(&wake);
        let worker = thread::Builder::new()
            .name("qtcp-link-route".into())
            .spawn(move || {
                while !stopped.load(Ordering::Relaxed) {
                    let now = Instant::now();
                    let next = published.lock().unwrap().next_refresh(now);
                    let delay = next
                        .map_or(REFRESH_INTERVAL, |(_, at)| {
                            at.saturating_duration_since(now)
                        })
                        .min(REFRESH_INTERVAL);
                    // Round up to avoid repeated nonblocking polls when the
                    // next refresh is less than one millisecond away.
                    let timeout = delay.as_nanos().div_ceil(1_000_000) as i32;
                    let mut polls = [
                        libc::pollfd {
                            fd: monitor.as_raw_fd(),
                            events: libc::POLLIN,
                            revents: 0,
                        },
                        libc::pollfd {
                            fd: wake_worker.as_raw_fd(),
                            events: libc::POLLIN,
                            revents: 0,
                        },
                    ];
                    let result = unsafe {
                        libc::poll(polls.as_mut_ptr(), polls.len() as libc::nfds_t, timeout)
                    };
                    if result < 0 {
                        if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                            continue;
                        }
                        break;
                    }
                    if polls[1].revents != 0 {
                        let mut value = 0u64;
                        unsafe {
                            libc::read(wake_worker.as_raw_fd(), (&mut value as *mut u64).cast(), 8);
                        }
                    }
                    if stopped.load(Ordering::Relaxed) {
                        break;
                    }
                    if polls[0].revents & (libc::POLLNVAL | libc::POLLHUP) != 0 {
                        break;
                    }
                    if polls[0].revents != 0 {
                        published.lock().unwrap().invalidate(Instant::now());
                        if drain_notifications(&monitor).is_err() {
                            break;
                        }
                    }
                    let now = Instant::now();
                    let next = published.lock().unwrap().next_refresh(now);
                    let Some((key, at)) = next else {
                        continue;
                    };
                    if at > now {
                        continue;
                    }
                    let route = resolve_checked(
                        fd.as_raw_fd(),
                        &interface,
                        index,
                        key.local,
                        key.peer,
                        mtu,
                    )
                    .ok();
                    // Discard an in-flight result after a route event. Never hold
                    // the cache lock over kernel lookups.
                    match drain_notifications(&monitor) {
                        Ok(false) => {
                            let now = Instant::now();
                            if let Some(entry) = published.lock().unwrap().entries.get_mut(&key) {
                                entry.snapshot.route = route.map(|route| (route, now));
                                entry.refresh_at = now + REFRESH_INTERVAL;
                            }
                        }
                        Ok(true) => published.lock().unwrap().invalidate(Instant::now()),
                        Err(_) => break,
                    }
                }
                published.lock().unwrap().invalidate(Instant::now());
            })?;
        Ok(Self {
            cache,
            fixed: initial,
            wake,
            stop,
            worker: Some(worker),
        })
    }

    pub fn current(&self, key: RouteKey) -> Option<LinkRoute> {
        if self.fixed.is_some_and(|fixed| fixed != key)
            || key.local.is_unspecified()
            || key.peer.is_unspecified()
            || key.peer.is_multicast()
            || key.peer == IpAddr::V4(Ipv4Addr::BROADCAST)
            || key.local.is_ipv4() != key.peer.is_ipv4()
        {
            return None;
        }
        let (route, added) = self.cache.try_lock().ok()?.request(key, Instant::now());
        if added {
            self.notify();
        }
        route
    }

    pub fn counts(&self) -> (usize, usize) {
        let Ok(cache) = self.cache.try_lock() else {
            return (0, 0);
        };
        let now = Instant::now();
        (
            cache.entries.len(),
            cache
                .entries
                .values()
                .filter(|entry| entry.snapshot.current(now).is_some())
                .count(),
        )
    }

    fn notify(&self) {
        let value = 1u64;
        unsafe {
            libc::write(self.wake.as_raw_fd(), (&value as *const u64).cast(), 8);
        }
    }
}

impl Drop for RouteService {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.notify();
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
        | libc::RTMGRP_IPV4_RULE
        | libc::RTMGRP_IPV6_IFADDR
        | libc::RTMGRP_IPV6_ROUTE
        | libc::RTMGRP_IPV6_IFINFO) as u32
        | IPV6_RULE_GROUP;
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
    local: IpAddr,
    peer: IpAddr,
    mtu: usize,
) -> io::Result<LinkRoute> {
    let name = std::ffi::CString::new(interface)?;
    if unsafe { libc::if_nametoindex(name.as_ptr()) } != index {
        return Err(invalid("configured Ethernet interface changed"));
    }
    // Connected sockets also expose their cached path MTU. An unconnected
    // listener has no socket-wide PMTU; use its selected route metrics below.
    let mut route_mtu = 0i32;
    let mut size = core::mem::size_of_val(&route_mtu) as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            fd,
            if local.is_ipv6() {
                libc::IPPROTO_IPV6
            } else {
                libc::IPPROTO_IP
            },
            if local.is_ipv6() {
                libc::IPV6_MTU
            } else {
                libc::IP_MTU
            },
            (&mut route_mtu as *mut i32).cast(),
            &mut size,
        )
    } == 0
    {
        if route_mtu < 0 || (route_mtu as usize) < mtu {
            return Err(invalid("route MTU below qtcp device MTU"));
        }
    } else {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::ENOTCONN) {
            return Err(error);
        }
    }
    let (source, next_hop) = resolve(fd, interface, local, peer, mtu)?;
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

fn address_family(address: IpAddr) -> u8 {
    if address.is_ipv6() {
        libc::AF_INET6 as u8
    } else {
        libc::AF_INET as u8
    }
}

fn address_octets(address: IpAddr) -> Vec<u8> {
    match address {
        IpAddr::V4(ip) => ip.octets().to_vec(),
        IpAddr::V6(ip) => ip.octets().to_vec(),
    }
}

fn route_request(local: IpAddr, peer: IpAddr, mark: u32) -> Vec<u8> {
    let mut data = vec![0; 28]; // nlmsghdr (16) + rtmsg (12)
    data[4..6].copy_from_slice(&libc::RTM_GETROUTE.to_ne_bytes());
    data[6..8].copy_from_slice(&(libc::NLM_F_REQUEST as u16).to_ne_bytes());
    data[8..12].copy_from_slice(&1u32.to_ne_bytes());
    data[16] = address_family(peer);
    data[17] = if peer.is_ipv6() { 128 } else { 32 };
    data[18] = data[17];
    attr(&mut data, libc::RTA_DST, &address_octets(peer));
    attr(&mut data, libc::RTA_SRC, &address_octets(local));
    attr(&mut data, libc::RTA_MARK, &mark.to_ne_bytes());
    // L3 policy route query for this TCP sender. RTA_IP_PROTO and RTA_UID
    // are documented Linux rtnetlink UAPI attribute numbers.
    attr(&mut data, 27, &[libc::IPPROTO_TCP as u8]);
    attr(&mut data, 25, &unsafe { libc::geteuid() }.to_ne_bytes());
    let len = data.len() as u32;
    data[..4].copy_from_slice(&len.to_ne_bytes());
    data
}

#[derive(Debug, PartialEq, Eq)]
struct SelectedRoute {
    next_hop: IpAddr,
    mtu: Option<u32>,
}

fn route_metric_mtu(mut metrics: &[u8]) -> io::Result<Option<u32>> {
    let mut mtu = None;
    while metrics.len() >= 4 {
        let len = u16::from_ne_bytes(metrics[..2].try_into().unwrap()) as usize;
        let kind = u16::from_ne_bytes(metrics[2..4].try_into().unwrap()) & 0x3fff;
        if len < 4 || len.next_multiple_of(4) > metrics.len() {
            return Err(invalid("invalid route metric"));
        }
        if kind == RTAX_MTU {
            if len != 8 {
                return Err(invalid("invalid route MTU"));
            }
            mtu = Some(u32::from_ne_bytes(metrics[4..8].try_into().unwrap()));
        }
        metrics = &metrics[len.next_multiple_of(4)..];
    }
    if !metrics.is_empty() {
        return Err(invalid("truncated route metrics"));
    }
    Ok(mtu)
}

fn parse_route(message: &[u8], expected_ifindex: u32, peer: IpAddr) -> io::Result<SelectedRoute> {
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
        || message[16] != address_family(peer)
        || message[23] != libc::RTN_UNICAST
    {
        return Err(invalid("not a simple IP unicast route"));
    }
    let mut at = 28;
    let mut iface = None;
    let mut gateway = None;
    let mut mtu = None;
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
            libc::RTA_GATEWAY => {
                gateway = Some(match peer {
                    IpAddr::V4(_) => Ipv4Addr::from(
                        <[u8; 4]>::try_from(v).map_err(|_| invalid("invalid IPv4 gateway"))?,
                    )
                    .into(),
                    IpAddr::V6(_) => Ipv6Addr::from(
                        <[u8; 16]>::try_from(v).map_err(|_| invalid("invalid IPv6 gateway"))?,
                    )
                    .into(),
                });
            }
            libc::RTA_METRICS => mtu = route_metric_mtu(v)?,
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
    Ok(SelectedRoute {
        next_hop: gateway.unwrap_or(peer),
        mtu,
    })
}

fn next_hop(fd: RawFd, local: IpAddr, peer: IpAddr, index: u32) -> io::Result<SelectedRoute> {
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
    let reply = netlink_query(&route_request(local, peer, mark))?;
    parse_route(&reply, index, peer)
}

// Read-only rtnetlink query for both routes and NDP entries.
fn netlink_query(request: &[u8]) -> io::Result<Vec<u8>> {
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
    Ok(reply[..n as usize].to_vec())
}

fn resolve(
    fd: RawFd,
    interface: &str,
    local: IpAddr,
    peer: IpAddr,
    mtu: usize,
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
    let route = next_hop(fd, local, peer, index)?;
    if route.mtu.is_some_and(|limit| (limit as usize) < mtu) {
        return Err(invalid("route MTU below qtcp device MTU"));
    }
    let destination = match route.next_hop {
        IpAddr::V4(hop) => arp_neighbor(fd, &name, hop)?,
        IpAddr::V6(hop) => ndp_neighbor(index, hop)?,
    };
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
    if unsafe { libc::ioctl(fd, libc::SIOCGIFMTU as _, &mut link) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let link_mtu = unsafe { link.ifr_ifru.ifru_mtu };
    if link_mtu < 0 || (link_mtu as usize) < mtu {
        return Err(invalid("link MTU below qtcp device MTU"));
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

fn arp_neighbor(fd: RawFd, name: &std::ffi::CStr, hop: Ipv4Addr) -> io::Result<[u8; 6]> {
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
    for (dst, &byte) in req.arp_dev.iter_mut().zip(name.to_bytes()) {
        *dst = byte as _;
    }
    if unsafe { libc::ioctl(fd, libc::SIOCGARP as _, &mut req) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if req.arp_flags & libc::ATF_COM == 0 || req.arp_ha.sa_family != libc::ARPHRD_ETHER {
        return Err(invalid("next-hop neighbor is not resolved Ethernet"));
    }
    Ok(std::array::from_fn(|i| req.arp_ha.sa_data[i] as u8))
}

fn ndp_neighbor(index: u32, hop: Ipv6Addr) -> io::Result<[u8; 6]> {
    let mut request = vec![0u8; 28]; // nlmsghdr + ndmsg
    request[4..6].copy_from_slice(&libc::RTM_GETNEIGH.to_ne_bytes());
    request[6..8].copy_from_slice(&(libc::NLM_F_REQUEST as u16).to_ne_bytes());
    request[8..12].copy_from_slice(&1u32.to_ne_bytes());
    request[16] = libc::AF_INET6 as u8;
    request[20..24].copy_from_slice(&index.to_ne_bytes());
    attr(&mut request, libc::NDA_DST, &hop.octets());
    let len = request.len() as u32;
    request[..4].copy_from_slice(&len.to_ne_bytes());
    let reply = netlink_query(&request)?;
    if reply.len() < 28 {
        return Err(invalid("no resolved IPv6 neighbor"));
    }
    let len = u32::from_ne_bytes(reply[..4].try_into().unwrap()) as usize;
    let state = u16::from_ne_bytes(reply[24..26].try_into().unwrap());
    // REACHABLE, STALE, DELAY, PROBE, NOARP or PERMANENT.
    if len < 28
        || len > reply.len()
        || u16::from_ne_bytes(reply[4..6].try_into().unwrap()) != libc::RTM_NEWNEIGH
        || u32::from_ne_bytes(reply[8..12].try_into().unwrap()) != 1
        || reply[16] != libc::AF_INET6 as u8
        || u32::from_ne_bytes(reply[20..24].try_into().unwrap()) != index
        || state & 0xde == 0
    {
        return Err(invalid("no resolved IPv6 neighbor"));
    }
    let mut at = 28;
    let mut destination = None;
    let mut address = None;
    while at + 4 <= len {
        let size = u16::from_ne_bytes(reply[at..at + 2].try_into().unwrap()) as usize;
        let kind = u16::from_ne_bytes(reply[at + 2..at + 4].try_into().unwrap());
        if size < 4 || at + size > len {
            return Err(invalid("invalid neighbor attribute"));
        }
        let value = &reply[at + 4..at + size];
        match kind {
            libc::NDA_DST => address = <[u8; 16]>::try_from(value).ok(),
            libc::NDA_LLADDR => destination = <[u8; 6]>::try_from(value).ok(),
            _ => (),
        }
        at += size.next_multiple_of(4);
    }
    if address != Some(hop.octets()) {
        return Err(invalid("unexpected IPv6 neighbor"));
    }
    destination.ok_or_else(|| invalid("missing IPv6 neighbor MAC"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn route_cache_bounds_and_expires_address_pairs() {
        let now = Instant::now();
        let mut cache = RouteCache::default();
        let first = RouteKey {
            local: Ipv4Addr::new(192, 0, 2, 1).into(),
            peer: Ipv4Addr::new(192, 0, 2, 2).into(),
        };
        assert_eq!(cache.request(first, now), (None, true));
        for index in 0..MAX_CACHED_ROUTES {
            let key = RouteKey {
                local: Ipv4Addr::new(192, 0, 2, 3).into(),
                peer: Ipv4Addr::from(0xc6336400 + index as u32).into(),
            };
            assert_eq!(
                cache.request(key, now + Duration::from_millis(index as u64 + 1)),
                (None, true)
            );
        }
        assert_eq!(cache.entries.len(), MAX_CACHED_ROUTES);
        assert!(!cache.entries.contains_key(&first));
        assert!(
            cache
                .next_refresh(now + IDLE_ROUTE_AGE + Duration::from_secs(1))
                .is_none()
        );
    }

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
        let monitor = RouteService::start(
            socket.into(),
            "qtcp-test".into(),
            index,
            Some(RouteKey {
                local: local.into(),
                peer: peer.into(),
            }),
            1200,
        )
        .unwrap();
        let wait_for = |expected: Option<[u8; 6]>| {
            let deadline = Instant::now() + Duration::from_secs(4);
            let mut matching_since = None;
            loop {
                if monitor
                    .current(RouteKey {
                        local: local.into(),
                        peer: peer.into(),
                    })
                    .map(|route| route.next_hop)
                    == expected
                {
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
                    monitor.current(RouteKey {
                        local: local.into(),
                        peer: peer.into()
                    })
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
    fn route_parser_accepts_ipv6_gateway_and_on_link_routes() {
        let peer: IpAddr = "2001:db8:2::1".parse().unwrap();
        let gateway: Ipv6Addr = "fe80::1".parse().unwrap();
        let mut message = vec![0u8; 28];
        message[4..6].copy_from_slice(&libc::RTM_NEWROUTE.to_ne_bytes());
        message[8..12].copy_from_slice(&1u32.to_ne_bytes());
        message[16] = libc::AF_INET6 as u8;
        message[23] = libc::RTN_UNICAST;
        attr(&mut message, libc::RTA_OIF, &7u32.to_ne_bytes());
        let len = message.len() as u32;
        message[..4].copy_from_slice(&len.to_ne_bytes());
        assert_eq!(parse_route(&message, 7, peer).unwrap().next_hop, peer);
        attr(&mut message, libc::RTA_GATEWAY, &gateway.octets());
        let len = message.len() as u32;
        message[..4].copy_from_slice(&len.to_ne_bytes());
        assert_eq!(
            parse_route(&message, 7, peer).unwrap().next_hop,
            IpAddr::V6(gateway)
        );
        assert!(parse_route(&message, 8, peer).is_err());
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
        let mut metrics = Vec::new();
        attr(&mut metrics, RTAX_MTU, &1200u32.to_ne_bytes());
        attr(&mut msg, libc::RTA_METRICS, &metrics);
        let n = msg.len() as u32;
        msg[..4].copy_from_slice(&n.to_ne_bytes());
        let peer = Ipv4Addr::new(198, 51, 100, 2);
        assert_eq!(
            parse_route(&msg, 7, peer.into()).unwrap(),
            SelectedRoute {
                next_hop: Ipv4Addr::new(192, 0, 2, 1).into(),
                mtu: Some(1200)
            }
        );
        assert!(parse_route(&msg, 8, peer.into()).is_err());
        msg[23] = 6; // blackhole
        assert!(parse_route(&msg, 7, peer.into()).is_err());
    }
}
