#![allow(unsafe_code)]
//! Resolve an explicitly authorized native Ethernet TX path using Linux's
//! actual IPv4 route and neighbor table. No shell commands, route edits or
//! probes. Resolution failure leaves the normal routed backend available.
use std::{io, net::Ipv4Addr, os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd}};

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
    if message.len() < 16 { return Err(invalid("short route response")); }
    let len = u32::from_ne_bytes(message[..4].try_into().unwrap()) as usize;
    if len > message.len() || len < 16 { return Err(invalid("invalid route response length")); }
    let kind = u16::from_ne_bytes(message[4..6].try_into().unwrap());
    if u32::from_ne_bytes(message[8..12].try_into().unwrap()) != 1 {
        return Err(invalid("unexpected route response sequence"));
    }
    if kind == libc::NLMSG_ERROR as u16 && len >= 20 {
        let err = i32::from_ne_bytes(message[16..20].try_into().unwrap());
        return Err(if err < 0 { io::Error::from_raw_os_error(-err) } else { invalid("unexpected route ack") });
    }
    if kind != libc::RTM_NEWROUTE || len < 28 ||
        message[16] != libc::AF_INET as u8 || message[23] != libc::RTN_UNICAST {
        return Err(invalid("not a simple IPv4 unicast route"));
    }
    let mut at = 28;
    let mut iface = None;
    let mut gateway = None;
    while at + 4 <= len {
        let n = u16::from_ne_bytes(message[at..at+2].try_into().unwrap()) as usize;
        let kind = u16::from_ne_bytes(message[at+2..at+4].try_into().unwrap()) & 0x3fff;
        if n < 4 || at + n > len { return Err(invalid("invalid route attribute")); }
        let v = &message[at+4..at+n];
        match kind {
            libc::RTA_OIF if v.len() == 4 => iface = Some(u32::from_ne_bytes(v.try_into().unwrap())),
            libc::RTA_GATEWAY if v.len() == 4 => gateway = Some(Ipv4Addr::from(<[u8;4]>::try_from(v).unwrap())),
            // Multihop, encapsulated and cross-family routes need L3 handling.
            libc::RTA_MULTIPATH | 18 | 21 | 22 | 30 =>
                return Err(invalid("complex route requires routed backend")),
            _ => (),
        }
        at += n.next_multiple_of(4);
    }
    if iface != Some(expected_ifindex) {
        return Err(invalid("route egress differs from configured Ethernet link"));
    }
    Ok(gateway.unwrap_or(peer))
}

fn next_hop(fd: RawFd, local: Ipv4Addr, peer: Ipv4Addr, index: u32) -> io::Result<Ipv4Addr> {
    let mut mark = 0u32;
    let mut mark_len = core::mem::size_of_val(&mark) as libc::socklen_t;
    if unsafe { libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_MARK,
        (&mut mark as *mut u32).cast(), &mut mark_len) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // NETLINK_ROUTE returns the route selected by the kernel, including policy
    // routing. Read-only request; no interface or firewall changes.
    let nl = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, libc::NETLINK_ROUTE) };
    if nl < 0 { return Err(io::Error::last_os_error()); }
    let nl = unsafe { OwnedFd::from_raw_fd(nl) };
    let timeout = libc::timeval { tv_sec: 0, tv_usec: 100_000 };
    if unsafe { libc::setsockopt(nl.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVTIMEO,
        (&timeout as *const libc::timeval).cast(), core::mem::size_of_val(&timeout) as _) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut kernel: libc::sockaddr_nl = unsafe { core::mem::zeroed() };
    kernel.nl_family = libc::AF_NETLINK as _;
    let request = route_request(local, peer, mark);
    let n = unsafe { libc::sendto(nl.as_raw_fd(), request.as_ptr().cast(), request.len(), 0,
        (&kernel as *const libc::sockaddr_nl).cast(), core::mem::size_of_val(&kernel) as _) };
    if n != request.len() as isize { return Err(io::Error::last_os_error()); }
    let mut reply = [0u8; 8192];
    let n = unsafe { libc::recv(nl.as_raw_fd(), reply.as_mut_ptr().cast(), reply.len(), 0) };
    if n < 0 { return Err(io::Error::last_os_error()); }
    parse_route(&reply[..n as usize], index, peer)
}

pub(super) fn resolve(fd: RawFd, interface: &str, local: Ipv4Addr, peer: Ipv4Addr)
    -> io::Result<([u8; 6], [u8; 6])> {
    let name = std::ffi::CString::new(interface)?;
    if name.as_bytes().is_empty() || name.as_bytes().len() >= libc::IFNAMSIZ || interface.contains('/') {
        return Err(invalid("invalid Ethernet interface"));
    }
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    if index == 0 { return Err(io::Error::last_os_error()); }
    let hop = next_hop(fd, local, peer, index)?;
    let mut req: libc::arpreq = unsafe { core::mem::zeroed() };
    let mut ip: libc::sockaddr_in = unsafe { core::mem::zeroed() };
    ip.sin_family = libc::AF_INET as _;
    ip.sin_addr.s_addr = u32::from_ne_bytes(hop.octets());
    unsafe { core::ptr::write_unaligned((&mut req.arp_pa as *mut libc::sockaddr).cast::<libc::sockaddr_in>(), ip); }
    for (dst, &byte) in req.arp_dev.iter_mut().zip(name.as_bytes()) { *dst = byte as _; }
    if unsafe { libc::ioctl(fd, libc::SIOCGARP as _, &mut req) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if req.arp_flags & libc::ATF_COM == 0 || req.arp_ha.sa_family != libc::ARPHRD_ETHER {
        return Err(invalid("next-hop neighbor is not resolved Ethernet"));
    }
    let destination = std::array::from_fn(|i| req.arp_ha.sa_data[i] as u8);
    let text = std::fs::read_to_string(format!("/sys/class/net/{interface}/address"))?;
    let mut source=[0u8;6];
    let parts: Vec<_> = text.trim().split(':').collect();
    if parts.len()!=6 { return Err(invalid("not an Ethernet source MAC")); }
    for (dst, part) in source.iter_mut().zip(parts) {
        *dst=u8::from_str_radix(part,16).map_err(io::Error::other)?;
    }
    Ok((source,destination))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn route_parser_accepts_only_matching_simple_ipv4_egress() {
        let mut msg=vec![0u8;28];
        msg[4..6].copy_from_slice(&libc::RTM_NEWROUTE.to_ne_bytes());
        msg[8..12].copy_from_slice(&1u32.to_ne_bytes());
        msg[16]=libc::AF_INET as u8;
        msg[23]=libc::RTN_UNICAST;
        attr(&mut msg,libc::RTA_OIF,&7u32.to_ne_bytes());
        attr(&mut msg,libc::RTA_GATEWAY,&[192,0,2,1]);
        let n=msg.len() as u32; msg[..4].copy_from_slice(&n.to_ne_bytes());
        let peer=Ipv4Addr::new(198,51,100,2);
        assert_eq!(parse_route(&msg,7,peer).unwrap(),Ipv4Addr::new(192,0,2,1));
        assert!(parse_route(&msg,8,peer).is_err());
        msg[23]=6; // blackhole
        assert!(parse_route(&msg,7,peer).is_err());
    }
}
