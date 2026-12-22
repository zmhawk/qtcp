//! The application stays in the original network namespace. Only the qtcp
//! transport thread enters a dedicated, routed veth namespace.
use std::{
    fs::File,
    io,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::fs::MetadataExt,
    },
    path::Path,
    process::Command,
};

pub fn validate_name(name: &str) -> io::Result<()> {
    if name.is_empty()
        || matches!(name, "." | "..")
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid transport network namespace name",
        ));
    }
    Ok(())
}

fn ip_output(args: &[&str]) -> io::Result<String> {
    let result = Command::new("ip").args(args).output()?;
    if !result.status.success() {
        return Err(io::Error::other(format!(
            "ip {args:?}: {}",
            String::from_utf8_lossy(&result.stderr).trim()
        )));
    }
    String::from_utf8(result.stdout).map_err(io::Error::other)
}

/// Call only on the dedicated transport thread, before opening sockets or
/// starting its route monitor. Never switch the Tokio application thread.
pub fn enter(name: &str, interface: &str) -> io::Result<()> {
    validate_name(name)?;
    let namespace = File::open(Path::new("/run/netns").join(name))?;
    let target = namespace.metadata()?;
    let application = File::open("/proc/thread-self/ns/net")?;
    let current = application.metadata()?;
    if target.dev() == current.dev() && target.ino() == current.ino() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "transport namespace must differ from application namespace",
        ));
    }
    if unsafe { libc::setns(namespace.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // The only non-loopback path must be the externally connected veth. This
    // keeps both native GSO and ordinary IP fallback inside the routed link.
    let links = ip_output(&["-o", "link", "show"])?;
    let names: Vec<_> = links
        .lines()
        .filter_map(|line| line.split_whitespace().nth(1))
        .map(|name| name.trim_end_matches(':').split('@').next().unwrap())
        .collect();
    if !names.contains(&interface) || names.iter().any(|&name| name != "lo" && name != interface) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "transport namespace must contain only loopback and its configured veth",
        ));
    }
    let detail = ip_output(&["-d", "-o", "link", "show", "dev", interface])?;
    let mut words = detail.split_whitespace();
    let peer_namespace = words
        .clone()
        .skip_while(|word| *word != "link-netnsid")
        .nth(1)
        .and_then(|value| value.parse::<i32>().ok());
    if !words.any(|word| word == "veth") || peer_namespace != Some(namespace_id(&application)?) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "transport veth must lead directly to the application network namespace",
        ));
    }
    Ok(())
}

// NETNSA_FD and NETNSA_NSID from linux/net_namespace.h. Querying the
// relative namespace ID through an open FD avoids relying on names or
// matching interface indexes across unrelated namespaces.
fn namespace_id(namespace: &File) -> io::Result<i32> {
    const NETNSA_FD: u16 = 3;
    const NETNSA_NSID: u16 = 1;
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let timeout = libc::timeval {
        tv_sec: 1,
        tv_usec: 0,
    };
    if unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&timeout as *const libc::timeval).cast(),
            core::mem::size_of_val(&timeout) as _,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    let mut request = [0u8; 28]; // netlink header, aligned rtgenmsg, NETNSA_FD
    request[..4].copy_from_slice(&28u32.to_ne_bytes());
    request[4..6].copy_from_slice(&libc::RTM_GETNSID.to_ne_bytes());
    request[6..8].copy_from_slice(&(libc::NLM_F_REQUEST as u16).to_ne_bytes());
    request[8..12].copy_from_slice(&1u32.to_ne_bytes());
    request[20..22].copy_from_slice(&8u16.to_ne_bytes());
    request[22..24].copy_from_slice(&NETNSA_FD.to_ne_bytes());
    request[24..28].copy_from_slice(&namespace.as_raw_fd().to_ne_bytes());
    let mut kernel: libc::sockaddr_nl = unsafe { core::mem::zeroed() };
    kernel.nl_family = libc::AF_NETLINK as _;
    if unsafe {
        libc::sendto(
            fd.as_raw_fd(),
            request.as_ptr().cast(),
            request.len(),
            0,
            (&kernel as *const libc::sockaddr_nl).cast(),
            core::mem::size_of_val(&kernel) as _,
        )
    } != request.len() as isize
    {
        return Err(io::Error::last_os_error());
    }
    let mut reply = [0u8; 1024];
    let n = unsafe { libc::recv(fd.as_raw_fd(), reply.as_mut_ptr().cast(), reply.len(), 0) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    if n < 20 {
        return Err(io::Error::other("short namespace ID response"));
    }
    let len = u32::from_ne_bytes(reply[..4].try_into().unwrap()) as usize;
    if len < 20 || len > n as usize || u32::from_ne_bytes(reply[8..12].try_into().unwrap()) != 1 {
        return Err(io::Error::other("invalid namespace ID response"));
    }
    let kind = u16::from_ne_bytes(reply[4..6].try_into().unwrap());
    if kind == libc::NLMSG_ERROR as u16 {
        return Err(io::Error::from_raw_os_error(-i32::from_ne_bytes(
            reply[16..20].try_into().unwrap(),
        )));
    }
    if kind != libc::RTM_NEWNSID {
        return Err(io::Error::other("unexpected namespace ID response"));
    }
    let mut at = 20;
    while at + 4 <= len {
        let size = u16::from_ne_bytes(reply[at..at + 2].try_into().unwrap()) as usize;
        let kind = u16::from_ne_bytes(reply[at + 2..at + 4].try_into().unwrap()) & 0x3fff;
        if size < 4 || at + size > len {
            break;
        }
        if kind == NETNSA_NSID && size == 8 {
            let id = i32::from_ne_bytes(reply[at + 4..at + 8].try_into().unwrap());
            if id >= 0 {
                return Ok(id);
            }
        }
        at += size.next_multiple_of(4);
    }
    Err(io::Error::other(
        "application network namespace has no peer ID",
    ))
}
