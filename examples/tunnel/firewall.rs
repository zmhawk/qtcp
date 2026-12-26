//! Keep Linux's kernel TCP stack from answering packets owned by this user
//! space stack. New config-file mode manages only its exact inbound tuple.
use super::{config::{Mode, Settings}, qtcp_stream};
use std::{
    io, process::Command,
    net::IpAddr,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    os::{linux::net::SocketAddrExt, unix::net::{SocketAddr, UnixListener}},
};

pub struct Firewall {
    rule: Vec<String>,
    program: &'static str,
    _lock: UnixListener,
    _port: Option<OwnedFd>,
}
fn command(program: &str, action: &str, rule: &[String]) -> io::Result<()> {
    let mut cmd = Command::new(program);
    cmd.args(["-w", action, "INPUT"]);
    if action == "-I" { cmd.arg("1"); }
    let output = cmd.args(rule).output()?;
    if output.status.success() { Ok(()) }
    else { Err(io::Error::other(String::from_utf8_lossy(&output.stderr).trim().to_owned())) }
}
// Reserve the real port for the lifetime of the raw listener. Binding
// without listen prevents another kernel TCP service or overlapping wildcard
// qtcp instance from claiming the same address/port. IPv6 is v6-only.
fn reserve(ip: IpAddr, port: u16) -> io::Result<OwnedFd> {
    let family = if ip.is_ipv6() { libc::AF_INET6 } else { libc::AF_INET };
    let fd = unsafe { libc::socket(family, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 { return Err(io::Error::last_os_error()); }
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let result = match ip {
        IpAddr::V4(ip) => {
            let addr = libc::sockaddr_in { sin_family: libc::AF_INET as _, sin_port: port.to_be(),
                sin_addr: libc::in_addr { s_addr: u32::from_ne_bytes(ip.octets()) }, sin_zero: [0;8] };
            unsafe { libc::bind(fd.as_raw_fd(), (&addr as *const libc::sockaddr_in).cast(), core::mem::size_of_val(&addr) as _) }
        }
        IpAddr::V6(ip) => {
            let one = 1i32;
            if unsafe { libc::setsockopt(fd.as_raw_fd(), libc::IPPROTO_IPV6, libc::IPV6_V6ONLY,
                (&one as *const i32).cast(), core::mem::size_of_val(&one) as _) } != 0 {
                return Err(io::Error::last_os_error());
            }
            let addr = libc::sockaddr_in6 { sin6_family: libc::AF_INET6 as _, sin6_port: port.to_be(),
                sin6_flowinfo: 0, sin6_addr: libc::in6_addr { s6_addr: ip.octets() }, sin6_scope_id: 0 };
            unsafe { libc::bind(fd.as_raw_fd(), (&addr as *const libc::sockaddr_in6).cast(), core::mem::size_of_val(&addr) as _) }
        }
    };
    if result != 0 { return Err(io::Error::last_os_error()); }
    Ok(fd)
}
impl Firewall {
    pub fn install(config: &Settings) -> io::Result<Vec<Self>> {
        if !config.manage_firewall { return Ok(vec![]); }
        // A partial installation is rolled back by the existing RAII guards.
        config.local_ips().map(|ip| Self::install_endpoint(config.mode,&config.interface,ip,
            config.peer_ip,config.wire_port)).collect()
    }
    /// Reserve a single raw TCP tuple, not the entire ephemeral port range.
    /// The caller holds the normal TCP STUN socket on this source port.
    pub(super) fn install_punch(interface:&str,local:std::net::SocketAddr,
        remote:std::net::SocketAddr)->io::Result<Self> {
        if local.port()==0 || remote.port()==0 || local.is_ipv4()!=remote.is_ipv4()
            || local.ip().is_unspecified() || remote.ip().is_unspecified() || remote.ip().is_multicast() {
            return Err(io::Error::other("invalid qtcp simultaneous-open tuple"));
        }
        let lock_name=format!("qtcp-punch-{local}-{remote}");
        let lock=UnixListener::bind_addr(&SocketAddr::from_abstract_name(lock_name.as_bytes())?)?;
        let (program,prefix)=if local.is_ipv6(){("ip6tables",128)}else{("iptables",32)};
        let mut rule=Vec::new();
        if !interface.is_empty(){rule.extend(["-i".into(),interface.to_owned()]);}
        rule.extend(["-d".into(),format!("{}/{prefix}",local.ip()),"-s".into(),
            format!("{}/{prefix}",remote.ip()),"-p".into(),"tcp".into(),
            "--sport".into(),remote.port().to_string(),"--dport".into(),local.port().to_string(),
            "-m".into(),"comment".into(),"--comment".into(),format!("qtcp-punch-{}",std::process::id()),
            "-j".into(),"DROP".into()]);
        command(program,"-I",&rule)?;
        Ok(Self{rule,program,_lock:lock,_port:None})
    }
    /// Scoped raw TCP ownership shared by the tunnel and embedded examples.
    pub(super) fn install_endpoint(mode:Mode,interface:&str,local_ip:IpAddr,
        peer_ip:Option<IpAddr>,wire_port:u16) -> io::Result<Self> {
        // Abstract Unix socket ownership is scoped by Linux network namespace
        // and automatically released even on SIGKILL. Refuse duplicate owners
        // of this tuple rather than letting two packet sockets race.
        let lock_name = match mode {
            Mode::Accept => format!("qtcp-tunnel-accept-{}-{}", local_ip, wire_port),
            Mode::Dial => format!("qtcp-tunnel-dial-{}-{}-{}", local_ip,
                peer_ip.ok_or_else(|| io::Error::other("dial requires peer"))?, wire_port),
        };
        let lock = UnixListener::bind_addr(&SocketAddr::from_abstract_name(lock_name.as_bytes())?)
            .map_err(|e| io::Error::other(format!("qtcp tuple is already in use or cannot be reserved: {e}")))?;
        // Never suppress a regular TCP listener occupying the accept port.
        let port = if mode == Mode::Accept {
            Some(reserve(local_ip, wire_port)
                .map_err(|e| io::Error::other(format!("qtcp wire port is not free: {e}")))?)
        } else { None };
        let program = if local_ip.is_ipv6() { "ip6tables" } else { "iptables" };
        let prefix = if local_ip.is_ipv6() { 128 } else { 32 };
        let mut rule = vec![];
        if !interface.is_empty() {
            rule.extend(["-i".into(), interface.to_owned()]);
        }
        if local_ip.is_unspecified() {
            // Do not suppress forwarded, non-local TCP packets.
            rule.extend(["-m".into(), "addrtype".into(), "--dst-type".into(), "LOCAL".into()]);
        } else {
            rule.extend(["-d".into(), format!("{}/{prefix}", local_ip)]);
        }
        rule.extend(["-p".into(), "tcp".into()]);
        if let Some(peer) = peer_ip {
            rule.extend(["-s".into(), format!("{peer}/{prefix}")]);
        }
        if mode == Mode::Dial {
            rule.extend(["--sport".into(), wire_port.to_string(),
                "--dport".into(), format!("{}:{}", qtcp_stream::FIRST, qtcp_stream::LAST)]);
        } else {
            rule.extend(["--dport".into(), wire_port.to_string()]);
        }
        rule.extend(["-m".into(), "comment".into(), "--comment".into(),
            format!("qtcp-tunnel-{}", std::process::id()), "-j".into(), "DROP".into()]);
        command(program, "-I", &rule).map_err(|e| io::Error::other(format!(
            "install scoped qtcp INPUT rule (requires iptables/CAP_NET_ADMIN; alternatively manage_firewall=false): {e}")))?;
        Ok(Self { rule, program, _lock: lock, _port: port })
    }
}
impl Drop for Firewall {
    fn drop(&mut self) {
        if let Err(e) = command(self.program, "-D", &self.rule) {
            eprintln!("could not clean up scoped qtcp INPUT rule: {e}");
        }
    }
}
