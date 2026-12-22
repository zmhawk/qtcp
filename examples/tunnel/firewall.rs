//! Keep Linux's kernel TCP stack from answering packets owned by this user
//! space stack. New config-file mode manages only its exact inbound tuple.
use super::{config::{Mode, Settings}, qtcp_stream};
use std::{
    io, process::Command,
    os::{linux::net::SocketAddrExt, unix::net::{SocketAddr, UnixListener}},
};

pub struct Firewall {
    rule: Vec<String>,
    _lock: UnixListener,
}
fn command(action: &str, rule: &[String]) -> io::Result<()> {
    let mut cmd = Command::new("iptables");
    cmd.args(["-w", action, "INPUT"]);
    if action == "-I" { cmd.arg("1"); }
    let output = cmd.args(rule).output()?;
    if output.status.success() { Ok(()) }
    else { Err(io::Error::other(String::from_utf8_lossy(&output.stderr).trim().to_owned())) }
}
impl Firewall {
    pub fn install(config: &Settings) -> io::Result<Option<Self>> {
        if !config.manage_firewall { return Ok(None); }
        // Abstract Unix socket ownership is scoped by Linux network namespace
        // and automatically released even on SIGKILL. Refuse duplicate owners
        // of this tuple rather than letting two packet sockets race.
        let lock_name = match config.mode {
            Mode::Accept => format!("qtcp-tunnel-accept-{}-{}", config.local_ip, config.wire_port),
            Mode::Dial => format!("qtcp-tunnel-dial-{}-{}-{}", config.local_ip,
                config.peer_ip.ok_or_else(|| io::Error::other("dial requires peer"))?, config.wire_port),
        };
        let lock = UnixListener::bind_addr(&SocketAddr::from_abstract_name(lock_name.as_bytes())?)
            .map_err(|e| io::Error::other(format!("qtcp tuple is already in use or cannot be reserved: {e}")))?;
        // Never suppress a regular TCP listener occupying the accept port.
        if config.mode == Mode::Accept {
            let check = std::net::TcpListener::bind((config.local_ip, config.wire_port))
                .map_err(|e| io::Error::other(format!("qtcp wire port is not free: {e}")))?;
            drop(check);
        }
        let mut rule = vec![
            "-i".into(), config.interface.clone(),
            "-d".into(), format!("{}/32", config.local_ip),
            "-p".into(), "tcp".into(),
        ];
        if let Some(peer) = config.peer_ip {
            rule.extend(["-s".into(), format!("{peer}/32")]);
        }
        if config.mode == Mode::Dial {
            rule.extend(["--sport".into(), config.wire_port.to_string(),
                "--dport".into(), format!("{}:{}", qtcp_stream::FIRST, qtcp_stream::LAST)]);
        } else {
            rule.extend(["--dport".into(), config.wire_port.to_string()]);
        }
        rule.extend(["-m".into(), "comment".into(), "--comment".into(),
            format!("qtcp-tunnel-{}", std::process::id()), "-j".into(), "DROP".into()]);
        command("-I", &rule).map_err(|e| io::Error::other(format!(
            "install scoped qtcp INPUT rule (requires iptables/CAP_NET_ADMIN; alternatively manage_firewall=false): {e}")))?;
        Ok(Some(Self { rule, _lock: lock }))
    }
}
impl Drop for Firewall {
    fn drop(&mut self) {
        if let Err(e) = command("-D", &self.rule) {
            eprintln!("could not clean up scoped qtcp INPUT rule: {e}");
        }
    }
}
