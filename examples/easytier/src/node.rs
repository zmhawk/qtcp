use std::{
    collections::BTreeSet,
    io,
    net::{IpAddr, SocketAddr},
    path::Path,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use crate::{
    config::{Mode, route},
    firewall::Firewall,
    qtcp_stream::{self, Dialer, QStream},
    tuning::{Tuning, TuningSpec},
};
use anyhow::{Context as _, Result, anyhow, bail, ensure};
use easytier::instance::factory::create_native_instance;
use easytier_core::{
    config::toml::{ConfigLoader, TomlConfig},
    peers::peer_manager::PeerManagerCore,
    socket::tcp::VirtualTcpSocket,
    tunnel::{Tunnel, tcp::TcpTunnelUpgrader},
};
use easytier_proto::common::TunnelInfo;
use serde::Deserialize;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::mpsc,
    task::JoinSet,
    time::{sleep, timeout},
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const ADMISSION_TIMEOUT: Duration = Duration::from_secs(20);
const RETRY: Duration = Duration::from_secs(2);

type BoxError = Box<dyn std::error::Error + Send + Sync>;
fn bridge<T>(r: std::result::Result<T, BoxError>) -> Result<T> {
    r.map_err(|error| anyhow!("{error}"))
}

fn default_connections() -> usize {
    8
}
fn yes() -> bool {
    true
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LinkSpec {
    peer: Option<IpAddr>,
    port: u16,
    interface: Option<String>,
    local_ip: Option<IpAddr>,
    #[serde(default = "default_connections")]
    max_connections: usize,
    #[serde(default = "yes")]
    manage_firewall: bool,
    #[serde(default)]
    tuning: TuningSpec,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LinkConfig {
    punch: Option<crate::punch::PunchSpec>,
    stun_listen: Option<SocketAddr>,
    #[serde(default)]
    defaults: TuningSpec,
    #[serde(default)]
    listen: Vec<LinkSpec>,
    #[serde(default)]
    peers: Vec<LinkSpec>,
}

struct Endpoint {
    mode: Mode,
    interface: String,
    local: IpAddr,
    peer: Option<IpAddr>,
    port: u16,
    max_connections: usize,
    manage_firewall: bool,
    tuning: Tuning,
}
impl LinkConfig {
    fn load(
        path: &Path,
        config: &TomlConfig,
    ) -> Result<(
        Vec<Endpoint>,
        Option<crate::punch::PunchSettings>,
        Option<SocketAddr>,
    )> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
        Self::parse_with_et(&text, Some(config))
    }
    #[cfg(test)]
    fn parse(
        text: &str,
    ) -> Result<(
        Vec<Endpoint>,
        Option<crate::punch::PunchSettings>,
        Option<SocketAddr>,
    )> {
        Self::parse_with_et(text, None)
    }
    fn parse_with_et(
        text: &str,
        config: Option<&TomlConfig>,
    ) -> Result<(
        Vec<Endpoint>,
        Option<crate::punch::PunchSettings>,
        Option<SocketAddr>,
    )> {
        // The parse error may include the FEC key in the source snippet.
        let spec: Self =
            toml::from_str(text).map_err(|_| anyhow!("invalid qtcp link configuration"))?;
        let defaults = bridge(spec.defaults.resolve(Tuning::default()))?;
        let explicit_punch = spec.punch.map(|p| p.resolve(defaults)).transpose()?;
        let explicitly_enabled = explicit_punch.is_some();
        let punch = explicit_punch
            .or_else(|| config.and_then(|et| crate::punch::PunchSettings::inherited(et, defaults)));
        let stun = spec.stun_listen;
        ensure!(
            stun.is_none_or(|a| a.port() != 0 && !a.ip().is_multicast()),
            "invalid TCP STUN listener"
        );
        let mut endpoints = Vec::new();
        let mut keys = BTreeSet::new();
        for (mode, links) in [(Mode::Accept, spec.listen), (Mode::Dial, spec.peers)] {
            for link in links {
                ensure!(
                    link.port != 0
                        && !(qtcp_stream::FIRST..=qtcp_stream::LAST).contains(&link.port),
                    "qtcp link port must be nonzero and outside its reserved dial port range"
                );
                ensure!(
                    link.max_connections > 0
                        && link.max_connections <= tokio::sync::Semaphore::MAX_PERMITS,
                    "invalid link connection limit"
                );
                ensure!(
                    mode == Mode::Accept || link.peer.is_some(),
                    "dial link requires peer IP"
                );
                ensure!(
                    link.peer
                        .is_none_or(|ip| !ip.is_unspecified() && !ip.is_multicast()),
                    "peer must be a unicast IP address"
                );
                let (interface, local) =
                    bridge(route(link.peer, link.interface.as_deref(), link.local_ip))?;
                ensure!(
                    mode == Mode::Accept || !local.is_unspecified(),
                    "dial route must have a source IP"
                );
                ensure!(
                    link.peer
                        .is_none_or(|ip| ip.is_ipv4() == local.is_ipv4() && ip != local),
                    "local and peer must be distinct addresses in the same family"
                );
                // A listener owns its local address and port; separate listener
                // entries with different peer restrictions cannot safely share it.
                let key = (
                    mode == Mode::Dial,
                    local,
                    if mode == Mode::Dial { link.peer } else { None },
                    link.port,
                );
                ensure!(keys.insert(key), "duplicate qtcp link endpoint");
                let tuning = bridge(link.tuning.resolve(defaults))?;
                bridge(tuning.validate_endpoint())?;
                ensure!(
                    tuning.experimental_traditional_sack,
                    "this example uses traditional SACK"
                );
                ensure!(
                    !tuning.fec_enabled || tuning.configured_fec(),
                    "configure an explicit FEC key shared by the two endpoints"
                );
                endpoints.push(Endpoint {
                    mode,
                    interface,
                    local,
                    peer: link.peer,
                    port: link.port,
                    max_connections: link.max_connections,
                    manage_firewall: link.manage_firewall,
                    tuning,
                });
            }
        }
        ensure!(
            !endpoints.is_empty()
                || explicitly_enabled
                || config.is_some_and(|et| !et.get_peers().is_empty()
                    || et
                        .get_listeners()
                        .is_some_and(|listeners| !listeners.is_empty())),
            "configure at least one [[listen]], [[peers]], or [punch] link"
        );
        Ok((endpoints, punch, stun))
    }
}

/// Preserve the actual per-connection endpoints. EasyTier's own raw TCP
/// framing consumes this stream directly; there is no local kernel TCP relay.
struct QtcpSocket {
    stream: QStream,
    local: SocketAddr,
    remote: SocketAddr,
    _punch: Option<crate::punch::PunchGuard>,
}
impl AsyncRead for QtcpSocket {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}
impl AsyncWrite for QtcpSocket {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }
    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write_vectored(cx, bufs)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}
impl VirtualTcpSocket for QtcpSocket {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }
    fn peer_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.remote)
    }
    fn transport_label(&self) -> Option<&str> {
        Some("qtcp")
    }
}

fn tunnel(stream: QStream) -> Result<Box<dyn Tunnel>> {
    tunnel_with_punch(stream, None)
}
pub(super) fn tunnel_with_punch(
    stream: QStream,
    punch: Option<crate::punch::PunchGuard>,
) -> Result<Box<dyn Tunnel>> {
    let (local, remote) = stream.addresses()?;
    let local_url = url::Url::parse(&format!("qtcp://{local}"))?;
    let remote_url = url::Url::parse(&format!("qtcp://{remote}"))?;
    let info = TunnelInfo {
        tunnel_type: "qtcp".into(),
        local_addr: Some(local_url.into()),
        remote_addr: Some(remote_url.clone().into()),
        resolved_remote_addr: Some(remote_url.into()),
    };
    Ok(TcpTunnelUpgrader::new(info).upgrade(QtcpSocket {
        stream,
        local,
        remote,
        _punch: punch,
    })?)
}

async fn accept_loop(
    manager: Arc<PeerManagerCore>,
    mut accepted: mpsc::UnboundedReceiver<QStream>,
) -> Result<()> {
    // QStream's listener bounds live connections. Admission is concurrent
    // across accepted sockets so a stalled authentication cannot serialize all peers.
    let mut pending = JoinSet::new();
    loop {
        tokio::select! {
            incoming=accepted.recv() => {
                let stream=incoming.ok_or_else(|| anyhow!("qtcp listener stopped"))?.claim();
                let manager=manager.clone();
                pending.spawn(async move {
                    let remote=stream.addresses().map(|(_,remote)|remote);
                    let result = async {
                        let tunnel=tunnel(stream)?;
                        timeout(ADMISSION_TIMEOUT,manager.add_tunnel_as_server(tunnel))
                            .await.context("EasyTier incoming admission timed out")??;
                        Ok::<(),anyhow::Error>(())
                    }.await;
                    match result {
                        Ok(())=>eprintln!("qtcp accepted authenticated EasyTier peer {remote:?}"),
                        Err(error)=>eprintln!("qtcp incoming admission failed: {error:#}"),
                    }
                });
            }
            completed=pending.join_next(), if !pending.is_empty() => {
                if let Some(Err(error))=completed { eprintln!("qtcp incoming task failed: {error}"); }
            }
        }
    }
}

async fn dial_loop(
    manager: Arc<PeerManagerCore>,
    dialer: Dialer,
    tuning: Tuning,
    address: SocketAddr,
) -> Result<()> {
    loop {
        let result = async {
            let stream = timeout(CONNECT_TIMEOUT, dialer.connect(tuning))
                .await
                .context("qtcp connection timed out")??;
            let tunnel = tunnel(stream)?;
            let (peer, connection) = timeout(ADMISSION_TIMEOUT, manager.add_client_tunnel(tunnel))
                .await
                .context("EasyTier outgoing admission timed out")??;
            Ok::<_, anyhow::Error>((peer, connection))
        }
        .await;
        match result {
            Ok((peer, connection)) => {
                eprintln!("qtcp connected authenticated EasyTier peer {peer} via {address}");
                // Follow this particular connection, not merely the peer:
                // native transports or another qtcp connection may coexist.
                let connection_id = connection.to_string();
                loop {
                    sleep(RETRY).await;
                    let Some(current) = manager.get_peer_map().get_peer_by_id(peer) else {
                        break;
                    };
                    if !current
                        .list_peer_conns()
                        .await
                        .iter()
                        .any(|info| info.conn_id == connection_id)
                    {
                        break;
                    }
                }
                let _ = manager.close_peer_conn(peer, &connection).await;
                eprintln!("qtcp connection to {address} closed; reconnecting");
            }
            Err(error) => eprintln!("qtcp link to {address} failed: {error:#}"),
        }
        sleep(RETRY).await;
    }
}

enum RunningLink {
    Listen {
        _dialer: Dialer,
        accepted: mpsc::UnboundedReceiver<QStream>,
    },
    Dial {
        dialer: Dialer,
        tuning: Tuning,
        address: SocketAddr,
    },
}

fn open_links(endpoints: Vec<Endpoint>) -> Result<(Vec<Firewall>, Vec<RunningLink>)> {
    let mut guards = Vec::new();
    let mut links = Vec::new();
    for endpoint in endpoints {
        if endpoint.manage_firewall {
            guards.push(
                Firewall::install_endpoint(
                    endpoint.mode,
                    &endpoint.interface,
                    endpoint.local,
                    endpoint.peer,
                    endpoint.port,
                )
                .context("reserve qtcp link and scoped INPUT rule")?,
            );
        }
        // EasyTier performs its own authenticated Noise handshake and peer
        // admission. No extra TLS layer or plaintext local relay is inserted.
        // The socket remains bounded by configured connection and memory limits.
        eprintln!(
            "QTCP_BUFFERS {{\"tx_bytes\":{},\"rx_bytes\":{}}}",
            endpoint.tuning.buffers.tx_bytes(),
            endpoint.tuning.buffers.rx_bytes()
        );
        let (dialer, accepted) = bridge(qtcp_stream::start_with_storage(
            endpoint.mode == Mode::Dial,
            &endpoint.interface,
            endpoint.local,
            endpoint.peer,
            endpoint.port,
            endpoint.max_connections,
            endpoint.tuning,
            false,
            None,
        ))?;
        match endpoint.mode {
            Mode::Accept => {
                eprintln!("qtcp listening on {}:{}", endpoint.local, endpoint.port);
                links.push(RunningLink::Listen {
                    _dialer: dialer,
                    accepted,
                });
            }
            Mode::Dial => {
                drop(accepted);
                links.push(RunningLink::Dial {
                    dialer,
                    tuning: endpoint.tuning,
                    address: SocketAddr::new(endpoint.peer.unwrap(), endpoint.port),
                });
            }
        }
    }
    Ok((guards, links))
}

fn load_easytier(path: &Path) -> Result<TomlConfig> {
    let text = std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    parse_easytier(&text)
}
fn parse_easytier(text: &str) -> Result<TomlConfig> {
    // Avoid logging configuration contents: they include identity secrets.
    let config = TomlConfig::new_from_str(text).map_err(|_| anyhow!("invalid EasyTier TOML"))?;
    ensure!(
        config.get_netns().is_none_or(|name| name.is_empty()),
        "run the whole example inside the intended network namespace; do not set EasyTier netns separately"
    );
    let identity = config.get_network_identity();
    ensure!(
        identity
            .network_secret
            .as_deref()
            .is_some_and(|s| !s.is_empty() && !s.contains("CHANGE_ME")),
        "set a shared nonempty EasyTier network secret"
    );
    ensure!(
        config
            .get_secure_mode()
            .is_some_and(|secure| secure.enabled),
        "enable EasyTier [secure_mode] for authenticated qtcp peers"
    );
    ensure!(
        config.get_flags().enable_encryption,
        "do not disable EasyTier encryption"
    );
    for peer in config.get_peers() {
        ensure!(
            peer.uri.scheme() != "qtcp",
            "put qtcp peers in the qtcp link TOML, not EasyTier's [[peer]]"
        );
    }
    // Upstream otherwise synthesizes its normal default listeners. Native
    // transports may coexist only when explicitly configured by the caller.
    if config.get_listeners().is_none() {
        config.set_listeners(Vec::new());
    }
    Ok(config)
}

pub async fn run() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() == 1 && args[0] == "--print-default-buffers" {
        let buffers = Tuning::default().buffers;
        println!(
            "{{\"tx_bytes\":{},\"rx_bytes\":{}}}",
            buffers.tx_bytes(),
            buffers.rx_bytes()
        );
        return Ok(());
    }
    if args.len() != 2 {
        bail!("usage: qtcp-easytier <easytier.toml> <qtcp-links.toml|--native-only>");
    }
    let config = load_easytier(Path::new(&args[0]))?;
    // Native-only leaves the upstream EasyTier transports in charge. Both
    // modes instantiate exactly the same overlay, authentication and TUN.
    let (endpoints, punch, stun) = if args[1] == "--native-only" {
        ensure!(
            config.get_listeners().is_some_and(|v| !v.is_empty()) || !config.get_peers().is_empty(),
            "native-only requires explicit EasyTier listeners or peers"
        );
        (Vec::new(), None, None)
    } else {
        LinkConfig::load(Path::new(&args[1]), &config)?
    };

    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    // Resolve and open physical routes before EasyTier installs virtual ones.
    // Explicit interface/local-IP overrides keep multihomed routes unambiguous.
    let (_firewall, links) = open_links(endpoints)?;
    let instance = create_native_instance(config)?;
    instance.start().await?;
    let manager = instance.peer_manager().clone();
    let runtime = instance
        .runtime_handle()
        .unwrap_or_else(tokio::runtime::Handle::current);
    let mut tasks = JoinSet::new();
    if std::env::var_os("QTCP_TX_STATS").is_some() {
        let stats = manager.stats_manager();
        tasks.spawn_on(
            async move {
                loop {
                    sleep(Duration::from_secs(1)).await;
                    // Export only this aggregate counter, not peer identities or
                    // the complete EasyTier metric registry.
                    let metrics = stats.export_prometheus();
                    let drops = metrics
                        .lines()
                        .filter_map(|line| {
                            let (name, value) = line.rsplit_once(' ')?;
                            (name == "peer_send_queue_full"
                                || name.starts_with("peer_send_queue_full{"))
                            .then(|| value.parse::<u64>().ok())
                            .flatten()
                        })
                        .sum::<u64>();
                    eprintln!("ET-SEND-QUEUE-FULL {drops}");
                }
            },
            &runtime,
        );
    }
    for link in links {
        let manager = manager.clone();
        match link {
            RunningLink::Listen { _dialer, accepted } => {
                // Keep the raw reactor request owner alive for the listener.
                tasks.spawn_on(
                    async move {
                        let _keep = _dialer;
                        accept_loop(manager, accepted).await
                    },
                    &runtime,
                );
            }
            RunningLink::Dial {
                dialer,
                tuning,
                address,
            } => {
                tasks.spawn_on(dial_loop(manager, dialer, tuning, address), &runtime);
            }
        }
    }
    if let Some(stun) = stun {
        tasks.spawn_on(crate::punch::stun_server(stun), &runtime);
    }
    if let Some(punch) = punch {
        let manager = manager.clone();
        tasks.spawn_on(crate::punch::run(manager, punch), &runtime);
    }
    let result = tokio::select! {
        _=tokio::signal::ctrl_c()=>Ok(()),
        _=term.recv()=>Ok(()),
        _=instance.wait()=>Ok(()),
        task=tasks.join_next(), if !tasks.is_empty()=>{
            match task {
                Some(Ok(result))=>result,
                Some(Err(error))=>Err(error.into()),
                None=>Err(anyhow!("qtcp link tasks stopped")),
            }
        }
    };
    tasks.shutdown().await;
    instance.stop().await;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_defaults_and_override_are_strictly_scoped() {
        let key = "ab".repeat(32);
        let config = format!(
            r#"
[defaults]
fec_key="{key}"
send_mib=32
receive_mib=64
[[listen]]
interface="eth0"
local_ip="192.0.2.1"
port=41000
[[peers]]
interface="eth0"
local_ip="192.0.2.1"
peer="192.0.2.2"
port=41001
[peers.tuning]
rate_mbps=200
"#
        );
        let (links, _, _) = LinkConfig::parse(&config).unwrap();
        assert_eq!(links.len(), 2);
        assert!(
            links
                .iter()
                .all(|link| link.tuning.configured_fec()
                    && link.tuning.experimental_traditional_sack)
        );
        assert_eq!(links[0].tuning.fixed_bps, None);
        assert_eq!(links[1].tuning.fixed_bps, Some(200_000_000));
        assert_eq!(links[0].tuning.buffers.tx_bytes(), 32 * 1024 * 1024);
        assert!(LinkConfig::parse(&config.replace("41001", "24000")).is_err());
        assert!(
            LinkConfig::parse(&config.replace(r#"peer="192.0.2.2""#, r#"peer="192.0.2.1""#))
                .is_err()
        );
        assert!(LinkConfig::parse(&config.replace(&key, "bad")).is_err());
    }

    #[test]
    fn punch_configuration_inherits_tuning_and_validates_stun_endpoint() {
        let key = "ab".repeat(32);
        let config = format!(
            r#"
[defaults]
fec_key="{key}"
[punch]
stun_server="192.0.2.1:3478"
"#
        );
        let (links, punch, stun) = LinkConfig::parse(&config).unwrap();
        assert!(links.is_empty() && punch.is_some() && stun.is_none());
        assert!(LinkConfig::parse(&config.replace("192.0.2.1:3478", "0.0.0.0:3478")).is_err());
        assert!(LinkConfig::parse(&config.replace("192.0.2.1:3478", "192.0.2.1:0")).is_err());
    }

    #[test]
    fn easytier_authentication_and_explicit_listener_defaults() {
        let valid = r#"
[network_identity]
network_name="example"
network_secret="a-test-shared-secret"
[secure_mode]
enabled=true
[flags]
enable_encryption=true
"#;
        let config = parse_easytier(valid).unwrap();
        assert_eq!(config.get_listeners(), Some(Vec::new()));
        assert!(parse_easytier(&valid.replace("enabled=true", "enabled=false")).is_err());
        assert!(parse_easytier(&valid.replace("a-test-shared-secret", "CHANGE_ME")).is_err());
        assert!(parse_easytier(&valid.replace("a-test-shared-secret", "")).is_err());
        assert!(
            parse_easytier(&valid.replace("enable_encryption=true", "enable_encryption=false"))
                .is_err()
        );
    }
}
