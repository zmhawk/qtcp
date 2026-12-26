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
    tuning::{FecKey, Tuning},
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

const DEFAULT_CONNECTIONS: usize = 8;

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

fn qtcp_tuning(config: &TomlConfig) -> Result<Tuning> {
    let identity = config.get_network_identity();
    let secret = identity
        .network_secret
        .as_deref()
        .filter(|s| !s.is_empty() && !s.contains("CHANGE_ME"))
        .context("qtcp requires the EasyTier shared network secret")?;
    let salt = ring::hkdf::Salt::new(ring::hkdf::HKDF_SHA256, b"qtcp/easytier/fec/v1");
    let prk = salt.extract(secret.as_bytes());
    let info = [b"repair-fec:".as_slice(), identity.network_name.as_bytes()];
    let mut key = [0u8; 32];
    prk.expand(&info, ring::hkdf::HKDF_SHA256)
        .map_err(|_| anyhow!("FEC key derivation failed"))?
        .fill(&mut key)
        .map_err(|_| anyhow!("FEC key derivation failed"))?;
    let tuning = Tuning {
        fec_key: Some(FecKey::from_bytes(key)),
        ..Tuning::default()
    };
    bridge(tuning.validate_endpoint())?;
    Ok(tuning)
}

fn qtcp_url(url: &url::Url) -> Result<(String, u16)> {
    ensure!(
        url.scheme() == "qtcp"
            && url.username().is_empty()
            && url.password().is_none()
            && matches!(url.path(), "" | "/")
            && url.query().is_none()
            && url.fragment().is_none(),
        "invalid qtcp endpoint URL"
    );
    let host = url
        .host_str()
        .context("qtcp endpoint missing host")?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_owned();
    let port = url.port().context("qtcp endpoint missing port")?;
    ensure!(
        port != 0 && !(qtcp_stream::FIRST..=qtcp_stream::LAST).contains(&port),
        "qtcp endpoint port is outside the valid listener range"
    );
    Ok((host, port))
}

fn endpoint(mode: Mode, address: SocketAddr, tuning: Tuning) -> Result<Endpoint> {
    let (peer, local) = if mode == Mode::Dial {
        (Some(address.ip()), None)
    } else {
        (None, Some(address.ip()))
    };
    ensure!(
        !address.ip().is_multicast() && (mode != Mode::Dial || !address.ip().is_unspecified()),
        "invalid qtcp endpoint address"
    );
    let (interface, local) = bridge(route(peer, None, local))?;
    ensure!(
        mode != Mode::Dial || (!local.is_unspecified() && local != address.ip()),
        "qtcp dial requires a distinct source address"
    );
    Ok(Endpoint {
        mode,
        interface,
        local,
        peer,
        port: address.port(),
        max_connections: if mode == Mode::Dial {
            1
        } else {
            DEFAULT_CONNECTIONS
        },
        manage_firewall: true,
        tuning,
    })
}

/// Read the original EasyTier configuration and hand only its native URLs to
/// upstream. QTCP endpoints are managed in-process, from the same TOML.
async fn extract_qtcp(
    config: &TomlConfig,
) -> Result<(Vec<Endpoint>, Option<crate::punch::PunchSettings>)> {
    let (qtcp_listeners, native_listeners): (Vec<_>, Vec<_>) = config
        .get_listeners()
        .unwrap_or_default()
        .into_iter()
        .partition(|uri| uri.scheme() == "qtcp");
    let (qtcp_peers, native_peers): (Vec<_>, Vec<_>) = config
        .get_peers()
        .into_iter()
        .partition(|peer| peer.uri.scheme() == "qtcp");
    if qtcp_listeners.is_empty() && qtcp_peers.is_empty() {
        // Use the same entry point for native-only comparisons and mixed networks.
        return Ok((Vec::new(), None));
    }
    let tuning = qtcp_tuning(config)?;
    let mut flags = config.get_flags();
    // The transport switch must not alter EasyTier's network identity or
    // its existing authentication and encryption mode.
    let punch = if flags.disable_p2p || flags.disable_tcp_hole_punching {
        None
    } else {
        crate::punch::PunchSettings::inherited(config, tuning)
    };
    let mut endpoints = Vec::new();
    let mut keys = BTreeSet::new();
    for uri in qtcp_listeners {
        let (host, port) = qtcp_url(&uri)?;
        let ip: IpAddr = host
            .parse()
            .context("qtcp listener must use a local IP address")?;
        let mut ips = vec![ip];
        if ip == IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED) && flags.enable_ipv6 {
            ips.push(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED));
        }
        for ip in ips {
            let conflict = native_listeners
                .iter()
                .any(|uri| uri.scheme() == "tcp" && uri.port() == Some(port));
            ensure!(
                !conflict,
                "qtcp and native TCP cannot share a listener port"
            );
            if keys.insert((false, ip, port)) {
                endpoints.push(endpoint(Mode::Accept, SocketAddr::new(ip, port), tuning)?);
            }
        }
    }
    for peer in qtcp_peers {
        // Do not silently downgrade an explicitly configured identity pin.
        ensure!(
            peer.peer_public_key.is_none(),
            "qtcp peer public-key pin is not supported by this upstream adapter"
        );
        let (host, port) = qtcp_url(&peer.uri)?;
        let addresses = if let Ok(ip) = host.parse::<IpAddr>() {
            vec![SocketAddr::new(ip, port)]
        } else {
            timeout(
                Duration::from_secs(5),
                tokio::net::lookup_host((host.as_str(), port)),
            )
            .await
            .context("qtcp peer DNS lookup timed out")??
            .collect()
        };
        let mut last_error = None;
        let mut selected = None;
        for address in addresses {
            if !flags.enable_ipv6 && address.is_ipv6() {
                continue;
            }
            match endpoint(Mode::Dial, address, tuning) {
                Ok(e) => {
                    selected = Some((address, e));
                    break;
                }
                Err(error) => last_error = Some(error),
            }
        }
        let (address, e) = selected.ok_or_else(|| {
            last_error.unwrap_or_else(|| anyhow!("no routable qtcp peer address"))
        })?;
        if keys.insert((true, address.ip(), port)) {
            endpoints.push(e);
        }
    }
    // Native transport discovery must not open links that were not requested.
    // Preserve upstream behavior in a mixed network.
    if native_listeners.is_empty() && native_peers.is_empty() {
        flags.disable_tcp_hole_punching = true;
        flags.disable_udp_hole_punching = true;
        config.set_flags(flags);
    }
    config.set_listeners(native_listeners);
    config.set_peers(native_peers);
    Ok((endpoints, punch))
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
    // Upstream otherwise synthesizes its normal default listeners. Native
    // transports may coexist only when explicitly configured by the caller.
    if config.get_listeners().is_none() {
        config.set_listeners(Vec::new());
    }
    Ok(config)
}

pub async fn run() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() == 1 && args[0] == "--print-easytier-patch-sha256" {
        let patch = ring::digest::digest(
            &ring::digest::SHA256,
            include_bytes!("../patches/easytier-qtcp.patch"),
        );
        for byte in patch.as_ref() {
            print!("{byte:02x}");
        }
        println!();
        return Ok(());
    }
    if args.len() == 1 && args[0] == "--print-default-buffers" {
        let buffers = Tuning::default().buffers;
        println!(
            "{{\"tx_bytes\":{},\"rx_bytes\":{}}}",
            buffers.tx_bytes(),
            buffers.rx_bytes()
        );
        return Ok(());
    }
    if args.len() != 1 {
        bail!("usage: qtcp-easytier <easytier.toml>");
    }
    let config = load_easytier(Path::new(&args[0]))?;
    let (endpoints, punch) = extract_qtcp(&config).await?;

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

    const IDENTITY: &str = r#"
[network_identity]
network_name="example"
network_secret="a-test-shared-secret"
"#;

    #[test]
    fn derived_key_is_stable_and_domain_separated() {
        let config = parse_easytier(IDENTITY).unwrap();
        let first = qtcp_tuning(&config).unwrap().fec_key;
        assert!(first.is_some());
        assert_eq!(
            first,
            qtcp_tuning(&parse_easytier(IDENTITY).unwrap())
                .unwrap()
                .fec_key
        );
        assert_ne!(
            first,
            qtcp_tuning(&parse_easytier(&IDENTITY.replace("example", "other")).unwrap())
                .unwrap()
                .fec_key
        );
        assert_ne!(
            first,
            qtcp_tuning(
                &parse_easytier(&IDENTITY.replace("a-test-shared-secret", "another-secret"))
                    .unwrap()
            )
            .unwrap()
            .fec_key
        );
        assert!(
            qtcp_tuning(&parse_easytier(&IDENTITY.replace("a-test-shared-secret", "")).unwrap())
                .is_err()
        );
    }

    #[tokio::test]
    async fn qtcp_listener_is_removed_from_native_config_and_uses_defaults() {
        let config = parse_easytier(&format!(
            r#"listeners=["qtcp://0.0.0.0:41000"]
{IDENTITY}"#
        ))
        .unwrap();
        let (endpoints, punch) = extract_qtcp(&config).await.unwrap();
        assert_eq!(endpoints.len(), 2);
        assert!(endpoints.iter().all(|e| e.mode == Mode::Accept
            && e.tuning.configured_fec()
            && e.tuning.fixed_bps.is_none()
            && e.tuning.native_gso));
        assert!(punch.is_some());
        assert!(config.get_listeners().unwrap().is_empty());
        assert!(config.get_flags().disable_tcp_hole_punching);
        assert!(config.get_secure_mode().is_none());
    }

    #[tokio::test]
    async fn native_transport_and_mixed_config_preserve_native_settings() {
        let config = parse_easytier(&format!(
            r#"listeners=["qtcp://[::]:41000", "tcp://0.0.0.0:41001"]
{IDENTITY}"#
        ))
        .unwrap();
        let (endpoints, _) = extract_qtcp(&config).await.unwrap();
        assert_eq!(endpoints.len(), 1);
        assert_eq!(config.get_listeners().unwrap()[0].scheme(), "tcp");
        assert!(!config.get_flags().disable_tcp_hole_punching);
        assert!(config.get_secure_mode().is_none());
        let native = parse_easytier(&format!(
            r#"listeners=["tcp://0.0.0.0:41001"]
{IDENTITY}"#
        ))
        .unwrap();
        assert!(extract_qtcp(&native).await.unwrap().0.is_empty());
        assert!(native.get_secure_mode().is_none());
    }

    #[test]
    fn invalid_endpoint_urls_fail_closed() {
        for uri in [
            "qtcp://192.0.2.1",
            "qtcp://192.0.2.1:24000",
            "qtcp://192.0.2.1:0",
            "qtcp://user:password@192.0.2.1:41000",
            "qtcp://192.0.2.1:41000/?x=1",
        ] {
            assert!(qtcp_url(&url::Url::parse(uri).unwrap()).is_err(), "{uri}");
        }
        assert_eq!(
            qtcp_url(&url::Url::parse("qtcp://[2001:db8::1]:41000").unwrap()).unwrap(),
            ("2001:db8::1".into(), 41000)
        );
    }
}
