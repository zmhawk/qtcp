//! Optional qtcp simultaneous open coordinated over the authenticated EasyTier
//! overlay. Use the upstream TCP STUN codec and RPC schema, in a separate
//! versioned RPC domain so native TCP peers never mistake this for kernel TCP.
use crate::{
    config::route,
    firewall::Firewall,
    node::tunnel_with_punch,
    qtcp_stream,
    tuning::{Tuning, TuningSpec},
};
use anyhow::{Context, Result, anyhow, ensure};
use async_trait::async_trait;
use bytecodec::{DecodeExt, EncodeExt};
use easytier_core::{
    packet::stun::{Attribute, u32_to_tid},
    peers::peer_manager::PeerManagerCore,
    tunnel::Tunnel,
};
use easytier_proto::{
    peer_rpc::{
        TcpHolePunchRequest, TcpHolePunchResponse, TcpHolePunchRpc, TcpHolePunchRpcClientFactory,
        TcpHolePunchRpcServer,
    },
    rpc_types::{self, controller::BaseController},
};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use stun_codec::{
    Message, MessageClass, MessageDecoder, MessageEncoder, rfc5389::methods::BINDING,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpSocket, TcpStream},
    sync::{OwnedSemaphorePermit, Semaphore, mpsc},
    task::JoinSet,
    time::{Instant, timeout},
};

const PUNCH_TIMEOUT: Duration = Duration::from_secs(10);
const RETRY: Duration = Duration::from_secs(30);
const SCAN: Duration = Duration::from_secs(3);
const CONCURRENT: usize = 4;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PunchSpec {
    // An operator-configured TCP STUN service reachable from the physical network.
    // There is no unsolicited probing of a third-party service.
    stun_server: SocketAddr,
    interface: Option<String>,
    local_ip: Option<IpAddr>,
    #[serde(default)]
    tuning: TuningSpec,
}
#[derive(Clone)]
pub(super) struct PunchSettings {
    servers: Vec<String>,
    cursor: Arc<AtomicUsize>,
    interface: Option<String>,
    local_ip: Option<IpAddr>,
    tuning: Tuning,
}
impl PunchSpec {
    pub(super) fn resolve(self, defaults: Tuning) -> Result<PunchSettings> {
        ensure!(
            valid_endpoint(self.stun_server),
            "invalid TCP STUN endpoint"
        );
        ensure!(self.local_ip.is_none_or(|ip| ip.is_ipv4()==self.stun_server.is_ipv4() && !ip.is_unspecified()),"STUN local and remote address families must match");
        let tuning = self.tuning.resolve(defaults).map_err(|e| anyhow!("{e}"))?;
        tuning.validate_endpoint().map_err(|e| anyhow!("{e}"))?;
        ensure!(
            tuning.experimental_traditional_sack,
            "qtcp punching uses traditional SACK"
        );
        ensure!(
            !tuning.fec_enabled || tuning.configured_fec(),
            "configure the shared qtcp FEC key"
        );
        Ok(PunchSettings {
            servers: vec![self.stun_server.to_string()],
            cursor: Arc::new(AtomicUsize::new(0)),
            interface: self.interface,
            local_ip: self.local_ip,
            tuning,
        })
    }
}
impl PunchSettings {
    /// Match EasyTier's TCP STUN override rules, including its explicitly
    /// empty list. A separate qtcp STUN endpoint is not required.
    pub(super) fn inherited(
        config: &impl easytier_core::config::toml::ConfigLoader,
        tuning: Tuning,
    ) -> Option<Self> {
        let defaults = easytier_core::connectivity::stun::StunServerConfig::default();
        let configured = config
            .get_tcp_stun_servers()
            .or_else(|| config.get_stun_servers());
        let servers = match configured {
            Some(servers) => servers,
            None => {
                let mut servers = defaults.tcp_servers;
                if config.get_stun_servers_v6().is_none() {
                    servers.extend(defaults.tcp_v6_servers);
                }
                servers
            }
        };
        if servers.is_empty() || (tuning.fec_enabled && !tuning.configured_fec()) {
            return None;
        }
        Some(Self {
            servers,
            cursor: Arc::new(AtomicUsize::new(0)),
            interface: None,
            local_ip: None,
            tuning,
        })
    }
}

async fn probe_candidates(settings: &PunchSettings, family: Option<bool>) -> Result<Probe> {
    // Same host/port and TXT-list syntax as upstream STUN. Resolve only when
    // a relayed peer needs a punch. Cap expansion to bound DNS work.
    let mut pending: VecDeque<_> = settings.servers.iter().cloned().collect();
    // Rotate on later attempts: an unavailable prefix must not starve
    // the remaining providers under the overall probe timeout.
    let start = settings.cursor.fetch_add(1, Ordering::Relaxed) % pending.len().max(1);
    pending.rotate_left(start);
    let mut seen = BTreeSet::new();
    let mut attempted = BTreeSet::new();
    for _ in 0..32 {
        let Some(entry) = pending.pop_front() else {
            break;
        };
        if !seen.insert(entry.clone()) {
            continue;
        }
        if let Some(name) = entry.strip_prefix("txt:") {
            if let Ok(builder) = hickory_resolver::TokioResolver::builder_tokio() {
                let resolver = builder.build();
                if let Ok(Ok(records)) =
                    timeout(Duration::from_secs(2), resolver.txt_lookup(name)).await
                {
                    let entries = records
                        .iter()
                        .flat_map(|record| record.txt_data())
                        .filter_map(|data| std::str::from_utf8(data).ok())
                        .flat_map(str::split_whitespace)
                        .take(16)
                        .map(str::to_owned)
                        .collect::<Vec<_>>();
                    for entry in entries.into_iter().rev() {
                        pending.push_front(entry);
                    }
                }
            }
            continue;
        }
        let resolved = if let Ok(addr) = entry.parse::<SocketAddr>() {
            vec![addr]
        } else if let Ok(ip) = entry.parse::<IpAddr>() {
            vec![SocketAddr::new(ip, 3478)]
        } else {
            let target = if entry.contains(':') {
                entry
            } else {
                format!("{entry}:3478")
            };
            match timeout(Duration::from_secs(2), tokio::net::lookup_host(target)).await {
                Ok(Ok(addrs)) => addrs.take(4).collect(),
                _ => Vec::new(),
            }
        };
        for addr in resolved {
            if valid_endpoint(addr)
                && family.is_none_or(|v4| addr.is_ipv4() == v4)
                && settings
                    .local_ip
                    .is_none_or(|ip| ip.is_ipv4() == addr.is_ipv4())
                && attempted.insert(addr)
            {
                if let Ok(Ok(probe)) =
                    timeout(Duration::from_secs(2), probe_at(settings, addr)).await
                {
                    return Ok(probe);
                }
            }
        }
    }
    Err(anyhow!("no reachable EasyTier TCP STUN server"))
}

fn valid_endpoint(addr: SocketAddr) -> bool {
    let ip = addr.ip();
    addr.port() != 0
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && !ip.is_loopback()
        && !matches!(ip,IpAddr::V4(ip) if ip.is_broadcast())
}
struct Probe {
    stream: TcpStream,
    local: SocketAddr,
    mapped: SocketAddr,
    interface: String,
    server: SocketAddr,
}
pub(super) struct PunchGuard {
    _firewall: Firewall,
    // Keep the original kernel socket bound to the selected source port.
    // Its independent STUN tuple is not matched by the qtcp INPUT rule.
    _probe: TcpStream,
    _dialer: qtcp_stream::Dialer,
}
async fn read_message(stream: &mut TcpStream) -> Result<Message<Attribute>> {
    let mut header = [0u8; 20];
    stream.read_exact(&mut header).await?;
    let len = u16::from_be_bytes([header[2], header[3]]) as usize;
    ensure!(len <= 4096 && len % 4 == 0, "invalid STUN message length");
    let mut response = vec![0u8; 20 + len];
    response[..20].copy_from_slice(&header);
    stream.read_exact(&mut response[20..]).await?;
    MessageDecoder::<Attribute>::new()
        .decode_from_bytes(&response)?
        .map_err(|_| anyhow!("invalid STUN packet"))
}

/// Optional, bounded TCP STUN reflector for a user-owned reachable relay.
/// Only replies to the connected client with its observed endpoint.
pub(super) async fn stun_server(address: SocketAddr) -> Result<()> {
    use stun_codec::rfc5389::attributes::XorMappedAddress;
    let listener = TcpListener::bind(address).await?;
    eprintln!("TCP STUN listening on {address}");
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            result=listener.accept(),if tasks.len()<64=>{
                let (mut stream,peer)=result?;
                tasks.spawn(async move {
                    let _=timeout(Duration::from_secs(30),async {
                        let request=timeout(Duration::from_secs(3),read_message(&mut stream)).await??;
                        ensure!(request.class()==MessageClass::Request && request.method()==BINDING,
                            "not a STUN binding request");
                        let mut response=Message::<Attribute>::new(MessageClass::SuccessResponse,BINDING,request.transaction_id());
                        response.add_attribute(Attribute::XorMappedAddress(XorMappedAddress::new(peer)));
                        let wire=MessageEncoder::new().encode_into_bytes(response)?;
                        stream.write_all(&wire).await?;
                        // Keep the NAT mapping alive through the simultaneous
                        // open, but do not reserve a reflector task indefinitely.
                        let mut byte=[0u8;1];
                        let _=stream.read(&mut byte).await;
                        Ok::<_,anyhow::Error>(())
                    }).await;
                });
            }
            Some(_)=tasks.join_next()=>{}
        }
    }
}

async fn probe(settings: &PunchSettings, family: Option<bool>) -> Result<Probe> {
    // Try candidates in order; limit the whole probe so a failed reflector
    // never interrupts the already working relay path.
    if let [server] = settings.servers.as_slice()
        && let Ok(server) = server.parse::<SocketAddr>()
    {
        ensure!(
            valid_endpoint(server) && family.is_none_or(|v4| server.is_ipv4() == v4),
            "invalid STUN endpoint or address family mismatch"
        );
        return probe_at(settings, server).await;
    }
    timeout(Duration::from_secs(6), probe_candidates(settings, family)).await?
}
async fn probe_at(settings: &PunchSettings, server: SocketAddr) -> Result<Probe> {
    let (interface, local) = route(
        Some(server.ip()),
        settings.interface.as_deref(),
        settings.local_ip,
    )
    .map_err(|e| anyhow!("{e}"))?;
    let socket = if server.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    socket.bind(SocketAddr::new(local, 0))?;
    let mut stream = timeout(Duration::from_secs(3), socket.connect(server)).await??;
    let local = stream.local_addr()?;
    let id = u32_to_tid(rand::random());
    let message = Message::<Attribute>::new(MessageClass::Request, BINDING, id);
    let bytes = MessageEncoder::new().encode_into_bytes(message)?;
    timeout(Duration::from_secs(3), async {
        stream.write_all(&bytes).await?;
        let message = read_message(&mut stream).await?;
        ensure!(
            message.class() == MessageClass::SuccessResponse
                && message.method() == BINDING
                && message.transaction_id() == id,
            "invalid STUN transaction"
        );
        let mapped = message
            .attributes()
            .find_map(|a| match a {
                Attribute::XorMappedAddress(addr) => Some(addr.address()),
                Attribute::MappedAddress(addr) => Some(addr.address()),
                _ => None,
            })
            .context("STUN response omitted mapped endpoint")?;
        ensure!(
            valid_endpoint(mapped) && mapped.is_ipv4() == server.is_ipv4(),
            "invalid STUN mapping"
        );
        Ok::<_, anyhow::Error>(Probe {
            stream,
            local,
            mapped,
            interface,
            server,
        })
    })
    .await?
}
async fn open(
    probe: Probe,
    remote: SocketAddr,
    settings: &PunchSettings,
) -> Result<Box<dyn Tunnel>> {
    ensure!(
        valid_endpoint(remote)
            && remote.is_ipv4() == probe.local.is_ipv4()
            && remote != probe.mapped
            && remote != probe.server,
        "invalid remote qtcp mapping"
    );
    // The remote mapping must route over the same interface and source IP
    // as the STUN probe (not the overlay TUN or another uplink).
    let (interface, source) = route(Some(remote.ip()), None, None).map_err(|e| anyhow!("{e}"))?;
    ensure!(
        interface == probe.interface && source == probe.local.ip(),
        "peer mapping is not on the STUN uplink"
    );
    let firewall = Firewall::install_punch(&interface, probe.local, remote)?;
    let dialer = qtcp_stream::start_punch(&interface, probe.local, remote, settings.tuning)
        .map_err(|e| anyhow!("{e}"))?;
    let stream = timeout(PUNCH_TIMEOUT, dialer.connect(settings.tuning)).await??;
    tunnel_with_punch(
        stream,
        Some(PunchGuard {
            _firewall: firewall,
            _probe: probe.stream,
            _dialer: dialer,
        }),
    )
}

type Inbound = (Probe, SocketAddr, OwnedSemaphorePermit);
struct Service {
    settings: PunchSettings,
    incoming: mpsc::Sender<Inbound>,
    capacity: Arc<Semaphore>,
}
#[async_trait]
impl TcpHolePunchRpc for Service {
    type Controller = BaseController;
    async fn exchange_mapped_addr(
        &self,
        _: BaseController,
        request: TcpHolePunchRequest,
    ) -> rpc_types::error::Result<TcpHolePunchResponse> {
        let remote: SocketAddr = request
            .connector_mapped_addr
            .ok_or_else(|| anyhow!("missing remote mapping"))?
            .into();
        if !valid_endpoint(remote) {
            return Err(anyhow!("invalid qtcp peer mapping").into());
        }
        let permit = self
            .capacity
            .clone()
            .try_acquire_owned()
            .map_err(|_| anyhow!("qtcp punch capacity exhausted"))?;
        let probe = probe(&self.settings, Some(remote.is_ipv4())).await?;
        let local = probe.mapped;
        self.incoming
            .try_send((probe, remote, permit))
            .map_err(|_| anyhow!("qtcp punch coordinator unavailable"))?;
        Ok(TcpHolePunchResponse {
            listener_mapped_addr: Some(local.into()),
        })
    }
}

async fn initiate(
    manager: Arc<PeerManagerCore>,
    settings: PunchSettings,
    domain: String,
    peer: u32,
    _permit: OwnedSemaphorePermit,
) -> Result<()> {
    let probe = probe(&settings, None).await?;
    let stub = manager
        .get_peer_rpc_mgr()
        .rpc_client()
        .scoped_client::<TcpHolePunchRpcClientFactory<BaseController>>(
            manager.my_peer_id(),
            peer,
            domain,
        );
    let response = stub
        .exchange_mapped_addr(
            BaseController {
                timeout_ms: 8000,
                ..Default::default()
            },
            TcpHolePunchRequest {
                connector_mapped_addr: Some(probe.mapped.into()),
            },
        )
        .await?;
    let remote: SocketAddr = response
        .listener_mapped_addr
        .context("missing remote mapping")?
        .into();
    let tunnel = open(probe, remote, &settings).await?;
    // The initiator knows the intended peer ID. Confirm the identity returned
    // by EasyTier's authenticated admission and close an unexpected connection.
    let (actual, connection) = timeout(PUNCH_TIMEOUT, manager.add_client_tunnel(tunnel)).await??;
    if actual != peer {
        let _ = manager.close_peer_conn(actual, &connection).await;
        return Err(anyhow!(
            "qtcp punch connected to an unexpected EasyTier peer"
        ));
    }
    eprintln!("qtcp automatic punch connected authenticated EasyTier peer {peer}");
    Ok(())
}

pub(super) async fn run(manager: Arc<PeerManagerCore>, settings: PunchSettings) -> Result<()> {
    let domain = format!("{}:qtcp-punch-v1", manager.network_name());
    let capacity = Arc::new(Semaphore::new(CONCURRENT));
    let (tx, mut rx) = mpsc::channel(CONCURRENT);
    let service = Arc::new(Service {
        settings: settings.clone(),
        incoming: tx,
        capacity: capacity.clone(),
    });
    let rpc = manager.get_peer_rpc_mgr();
    rpc.rpc_server()
        .registry()
        .register(TcpHolePunchRpcServer::new_arc(service.clone()), &domain);
    // Registry is owned by this instance and will be dropped on shutdown.
    let mut jobs = JoinSet::new();
    let mut last = BTreeMap::new();
    let mut interval = tokio::time::interval(SCAN);
    loop {
        tokio::select! {
            Some((probe,remote,permit))=rx.recv()=> {
                let manager=manager.clone();let settings=settings.clone();
                jobs.spawn(async move {
                    let _permit=permit;
                    let result=async {
                        let tunnel=open(probe,remote,&settings).await?;
                        timeout(PUNCH_TIMEOUT,manager.add_tunnel_as_server(tunnel)).await??;
                        eprintln!("qtcp automatic punch accepted authenticated EasyTier peer");
                        Ok::<_,anyhow::Error>(())
                    }.await;
                    if let Err(e)=result {eprintln!("qtcp punch responder: {e:#}; retain relay");}
                });
            }
            _=interval.tick()=> {
                let now=Instant::now();
                let routes=manager.list_route_snapshots().await;
                last.retain(|peer,_|routes.iter().any(|r|r.peer_id==*peer));
                for route in routes {
                    let peer=route.peer_id;
                    // Deterministic initiator avoids duplicate simultaneous attempts.
                    if manager.my_peer_id()>=peer || manager.has_directly_connected_conn(peer) ||
                        last.get(&peer).is_some_and(|at| now.duration_since(*at)<RETRY) {continue;}
                    let Ok(permit)=capacity.clone().try_acquire_owned() else {break;};
                    last.insert(peer,now);
                    let manager=manager.clone();let settings=settings.clone();let domain=domain.clone();
                    jobs.spawn(async move {
                        if let Err(e)=initiate(manager,settings,domain,peer,permit).await {
                            eprintln!("qtcp punch to peer {peer}: {e:#}; retain relay");
                        }
                    });
                }
            }
            Some(result)=jobs.join_next()=> {
                if let Err(e)=result {eprintln!("qtcp punch task: {e}");}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn inherited_stun_uses_easytier_config_and_defaults() {
        use easytier_core::config::toml::TomlConfig;
        let tuning = Tuning {
            fec_enabled: false,
            ..Tuning::default()
        };
        let config = TomlConfig::new_from_str(r#"tcp_stun_servers = ["192.0.2.1:3478"]"#).unwrap();
        assert_eq!(
            PunchSettings::inherited(&config, tuning).unwrap().servers,
            ["192.0.2.1:3478"]
        );
        let config = TomlConfig::new_from_str(r#"tcp_stun_servers = []"#).unwrap();
        assert!(PunchSettings::inherited(&config, tuning).is_none());
        let config = TomlConfig::new_from_str(r#"stun_servers = ["192.0.2.2"]"#).unwrap();
        assert_eq!(
            PunchSettings::inherited(&config, tuning).unwrap().servers,
            ["192.0.2.2"]
        );
        let config = TomlConfig::new_from_str("").unwrap();
        assert_eq!(
            PunchSettings::inherited(&config, tuning).unwrap().servers[0],
            easytier_core::connectivity::stun::StunServerConfig::default().tcp_servers[0]
        );
    }

    #[test]
    fn invalid_endpoint_rejected() {
        for addr in [
            "127.0.0.1:3478",
            "0.0.0.0:3478",
            "224.0.0.1:3478",
            "255.255.255.255:3478",
            "192.0.2.1:0",
            "[::]:3478",
        ] {
            assert!(!valid_endpoint(addr.parse().unwrap()), "{addr}");
        }
        assert!(valid_endpoint("192.0.2.1:3478".parse().unwrap()));
        assert!(valid_endpoint("[2001:db8::1]:3478".parse().unwrap()));
    }
}
