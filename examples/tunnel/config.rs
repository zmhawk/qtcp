//! Configuration belongs to the example, not the TCP protocol core.
use super::{permissions::{ClientPermissions, ClientSpec}, services, socks5::SocksAuth, tls_config::{self,TlsConfig,Fingerprint}, tuning::{Tuning, TuningSpec}};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
    process::Command,
};

type Error = Box<dyn std::error::Error + Send + Sync>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol { Tcp, H2 }
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Mode { #[default] Dial, Accept }

#[derive(Clone)]
pub struct Settings {
    pub protocol: Protocol,
    pub mode: Mode,
    pub interface: String,
    pub transport_namespace: Option<String>,
    pub local_ip: IpAddr,
    pub dual_stack: bool,
    pub peer_ip: Option<IpAddr>,
    pub wire_port: u16,
    pub listen: Option<SocketAddr>,
    pub target: Option<SocketAddr>,
    pub dynamic: bool,
    pub socks_auth: Option<SocksAuth>,
    pub services: BTreeMap<String, Service>,
    pub forwards: BTreeMap<String, Forward>,
    pub tls: TlsConfig,
    pub client_permissions: Option<ClientPermissions>,
    pub manage_firewall: bool,
    pub max_connections: usize,
    pub tuning: Tuning,
    pub send_cache: Option<SendCache>,
    pub service_tuning: BTreeMap<String, Tuning>,
    pub forward_tuning: BTreeMap<String, Tuning>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileConfig {
    protocol: Protocol,
    #[serde(skip)]
    mode: Mode,
    peer: Option<IpAddr>,
    port: u16,
    interface: Option<String>,
    transport_namespace: Option<String>,
    local_ip: Option<IpAddr>,
    #[serde(skip)]
    services: BTreeMap<String, Service>,
    #[serde(skip)]
    forwards: BTreeMap<String, Forward>,
    tls: Option<TlsSpec>,
    #[serde(skip)]
    clients: Option<BTreeMap<String, ClientSpec>>,
    #[serde(default = "yes")]
    manage_firewall: bool,
    #[serde(default = "default_connections")]
    max_connections: usize,
    tuning: Option<TuningSpec>,
    send_cache: Option<SendCacheSpec>,
}

/// Optional endpoint-local SSD tier for the send buffer. Receive stays in RAM.
#[derive(Clone, Debug)]
pub struct SendCache {
    pub directory: PathBuf,
    pub hot_bytes: usize,
    pub block_bytes: usize,
    pub delay_ms: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SendCacheSpec {
    directory: PathBuf,
    hot_mib: Option<usize>,
    block_kib: Option<usize>,
    delay_ms: Option<u64>,
}
impl SendCacheSpec {
    fn resolve(self, base: &Path) -> Result<SendCache, Error> {
        let directory = base.join(self.directory);
        if !directory.is_dir() { return Err("send_cache.directory must be an existing directory".into()); }
        let hot_bytes = self.hot_mib.unwrap_or(16).checked_mul(1024*1024).ok_or("send_cache.hot_mib too large")?;
        let block_bytes = self.block_kib.unwrap_or(1024).checked_mul(1024).ok_or("send_cache.block_kib too large")?;
        if block_bytes == 0 || block_bytes % 4096 != 0 || hot_bytes < block_bytes || hot_bytes % block_bytes != 0 {
            return Err("send_cache requires a 4 KiB aligned block and a hot cache containing whole blocks".into());
        }
        Ok(SendCache { directory, hot_bytes, block_bytes, delay_ms: self.delay_ms.unwrap_or(10) })
    }
}
impl SendCache {
    fn validate(&self, tuning: Tuning) -> Result<(), Error> {
        if !tuning.experimental_traditional_sack || self.hot_bytes > tuning.buffers.tx_bytes()
            || tuning.buffers.tx_bytes() % 4096 != 0 {
            return Err("send_cache requires traditional SACK and a send buffer at least as large as the aligned hot cache".into());
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RootConfig {
    #[serde(default)]
    defaults: TuningSpec,
    #[serde(default)]
    peers: BTreeMap<String, FileConfig>,
    listen: Option<FileConfig>,
    #[serde(default)]
    services: BTreeMap<String, Service>,
    #[serde(default)]
    forwards: BTreeMap<String, Forward>,
    clients: Option<BTreeMap<String, ClientSpec>>,
}

/// A service publishes a real local backend. The dialing role registers
/// it over the already outbound transport; the accepting role serves it.
#[derive(Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Service {
    pub target: Option<SocketAddr>,
    #[serde(default)]
    pub dynamic: bool,
    #[serde(default)]
    pub peers: BTreeSet<String>,
    pub tuning: Option<TuningSpec>,
    pub reverse_pool: Option<usize>,
}

/// A forward is a local listener through which callers use a remote service.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Forward {
    pub listen: SocketAddr,
    pub peer: Option<String>,
    pub client: Option<String>,
    pub service: String,
    #[serde(default)]
    pub dynamic: bool,
    pub socks5: Option<SocksAuth>,
    pub tuning: Option<TuningSpec>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct TlsSpec {
    enabled: Option<bool>,
    ca: Option<PathBuf>,
    server_name: Option<String>,
    server_fingerprint: Option<Fingerprint>,
    cert: Option<PathBuf>,
    key: Option<PathBuf>,
    client_ca: Option<PathBuf>,
}
fn default_connections() -> usize { 8 }
fn yes() -> bool { true }

fn certificate_path(base: &Path, value: Option<&PathBuf>, field: &str) -> Result<String, Error> {
    let file = value.ok_or_else(|| format!("tls.{field} is required"))?;
    let path = if file.is_absolute() { file.clone() } else { base.join(file) };
    Ok(path.into_os_string().into_string().map_err(|_| "certificate path is not UTF-8")?)
}

impl TlsSpec {
    /// The presence of explicit legacy X.509 settings selects that mode;
    /// otherwise use mutually authenticated raw public keys by default.
    fn raw_public_keys(&self)->bool {
        self.enabled.unwrap_or(true) && (self.server_fingerprint.is_some() ||
            (self.ca.is_none() && self.cert.is_none() && self.client_ca.is_none() && self.server_name.is_none()))
    }
    fn build(&self, base: &Path, mode: Mode, protocol: Protocol, requires_mtls: bool,
        permissions:Option<&ClientPermissions>) -> Result<TlsConfig, Error> {
        let enabled = self.enabled.unwrap_or(true);
        if !enabled {
            if requires_mtls { return Err("dynamic CONNECT or client permissions require mutually authenticated TLS 1.3".into()); }
            if self.ca.is_some() || self.server_name.is_some() || self.cert.is_some()
                || self.key.is_some() || self.client_ca.is_some() || self.server_fingerprint.is_some() {
                return Err("TLS credentials supplied with tls.enabled=false".into());
            }
            return Ok(TlsConfig::Plain);
        }
        if self.raw_public_keys() {
            if self.ca.is_some() || self.server_name.is_some() || self.cert.is_some() || self.client_ca.is_some() {
                return Err("raw public key TLS cannot mix CA/cert/server_name fields with fingerprint mode".into());
            }
            let default_key=PathBuf::from("qtcp.key");
            let private_key=certificate_path(base,Some(self.key.as_ref().unwrap_or(&default_key)),"key")?;
            // Bootstrap local identity even if the remote pin is not yet
            // configured; missing trust still prevents any network setup.
            tls_config::rpk::ensure_key(&private_key)?;
            return match mode {
                Mode::Dial=>tls_config::rpk::dial(&private_key,self.server_fingerprint.ok_or("tls.server_fingerprint is required")?,protocol==Protocol::H2),
                Mode::Accept=>{
                    if self.server_fingerprint.is_some(){return Err("tls.server_fingerprint is dial-only".into());}
                    let pins=permissions.and_then(ClientPermissions::fingerprints)
                        .ok_or("raw public key accept requires explicit [clients.NAME] fingerprint permissions")?;
                    tls_config::rpk::accept(&private_key,pins,protocol==Protocol::H2)
                }
            };
        }
        let mut args = vec!["--tls".to_owned()];
        match mode {
            Mode::Dial => {
                if self.client_ca.is_some() { return Err("tls.client_ca is accept-only".into()); }
                args.push(certificate_path(base, self.ca.as_ref(), "ca")?);
                args.push(self.server_name.clone().ok_or("tls.server_name is required")?);
                if self.cert.is_some() || self.key.is_some() || requires_mtls {
                    args.push(certificate_path(base, self.cert.as_ref(), "cert")?);
                    args.push(certificate_path(base, self.key.as_ref(), "key")?);
                }
            }
            Mode::Accept => {
                if self.ca.is_some() || self.server_name.is_some() {
                    return Err("tls.ca and tls.server_name are dial-only; use tls.client_ca for client authentication".into());
                }
                args.push(certificate_path(base, self.cert.as_ref(), "cert")?);
                args.push(certificate_path(base, self.key.as_ref(), "key")?);
                if self.client_ca.is_some() || requires_mtls {
                    args.push(certificate_path(base, self.client_ca.as_ref(), "client_ca")?);
                }
            }
        }
        TlsConfig::parse(mode == Mode::Dial, &args, protocol == Protocol::H2)
    }
}

/// Use the OS's actual route lookup; overrides are useful for multihomed hosts.
/// No route, address, or interface is changed.
pub(super) fn route(peer: Option<IpAddr>, interface: Option<&str>, local: Option<IpAddr>) -> Result<(String, IpAddr), Error> {
    route_in_namespace(peer, interface, local, None)
}
fn route_in_namespace(peer: Option<IpAddr>, interface: Option<&str>, local: Option<IpAddr>, namespace: Option<&str>) -> Result<(String, IpAddr), Error> {
    if peer.is_none() && local.is_none_or(|ip| ip.is_unspecified()) {
        return Ok((interface.unwrap_or("").to_owned(), local.unwrap_or(Ipv4Addr::UNSPECIFIED.into())));
    }
    if let (Some(device), Some(source)) = (interface, local) {
        return Ok((device.to_owned(), source));
    }
    // A listener without a peer uses the default outbound interface. This
    // is a local route-table query, not a packet sent to the query address.
    let family_v6 = peer.or(local).is_some_and(|p| p.is_ipv6());
    let query = peer.unwrap_or(if family_v6 { "2606:4700:4700::1111".parse().unwrap() } else { Ipv4Addr::new(1, 1, 1, 1).into() });
    let mut command = Command::new("ip");
    if let Some(namespace) = namespace { command.args(["-n", namespace]); }
    command.args([if family_v6 { "-6" } else { "-4" }, "route", "get", &query.to_string()]);
    if let Some(source) = local { command.args(["from", &source.to_string()]); }
    if let Some(device) = interface { command.args(["oif", device]); }
    // Linux route policy may distinguish TCP and UDP.
    command.args(["ipproto", "tcp"]);
    let output = command.output().map_err(|e| io::Error::other(format!("route lookup requires iproute2: {e}")))?;
    if output.status.success() {
        return parse_route(&String::from_utf8(output.stdout)?, interface, local);
    }
    if peer.is_some() {
        return Err(format!("IP route to {query}: {}", String::from_utf8_lossy(&output.stderr).trim()).into());
    }
    // An isolated or directly connected listener may have no default route.
    // In that case a unique matching non-loopback IPv4 address is sufficient.
    let mut command = Command::new("ip");
    if let Some(namespace) = namespace { command.args(["-n", namespace]); }
    let result = command.args(["-o", if family_v6 { "-6" } else { "-4" }, "addr", "show", "scope", "global"]).output()?;
    if !result.status.success() { return Err("cannot enumerate local IP addresses".into()); }
    unique_local_address(&String::from_utf8(result.stdout)?, interface, local)
}

/// Choose an optional transmit accelerator for an unscoped listener without
/// changing its receive bind. RouteService independently checks every peer.
pub(super) fn native_listener_interface(local: IpAddr) -> Option<String> {
    let family = if local.is_ipv6() { "-6" } else { "-4" };
    let output = Command::new("ip").args([family, "route", "show", "default"]).output().ok()?;
    if !output.status.success() { return None; }
    let routes = String::from_utf8_lossy(&output.stdout);
    let words: Vec<_> = routes.split_whitespace().collect();
    let devs: BTreeSet<_> = words.windows(2).filter(|pair| pair[0] == "dev").map(|pair| pair[1]).collect();
    if devs.len() == 1 { return devs.first().map(|dev| (*dev).to_owned()); }
    if !devs.is_empty() { return None; }
    let output = Command::new("ip").args(["-o", family, "addr", "show", "scope", "global"]).output().ok()?;
    if !output.status.success() { return None; }
    let addrs = String::from_utf8_lossy(&output.stdout);
    let devs: BTreeSet<_> = addrs.lines().filter_map(|line| {
        let words: Vec<_> = line.split_whitespace().collect();
        if words.len() < 4 { return None; }
        let ip = words[3].split('/').next()?.parse::<IpAddr>().ok()?;
        if !local.is_unspecified() && local != ip { return None; }
        words[1].split('@').next()
    }).collect();
    if devs.len() == 1 { devs.first().map(|dev| (*dev).to_owned()) } else { None }
}

fn unique_local_address(out: &str, interface: Option<&str>, local: Option<IpAddr>) -> Result<(String, IpAddr), Error> {
    let mut candidates = Vec::new();
    for line in out.lines() {
        let words: Vec<_> = line.split_whitespace().collect();
        if words.len() < 4 || !matches!(words[2], "inet" | "inet6") { continue; }
        let name = words[1].split('@').next().unwrap_or(words[1]);
        let Some(ip) = words[3].split('/').next().and_then(|s| s.parse::<IpAddr>().ok()) else { continue; };
        if interface.is_some_and(|dev| dev != name) || local.is_some_and(|src| src != ip) { continue; }
        candidates.push((name.to_owned(), ip));
    }
    match candidates.len() {
        1 => Ok(candidates.pop().unwrap()),
        _ => Err("ambiguous listener interface/source; set interface and local_ip".into()),
    }
}
fn parse_route(out: &str, interface: Option<&str>, local: Option<IpAddr>) -> Result<(String, IpAddr), Error> {
    let words: Vec<_> = out.split_whitespace().collect();
    let field = |name| words.windows(2).find(|pair| pair[0] == name).map(|pair| pair[1]);
    let device = match interface.or_else(|| field("dev")) {
        Some(device) if !device.is_empty() => device.to_owned(),
        _ => return Err("route lookup did not return an interface; set interface and local_ip".into()),
    };
    let source = match local {
        Some(source) => source,
        None => field("src").ok_or("route lookup did not return a source IP address")?.parse()?,
    };
    Ok((device, source))
}

impl Service {
    fn validate(&self, mode: Mode, protocol: Protocol) -> Result<(), Error> {
        if self.reverse_pool == Some(0) || (mode == Mode::Accept && self.reverse_pool.is_some()) {
            return Err("reverse_pool must be positive and applies only to published dial services".into());
        }
        match (self.dynamic, self.target) {
            (false, Some(target)) if target.port() != 0 => Ok(()),
            (true, None) if mode == Mode::Accept && protocol == Protocol::H2 => Ok(()),
            (true, _) if mode == Mode::Dial => Err("published dial service requires a fixed target".into()),
            _ => Err("service requires a nonzero fixed target, or dynamic=true for an accept H2 service".into()),
        }
    }
}

impl Forward {
    fn validate(&self, mode: Mode, protocol: Protocol) -> Result<(), Error> {
        if self.listen.port() == 0 { return Err("forward listen port must be nonzero".into()); }
        if self.dynamic && (mode != Mode::Dial || protocol != Protocol::H2) {
            return Err("dynamic forward requires dial H2".into());
        }
        if self.socks5.is_some() && !self.dynamic { return Err("socks5 requires dynamic H2 forward".into()); }
        if let Some(auth) = &self.socks5 { auth.validate()?; }
        Ok(())
    }
}

impl FileConfig {
    fn dual_stack(&self) -> bool {
        self.mode==Mode::Accept && self.peer.is_none() && self.local_ip.is_none()
    }
    fn validate(&self) -> Result<(), Error> {
        if self.port == 0 || (super::qtcp_stream::FIRST..=super::qtcp_stream::LAST).contains(&self.port) {
            return Err("port must be nonzero and outside the qtcp local source-port pool".into());
        }
        if let Some(namespace) = &self.transport_namespace {
            super::network_namespace::validate_name(namespace)?;
            if self.interface.as_deref().is_none_or(str::is_empty) {
                return Err("transport_namespace requires an explicit veth interface".into());
            }
        }
        if !super::qtcp_stream::connection_admission::valid_connection_limit(
            self.mode==Mode::Dial || self.dual_stack(),self.max_connections,tokio::sync::Semaphore::MAX_PERMITS) {
            return Err("max_connections must be positive and fit the dial semaphore".into());
        }
        if self.mode == Mode::Dial && self.peer.is_none() { return Err("dial requires peer (server IP)".into()); }
        if self.peer.is_some_and(|peer| peer.is_unspecified() || self.local_ip.is_some_and(|local| local.is_ipv4() != peer.is_ipv4() || local.is_unspecified())) {
            return Err("peer and local_ip must have the same IP family and use concrete addresses".into());
        }
        if self.services.is_empty() && self.forwards.is_empty() {
            return Err("define at least one [services.NAME] or [forwards.NAME]".into());
        }
        for (name, service) in &self.services {
            services::validate_name(name)?;
            service.validate(self.mode, self.protocol).map_err(|e| format!("services.{name}: {e}"))?;
        }
        for (name, forward) in &self.forwards {
            services::validate_name(name)?;
            forward.validate(self.mode, self.protocol).map_err(|e| format!("forwards.{name}: {e}"))?;
        }
        if self.mode == Mode::Accept && self.clients.is_none()
            && (self.tls.as_ref().is_some_and(|tls| tls.client_ca.is_some())
                || self.has_dynamic() || !self.forwards.is_empty()) {
            return Err("client certificate authentication requires explicit [clients.NAME] permissions; use [clients] to deny all".into());
        }
        if self.mode == Mode::Dial && self.protocol == Protocol::Tcp {
            let standby = self.services.values()
                .try_fold(0usize, |sum, s| sum.checked_add(s.reverse_pool.unwrap_or(1)))
                .ok_or("reverse_pool sum overflow")?;
            if standby > self.max_connections || (standby == self.max_connections && !self.forwards.is_empty()) {
                return Err("TCP reverse_pool must fit max_connections, leaving capacity for configured forwards".into());
            }
        }
        if let Some(clients) = &self.clients {
            if self.mode != Mode::Accept { return Err("clients is accept-only".into()); }
            for (identity, client) in clients {
                services::validate_name(identity)?;
                for service in &client.services {
                    if !self.services.contains_key(service) {
                        return Err(format!("clients.{identity}.services references unknown published service {service}").into());
                    }
                }

            }
        }
        Ok(())
    }

    fn has_dynamic(&self) -> bool {
        self.services.values().any(|service| service.dynamic) || self.forwards.values().any(|forward| forward.dynamic)
    }
}

impl RootConfig {
    fn partition(self) -> Result<(Tuning, Vec<(String, FileConfig)>), Error> {
        let Self { defaults, mut peers, mut listen, services, forwards, clients } = self;
        let defaults = defaults.resolve(Tuning::default())?;
        if listen.is_none() && peers.is_empty() {
            return Err("define [listen] or at least one [peers.NAME]".into());
        }
        if listen.is_none() && clients.is_some() {
            return Err("clients requires [listen]".into());
        }
        for name in peers.keys() { services::validate_name(name)?; }
        for (name, service) in &services {
            services::validate_name(name)?;
            if service.peers.is_empty() && listen.is_none() {
                return Err(format!("services.{name}: specify peers to publish to when there is no listener").into());
            }
            if service.peers.is_empty() && (service.reverse_pool.is_some() || service.tuning.is_some()) {
                return Err(format!("services.{name}: tuning and reverse_pool apply only to outbound peers").into());
            }
            // A named client can access only services explicitly authorized
            // by its ACL. On an unauthenticated fixed listener, do not silently
            // expose services that were declared only for outbound peers.
            if let Some(endpoint) = listen.as_mut() {
                if clients.is_some() || service.peers.is_empty() {
                    let mut local = service.clone();
                    local.tuning = None;
                    local.reverse_pool = None;
                    endpoint.services.insert(name.clone(), local);
                }
            }
            for peer in &service.peers {
                let endpoint = peers.get_mut(peer)
                    .ok_or_else(|| format!("services.{name}: unknown peer {peer}"))?;
                endpoint.services.insert(name.clone(), service.clone());
            }
        }
        for (name, forward) in forwards {
            services::validate_name(&name)?;
            services::validate_name(&forward.service)?;
            match (&forward.peer, &forward.client) {
                (Some(peer), None) => {
                    let endpoint = peers.get_mut(peer)
                        .ok_or_else(|| format!("forwards.{name}: unknown peer {peer}"))?;
                    endpoint.forwards.insert(name, forward);
                }
                (None, Some(client)) => {
                    if !clients.as_ref().is_some_and(|clients| clients.contains_key(client)) {
                        return Err(format!("forwards.{name}: unknown client {client}").into());
                    }
                    let endpoint = listen.as_mut().ok_or("client forward requires [listen]")?;
                    endpoint.forwards.insert(name, forward);
                }
                _ => return Err(format!("forwards.{name}: specify exactly one peer or client").into()),
            }
        }
        let mut endpoints = Vec::new();
        if let Some(mut listen) = listen {
            listen.mode = Mode::Accept;
            listen.clients = clients;
            endpoints.push(("listen".into(), listen));
        }
        for (name, mut peer) in peers {
            peer.mode = Mode::Dial;
            endpoints.push((format!("peers.{name}"), peer));
        }
        Ok((defaults, endpoints))
    }
}

impl Settings {
    pub fn local_ips(&self) -> impl Iterator<Item=IpAddr> {
        std::iter::once(self.local_ip).chain(self.dual_stack.then_some(Ipv6Addr::UNSPECIFIED.into()))
    }
    /// Peers initiate qtcp connections. The optional local listener accepts
    /// them. Both roles can coexist in the same process without a mode flag.
    pub fn load_all(path: &Path) -> Result<Vec<(String, Self)>, Error> {
        let text = std::fs::read_to_string(path)?;
        let root: RootConfig = toml::from_str(&text)?;
        let base = path.parent().unwrap_or(Path::new("."));
        Self::from_root(root, base)
    }

    fn from_root(root: RootConfig, base: &Path) -> Result<Vec<(String, Self)>, Error> {
        let (defaults, endpoints) = root.partition()?;
        let mut groups = Vec::new();
        for (group, config) in endpoints {
            let settings = Self::from_config(config, base, defaults)
                .map_err(|e| format!("{group}: {e}"))?;
            groups.push((group, settings));
        }
        for (index, (name, a)) in groups.iter().enumerate() {
            for (other, b) in &groups[..index] {
                if a.transport_namespace == b.transport_namespace && a.mode == b.mode && a.local_ip.is_ipv4() == b.local_ip.is_ipv4() && (a.local_ip == b.local_ip || a.local_ip.is_unspecified() || b.local_ip.is_unspecified()) && (a.interface == b.interface || a.interface.is_empty() || b.interface.is_empty())
                    && a.wire_port == b.wire_port && (a.mode == Mode::Accept || a.peer_ip == b.peer_ip) {
                    return Err(format!("{name} conflicts with {other}; combine their named services in one peer configuration").into());
                }
            }
        }
        Ok(groups)
    }

    fn from_config(config: FileConfig, base: &Path, defaults: Tuning) -> Result<Self, Error> {
        config.validate()?;
        let dual_stack=config.dual_stack();
        let requires_mtls = config.has_dynamic() || config.clients.is_some() || match config.mode { Mode::Dial => !config.services.is_empty(), Mode::Accept => !config.forwards.is_empty() };
        let tls_spec=config.tls.unwrap_or_default();
        let client_permissions=config.clients.map(|clients|ClientPermissions::load(base,clients,tls_spec.raw_public_keys())).transpose()?;
        let tls=tls_spec.build(base,config.mode,config.protocol,requires_mtls,client_permissions.as_ref())?;
        let (interface, local_ip) = route_in_namespace(config.peer, config.interface.as_deref(), config.local_ip, config.transport_namespace.as_deref())?;
        if Some(local_ip) == config.peer { return Err("qtcp endpoints must use distinct IP addresses".into()); }
        let tuning = config.tuning.unwrap_or_default().resolve(defaults)?;
        tuning.validate_endpoint()?;
        let send_cache = config.send_cache.map(|cache|cache.resolve(base)).transpose()?;
        if let Some(cache) = &send_cache { cache.validate(tuning)?; }
        let resolve = |path: &str, spec: Option<TuningSpec>| -> Result<Tuning, Error> {
            if config.mode == Mode::Accept && spec.is_some() {
                return Err(format!("{path}.tuning: accept tuning belongs to the shared listener").into());
            }
            let effective = spec.unwrap_or_default().resolve(tuning).map_err(|e| format!("{path}.tuning: {e}"))?;
            if effective.fec_enabled != tuning.fec_enabled || effective.fec_key != tuning.fec_key
                || effective.experimental_traditional_sack != tuning.experimental_traditional_sack
                || effective.native_gso != tuning.native_gso {
                return Err(format!("{path}.tuning: FEC key, enabled mode, SACK contract and native_gso belong to the peer endpoint").into());
            }
            effective.validate_endpoint()?;
            if let Some(cache) = &send_cache { cache.validate(effective)?; }
            Ok(effective)
        };
        let service_tuning = config.services.iter().map(|(name, service)| {
            Ok((name.clone(), resolve(&format!("services.{name}"), service.tuning)?))
        }).collect::<Result<BTreeMap<_, _>, Error>>()?;
        let forward_tuning = config.forwards.iter().map(|(name, forward)| {
            Ok((name.clone(), resolve(&format!("forwards.{name}"), forward.tuning)?))
        }).collect::<Result<BTreeMap<_, _>, Error>>()?;
        if config.mode == Mode::Dial && config.protocol == Protocol::H2 {
            let mut profiles = Vec::new();
            for effective in service_tuning.values().chain(forward_tuning.values()) {
                if !profiles.contains(effective) { profiles.push(*effective); }
            }
            if profiles.len() > config.max_connections {
                return Err("H2 distinct service tuning profiles exceed max_connections".into());
            }
        }
        Ok(Self {
            protocol: config.protocol, mode: config.mode, interface, transport_namespace: config.transport_namespace, local_ip, dual_stack, peer_ip: config.peer,
            wire_port: config.port, listen: None, target: None, dynamic: false,
            socks_auth: None, services: config.services, forwards: config.forwards, tls, client_permissions, manage_firewall: config.manage_firewall,
            max_connections: config.max_connections, tuning, send_cache, service_tuning, forward_tuning,
        })
    }
    /// Preserve the original explicit invocation for existing deployments.
    pub fn legacy(args: &[String]) -> Result<Self, Error> {
        let [protocol, mode, interface, local_ip, peer_ip, wire_port, app, extra @ ..] = args else {
            return Err("use qtcp_tunnel -c config.toml; see examples/TUNNELS.md".into());
        };
        let protocol = match protocol.as_str() { "tcp" => Protocol::Tcp, "h2" => Protocol::H2, _ => return Err("expected tcp or h2".into()) };
        let mode = match mode.as_str() { "dial" => Mode::Dial, "accept" => Mode::Accept, _ => return Err("expected dial or accept".into()) };
        // Positional mode has no identity/permission table. Do not let it
        // bypass the named-client requirement by trusting an entire CA.
        let cert_args = if extra.first().is_some_and(|arg| arg == "--tls") { &extra[1..] } else { extra };
        if mode == Mode::Accept && cert_args.len() == 3 {
            return Err("mTLS accept requires TOML [clients.NAME] permissions".into());
        }
        let tls = TlsConfig::parse(mode == Mode::Dial, extra, protocol == Protocol::H2)?;
        let app: SocketAddr = app.parse()?;
        if !app.ip().is_loopback() || app.port() == 0 { return Err("legacy invocation requires loopback app endpoint; use TOML for other endpoints".into()); }
        let fixed_bps = std::env::var("QTCP_BRUTAL_BPS").ok().map(|s| s.parse::<u64>()).transpose()?;
        Ok(Self {
            protocol, mode, interface: interface.clone(), transport_namespace: None, local_ip: local_ip.parse()?, dual_stack:false,
            peer_ip: Some(peer_ip.parse()?), wire_port: wire_port.parse()?,
            listen: (mode == Mode::Dial).then_some(app), target: (mode == Mode::Accept).then_some(app),
            dynamic: false, socks_auth: None, services: BTreeMap::new(), forwards: BTreeMap::new(), tls, client_permissions: None, manage_firewall: false,
            max_connections: default_connections(), tuning: Tuning { fixed_bps, fec_enabled: false, ..Tuning::default() }, send_cache: None, service_tuning: BTreeMap::new(), forward_tuning: BTreeMap::new(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root(text: &str) -> RootConfig { toml::from_str(text).unwrap() }
    fn endpoint(text: &str, name: &str) -> FileConfig {
        root(text).partition().unwrap().1.into_iter().find(|(group, _)| group == name).unwrap().1
    }

    #[test]
    fn shipped_examples_use_the_same_flat_schema() {
        let server = root(include_str!("configs/server.toml"));
        let client = root(include_str!("configs/client.toml"));
        // The shipped client uses the NAS identity from the server template.
        // It may connect to another server configured with that same template.
        let nas = &server.clients.as_ref().unwrap()["nas"];
        for peer in client.peers.values() {
            assert!(nas.fingerprint.is_some());
            assert!(peer.tls.as_ref().unwrap().server_fingerprint.is_some());
            assert!(peer.tls.as_ref().unwrap().key.is_none());
        }
        for forward in client.forwards.values() {
            assert!(nas.services.contains(&forward.service));
            assert!(server.services.contains_key(&forward.service));
        }
        for forward in server.forwards.values() {
            assert_eq!(forward.client.as_deref(), Some("nas"));
            for peer in client.peers.keys() {
                assert!(client.services[&forward.service].peers.contains(peer));
            }
        }
        for (example, expected_endpoints) in [(server, 1), (client, 2)] {
            let (_, endpoints) = example.partition().unwrap();
            assert_eq!(endpoints.len(), expected_endpoints);
            for (_, endpoint) in endpoints {
                assert!(endpoint.validate().is_ok());
                assert!(endpoint.send_cache.is_none(), "shipped endpoints must default to RAM");
            }
        }
    }

    #[test]
    fn outbound_publication_does_not_open_an_unauthenticated_listener() {
        let config = r#"
[listen]
protocol="tcp"
port=41000
[peers.remote]
protocol="tcp"
port=42000
peer="192.0.2.1"
[services.public]
target="127.0.0.1:80"
[services.private]
target="127.0.0.1:22"
peers=["remote"]
"#;
        let (_, endpoints) = root(config).partition().unwrap();
        assert!(endpoints[0].1.services.contains_key("public"));
        assert!(!endpoints[0].1.services.contains_key("private"));
        assert!(endpoints[1].1.services.contains_key("private"));
        assert!(!endpoints[1].1.services.contains_key("public"));
    }

    #[test]
    fn flat_registry_and_multiple_peer_roles_are_independent() {
        let parsed = root(r#"
[defaults]
fec_enabled=false
[listen]
protocol="tcp"
port=41000
interface="test"
local_ip="192.0.2.2"
[listen.tls]
enabled=false

[peers.one]
protocol="tcp"
port=41000
peer="192.0.2.1"
interface="test"
local_ip="192.0.2.2"
[peers.one.tls]
enabled=false

[peers.two]
protocol="tcp"
port=42000
peer="198.51.100.1"
interface="test"
local_ip="192.0.2.2"
[peers.two.tls]
enabled=false

[services.web]
target="127.0.0.1:80"

[forwards.web_a]
peer="one"
service="web"
listen="127.0.0.1:8080"

[forwards.web_b]
peer="two"
service="web"
listen="127.0.0.1:8081"
"#);
        let configs = Settings::from_root(parsed, Path::new(".")).unwrap();
        assert_eq!(configs.len(), 3);
        assert!(configs.iter().all(|(_, endpoint)| endpoint.send_cache.is_none()));
        assert_eq!(configs[0].0, "listen");
        assert_eq!(configs[0].1.mode, Mode::Accept);
        assert_eq!(configs[1].0, "peers.one");
        assert_eq!(configs[1].1.mode, Mode::Dial);
        assert_eq!(configs[2].1.wire_port, 42000);
        assert_ne!(configs[1].1.peer_ip, configs[2].1.peer_ip);
        assert_eq!(configs[1].1.forwards["web_a"].service, "web");
        assert_eq!(configs[2].1.forwards["web_b"].service, "web");
        assert!(Settings::from_root(root(""), Path::new(".")).is_err());
        // There is only one public schema, no nesting or implicit mode.
        assert!(toml::from_str::<RootConfig>("[peers.one]\nmode='dial'\nprotocol='tcp'\nport=1").is_err());
        assert!(toml::from_str::<RootConfig>("[listen]\nprotocol='tcp'\nport=1\n[listen.services.web]\ntarget='127.0.0.1:80'").is_err());
        assert!(toml::from_str::<RootConfig>("[connections.one]\nprotocol='tcp'").is_err());
    }

    #[test]
    fn named_services_share_transport_and_can_mix_fixed_and_dynamic_h2() {
        let parsed = endpoint(r#"
[listen]
protocol="h2"
port=41000
[services.web]
target="127.0.0.1:8080"
[services."出站"]
dynamic=true
[clients.demo]
cert="client.pem"
services=["web","出站"]
"#, "listen");
        assert!(parsed.validate().is_ok());
        assert!(parsed.has_dynamic());
        assert!(toml::from_str::<RootConfig>("[services.web]\nlisten='127.0.0.1:80'").is_err());
    }

    #[test]
    fn tuning_inherits_and_accept_rejects_scope() {
        let parsed = root(r#"
[defaults]
fec_enabled=false
rate_mbps=250
receive_mib=32
[peers.main]
protocol="tcp"
port=41000
peer="192.0.2.1"
interface="test"
local_ip="192.0.2.2"
[peers.main.tls]
enabled=false
[peers.main.tuning]
window_gain=3.0
[forwards.web]
peer="main"
service="web"
listen="127.0.0.1:8080"
[forwards.web.tuning]
rate_mbps="auto"
send_mib=16
[forwards.ssh]
peer="main"
service="ssh"
listen="127.0.0.1:8081"
"#);
        let configs = Settings::from_root(parsed, Path::new(".")).unwrap();
        let config = &configs[0].1;
        assert_eq!(config.tuning.fixed_bps, Some(250_000_000));
        assert_eq!(config.forward_tuning["web"].fixed_bps, None);
        assert_eq!(config.forward_tuning["web"].buffers.tx_bytes(), 16*1024*1024);
        assert_eq!(config.forward_tuning["web"].buffers.rx_bytes(), 32*1024*1024);
        assert_eq!(config.forward_tuning["web"].brutal.window_gain_tenths, 30);
        assert_eq!(config.forward_tuning["ssh"], config.tuning);
        assert!(root(r#"
[listen]
protocol="tcp"
port=41000
[services.web]
target="127.0.0.1:8080"
[services.web.tuning]
rate_mbps=40
"#).partition().is_err());
    }

    #[cfg(feature="repair-fec-experiment")]
    #[test]
    fn fec_key_is_required_and_inherits_at_endpoint_scope() {
        let config = r#"
[listen]
protocol="tcp"
port=41000
interface="test"
local_ip="192.0.2.2"
[listen.tls]
enabled=false
[services.web]
target="127.0.0.1:8080"
"#;
        if std::env::var_os("QTCP_LAB_FEC_KEY").is_none() {
            assert!(Settings::from_root(root(config),Path::new(".")).is_err());
        }
        let valid=format!("[defaults]\nfec_key=\"{}\"\n{config}","ab".repeat(32));
        let groups=Settings::from_root(root(&valid),Path::new(".")).unwrap();
        assert!(groups[0].1.tuning.configured_fec());
        assert!(groups[0].1.send_cache.is_none(), "FEC must not implicitly select disk storage");
        assert_eq!(groups[0].1.tuning.fec_success_probability(),0.9999);
    }

    #[test]
    fn send_cache_geometry_is_validated_before_opening_devices() {
        let good: SendCacheSpec=toml::from_str("directory=\".\"").unwrap();
        let cache=good.resolve(Path::new(".")).unwrap();
        assert_eq!(cache.hot_bytes,16*1024*1024);
        assert_eq!(cache.block_bytes,1024*1024);
        assert_eq!(cache.delay_ms,10);
        assert!(cache.validate(Tuning::default()).is_ok());
        let bad: SendCacheSpec=toml::from_str("directory=\".\"\nblock_kib=3").unwrap();
        assert!(bad.resolve(Path::new(".")).is_err());
        let too_big: SendCacheSpec=toml::from_str("directory=\".\"\nhot_mib=512").unwrap();
        assert!(too_big.resolve(Path::new(".")).unwrap().validate(Tuning::default()).is_err());
    }

    #[test]
    fn dial_connection_limit_cannot_panic_semaphore_constructor() {
        let mut endpoint=endpoint(r#"
[peers.primary]
protocol="tcp"
port=41000
peer="192.0.2.1"
[forwards.web]
peer="primary"
service="web"
listen="127.0.0.1:8080"
"#,"peers.primary");
        endpoint.max_connections=tokio::sync::Semaphore::MAX_PERMITS;
        assert!(endpoint.validate().is_ok());
        endpoint.max_connections=tokio::sync::Semaphore::MAX_PERMITS+1;
        assert!(endpoint.validate().is_err());
        endpoint.max_connections=0;
        assert!(endpoint.validate().is_err());
    }

    #[test]
    fn explicit_client_forward_and_peer_publication() {
        let spec = r#"
[listen]
protocol="tcp"
port=41000
[forwards.home]
client="a"
service="ssh"
listen="127.0.0.1:10022"
"#;
        assert!(root(spec).partition().is_err());
        let with_acl = endpoint(&format!("{spec}\n[clients.a]\ncert='client.pem'"), "listen");
        assert!(with_acl.validate().is_ok());
        let wrong = format!("{spec}\n[clients.a]\ncert='client.pem'\nservices=['home']");
        assert!(endpoint(&wrong, "listen").validate().is_err());
        let dial = endpoint(r#"
[peers.primary]
protocol="tcp"
port=41000
peer="192.0.2.1"
max_connections=2
[services.home]
target="127.0.0.1:22"
peers=["primary"]
[forwards.web]
peer="primary"
service="web"
listen="127.0.0.1:8080"
"#, "peers.primary");
        assert!(dial.validate().is_ok());
        assert!(dial.services.contains_key("home"));
        assert!(root(r#"
[peers.primary]
protocol="tcp"
port=41000
peer="192.0.2.1"
[services.home]
target="127.0.0.1:22"
"#).partition().is_err()); // implicit publication prohibited
        assert!(root(r#"
[peers.primary]
protocol="tcp"
port=41000
peer="192.0.2.1"
[forwards.web]
peer="missing"
service="web"
listen="127.0.0.1:8080"
"#).partition().is_err());
        assert!(root(r#"
[listen]
protocol="tcp"
port=41000
[clients.a]
cert="client.pem"
[forwards.home]
client="a"
peer="primary"
service="web"
listen="127.0.0.1:8080"
"#).partition().is_err());
        assert!(toml::from_str::<RootConfig>("[services.home]\nreverse=true\ntarget='127.0.0.1:22'").is_err());
    }

    #[test]
    fn client_permissions_require_named_accept_services_and_tls() {
        let server = r#"
[listen]
protocol="tcp"
port=41000
[services.web]
target="127.0.0.1:8080"
[clients.workstation]
cert="workstation.pem"
services=["web"]
"#;
        let config = endpoint(server, "listen");
        assert!(config.validate().is_ok());
        assert!(config.clients.is_some());
        assert!(TlsSpec::default().build(&tls_config::rpk::TestDir::new().0, Mode::Accept, Protocol::Tcp, true,None).is_err());
        let unknown = endpoint(&server.replace(r#"["web"]"#, r#"["unknown"]"#), "listen");
        assert!(unknown.validate().is_err());
        assert!(root("[clients.a]\ncert='client.pem'").partition().is_err());
    }

    #[test]
    fn certificate_authentication_never_grants_ca_wide_access() {
        let ca_only = r#"
[listen]
protocol="tcp"
port=41000
[listen.tls]
cert="server.pem"
key="server.key"
client_ca="ca.pem"
[services.web]
target="127.0.0.1:8080"
"#;
        assert!(endpoint(ca_only, "listen").validate().is_err());
        let named = endpoint(&format!("{ca_only}\n[clients.workstation]\ncert='client.pem'"), "listen");
        assert!(named.validate().is_ok());
        assert!(named.clients.as_ref().unwrap()["workstation"].services.is_empty());
        assert!(endpoint(&format!("{ca_only}\n[clients]"), "listen").validate().is_ok());
        let dynamic = r#"
[listen]
protocol="h2"
port=41000
[services.proxy]
dynamic=true
"#;
        assert!(endpoint(dynamic, "listen").validate().is_err());
        let old_cli = ["tcp", "accept", "test", "192.0.2.1", "192.0.2.2", "41000",
            "127.0.0.1:8080", "--tls", "server.pem", "server.key", "ca.pem"].map(str::to_owned);
        assert!(Settings::legacy(&old_cli).is_err());
    }

    #[test]
    fn port_is_explicit() {
        let config = "[listen]\nprotocol='tcp'\n[services.web]\ntarget='127.0.0.1:80'";
        assert!(toml::from_str::<RootConfig>(config).is_err());
        let explicit = config.replace("protocol='tcp'", "protocol='tcp'\nport=23456");
        let explicit = endpoint(&explicit, "listen");
        assert_eq!(explicit.port, 23456);
        assert!(explicit.validate().is_ok());
    }

    #[test]
    fn route_lookup_parses_gateway_and_direct_route() {
        assert_eq!(parse_route("192.0.2.1 via 192.0.2.254 dev eth0 src 192.0.2.2 uid 0\n cache", None, None).unwrap(), ("eth0".into(), "192.0.2.2".parse().unwrap()));
        assert_eq!(parse_route("192.0.2.1 from 192.0.2.2 dev eth0 uid 0", None, Some("192.0.2.2".parse().unwrap())).unwrap().0, "eth0");
        assert_eq!(parse_route("2001:db8::2 via fe80::1 dev eth0 src 2001:db8::1", None, None).unwrap(), ("eth0".into(), "2001:db8::1".parse().unwrap()));
    }

    #[test]
    fn omitted_listener_address_is_dual_stack_and_explicit_family_is_respected() {
        let config="[defaults]\nfec_enabled=false\n[listen]\nprotocol='tcp'\nport=41000\n[listen.tls]\nenabled=false\n[services.web]\ntarget='127.0.0.1:80'";
        let groups=Settings::from_root(root(config),Path::new(".")).unwrap();
        assert!(groups[0].1.dual_stack);
        assert_eq!(groups[0].1.local_ips().collect::<Vec<_>>(),vec![IpAddr::V4(Ipv4Addr::UNSPECIFIED),IpAddr::V6(Ipv6Addr::UNSPECIFIED)]);
        let v6=config.replace("port=41000","port=41000\nlocal_ip='::'");
        let groups=Settings::from_root(root(&v6),Path::new(".")).unwrap();
        assert!(!groups[0].1.dual_stack);
        assert_eq!(groups[0].1.local_ips().collect::<Vec<_>>(),vec![IpAddr::V6(Ipv6Addr::UNSPECIFIED)]);
        let v4=config.replace("port=41000","port=41000\nlocal_ip='0.0.0.0'");
        let groups=Settings::from_root(root(&v4),Path::new(".")).unwrap();
        assert!(!groups[0].1.dual_stack);
        assert_eq!(groups[0].1.local_ips().collect::<Vec<_>>(),vec![IpAddr::V4(Ipv4Addr::UNSPECIFIED)]);
    }

    #[test]
    fn raw_tls_default_identity_is_shared_and_missing_peer_pin_fails_closed() {
        use tls_config::rpk::{TestDir, fingerprint_file};
        let dir=TestDir::new();
        let base=&dir.0;
        let path=base.join("qtcp.key");
        let key=path.to_str().unwrap();
        assert!(TlsSpec::default().build(base,Mode::Dial,Protocol::Tcp,false,None).is_err());
        let fp=fingerprint_file(key).unwrap();
        let spec:TlsSpec=toml::from_str(&format!("server_fingerprint='{fp}'")).unwrap();
        for protocol in [Protocol::Tcp,Protocol::H2] {
            assert!(matches!(spec.build(base,Mode::Dial,protocol,false,None).unwrap(),TlsConfig::Dial(..)));
            assert_eq!(fingerprint_file(key).unwrap(),fp);
        }
        let override_spec:TlsSpec=toml::from_str(&format!("server_fingerprint='{fp}'\nkey='other.key'")).unwrap();
        assert!(override_spec.build(base,Mode::Dial,Protocol::Tcp,false,None).is_ok());
        let other=fingerprint_file(base.join("other.key").to_str().unwrap()).unwrap();
        assert_ne!(other,fp);
        assert_eq!(fingerprint_file(key).unwrap(),fp);
        // Explicit plaintext or legacy X.509 never creates an RPK identity.
        let empty=TestDir::new();
        let disabled:TlsSpec=toml::from_str("enabled=false").unwrap();
        assert!(matches!(disabled.build(&empty.0,Mode::Dial,Protocol::Tcp,false,None).unwrap(),TlsConfig::Plain));
        assert!(!empty.0.join("qtcp.key").exists());
        let legacy:TlsSpec=toml::from_str("ca='missing.pem'\nserver_name='example.invalid'").unwrap();
        assert!(legacy.build(&empty.0,Mode::Dial,Protocol::Tcp,false,None).is_err());
        assert!(!empty.0.join("qtcp.key").exists());
    }

    #[test]
    fn tcp_tls_defaults_to_enabled_and_plaintext_requires_explicit_opt_out() {
        for mode in [Mode::Accept,Mode::Dial] {
            assert!(TlsSpec::default().build(&tls_config::rpk::TestDir::new().0, mode, Protocol::Tcp, false,None).is_err());
            assert!(matches!(TlsSpec{enabled:Some(false),..Default::default()}.build(Path::new("."), mode, Protocol::Tcp, false,None).unwrap(),TlsConfig::Plain));
        }
        assert!(TlsConfig::parse(true,&[],false).is_err());
        assert!(matches!(TlsConfig::parse(true,&["--plaintext".into()],false).unwrap(),TlsConfig::Plain));
    }

    #[test]
    fn wildcard_accept_does_not_require_a_peer_and_handles_isolated_route() {
        let server = endpoint("[listen]\nprotocol='tcp'\nport=41000\n[services.web]\ntarget='127.0.0.1:80'", "listen");
        assert!(server.validate().is_ok());
        assert!(server.peer.is_none());
        assert_eq!(route(None, None, None).unwrap(), (String::new(), "0.0.0.0".parse().unwrap()));
        assert_eq!(route(None, None, Some("::".parse().unwrap())).unwrap(), (String::new(), "::".parse().unwrap()));
        let client = endpoint("[peers.main]\nprotocol='tcp'\nport=41000\n[forwards.web]\npeer='main'\nservice='web'\nlisten='127.0.0.1:80'", "peers.main");
        assert!(client.validate().is_err());
        let one = "2: veth0@if3 inet 192.0.2.1/30 scope global veth0";
        assert_eq!(unique_local_address(one, None, None).unwrap(), ("veth0".into(), "192.0.2.1".parse().unwrap()));
        let two = format!("{one}\n4: eth1 inet 198.51.100.2/24 scope global eth1");
        assert!(unique_local_address(&two, None, None).is_err());
        assert_eq!(unique_local_address(&two, Some("eth1"), None).unwrap().0, "eth1");
    }

    #[test]
    fn dynamic_mode_allows_local_no_auth_but_requires_tunnel_authentication() {
        let client = endpoint(r#"
[peers.main]
protocol="h2"
port=41000
peer="192.0.2.1"
[forwards.proxy]
peer="main"
service="proxy"
listen="0.0.0.0:1080"
dynamic=true
"#, "peers.main");
        assert!(client.validate().is_ok());
        assert!(TlsSpec::default().build(&tls_config::rpk::TestDir::new().0, Mode::Dial, Protocol::H2, true,None).is_err());
        let peer = endpoint(r#"
[listen]
protocol="h2"
port=41000
[services.proxy]
dynamic=true
target="127.0.0.1:8080"
"#, "listen");
        assert!(peer.validate().is_err());
        assert!(TlsSpec::default().build(&tls_config::rpk::TestDir::new().0, Mode::Accept, Protocol::H2, true,None).is_err());
    }
}
