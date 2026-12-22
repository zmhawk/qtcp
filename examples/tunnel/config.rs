//! Configuration belongs to the example, not the TCP protocol core.
use super::{permissions::{ClientPermissions, ClientSpec}, services, socks5::SocksAuth, tls_config::TlsConfig, tuning::{Tuning, TuningSpec}};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    io,
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    process::Command,
};

type Error = Box<dyn std::error::Error + Send + Sync>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol { Tcp, H2 }
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode { Dial, Accept }

pub struct Settings {
    pub protocol: Protocol,
    pub mode: Mode,
    pub interface: String,
    pub local_ip: Ipv4Addr,
    pub peer_ip: Option<Ipv4Addr>,
    pub wire_port: u16,
    pub listen: Option<SocketAddr>,
    pub target: Option<SocketAddr>,
    pub dynamic: bool,
    pub socks_auth: Option<SocksAuth>,
    pub services: BTreeMap<String, Service>,
    pub tls: TlsConfig,
    pub client_permissions: Option<ClientPermissions>,
    pub manage_firewall: bool,
    pub max_connections: usize,
    pub tuning: Tuning,
    pub service_tuning: BTreeMap<String, Tuning>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileConfig {
    protocol: Protocol,
    mode: Mode,
    peer: Option<Ipv4Addr>,
    #[serde(default = "default_port")]
    port: u16,
    interface: Option<String>,
    local_ip: Option<Ipv4Addr>,
    listen: Option<SocketAddr>,
    target: Option<SocketAddr>,
    #[serde(default)]
    dynamic: bool,
    socks5: Option<SocksAuth>,
    #[serde(default)]
    services: BTreeMap<String, Service>,
    tls: Option<TlsSpec>,
    clients: Option<BTreeMap<String, ClientSpec>>,
    #[serde(default = "yes")]
    manage_firewall: bool,
    #[serde(default = "default_connections")]
    max_connections: usize,
    tuning: Option<TuningSpec>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MultiFileConfig {
    connections: BTreeMap<String, FileConfig>,
}

#[derive(Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Service {
    pub listen: Option<SocketAddr>,
    pub target: Option<SocketAddr>,
    #[serde(default)]
    pub dynamic: bool,
    pub socks5: Option<SocksAuth>,
    pub tuning: Option<TuningSpec>,
    #[serde(default)]
    pub reverse: bool,
    pub reverse_pool: Option<usize>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct TlsSpec {
    enabled: Option<bool>,
    ca: Option<PathBuf>,
    server_name: Option<String>,
    cert: Option<PathBuf>,
    key: Option<PathBuf>,
    client_ca: Option<PathBuf>,
}
fn default_port() -> u16 { 41000 }
fn default_connections() -> usize { 8 }
fn yes() -> bool { true }

fn certificate_path(base: &Path, value: Option<&PathBuf>, field: &str) -> Result<String, Error> {
    let file = value.ok_or_else(|| format!("tls.{field} is required"))?;
    let path = if file.is_absolute() { file.clone() } else { base.join(file) };
    Ok(path.into_os_string().into_string().map_err(|_| "certificate path is not UTF-8")?)
}

impl TlsSpec {
    fn build(&self, base: &Path, mode: Mode, protocol: Protocol, requires_mtls: bool) -> Result<TlsConfig, Error> {
        let enabled = self.enabled.unwrap_or(protocol == Protocol::H2 ||
            self.cert.is_some() || self.key.is_some() || self.ca.is_some());
        if !enabled {
            if requires_mtls { return Err("dynamic CONNECT or client permissions require mutually authenticated TLS 1.3".into()); }
            if self.ca.is_some() || self.server_name.is_some() || self.cert.is_some()
                || self.key.is_some() || self.client_ca.is_some() {
                return Err("TLS credentials supplied with tls.enabled=false".into());
            }
            return TlsConfig::parse(mode == Mode::Dial,
                &if protocol == Protocol::H2 { vec!["--h2c".to_owned()] } else { vec![] },
                protocol == Protocol::H2);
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
fn route(peer: Option<Ipv4Addr>, interface: Option<&str>, local: Option<Ipv4Addr>) -> Result<(String, Ipv4Addr), Error> {
    if let (Some(device), Some(source)) = (interface, local) {
        return Ok((device.to_owned(), source));
    }
    // A listener without a peer uses the default outbound interface. This
    // is a local route-table query, not a packet sent to the query address.
    let query = peer.unwrap_or(Ipv4Addr::new(1, 1, 1, 1));
    let mut command = Command::new("ip");
    command.args(["-4", "route", "get", &query.to_string()]);
    if let Some(source) = local { command.args(["from", &source.to_string()]); }
    if let Some(device) = interface { command.args(["oif", device]); }
    // Linux route policy may distinguish TCP and UDP.
    command.args(["ipproto", "tcp"]);
    let output = command.output().map_err(|e| io::Error::other(format!("route lookup requires iproute2: {e}")))?;
    if output.status.success() {
        return parse_route(&String::from_utf8(output.stdout)?, interface, local);
    }
    if peer.is_some() {
        return Err(format!("IPv4 route to {query}: {}", String::from_utf8_lossy(&output.stderr).trim()).into());
    }
    // An isolated or directly connected listener may have no default route.
    // In that case a unique matching non-loopback IPv4 address is sufficient.
    let result = Command::new("ip").args(["-o", "-4", "addr", "show", "scope", "global"]).output()?;
    if !result.status.success() { return Err("cannot enumerate local IPv4 addresses".into()); }
    unique_local_address(&String::from_utf8(result.stdout)?, interface, local)
}

fn unique_local_address(out: &str, interface: Option<&str>, local: Option<Ipv4Addr>) -> Result<(String, Ipv4Addr), Error> {
    let mut candidates = Vec::new();
    for line in out.lines() {
        let words: Vec<_> = line.split_whitespace().collect();
        if words.len() < 4 || words[2] != "inet" { continue; }
        let name = words[1].split('@').next().unwrap_or(words[1]);
        let Some(ip) = words[3].split('/').next().and_then(|s| s.parse::<Ipv4Addr>().ok()) else { continue; };
        if interface.is_some_and(|dev| dev != name) || local.is_some_and(|src| src != ip) { continue; }
        candidates.push((name.to_owned(), ip));
    }
    match candidates.len() {
        1 => Ok(candidates.pop().unwrap()),
        _ => Err("ambiguous listener interface/source; set interface and local_ip".into()),
    }
}
fn parse_route(out: &str, interface: Option<&str>, local: Option<Ipv4Addr>) -> Result<(String, Ipv4Addr), Error> {
    let words: Vec<_> = out.split_whitespace().collect();
    let field = |name| words.windows(2).find(|pair| pair[0] == name).map(|pair| pair[1]);
    let device = match interface.or_else(|| field("dev")) {
        Some(device) if !device.is_empty() => device.to_owned(),
        _ => return Err("route lookup did not return an interface; set interface and local_ip".into()),
    };
    let source = match local {
        Some(source) => source,
        None => field("src").ok_or("route lookup did not return a source IPv4 address")?.parse()?,
    };
    Ok((device, source))
}

impl Service {
    fn validate(&self, mode: Mode, protocol: Protocol) -> Result<(), Error> {
        if self.reverse {
            if self.dynamic || self.socks5.is_some() { return Err("reverse service requires fixed mapping, not dynamic or socks5".into()); }
            if self.reverse_pool == Some(0) || (mode == Mode::Accept && self.reverse_pool.is_some()) {
                return Err("reverse_pool must be positive and is dial-only".into());
            }
            match mode {
                Mode::Dial if self.listen.is_none() && self.target.is_some_and(|addr| addr.port() != 0) => return Ok(()),
                Mode::Accept if self.target.is_none() && self.listen.is_some_and(|addr| addr.port() != 0) => return Ok(()),
                Mode::Dial => return Err("reverse dial service needs target, not listen".into()),
                Mode::Accept => return Err("reverse accept service needs listen, not target".into()),
            }
        }
        if self.reverse_pool.is_some() { return Err("reverse_pool requires reverse=true".into()); }
        if self.dynamic && protocol != Protocol::H2 { return Err("dynamic=true requires h2".into()); }
        match mode {
            Mode::Dial => {
                let listen = self.listen.ok_or("dial service requires listen")?;
                if listen.port() == 0 || self.target.is_some() {
                    return Err("dial service requires a nonzero listen port, not target".into());
                }
                if self.dynamic && !listen.ip().is_loopback() && self.socks5.is_none() {
                    return Err("non-loopback SOCKS5 listener requires username and password".into());
                }
                if self.socks5.is_some() && !self.dynamic { return Err("socks5 only applies to dynamic H2 dial".into()); }
            }
            Mode::Accept => {
                if self.listen.is_some() || self.socks5.is_some() {
                    return Err("accept service does not take listen or socks5".into());
                }
                match (self.dynamic, self.target) {
                    (true, None) => {},
                    (false, Some(target)) if target.port() != 0 => {},
                    _ => return Err("accept service requires either dynamic=true or a nonzero fixed target, not both".into()),
                }
            }
        }
        if let Some(auth) = &self.socks5 { auth.validate()?; }
        Ok(())
    }
}

impl FileConfig {
    fn validate(&self) -> Result<(), Error> {
        if self.port == 0 || (super::qtcp_stream::FIRST..=super::qtcp_stream::LAST).contains(&self.port) {
            return Err("port must be nonzero and outside the qtcp local source-port pool".into());
        }
        if self.max_connections == 0 { return Err("max_connections must be positive".into()); }
        if self.mode == Mode::Dial && self.peer.is_none() { return Err("dial requires peer (server IPv4)".into()); }
        if self.services.is_empty() {
            Service { listen: self.listen, target: self.target, dynamic: self.dynamic, socks5: self.socks5.clone(), tuning: None, ..Service::default() }
                .validate(self.mode, self.protocol)?;
        } else {
            if self.listen.is_some() || self.target.is_some() || self.dynamic || self.socks5.is_some() {
                return Err("use either top-level single-service options or [services.NAME], not both".into());
            }
            for (name, service) in &self.services {
                services::validate_name(name)?;
                service.validate(self.mode, self.protocol)
                    .map_err(|e| format!("services.{name}: {e}"))?;
            }
        }
        if self.services.values().any(|service| service.reverse) {
            if self.mode == Mode::Accept && self.clients.is_none() {
                return Err("reverse accept requires explicit [clients] certificate permissions".into());
            }
            if self.mode == Mode::Dial && self.protocol == Protocol::Tcp {
                let standby = self.services.values().filter(|s| s.reverse)
                    .try_fold(0usize, |sum, s| sum.checked_add(s.reverse_pool.unwrap_or(1)))
                    .ok_or("reverse_pool sum overflow")?;
                if standby > self.max_connections || (standby == self.max_connections && self.services.values().any(|s| !s.reverse)) {
                    return Err("TCP reverse_pool must fit max_connections, leaving capacity for configured forward services".into());
                }
            }
        }
        if let Some(clients) = &self.clients {
            if self.mode != Mode::Accept || self.services.is_empty() {
                return Err("clients requires accept mode with named services".into());
            }
            for (identity, client) in clients {
                services::validate_name(identity)?;
                for (list, names, reverse) in [
                    ("services", &client.services, false),
                    ("reverse_services", &client.reverse_services, true),
                ] {
                    for service in names {
                        match self.services.get(service) {
                            Some(config) if config.reverse == reverse => {},
                            Some(_) => return Err(format!("clients.{identity}.{list} has wrong direction for {service}").into()),
                            None => return Err(format!("clients.{identity}.{list} references unknown service {service}").into()),
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn has_dynamic(&self) -> bool {
        self.dynamic || self.services.values().any(|service| service.dynamic)
    }
}

impl Settings {
    /// A flat file selects one connection group. A [connections.NAME]
    /// table can hold independent endpoints, each with its own services.
    pub fn load_all(path: &Path) -> Result<Vec<(String, Self)>, Error> {
        let text = std::fs::read_to_string(path)?;
        let mut value: toml::Value = toml::from_str(&text)?;
        let defaults: TuningSpec = value.as_table_mut().ok_or("expected TOML table")?
            .remove("defaults").map(|v| v.try_into()).transpose()?.unwrap_or_default();
        let defaults = defaults.resolve(Tuning::default())?;
        let base = path.parent().unwrap_or(Path::new("."));
        let groups = if value.get("connections").is_some() {
            let multi: MultiFileConfig = value.try_into()?;
            if multi.connections.is_empty() { return Err("connections must define at least one group".into()); }
            multi.connections.into_iter().map(|(name, config)| {
                services::validate_name(&name)?;
                let settings = Self::from_config(config, base, defaults)
                    .map_err(|e| format!("connections.{name}: {e}"))?;
                Ok((name, settings))
            }).collect::<Result<Vec<_>, Error>>()?
        } else {
            vec![("default".to_owned(), Self::from_config(value.try_into()?, base, defaults)?)]
        };
        for (index, (name, a)) in groups.iter().enumerate() {
            for (other, b) in &groups[..index] {
                if a.mode == b.mode && a.local_ip == b.local_ip && a.interface == b.interface
                    && a.wire_port == b.wire_port && (a.mode == Mode::Accept || a.peer_ip == b.peer_ip) {
                    return Err(format!("connections.{name} conflicts with connections.{other}; combine their named services in one connection group").into());
                }
            }
        }
        Ok(groups)
    }

    fn from_config(config: FileConfig, base: &Path, defaults: Tuning) -> Result<Self, Error> {
        config.validate()?;
        let requires_mtls = config.has_dynamic() || config.clients.is_some() || config.services.values().any(|s| s.reverse);
        let tls = config.tls.unwrap_or_default().build(base, config.mode, config.protocol, requires_mtls)?;
        let client_permissions = config.clients.map(|clients| ClientPermissions::load(base, clients)).transpose()?;
        let (interface, local_ip) = route(config.peer, config.interface.as_deref(), config.local_ip)?;
        if Some(local_ip) == config.peer { return Err("qtcp endpoints must use distinct IPv4 addresses".into()); }
        let tuning = config.tuning.unwrap_or_default().resolve(defaults)?;
        let mut service_tuning = BTreeMap::new();
        for (name, service) in &config.services {
            let effective = service.tuning.unwrap_or_default().resolve(tuning)
                .map_err(|e| format!("services.{name}.tuning: {e}"))?;
            if config.mode == Mode::Accept && service.tuning.is_some() {
                return Err(format!("services.{name}.tuning: accept tuning belongs to the shared listener, not an individual service").into());
            }
            service_tuning.insert(name.clone(), effective);
        }
        if config.mode == Mode::Dial && config.protocol == Protocol::H2 {
            let mut profiles = Vec::new();
            for effective in service_tuning.values() {
                if !profiles.contains(effective) { profiles.push(*effective); }
            }
            if profiles.len() > config.max_connections {
                return Err("H2 distinct service tuning profiles exceed max_connections".into());
            }
        }
        Ok(Self {
            protocol: config.protocol, mode: config.mode, interface, local_ip, peer_ip: config.peer,
            wire_port: config.port, listen: config.listen, target: config.target, dynamic: config.dynamic,
            socks_auth: config.socks5, services: config.services, tls, client_permissions, manage_firewall: config.manage_firewall,
            max_connections: config.max_connections, tuning, service_tuning,
        })
    }
    /// Preserve the original explicit invocation for existing deployments.
    pub fn legacy(args: &[String]) -> Result<Self, Error> {
        let [protocol, mode, interface, local_ip, peer_ip, wire_port, app, extra @ ..] = args else {
            return Err("use qtcp_tunnel -c config.toml; see examples/TUNNELS.md".into());
        };
        let protocol = match protocol.as_str() { "tcp" => Protocol::Tcp, "h2" => Protocol::H2, _ => return Err("expected tcp or h2".into()) };
        let mode = match mode.as_str() { "dial" => Mode::Dial, "accept" => Mode::Accept, _ => return Err("expected dial or accept".into()) };
        let tls = TlsConfig::parse(mode == Mode::Dial, extra, protocol == Protocol::H2)?;
        let app: SocketAddr = app.parse()?;
        if !app.ip().is_loopback() || app.port() == 0 { return Err("legacy invocation requires loopback app endpoint; use TOML for other endpoints".into()); }
        let fixed_bps = std::env::var("QTCP_BRUTAL_BPS").ok().map(|s| s.parse::<u64>()).transpose()?;
        Ok(Self {
            protocol, mode, interface: interface.clone(), local_ip: local_ip.parse()?,
            peer_ip: Some(peer_ip.parse()?), wire_port: wire_port.parse()?,
            listen: (mode == Mode::Dial).then_some(app), target: (mode == Mode::Accept).then_some(app),
            dynamic: false, socks_auth: None, services: BTreeMap::new(), tls, client_permissions: None, manage_firewall: false,
            max_connections: default_connections(), tuning: Tuning { fixed_bps, ..Tuning::default() }, service_tuning: BTreeMap::new(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multiple_connection_groups_have_independent_services() {
        let parsed: MultiFileConfig = toml::from_str(r#"
[connections.one]
protocol = "tcp"
mode = "dial"
peer = "192.0.2.1"
[connections.one.services.web]
listen = "127.0.0.1:8080"
[connections.two]
protocol = "tcp"
mode = "dial"
peer = "198.51.100.1"
[connections.two.services.web]
listen = "127.0.0.1:8081"
"#).unwrap();
        assert_eq!(parsed.connections.len(), 2);
        assert_ne!(parsed.connections["one"].peer, parsed.connections["two"].peer);
        assert!(parsed.connections.values().all(|c| c.validate().is_ok()));
    }

    #[test]
    fn named_services_share_transport_and_can_mix_fixed_and_dynamic_h2() {
        let parsed: FileConfig = toml::from_str(r#"
protocol = "h2"
mode = "accept"
[services.web]
target = "127.0.0.1:8080"
[services."出站"]
dynamic = true
"#).unwrap();
        assert!(parsed.validate().is_ok());
        assert!(parsed.has_dynamic());
        let mixed: FileConfig = toml::from_str(r#"
protocol = "tcp"
mode = "accept"
target = "127.0.0.1:8081"
[services.web]
target = "127.0.0.1:8080"
"#).unwrap();
        assert!(mixed.validate().is_err());
    }

    #[test]
    fn config_tuning_inherits_and_accept_rejects_service_scope() {
        let defaults: TuningSpec = toml::from_str("rate_mbps=250\nreceive_mib=32").unwrap();
        let defaults = defaults.resolve(Tuning::default()).unwrap();
        let file: FileConfig = toml::from_str(r#"
protocol="tcp"
mode="dial"
peer="192.0.2.1"
interface="test"
local_ip="192.0.2.2"
[tuning]
window_gain=3.0
[services.web]
listen="127.0.0.1:8080"
[services.web.tuning]
rate_mbps="auto"
send_mib=16
[services.ssh]
listen="127.0.0.1:8081"
"#).unwrap();
        let config = Settings::from_config(file, Path::new("."), defaults).unwrap();
        assert_eq!(config.tuning.fixed_bps, Some(250_000_000));
        assert_eq!(config.service_tuning["web"].fixed_bps, None);
        assert_eq!(config.service_tuning["web"].buffers.tx_bytes(), 16*1024*1024);
        assert_eq!(config.service_tuning["web"].buffers.rx_bytes(), 32*1024*1024);
        assert_eq!(config.service_tuning["web"].brutal.window_gain_tenths, 30);
        assert_eq!(config.service_tuning["ssh"], config.tuning);
        let server: FileConfig = toml::from_str(r#"
protocol="tcp"
mode="accept"
interface="test"
local_ip="192.0.2.1"
[services.web]
target="127.0.0.1:8080"
[services.web.tuning]
rate_mbps=40
"#).unwrap();
        assert!(Settings::from_config(server, Path::new("."), defaults).is_err());
    }

    #[test]
    fn reverse_direction_requires_authorized_accept_and_correct_endpoint() {
        let server = r#"
protocol="tcp"
mode="accept"
[services.home]
reverse=true
listen="127.0.0.1:10022"
"#;
        let no_acl: FileConfig = toml::from_str(server).unwrap();
        assert!(no_acl.validate().is_err());
        let with_acl: FileConfig = toml::from_str(&format!("{server}\n[clients.a]\ncert='client.pem'\nreverse_services=['home']")).unwrap();
        assert!(with_acl.validate().is_ok());
        let wrong: FileConfig = toml::from_str(&format!("{server}\n[clients.a]\ncert='client.pem'\nservices=['home']")).unwrap();
        assert!(wrong.validate().is_err());
        let dial: FileConfig = toml::from_str(r#"
protocol="tcp"
mode="dial"
peer="192.0.2.1"
max_connections=2
[services.home]
reverse=true
target="127.0.0.1:22"
[services.web]
listen="127.0.0.1:8080"
"#).unwrap();
        assert!(dial.validate().is_ok());
        let bad: FileConfig = toml::from_str(r#"
protocol="tcp"
mode="dial"
peer="192.0.2.1"
[services.home]
reverse=true
listen="127.0.0.1:22"
"#).unwrap();
        assert!(bad.validate().is_err());
        let old_rate = toml::from_str::<FileConfig>(r#"
protocol="tcp"
mode="accept"
target="127.0.0.1:8080"
rate_mbps=100
"#);
        assert!(old_rate.is_err());
    }

    #[test]
    fn client_permissions_require_named_accept_services_and_tls() {
        let server = r#"
protocol = "tcp"
mode = "accept"
[services.web]
target = "127.0.0.1:8080"
[clients.workstation]
cert = "workstation.pem"
services = ["web"]
"#;
        let config: FileConfig = toml::from_str(server).unwrap();
        assert!(config.validate().is_ok());
        assert!(config.clients.is_some());
        // Even fixed TCP must authenticate clients when permissions exist.
        assert!(TlsSpec::default().build(Path::new("."), Mode::Accept, Protocol::Tcp, true).is_err());
        let unknown: FileConfig = toml::from_str(&server.replace(r#"["web"]"#, r#"["unknown"]"#)).unwrap();
        assert!(unknown.validate().is_err());
        let dial: FileConfig = toml::from_str(&server.replace("accept", "dial")
            .replace("target", "listen").replace(r#"mode = "dial""#, "mode = \"dial\"\npeer = \"192.0.2.1\"")).unwrap();
        assert!(dial.validate().is_err());
    }

    #[test]
    fn route_lookup_parses_gateway_and_direct_route() {
        assert_eq!(parse_route("192.0.2.1 via 192.0.2.254 dev eth0 src 192.0.2.2 uid 0\n cache", None, None).unwrap(), ("eth0".into(), "192.0.2.2".parse().unwrap()));
        assert_eq!(parse_route("192.0.2.1 from 192.0.2.2 dev eth0 uid 0", None, Some("192.0.2.2".parse().unwrap())).unwrap().0, "eth0");
    }

    #[test]
    fn wildcard_accept_does_not_require_a_peer_and_handles_isolated_route() {
        let server: FileConfig = toml::from_str(r#"
protocol = "tcp"
mode = "accept"
target = "127.0.0.1:8080"
"#).unwrap();
        assert!(server.validate().is_ok());
        assert!(server.peer.is_none());
        let client: FileConfig = toml::from_str(r#"
protocol = "tcp"
mode = "dial"
listen = "127.0.0.1:8080"
"#).unwrap();
        assert!(client.validate().is_err());
        let one = "2: veth0@if3 inet 192.0.2.1/30 scope global veth0";
        assert_eq!(unique_local_address(one, None, None).unwrap(),
            ("veth0".into(), "192.0.2.1".parse().unwrap()));
        let two = format!("{one}\n4: eth1 inet 198.51.100.2/24 scope global eth1");
        assert!(unique_local_address(&two, None, None).is_err());
        assert_eq!(unique_local_address(&two, Some("eth1"), None).unwrap().0, "eth1");
    }

    #[test]
    fn dynamic_mode_requires_explicit_authenticated_listener_and_no_fixed_target() {
        let client: FileConfig = toml::from_str(r#"
protocol = "h2"
mode = "dial"
peer = "192.0.2.1"
listen = "0.0.0.0:1080"
dynamic = true
"#).unwrap();
        assert!(client.validate().is_err());
        let peer: FileConfig = toml::from_str(r#"
protocol = "h2"
mode = "accept"
peer = "192.0.2.1"
dynamic = true
target = "127.0.0.1:8080"
"#).unwrap();
        assert!(peer.validate().is_err());
        assert!(TlsSpec::default().build(Path::new("."), Mode::Accept, Protocol::H2, true).is_err());
    }
}
