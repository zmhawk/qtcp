//! TCP or HTTP/2 CONNECT tunnel over one qtcp data plane.
#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("qtcp_tunnel requires Linux and CAP_NET_RAW; see examples/TUNNELS.md");
    std::process::exit(1);
}
#[cfg(target_os = "linux")]
#[path = "tunnel/config.rs"]
mod config;
#[cfg(target_os = "linux")]
#[path = "tunnel/firewall.rs"]
mod firewall;
#[cfg(target_os = "linux")]
#[path = "tunnel/http2.rs"]
mod http2;
#[cfg(target_os = "linux")]
#[path = "tunnel/qtcp_stream.rs"]
mod qtcp_stream;
#[cfg(target_os = "linux")]
#[path = "tunnel/permissions.rs"]
mod permissions;
#[cfg(target_os = "linux")]
#[path = "tunnel/services.rs"]
mod services;
#[cfg(target_os = "linux")]
#[path = "tunnel/socks5.rs"]
mod socks5;
#[cfg(target_os = "linux")]
#[path = "tunnel/tuning.rs"]
mod tuning;
#[cfg(target_os = "linux")]
#[path = "tunnel/tls_config.rs"]
mod tls_config;

#[cfg(target_os = "linux")]
fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> { linux::run() }

#[cfg(target_os = "linux")]
mod linux {
    use super::{
        config::{Mode, Protocol, Settings},
        firewall::Firewall, http2, permissions::{self, ClientPermissions}, qtcp_stream::{self, Dialer, QStream},
        services::{self, Egress, Routing}, socks5::{self, SocksAuth}, tls_config::TlsConfig, tuning::Tuning,
    };
    use std::{io, net::SocketAddr, path::Path, sync::Arc, time::Duration};
    use tokio::{
        io::{AsyncRead, AsyncWrite},
        net::{TcpListener, TcpStream},
        sync::Semaphore,
        time::timeout,
        signal::unix::{signal, SignalKind},
    };
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    type Error = Box<dyn std::error::Error + Send + Sync>;
    const SETUP: Duration = Duration::from_secs(10);

    fn verify_alpn(protocol: Protocol, alpn: Option<&[u8]>) -> Result<(), Error> {
        if protocol == Protocol::H2 && alpn != Some(b"h2".as_slice()) {
            return Err(io::Error::other("TLS peer did not negotiate ALPN h2").into());
        }
        Ok(())
    }

    async fn relay_tcp(
        mut local: TcpStream,
        mut wire: impl AsyncRead + AsyncWrite + Unpin,
    ) -> Result<(), Error> {
        tokio::io::copy_bidirectional_with_sizes(&mut local, &mut wire, 256 * 1024, 256 * 1024).await?;
        Ok(())
    }

    async fn dial(
        mut local: TcpStream,
        dialer: Dialer,
        config: TlsConfig,
        protocol: Protocol,
        dynamic: bool,
        auth: Option<&SocksAuth>,
        service_name: Option<&str>,
        tuning: Tuning,
    ) -> Result<(), Error> {
        let destination = if dynamic {
            Some(timeout(SETUP, socks5::destination(&mut local, auth)).await??)
        } else { None };
        if protocol == Protocol::Tcp {
            let mut upstream = timeout(SETUP, dialer.connect(tuning)).await??;
            return match config {
                TlsConfig::Plain => {
                    if let Some(name) = service_name { timeout(SETUP, services::write_name(&mut upstream, name)).await??; }
                    Ok(qtcp_stream::relay_plain_tcp(local, upstream).await?)
                }
                TlsConfig::Dial(config, name) => {
                    let mut tls = timeout(SETUP, TlsConnector::from(config).connect(name, upstream)).await??;
                    if let Some(name) = service_name { timeout(SETUP, services::write_name(&mut tls, name)).await??; }
                    relay_tcp(local, tls).await
                }
                _ => Err("wrong TLS role".into()),
            };
        }
        let mut socks_connected = false;
        let result: Result<(), Error> = async {
            let upstream = timeout(SETUP, dialer.connect(tuning)).await??;
            match config {
                TlsConfig::Plain => http2::dial(&mut local, upstream, destination.as_ref(), service_name, &mut socks_connected, tuning.h2_window()).await,
                TlsConfig::Dial(config, name) => {
                    let tls = timeout(SETUP, TlsConnector::from(config).connect(name, upstream)).await??;
                    verify_alpn(protocol, tls.get_ref().1.alpn_protocol())?;
                    http2::dial(&mut local, tls, destination.as_ref(), service_name, &mut socks_connected, tuning.h2_window()).await
                }
                _ => Err("wrong TLS role".into()),
            }
        }.await;
        if result.is_err() && dynamic && !socks_connected {
            let _ = socks5::reply(&mut local, 1).await;
        }
        result
    }

    async fn tcp_target(wire: &mut (impl AsyncRead + Unpin), routing: &Routing) -> Result<SocketAddr, Error> {
        let name = if routing.is_named() {
            Some(timeout(SETUP, services::read_name(wire)).await??)
        } else { None };
        match routing.select(name.as_deref()) {
            Some(Egress::Fixed(target)) => Ok(target),
            _ if routing.is_forbidden(name.as_deref()) =>
                Err(io::Error::new(io::ErrorKind::PermissionDenied, "TCP service forbidden for authenticated client").into()),
            _ => Err(io::Error::new(io::ErrorKind::NotFound, "unknown TCP service").into()),
        }
    }

    async fn accept(
        mut io: QStream,
        routing: Routing,
        permissions: Option<ClientPermissions>,
        group_tuning: Tuning,
        config: TlsConfig,
        protocol: Protocol,
    ) -> Result<(), Error> {
        if permissions.is_some() && !matches!(&config, TlsConfig::Accept(_)) {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "client permissions require mTLS").into());
        }
        if protocol == Protocol::Tcp {
            return match config {
                TlsConfig::Plain => {
                    let target = tcp_target(&mut io, &routing).await?;
                    let local = timeout(SETUP, TcpStream::connect(target)).await??;
                    local.set_nodelay(true)?;
                    Ok(qtcp_stream::relay_plain_tcp(local, io).await?)
                }
                TlsConfig::Accept(config) => {
                    let mut tls = timeout(SETUP, TlsAcceptor::from(config).accept(io)).await??;
                    let routing = permissions::authorize(permissions.as_ref(), tls.get_ref().1.peer_certificates(), routing)?;
                    let target = tcp_target(&mut tls, &routing).await?;
                    let local = timeout(SETUP, TcpStream::connect(target)).await??;
                    local.set_nodelay(true)?;
                    relay_tcp(local, tls).await
                }
                _ => Err("wrong TLS role".into()),
            };
        }
        match config {
            TlsConfig::Plain => http2::accept(io, routing, group_tuning.h2_window()).await,
            TlsConfig::Accept(config) => {
                let tls = timeout(SETUP, TlsAcceptor::from(config).accept(io)).await??;
                verify_alpn(protocol, tls.get_ref().1.alpn_protocol())?;
                let routing = permissions::authorize(permissions.as_ref(), tls.get_ref().1.peer_certificates(), routing)?;
                http2::accept(tls, routing, group_tuning.h2_window()).await
            }
            _ => Err("wrong TLS role".into()),
        }
    }

    async fn listen_service(
        listener: TcpListener,
        name: Option<String>,
        dynamic: bool,
        auth: Option<SocksAuth>,
        dialer: Dialer,
        tls: TlsConfig,
        protocol: Protocol,
        slots: Arc<Semaphore>,
        tuning: Tuning,
    ) -> Result<(), Error> {
        let name = name.map(Arc::new);
        loop {
            // Idle named ports must not consume any of the shared connection
            // budget. Accept a local application first, then acquire capacity.
            let (io, _) = listener.accept().await?;
            let permit = slots.clone().acquire_owned().await?;
            let tls = tls.clone();
            let dialer = dialer.clone();
            let auth = auth.clone();
            let name = name.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let result = async {
                    io.set_nodelay(true)?;
                    dial(io, dialer, tls, protocol, dynamic, auth.as_ref(),
                        name.as_deref().map(String::as_str), tuning).await
                }.await;
                if let Err(e) = result {
                    eprintln!("qtcp tunnel connection [{}]: {e}", name.as_deref().map_or("default", String::as_str));
                }
            });
        }
    }

    async fn serve(group: String, config: Settings) -> Result<(), Error> {
        // Bind every local port first: partial startup cannot leave a
        // firewall rule or device behind if a second mapping fails.
        let mut listeners = Vec::new();
        if config.mode == Mode::Dial {
            if config.services.is_empty() {
                let addr = config.listen.ok_or("missing local listener")?;
                listeners.push((None, TcpListener::bind(addr).await?, config.dynamic, config.socks_auth.clone(), config.tuning));
            } else {
                for (name, service) in &config.services {
                    let addr = service.listen.ok_or("missing named listener")?;
                    listeners.push((Some(name.clone()), TcpListener::bind(addr).await?,
                        service.dynamic, service.socks5.clone(), config.service_tuning[name]));
                }
            }
        }
        let _firewall = Firewall::install(&config)?;
        let is_dial = config.mode == Mode::Dial;
        let (dialer, mut inbound) = qtcp_stream::start(
            is_dial, &config.interface, config.local_ip, config.peer_ip,
            config.wire_port, config.max_connections, config.tuning,
        )?;
        eprintln!("qtcp_tunnel [{group}] {:?} {:?}: local={} peer={} port={}, interface={}, TLS={}, named_services={}",
            config.protocol, config.mode, config.local_ip,
            config.peer_ip.map(|peer| peer.to_string()).unwrap_or_else(|| "any IPv4".into()), config.wire_port,
            config.interface, config.tls.enabled(), config.services.len());
        if is_dial {
            let slots = Arc::new(Semaphore::new(config.max_connections));
            let mut tasks = tokio::task::JoinSet::new();
            for (name, listener, dynamic, auth, tuning) in listeners {
                eprintln!("service [{group}/{}] listening on {}", name.as_deref().unwrap_or("default"), listener.local_addr()?);
                tasks.spawn(listen_service(listener, name, dynamic, auth, dialer.clone(),
                    config.tls.clone(), config.protocol, slots.clone(), tuning));
            }
            if let Some(result) = tasks.join_next().await { result??; }
            Err("qtcp local listener stopped".into())
        } else {
            let routing = if config.services.is_empty() {
                Routing::Single(config.target.map_or(Egress::Dynamic, Egress::Fixed))
            } else {
                let routes = config.services.iter().map(|(name, service)| {
                    let route = service.target.map_or(Egress::Dynamic, Egress::Fixed);
                    eprintln!("service [{group}/{name}]: {route:?}");
                    (name.clone(), route)
                }).collect();
                Routing::Named(Arc::new(routes))
            };
            let group_tuning = config.tuning;
            while let Some(io) = inbound.recv().await {
                let tls = config.tls.clone();
                let protocol = config.protocol;
                let routing = routing.clone();
                let permissions = config.client_permissions.clone();
                tokio::spawn(async move {
                    if let Err(e) = accept(io, routing, permissions, group_tuning, tls, protocol).await {
                        eprintln!("qtcp tunnel connection: {e}");
                    }
                });
            }
            Err("qtcp listener stopped".into())
        }
    }

    #[tokio::main(flavor = "current_thread")]
    pub async fn run() -> Result<(), Error> {
        let args: Vec<_> = std::env::args().skip(1).collect();
        let groups = match args.as_slice() {
            [flag, path] if flag == "-c" || flag == "--config" => Settings::load_all(Path::new(path))?,
            [flag] if flag == "-h" || flag == "--help" => {
                println!("Usage: qtcp_tunnel -c config.toml\nSee examples/TUNNELS.md. The legacy positional invocation is still supported.");
                return Ok(());
            }
            [] => Settings::load_all(Path::new("qtcp.toml"))?,
            _ => vec![("default".to_owned(), Settings::legacy(&args)?)],
        };
        // Register signals first. Await every aborted group on shutdown so
        // their scoped firewall guards definitely run before process exit.
        let mut term = signal(SignalKind::terminate())?;
        let mut interrupt = signal(SignalKind::interrupt())?;
        let mut tasks = tokio::task::JoinSet::new();
        for (name, config) in groups {
            tasks.spawn(async move {
                serve(name.clone(), config).await.map_err(|err| -> Error {
                    format!("connection group {name}: {err}").into()
                })
            });
        }
        let result: Result<(), Error> = tokio::select! {
            result = tasks.join_next() => match result {
                Some(Ok(result)) => result,
                Some(Err(error)) => Err(error.into()),
                None => Err("no connection groups".into()),
            },
            _ = term.recv() => Ok(()),
            _ = interrupt.recv() => Ok(()),
        };
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
        result
    }
}
