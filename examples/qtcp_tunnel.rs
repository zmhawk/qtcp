//! TCP or HTTP/2 CONNECT tunnel over one qtcp data plane.
// Reuse the backing pages of short-lived H2 buffers on musl. Keep this
// policy local to the tunnel binary, independent of the library allocator.
#[cfg(all(target_os = "linux", target_env = "musl"))]
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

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
#[path = "tunnel/reverse.rs"]
mod reverse;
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
        firewall::Firewall, http2, reverse::Broker, permissions::{self, ClientPermissions}, qtcp_stream::{self, Dialer, QStream},
        services::{self, Egress, NamedRoutes, Routing}, socks5::{self, SocksAuth}, tls_config::TlsConfig, tuning::Tuning,
    };
    use std::{collections::BTreeMap, io, net::SocketAddr, path::Path, sync::Arc, time::Duration};
    use tokio::{
        io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        sync::{Mutex, Semaphore, oneshot},
        time::timeout,
        signal::unix::{signal, SignalKind},
    };
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    type Error = Box<dyn std::error::Error + Send + Sync>;
    const SETUP: Duration = Duration::from_secs(10);
    fn heartbeat_secs(tuning: Tuning) -> u64 {
        if tuning.timeout_secs == 0 { 15 } else { (tuning.timeout_secs / 2).clamp(1, 15) }
    }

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

    struct H2Session {
        dialer: Dialer,
        tls: TlsConfig,
        tuning: Tuning,
        client: Mutex<Option<h2::client::SendRequest<bytes::Bytes>>>,
    }
    impl H2Session {
        async fn open(&self, destination: Option<&http::uri::Authority>, name: Option<&str>, reverse: bool)
            -> Result<(h2::client::ResponseFuture, h2::SendStream<bytes::Bytes>), Error> {
            // Serialize the cold handshake only, not data transfer. All
            // callers subsequently get independent CONNECT streams.
            let mut cached = self.client.lock().await;
            if let Some(client) = cached.as_ref() {
                if let Ok(Ok(mut ready)) = timeout(SETUP, client.clone().ready()).await {
                    return http2::open_request(&mut ready, destination, name, reverse);
                }
                *cached = None;
            }
            let upstream = timeout(SETUP, self.dialer.connect(self.tuning)).await??;
            let heartbeat = Duration::from_secs(heartbeat_secs(self.tuning));
            let activity = upstream.h2_activity()?;
            let client = match self.tls.clone() {
                TlsConfig::Plain => {
                    http2::session(upstream, self.tuning.h2_window(), heartbeat, activity, self.tuning.configured_fec()).await?
                }
                TlsConfig::Dial(config, server_name) => {
                    let tls = timeout(SETUP, TlsConnector::from(config).connect(server_name, upstream)).await??;
                    verify_alpn(Protocol::H2, tls.get_ref().1.alpn_protocol())?;
                    http2::session(tls, self.tuning.h2_window(), heartbeat, activity, self.tuning.configured_fec()).await?
                }
                _ => return Err("wrong TLS role".into()),
            };
            *cached = Some(client.clone());
            let mut ready = timeout(SETUP, client.ready()).await??;
            http2::open_request(&mut ready, destination, name, reverse)
        }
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
        h2: Option<Arc<H2Session>>,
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
            let h2 = h2.ok_or("H2 session not configured")?;
            let (reply, send) = h2.open(destination.as_ref(), service_name, false).await?;
            http2::forward(&mut local, reply, send, dynamic, &mut socks_connected).await
        }.await;
        if result.is_err() && dynamic && !socks_connected {
            let _ = socks5::reply(&mut local, 1).await;
        }
        result
    }

    async fn tcp_route(wire: &mut (impl AsyncRead + Unpin), routing: &Routing) -> Result<Egress, Error> {
        let (name, reverse) = if routing.is_named() {
            let (name, reverse) = timeout(SETUP, services::read_route(wire)).await??;
            (Some(name), reverse)
        } else { (None, false) };
        match routing.select(name.as_deref(), reverse) {
            Some(route @ Egress::Fixed(_)) if !reverse => Ok(route),
            Some(route @ Egress::Reverse(_)) if reverse => Ok(route),
            _ if routing.is_forbidden(name.as_deref(), reverse) =>
                Err(io::Error::new(io::ErrorKind::PermissionDenied, "TCP service forbidden for authenticated client").into()),
            _ => Err(io::Error::new(io::ErrorKind::NotFound, "unknown TCP service or direction").into()),
        }
    }

    async fn reverse_accept(mut wire: impl AsyncRead + AsyncWrite + Unpin, broker: Arc<Broker>) -> Result<(), Error> {
        let mut registration = broker.register();
        let mut unexpected = [0; 1];
        let assignment = tokio::select! {
            registered = &mut registration => registered?,
            // EOF, reset or unsolicited bytes cancel this unused offer.
            _ = wire.read(&mut unexpected) => return Ok(()),
        };
        let activated: Result<(), Error> = async {
            timeout(SETUP, wire.write_all(&[1])).await??;
            if timeout(SETUP, wire.read_u8()).await?? != 2 { return Err("reverse backend not ready".into()); }
            Ok(())
        }.await;
        if let Err(error) = activated { assignment.retry(); return Err(error); }
        relay_tcp(assignment.commit()?, wire).await
    }

    async fn reverse_dial(name: &str, target: SocketAddr, dialer: Dialer, tls: TlsConfig,
        tuning: Tuning, session: Option<Arc<H2Session>>, activated: oneshot::Sender<()>) -> Result<(), Error> {
        if let Some(session) = session {
            let (reply, send) = session.open(None, Some(name), true).await?;
            return http2::reverse(target, reply, send, activated).await;
        }
        let wire = timeout(SETUP, dialer.connect(tuning)).await??;
        wire.keep_alive(heartbeat_secs(tuning))?;
        let TlsConfig::Dial(config, server_name) = tls else { return Err("reverse TCP requires mTLS".into()); };
        let mut wire = timeout(SETUP, TlsConnector::from(config).connect(server_name, wire)).await??;
        timeout(SETUP, services::write_reverse(&mut wire, name)).await??;
        if wire.read_u8().await? != 1 { return Err("invalid reverse activation".into()); }
        let _ = activated.send(());
        let local = timeout(SETUP, TcpStream::connect(target)).await??;
        local.set_nodelay(true)?;
        timeout(SETUP, wire.write_all(&[2])).await??;
        relay_tcp(local, wire).await
    }

    async fn maintain_reverse(name: String, target: SocketAddr, dialer: Dialer, tls: TlsConfig,
        tuning: Tuning, session: Option<Arc<H2Session>>, slots: Arc<Semaphore>) -> Result<(), Error> {
        loop {
            let permit = if session.is_none() { Some(slots.clone().acquire_owned().await?) } else { None };
            let (activated, wait) = oneshot::channel();
            let (name, dialer, tls, session) = (name.clone(), dialer.clone(), tls.clone(), session.clone());
            let mut task = tokio::spawn(async move {
                let _permit = permit;
                if let Err(e) = reverse_dial(&name, target, dialer, tls, tuning, session, activated).await {
                    eprintln!("reverse service [{name}]: {e}");
                }
            });
            tokio::select! {
                result = wait => {
                    if result.is_ok() { continue; }
                    let _ = task.await;
                }
                _ = &mut task => {}
            }
            // Offline or unauthorized peer: reconnect without busy-looping.
            tokio::time::sleep(Duration::from_secs(1)).await;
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
                    let Egress::Fixed(target) = tcp_route(&mut io, &routing).await? else { return Err("reverse TCP requires mTLS".into()); };
                    let local = timeout(SETUP, TcpStream::connect(target)).await??;
                    local.set_nodelay(true)?;
                    Ok(qtcp_stream::relay_plain_tcp(local, io).await?)
                }
                TlsConfig::Accept(config) => {
                    let mut tls = timeout(SETUP, TlsAcceptor::from(config).accept(io)).await??;
                    let routing = permissions::authorize(permissions.as_ref(), tls.get_ref().1.peer_certificates(), routing)?;
                    tls.get_mut().0.authorize_peer();
                    let target = match tcp_route(&mut tls, &routing).await? {
                        Egress::Fixed(target) => target,
                        Egress::Reverse(broker) => {
                            tls.get_ref().0.keep_alive(heartbeat_secs(group_tuning))?;
                            return reverse_accept(tls, broker).await;
                        }
                        Egress::Dynamic => return Err("not a fixed TCP service".into()),
                    };
                    let local = timeout(SETUP, TcpStream::connect(target)).await??;
                    local.set_nodelay(true)?;
                    relay_tcp(local, tls).await
                }
                _ => Err("wrong TLS role".into()),
            };
        }
        let activity = io.h2_activity()?;
        match config {
            TlsConfig::Plain => http2::accept(
                io,
                routing,
                group_tuning.h2_window(),
                Duration::from_secs(heartbeat_secs(group_tuning)),
                activity, group_tuning.configured_fec(),
            )
            .await,
            TlsConfig::Accept(config) => {
                let mut tls = timeout(SETUP, TlsAcceptor::from(config).accept(io)).await??;
                verify_alpn(protocol, tls.get_ref().1.alpn_protocol())?;
                let routing = permissions::authorize(permissions.as_ref(), tls.get_ref().1.peer_certificates(), routing)?;
                tls.get_mut().0.authorize_peer();
                http2::accept(
                    tls,
                    routing,
                    group_tuning.h2_window(),
                    Duration::from_secs(heartbeat_secs(group_tuning)),
                    activity, group_tuning.configured_fec(),
                )
                .await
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
        h2: Option<Arc<H2Session>>,
    ) -> Result<(), Error> {
        let name = name.map(Arc::new);
        loop {
            // Idle named ports must not consume any of the shared connection
            // budget. Accept a local application first, then acquire capacity.
            let (io, _) = listener.accept().await?;
            let permit = if h2.is_none() { Some(slots.clone().acquire_owned().await?) } else { None };
            let tls = tls.clone();
            let dialer = dialer.clone();
            let auth = auth.clone();
            let name = name.clone();
            let h2 = h2.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let result = async {
                    io.set_nodelay(true)?;
                    dial(io, dialer, tls, protocol, dynamic, auth.as_ref(),
                        name.as_deref().map(String::as_str), tuning, h2).await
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
        let mut reverse_listeners = BTreeMap::new();
        if config.mode == Mode::Dial {
            if config.services.is_empty() && config.forwards.is_empty() {
                let addr = config.listen.ok_or("missing local listener")?;
                listeners.push((None, None, TcpListener::bind(addr).await?, config.dynamic, config.socks_auth.clone(), config.tuning));
            } else {
                for (name, forward) in &config.forwards {
                    listeners.push((Some(name.clone()), Some(forward.service.clone()), TcpListener::bind(forward.listen).await?,
                        forward.dynamic, forward.socks5.clone(), config.forward_tuning[name]));
                }
            }
        }
        if config.mode == Mode::Accept {
            for (name, forward) in &config.forwards {
                reverse_listeners.insert(name.clone(), TcpListener::bind(forward.listen).await?);
            }
        }
        let _firewall = Firewall::install(&config)?;
        let is_dial = config.mode == Mode::Dial;
        let accept_slots=config.dual_stack.then(||Arc::new(Semaphore::new(config.max_connections)));
        let local_ips=config.local_ips().collect::<Vec<_>>();
        let (dialer, mut inbound) = qtcp_stream::start_with_shared_listener_limit(
            is_dial, &config.interface, config.local_ip, config.peer_ip,
            config.wire_port, config.max_connections, config.tuning,
            matches!(&config.tls,TlsConfig::Accept(_)), config.send_cache.clone(),accept_slots.clone(),
        )?;
        let mut second_listener=if let Some(&ip)=local_ips.get(1) {
            Some(qtcp_stream::start_with_shared_listener_limit(
                false,&config.interface,ip,None,config.wire_port,
                config.max_connections,config.tuning,matches!(&config.tls,TlsConfig::Accept(_)),
                config.send_cache.clone(),accept_slots,
            )?)
        } else {None};
        eprintln!("qtcp_tunnel [{group}] {:?} {:?}: local={} peer={} port={}, interface={}, TLS={}, services={}, forwards={}",
            config.protocol, config.mode, if config.dual_stack {"0.0.0.0 + ::".to_string()}else{config.local_ip.to_string()},
            config.peer_ip.map(|peer| peer.to_string()).unwrap_or_else(|| "any IP in listener family".into()), config.wire_port,
            config.interface, config.tls.enabled(), config.services.len(), config.forwards.len());
        if is_dial {
            let slots = Arc::new(Semaphore::new(config.max_connections));
            let mut tasks = tokio::task::JoinSet::new();
            // Identical effective profiles share a single H2 transport, even
            // across distinct named services and forward/reverse directions.
            let mut sessions: Vec<(Tuning, Arc<H2Session>)> = Vec::new();
            let mut get_session = |tuning| {
                if config.protocol != Protocol::H2 { return None; }
                if let Some((_, session)) = sessions.iter().find(|(p, _)| *p == tuning) {
                    return Some(session.clone());
                }
                let session = Arc::new(H2Session { dialer: dialer.clone(), tls: config.tls.clone(),
                    tuning, client: Mutex::new(None) });
                sessions.push((tuning, session.clone()));
                Some(session)
            };
            for (name, service, listener, dynamic, auth, tuning) in listeners {
                eprintln!("forward [{group}/{}] listening on {}", name.as_deref().unwrap_or("default"), listener.local_addr()?);
                tasks.spawn(listen_service(listener, service, dynamic, auth, dialer.clone(),
                    config.tls.clone(), config.protocol, slots.clone(), tuning, get_session(tuning)));
            }
            for (name, service) in &config.services {
                let target = service.target.ok_or("missing reverse target")?;
                let tuning = config.service_tuning[name];
                let session = get_session(tuning);
                for _ in 0..service.reverse_pool.unwrap_or(1) {
                    tasks.spawn(maintain_reverse(name.clone(), target, dialer.clone(), config.tls.clone(),
                        tuning, session.clone(), slots.clone()));
                }
            }
            if let Some(result) = tasks.join_next().await { result??; }
            Err("qtcp local listener stopped".into())
        } else {
            let mut reverse_tasks = tokio::task::JoinSet::new();
            let routing = if config.services.is_empty() && config.forwards.is_empty() {
                Routing::Single(config.target.map_or(Egress::Dynamic, Egress::Fixed))
            } else {
                let services = config.services.iter().map(|(name, service)| {
                    let route = service.target.map_or(Egress::Dynamic, Egress::Fixed);
                    eprintln!("service [{group}/{name}]: {route:?}");
                    (name.clone(), route)
                }).collect();
                let mut forwards: BTreeMap<String, BTreeMap<String, Egress>> = BTreeMap::new();
                for (name, listener) in reverse_listeners {
                    let forward = &config.forwards[&name];
                    let client = forward.client.as_ref().ok_or("missing forward client identity")?;
                    let route = forwards.entry(client.clone()).or_default().entry(forward.service.clone())
                        .or_insert_with(|| Egress::Reverse(Arc::new(Broker::default())));
                    let Egress::Reverse(broker) = route else { return Err("invalid reverse route".into()); };
                    eprintln!("forward [{group}/{name}] listening on {} for client {client}/{}", listener.local_addr()?, forward.service);
                    reverse_tasks.spawn(broker.clone().listen(listener));
                }
                Routing::Named(Arc::new(NamedRoutes { services, forwards }))
            };
            let group_tuning = config.tuning;
            loop {
                let io = tokio::select! {
                    result = reverse_tasks.join_next(), if !reverse_tasks.is_empty() => {
                        if let Some(result) = result { result??; }
                        return Err("reverse listener stopped".into());
                    }
                    inbound = inbound.recv() => match inbound {
                        Some(io) => io,
                        None => return Err("qtcp listener stopped".into()),
                    },
                    second = async {
                        if let Some((_,incoming))=&mut second_listener { incoming.recv().await }
                        else { std::future::pending::<Option<QStream>>().await }
                    } => match second {
                        Some(io)=>io,
                        None=>return Err("qtcp IPv6 listener stopped".into()),
                    },
                };
                let io=io.claim();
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
        }
    }

    #[tokio::main(flavor = "current_thread")]
    pub async fn run() -> Result<(), Error> {
        let args: Vec<_> = std::env::args().skip(1).collect();
        let groups = match args.as_slice() {
            [command,path] if command=="keygen" => {println!("{}",super::tls_config::generate_key(path)?);return Ok(());}
            [command,path] if command=="fingerprint" => {println!("{}",super::tls_config::fingerprint_file(path)?);return Ok(());}
            [flag, path] if flag == "-c" || flag == "--config" => Settings::load_all(Path::new(path))?,
            [flag] if flag == "-h" || flag == "--help" => {
                println!("Usage: qtcp_tunnel -c config.toml\n       qtcp_tunnel keygen key.pem\n       qtcp_tunnel fingerprint key.pem\nSee examples/TUNNELS.md. The legacy positional invocation is still supported.");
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
