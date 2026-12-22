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
#[path = "tunnel/socks5.rs"]
mod socks5;
#[cfg(target_os = "linux")]
#[path = "tunnel/tls_config.rs"]
mod tls_config;

#[cfg(target_os = "linux")]
fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> { linux::run() }

#[cfg(target_os = "linux")]
mod linux {
    use super::{
        config::{Mode, Protocol, Settings},
        firewall::Firewall, http2, qtcp_stream::{self, Dialer, QStream},
        socks5::{self, SocksAuth}, tls_config::TlsConfig,
    };
    use std::{io, path::Path, sync::Arc, time::Duration};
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
    ) -> Result<(), Error> {
        let destination = if dynamic {
            Some(timeout(SETUP, socks5::destination(&mut local, auth)).await??)
        } else { None };
        if protocol == Protocol::Tcp {
            let upstream = timeout(SETUP, dialer.connect()).await??;
            return match config {
                TlsConfig::Plain => Ok(qtcp_stream::relay_plain_tcp(local, upstream).await?),
                TlsConfig::Dial(config, name) => {
                    let tls = timeout(SETUP, TlsConnector::from(config).connect(name, upstream)).await??;
                    relay_tcp(local, tls).await
                }
                _ => Err("wrong TLS role".into()),
            };
        }
        let mut socks_connected = false;
        let result: Result<(), Error> = async {
            let upstream = timeout(SETUP, dialer.connect()).await??;
            match config {
                TlsConfig::Plain => http2::dial(&mut local, upstream, destination.as_ref(), &mut socks_connected).await,
                TlsConfig::Dial(config, name) => {
                    let tls = timeout(SETUP, TlsConnector::from(config).connect(name, upstream)).await??;
                    verify_alpn(protocol, tls.get_ref().1.alpn_protocol())?;
                    http2::dial(&mut local, tls, destination.as_ref(), &mut socks_connected).await
                }
                _ => Err("wrong TLS role".into()),
            }
        }.await;
        if result.is_err() && dynamic && !socks_connected {
            let _ = socks5::reply(&mut local, 1).await;
        }
        result
    }

    async fn accept(
        io: QStream,
        target: http2::Egress,
        config: TlsConfig,
        protocol: Protocol,
    ) -> Result<(), Error> {
        if protocol == Protocol::Tcp {
            let http2::Egress::Fixed(target) = target else { return Err("TCP mode requires a fixed target".into()); };
            return match config {
                TlsConfig::Plain => {
                    let local = timeout(SETUP, TcpStream::connect(target)).await??;
                    local.set_nodelay(true)?;
                    Ok(qtcp_stream::relay_plain_tcp(local, io).await?)
                }
                TlsConfig::Accept(config) => {
                    let tls = timeout(SETUP, TlsAcceptor::from(config).accept(io)).await??;
                    let local = timeout(SETUP, TcpStream::connect(target)).await??;
                    local.set_nodelay(true)?;
                    relay_tcp(local, tls).await
                }
                _ => Err("wrong TLS role".into()),
            };
        }
        match config {
            TlsConfig::Plain => http2::accept(io, target).await,
            TlsConfig::Accept(config) => {
                let tls = timeout(SETUP, TlsAcceptor::from(config).accept(io)).await??;
                verify_alpn(protocol, tls.get_ref().1.alpn_protocol())?;
                http2::accept(tls, target).await
            }
            _ => Err("wrong TLS role".into()),
        }
    }

    async fn serve(config: Settings) -> Result<(), Error> {
        // Check the local listener before changing the firewall.
        let listener = match config.listen {
            Some(addr) => Some(TcpListener::bind(addr).await?),
            None => None,
        };
        let _firewall = Firewall::install(&config)?;
        let is_dial = config.mode == Mode::Dial;
        let (dialer, mut inbound) = qtcp_stream::start(
            is_dial, &config.interface, config.local_ip, config.peer_ip,
            config.wire_port, config.max_connections, config.fixed_bps,
        )?;
        eprintln!("qtcp_tunnel {:?} {:?}: local={} peer={} port={}, interface={}, TLS={}, dynamic={}",
            config.protocol, config.mode, config.local_ip,
            config.peer_ip.map(|peer| peer.to_string()).unwrap_or_else(|| "any IPv4".into()), config.wire_port,
            config.interface, config.tls.enabled(), config.dynamic);
        if let Some(listener) = listener {
            eprintln!("listening on {}", listener.local_addr()?);
            let slots = Arc::new(Semaphore::new(config.max_connections));
            loop {
                let permit = slots.clone().acquire_owned().await?;
                let (io, _) = listener.accept().await?;
                let tls = config.tls.clone();
                let dialer = dialer.clone();
                let protocol = config.protocol;
                let dynamic = config.dynamic;
                let auth = config.socks_auth.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let result = async {
                        io.set_nodelay(true)?;
                        dial(io, dialer, tls, protocol, dynamic, auth.as_ref()).await
                    }.await;
                    if let Err(e) = result { eprintln!("qtcp tunnel connection: {e}"); }
                });
            }
        } else {
            let target = match config.target {
                Some(target) => http2::Egress::Fixed(target),
                None => http2::Egress::Dynamic,
            };
            while let Some(io) = inbound.recv().await {
                let tls = config.tls.clone();
                let protocol = config.protocol;
                tokio::spawn(async move {
                    if let Err(e) = accept(io, target, tls, protocol).await {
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
        let config = match args.as_slice() {
            [flag, path] if flag == "-c" || flag == "--config" => Settings::load(Path::new(path))?,
            [flag] if flag == "-h" || flag == "--help" => {
                println!("Usage: qtcp_tunnel -c config.toml\nSee examples/TUNNELS.md. The legacy positional invocation is still supported.");
                return Ok(());
            }
            [] => Settings::load(Path::new("qtcp.toml"))?,
            _ => Settings::legacy(&args)?,
        };
        // Register signals before installing rules. Dropping serve on normal
        // SIGINT/SIGTERM releases the exact rule through its RAII guard.
        let mut term = signal(SignalKind::terminate())?;
        let mut interrupt = signal(SignalKind::interrupt())?;
        tokio::select! {
            result = serve(config) => result,
            _ = term.recv() => Ok(()),
            _ = interrupt.recv() => Ok(()),
        }
    }
}
