//! Fixed-target TCP or HTTP/2 CONNECT tunnel over one qtcp data plane.
#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("qtcp_tunnel requires Linux and CAP_NET_RAW; see examples/TUNNELS.md");
    std::process::exit(1);
}
#[cfg(target_os = "linux")]
#[path = "tunnel/http2.rs"]
mod http2;
#[cfg(target_os = "linux")]
#[path = "tunnel/qtcp_stream.rs"]
mod qtcp_stream;
#[cfg(target_os = "linux")]
#[path = "tunnel/tls_config.rs"]
mod tls_config;

#[cfg(target_os = "linux")]
fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    linux::run()
}

#[cfg(target_os = "linux")]
mod linux {
    use super::{
        http2,
        qtcp_stream::{self, Dialer, QStream},
        tls_config::TlsConfig,
    };
    use std::{
        io,
        net::{Ipv4Addr, SocketAddr},
        sync::Arc,
        time::Duration,
    };
    use tokio::{
        io::{AsyncRead, AsyncWrite},
        net::{TcpListener, TcpStream},
        sync::Semaphore,
        time::timeout,
    };
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    type Error = Box<dyn std::error::Error + Send + Sync>;
    const SETUP: Duration = Duration::from_secs(10);
    const LIMIT: usize = 8;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Protocol {
        Tcp,
        H2,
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
        // Let Tokio handle backpressure and half-close. The wire side writes
        // into qtcp directly; the local side is the existing application.
        tokio::io::copy_bidirectional_with_sizes(&mut local, &mut wire, 256 * 1024, 256 * 1024)
            .await?;
        Ok(())
    }

    async fn dial_protocol<T: AsyncRead + AsyncWrite + Unpin>(
        local: TcpStream,
        wire: T,
        protocol: Protocol,
    ) -> Result<(), Error> {
        match protocol {
            Protocol::Tcp => relay_tcp(local, wire).await,
            Protocol::H2 => http2::dial(local, wire).await,
        }
    }
    async fn accept_protocol<T: AsyncRead + AsyncWrite + Unpin>(
        wire: T,
        target: SocketAddr,
        protocol: Protocol,
    ) -> Result<(), Error> {
        match protocol {
            Protocol::Tcp => {
                let local = timeout(SETUP, TcpStream::connect(target)).await??;
                local.set_nodelay(true)?;
                relay_tcp(local, wire).await
            }
            Protocol::H2 => http2::accept(wire, target).await,
        }
    }

    async fn dial(
        local: TcpStream,
        dialer: Dialer,
        config: TlsConfig,
        protocol: Protocol,
    ) -> Result<(), Error> {
        let upstream = timeout(SETUP, dialer.connect()).await??;
        match config {
            TlsConfig::Plain if protocol == Protocol::Tcp => {
                qtcp_stream::relay_plain_tcp(local, upstream).await?;
                Ok(())
            }
            TlsConfig::Plain => dial_protocol(local, upstream, protocol).await,
            TlsConfig::Dial(config, name) => {
                let tls =
                    timeout(SETUP, TlsConnector::from(config).connect(name, upstream)).await??;
                verify_alpn(protocol, tls.get_ref().1.alpn_protocol())?;
                dial_protocol(local, tls, protocol).await
            }
            _ => Err("wrong TLS role".into()),
        }
    }
    async fn accept(
        io: QStream,
        target: SocketAddr,
        config: TlsConfig,
        protocol: Protocol,
    ) -> Result<(), Error> {
        match config {
            TlsConfig::Plain if protocol == Protocol::Tcp => {
                let local = timeout(SETUP, TcpStream::connect(target)).await??;
                local.set_nodelay(true)?;
                qtcp_stream::relay_plain_tcp(local, io).await?;
                Ok(())
            }
            TlsConfig::Plain => accept_protocol(io, target, protocol).await,
            TlsConfig::Accept(config) => {
                let tls = timeout(SETUP, TlsAcceptor::from(config).accept(io)).await??;
                verify_alpn(protocol, tls.get_ref().1.alpn_protocol())?;
                accept_protocol(tls, target, protocol).await
            }
            _ => Err("wrong TLS role".into()),
        }
    }

    #[tokio::main(flavor = "current_thread")]
    pub async fn run() -> Result<(), Error> {
        let args: Vec<_> = std::env::args().collect();
        let [
            _,
            protocol,
            mode,
            interface,
            local_ip,
            peer_ip,
            wire_port,
            app,
            extra @ ..,
        ] = &args[..]
        else {
            return Err("usage: qtcp_tunnel tcp|h2 dial|accept interface local-ipv4 peer-ipv4 qtcp-port loopback-app:port [TLS_ARGS]; see examples/TUNNELS.md".into());
        };
        let protocol = match protocol.as_str() {
            "tcp" => Protocol::Tcp,
            "h2" => Protocol::H2,
            _ => return Err("expected tcp or h2".into()),
        };
        let is_dial = match mode.as_str() {
            "dial" => true,
            "accept" => false,
            _ => return Err("expected dial or accept".into()),
        };
        let config = TlsConfig::parse(is_dial, extra, protocol == Protocol::H2)?;
        let local_ip: Ipv4Addr = local_ip.parse()?;
        let peer_ip: Ipv4Addr = peer_ip.parse()?;
        let wire_port: u16 = wire_port.parse()?;
        let app: SocketAddr = app.parse()?;
        if !app.ip().is_loopback() || app.port() == 0 {
            return Err("this demo requires a loopback app endpoint".into());
        }
        let (dialer, mut inbound) =
            qtcp_stream::start(is_dial, interface, local_ip, peer_ip, wire_port, LIMIT)?;
        eprintln!(
            "qtcp_tunnel {protocol:?} {mode}: {app}; TLS={}",
            config.enabled()
        );
        if is_dial {
            let listener = TcpListener::bind(app).await?;
            let slots = Arc::new(Semaphore::new(LIMIT));
            loop {
                let permit = slots.clone().acquire_owned().await?;
                let (io, _) = listener.accept().await?;
                let config = config.clone();
                let dialer = dialer.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let result = async {
                        io.set_nodelay(true)?;
                        dial(io, dialer, config, protocol).await
                    }
                    .await;
                    if let Err(e) = result {
                        eprintln!("qtcp tunnel connection: {e}");
                    }
                });
            }
        } else {
            while let Some(io) = inbound.recv().await {
                let config = config.clone();
                tokio::spawn(async move {
                    if let Err(e) = accept(io, app, config, protocol).await {
                        eprintln!("qtcp tunnel connection: {e}");
                    }
                });
            }
            Err("qtcp listener stopped".into())
        }
    }
}
