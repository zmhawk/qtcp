//! HTTP/2 CONNECT framing. Transport is supplied by the unified qtcp entry point.
use bytes::{Bytes, BytesMut};
use h2::{RecvStream, SendStream};
use http::{Method, Request, Response, StatusCode, Version, uri::Authority};
use super::{socks5, services::{self, Egress, Routing}};
use std::{future::poll_fn, io, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};
type Error = Box<dyn std::error::Error + Send + Sync>;
const AUTHORITY: &str = "tunnel.invalid:443";
// Do not impose a smaller application flow-control window than qtcp.
const WINDOW: u32 = smoltcp::socket::tcp::HostedBufferConfig::DEFAULT_RX_BYTES as u32;
// The HTTP/2 encoder's local queue is separate from the network flow window.
// Larger frames and source reads reduce wakeups and frame bookkeeping.
const SEND_BUFFER: usize = 4 * 1024 * 1024;
const FRAME_SIZE: u32 = 64 * 1024;
const READ_BATCH: usize = 256 * 1024;
const SETUP: Duration = Duration::from_secs(10);

async fn upload(mut src: impl AsyncRead + Unpin, mut dst: SendStream<Bytes>) -> Result<(), Error> {
    let mut buf = BytesMut::with_capacity(READ_BATCH);
    loop {
        if buf.capacity() == 0 { buf.reserve(READ_BATCH); }
        let n = src.read_buf(&mut buf).await?;
        if n == 0 {
            dst.send_data(Bytes::new(), true)?;
            return Ok(());
        }
        let mut rest = buf.split_to(n).freeze();
        while !rest.is_empty() {
            dst.reserve_capacity(rest.len());
            let granted = match poll_fn(|cx| dst.poll_capacity(cx)).await {
                Some(Ok(0)) => continue,
                Some(Ok(n)) => n,
                Some(Err(e)) => return Err(e.into()),
                None => return Err(io::Error::from(io::ErrorKind::BrokenPipe).into()),
            };
            let chunk = rest.split_to(granted.min(rest.len()));
            dst.send_data(chunk, false)?;
        }
    }
}

async fn download(mut src: RecvStream, mut dst: impl AsyncWrite + Unpin) -> Result<(), Error> {
    while let Some(chunk) = src.data().await {
        let chunk = chunk?;
        dst.write_all(&chunk).await?;
        src.flow_control().release_capacity(chunk.len())?;
    }
    dst.shutdown().await?;
    Ok(())
}

async fn bridge(io: &mut TcpStream, rx: RecvStream, tx: SendStream<Bytes>) -> Result<(), Error> {
    let (read, write) = io.split();
    tokio::try_join!(upload(read, tx), download(rx, write))?;
    Ok(())
}

pub async fn dial<T: AsyncRead + AsyncWrite + Unpin>(
    local: &mut TcpStream,
    upstream: T,
    destination: Option<&Authority>,
    service_name: Option<&str>,
    socks_connected: &mut bool,
) -> Result<(), Error> {
    let (client, connection) = timeout(
        SETUP,
        h2::client::Builder::new()
            .max_send_buffer_size(SEND_BUFFER)
            .max_frame_size(FRAME_SIZE)
            .initial_window_size(WINDOW)
            .initial_connection_window_size(WINDOW)
            .handshake(upstream),
    )
    .await??;
    let request = async {
        let mut client = timeout(SETUP, client.ready()).await??;
        let mut request = Request::builder()
            .method(Method::CONNECT)
            .version(Version::HTTP_2)
            .uri(destination.map_or(AUTHORITY, Authority::as_str));
        if let Some(name) = service_name {
            request = request.header(services::HEADER, http::HeaderValue::from_bytes(name.as_bytes())?);
        }
        let connect = request.body(())?;
        let (reply, send) = client.send_request(connect, false)?;
        let reply = timeout(SETUP, reply).await??;
        if !reply.status().is_success() {
            return Err(io::Error::other(format!("CONNECT: {}", reply.status())).into());
        }
        if destination.is_some() {
            socks5::reply(local, 0).await?;
            *socks_connected = true;
        }
        bridge(local, reply.into_body(), send).await
    };
    tokio::pin!(connection);
    tokio::select! {
        // Drive H2 I/O while CONNECT and both copies run.
        biased;
        outcome = request => {
            outcome?;
            // Flush DATA/END_STREAM already queued by the last upload, even
            // if the other direction finished before we did.
            timeout(SETUP, &mut connection).await??;
            Ok(())
        },
        outcome = &mut connection => {
            outcome?;
            Err(io::Error::new(io::ErrorKind::UnexpectedEof, "HTTP/2 connection closed").into())
        }
    }
}

fn requested_target(authority: &Authority) -> Option<(String, u16)> {
    // CONNECT must be an authority, not a URL or user-info. DNS resolution
    // belongs to the acceptor; bracketed IPv6 literals work as well.
    if authority.as_str().contains('@') { return None; }
    let port = authority.port_u16().filter(|port| *port != 0)?;
    let host = authority.host().trim_start_matches('[').trim_end_matches(']');
    if host.is_empty() { return None; }
    Some((host.to_owned(), port))
}

pub async fn accept<T: AsyncRead + AsyncWrite + Unpin>(
    io: T,
    routing: Routing,
) -> Result<(), Error> {
    let mut conn = timeout(
        SETUP,
        h2::server::Builder::new()
            .max_send_buffer_size(SEND_BUFFER)
            .max_frame_size(FRAME_SIZE)
            .initial_window_size(WINDOW)
            .initial_connection_window_size(WINDOW)
            .max_concurrent_streams(1)
            .handshake(io),
    )
    .await??;
    while let Some(request) = conn.accept().await {
        let (req, mut reply) = request?;
        if req.method() != Method::CONNECT {
            reply.send_response(
                Response::builder().status(StatusCode::METHOD_NOT_ALLOWED).body(())?, true,
            )?;
            continue;
        }
        let mut headers = req.headers().get_all(services::HEADER).iter();
        let name = match headers.next() {
            Some(value) => {
                let Ok(name) = std::str::from_utf8(value.as_bytes()) else {
                    reply.send_response(Response::builder().status(StatusCode::BAD_REQUEST).body(())?, true)?;
                    continue;
                };
                if headers.next().is_some() || services::validate_name(name).is_err() {
                    reply.send_response(Response::builder().status(StatusCode::BAD_REQUEST).body(())?, true)?;
                    continue;
                }
                Some(name)
            }
            None => None,
        };
        let Some(egress) = routing.select(name) else {
            let status = if routing.is_forbidden(name) { StatusCode::FORBIDDEN } else { StatusCode::NOT_FOUND };
            reply.send_response(Response::builder().status(status).body(())?, true)?;
            continue;
        };
        let target = match (egress, req.uri().authority()) {
            (Egress::Fixed(addr), Some(authority)) if authority.as_str() == AUTHORITY =>
                Some((addr.ip().to_string(), addr.port())),
            (Egress::Dynamic, Some(authority)) if req.uri().scheme().is_none()
                && req.uri().path_and_query().is_none() => requested_target(authority),
            _ => None,
        };
        let Some((host, port)) = target else {
            reply.send_response(Response::builder().status(StatusCode::BAD_REQUEST).body(())?, true)?;
            continue;
        };
        tokio::spawn(async move {
            let result: Result<(), Error> = async {
                let Ok(Ok(mut upstream)) = timeout(SETUP, TcpStream::connect((host.as_str(), port))).await else {
                    reply.send_response(
                        Response::builder().status(StatusCode::BAD_GATEWAY).body(())?, true,
                    )?;
                    return Ok(());
                };
                upstream.set_nodelay(true)?;
                let send = reply.send_response(Response::new(()), false)?;
                bridge(&mut upstream, req.into_body(), send).await
            }
            .await;
            if let Err(e) = result { eprintln!("CONNECT stream: {e}"); }
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn authorities_support_dns_and_both_address_families() {
        for (authority, host, port) in [
            ("example.test:443", "example.test", 443),
            ("127.0.0.1:80", "127.0.0.1", 80),
            ("[::1]:8080", "::1", 8080),
        ] {
            assert_eq!(requested_target(&authority.parse().unwrap()), Some((host.to_owned(), port)));
        }
        assert!(requested_target(&"example.test:0".parse().unwrap()).is_none());
        assert!(requested_target(&"example.test".parse().unwrap()).is_none());
    }
}
