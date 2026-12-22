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

/// One long-lived HTTP/2 connection, driven independently of every CONNECT
/// stream. The caller keeps a SendRequest clone for future streams.
async fn keep_alive(mut ping: h2::PingPong, heartbeat: Duration) -> Result<(), Error> {
    loop {
        tokio::time::sleep(heartbeat).await;
        timeout(SETUP, ping.ping(h2::Ping::opaque())).await??;
    }
}

pub async fn session<T: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    upstream: T, window: u32, heartbeat: Duration,
) -> Result<h2::client::SendRequest<Bytes>, Error> {
    let (client, mut connection) = timeout(
        SETUP,
        h2::client::Builder::new()
            .max_send_buffer_size(SEND_BUFFER)
            .max_frame_size(FRAME_SIZE)
            .initial_window_size(window)
            .initial_connection_window_size(window)
            .handshake(upstream),
    ).await??;
    let ping = connection.ping_pong().ok_or("H2 ping handle unavailable")?;
    tokio::spawn(async move {
        let result = tokio::select! {
            result = connection => result.map_err(|e| -> Error { e.into() }),
            result = keep_alive(ping, heartbeat) => result,
        };
        if let Err(e) = result { eprintln!("H2 session closed: {e}"); }
    });
    Ok(client)
}

pub fn open_request(
    client: &mut h2::client::SendRequest<Bytes>,
    destination: Option<&Authority>, service_name: Option<&str>, reverse: bool,
) -> Result<(h2::client::ResponseFuture, SendStream<Bytes>), Error> {
    let mut request = Request::builder()
        .method(Method::CONNECT)
        .version(Version::HTTP_2)
        .uri(destination.map_or(AUTHORITY, Authority::as_str));
    if let Some(name) = service_name {
        request = request.header(services::HEADER, http::HeaderValue::from_bytes(name.as_bytes())?);
    }
    if reverse { request = request.header(services::DIRECTION_HEADER, "reverse"); }
    Ok(client.send_request(request.body(())?, false)?)
}

pub async fn forward(local: &mut TcpStream, reply: h2::client::ResponseFuture,
    send: SendStream<Bytes>, dynamic: bool, socks_connected: &mut bool) -> Result<(), Error> {
    let reply = timeout(SETUP, reply).await??;
    if !reply.status().is_success() {
        return Err(io::Error::other(format!("CONNECT: {}", reply.status())).into());
    }
    if dynamic {
        socks5::reply(local, 0).await?;
        *socks_connected = true;
    }
    bridge(local, reply.into_body(), send).await
}

pub async fn reverse(target: std::net::SocketAddr, reply: h2::client::ResponseFuture,
    send: SendStream<Bytes>, activated: tokio::sync::oneshot::Sender<()>) -> Result<(), Error> {
    // A standby stream has no setup deadline: the peer may be idle for hours.
    let reply = reply.await?;
    if !reply.status().is_success() {
        return Err(io::Error::other(format!("reverse CONNECT: {}", reply.status())).into());
    }
    let _ = activated.send(());
    let mut local = timeout(SETUP, TcpStream::connect(target)).await??;
    local.set_nodelay(true)?;
    bridge(&mut local, reply.into_body(), send).await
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
    window: u32,
    heartbeat: Duration,
) -> Result<(), Error> {
    let mut conn = timeout(
        SETUP,
        h2::server::Builder::new()
            .max_send_buffer_size(SEND_BUFFER)
            .max_frame_size(FRAME_SIZE)
            .initial_window_size(window)
            .initial_connection_window_size(window)
            .handshake(io),
    )
    .await??;
    let ping = conn.ping_pong().ok_or("H2 ping handle unavailable")?;
    let heartbeat_task = keep_alive(ping, heartbeat);
    tokio::pin!(heartbeat_task);
    loop {
        let request = tokio::select! {
            result = &mut heartbeat_task => return result,
            request = conn.accept() => match request {
                Some(request) => request,
                None => return Ok(()),
            },
        };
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
        let mut direction = req.headers().get_all(services::DIRECTION_HEADER).iter();
        let reverse = match (direction.next(), direction.next()) {
            (None, None) => false,
            (Some(value), None) if value.as_bytes() == b"reverse" => true,
            _ => {
                reply.send_response(Response::builder().status(StatusCode::BAD_REQUEST).body(())?, true)?;
                continue;
            }
        };
        let Some(egress) = routing.select(name, reverse) else {
            let status = if routing.is_forbidden(name, reverse) { StatusCode::FORBIDDEN } else { StatusCode::NOT_FOUND };
            reply.send_response(Response::builder().status(status).body(())?, true)?;
            continue;
        };
        let egress = match egress {
            Egress::Reverse(broker) if reverse && req.uri().authority().is_some_and(|a| a.as_str() == AUTHORITY) => {
                tokio::spawn(async move {
                    let mut registration = broker.register();
                    let result: Result<(), Error> = async {
                        let assignment = tokio::select! {
                            result = &mut registration => result?,
                            _ = poll_fn(|cx| reply.poll_reset(cx)) => return Ok(()),
                        };
                        let send = match reply.send_response(Response::new(()), false) {
                            Ok(send) => send,
                            Err(error) => { assignment.retry(); return Err(error.into()); }
                        };
                        let mut local = assignment.commit()?;
                        bridge(&mut local, req.into_body(), send).await
                    }.await;
                    if let Err(e) = result { eprintln!("reverse CONNECT: {e}"); }
                });
                continue;
            }
            Egress::Reverse(_) => {
                reply.send_response(Response::builder().status(StatusCode::BAD_REQUEST).body(())?, true)?;
                continue;
            }
            route if !reverse => route,
            _ => {
                reply.send_response(Response::builder().status(StatusCode::BAD_REQUEST).body(())?, true)?;
                continue;
            }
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
