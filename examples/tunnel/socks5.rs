//! Minimal CONNECT-only SOCKS5 adapter. DNS is resolved by the H2 acceptor.
use http::uri::Authority;
use serde::Deserialize;
use std::{io, net::{Ipv4Addr, Ipv6Addr}};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SocksAuth {
    username: String,
    password: String,
}
impl SocksAuth {
    pub fn validate(&self) -> io::Result<()> {
        if !(1..=255).contains(&self.username.len()) || !(1..=255).contains(&self.password.len()) {
            return Err(invalid("SOCKS5 username and password must each be 1–255 bytes"));
        }
        Ok(())
    }
}
fn invalid(msg: &'static str) -> io::Error { io::Error::new(io::ErrorKind::InvalidData, msg) }

pub async fn reply(stream: &mut (impl AsyncWrite + Unpin), status: u8) -> io::Result<()> {
    stream.write_all(&[5, status, 0, 1, 0, 0, 0, 0, 0, 0]).await
}
async fn authenticate(stream: &mut (impl AsyncRead + AsyncWrite + Unpin), auth: &SocksAuth) -> io::Result<()> {
    if stream.read_u8().await? != 1 { return Err(invalid("invalid SOCKS5 authentication version")); }
    let username_len = stream.read_u8().await? as usize;
    let mut username = vec![0; username_len];
    stream.read_exact(&mut username).await?;
    let password_len = stream.read_u8().await? as usize;
    let mut password = vec![0; password_len];
    stream.read_exact(&mut password).await?;
    let ok = username == auth.username.as_bytes() && password == auth.password.as_bytes();
    stream.write_all(&[1, u8::from(!ok)]).await?;
    if !ok { return Err(io::Error::new(io::ErrorKind::PermissionDenied, "SOCKS5 authentication failed")); }
    Ok(())
}

pub async fn destination(stream: &mut (impl AsyncRead + AsyncWrite + Unpin), auth: Option<&SocksAuth>) -> io::Result<Authority> {
    let mut greeting = [0; 2];
    stream.read_exact(&mut greeting).await?;
    if greeting[0] != 5 || greeting[1] == 0 { return Err(invalid("invalid SOCKS5 greeting")); }
    let mut methods = vec![0; greeting[1] as usize];
    stream.read_exact(&mut methods).await?;
    let required = if auth.is_some() { 2 } else { 0 };
    if !methods.contains(&required) {
        stream.write_all(&[5, 255]).await?;
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "no supported SOCKS5 authentication method"));
    }
    stream.write_all(&[5, required]).await?;
    if let Some(auth) = auth { authenticate(stream, auth).await?; }
    let mut head = [0; 4];
    stream.read_exact(&mut head).await?;
    if head[0] != 5 || head[2] != 0 { reply(stream, 1).await?; return Err(invalid("invalid SOCKS5 request")); }
    if head[1] != 1 { reply(stream, 7).await?; return Err(invalid("only SOCKS5 CONNECT is supported")); }
    let host = match head[3] {
        1 => { let mut a = [0; 4]; stream.read_exact(&mut a).await?; Ipv4Addr::from(a).to_string() }
        4 => { let mut a = [0; 16]; stream.read_exact(&mut a).await?; format!("[{}]", Ipv6Addr::from(a)) }
        3 => {
            let n = stream.read_u8().await? as usize;
            let mut domain = vec![0; n];
            stream.read_exact(&mut domain).await?;
            match String::from_utf8(domain) {
                Ok(host) if !host.is_empty() && host.is_ascii() && host.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')) => host,
                _ => { reply(stream, 8).await?; return Err(invalid("invalid SOCKS5 domain")); }
            }
        }
        _ => { reply(stream, 8).await?; return Err(invalid("unsupported SOCKS5 address type")); }
    };
    let port = stream.read_u16().await?;
    if port == 0 { reply(stream, 1).await?; return Err(invalid("zero target port")); }
    match format!("{host}:{port}").parse::<Authority>() {
        Ok(authority) => Ok(authority),
        Err(_) => { reply(stream, 8).await?; Err(invalid("invalid CONNECT authority")) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn preserves_pipelined_application_data_and_resolves_domain_at_server() {
        let (mut client, mut proxy) = tokio::io::duplex(128);
        let app = async {
            let mut req = vec![5, 1, 0, 5, 1, 0, 3, 12];
            req.extend_from_slice(b"example.test");
            req.extend_from_slice(&443u16.to_be_bytes());
            req.extend_from_slice(b"GET");
            client.write_all(&req).await.unwrap();
            let mut answer = [0; 2];
            client.read_exact(&mut answer).await.unwrap();
            assert_eq!(answer, [5, 0]);
            let mut answer = [0; 10];
            client.read_exact(&mut answer).await.unwrap();
            assert_eq!(answer[1], 0);
        };
        let parse = async {
            assert_eq!(destination(&mut proxy, None).await.unwrap().as_str(), "example.test:443");
            reply(&mut proxy, 0).await.unwrap();
            let mut payload = [0; 3];
            proxy.read_exact(&mut payload).await.unwrap();
            assert_eq!(&payload, b"GET");
        };
        tokio::join!(app, parse);
    }

    #[tokio::test]
    async fn authenticated_ipv6_connect() {
        let auth = SocksAuth { username: "u".into(), password: "p".into() };
        let (mut client, mut proxy) = tokio::io::duplex(128);
        let app = async {
            client.write_all(&[5, 1, 2]).await.unwrap();
            let mut answer = [0; 2];
            client.read_exact(&mut answer).await.unwrap();
            assert_eq!(answer, [5, 2]);
            client.write_all(&[1, 1, b'u', 1, b'p']).await.unwrap();
            client.read_exact(&mut answer).await.unwrap();
            assert_eq!(answer, [1, 0]);
            let mut req = vec![5, 1, 0, 4];
            req.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
            req.extend_from_slice(&8080u16.to_be_bytes());
            client.write_all(&req).await.unwrap();
        };
        let parse = async {
            assert_eq!(destination(&mut proxy, Some(&auth)).await.unwrap().as_str(), "[::1]:8080");
        };
        tokio::join!(app, parse);
    }

    #[tokio::test]
    async fn wrong_password_is_rejected() {
        let auth = SocksAuth { username: "u".into(), password: "p".into() };
        let (mut client, mut proxy) = tokio::io::duplex(128);
        let app = async {
            client.write_all(&[5, 1, 2, 1, 1, b'u', 1, b'x']).await.unwrap();
            let mut answer = [0; 4];
            client.read_exact(&mut answer).await.unwrap();
            assert_eq!(answer, [5, 2, 1, 1]);
        };
        let parse = async {
            assert_eq!(destination(&mut proxy, Some(&auth)).await.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        };
        tokio::join!(app, parse);
    }
}
