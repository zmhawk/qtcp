//! Named mappings share one transport listener and path state. Names are
//! selectors, not credentials. H2 uses a request header; named TCP uses a
//! short opening preface, never inserted into legacy single-target streams.
use std::{collections::{BTreeMap, BTreeSet}, io, net::SocketAddr, sync::Arc};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use http::HeaderValue;

pub const HEADER: &str = "qtcp-service";
pub const DIRECTION_HEADER: &str = "qtcp-direction";
const REVERSE_MAGIC: &[u8; 5] = b"QTCR1";
const MAGIC: &[u8; 5] = b"QTCS1";

#[derive(Clone, Debug)]
pub enum Egress {
    Fixed(SocketAddr),
    Dynamic,
    Reverse(Arc<super::reverse::Broker>),
}

#[derive(Default)]
pub struct NamedRoutes {
    pub services: BTreeMap<String, Egress>,
    // Reverse registrations are scoped by the authenticated client identity
    // first, then the remote service name, never by service name alone.
    pub forwards: BTreeMap<String, BTreeMap<String, Egress>>,
}

#[derive(Clone)]
pub enum Routing {
    Single(Egress),
    Named(Arc<NamedRoutes>),
    Restricted(Arc<NamedRoutes>, Arc<BTreeSet<String>>, Arc<str>),
}
impl Routing {
    pub fn select(&self, name: Option<&str>, reverse: bool) -> Option<Egress> {
        match (self, name) {
            (Self::Single(route), None) if !reverse => Some(route.clone()),
            (Self::Named(routes), Some(name)) if !reverse => routes.services.get(name).cloned(),
            (Self::Restricted(routes, allowed, client), Some(name)) => {
                if reverse {
                    routes.forwards.get(client.as_ref())?.get(name).cloned()
                } else {
                    allowed.contains(name).then(|| routes.services.get(name).cloned()).flatten()
                }
            }
            _ => None,
        }
    }

    pub fn is_named(&self) -> bool { !matches!(self, Self::Single(_)) }

    pub fn restrict(self, allowed: Arc<BTreeSet<String>>, client: Arc<str>) -> io::Result<Self> {
        match self {
            Self::Named(routes) => Ok(Self::Restricted(routes, allowed, client)),
            _ => Err(io::Error::new(io::ErrorKind::PermissionDenied, "client permissions require named routes")),
        }
    }

    pub fn is_forbidden(&self, name: Option<&str>, reverse: bool) -> bool {
        let Some(name) = name else { return false; };
        match self {
            Self::Restricted(routes, _, client) if reverse =>
                routes.forwards.values().any(|r| r.contains_key(name))
                    && !routes.forwards.get(client.as_ref()).is_some_and(|r| r.contains_key(name)),
            Self::Restricted(routes, allowed, _) =>
                routes.services.contains_key(name) && !allowed.contains(name),
            Self::Named(routes) if reverse => routes.forwards.values().any(|r| r.contains_key(name)),
            _ => false,
        }
    }
}

pub fn validate_name(name: &str) -> io::Result<()> {
    if name.is_empty() || name.len() > u16::MAX as usize
        || name.trim() != name || name.chars().any(char::is_control)
        || HeaderValue::from_bytes(name.as_bytes()).is_err() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid named service"));
    }
    Ok(())
}

pub async fn write_name(wire: &mut (impl AsyncWrite + Unpin), name: &str) -> io::Result<()> {
    write_route(wire, name, false).await
}
pub async fn write_reverse(wire: &mut (impl AsyncWrite + Unpin), name: &str) -> io::Result<()> {
    write_route(wire, name, true).await
}
async fn write_route(wire: &mut (impl AsyncWrite + Unpin), name: &str, reverse: bool) -> io::Result<()> {
    validate_name(name)?;
    let mut header = Vec::with_capacity(MAGIC.len() + 2 + name.len());
    header.extend_from_slice(if reverse { REVERSE_MAGIC } else { MAGIC });
    header.extend_from_slice(&(name.len() as u16).to_be_bytes());
    header.extend_from_slice(name.as_bytes());
    wire.write_all(&header).await
}

pub async fn read_route(wire: &mut (impl AsyncRead + Unpin)) -> io::Result<(String, bool)> {
    let mut magic = [0; 5];
    wire.read_exact(&mut magic).await?;
    if &magic != MAGIC && &magic != REVERSE_MAGIC { return Err(io::Error::new(io::ErrorKind::InvalidData, "missing named qtcp TCP preface")); }
    let len = wire.read_u16().await? as usize;
    let mut bytes = vec![0; len];
    wire.read_exact(&mut bytes).await?;
    let name = String::from_utf8(bytes).map_err(io::Error::other)?;
    validate_name(&name)?;
    Ok((name, &magic == REVERSE_MAGIC))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn tcp_service_preface_leaves_application_payload_untouched() {
        let (mut writer, mut reader) = tokio::io::duplex(128);
        write_name(&mut writer, "文件服务").await.unwrap();
        writer.write_all(b"payload").await.unwrap();
        assert_eq!(read_route(&mut reader).await.unwrap(), ("文件服务".into(), false));
        let mut payload = [0; 7];
        reader.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"payload");
    }

    #[test]
    fn names_have_no_implicit_fallback() {
        let fixed = Egress::Fixed("127.0.0.1:80".parse().unwrap());
        let routes = Routing::Named(Arc::new(NamedRoutes { services: BTreeMap::from([("web".into(), fixed.clone())]), ..Default::default() }));
        assert!(routes.select(Some("web"), false).is_some());
        assert!(routes.select(Some("unknown"), false).is_none());
        assert!(routes.select(None, false).is_none());
        assert!(Routing::Single(fixed).select(Some("web"), false).is_none());
        validate_name("网页服务").unwrap();
        assert!(validate_name("bad\nname").is_err());
    }
}
