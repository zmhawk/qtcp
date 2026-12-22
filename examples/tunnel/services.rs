//! Named mappings share one transport listener and path state. Names are
//! selectors, not credentials. H2 uses a request header; named TCP uses a
//! short opening preface, never inserted into legacy single-target streams.
use std::{collections::{BTreeMap, BTreeSet}, io, net::SocketAddr, sync::Arc};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use http::HeaderValue;

pub const HEADER: &str = "qtcp-service";
const MAGIC: &[u8; 5] = b"QTCS1";

#[derive(Clone, Copy, Debug)]
pub enum Egress {
    Fixed(SocketAddr),
    Dynamic,
}

#[derive(Clone)]
pub enum Routing {
    Single(Egress),
    Named(Arc<BTreeMap<String, Egress>>),
    Restricted(Arc<BTreeMap<String, Egress>>, Arc<BTreeSet<String>>),
}
impl Routing {
    pub fn select(&self, name: Option<&str>) -> Option<Egress> {
        match (self, name) {
            (Self::Single(route), None) => Some(*route),
            (Self::Named(routes), Some(name)) => routes.get(name).copied(),
            (Self::Restricted(routes, allowed), Some(name)) if allowed.contains(name) => routes.get(name).copied(),
            _ => None,
        }
    }

    pub fn is_named(&self) -> bool { !matches!(self, Self::Single(_)) }

    pub fn restrict(self, allowed: Arc<BTreeSet<String>>) -> io::Result<Self> {
        match self {
            Self::Named(routes) => Ok(Self::Restricted(routes, allowed)),
            _ => Err(io::Error::new(io::ErrorKind::PermissionDenied, "client permissions require named routes")),
        }
    }

    pub fn is_forbidden(&self, name: Option<&str>) -> bool {
        matches!((self, name), (Self::Restricted(routes, allowed), Some(name))
            if routes.contains_key(name) && !allowed.contains(name))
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
    validate_name(name)?;
    let mut header = Vec::with_capacity(MAGIC.len() + 2 + name.len());
    header.extend_from_slice(MAGIC);
    header.extend_from_slice(&(name.len() as u16).to_be_bytes());
    header.extend_from_slice(name.as_bytes());
    wire.write_all(&header).await
}

pub async fn read_name(wire: &mut (impl AsyncRead + Unpin)) -> io::Result<String> {
    let mut magic = [0; 5];
    wire.read_exact(&mut magic).await?;
    if &magic != MAGIC { return Err(io::Error::new(io::ErrorKind::InvalidData, "missing named qtcp TCP preface")); }
    let len = wire.read_u16().await? as usize;
    let mut bytes = vec![0; len];
    wire.read_exact(&mut bytes).await?;
    let name = String::from_utf8(bytes).map_err(io::Error::other)?;
    validate_name(&name)?;
    Ok(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn tcp_service_preface_leaves_application_payload_untouched() {
        let (mut writer, mut reader) = tokio::io::duplex(128);
        write_name(&mut writer, "文件服务").await.unwrap();
        writer.write_all(b"payload").await.unwrap();
        assert_eq!(read_name(&mut reader).await.unwrap(), "文件服务");
        let mut payload = [0; 7];
        reader.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"payload");
    }

    #[test]
    fn names_have_no_implicit_fallback() {
        let fixed = Egress::Fixed("127.0.0.1:80".parse().unwrap());
        let routes = Routing::Named(Arc::new(BTreeMap::from([("web".into(), fixed)])));
        assert!(routes.select(Some("web")).is_some());
        assert!(routes.select(Some("unknown")).is_none());
        assert!(routes.select(None).is_none());
        assert!(Routing::Single(fixed).select(Some("web")).is_none());
        validate_name("网页服务").unwrap();
        assert!(validate_name("bad\nname").is_err());
    }
}
