//! Authorization follows TLS client authentication. The exact leaf
//! certificate, not the source IP, CN, or a client-supplied service name,
//! identifies a configured client.
use super::{services::Routing, tls_config};
use rustls::pki_types::CertificateDer;
use serde::Deserialize;
use std::{collections::{BTreeMap, BTreeSet}, io, path::{Path, PathBuf}, sync::Arc};

type Error = Box<dyn std::error::Error + Send + Sync>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientSpec {
    pub cert: PathBuf,
    #[serde(default)]
    pub services: BTreeSet<String>,
}

struct Client {
    name: Arc<str>,
    services: Arc<BTreeSet<String>>,
}

#[derive(Clone)]
pub struct ClientPermissions(Arc<BTreeMap<Vec<u8>, Client>>);

impl ClientPermissions {
    pub fn load(base: &Path, specs: BTreeMap<String, ClientSpec>) -> Result<Self, Error> {
        let mut clients = BTreeMap::new();
        for (name, spec) in specs {
            let path = base.join(&spec.cert);
            let path = path.to_str().ok_or("client certificate path is not UTF-8")?;
            let cert = tls_config::certs(path).map_err(|e| format!("clients.{name}.cert: {e}"))?;
            let leaf = cert[0].as_ref().to_vec();
            if clients.insert(leaf, Client { name: Arc::from(name.as_str()), services: Arc::new(spec.services) }).is_some() {
                return Err(format!("clients.{name}: duplicate leaf certificate; assign it to only one identity").into());
            }
        }
        Ok(Self(Arc::new(clients)))
    }

    fn identify(&self, certificates: Option<&[CertificateDer<'_>]>) -> io::Result<&Client> {
        super::services::route_policy::first_leaf(certificates)
            .and_then(|leaf| self.0.get(leaf.as_ref()))
            .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "TLS client certificate is not listed in clients"))
    }
}

pub fn authorize(permissions: Option<&ClientPermissions>, certificates: Option<&[CertificateDer<'_>]>,
                 routing: Routing) -> io::Result<Routing> {
    match permissions {
        None => Ok(routing),
        Some(permissions) => {
            let client = permissions.identify(certificates)?;
            eprintln!("authenticated qtcp client [{}]", client.name);
            routing.restrict(client.services.clone(), client.name.clone())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{services::{Egress, NamedRoutes}, reverse::Broker};
    #[test]
    fn exact_leaf_identity_and_deny_by_default() {
        let web = Egress::Fixed("127.0.0.1:80".parse().unwrap());
        let ssh = Egress::Fixed("127.0.0.1:22".parse().unwrap());
        let routing = Routing::Named(Arc::new(NamedRoutes { services: BTreeMap::from([("web".into(), web), ("ssh".into(), ssh)]), forwards: BTreeMap::from([("b".into(), BTreeMap::from([("web".into(), Egress::Reverse(Arc::new(Broker::default())))]))]) }));
        let acl = ClientPermissions(Arc::new(BTreeMap::from([
            (vec![1], Client { name: "a".into(), services: Arc::new(BTreeSet::from(["web".into()])) }),
            (vec![2], Client { name: "b".into(), services: Arc::new(BTreeSet::from(["ssh".into()])) }),
        ])));
        let a = [CertificateDer::from(vec![1]), CertificateDer::from(vec![2])];
        let b = [CertificateDer::from(vec![2])];
        let other = [CertificateDer::from(vec![3]), CertificateDer::from(vec![1])];
        let ar = authorize(Some(&acl), Some(&a), routing.clone()).unwrap();
        assert!(ar.select(Some("web"), false).is_some());
        assert!(ar.select(Some("ssh"), false).is_none());
        assert!(ar.is_forbidden(Some("ssh"), false));
        assert!(!ar.is_forbidden(Some("unknown"), false));
        let br = authorize(Some(&acl), Some(&b), routing.clone()).unwrap();
        assert!(br.select(Some("ssh"), false).is_some());
        assert!(br.select(Some("web"), false).is_none());
        assert!(ar.is_forbidden(Some("web"), true));
        assert!(ar.select(Some("web"), true).is_none());
        assert!(matches!(br.select(Some("web"), true), Some(Egress::Reverse(_))));
        assert!(br.is_forbidden(Some("web"), false));
        assert!(authorize(Some(&acl), Some(&other), routing.clone()).is_err());
        assert!(authorize(Some(&acl), None, routing.clone()).is_err());
        assert!(authorize(Some(&acl), Some(&[]), routing.clone()).is_err());
        assert!(authorize(Some(&ClientPermissions(Arc::new(BTreeMap::new()))), Some(&a), routing.clone()).is_err());
        assert!(authorize(None, None, routing).unwrap().select(Some("ssh"), false).is_some());
    }
}
