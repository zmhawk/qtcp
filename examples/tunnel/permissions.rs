//! Authorization follows TLS client authentication. In raw-key mode a pinned
//! SPKI fingerprint identifies the client; explicit legacy X.509 mode retains
//! exact leaf-certificate identity. Neither trusts source IP or peer claims.
use super::{services::Routing, tls_config};
use rustls::pki_types::CertificateDer;
use serde::Deserialize;
use std::{collections::{BTreeMap, BTreeSet}, io, path::{Path, PathBuf}, sync::Arc};

type Error = Box<dyn std::error::Error + Send + Sync>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientSpec {
    pub cert: Option<PathBuf>,
    pub fingerprint: Option<tls_config::Fingerprint>,
    #[serde(default)]
    pub services: BTreeSet<String>,
}

struct Client {
    name: Arc<str>,
    services: Arc<BTreeSet<String>>,
}

#[derive(Debug,PartialEq,Eq,PartialOrd,Ord)]
enum Identity {
    Raw(tls_config::Fingerprint),
    Certificate(Vec<u8>),
}

#[derive(Clone)]
pub struct ClientPermissions {
    raw: bool,
    clients: Arc<BTreeMap<Identity,Client>>,
}

impl ClientPermissions {
    pub fn load(base: &Path, specs: BTreeMap<String, ClientSpec>, raw: bool) -> Result<Self, Error> {
        let mut clients = BTreeMap::new();
        for (name, spec) in specs {
            let id=match (raw,spec.fingerprint,spec.cert) {
                (true,Some(fp),None)=>Identity::Raw(fp),
                (false,None,Some(cert))=>{
                    let path=base.join(cert);
                    let path=path.to_str().ok_or("client certificate path is not UTF-8")?;
                    let cert=tls_config::certs(path).map_err(|e|format!("clients.{name}.cert: {e}"))?;
                    Identity::Certificate(cert[0].as_ref().to_vec())
                }
                (true,_,_)=>return Err(format!("clients.{name}: raw public key mode requires fingerprint, not cert").into()),
                (false,_,_)=>return Err(format!("clients.{name}: explicit X.509 mode requires cert, not fingerprint").into()),
            };
            if clients.insert(id,Client{name:Arc::from(name.as_str()),services:Arc::new(spec.services)}).is_some(){
                return Err(format!("clients.{name}: duplicate identity; assign a key to only one client").into());
            }
        }
        Ok(Self{raw,clients:Arc::new(clients)})
    }
    pub fn fingerprints(&self)->Option<BTreeSet<tls_config::Fingerprint>>{
        self.raw.then(||self.clients.keys().filter_map(|id|match id{Identity::Raw(fp)=>Some(*fp),_=>None}).collect())
    }
    fn identify(&self, certificates: Option<&[CertificateDer<'_>]>) -> io::Result<&Client> {
        super::services::route_policy::first_leaf(certificates)
            .and_then(|leaf| {
                let id=if self.raw {Identity::Raw(tls_config::Fingerprint::from_spki(leaf.as_ref()))}
                    else {Identity::Certificate(leaf.as_ref().to_vec())};
                self.clients.get(&id)
            })
            .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "TLS client identity is not listed in clients"))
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
    fn raw_key_acl_uses_fingerprint_and_rejects_duplicates_or_legacy_fields() {
        let a=CertificateDer::from(vec![1,2,3]);
        let b=CertificateDer::from(vec![4,5,6]);
        let fp=tls_config::Fingerprint::from_spki(a.as_ref());
        let spec=||ClientSpec{cert:None,fingerprint:Some(fp),services:BTreeSet::from(["web".into()])};
        let acl=ClientPermissions::load(Path::new("."),BTreeMap::from([("alice".into(),spec())]),true).unwrap();
        assert_eq!(acl.fingerprints(),Some(BTreeSet::from([fp])));
        assert_eq!(acl.identify(Some(&[a])).unwrap().name.as_ref(),"alice");
        assert!(acl.identify(Some(&[b])).is_err());
        assert!(ClientPermissions::load(Path::new("."),BTreeMap::from([("a".into(),spec()),("b".into(),spec())]),true).is_err());
        assert!(ClientPermissions::load(Path::new("."),BTreeMap::from([("a".into(),spec())]),false).is_err());
        let mut mixed=spec();mixed.cert=Some("not-a-cert.pem".into());
        assert!(ClientPermissions::load(Path::new("."),BTreeMap::from([("a".into(),mixed)]),true).is_err());
    }

    #[test]
    fn exact_leaf_identity_and_deny_by_default() {
        let web = Egress::Fixed("127.0.0.1:80".parse().unwrap());
        let ssh = Egress::Fixed("127.0.0.1:22".parse().unwrap());
        let routing = Routing::Named(Arc::new(NamedRoutes { services: BTreeMap::from([("web".into(), web), ("ssh".into(), ssh)]), forwards: BTreeMap::from([("b".into(), BTreeMap::from([("web".into(), Egress::Reverse(Arc::new(Broker::default())))]))]) }));
        let acl = ClientPermissions{raw:false,clients:Arc::new(BTreeMap::from([
            (Identity::Certificate(vec![1]), Client { name: "a".into(), services: Arc::new(BTreeSet::from(["web".into()])) }),
            (Identity::Certificate(vec![2]), Client { name: "b".into(), services: Arc::new(BTreeSet::from(["ssh".into()])) }),
        ]))};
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
        assert!(authorize(Some(&ClientPermissions{raw:false,clients:Arc::new(BTreeMap::new())}), Some(&a), routing.clone()).is_err());
        assert!(authorize(None, None, routing).unwrap().select(Some("ssh"), false).is_some());
    }
}
