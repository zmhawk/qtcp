//! TLS 1.3 RFC 7250 raw public keys, pinned by SHA-256 of DER SPKI.
//! Pins authorize identities; rustls verifies the signed handshake transcript.
use super::{key, Error, TlsConfig};
use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine};
use ring::{digest, rand::{SecureRandom, SystemRandom}, signature::Ed25519KeyPair};
use rustls::{
    client::{danger::{ServerCertVerified, ServerCertVerifier, HandshakeSignatureValid}, AlwaysResolvesClientRawPublicKeys, Resumption},
    crypto::{self, CryptoProvider, WebPkiSupportedAlgorithms},
    server::{danger::{ClientCertVerified, ClientCertVerifier}, AlwaysResolvesServerRawPublicKeys},
    sign::CertifiedKey,
    pki_types::{CertificateDer, ServerName, SubjectPublicKeyInfoDer, UnixTime},
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, ServerConfig, SignatureScheme,
};
use serde::{Deserialize, Deserializer};
use std::{collections::BTreeSet, fmt, fs::{self, File, OpenOptions}, io::{self, BufReader, Write}, os::unix::fs::OpenOptionsExt, path::Path, sync::Arc};

/// Standard SHA-256 base64 fingerprint of the DER-encoded SubjectPublicKeyInfo.
/// This is not the fingerprint of an X.509 certificate or SSH wire-format blob.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Fingerprint([u8; 32]);

impl Fingerprint {
    pub(crate) fn from_spki(spki: &[u8]) -> Self {
        Self(digest::digest(&digest::SHA256,spki).as_ref().try_into().unwrap())
    }
    fn parse(s: &str) -> Result<Self, &'static str> {
        let base64=s.strip_prefix("SHA256:").ok_or("expected SHA256:<base64 SPKI fingerprint>")?;
        let bytes=STANDARD_NO_PAD.decode(base64).map_err(|_| "invalid SHA256 fingerprint base64")?;
        let fp=Self(bytes.try_into().map_err(|_| "SHA256 fingerprint must contain 32 bytes")?);
        // Reject ambiguous/non-canonical encodings.
        if fp.to_string()!=s { return Err("non-canonical SHA256 fingerprint"); }
        Ok(fp)
    }
}
impl fmt::Display for Fingerprint {
    fn fmt(&self,f:&mut fmt::Formatter<'_>)->fmt::Result {
        write!(f,"SHA256:{}",STANDARD_NO_PAD.encode(self.0))
    }
}
impl<'de> Deserialize<'de> for Fingerprint {
    fn deserialize<D:Deserializer<'de>>(d:D)->Result<Self,D::Error>{
        Self::parse(&String::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

fn provider()->Arc<CryptoProvider>{Arc::new(crypto::ring::default_provider())}
fn identity_from_key(provider:&CryptoProvider,path:&str)->Result<Arc<CertifiedKey>,Error>{
    let signing=provider.key_provider.load_private_key(key(path)?)?;
    let spki=signing.public_key().ok_or("private key provider cannot export public key")?;
    let raw=CertificateDer::from(spki.as_ref().to_vec());
    Ok(Arc::new(CertifiedKey::new(vec![raw],signing)))
}

pub fn fingerprint_file(path:&str)->Result<Fingerprint,Error>{
    let public_keys=rustls_pemfile::public_keys(&mut BufReader::new(File::open(path)?))
        .collect::<Result<Vec<_>,_>>()?;
    match public_keys.as_slice() {
        [spki]=>Ok(Fingerprint::from_spki(spki.as_ref())),
        []=>Ok(Fingerprint::from_spki(identity_from_key(&provider(),path)?.cert[0].as_ref())),
        _=>Err("expected exactly one PEM public key".into()),
    }
}

/// Generate a new Ed25519 key pair without overwriting an existing file.
/// Only the private key is stored; the public fingerprint may be shared.
pub fn generate_key(path:&str)->Result<Fingerprint,Error>{
    let pkcs8=Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).map_err(|_|"Ed25519 key generation failed")?;
    let signing=provider().key_provider.load_private_key(
        rustls::pki_types::PrivatePkcs8KeyDer::from(pkcs8.as_ref().to_vec()).into())?;
    let fp=Fingerprint::from_spki(signing.public_key().ok_or("Ed25519 SPKI unavailable")?.as_ref());
    // Publish the fully written key atomically, without replacement.
    // Parallel starts either publish their own identity or load the winner;
    // readers never see a partially written PEM at the identity path.
    let path = Path::new(path);
    let directory = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let mut nonce = [0u8;16];
    SystemRandom::new().fill(&mut nonce).map_err(|_| "key filename generation failed")?;
    let temp = directory.join(format!(".qtcp-key-{:032x}.tmp", u128::from_ne_bytes(nonce)));
    let mut file=OpenOptions::new().write(true).create_new(true).mode(0o600).open(&temp)?;
    let result = (|| -> Result<(), Error> {
        writeln!(file,"-----BEGIN PRIVATE KEY-----")?;
        let pem=base64::engine::general_purpose::STANDARD.encode(pkcs8.as_ref());
        for chunk in pem.as_bytes().chunks(64){file.write_all(chunk)?;file.write_all(b"\n")?;}
        writeln!(file,"-----END PRIVATE KEY-----")?;
        file.sync_all()?;
        fs::hard_link(&temp,path)?;
        Ok(())
    })();
    // Remove only our own temporary file. A crash before publication never
    // leaves an incomplete identity at the configured path.
    let cleanup=fs::remove_file(&temp);
    result?;
    cleanup?;
    File::open(directory)?.sync_all()?;
    Ok(fp)
}

/// On first start generate an identity. Never replace a pre-existing key,
/// including unreadable or corrupt files. Explicit keygen remains available.
pub(crate) fn ensure_key(path: &str) -> Result<(), Error> {
    match fs::symlink_metadata(path) {
        Ok(_) => return Ok(()), // actual key decoding will fail closed if invalid
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    match generate_key(path) {
        Ok(fp) => { eprintln!("Generated qtcp identity {path}: {fp}"); Ok(()) }
        Err(e) if e.downcast_ref::<io::Error>().is_some_and(|e| e.kind()==io::ErrorKind::AlreadyExists) => {
            // Another concurrent start won the atomic publication.
            Ok(())
        }
        Err(e) => Err(e),
    }
}

#[derive(Debug)]
struct PinnedKeys {
    pins:BTreeSet<Fingerprint>,
    algorithms:WebPkiSupportedAlgorithms,
}
impl PinnedKeys {
    fn new(pins:BTreeSet<Fingerprint>,provider:&CryptoProvider)->Self{
        Self{pins,algorithms:provider.signature_verification_algorithms}
    }
    fn check(&self,key:&CertificateDer<'_>,intermediates:&[CertificateDer<'_>])->Result<(),rustls::Error>{
        if !intermediates.is_empty(){return Err(CertificateError::BadEncoding.into());}
        if !self.pins.contains(&Fingerprint::from_spki(key.as_ref())){
            return Err(CertificateError::UnknownIssuer.into());
        }
        Ok(())
    }
    fn signature(&self,msg:&[u8],key:&CertificateDer<'_>,dss:&DigitallySignedStruct)->Result<HandshakeSignatureValid,rustls::Error>{
        // No signature bypass: validate the TLS 1.3 CertificateVerify
        // using the actual pinned SPKI and the provider's algorithm table.
        self.check(key,&[])?;
        crypto::verify_tls13_signature_with_raw_key(msg,&SubjectPublicKeyInfoDer::from(key.as_ref()),dss,&self.algorithms)
    }
    fn schemes(&self)->Vec<SignatureScheme>{self.algorithms.supported_schemes()}
}

impl ServerCertVerifier for PinnedKeys {
    fn verify_server_cert(&self, key:&CertificateDer<'_>, chain:&[CertificateDer<'_>],_:&ServerName<'_>,_:&[u8],_:UnixTime)->Result<ServerCertVerified,rustls::Error>{
        self.check(key,chain)?;Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self,_:&[u8],_:&CertificateDer<'_>,_:&DigitallySignedStruct)->Result<HandshakeSignatureValid,rustls::Error>{
        Err(rustls::Error::General("raw public keys require TLS 1.3".into()))
    }
    fn verify_tls13_signature(&self,msg:&[u8],key:&CertificateDer<'_>,dss:&DigitallySignedStruct)->Result<HandshakeSignatureValid,rustls::Error>{self.signature(msg,key,dss)}
    fn supported_verify_schemes(&self)->Vec<SignatureScheme>{self.schemes()}
    fn requires_raw_public_keys(&self)->bool{true}
}
impl ClientCertVerifier for PinnedKeys {
    fn offer_client_auth(&self)->bool{true}
    fn client_auth_mandatory(&self)->bool{true}
    fn root_hint_subjects(&self)->&[DistinguishedName]{&[]}
    fn verify_client_cert(&self,key:&CertificateDer<'_>,chain:&[CertificateDer<'_>],_:UnixTime)->Result<ClientCertVerified,rustls::Error>{
        self.check(key,chain)?;Ok(ClientCertVerified::assertion())
    }
    fn verify_tls12_signature(&self,_:&[u8],_:&CertificateDer<'_>,_:&DigitallySignedStruct)->Result<HandshakeSignatureValid,rustls::Error>{
        Err(rustls::Error::General("raw public keys require TLS 1.3".into()))
    }
    fn verify_tls13_signature(&self,msg:&[u8],key:&CertificateDer<'_>,dss:&DigitallySignedStruct)->Result<HandshakeSignatureValid,rustls::Error>{self.signature(msg,key,dss)}
    fn supported_verify_schemes(&self)->Vec<SignatureScheme>{self.schemes()}
    fn requires_raw_public_keys(&self)->bool{true}
}

fn dial_config(provider:Arc<CryptoProvider>,identity:Arc<CertifiedKey>,pin:Fingerprint,h2:bool)->Result<ClientConfig,Error>{
    let verifier=Arc::new(PinnedKeys::new(BTreeSet::from([pin]),&provider));
    let mut c=ClientConfig::builder_with_provider(provider).with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous().with_custom_certificate_verifier(verifier)
        .with_client_cert_resolver(Arc::new(AlwaysResolvesClientRawPublicKeys::new(identity)));
    // Each connection re-authenticates both keys; no SNI/domain or CA is
    // part of the pinned identity. Never fall back to X.509 automatically.
    c.enable_sni=false;
    c.resumption=Resumption::disabled();
    c.enable_early_data=false;
    if h2{c.alpn_protocols=vec![b"h2".to_vec()];}
    Ok(c)
}
fn accept_config(provider:Arc<CryptoProvider>,identity:Arc<CertifiedKey>,pins:BTreeSet<Fingerprint>,h2:bool)->Result<ServerConfig,Error>{
    let verifier=Arc::new(PinnedKeys::new(pins,&provider));
    let mut c=ServerConfig::builder_with_provider(provider).with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_cert_resolver(Arc::new(AlwaysResolvesServerRawPublicKeys::new(identity)));
    c.session_storage=Arc::new(rustls::server::NoServerSessionStorage{});
    c.send_tls13_tickets=0;
    c.max_early_data_size=0;
    if h2{c.alpn_protocols=vec![b"h2".to_vec()];}
    Ok(c)
}

pub(crate) fn dial(path:&str,pin:Fingerprint,h2:bool)->Result<TlsConfig,Error>{
    let p=provider();let identity=identity_from_key(&p,path)?;
    // Rustls requires a ServerName internally, but SNI and name-based
    // authorization are disabled for RPK.
    Ok(TlsConfig::Dial(Arc::new(dial_config(p,identity,pin,h2)?),ServerName::try_from("qtcp.invalid")?))
}
pub(crate) fn accept(path:&str,pins:BTreeSet<Fingerprint>,h2:bool)->Result<TlsConfig,Error>{
    let p=provider();let identity=identity_from_key(&p,path)?;
    Ok(TlsConfig::Accept(Arc::new(accept_config(p,identity,pins,h2)?)))
}

#[cfg(test)]
pub(crate) struct TestDir(pub std::path::PathBuf);
#[cfg(test)]
impl TestDir {
    pub fn new() -> Self {
        use std::os::unix::fs::DirBuilderExt;
        let path=std::env::temp_dir().join(format!("qtcp-identity-test-{:032x}",rand::random::<u128>()));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }
}
#[cfg(test)]
impl Drop for TestDir {
    fn drop(&mut self) { let _=fs::remove_dir_all(&self.0); }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn random_identity()->Arc<CertifiedKey>{
        let p=provider();
        let der=Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let key=p.key_provider.load_private_key(rustls::pki_types::PrivatePkcs8KeyDer::from(der.as_ref().to_vec()).into()).unwrap();
        let spki=CertificateDer::from(key.public_key().unwrap().as_ref().to_vec());
        Arc::new(CertifiedKey::new(vec![spki],key))
    }
    fn fp(c:&CertifiedKey)->Fingerprint{Fingerprint::from_spki(c.cert[0].as_ref())}
    async fn handshake(c:ClientConfig,s:ServerConfig)->(std::io::Result<tokio_rustls::client::TlsStream<tokio::io::DuplexStream>>,
        std::io::Result<tokio_rustls::server::TlsStream<tokio::io::DuplexStream>>){
        let (a,b)=tokio::io::duplex(64*1024);
        tokio::time::timeout(std::time::Duration::from_secs(3),async {
            tokio::join!(tokio_rustls::TlsConnector::from(Arc::new(c)).connect(ServerName::try_from("qtcp.invalid").unwrap(),a),
                tokio_rustls::TlsAcceptor::from(Arc::new(s)).accept(b))
        }).await.expect("TLS handshake stalled")
    }

    #[test]
    fn initial_key_generation_is_persistent_atomic_and_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir=TestDir::new();
        let path=dir.0.join("qtcp.key");
        let key=path.to_str().unwrap();
        std::thread::scope(|scope| {
            let handles: Vec<_>=(0..8).map(|_|scope.spawn(|| {
                ensure_key(key).unwrap();
                fingerprint_file(key).unwrap()
            })).collect();
            let pins: Vec<_>=handles.into_iter().map(|h|h.join().unwrap()).collect();
            assert!(pins.iter().all(|fp|*fp==pins[0]));
        });
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777,0o600);
        let pin=fingerprint_file(key).unwrap();
        ensure_key(key).unwrap();
        assert_eq!(fingerprint_file(key).unwrap(),pin);
        assert!(generate_key(key).is_err());
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(),1);
        fs::write(&path,b"invalid key").unwrap();
        ensure_key(key).unwrap();
        assert!(fingerprint_file(key).is_err());
        assert_eq!(fs::read(&path).unwrap(),b"invalid key");
    }

    #[test]
    fn canonical_sha256_fingerprint_round_trip() {
        let c=random_identity();let pin=fp(&c);
        assert_eq!(Fingerprint::parse(&pin.to_string()).unwrap(),pin);
        assert!(Fingerprint::parse("SHA256:abc").is_err());
        assert!(Fingerprint::parse(&format!("{pin}=")).is_err());
        assert!(Fingerprint::parse("md5:any").is_err());
    }

    #[tokio::test]
    async fn raw_public_keys_mutually_authenticate_and_preserve_h2_alpn() {
        let a=random_identity();let b=random_identity();
        for h2 in [false,true] {
            let client=dial_config(provider(),a.clone(),fp(&b),h2).unwrap();
            let server=accept_config(provider(),b.clone(),BTreeSet::from([fp(&a)]),h2).unwrap();
            let (c,s)=handshake(client,server).await;
            let mut c=c.unwrap();let mut s=s.unwrap();
            assert_eq!(c.get_ref().1.peer_certificates().unwrap()[0],b.cert[0]);
            assert_eq!(s.get_ref().1.peer_certificates().unwrap()[0],a.cert[0]);
            assert_eq!(c.get_ref().1.alpn_protocol(),h2.then_some(b"h2".as_slice()));
            assert_eq!(s.get_ref().1.alpn_protocol(),h2.then_some(b"h2".as_slice()));
            c.write_all(b"rpk mutual").await.unwrap();c.flush().await.unwrap();
            let mut got=[0;10];s.read_exact(&mut got).await.unwrap();assert_eq!(&got,b"rpk mutual");
        }
    }
    #[tokio::test]
    async fn raw_public_keys_reject_wrong_pins_and_invalid_proof() {
        let a=random_identity();let b=random_identity();let other=random_identity();
        let (c,_)=handshake(dial_config(provider(),a.clone(),fp(&other),false).unwrap(),
            accept_config(provider(),b.clone(),BTreeSet::from([fp(&a)]),false).unwrap()).await;
        assert!(c.is_err(),"untrusted server key must be rejected");
        let (_,s)=handshake(dial_config(provider(),other.clone(),fp(&b),false).unwrap(),
            accept_config(provider(),b.clone(),BTreeSet::from([fp(&a)]),false).unwrap()).await;
        assert!(s.is_err(),"unlisted client key must be rejected");
        let (_,s)=handshake(dial_config(provider(),a.clone(),fp(&b),false).unwrap(),
            accept_config(provider(),b.clone(),BTreeSet::new(),false).unwrap()).await;
        assert!(s.is_err(),"empty ACL must deny all clients");
        // Claim the pinned public key, but sign CertificateVerify with a
        // different private key. Pin equality alone must not authorize it.
        let forged=Arc::new(CertifiedKey::new(b.cert.clone(),other.key.clone()));
        let (c,_)=handshake(dial_config(provider(),a.clone(),fp(&b),false).unwrap(),
            accept_config(provider(),forged,BTreeSet::from([fp(&a)]),false).unwrap()).await;
        assert!(c.is_err(),"proof of private-key possession is mandatory");
    }
}
