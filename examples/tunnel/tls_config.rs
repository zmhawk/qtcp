//! Shared TLS configuration for the fixed-target tunnel examples.
use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, ServerName},
    server::WebPkiClientVerifier,
};
use std::{fs::File, io::BufReader, sync::Arc};

#[derive(Clone)]
pub enum TlsConfig {
    Plain,
    Dial(Arc<ClientConfig>, ServerName<'static>),
    Accept(Arc<ServerConfig>),
}
type Error = Box<dyn std::error::Error + Send + Sync>;

pub(super) fn certs(path: &str) -> Result<Vec<CertificateDer<'static>>, Error> {
    let certs = rustls_pemfile::certs(&mut BufReader::new(File::open(path)?))
        .collect::<Result<Vec<_>, _>>()?;
    if certs.is_empty() {
        return Err("empty certificate file".into());
    }
    Ok(certs)
}
fn key(path: &str) -> Result<PrivateKeyDer<'static>, Error> {
    rustls_pemfile::private_key(&mut BufReader::new(File::open(path)?))?
        .ok_or_else(|| "missing PEM private key".into())
}
fn roots(path: &str) -> Result<RootCertStore, Error> {
    let mut roots = RootCertStore::empty();
    for cert in certs(path)? {
        roots.add(cert)?;
    }
    Ok(roots)
}

impl TlsConfig {
    pub fn parse(dial: bool, args: &[String], h2: bool) -> Result<Self, Error> {
        // Both tunnel protocols use TLS unless explicitly opting out.
        let args = match args {
            [flag] if h2 && flag == "--h2c" => return Ok(Self::Plain),
            [flag] if !h2 && flag == "--plaintext" => return Ok(Self::Plain),
            [flag, rest @ ..] if flag == "--tls" => rest,
            _ if h2 => args,
            _ => return Err("TCP tunnel requires --tls credentials or explicit --plaintext".into()),
        };
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        match (dial, args) {
            (true, [ca, name, client @ ..]) => {
                let builder = ClientConfig::builder_with_provider(provider)
                    .with_protocol_versions(&[&rustls::version::TLS13])?
                    .with_root_certificates(roots(ca)?);
                let mut config = match client {
                    [] => builder.with_no_client_auth(),
                    [cert, private_key] => {
                        builder.with_client_auth_cert(certs(cert)?, key(private_key)?)?
                    }
                    _ => {
                        return Err(
                            "dial --tls CA.pem server-name [client-cert.pem client-key.pem]".into(),
                        );
                    }
                };
                if h2 { config.alpn_protocols = vec![b"h2".to_vec()]; }
                Ok(Self::Dial(
                    Arc::new(config),
                    ServerName::try_from(name.clone())?,
                ))
            }
            (false, [cert, private_key, client @ ..]) => {
                let builder = ServerConfig::builder_with_provider(provider.clone())
                    .with_protocol_versions(&[&rustls::version::TLS13])?;
                let builder = match client {
                    [] => builder.with_no_client_auth(),
                    [ca] => builder.with_client_cert_verifier(
                        WebPkiClientVerifier::builder_with_provider(Arc::new(roots(ca)?), provider)
                            .build()?,
                    ),
                    _ => {
                        return Err(
                            "accept --tls server-cert.pem server-key.pem [client-ca.pem]".into(),
                        );
                    }
                };
                let mut config = builder.with_single_cert(certs(cert)?, key(private_key)?)?;
                if h2 { config.alpn_protocols = vec![b"h2".to_vec()]; }
                Ok(Self::Accept(Arc::new(config)))
            }
            _ => Err("TLS requires certificate arguments (H2 plaintext requires --h2c); see examples/TUNNELS.md".into()),
        }
    }

    pub fn enabled(&self) -> bool {
        !matches!(self, Self::Plain)
    }
}

#[path="tls_rpk.rs"]
pub(super) mod rpk;
pub use rpk::{Fingerprint, fingerprint_file, generate_key};
