//! Native TLS termination (optional mTLS) for the gateway listener.
//!
//! Alternative to terminating TLS in a reverse proxy in front of the
//! gateway. When `client_ca` is set, client certificates are required and
//! verified by rustls before any request reaches the authorization
//! pipeline: an mTLS failure never produces an AgentRelay decision or audit
//! record, since the request body is never read.

use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, bail};
use rustls::server::WebPkiClientVerifier;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

use crate::config::TlsConfig;

fn load_certs(path: &Path) -> anyhow::Result<Vec<CertificateDer<'static>>> {
    let file = std::fs::File::open(path)
        .with_context(|| format!("opening certificate {}", path.display()))?;
    rustls_pemfile::certs(&mut std::io::BufReader::new(file))
        .collect::<Result<Vec<_>, _>>()
        .with_context(|| format!("parsing certificate {}", path.display()))
}

fn load_key(path: &Path) -> anyhow::Result<PrivateKeyDer<'static>> {
    let file = std::fs::File::open(path)
        .with_context(|| format!("opening private key {}", path.display()))?;
    rustls_pemfile::private_key(&mut std::io::BufReader::new(file))
        .with_context(|| format!("parsing private key {}", path.display()))?
        .ok_or_else(|| anyhow::anyhow!("no private key found in {}", path.display()))
}

/// Builds the rustls server config for `cfg`. Fails closed: any I/O or
/// parse error, or a key that does not match the certificate, is an error,
/// not a gateway that silently serves plaintext.
pub fn server_config(cfg: &TlsConfig) -> anyhow::Result<Arc<rustls::ServerConfig>> {
    let certs = load_certs(&cfg.cert)?;
    let key = load_key(&cfg.key)?;
    if certs.is_empty() {
        bail!("{}: no certificates found", cfg.cert.display());
    }

    // `ring`, not the default `aws-lc-rs` provider: aws-lc-rs needs `cmake`
    // to build, which many deploy targets won't have. Deprecated only
    // because it lacks post-quantum key exchange, which this gateway does
    // not need.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ServerConfig::builder_with_provider(provider.clone());
    let builder = match &cfg.client_ca {
        Some(ca_path) => {
            let mut roots = rustls::RootCertStore::empty();
            for cert in load_certs(ca_path)? {
                roots
                    .add(cert)
                    .with_context(|| format!("adding CA from {}", ca_path.display()))?;
            }
            let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                .build()
                .context("building client certificate verifier")?;
            builder
                .with_safe_default_protocol_versions()
                .context("selecting TLS protocol versions")?
                .with_client_cert_verifier(verifier)
        }
        None => builder
            .with_safe_default_protocol_versions()
            .context("selecting TLS protocol versions")?
            .with_no_client_auth(),
    };
    let server_config = builder
        .with_single_cert(certs, key)
        .context("certificate does not match private key")?;
    Ok(Arc::new(server_config))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal self-signed cert/key pair, generated once per test process.
    fn self_signed(dir: &Path, cn: &str) -> (std::path::PathBuf, std::path::PathBuf) {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec![cn.to_owned()]).unwrap();
        params.distinguished_name = rcgen::DistinguishedName::new();
        let cert = params.self_signed(&key).unwrap();
        let cert_path = dir.join(format!("{cn}-cert.pem"));
        let key_path = dir.join(format!("{cn}-key.pem"));
        std::fs::write(&cert_path, cert.pem()).unwrap();
        std::fs::write(&key_path, key.serialize_pem()).unwrap();
        (cert_path, key_path)
    }

    #[test]
    fn builds_server_config_without_client_auth() {
        let dir = std::env::temp_dir().join(format!("agentrelay-tls-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let (cert, key) = self_signed(&dir, "localhost");
        let cfg = TlsConfig {
            cert,
            key,
            client_ca: None,
        };
        assert!(server_config(&cfg).is_ok());
    }

    #[test]
    fn builds_server_config_with_client_ca() {
        let dir = std::env::temp_dir().join(format!("agentrelay-tls-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let (cert, key) = self_signed(&dir, "localhost");
        let (ca, _) = self_signed(&dir, "test-ca");
        let cfg = TlsConfig {
            cert,
            key,
            client_ca: Some(ca),
        };
        assert!(server_config(&cfg).is_ok());
    }

    #[test]
    fn rejects_mismatched_cert_and_key() {
        let dir = std::env::temp_dir().join(format!("agentrelay-tls-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let (cert, _) = self_signed(&dir, "localhost");
        let (_, other_key) = self_signed(&dir, "other");
        let cfg = TlsConfig {
            cert,
            key: other_key,
            client_ca: None,
        };
        assert!(server_config(&cfg).is_err());
    }
}
