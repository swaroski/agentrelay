//! Native TLS/mTLS listener: a real handshake over a real socket, not just
//! rustls config construction (see `agentrelay_gateway::tls` unit tests).

#![allow(clippy::unwrap_used)]

use std::io::BufReader;
use std::sync::Arc;

use agentrelay_gateway::config::TlsConfig;
use axum::Router;
use axum::routing::get;
use rustls::RootCertStore;
use rustls_pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::TlsConnector;

struct Ca {
    cert_path: std::path::PathBuf,
    cert_der: CertificateDer<'static>,
    key: rcgen::KeyPair,
    params: rcgen::CertificateParams,
}

fn write_ca(dir: &std::path::Path) -> Ca {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec![]).unwrap();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let cert = params.self_signed(&key).unwrap();
    let cert_path = dir.join("ca-cert.pem");
    std::fs::write(&cert_path, cert.pem()).unwrap();
    Ca {
        cert_path,
        cert_der: cert.der().clone(),
        key,
        params,
    }
}

fn write_leaf(
    dir: &std::path::Path,
    name: &str,
    cn: &str,
    ca: &Ca,
) -> (std::path::PathBuf, std::path::PathBuf) {
    let key = rcgen::KeyPair::generate().unwrap();
    let params = rcgen::CertificateParams::new(vec![cn.to_owned()]).unwrap();
    let issuer = rcgen::Issuer::from_params(&ca.params, &ca.key);
    let cert = params.signed_by(&key, &issuer).unwrap();
    let cert_path = dir.join(format!("{name}-cert.pem"));
    let key_path = dir.join(format!("{name}-key.pem"));
    std::fs::write(&cert_path, cert.pem()).unwrap();
    std::fs::write(&key_path, key.serialize_pem()).unwrap();
    (cert_path, key_path)
}

async fn spawn_tls_server(tls_cfg: &TlsConfig) -> std::net::SocketAddr {
    let server_config = agentrelay_gateway::tls::server_config(tls_cfg).unwrap();
    let rustls_config = axum_server::tls_rustls::RustlsConfig::from_config(server_config);
    let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    std_listener.set_nonblocking(true).unwrap();
    let addr = std_listener.local_addr().unwrap();
    let app: Router = Router::new().route("/healthz", get(|| async { "ok" }));
    tokio::spawn(async move {
        axum_server::from_tcp_rustls(std_listener, rustls_config)
            .unwrap()
            .serve(app.into_make_service())
            .await
            .unwrap();
    });
    addr
}

fn client_config(roots: RootCertStore, client_cert: Option<(Vec<CertificateDer<'static>>, rustls_pki_types::PrivateKeyDer<'static>)>) -> Arc<rustls::ClientConfig> {
    #[allow(deprecated)]
    let builder = rustls::ClientConfig::builder().with_root_certificates(roots);
    let cfg = match client_cert {
        Some((certs, key)) => builder.with_client_auth_cert(certs, key).unwrap(),
        None => builder.with_no_client_auth(),
    };
    Arc::new(cfg)
}

fn load_certs(path: &std::path::Path) -> Vec<CertificateDer<'static>> {
    rustls_pemfile::certs(&mut BufReader::new(std::fs::File::open(path).unwrap()))
        .collect::<Result<Vec<_>, _>>()
        .unwrap()
}

async fn try_handshake(addr: std::net::SocketAddr, config: Arc<rustls::ClientConfig>) -> bool {
    let connector = TlsConnector::from(config);
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let name = ServerName::try_from("localhost").unwrap();
    match connector.connect(name, tcp).await {
        Ok(mut stream) => {
            stream
                .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let mut buf = Vec::new();
            stream.read_to_end(&mut buf).await.ok();
            buf.starts_with(b"HTTP/1.1 200")
        }
        Err(_) => false,
    }
}

#[tokio::test]
async fn plain_tls_handshake_succeeds_without_client_cert() {
    let dir = std::env::temp_dir().join(format!("agentrelay-tls-it-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let ca = write_ca(&dir);
    let (server_cert, server_key) = write_leaf(&dir, "server", "localhost", &ca);

    let addr = spawn_tls_server(&TlsConfig {
        cert: server_cert,
        key: server_key,
        client_ca: None,
    })
    .await;

    let mut roots = RootCertStore::empty();
    roots.add(ca.cert_der.clone()).unwrap();
    let config = client_config(roots, None);
    assert!(try_handshake(addr, config).await);
}

#[tokio::test]
async fn mtls_rejects_connections_without_a_client_certificate() {
    let dir = std::env::temp_dir().join(format!("agentrelay-tls-it-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let ca = write_ca(&dir);
    let (server_cert, server_key) = write_leaf(&dir, "server", "localhost", &ca);

    let addr = spawn_tls_server(&TlsConfig {
        cert: server_cert,
        key: server_key,
        client_ca: Some(ca.cert_path.clone()),
    })
    .await;

    let mut roots = RootCertStore::empty();
    roots.add(ca.cert_der.clone()).unwrap();
    let config = client_config(roots, None);
    assert!(!try_handshake(addr, config).await);
}

#[tokio::test]
async fn mtls_accepts_connections_with_a_trusted_client_certificate() {
    let dir = std::env::temp_dir().join(format!("agentrelay-tls-it-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let ca = write_ca(&dir);
    let (server_cert, server_key) = write_leaf(&dir, "server", "localhost", &ca);
    let (client_cert_path, client_key_path) = write_leaf(&dir, "client", "test-agent", &ca);

    let addr = spawn_tls_server(&TlsConfig {
        cert: server_cert,
        key: server_key,
        client_ca: Some(ca.cert_path.clone()),
    })
    .await;

    let mut roots = RootCertStore::empty();
    roots.add(ca.cert_der.clone()).unwrap();
    let client_certs = load_certs(&client_cert_path);
    let client_key = rustls_pemfile::private_key(&mut BufReader::new(
        std::fs::File::open(&client_key_path).unwrap(),
    ))
    .unwrap()
    .unwrap();
    let config = client_config(roots, Some((client_certs, client_key)));
    assert!(try_handshake(addr, config).await);
}
