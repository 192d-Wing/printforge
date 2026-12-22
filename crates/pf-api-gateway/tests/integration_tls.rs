// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 PrintForge Contributors

//! TLS handshakes against the gateway's listener, and certificate checks.
//!
//! **NIST 800-53 Rev 5:** SC-8 — Transmission Confidentiality,
//! SC-13 — Cryptographic Protection

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::ConnectInfo;
use axum::routing::get;
use pf_api_gateway::config::ConnectionConfig;
use pf_api_gateway::connections;
use pf_api_gateway::tls::{CertificateStore, TlsListener, server_config};
use pf_common::config::TlsConfig;
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384};
use rustls::crypto::{CryptoProvider, SupportedKxGroup, aws_lc_rs};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, NamedGroup, RootCertStore, SupportedCipherSuite};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

/// Certificate files in a directory that is removed afterwards.
struct Files(PathBuf);

impl Files {
    fn new(cert: &str, key: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("pf-tls-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir(&dir).unwrap();
        let files = Self(dir);
        files.write(cert, key);
        files
    }

    fn write(&self, cert: &str, key: &str) {
        std::fs::write(self.0.join("tls.crt"), cert).unwrap();
        std::fs::write(self.0.join("tls.key"), key).unwrap();
    }

    fn config(&self) -> TlsConfig {
        TlsConfig {
            cert_path: self.0.join("tls.crt"),
            key_path: self.0.join("tls.key"),
            ca_bundle_path: None,
            require_client_cert: false,
        }
    }

    fn load_error(&self) -> String {
        CertificateStore::load(&self.config())
            .unwrap_err()
            .to_string()
    }
}

impl Drop for Files {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn params() -> CertificateParams {
    CertificateParams::new(vec!["localhost".to_string()]).unwrap()
}

/// Self-signed certificate and key in PEM.
fn issue(params: CertificateParams, key: &KeyPair) -> (String, String) {
    let cert = params.self_signed(key).unwrap();
    (cert.pem(), key.serialize_pem())
}

fn p384() -> (String, String) {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    issue(params(), &key)
}

fn rsa(size: ::aws_lc_rs::rsa::KeySize) -> (String, String) {
    use ::aws_lc_rs::encoding::AsDer;
    let pair = ::aws_lc_rs::rsa::KeyPair::generate(size).unwrap();
    let der = AsDer::<::aws_lc_rs::encoding::Pkcs8V1Der>::as_der(&pair).unwrap();
    let key = KeyPair::try_from(der.as_ref()).unwrap();
    issue(params(), &key)
}

/// Serves a route that returns the peer address, as the rate limiter sees it.
async fn serve(files: &Files) -> (SocketAddr, Arc<CertificateStore>) {
    serve_with(files, Vec::new(), ConnectionConfig::default()).await
}

async fn serve_with(
    files: &Files,
    trusted_proxies: Vec<ipnet::IpNet>,
    limits: ConnectionConfig,
) -> (SocketAddr, Arc<CertificateStore>) {
    let store = Arc::new(CertificateStore::load(&files.config()).unwrap());
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap();
    let listener = TlsListener::new(
        tcp,
        server_config(Arc::clone(&store)).unwrap(),
        trusted_proxies.clone(),
    )
    .unwrap();
    let app = Router::new()
        .route(
            "/",
            get(|ConnectInfo(peer): ConnectInfo<SocketAddr>| async move { peer.to_string() }),
        )
        .route("/healthz", get(|| async { "ok" }));
    tokio::spawn(async move {
        connections::serve(
            listener,
            app,
            &limits,
            trusted_proxies,
            std::future::pending(),
            Duration::ZERO,
        )
        .await;
    });
    (addr, store)
}

struct Client {
    suites: Vec<SupportedCipherSuite>,
    groups: Vec<&'static dyn SupportedKxGroup>,
    versions: Vec<&'static rustls::SupportedProtocolVersion>,
}

impl Default for Client {
    fn default() -> Self {
        let provider = aws_lc_rs::default_provider();
        Self {
            suites: provider.cipher_suites,
            groups: provider.kx_groups,
            versions: rustls::ALL_VERSIONS.to_vec(),
        }
    }
}

impl Client {
    /// Connects, trusting only `cert`.
    async fn connect(self, addr: SocketAddr, cert: &str) -> std::io::Result<TlsStream<TcpStream>> {
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(cert.as_bytes()).unwrap())
            .unwrap();
        let provider = CryptoProvider {
            cipher_suites: self.suites,
            kx_groups: self.groups,
            ..aws_lc_rs::default_provider()
        };
        let config = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&self.versions)
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let tcp = TcpStream::connect(addr).await?;
        TlsConnector::from(Arc::new(config))
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
    }
}

fn group(stream: &TlsStream<TcpStream>) -> NamedGroup {
    let (_, session) = stream.get_ref();
    assert_eq!(
        session.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
    assert_eq!(
        session.negotiated_cipher_suite().unwrap().suite(),
        rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
    );
    session.negotiated_key_exchange_group().unwrap().name()
}

/// **NIST 800-53 Rev 5:** SC-8, SC-13
/// Evidence: requests are served over TLS 1.3 with approved algorithms, and the
/// application still sees the client's address.
#[tokio::test]
async fn nist_sc8_serves_requests_over_approved_tls() {
    let (cert, key) = p384();
    let files = Files::new(&cert, &key);
    let (addr, _) = serve(&files).await;

    // What browsers and Kubernetes probes negotiate.
    let mut stream = Client::default().connect(addr, &cert).await.unwrap();
    assert_eq!(group(&stream), NamedGroup::secp384r1);
    let local = stream.get_ref().0.local_addr().unwrap();
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).await.unwrap();
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.ends_with(&local.to_string()), "{response}");

    let client = Client {
        groups: vec![
            aws_lc_rs::kx_group::MLKEM1024,
            aws_lc_rs::kx_group::SECP384R1,
        ],
        ..Client::default()
    };
    let stream = client.connect(addr, &cert).await.unwrap();
    assert_eq!(group(&stream), NamedGroup::MLKEM1024);
}

/// **NIST 800-53 Rev 5:** SC-8, SC-13
/// Evidence: older versions, weaker algorithms and plain HTTP are refused.
#[tokio::test]
async fn nist_sc13_refuses_weaker_connections() {
    let (cert, key) = p384();
    let files = Files::new(&cert, &key);
    let (addr, _) = serve(&files).await;

    let refused = [
        Client {
            versions: vec![&rustls::version::TLS12],
            ..Client::default()
        },
        Client {
            suites: vec![aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256],
            ..Client::default()
        },
        Client {
            suites: vec![aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256],
            ..Client::default()
        },
        Client {
            groups: vec![
                aws_lc_rs::kx_group::X25519,
                aws_lc_rs::kx_group::SECP256R1,
                aws_lc_rs::kx_group::X25519MLKEM768,
            ],
            ..Client::default()
        },
    ];
    for client in refused {
        let error = client.connect(addr, &cert).await.unwrap_err().to_string();
        assert!(error.contains("received fatal alert"), "{error}");
    }

    let mut plain = TcpStream::connect(addr).await.unwrap();
    plain
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut response = Vec::new();
    let _ = plain.read_to_end(&mut response).await;
    assert!(!response.starts_with(b"HTTP/"));
}

/// **NIST 800-53 Rev 5:** SC-5 — Denial-of-Service Protection
/// Evidence: clients that never finish the handshake do not block others.
#[tokio::test]
async fn nist_sc5_silent_clients_do_not_block_others() {
    let (cert, key) = p384();
    let files = Files::new(&cert, &key);
    let (addr, _) = serve(&files).await;

    let mut silent = Vec::new();
    for _ in 0..50 {
        silent.push(TcpStream::connect(addr).await.unwrap());
    }
    let connect = Client::default().connect(addr, &cert);
    tokio::time::timeout(Duration::from_secs(5), connect)
        .await
        .expect("blocked by silent clients")
        .unwrap();
}

/// **NIST 800-53 Rev 5:** SC-5 — Denial-of-Service Protection
/// Evidence: one address can hold only 64 unfinished handshakes, unless it is a
/// trusted proxy.
#[tokio::test]
async fn nist_sc5_unfinished_handshakes_are_limited_per_address() {
    let (cert, key) = p384();
    let files = Files::new(&cert, &key);

    let (addr, _) = serve(&files).await;
    let mut held = Vec::new();
    for _ in 0..64 {
        held.push(TcpStream::connect(addr).await.unwrap());
    }
    let connect = Client::default().connect(addr, &cert);
    let refused = tokio::time::timeout(Duration::from_secs(5), connect).await;
    assert!(refused.expect("not closed at once").is_err());

    let (addr, _) = serve_with(
        &files,
        vec!["127.0.0.0/8".parse().unwrap()],
        ConnectionConfig::default(),
    )
    .await;
    for _ in 0..64 {
        held.push(TcpStream::connect(addr).await.unwrap());
    }
    Client::default().connect(addr, &cert).await.unwrap();
}

/// **NIST 800-53 Rev 5:** SC-17 — Public Key Infrastructure Certificates
/// Evidence: weak, expired, mismatched and missing certificates are refused.
#[test]
fn nist_sc17_unacceptable_certificates_are_refused() {
    let weak = "P-384 or RSA";
    let p256 = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let (cert, key) = issue(params(), &p256);
    assert!(Files::new(&cert, &key).load_error().contains(weak));

    let (cert, key) = rsa(::aws_lc_rs::rsa::KeySize::Rsa2048);
    assert!(Files::new(&cert, &key).load_error().contains(weak));

    let p384_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let mut expired = params();
    expired.not_after = rcgen::date_time_ymd(2020, 1, 1);
    let (cert, key) = issue(expired, &p384_key);
    assert!(Files::new(&cert, &key).load_error().contains("expired"));

    let (cert, key) = p384();
    let (_, other_key) = p384();
    let error = Files::new(&cert, &other_key).load_error();
    assert!(error.contains("invalid TLS setup"), "{error}");
    let error = Files::new("", &key).load_error();
    assert!(error.contains("read the TLS certificate"), "{error}");
    let error = Files::new(&cert, "").load_error();
    assert!(error.contains("read the TLS private key"), "{error}");

    // The parser's own errors would quote these files.
    let one_line = key.replace('\n', "");
    let escaped = key.replace('\n', "\\n");
    let secret = key.lines().nth(1).unwrap();
    let as_bytes = format!("{:?}", &secret.as_bytes()[..8]);
    let as_bytes = as_bytes.trim_matches(['[', ']']);
    for bad in [one_line, escaped, key.replace("-----END", "----END")] {
        for files in [Files::new(&cert, &bad), Files::new(&bad, &key)] {
            let error = CertificateStore::load(&files.config()).unwrap_err();
            for text in [error.to_string(), format!("{error:?}")] {
                assert!(!text.contains(&secret[..8]), "{text}");
                assert!(!text.contains(as_bytes), "{text}");
            }
        }
    }

    // Not implemented, so it must not be silently ignored.
    let files = Files::new(&cert, &key);
    let config = TlsConfig {
        require_client_cert: true,
        ..files.config()
    };
    assert!(CertificateStore::load(&config).is_err());
}

/// **NIST 800-53 Rev 5:** SC-13 — Cryptographic Protection
/// Evidence: an RSA-3072 certificate works.
#[tokio::test]
async fn nist_sc13_accepts_rsa_3072_certificate() {
    let (cert, key) = rsa(::aws_lc_rs::rsa::KeySize::Rsa3072);
    let files = Files::new(&cert, &key);
    let (addr, _) = serve(&files).await;
    Client::default().connect(addr, &cert).await.unwrap();
}

/// **NIST 800-53 Rev 5:** SC-17 — Public Key Infrastructure Certificates
/// Evidence: a renewed certificate is used without a restart, and an unusable
/// one does not replace the current one.
#[tokio::test]
async fn nist_sc17_renewed_certificate_is_picked_up() {
    let (old_cert, old_key) = p384();
    let (new_cert, new_key) = p384();
    let files = Files::new(&old_cert, &old_key);
    let (addr, store) = serve(&files).await;
    assert!(!store.reload().unwrap());

    // Half-written: the certificate is new, the key is not.
    files.write(&new_cert, &old_key);
    assert!(store.reload().is_err());
    Client::default().connect(addr, &old_cert).await.unwrap();

    files.write(&new_cert, &new_key);
    assert!(store.reload().unwrap());
    Client::default().connect(addr, &new_cert).await.unwrap();
    assert!(Client::default().connect(addr, &old_cert).await.is_err());
}

/// Sends a request, and reads until the server closes the connection.
async fn last_request(stream: &mut TlsStream<TcpStream>, path: &str) -> String {
    let request = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).await.unwrap();
    response
}

/// **NIST 800-53 Rev 5:** SC-5 — Denial-of-Service Protection
/// Evidence: the connection limits and timeouts apply after the handshake.
#[tokio::test]
async fn nist_sc5_connections_are_limited_after_the_handshake() {
    let (cert, key) = p384();
    let files = Files::new(&cert, &key);
    let limits = ConnectionConfig {
        header_read_timeout_secs: 3,
        idle_timeout_secs: 3,
        max_connections: 2,
        max_connections_per_client: 1,
    };
    let (addr, _) = serve_with(&files, Vec::new(), limits).await;
    let connect = || Client::default().connect(addr, &cert);

    let mut held = connect().await.unwrap();
    let refused = last_request(&mut connect().await.unwrap(), "/").await;
    assert!(refused.starts_with("HTTP/1.1 503"), "{refused}");
    let probe = last_request(&mut connect().await.unwrap(), "/healthz").await;
    assert!(probe.starts_with("HTTP/1.1 200"), "{probe}");

    // The silent connection is closed, which makes room for another.
    let closed = tokio::time::timeout(Duration::from_secs(10), held.read(&mut [0; 16])).await;
    assert!(matches!(closed.expect("still open"), Ok(0) | Err(_)));
    let served = last_request(&mut connect().await.unwrap(), "/").await;
    assert!(served.starts_with("HTTP/1.1 200"), "{served}");
}
