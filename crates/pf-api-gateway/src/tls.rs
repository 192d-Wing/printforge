// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 PrintForge Contributors

//! TLS for the gateway's listener.
//!
//! Only TLS 1.3 with `TLS13_AES_256_GCM_SHA384` is offered. Key exchange is
//! ML-KEM-1024, or ECDHE on P-384 for peers without it: browsers and Kubernetes
//! probes do not support ML-KEM-1024 yet. Certificates must hold a P-384 or an
//! RSA key of at least 3072 bits, because ML-DSA certificates are not usable
//! with these peers either.
//!
//! Transition note: traffic protected by P-384 alone can be recorded now and
//! decrypted once a quantum computer can break it. Remove the P-384 fallback
//! when the peers support ML-KEM-1024. Once they accept ML-DSA-87 certificates,
//! allow those here too; rustls can already load such keys.
//!
//! **NIST 800-53 Rev 5:** SC-8 — Transmission Confidentiality,
//! SC-13 — Cryptographic Protection, AC-17 — Remote Access

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use axum::serve::Listener;
use ipnet::IpNet;
use pf_common::config::TlsConfig;
use rustls::crypto::{CryptoProvider, SupportedKxGroup, aws_lc_rs};
use rustls::pki_types::pem::{self, PemObject};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, SubjectPublicKeyInfoDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::{CertifiedKey, Signer, SigningKey};
use rustls::{ServerConfig, SignatureAlgorithm, SignatureScheme};
use thiserror::Error;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, mpsc, watch};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;
use tracing::{debug, error, info, warn};
use x509_parser::oid_registry::{
    OID_NIST_EC_P384, OID_NIST_HASH_SHA256, OID_NIST_HASH_SHA384, OID_NIST_HASH_SHA512,
    OID_PKCS1_RSASSAPSS, OID_PKCS1_SHA256WITHRSA, OID_PKCS1_SHA384WITHRSA, OID_PKCS1_SHA512WITHRSA,
    OID_SIG_ECDSA_WITH_SHA256, OID_SIG_ECDSA_WITH_SHA384, OID_SIG_ECDSA_WITH_SHA512,
};
use x509_parser::prelude::{AlgorithmIdentifier, FromDer, X509Certificate};
use x509_parser::public_key::PublicKey;
use x509_parser::signature_algorithm::SignatureAlgorithm as CertSignature;

/// Smallest RSA key accepted in the server certificate, in bits.
const MIN_RSA_BITS: usize = 3072;

/// Time a client has to complete the handshake.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Handshakes in progress at once. Further clients wait to be accepted.
const MAX_PENDING_HANDSHAKES: usize = 4096;

/// Handshakes in progress at once from one address, unless it is a trusted
/// proxy. More are closed at once.
const MAX_PENDING_PER_PEER: usize = 64;

/// How often failed handshakes are summarized in the log.
const SUMMARY_INTERVAL: Duration = Duration::from_mins(1);

/// How long before expiry the log starts to warn, in seconds.
const EXPIRY_WARNING_SECS: i64 = 14 * 24 * 60 * 60;

/// The expiry is logged on every n-th certificate check, about once an hour.
const EXPIRY_LOG_EVERY: u32 = 60;

/// How often the certificate file is checked for a renewed certificate.
const RELOAD_INTERVAL: Duration = Duration::from_mins(1);

/// Why TLS could not be set up. Messages never contain key material.
#[derive(Debug, Error)]
pub enum TlsError {
    /// The certificate or key file could not be read or is not valid PEM.
    #[error("cannot read the {what} from {path}: {reason}")]
    Read {
        /// What the file should contain.
        what: &'static str,
        /// The configured path.
        path: PathBuf,
        /// The underlying error.
        reason: String,
    },
    /// The certificate is not acceptable.
    #[error("the TLS certificate is not acceptable: {0}")]
    Certificate(&'static str),
    /// A configured option is not implemented.
    #[error("client certificates are not supported by the gateway yet")]
    ClientCertUnsupported,
    /// rustls rejected the certificate, key or settings.
    #[error("invalid TLS setup: {0}")]
    Rustls(#[from] rustls::Error),
}

/// The approved algorithms, and nothing else.
fn provider() -> CryptoProvider {
    CryptoProvider {
        cipher_suites: vec![aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384],
        kx_groups: vec![
            aws_lc_rs::kx_group::MLKEM1024,
            aws_lc_rs::kx_group::SECP384R1,
        ],
        ..aws_lc_rs::default_provider()
    }
}

/// Limits an RSA key to signatures with SHA-384 or SHA-512. A P-384 key always
/// signs with SHA-384.
#[derive(Debug)]
struct StrongSigningKey(Arc<dyn SigningKey>);

impl SigningKey for StrongSigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        let strong: Vec<_> = offered
            .iter()
            .copied()
            .filter(|scheme| {
                matches!(
                    scheme,
                    SignatureScheme::ECDSA_NISTP384_SHA384
                        | SignatureScheme::RSA_PSS_SHA384
                        | SignatureScheme::RSA_PSS_SHA512
                )
            })
            .collect();
        self.0.choose_scheme(&strong)
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        self.0.public_key()
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        self.0.algorithm()
    }
}

/// Describes a PEM error without the error's own text, which can contain the
/// file's content, and so the private key.
///
/// **NIST 800-53 Rev 5:** SC-12 — Cryptographic Key Establishment and Management
fn pem_reason(error: &pem::Error) -> String {
    match error {
        pem::Error::Io(e) => e.to_string(),
        pem::Error::NoItemsFound => "no PEM section of the expected type".to_string(),
        _ => "it is not valid PEM".to_string(),
    }
}

/// Whether a certificate signature uses SHA-256 or stronger. The issuer chooses
/// it, so SHA-384 cannot be required.
fn is_strong_signature(algorithm: &AlgorithmIdentifier<'_>) -> bool {
    // RSA-PSS names its hash in the parameters; without them it is SHA-1.
    if algorithm.algorithm == OID_PKCS1_RSASSAPSS {
        return match CertSignature::try_from(algorithm) {
            Ok(CertSignature::RSASSA_PSS(params)) => [
                OID_NIST_HASH_SHA256,
                OID_NIST_HASH_SHA384,
                OID_NIST_HASH_SHA512,
            ]
            .contains(params.hash_algorithm_oid()),
            _ => false,
        };
    }
    [
        OID_PKCS1_SHA256WITHRSA,
        OID_PKCS1_SHA384WITHRSA,
        OID_PKCS1_SHA512WITHRSA,
        OID_SIG_ECDSA_WITH_SHA256,
        OID_SIG_ECDSA_WITH_SHA384,
        OID_SIG_ECDSA_WITH_SHA512,
    ]
    .contains(&algorithm.algorithm)
}

/// Checks the signatures in the chain. A root's own signature does not matter.
fn check_signatures(chain: &[CertificateDer<'_>]) -> Result<(), TlsError> {
    for der in chain {
        let (_, cert) = X509Certificate::from_der(der)
            .map_err(|_| TlsError::Certificate("its chain has an invalid certificate"))?;
        if cert.subject() != cert.issuer() && !is_strong_signature(&cert.signature_algorithm) {
            return Err(TlsError::Certificate(
                "a certificate in its chain is signed with a weak hash",
            ));
        }
    }
    Ok(())
}

/// Seconds until the certificate expires. Negative once it has.
fn seconds_left(der: &CertificateDer<'_>) -> Option<i64> {
    let (_, cert) = X509Certificate::from_der(der).ok()?;
    Some(cert.validity().not_after.timestamp() - chrono::Utc::now().timestamp())
}

/// Checks the server certificate's key and validity period.
fn check_certificate(der: &CertificateDer<'_>) -> Result<(), TlsError> {
    let (_, cert) = X509Certificate::from_der(der)
        .map_err(|_| TlsError::Certificate("it is not a valid X.509 certificate"))?;
    let spki = cert.public_key();
    let strong = match spki.parsed() {
        Ok(PublicKey::RSA(rsa)) => rsa.key_size() >= MIN_RSA_BITS,
        Ok(PublicKey::EC(_)) => spki
            .algorithm
            .parameters
            .as_ref()
            .and_then(|p| p.as_oid().ok())
            .is_some_and(|curve| curve == OID_NIST_EC_P384),
        _ => false,
    };
    if !strong {
        return Err(TlsError::Certificate(
            "its key must be ECDSA P-384 or RSA of at least 3072 bits",
        ));
    }
    if !cert.validity().is_valid() {
        return Err(TlsError::Certificate("it is expired or not yet valid"));
    }
    Ok(())
}

fn read_chain(path: &Path) -> Result<Vec<CertificateDer<'static>>, TlsError> {
    let read_error = |reason: String| TlsError::Read {
        what: "TLS certificate",
        path: path.to_path_buf(),
        reason,
    };
    let chain = CertificateDer::pem_file_iter(path)
        .and_then(Iterator::collect::<Result<Vec<_>, _>>)
        .map_err(|e| read_error(pem_reason(&e)))?;
    if chain.is_empty() {
        return Err(read_error("no certificate found".to_string()));
    }
    Ok(chain)
}

/// The certificate in use. It is replaced when the files change, so that a
/// renewed certificate needs no restart.
///
/// **NIST 800-53 Rev 5:** SC-17 — Public Key Infrastructure Certificates
#[derive(Debug)]
pub struct CertificateStore {
    cert_path: PathBuf,
    key_path: PathBuf,
    current: RwLock<Arc<CertifiedKey>>,
}

impl CertificateStore {
    /// Loads and checks the configured certificate and key.
    ///
    /// # Errors
    ///
    /// Returns an error if a file is unreadable, if the key does not belong to
    /// the certificate, if the certificate is weak or outside its validity
    /// period, or if client certificates are requested.
    pub fn load(config: &TlsConfig) -> Result<Self, TlsError> {
        if config.require_client_cert {
            return Err(TlsError::ClientCertUnsupported);
        }
        let chain = read_chain(&config.cert_path)?;
        Ok(Self {
            current: RwLock::new(Arc::new(Self::certify(chain, &config.key_path)?)),
            cert_path: config.cert_path.clone(),
            key_path: config.key_path.clone(),
        })
    }

    fn certify(
        chain: Vec<CertificateDer<'static>>,
        key_path: &Path,
    ) -> Result<CertifiedKey, TlsError> {
        check_certificate(&chain[0])?;
        check_signatures(&chain)?;
        let key = PrivateKeyDer::from_pem_file(key_path).map_err(|e| TlsError::Read {
            what: "TLS private key",
            path: key_path.to_path_buf(),
            reason: pem_reason(&e),
        })?;
        let mut certified = CertifiedKey::from_der(chain, key, &provider())?;
        certified.key = Arc::new(StrongSigningKey(certified.key));
        Ok(certified)
    }

    /// Switches to the certificate on disk if it has changed. Returns whether
    /// it has.
    ///
    /// # Errors
    ///
    /// Returns an error if the new certificate cannot be used. The current one
    /// stays in use.
    pub fn reload(&self) -> Result<bool, TlsError> {
        let chain = read_chain(&self.cert_path)?;
        if chain == self.current().cert {
            return Ok(false);
        }
        let certified = Arc::new(Self::certify(chain, &self.key_path)?);
        *self.current.write().unwrap_or_else(PoisonError::into_inner) = certified;
        Ok(true)
    }

    /// Logs a certificate that expires soon or has expired. It stays in use:
    /// clients decide whether to accept it.
    fn log_expiry(&self) {
        match self.current().cert.first().and_then(seconds_left) {
            Some(left) if left <= 0 => error!("SC-17: the TLS certificate has expired"),
            Some(left) if left < EXPIRY_WARNING_SECS => {
                warn!(
                    days_left = left / 86_400,
                    "SC-17: the TLS certificate expires soon"
                );
            }
            _ => {}
        }
    }

    fn current(&self) -> Arc<CertifiedKey> {
        self.current
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Checks for a renewed certificate until `shutdown` changes.
    pub fn spawn_reload(self: Arc<Self>, mut shutdown: watch::Receiver<bool>) -> JoinHandle<()> {
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(RELOAD_INTERVAL);
            let mut checks: u32 = 0;
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        let store = Arc::clone(&self);
                        match tokio::task::spawn_blocking(move || store.reload()).await {
                            Ok(Ok(true)) => info!("SC-17: TLS certificate renewed"),
                            Ok(Ok(false)) => {}
                            Ok(Err(e)) => error!(
                                error = %e,
                                "SC-17: cannot use the new TLS certificate; keeping the old one"
                            ),
                            Err(e) => error!(error = %e, "TLS certificate check failed"),
                        }
                        if checks.is_multiple_of(EXPIRY_LOG_EVERY) {
                            self.log_expiry();
                        }
                        checks = checks.wrapping_add(1);
                    }
                    _ = shutdown.changed() => break,
                }
            }
        })
    }
}

impl ResolvesServerCert for CertificateStore {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.current())
    }
}

/// Builds the server side of TLS from the certificate in `store`.
///
/// # Errors
///
/// Returns an error if rustls does not support the approved algorithms.
pub fn server_config(store: Arc<CertificateStore>) -> Result<Arc<ServerConfig>, TlsError> {
    let mut config = ServerConfig::builder_with_provider(Arc::new(provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_cert_resolver(store);
    // Early data can be replayed.
    config.max_early_data_size = 0;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// Accepts TLS connections for [`axum::serve`].
///
/// Handshakes run in their own tasks, with a time limit and a limit per client
/// address, so slow or silent clients do not keep others from connecting.
///
/// **NIST 800-53 Rev 5:** SC-5 — Denial-of-Service Protection
pub struct TlsListener {
    local_addr: SocketAddr,
    connections: mpsc::Receiver<(TlsStream<TcpStream>, SocketAddr)>,
    accept_task: JoinHandle<()>,
}

impl TlsListener {
    /// Starts accepting connections on `tcp`. Addresses in `trusted_proxies` are
    /// exempt from the limit per client.
    ///
    /// # Errors
    ///
    /// Returns an error if the local address of `tcp` is unknown.
    pub fn new(
        tcp: TcpListener,
        config: Arc<ServerConfig>,
        trusted_proxies: Vec<IpNet>,
    ) -> io::Result<Self> {
        let local_addr = tcp.local_addr()?;
        let (tx, connections) = mpsc::channel(1);
        let accept_task = tokio::spawn(accept_loop(
            tcp,
            TlsAcceptor::from(config),
            trusted_proxies,
            tx,
        ));
        Ok(Self {
            local_addr,
            connections,
            accept_task,
        })
    }
}

/// Handshakes in progress per client address, so that one client cannot use up
/// all of them. IPv6 clients are counted per /64.
#[derive(Default)]
struct PendingByPeer(Mutex<HashMap<IpAddr, usize>>);

impl PendingByPeer {
    /// Counts a handshake until the returned guard is dropped, or returns `None`
    /// if the peer has too many.
    fn enter(self: &Arc<Self>, peer: IpAddr) -> Option<PeerGuard> {
        let key = match peer.to_canonical() {
            IpAddr::V6(v6) => {
                let [a, b, c, d, ..] = v6.segments();
                Ipv6Addr::new(a, b, c, d, 0, 0, 0, 0).into()
            }
            v4 @ IpAddr::V4(_) => v4,
        };
        let mut counts = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let count = counts.entry(key).or_default();
        if *count >= MAX_PENDING_PER_PEER {
            return None;
        }
        *count += 1;
        Some(PeerGuard {
            pending: Arc::clone(self),
            key,
        })
    }
}

struct PeerGuard {
    pending: Arc<PendingByPeer>,
    key: IpAddr,
}

impl Drop for PeerGuard {
    fn drop(&mut self) {
        let mut counts = self
            .pending
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = counts.get_mut(&self.key) {
            *count -= 1;
            if *count == 0 {
                counts.remove(&self.key);
            }
        }
    }
}

async fn accept_loop(
    mut tcp: TcpListener,
    acceptor: TlsAcceptor,
    trusted_proxies: Vec<IpNet>,
    connections: mpsc::Sender<(TlsStream<TcpStream>, SocketAddr)>,
) {
    let slots = Arc::new(Semaphore::new(MAX_PENDING_HANDSHAKES));
    let by_peer = Arc::new(PendingByPeer::default());
    let failed = Arc::new(AtomicU64::new(0));
    let mut summary = tokio::time::interval(SUMMARY_INTERVAL);
    loop {
        let next = async {
            let slot = Arc::clone(&slots).acquire_owned().await;
            // axum's implementation logs and retries errors.
            (slot, Listener::accept(&mut tcp).await)
        };
        let (slot, (stream, peer)) = tokio::select! {
            next = next => next,
            _ = summary.tick() => {
                // One line per interval: a line per failure would let clients
                // flood the log.
                let count = failed.swap(0, Ordering::Relaxed);
                if count > 0 {
                    warn!(count, "TLS handshakes failed or were refused");
                }
                continue;
            }
        };

        // Clients behind a proxy share its address.
        let ip = peer.ip().to_canonical();
        let guard = if trusted_proxies.iter().any(|net| net.contains(&ip)) {
            None
        } else if let Some(guard) = by_peer.enter(ip) {
            Some(guard)
        } else {
            failed.fetch_add(1, Ordering::Relaxed);
            continue;
        };

        let handshake = acceptor.accept(stream);
        let connections = connections.clone();
        let failed = Arc::clone(&failed);
        tokio::spawn(async move {
            let result = tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake).await;
            drop(guard);
            match result {
                Ok(Ok(tls)) => {
                    let group = tls.get_ref().1.negotiated_key_exchange_group();
                    debug!(%peer, group = ?group.map(SupportedKxGroup::name), "TLS connection accepted");
                    // Fails only when the server is shutting down.
                    let _ = connections.send((tls, peer)).await;
                }
                Ok(Err(e)) => {
                    failed.fetch_add(1, Ordering::Relaxed);
                    debug!(%peer, error = %e, "TLS handshake failed");
                }
                Err(_) => {
                    failed.fetch_add(1, Ordering::Relaxed);
                    debug!(%peer, "TLS handshake timed out");
                }
            }
            drop(slot);
        });
    }
}

impl Drop for TlsListener {
    fn drop(&mut self) {
        self.accept_task.abort();
    }
}

impl Listener for TlsListener {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.connections.recv().await {
            Some(connection) => connection,
            // The accept task ends only when this listener is dropped.
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        Ok(self.local_addr)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nist_sc13_rsa_key_never_signs_with_sha256() {
        // NIST 800-53 Rev 5: SC-13 — Cryptographic Protection
        // Evidence: SHA-256 is refused even if the client offers nothing else.
        use ::aws_lc_rs::encoding::{AsDer, Pkcs8V1Der};
        use ::aws_lc_rs::rsa::{KeyPair, KeySize};

        let pair = KeyPair::generate(KeySize::Rsa3072).unwrap();
        let der = AsDer::<Pkcs8V1Der<'_>>::as_der(&pair).unwrap();
        let key = PrivateKeyDer::Pkcs8(der.as_ref().to_vec().into());
        let key = StrongSigningKey(aws_lc_rs::sign::any_supported_type(&key).unwrap());
        assert!(
            key.choose_scheme(&[SignatureScheme::RSA_PSS_SHA256])
                .is_none()
        );
        let signer = key
            .choose_scheme(&[
                SignatureScheme::RSA_PSS_SHA256,
                SignatureScheme::RSA_PSS_SHA384,
            ])
            .unwrap();
        assert_eq!(signer.scheme(), SignatureScheme::RSA_PSS_SHA384);
    }

    #[test]
    fn nist_sc17_sha1_signatures_are_weak() {
        // NIST 800-53 Rev 5: SC-17 — Public Key Infrastructure Certificates
        let strong = |der: &[u8]| {
            let (_, algorithm) = AlgorithmIdentifier::from_der(der).unwrap();
            is_strong_signature(&algorithm)
        };
        let sha1_with_rsa = b"\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x05\x05\x00";
        assert!(!strong(sha1_with_rsa));
        let ecdsa_with_sha384 = b"\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x03";
        assert!(strong(ecdsa_with_sha384));
        // Without parameters, RSA-PSS means SHA-1.
        let pss_default = b"\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0a\x30\x00";
        assert!(!strong(pss_default));
        let pss_sha384 = b"\x30\x1c\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0a\
            \x30\x0f\xa0\x0d\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x02";
        assert!(strong(pss_sha384));
    }

    #[test]
    fn nist_sc5_handshakes_are_limited_per_client() {
        // NIST 800-53 Rev 5: SC-5 — Denial-of-Service Protection
        let pending = Arc::new(PendingByPeer::default());
        let client = |s: &str| s.parse::<IpAddr>().unwrap();
        let guards: Vec<_> = (0..MAX_PENDING_PER_PEER)
            .map(|i| pending.enter(client(&format!("2001:db8::{i:x}"))).unwrap())
            .collect();
        assert!(pending.enter(client("2001:db8::ffff")).is_none());
        assert!(pending.enter(client("2001:db8:0:1::1")).is_some());
        assert!(pending.enter(client("192.0.2.1")).is_some());
        drop(guards);
        assert!(pending.0.lock().unwrap().is_empty());
    }
}
