// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 PrintForge Contributors

//! Integration tests for HTTP transport in OCSP and CRL modules.
//!
//! Uses `wiremock` to mock HTTP endpoints so that tests do not require
//! external network access.

use wiremock::matchers::{header, method};
use wiremock::{Mock, MockServer, ResponseTemplate};

use pf_auth::crl::download_crl;
use pf_auth::error::AuthError;
use pf_auth::ocsp::{OcspStatus, check_ocsp_status};

use std::time::Duration;

// ---------------------------------------------------------------------------
// OCSP transport tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_ocsp_request_posts_to_responder() {
    // NIST 800-53 Rev 5: IA-5(2) — PKI-Based Authentication
    // Evidence: OCSP request is sent via HTTP POST with correct Content-Type.
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(header("Content-Type", "application/ocsp-request"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"ocsp-response-bytes"))
        .expect(1)
        .mount(&server)
        .await;

    let result = check_ocsp_status("abc123", b"issuer-der", &server.uri()).await;
    assert!(result.is_ok());
    assert_eq!(result.unwrap(), OcspStatus::Good);
}

#[tokio::test]
async fn test_ocsp_request_handles_timeout() {
    // Verify that a slow OCSP responder triggers a timeout error.
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(30)))
        .mount(&server)
        .await;

    let result = check_ocsp_status("abc123", b"issuer-der", &server.uri()).await;
    assert!(result.is_err());
    assert!(matches!(result.unwrap_err(), AuthError::OcspCheckFailed(_)));
}

#[tokio::test]
async fn test_ocsp_request_handles_http_error() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;

    let result = check_ocsp_status("abc123", b"issuer-der", &server.uri()).await;
    assert!(result.is_err());
    assert!(matches!(result.unwrap_err(), AuthError::OcspCheckFailed(_)));
}

// ---------------------------------------------------------------------------
// CRL transport tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_crl_download_returns_bytes() {
    // NIST 800-53 Rev 5: IA-5(2) — PKI-Based Authentication
    // Evidence: CRL is downloaded via HTTP GET and DER bytes are parsed.
    let server = MockServer::start().await;

    // Generate a valid test CRL using rcgen.
    let crl_der = generate_test_crl_der();

    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(crl_der))
        .expect(1)
        .mount(&server)
        .await;

    let result = download_crl(&server.uri()).await;
    assert!(result.is_ok());
    let parsed = result.unwrap();
    // The test CRL has CN=Test CA as issuer.
    assert!(parsed.issuer_dn().contains("Test CA"));
}

#[tokio::test]
async fn test_crl_download_handles_http_error() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;

    let result = download_crl(&server.uri()).await;
    assert!(result.is_err());
    assert!(matches!(result.unwrap_err(), AuthError::CrlCheckFailed(_)));
}

#[tokio::test]
async fn test_crl_download_rejects_empty_url() {
    let result = download_crl("").await;
    assert!(result.is_err());
    assert!(matches!(result.unwrap_err(), AuthError::CrlCheckFailed(_)));
}

// ---------------------------------------------------------------------------
// Test helpers
// ---------------------------------------------------------------------------

/// Generate a DER-encoded CRL from a test CA with no revoked certs.
fn generate_test_crl_der() -> Vec<u8> {
    let mut ca_params = rcgen::CertificateParams::new(Vec::new()).expect("valid params");
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params.distinguished_name = rcgen::DistinguishedName::new();
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Test CA");

    let ca_key = rcgen::KeyPair::generate().expect("keygen");
    let ca_cert = ca_params.self_signed(&ca_key).expect("self-sign");
    let ca_ck = rcgen::CertifiedKey {
        cert: ca_cert,
        key_pair: rcgen::KeyPair::generate().expect("keygen"),
    };

    let crl_params = rcgen::CertificateRevocationListParams {
        this_update: rcgen::date_time_ymd(2025, 1, 1),
        next_update: rcgen::date_time_ymd(2099, 12, 31),
        crl_number: rcgen::SerialNumber::from_slice(&[1]),
        issuing_distribution_point: None,
        revoked_certs: Vec::new(),
        key_identifier_method: rcgen::KeyIdMethod::Sha256,
    };

    let crl = crl_params
        .signed_by(&ca_ck.cert, &ca_key)
        .expect("CRL signing");
    crl.der().to_vec()
}
