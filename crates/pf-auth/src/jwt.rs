// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 PrintForge Contributors

//! JWT issuance and validation for authenticated sessions.
//!
//! **NIST 800-53 Rev 5:** IA-5, SC-12 — Authenticator & Key Management
//!
//! Tokens are signed with Ed25519 (`aws-lc-rs`).
//!
//! **CNSA 2.0 transition:** Ed25519 is not a CNSA algorithm. It stays for now
//! because every verifier in `PrintForge` expects it. A token
//! recorded today is worthless later, because it lives at most one hour. The
//! risk that remains is forgery: a quantum computer could derive the signing key
//! from the public key, so the change must be finished before one exists. The
//! next step is ECDSA P-384 (ES384). It needs new keys, and a `kid` so that
//! verifiers can accept two keys during the change. ML-DSA-87 follows when JOSE
//! libraries support it.
//!
//! Two token types:
//! - **Session tokens** (1 hour): web UI sessions
//! - **Printer-scoped tokens** (15 minutes): per-printer release authorization

use chrono::{Duration, Utc};
use jsonwebtoken::crypto::{sign, verify};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, encode};
use pf_common::identity::Edipi;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};

use crate::config::JwtConfig;
use crate::error::AuthError;

/// The scope/purpose of a JWT.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenScope {
    /// Web session token (longer-lived).
    Session,
    /// Printer-scoped release token (short-lived).
    PrinterRelease,
}

/// JWT claims for `PrintForge` tokens.
///
/// **NIST 800-53 Rev 5:** IA-5 — Authenticator Management
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrintForgeClaims {
    /// Subject: the user's EDIPI.
    pub sub: String,
    /// Issuer.
    pub iss: String,
    /// Audience.
    pub aud: String,
    /// Expiration time (Unix timestamp).
    pub exp: i64,
    /// Issued-at time (Unix timestamp).
    pub iat: i64,
    /// Not-before time (Unix timestamp).
    pub nbf: i64,
    /// Unique token ID (jti) for revocation tracking.
    pub jti: String,
    /// Token scope (session or printer-release).
    pub scope: TokenScope,
    /// User's roles (serialized).
    pub roles: Vec<String>,
    /// Optional printer ID for printer-scoped tokens.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub printer_id: Option<String>,
}

/// A signing key pair for JWT operations.
///
/// The private key is parsed once, so that no further copies of it are made,
/// and never shown in `Debug` output.
pub struct JwtKeyPair {
    signing_key: EncodingKey,
    /// PEM-encoded Ed25519 public key.
    verifying_key: Vec<u8>,
}

impl std::fmt::Debug for JwtKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JwtKeyPair")
            .field("signing_key", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

impl JwtKeyPair {
    /// Create a `JwtKeyPair` from raw Ed25519 key material.
    ///
    /// # Errors
    ///
    /// Returns `AuthError::Configuration` if the key material is invalid or the
    /// two keys do not belong together.
    pub fn from_ed25519_pem(
        private_pem: &SecretString,
        public_pem: &[u8],
    ) -> Result<Self, AuthError> {
        // Validate that the keys are parseable by jsonwebtoken.
        let enc = EncodingKey::from_ed_pem(private_pem.expose_secret().as_bytes())
            .map_err(|e| AuthError::Configuration(format!("invalid Ed25519 private key: {e}")))?;
        let dec = DecodingKey::from_ed_pem(public_pem)
            .map_err(|e| AuthError::Configuration(format!("invalid Ed25519 public key: {e}")))?;

        // Parsing checks only the PEM wrapper, so sign and verify once to find
        // an unusable or mismatched pair at startup rather than at first login.
        let probe = b"printforge key check";
        let matches = sign(probe, &enc, Algorithm::EdDSA)
            .and_then(|sig| verify(&sig, probe, &dec, Algorithm::EdDSA))
            .map_err(|e| AuthError::Configuration(format!("unusable Ed25519 key pair: {e}")))?;
        if !matches {
            return Err(AuthError::Configuration(
                "Ed25519 private and public keys do not match".to_string(),
            ));
        }

        Ok(Self {
            signing_key: enc,
            verifying_key: public_pem.to_vec(),
        })
    }
}

/// Issue a signed JWT for the given user and scope.
///
/// **NIST 800-53 Rev 5:** IA-5, SC-12
///
/// # Errors
///
/// Returns `AuthError::JwtError` if token signing fails.
pub fn issue_token(
    config: &JwtConfig,
    key_pair: &JwtKeyPair,
    edipi: &Edipi,
    roles: &[String],
    scope: TokenScope,
    printer_id: Option<String>,
) -> Result<String, AuthError> {
    let now = Utc::now();
    let ttl = match scope {
        TokenScope::Session => Duration::from_std(config.session_ttl)
            .map_err(|e| AuthError::Configuration(format!("invalid session TTL: {e}")))?,
        TokenScope::PrinterRelease => Duration::from_std(config.printer_ttl)
            .map_err(|e| AuthError::Configuration(format!("invalid printer TTL: {e}")))?,
    };
    let exp = now + ttl;

    let claims = PrintForgeClaims {
        sub: edipi.as_str().to_string(),
        iss: config.issuer.clone(),
        aud: config.audience.clone(),
        exp: exp.timestamp(),
        iat: now.timestamp(),
        nbf: now.timestamp(),
        jti: uuid::Uuid::new_v4().to_string(),
        scope,
        roles: roles.to_vec(),
        printer_id,
    };

    let header = Header::new(Algorithm::EdDSA);
    encode(&header, &claims, &key_pair.signing_key)
        .map_err(|e| AuthError::JwtError(format!("failed to sign token: {e}")))
}

/// Validation rules for every `PrintForge` JWT: `EdDSA` only, with `exp`, `nbf`,
/// `iss` and `aud` all required, well formed and checked (RFC 7519 §4.1).
///
/// **NIST 800-53 Rev 5:** IA-5 — Authenticator Management
pub(crate) fn strict_validation(issuer: &str, audience: &str) -> Validation {
    let mut validation = Validation::new(Algorithm::EdDSA);
    validation.set_required_spec_claims(&["exp", "nbf", "iss", "aud"]);
    validation.set_issuer(&[issuer]);
    validation.set_audience(&[audience]);
    validation.validate_exp = true;
    validation.validate_nbf = true;
    validation
}

/// Validate and decode a `PrintForge` JWT.
///
/// **NIST 800-53 Rev 5:** IA-5 — Authenticator Management
///
/// # Errors
///
/// Returns `AuthError::TokenExpired` if the token has expired.
/// Returns `AuthError::JwtError` if the token is malformed or the signature is invalid.
pub fn validate_token(
    config: &JwtConfig,
    key_pair: &JwtKeyPair,
    token: &str,
) -> Result<PrintForgeClaims, AuthError> {
    let decoding_key = DecodingKey::from_ed_pem(&key_pair.verifying_key)
        .map_err(|e| AuthError::JwtError(format!("verifying key error: {e}")))?;

    let validation = strict_validation(&config.issuer, &config.audience);

    let token_data =
        decode::<PrintForgeClaims>(token, &decoding_key, &validation).map_err(|e| {
            if matches!(e.kind(), jsonwebtoken::errors::ErrorKind::ExpiredSignature) {
                AuthError::TokenExpired
            } else {
                AuthError::JwtError(format!("token validation failed: {e}"))
            }
        })?;

    Ok(token_data.claims)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use jsonwebtoken::errors::ErrorKind;
    use serde_json::{Value, json};

    impl JwtKeyPair {
        /// The public key, for tests in other modules.
        pub(crate) fn public_pem(&self) -> &[u8] {
            &self.verifying_key
        }
    }

    /// Claims that pass every check under the default configuration.
    pub(crate) fn valid_claims() -> Value {
        let config = JwtConfig::default();
        let now = Utc::now().timestamp();
        json!({
            "sub": "1234567890",
            "iss": config.issuer,
            "aud": config.audience,
            "exp": now + 600,
            "iat": now,
            "nbf": now,
            "jti": "test-jti",
            "scope": "session",
            "roles": ["User"],
        })
    }

    /// Sign arbitrary claims, including ones `issue_token` would never produce.
    pub(crate) fn sign_claims(kp: &JwtKeyPair, claims: &Value) -> String {
        encode(&Header::new(Algorithm::EdDSA), claims, &kp.signing_key).unwrap()
    }

    /// Claim sets where one required claim is absent, null or wrongly typed.
    pub(crate) fn bad_claim_sets() -> Vec<(String, Value)> {
        let mut sets = Vec::new();
        for claim in ["exp", "nbf", "iss", "aud"] {
            let mut missing = valid_claims();
            missing.as_object_mut().unwrap().remove(claim);
            sets.push((format!("{claim} missing"), missing));

            let wrong_type = match claim {
                "exp" | "nbf" => json!(valid_claims()[claim].to_string()),
                _ => json!(42),
            };
            // -1 fits the `i64` fields of `PrintForgeClaims`, so for `exp` and
            // `nbf` only the validation rules can refuse it.
            for bad in [Value::Null, wrong_type, json!({}), json!(true), json!(-1)] {
                let mut claims = valid_claims();
                claims[claim] = bad.clone();
                sets.push((format!("{claim} = {bad}"), claims));
            }
        }
        sets
    }

    /// Generate an Ed25519 key pair for testing using `ring`.
    pub(crate) fn test_key_pair() -> JwtKeyPair {
        generate_key_pair().1
    }

    /// Generate a key pair and also return its private key as PKCS#8 DER.
    fn generate_key_pair() -> (Vec<u8>, JwtKeyPair) {
        use ring::signature::{Ed25519KeyPair, KeyPair};

        let rng = ring::rand::SystemRandom::new();
        let pkcs8_doc = Ed25519KeyPair::generate_pkcs8(&rng).expect("keygen");

        // Convert PKCS#8 to PEM for jsonwebtoken.
        let pkcs8_bytes = pkcs8_doc.as_ref();
        let private_pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----",
            base64::engine::general_purpose::STANDARD.encode(pkcs8_bytes)
        );

        // Extract the public key.
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8_bytes).expect("parse pkcs8");
        let public_key_bytes = kp.public_key().as_ref();

        // Wrap in SPKI DER then PEM.
        // Ed25519 SPKI prefix: 30 2a 30 05 06 03 2b 65 70 03 21 00
        let mut spki = vec![
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
        ];
        spki.extend_from_slice(public_key_bytes);

        let public_pem = format!(
            "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----",
            base64::engine::general_purpose::STANDARD.encode(&spki)
        );

        let kp =
            JwtKeyPair::from_ed25519_pem(&SecretString::from(private_pem), public_pem.as_bytes())
                .expect("valid key pair");
        (pkcs8_bytes.to_vec(), kp)
    }

    use base64::Engine;

    #[test]
    fn issue_and_validate_session_token() {
        let config = JwtConfig::default();
        let kp = test_key_pair();
        let edipi = Edipi::new("1234567890").unwrap();

        let token = issue_token(
            &config,
            &kp,
            &edipi,
            &["User".to_string()],
            TokenScope::Session,
            None,
        )
        .unwrap();

        let claims = validate_token(&config, &kp, &token).unwrap();
        assert_eq!(claims.sub, "1234567890");
        assert_eq!(claims.scope, TokenScope::Session);
        assert!(claims.printer_id.is_none());
    }

    #[test]
    fn issue_printer_scoped_token() {
        let config = JwtConfig::default();
        let kp = test_key_pair();
        let edipi = Edipi::new("1234567890").unwrap();

        let token = issue_token(
            &config,
            &kp,
            &edipi,
            &["User".to_string()],
            TokenScope::PrinterRelease,
            Some("PRN-0042".to_string()),
        )
        .unwrap();

        let claims = validate_token(&config, &kp, &token).unwrap();
        assert_eq!(claims.scope, TokenScope::PrinterRelease);
        assert_eq!(claims.printer_id.as_deref(), Some("PRN-0042"));
    }

    #[test]
    fn nist_ia5_token_has_short_lifetime() {
        // NIST 800-53 Rev 5: IA-5 — Authenticator Management
        // Evidence: Session tokens expire within configured TTL.
        let config = JwtConfig::default();
        let kp = test_key_pair();
        let edipi = Edipi::new("1234567890").unwrap();

        let token = issue_token(
            &config,
            &kp,
            &edipi,
            &["User".to_string()],
            TokenScope::Session,
            None,
        )
        .unwrap();

        let claims = validate_token(&config, &kp, &token).unwrap();
        let lifetime = claims.exp - claims.iat;
        // Session TTL is 1 hour = 3600 seconds.
        assert_eq!(lifetime, 3600);
    }

    #[test]
    fn nist_ia5_printer_token_has_15min_lifetime() {
        // NIST 800-53 Rev 5: IA-5 — Authenticator Management
        // Evidence: Printer-scoped tokens expire within 15 minutes.
        let config = JwtConfig::default();
        let kp = test_key_pair();
        let edipi = Edipi::new("1234567890").unwrap();

        let token = issue_token(
            &config,
            &kp,
            &edipi,
            &["User".to_string()],
            TokenScope::PrinterRelease,
            None,
        )
        .unwrap();

        let claims = validate_token(&config, &kp, &token).unwrap();
        let lifetime = claims.exp - claims.iat;
        assert_eq!(lifetime, 900);
    }

    #[test]
    fn jwt_key_pair_debug_redacts_secret() {
        let kp = test_key_pair();
        let debug = format!("{kp:?}");
        assert!(debug.contains("[REDACTED]"));
        assert!(!debug.contains("PRIVATE KEY"));
    }

    #[test]
    fn validate_rejects_tampered_token() {
        let config = JwtConfig::default();
        let kp = test_key_pair();
        let edipi = Edipi::new("1234567890").unwrap();

        let mut token = issue_token(
            &config,
            &kp,
            &edipi,
            &["User".to_string()],
            TokenScope::Session,
            None,
        )
        .unwrap();

        // Tamper with the last character of the signature.
        let last = token.pop().unwrap();
        let replacement = if last == 'A' { 'B' } else { 'A' };
        token.push(replacement);

        let result = validate_token(&config, &kp, &token);
        assert!(result.is_err());
    }

    #[test]
    fn nist_ia5_rejects_missing_or_malformed_required_claims() {
        // NIST 800-53 Rev 5: IA-5 — Authenticator Management
        // Evidence: a token without a well-formed exp, nbf, iss and aud is refused.
        let config = JwtConfig::default();
        let kp = test_key_pair();

        assert!(validate_token(&config, &kp, &sign_claims(&kp, &valid_claims())).is_ok());
        for (name, claims) in bad_claim_sets() {
            let result = validate_token(&config, &kp, &sign_claims(&kp, &claims));
            assert!(matches!(result, Err(AuthError::JwtError(_))), "{name}");
        }
    }

    #[test]
    fn strict_validation_rejects_bad_claims_without_typed_struct() {
        // Decoding into `Value` shows that the validation rules reject these
        // tokens on their own, not only the field types of `PrintForgeClaims`.
        let config = JwtConfig::default();
        let kp = test_key_pair();
        let key = DecodingKey::from_ed_pem(&kp.verifying_key).unwrap();
        let rules = strict_validation(&config.issuer, &config.audience);

        assert!(decode::<Value>(sign_claims(&kp, &valid_claims()), &key, &rules).is_ok());
        for (name, claims) in bad_claim_sets() {
            let err = decode::<Value>(sign_claims(&kp, &claims), &key, &rules).unwrap_err();
            assert!(
                matches!(err.kind(), ErrorKind::MissingRequiredClaim(_)),
                "{name}: {err:?}"
            );
        }
    }

    #[test]
    fn rejects_expired_immature_and_foreign_tokens() {
        let config = JwtConfig::default();
        let kp = test_key_pair();
        let now = Utc::now().timestamp();
        let check = |claim: &str, value: Value| {
            let mut claims = valid_claims();
            claims[claim] = value;
            validate_token(&config, &kp, &sign_claims(&kp, &claims))
        };

        // Offsets are well outside the 60 second clock-skew leeway.
        assert!(matches!(
            check("exp", json!(now - 300)),
            Err(AuthError::TokenExpired)
        ));
        assert!(check("nbf", json!(now + 300)).is_err());
        assert!(check("iss", json!("someone-else")).is_err());
        assert!(check("aud", json!("another-service")).is_err());
    }

    #[test]
    fn key_pair_rejects_mismatched_or_unusable_keys() {
        let private_pem = |pkcs8: &[u8]| {
            SecretString::from(format!(
                "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----",
                base64::engine::general_purpose::STANDARD.encode(pkcs8)
            ))
        };
        let (mut pkcs8, kp) = generate_key_pair();
        assert!(JwtKeyPair::from_ed25519_pem(&private_pem(&pkcs8), &kp.verifying_key).is_ok());
        let other = test_key_pair().verifying_key;
        let mismatched = JwtKeyPair::from_ed25519_pem(&private_pem(&pkcs8), &other);
        assert!(matches!(mismatched, Err(AuthError::Configuration(_))));

        // Same key, but the public half embedded in the PKCS#8 is corrupted.
        *pkcs8.last_mut().unwrap() ^= 1;
        let corrupted = JwtKeyPair::from_ed25519_pem(&private_pem(&pkcs8), &kp.verifying_key);
        assert!(matches!(corrupted, Err(AuthError::Configuration(_))));
    }

    #[test]
    fn verifies_ed25519_signature_made_by_ring() {
        // Tokens signed by the previous backend (`ring`) must stay valid.
        let (pkcs8, kp) = generate_key_pair();
        let signer = ring::signature::Ed25519KeyPair::from_pkcs8(&pkcs8).unwrap();
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let message = format!(
            "{}.{}",
            b64.encode(r#"{"typ":"JWT","alg":"EdDSA"}"#),
            b64.encode(valid_claims().to_string())
        );
        let signature = b64.encode(signer.sign(message.as_bytes()));

        let config = JwtConfig::default();
        let token = format!("{message}.{signature}");
        assert!(validate_token(&config, &kp, &token).is_ok());
        // Ed25519 is deterministic, so both backends give the same signature.
        let resigned = sign(message.as_bytes(), &kp.signing_key, Algorithm::EdDSA).unwrap();
        assert_eq!(resigned, signature);
    }

    #[test]
    fn rejects_algorithms_other_than_eddsa() {
        // RFC 8725 §3.1: the public key must not work as an HMAC secret, and
        // an unsigned token must not pass.
        let config = JwtConfig::default();
        let kp = test_key_pair();
        let hmac = encode(
            &Header::new(Algorithm::HS256),
            &valid_claims(),
            &EncodingKey::from_secret(kp.public_pem()).unwrap(),
        )
        .unwrap();
        assert!(validate_token(&config, &kp, &hmac).is_err());

        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let unsigned = format!(
            "{}.{}.",
            b64.encode(r#"{"typ":"JWT","alg":"none"}"#),
            b64.encode(valid_claims().to_string())
        );
        assert!(validate_token(&config, &kp, &unsigned).is_err());
    }
}
