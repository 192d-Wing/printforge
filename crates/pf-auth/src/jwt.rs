// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 PrintForge Contributors

//! JWT issuance and validation for authenticated sessions.
//!
//! **NIST 800-53 Rev 5:** IA-5, SC-12 — Authenticator & Key Management
//!
//! Tokens are signed with ECDSA P-384 and SHA-384 (ES384, RFC 7518 §3.4) by
//! `aws-lc-rs`.
//!
//! **CNSA 2.0 transition:** P-384 is allowed only until ML-DSA-87 can replace
//! it, which needs support in the JOSE library. A token recorded today is
//! worthless later, because it lives at most one hour. The risk that remains is
//! forgery: a quantum computer could derive the signing key from the public key,
//! so the change must be finished before one exists. If it happens while the
//! system is in use, it also needs a `kid`, so that verifiers can accept two
//! keys at a time.
//!
//! Two token types:
//! - **Session tokens** (1 hour): web UI sessions
//! - **Printer-scoped tokens** (15 minutes): per-printer release authorization

use aws_lc_rs::signature::{ECDSA_P384_SHA384_FIXED, ParsedPublicKey};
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

/// Read the public key that verifies tokens from PEM.
///
/// The JWT library accepts any elliptic curve key here and then refuses every
/// token, so the curve and the point are checked now.
///
/// **NIST 800-53 Rev 5:** SC-12, SC-13
///
/// # Errors
///
/// Returns `AuthError::Configuration` if this is not a P-384 public key.
pub fn verifying_key(public_pem: &[u8]) -> Result<DecodingKey, AuthError> {
    let invalid = |e: &dyn std::fmt::Display| {
        AuthError::Configuration(format!("not a P-384 public key with a named curve: {e}"))
    };
    // The JWT library would also take the key out of a certificate, without
    // checking anything else in it.
    if !public_pem
        .trim_ascii_start()
        .starts_with(b"-----BEGIN PUBLIC KEY-----")
    {
        return Err(invalid(&"expected PUBLIC KEY in PEM"));
    }
    let key = DecodingKey::from_ec_pem(public_pem).map_err(|e| invalid(&e))?;
    let point = key.try_get_as_bytes().map_err(|e| invalid(&e))?;
    ParsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, point).map_err(|e| invalid(&e))?;
    Ok(key)
}

/// A signing key pair for JWT operations.
///
/// The private key is erased when this is dropped and never shown in `Debug`
/// output.
pub struct JwtKeyPair {
    signing_key: EncodingKey,
    verifying_key: DecodingKey,
}

impl std::fmt::Debug for JwtKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JwtKeyPair")
            .field("signing_key", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

impl JwtKeyPair {
    /// Create a `JwtKeyPair` from a P-384 private key in PKCS#8 PEM and
    /// its public key.
    ///
    /// # Errors
    ///
    /// Returns `AuthError::Configuration` if the key material is invalid or the
    /// two keys do not belong together.
    pub fn from_p384_pem(private_pem: &SecretString, public_pem: &[u8]) -> Result<Self, AuthError> {
        let enc =
            EncodingKey::from_ec_pem(private_pem.expose_secret().as_bytes()).map_err(|e| {
                AuthError::Configuration(format!("not a P-384 private key in PKCS#8 PEM: {e}"))
            })?;
        let dec = verifying_key(public_pem)?;

        // Parsing checks only the PEM wrapper, so sign and verify once to find
        // an unusable or mismatched pair at startup rather than at first login.
        let probe = b"printforge key check";
        let matches = sign(probe, &enc, Algorithm::ES384)
            .and_then(|sig| verify(&sig, probe, &dec, Algorithm::ES384))
            .map_err(|e| AuthError::Configuration(format!("unusable P-384 key pair: {e}")))?;
        if !matches {
            return Err(AuthError::Configuration(
                "P-384 private and public keys do not match".to_string(),
            ));
        }

        Ok(Self {
            signing_key: enc,
            verifying_key: dec,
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

    let header = Header::new(Algorithm::ES384);
    encode(&header, &claims, &key_pair.signing_key)
        .map_err(|e| AuthError::JwtError(format!("failed to sign token: {e}")))
}

/// Validation rules for every `PrintForge` JWT: `ES384` only, with `exp`, `nbf`,
/// `iss` and `aud` all required, well formed and checked (RFC 7519 §4.1).
///
/// **NIST 800-53 Rev 5:** IA-5 — Authenticator Management
pub(crate) fn strict_validation(issuer: &str, audience: &str) -> Validation {
    let mut validation = Validation::new(Algorithm::ES384);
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
    let validation = strict_validation(&config.issuer, &config.audience);

    let token_data = decode::<PrintForgeClaims>(token, &key_pair.verifying_key, &validation)
        .map_err(|e| {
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
    use aws_lc_rs::encoding::{AsDer, PublicKeyX509Der};
    use aws_lc_rs::signature::{
        ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair,
        EcdsaSigningAlgorithm, Ed25519KeyPair, KeyPair,
    };
    use base64::Engine;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use jsonwebtoken::errors::ErrorKind;
    use serde_json::{Value, json};

    impl JwtKeyPair {
        /// The public key, for tests in other modules.
        pub(crate) fn public_key(&self) -> &DecodingKey {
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
        encode(&Header::new(Algorithm::ES384), claims, &kp.signing_key).unwrap()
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

    pub(crate) fn test_key_pair() -> JwtKeyPair {
        let (private, public) = generate_pems(&ECDSA_P384_SHA384_FIXED_SIGNING);
        JwtKeyPair::from_p384_pem(&private, public.as_bytes()).expect("valid key pair")
    }

    /// Generate a key pair on any curve, as PEM.
    fn generate_pems(curve: &'static EcdsaSigningAlgorithm) -> (SecretString, String) {
        let pair = EcdsaKeyPair::generate(curve).unwrap();
        let public: PublicKeyX509Der<'_> = pair.public_key().as_der().unwrap();
        (
            pem("PRIVATE KEY", pair.to_pkcs8v1().unwrap().as_ref()).into(),
            pem("PUBLIC KEY", public.as_ref()),
        )
    }

    fn pem(label: &str, der: &[u8]) -> String {
        format!(
            "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
            STANDARD.encode(der)
        )
    }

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
        let rules = strict_validation(&config.issuer, &config.audience);

        assert!(
            decode::<Value>(sign_claims(&kp, &valid_claims()), kp.public_key(), &rules).is_ok()
        );
        for (name, claims) in bad_claim_sets() {
            let err =
                decode::<Value>(sign_claims(&kp, &claims), kp.public_key(), &rules).unwrap_err();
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
        let (private, public) = generate_pems(&ECDSA_P384_SHA384_FIXED_SIGNING);
        let (_, other) = generate_pems(&ECDSA_P384_SHA384_FIXED_SIGNING);
        let refused = |private: &SecretString, public: &str| {
            matches!(
                JwtKeyPair::from_p384_pem(private, public.as_bytes()),
                Err(AuthError::Configuration(_))
            )
        };
        assert!(!refused(&private, &public));
        assert!(refused(&private, &other));
        assert!(refused(&private, ""));
        assert!(refused(&"".into(), &public));
        // The private key is not accepted in place of the public one.
        assert!(refused(&private, private.expose_secret()));
    }

    #[test]
    fn nist_sc13_only_p384_keys_are_accepted() {
        // NIST 800-53 Rev 5: SC-13 — Cryptographic Protection
        // Evidence: keys on a weaker curve, and the Ed25519 keys of earlier
        // versions, stop the start instead of failing at the first token.
        let (private, public) = generate_pems(&ECDSA_P384_SHA384_FIXED_SIGNING);
        let (p256_private, p256_public) = generate_pems(&ECDSA_P256_SHA256_FIXED_SIGNING);
        let ed = Ed25519KeyPair::generate().unwrap();
        let ed_der: PublicKeyX509Der<'_> = ed.public_key().as_der().unwrap();
        let ed_public = pem("PUBLIC KEY", ed_der.as_ref());
        let ed_private = pem("PRIVATE KEY", ed.to_pkcs8v1().unwrap().as_ref()).into();

        assert!(verifying_key(public.as_bytes()).is_ok());
        // One bit off: the right length, but not a point on the curve.
        let mut off_curve = STANDARD.decode(public.lines().nth(1).unwrap()).unwrap();
        *off_curve.last_mut().unwrap() ^= 1;
        let off_curve = pem("PUBLIC KEY", &off_curve);
        let certificate = public.replace("PUBLIC KEY", "CERTIFICATE");
        for bad in [&p256_public, &ed_public, &off_curve, &certificate] {
            let result = verifying_key(bad.as_bytes());
            assert!(matches!(result, Err(AuthError::Configuration(_))));
        }
        for (bad_private, own_public) in [(p256_private, p256_public), (ed_private, ed_public)] {
            for public in [&own_public, &public] {
                assert!(JwtKeyPair::from_p384_pem(&bad_private, public.as_bytes()).is_err());
            }
        }
        assert!(JwtKeyPair::from_p384_pem(&private, public.as_bytes()).is_ok());
    }

    #[test]
    fn verifies_es384_signature_made_by_openssl() {
        // Made once with `openssl dgst -sha384 -sign`, then converted to the
        // fixed-length form of RFC 7518 §3.4.
        let public = b"-----BEGIN PUBLIC KEY-----\n\
            MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEm0xoxeE1Y8k3/5isixi/Gi0FB7WLK1j1\n\
            3ImumVx+phZHJWpXc7ebcGLEK1UzVHwCEttU4DAd6RvniX6uKW0N9995aH0zZ2WZ\n\
            JCB/jDHFJTIbV8htYT2cet4D2w9PkgtG\n\
            -----END PUBLIC KEY-----";
        let signature = "nxMQoBva0vA0KgtDuoXbTqk35ilm3G4OlxNUiZSRL4vprzHt5t7GQ1iUBidGqy84MO2bdwn7k4kEHdsA8eepCy6R5CmXREbXB56XXdqRwk45tAtQh7-2_1je5xpm-DkK";
        let key = verifying_key(public).unwrap();
        let check = |message: &[u8]| verify(signature, message, &key, Algorithm::ES384).unwrap();
        assert!(check(b"printforge es384 test vector"));
        assert!(!check(b"printforge es384 test vectors"));
    }

    #[test]
    fn nist_sc13_tokens_say_es384_and_nothing_else_is_accepted() {
        // NIST 800-53 Rev 5: SC-13 — Cryptographic Protection
        // RFC 8725 §3.1: the public key must not work as an HMAC secret, an
        // unsigned token must not pass, and a valid signature must not count
        // under another algorithm's name.
        let config = JwtConfig::default();
        let (private, public) = generate_pems(&ECDSA_P384_SHA384_FIXED_SIGNING);
        let kp = JwtKeyPair::from_p384_pem(&private, public.as_bytes()).unwrap();
        let header = jsonwebtoken::decode_header(sign_claims(&kp, &valid_claims())).unwrap();
        assert_eq!(header.alg, Algorithm::ES384);
        // Both validation paths use these rules. The library also refuses most
        // other algorithms by key type, so look at the list itself.
        let rules = strict_validation(&config.issuer, &config.audience);
        assert_eq!(rules.algorithms, [Algorithm::ES384]);

        for secret in [
            public.as_bytes(),
            kp.public_key().try_get_as_bytes().unwrap(),
        ] {
            let hmac = encode(
                &Header::new(Algorithm::HS256),
                &valid_claims(),
                &EncodingKey::from_secret(secret).unwrap(),
            )
            .unwrap();
            assert!(validate_token(&config, &kp, &hmac).is_err());
        }

        let token = |alg: &str, sign_it: bool| {
            let message = format!(
                "{}.{}",
                URL_SAFE_NO_PAD.encode(json!({ "typ": "JWT", "alg": alg }).to_string()),
                URL_SAFE_NO_PAD.encode(valid_claims().to_string())
            );
            let signature = if sign_it {
                sign(message.as_bytes(), &kp.signing_key, Algorithm::ES384).unwrap()
            } else {
                String::new()
            };
            let token = format!("{message}.{signature}");
            decode::<Value>(&token, kp.public_key(), &rules)
                .map_err(jsonwebtoken::errors::Error::into_kind)
        };
        assert!(token("ES384", true).is_ok());
        assert!(token("ES384", false).is_err());
        assert!(token("none", false).is_err());
        assert!(token("none", true).is_err());
        for alg in ["ES256", "EdDSA", "RS384", "HS384"] {
            let result = token(alg, true);
            assert!(
                matches!(result, Err(ErrorKind::InvalidAlgorithm)),
                "{alg}: {result:?}"
            );
        }

        // A token from before the change to ES384.
        let ed = Ed25519KeyPair::generate().unwrap();
        let old_key = EncodingKey::from_ed_der(ed.to_pkcs8v1().unwrap().as_ref());
        let old = encode(&Header::new(Algorithm::EdDSA), &valid_claims(), &old_key).unwrap();
        assert!(validate_token(&config, &kp, &old).is_err());
    }
}
