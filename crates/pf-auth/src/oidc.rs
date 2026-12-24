// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 PrintForge Contributors

//! `OpenID Connect` sign-in: Authorization Code Flow with PKCE.
//!
//! **NIST 800-53 Rev 5:** IA-2, IA-8 — Identification and Authentication, AC-12
//! — Session Termination
//!
//! [`OidcClient::begin`] builds the URL that sends the browser to the identity
//! provider, and [`OidcClient::finish`] turns the provider's answer into
//! verified claims. Claims leave this module only after the ID token passed
//! every check of `OpenID Connect` Core §3.1.3.7.
//!
//! [`OidcClient::end_session_url`] builds the URL that signs the browser out at
//! the provider (`OpenID Connect` RP-Initiated Logout 1.0). It leaves out the
//! recommended `id_token_hint`: the ID token holds the user's name and EDIPI,
//! which must not be in a URL. The provider therefore asks the user first.
//!
//! The provider's endpoints and keys come from its discovery document
//! (`OpenID Connect` Discovery 1.0), never from the token or the browser.

use std::sync::Arc;
use std::time::{Duration, Instant};

use jsonwebtoken::jwk::{AlgorithmParameters, EllipticCurve, Jwk, KeyAlgorithm, PublicKeyUse};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use rustls::RootCertStore;
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use thiserror::Error;
use tokio::sync::Mutex;
use url::Url;

use crate::config::OidcConfig;
use crate::error::AuthError;

/// Signature algorithms accepted on an ID token.
///
/// The provider chooses the algorithm, so SHA-256 is allowed here and only
/// here. Symmetric algorithms and `none` are never accepted.
const SIGNING_ALGORITHMS: [Algorithm; 7] = [
    Algorithm::RS256,
    Algorithm::RS384,
    Algorithm::RS512,
    Algorithm::PS384,
    Algorithm::PS512,
    Algorithm::ES256,
    Algorithm::ES384,
];

/// Clock difference tolerated between the provider and this host, in seconds.
const CLOCK_SKEW_SECS: i64 = 60;

/// Longest wait for any one answer from the provider.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Largest answer read from the provider, in bytes.
const MAX_RESPONSE: usize = 1024 * 1024;

/// How long the discovery document and keys are used before they are read again.
const PROVIDER_TTL: Duration = Duration::from_hours(1);

/// Shortest time between two reads caused by an unknown key ID.
const KEY_REFRESH_INTERVAL: Duration = Duration::from_secs(10);

/// How long a failed read is remembered, so that waiting sign-ins do not each
/// repeat it.
const FAILURE_TTL: Duration = Duration::from_secs(5);

/// Why a sign-in did not succeed.
///
/// `Display` is safe to show to the user. The details in `Debug` are for the
/// operational log; they never contain codes, tokens or claims.
///
/// **NIST 800-53 Rev 5:** SI-11 — Error Handling
#[derive(Debug, Error)]
pub enum OidcError {
    /// The provider could not be reached or its answer made no sense.
    #[error("identity provider unavailable")]
    Unavailable(String),
    /// The answer belongs to another sign-in.
    #[error("sign-in failed")]
    StateMismatch,
    /// The answer comes from another provider (RFC 9207).
    #[error("sign-in failed")]
    ResponseIssuer,
    /// The provider reported an error instead of a code.
    #[error("sign-in failed")]
    Refused(&'static str),
    /// The provider did not accept the authorization code.
    #[error("sign-in failed")]
    CodeRejected(String),
    /// The ID token failed verification.
    #[error("sign-in failed")]
    InvalidToken(String),
    /// The ID token was issued for another sign-in.
    #[error("sign-in failed")]
    NonceMismatch,
}

impl OidcError {
    /// Short reason for audit records.
    #[must_use]
    pub fn reason(&self) -> &'static str {
        match self {
            Self::Unavailable(_) => "provider_unavailable",
            Self::StateMismatch => "state_mismatch",
            Self::ResponseIssuer => "response_issuer_mismatch",
            Self::Refused(_) => "refused_by_provider",
            Self::CodeRejected(_) => "code_rejected",
            Self::InvalidToken(_) => "invalid_id_token",
            Self::NonceMismatch => "nonce_mismatch",
        }
    }
}

/// What must be remembered between the redirect and the provider's answer.
/// The browser sees `state` and `nonce` in the provider's URL, but never the
/// verifier.
#[derive(Debug, Clone)]
pub struct PendingLogin {
    /// Links the answer to this sign-in (RFC 6749 §10.12).
    pub state: String,
    /// Links the ID token to this sign-in.
    pub nonce: String,
    /// Proves to the provider that both requests came from us (RFC 7636).
    pub pkce_verifier: SecretString,
}

/// The provider's answer, as passed on by the browser. Untrusted.
#[derive(Clone, Deserialize)]
pub struct OidcCallback {
    /// Must equal [`PendingLogin::state`].
    pub state: String,
    /// Authorization code, on success.
    pub code: Option<String>,
    /// Error code, when the provider refused (RFC 6749 §4.1.2.1).
    pub error: Option<String>,
    /// Issuer that sent the answer (RFC 9207).
    pub iss: Option<String>,
}

impl std::fmt::Debug for OidcCallback {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OidcCallback").finish_non_exhaustive()
    }
}

/// The claims of an ID token that passed every check.
///
/// Only [`OidcClient::finish`] creates one.
pub struct VerifiedClaims(serde_json::Value);

impl VerifiedClaims {
    /// The claims as a JSON object. They contain personal data.
    #[must_use]
    pub fn as_json(&self) -> &serde_json::Value {
        &self.0
    }
}

impl std::fmt::Debug for VerifiedClaims {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("VerifiedClaims([REDACTED])")
    }
}

/// The parts of the discovery document that are used.
#[derive(Debug, Clone, Deserialize)]
struct Metadata {
    issuer: String,
    authorization_endpoint: Url,
    token_endpoint: Url,
    jwks_uri: Url,
    /// Not a `Url`, because a malformed value must not break the sign-in.
    #[serde(default)]
    end_session_endpoint: Option<serde_json::Value>,
    #[serde(default)]
    token_endpoint_auth_methods_supported: Option<Vec<String>>,
    #[serde(default)]
    authorization_response_iss_parameter_supported: bool,
}

/// A provider's endpoints and signing keys.
#[derive(Debug)]
struct Provider {
    metadata: Metadata,
    keys: Vec<Jwk>,
    fetched_at: Instant,
}

/// Last result of reading the provider's documents.
#[derive(Debug, Default)]
enum Cached {
    #[default]
    Empty,
    Ready(Arc<Provider>),
    Failed(Instant),
}

/// Relying party for one identity provider.
#[derive(Debug)]
pub struct OidcClient {
    config: OidcConfig,
    http: reqwest::Client,
    provider: Mutex<Cached>,
}

/// Token endpoint answer. Access and refresh tokens are not read, because
/// nothing needs them.
#[derive(Deserialize)]
struct TokenResponse {
    id_token: Option<String>,
}

#[derive(Deserialize)]
struct ErrorResponse {
    error: String,
}

/// The claims checked here. `iss` and `sub` must be strings, so a list that
/// merely contains the right issuer is rejected.
#[derive(Deserialize)]
struct CheckedClaims {
    #[serde(rename = "iss")]
    _iss: String,
    sub: String,
    aud: Audience,
    /// May have a fraction (RFC 7519 §2, `NumericDate`).
    iat: f64,
    azp: Option<String>,
    nonce: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Audience {
    One(String),
    Many(Vec<String>),
}

impl OidcClient {
    /// Create a client. Nothing is sent until the first sign-in, so an
    /// unreachable provider does not keep the service from starting.
    ///
    /// # Errors
    ///
    /// Returns `AuthError::Configuration` if the issuer or a redirect URL is not
    /// secure or the CA file cannot be used.
    pub fn new(config: OidcConfig) -> Result<Self, AuthError> {
        let issuer = Url::parse(&config.issuer)
            .map_err(|e| AuthError::Configuration(format!("invalid OIDC issuer: {e}")))?;
        if !is_secure(&issuer) {
            return Err(AuthError::Configuration(
                "SC-8: the OIDC issuer must use https".to_string(),
            ));
        }
        let redirect = Url::parse(&config.redirect_uri)
            .map_err(|e| AuthError::Configuration(format!("invalid OIDC redirect URI: {e}")))?;
        // RFC 6749 §3.1.2: no fragment.
        if !is_secure(&redirect) || redirect.fragment().is_some() {
            return Err(AuthError::Configuration(
                "SC-8: the OIDC redirect URI must use https and have no fragment".to_string(),
            ));
        }
        if let Some(uri) = &config.post_logout_redirect_uri {
            let uri = Url::parse(uri).map_err(|e| {
                AuthError::Configuration(format!("invalid OIDC post-logout redirect URI: {e}"))
            })?;
            if !is_secure(&uri) || uri.fragment().is_some() {
                return Err(AuthError::Configuration(
                    "SC-8: the OIDC post-logout redirect URI must use https and have no fragment"
                        .to_string(),
                ));
            }
        }
        if !config.scopes.iter().any(|s| s == "openid") {
            return Err(AuthError::Configuration(
                "the OIDC scopes must include openid".to_string(),
            ));
        }
        let http = http_client(&config)?;
        Ok(Self {
            config,
            http,
            provider: Mutex::default(),
        })
    }

    /// Start a sign-in: returns the URL to send the browser to, and what to
    /// remember until the provider answers.
    ///
    /// **NIST 800-53 Rev 5:** IA-8 — Identification and Authentication
    ///
    /// # Errors
    ///
    /// Returns [`OidcError::Unavailable`] if the provider cannot be read or no
    /// random values can be generated.
    pub async fn begin(&self) -> Result<(Url, PendingLogin), OidcError> {
        let provider = self.provider().await?;
        let pending = PendingLogin {
            state: random_string()?,
            nonce: random_string()?,
            pkce_verifier: random_string()?.into(),
        };

        let mut url = provider.metadata.authorization_endpoint.clone();
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &self.config.client_id)
            .append_pair("redirect_uri", &self.config.redirect_uri)
            .append_pair("scope", &self.config.scopes.join(" "))
            .append_pair("state", &pending.state)
            .append_pair("nonce", &pending.nonce)
            .append_pair("code_challenge", &pkce_challenge(&pending.pkce_verifier))
            .append_pair("code_challenge_method", "S256");
        Ok((url, pending))
    }

    /// Where to send the browser to sign out at the provider. `None` if the
    /// provider does not offer it.
    ///
    /// **NIST 800-53 Rev 5:** AC-12 — Session Termination
    ///
    /// # Errors
    ///
    /// Returns [`OidcError::Unavailable`] if the provider cannot be read or
    /// lists an address that must not be used.
    pub async fn end_session_url(&self) -> Result<Option<Url>, OidcError> {
        let provider = self.provider().await?;
        let Some(endpoint) = &provider.metadata.end_session_endpoint else {
            return Ok(None);
        };
        let mut url = endpoint
            .as_str()
            .and_then(|text| Url::parse(text).ok())
            .ok_or_else(|| {
                OidcError::Unavailable("the end_session_endpoint is not a URL".to_string())
            })?;
        self.check_endpoint(&url)?;

        // RP-Initiated Logout §2: the client ID stands in for the ID token, so
        // that the provider can check the return address. §2.1: the endpoint
        // may have a query of its own, which stays.
        let mut query = url.query_pairs_mut();
        query.append_pair("client_id", &self.config.client_id);
        if let Some(uri) = &self.config.post_logout_redirect_uri {
            query.append_pair("post_logout_redirect_uri", uri);
        }
        drop(query);
        Ok(Some(url))
    }

    /// Finish a sign-in: exchange the code and verify the ID token.
    ///
    /// The caller must make sure that `pending` is used only once.
    ///
    /// **NIST 800-53 Rev 5:** IA-2, IA-8 — Identification and Authentication
    ///
    /// # Errors
    ///
    /// Returns an [`OidcError`] unless every check passes.
    pub async fn finish(
        &self,
        callback: &OidcCallback,
        pending: &PendingLogin,
    ) -> Result<VerifiedClaims, OidcError> {
        if callback.state != pending.state {
            return Err(OidcError::StateMismatch);
        }
        let provider = self.provider().await?;

        // RFC 9207 §2.4: checked before anything else in the answer is used.
        match &callback.iss {
            Some(iss) if *iss != self.config.issuer => return Err(OidcError::ResponseIssuer),
            None if provider
                .metadata
                .authorization_response_iss_parameter_supported =>
            {
                return Err(OidcError::ResponseIssuer);
            }
            _ => {}
        }
        if let Some(error) = &callback.error {
            return Err(OidcError::Refused(known_error(error)));
        }
        let code = callback
            .code
            .as_deref()
            .filter(|c| !c.is_empty())
            .ok_or(OidcError::Refused("missing_code"))?;

        let id_token = self.exchange(&provider.metadata, code, pending).await?;
        self.verify(provider, &id_token, &pending.nonce).await
    }

    /// Exchange the authorization code for an ID token (RFC 6749 §4.1.3).
    async fn exchange(
        &self,
        metadata: &Metadata,
        code: &str,
        pending: &PendingLogin,
    ) -> Result<String, OidcError> {
        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", &self.config.redirect_uri),
            ("client_id", &self.config.client_id),
            ("code_verifier", pending.pkce_verifier.expose_secret()),
        ];
        let mut request = self.http.post(metadata.token_endpoint.clone());
        if let Some(secret) = &self.config.client_secret {
            // client_secret_basic is the default when nothing is listed.
            let basic = metadata
                .token_endpoint_auth_methods_supported
                .as_ref()
                .is_none_or(|methods| methods.iter().any(|m| m == "client_secret_basic"));
            if basic {
                request = request.basic_auth(
                    form_encode(&self.config.client_id),
                    Some(form_encode(secret.expose_secret())),
                );
            } else {
                form.push(("client_secret", secret.expose_secret()));
            }
        }

        let response = request
            .form(&form)
            .send()
            .await
            .map_err(|e| OidcError::Unavailable(format!("token request failed: {e}")))?;
        let status = response.status();
        let body = read_body(response).await?;
        if status.is_client_error() {
            let error = serde_json::from_slice::<ErrorResponse>(&body)
                .map_or("unreadable", |e| known_error(&e.error));
            return Err(OidcError::CodeRejected(format!("{status}: {error}")));
        }
        if !status.is_success() {
            return Err(OidcError::Unavailable(format!(
                "token endpoint returned {status}"
            )));
        }
        // The parser's message could quote the body, which holds tokens.
        serde_json::from_slice::<TokenResponse>(&body)
            .map_err(|_| OidcError::Unavailable("unreadable token response".to_string()))?
            .id_token
            .ok_or_else(|| OidcError::InvalidToken("the response has no ID token".to_string()))
    }

    /// Verify an ID token (`OpenID Connect` Core §3.1.3.7).
    async fn verify(
        &self,
        mut provider: Arc<Provider>,
        id_token: &str,
        nonce: &str,
    ) -> Result<VerifiedClaims, OidcError> {
        let header = decode_header(id_token)
            .map_err(|_| OidcError::InvalidToken("unreadable header".to_string()))?;
        if !SIGNING_ALGORITHMS.contains(&header.alg) {
            return Err(OidcError::InvalidToken(format!(
                "algorithm {:?} is not allowed",
                header.alg
            )));
        }

        let mut key = select_key(&provider.keys, header.kid.as_deref(), header.alg);
        if key.is_none() && provider.fetched_at.elapsed() >= KEY_REFRESH_INTERVAL {
            // The provider may have changed its keys since they were read.
            provider = self.refresh(&provider).await?;
            key = select_key(&provider.keys, header.kid.as_deref(), header.alg);
        }
        let key =
            key.ok_or_else(|| OidcError::InvalidToken("no matching signing key".to_string()))?;
        let key = DecodingKey::from_jwk(key)
            .map_err(|e| OidcError::InvalidToken(format!("unusable signing key: {e}")))?;

        let mut rules = Validation::new(header.alg);
        rules.leeway = CLOCK_SKEW_SECS.unsigned_abs();
        rules.validate_exp = true;
        rules.validate_nbf = true;
        rules.set_required_spec_claims(&["iss", "sub", "aud", "exp"]);
        rules.set_issuer(&[&self.config.issuer]);
        rules.set_audience(&[&self.config.client_id]);
        let claims = decode::<serde_json::Value>(id_token, &key, &rules)
            .map_err(|e| OidcError::InvalidToken(error_kind(&e).to_string()))?
            .claims;

        // The parser's message could quote a claim.
        let checked: CheckedClaims = serde_json::from_value(claims.clone()).map_err(|_| {
            OidcError::InvalidToken("a required claim is missing or malformed".to_string())
        })?;
        if checked.sub.is_empty() {
            return Err(OidcError::InvalidToken("empty subject".to_string()));
        }
        let latest = chrono::Utc::now() + chrono::Duration::seconds(CLOCK_SKEW_SECS);
        #[allow(clippy::cast_precision_loss)] // exact until the year 285 million
        if checked.iat > latest.timestamp() as f64 {
            return Err(OidcError::InvalidToken("issued in the future".to_string()));
        }
        // Core §3.1.3.7 (3)-(5): no other audience is trusted, and a token must
        // have been issued to us.
        let only_us = match &checked.aud {
            Audience::One(only) => *only == self.config.client_id,
            Audience::Many(all) => all.iter().all(|a| *a == self.config.client_id),
        };
        if !only_us {
            return Err(OidcError::InvalidToken("another audience".to_string()));
        }
        if checked
            .azp
            .as_ref()
            .is_some_and(|azp| *azp != self.config.client_id)
        {
            return Err(OidcError::InvalidToken(
                "issued to another client".to_string(),
            ));
        }
        if checked.nonce.as_deref() != Some(nonce) {
            return Err(OidcError::NonceMismatch);
        }
        Ok(VerifiedClaims(claims))
    }

    /// The provider's endpoints and keys, read again when they are old.
    async fn provider(&self) -> Result<Arc<Provider>, OidcError> {
        let mut cached = self.provider.lock().await;
        match &*cached {
            Cached::Ready(p) if p.fetched_at.elapsed() < PROVIDER_TTL => return Ok(Arc::clone(p)),
            Cached::Failed(at) if at.elapsed() < FAILURE_TTL => {
                return Err(OidcError::Unavailable("failed a moment ago".to_string()));
            }
            _ => {}
        }
        self.load(&mut cached).await
    }

    /// Read the provider again, unless another sign-in did so after `seen`.
    async fn refresh(&self, seen: &Arc<Provider>) -> Result<Arc<Provider>, OidcError> {
        let mut cached = self.provider.lock().await;
        if let Cached::Ready(p) = &*cached
            && !Arc::ptr_eq(p, seen)
        {
            return Ok(Arc::clone(p));
        }
        self.load(&mut cached).await
    }

    async fn load(&self, cached: &mut Cached) -> Result<Arc<Provider>, OidcError> {
        match self.fetch().await {
            Ok(provider) => {
                let provider = Arc::new(provider);
                *cached = Cached::Ready(Arc::clone(&provider));
                Ok(provider)
            }
            Err(e) => {
                *cached = Cached::Failed(Instant::now());
                Err(e)
            }
        }
    }

    async fn fetch(&self) -> Result<Provider, OidcError> {
        #[derive(Deserialize)]
        struct KeySet {
            keys: Vec<serde_json::Value>,
        }

        // Discovery §4: a trailing slash of the issuer is removed first.
        let url = format!(
            "{}/.well-known/openid-configuration",
            self.config.issuer.trim_end_matches('/')
        );
        let metadata: Metadata = self.get_json(&url, "discovery document").await?;
        // Discovery §4.3: otherwise one provider could speak for another.
        if metadata.issuer != self.config.issuer {
            return Err(OidcError::Unavailable(
                "the discovery document names another issuer".to_string(),
            ));
        }
        for endpoint in [
            &metadata.authorization_endpoint,
            &metadata.token_endpoint,
            &metadata.jwks_uri,
        ] {
            self.check_endpoint(endpoint)?;
        }

        let set: KeySet = self.get_json(metadata.jwks_uri.as_str(), "key set").await?;
        // RFC 7517 §5: keys that are not understood are ignored.
        let keys = set
            .keys
            .into_iter()
            .filter_map(|key| serde_json::from_value(key).ok())
            .collect();
        Ok(Provider {
            metadata,
            keys,
            fetched_at: Instant::now(),
        })
    }

    /// Refuse an endpoint that is not protected in transit.
    ///
    /// **NIST 800-53 Rev 5:** SC-8 — Transmission Confidentiality
    fn check_endpoint(&self, endpoint: &Url) -> Result<(), OidcError> {
        // Plain HTTP only works with a provider on this very host.
        if !is_secure(endpoint)
            || (endpoint.scheme() == "http" && !self.config.issuer.starts_with("http://"))
        {
            return Err(OidcError::Unavailable(
                "SC-8: the provider lists an endpoint without https".to_string(),
            ));
        }
        Ok(())
    }

    async fn get_json<T: DeserializeOwned>(&self, url: &str, what: &str) -> Result<T, OidcError> {
        let response = self
            .http
            .get(url)
            .send()
            .await
            .map_err(|e| OidcError::Unavailable(format!("{what}: {e}")))?;
        if !response.status().is_success() {
            return Err(OidcError::Unavailable(format!(
                "{what}: status {}",
                response.status()
            )));
        }
        serde_json::from_slice(&read_body(response).await?)
            .map_err(|e| OidcError::Unavailable(format!("{what}: {e}")))
    }
}

/// The key that verifies a token with this header, if there is exactly one
/// candidate.
///
/// A key is used only with the algorithm it is meant for, so a token cannot
/// choose how its signature is checked.
fn select_key<'a>(keys: &'a [Jwk], kid: Option<&str>, alg: Algorithm) -> Option<&'a Jwk> {
    let mut candidates = keys.iter().filter(|key| {
        let common = &key.common;
        let for_signatures = matches!(common.public_key_use, None | Some(PublicKeyUse::Signature));
        let algorithm_matches = common
            .key_algorithm
            .is_none_or(|listed| listed == KeyAlgorithm::from(alg));
        let kid_matches = kid.is_none_or(|kid| common.key_id.as_deref() == Some(kid));
        for_signatures && algorithm_matches && kid_matches && key_type_matches(key, alg)
    });
    let key = candidates.next()?;
    candidates.next().is_none().then_some(key)
}

fn key_type_matches(key: &Jwk, alg: Algorithm) -> bool {
    match (&key.algorithm, alg) {
        (
            AlgorithmParameters::RSA(_),
            Algorithm::RS256
            | Algorithm::RS384
            | Algorithm::RS512
            | Algorithm::PS384
            | Algorithm::PS512,
        ) => true,
        (AlgorithmParameters::EllipticCurve(ec), Algorithm::ES256) => {
            ec.curve == EllipticCurve::P256
        }
        (AlgorithmParameters::EllipticCurve(ec), Algorithm::ES384) => {
            ec.curve == EllipticCurve::P384
        }
        _ => false,
    }
}

/// The kind of a JWT error, without anything taken from the token.
fn error_kind(e: &jsonwebtoken::errors::Error) -> &'static str {
    use jsonwebtoken::errors::ErrorKind;
    match e.kind() {
        ErrorKind::InvalidSignature => "invalid signature",
        ErrorKind::ExpiredSignature => "expired",
        ErrorKind::ImmatureSignature => "not valid yet",
        ErrorKind::InvalidIssuer => "wrong issuer",
        ErrorKind::InvalidAudience => "wrong audience",
        ErrorKind::MissingRequiredClaim(_) => "missing claim",
        _ => "malformed",
    }
}

/// Maps an OAuth error code to a constant, so that nothing a caller sends
/// reaches the log.
fn known_error(code: &str) -> &'static str {
    const KNOWN: [&str; 16] = [
        "invalid_request",
        "unauthorized_client",
        "access_denied",
        "unsupported_response_type",
        "invalid_scope",
        "server_error",
        "temporarily_unavailable",
        "interaction_required",
        "login_required",
        "account_selection_required",
        "consent_required",
        "invalid_client",
        "invalid_grant",
        "unsupported_grant_type",
        "invalid_request_uri",
        "registration_not_supported",
    ];
    KNOWN
        .into_iter()
        .find(|known| *known == code)
        .unwrap_or("unknown_error")
}

/// Whether a URL is protected in transit. Plain HTTP is accepted only for this
/// host, for development.
fn is_secure(url: &Url) -> bool {
    match url.scheme() {
        "https" => url.has_host(),
        "http" => match url.host() {
            Some(url::Host::Domain(name)) => name == "localhost",
            Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
            Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
            None => false,
        },
        _ => false,
    }
}

/// HTTP client for the provider. TLS 1.3 with AES-256-GCM only, as on the
/// gateway's own listener.
///
/// **CNSA 2.0 transition:** ML-KEM-1024 is offered first. P-384 stays because
/// providers may not support ML-KEM-1024 yet. Someone who records such a
/// connection and can decrypt it years later learns the user's name and EDIPI,
/// and the client secret if it was not changed since. Remove P-384 when the
/// provider in use supports ML-KEM-1024.
///
/// **NIST 800-53 Rev 5:** SC-8, SC-13
fn http_client(config: &OidcConfig) -> Result<reqwest::Client, AuthError> {
    let fail = |what: &str, e: &dyn std::fmt::Display| {
        AuthError::Configuration(format!("OIDC client: {what}: {e}"))
    };

    let mut roots = RootCertStore::empty();
    if let Some(path) = &config.ca_file {
        for cert in CertificateDer::pem_file_iter(path).map_err(|e| fail("CA file", &e))? {
            roots
                .add(cert.map_err(|e| fail("CA file", &e))?)
                .map_err(|e| fail("CA file", &e))?;
        }
        if roots.is_empty() {
            return Err(fail("CA file", &"contains no certificate"));
        }
    } else {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }

    let provider = CryptoProvider {
        cipher_suites: vec![aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384],
        kx_groups: vec![
            aws_lc_rs::kx_group::MLKEM1024,
            aws_lc_rs::kx_group::SECP384R1,
        ],
        ..aws_lc_rs::default_provider()
    };
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| fail("TLS", &e))?
        .with_root_certificates(roots)
        .with_no_client_auth();

    reqwest::Client::builder()
        .use_preconfigured_tls(tls)
        .timeout(REQUEST_TIMEOUT)
        // A redirect could carry the code and the client secret elsewhere.
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| fail("HTTP", &e))
}

/// Read a body of limited size.
async fn read_body(mut response: reqwest::Response) -> Result<Vec<u8>, OidcError> {
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| OidcError::Unavailable(format!("incomplete answer: {e}")))?
    {
        if body.len() + chunk.len() > MAX_RESPONSE {
            return Err(OidcError::Unavailable("answer too large".to_string()));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// RFC 6749 §2.3.1: both halves are form-encoded before Basic encoding.
fn form_encode(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

/// S256 code challenge (RFC 7636 §4.2).
fn pkce_challenge(verifier: &SecretString) -> String {
    base64_url(&pf_common::crypto::sha256(
        verifier.expose_secret().as_bytes(),
    ))
}

/// 256 random bits as 43 URL-safe characters.
fn random_string() -> Result<String, OidcError> {
    pf_common::crypto::random_bytes(32)
        .map(|bytes| base64_url(&bytes))
        .map_err(|e| OidcError::Unavailable(format!("no random bytes: {e}")))
}

fn base64_url(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_challenge_matches_rfc_7636_appendix_b() {
        let verifier = SecretString::from("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk");
        assert_eq!(
            pkce_challenge(&verifier),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn random_strings_are_long_enough_and_differ() {
        let (a, b) = (random_string().unwrap(), random_string().unwrap());
        assert_eq!(a.len(), 43); // RFC 7636 §4.1: at least 43 characters
        assert_ne!(a, b);
    }

    #[test]
    fn plain_http_is_only_for_this_host() {
        for ok in [
            "https://idp.example.mil/x",
            "http://localhost:8180/x",
            "http://127.0.0.1/x",
            "http://[::1]:1/x",
        ] {
            assert!(is_secure(&Url::parse(ok).unwrap()), "{ok}");
        }
        for bad in [
            "http://idp.example.mil/x",
            "http://localhost.example.com/x",
            "ftp://localhost/x",
            "file:///etc/passwd",
        ] {
            assert!(!is_secure(&Url::parse(bad).unwrap()), "{bad}");
        }
    }

    #[test]
    fn error_codes_from_outside_are_not_repeated() {
        assert_eq!(known_error("access_denied"), "access_denied");
        assert_eq!(known_error("DOE.JOHN\n1234567890"), "unknown_error");
    }

    #[test]
    fn nist_ia5_claims_and_callbacks_are_redacted() {
        // NIST 800-53 Rev 5: IA-5(6), SI-11
        // Evidence: neither the code nor a claim can reach a log through Debug.
        let claims = VerifiedClaims(serde_json::json!({"edipi": "1234567890"}));
        assert!(!format!("{claims:?}").contains("1234567890"));
        let callback = OidcCallback {
            state: "the-state".into(),
            code: Some("the-code".into()),
            error: None,
            iss: None,
        };
        let shown = format!("{callback:?}");
        assert!(!shown.contains("the-code") && !shown.contains("the-state"));
    }
}

#[cfg(test)]
#[path = "oidc_flow_tests.rs"]
mod flow_tests;
