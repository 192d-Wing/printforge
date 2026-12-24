// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 PrintForge Contributors

//! Tests of the whole OIDC exchange against a mock identity provider that signs
//! with real keys.

use std::collections::HashMap;

use ::aws_lc_rs::encoding::AsDer;
use ::aws_lc_rs::rsa::{KeyPair as RsaKeyPair, KeySize, PublicKeyComponents};
use ::aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
};
use jsonwebtoken::{EncodingKey, Header, encode};
use serde_json::{Value, json};
use wiremock::matchers::{body_string_contains, header, method, path};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

use super::*;

const CLIENT: &str = "printforge-api";
const NONCE: &str = "the-nonce";

/// A signing key of the mock provider with its public JWK.
struct Signer {
    alg: Algorithm,
    kid: &'static str,
    key: EncodingKey,
    jwk: Value,
}

fn rsa_signer(kid: &'static str) -> Signer {
    let pair = RsaKeyPair::generate(KeySize::Rsa2048).unwrap();
    let public = PublicKeyComponents::<Vec<u8>>::from(pair.public_key());
    // The PKCS#1 key is the last field of the PKCS#8 one; jsonwebtoken takes
    // the whole as PEM.
    let der = pair.as_der().unwrap();
    Signer {
        alg: Algorithm::RS256,
        kid,
        key: EncodingKey::from_rsa_pem(pem(der.as_ref()).as_bytes()).unwrap(),
        jwk: json!({
            "kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid,
            "n": base64_url(&public.n), "e": base64_url(&public.e),
        }),
    }
}

fn p256_signer(kid: &'static str) -> Signer {
    let pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
    let point = pair.public_key().as_ref();
    let der = pair.to_pkcs8v1().unwrap();
    Signer {
        alg: Algorithm::ES256,
        kid,
        key: EncodingKey::from_ec_pem(pem(der.as_ref()).as_bytes()).unwrap(),
        jwk: json!({
            "kty": "EC", "crv": "P-256", "use": "sig", "kid": kid,
            "x": base64_url(&point[1..33]), "y": base64_url(&point[33..65]),
        }),
    }
}

fn p384_signer(kid: &'static str) -> Signer {
    let pair = EcdsaKeyPair::generate(&ECDSA_P384_SHA384_FIXED_SIGNING).unwrap();
    let point = pair.public_key().as_ref();
    let der = pair.to_pkcs8v1().unwrap();
    Signer {
        alg: Algorithm::ES384,
        kid,
        key: EncodingKey::from_ec_pem(pem(der.as_ref()).as_bytes()).unwrap(),
        jwk: json!({
            "kty": "EC", "crv": "P-384", "use": "sig", "kid": kid,
            "x": base64_url(&point[1..49]), "y": base64_url(&point[49..97]),
        }),
    }
}

fn pem(der: &[u8]) -> String {
    use base64::Engine;
    format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----",
        base64::engine::general_purpose::STANDARD.encode(der)
    )
}

impl Signer {
    fn header(&self) -> Header {
        Header {
            kid: Some(self.kid.to_string()),
            ..Header::new(self.alg)
        }
    }

    fn sign(&self, claims: &Value) -> String {
        encode(&self.header(), claims, &self.key).unwrap()
    }
}

/// The mock provider. Its issuer is `<server>/realm`.
struct Idp {
    server: MockServer,
    signer: Signer,
}

impl Idp {
    async fn start() -> Self {
        Self::with_signer(rsa_signer("key-1")).await
    }

    async fn with_signer(signer: Signer) -> Self {
        let idp = Self {
            server: MockServer::start().await,
            signer,
        };
        idp.publish(json!({}), std::slice::from_ref(&idp.signer.jwk))
            .await;
        idp
    }

    fn issuer(&self) -> String {
        format!("{}/realm", self.server.uri())
    }

    /// Serve the discovery document, with `changes` applied, and `keys`.
    async fn publish(&self, changes: Value, keys: &[Value]) {
        self.server.reset().await;
        let mut metadata = json!({
            "issuer": self.issuer(),
            "authorization_endpoint": format!("{}/authorize", self.server.uri()),
            "token_endpoint": format!("{}/token", self.server.uri()),
            "jwks_uri": format!("{}/keys", self.server.uri()),
        });
        for (name, value) in changes.as_object().unwrap() {
            metadata[name] = value.clone();
        }
        self.serve("/realm/.well-known/openid-configuration", metadata)
            .await;
        self.serve("/keys", json!({ "keys": keys })).await;
    }

    async fn serve(&self, at: &str, body: Value) {
        Mock::given(method("GET"))
            .and(path(at))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(&self.server)
            .await;
    }

    async fn answer_token_request(&self, answer: ResponseTemplate) {
        Mock::given(method("POST"))
            .and(path("/token"))
            .respond_with(answer)
            .mount(&self.server)
            .await;
    }

    async fn issue(&self, id_token: &str) {
        self.answer_token_request(
            ResponseTemplate::new(200)
                .set_body_json(json!({ "id_token": id_token, "access_token": "unused" })),
        )
        .await;
    }

    fn config(&self) -> OidcConfig {
        OidcConfig {
            issuer: self.issuer(),
            client_id: CLIENT.to_string(),
            client_secret: None,
            redirect_uri: "https://printforge.example.mil/login/callback".to_string(),
            post_logout_redirect_uri: None,
            scopes: vec!["openid".to_string()],
            edipi_claim: "edipi".to_string(),
            ca_file: None,
        }
    }

    fn client(&self) -> OidcClient {
        OidcClient::new(self.config()).unwrap()
    }

    /// Claims that pass every check.
    fn claims(&self) -> Value {
        let now = chrono::Utc::now().timestamp();
        json!({
            "iss": self.issuer(), "sub": "subject-1", "aud": CLIENT,
            "exp": now + 300, "iat": now, "nonce": NONCE, "edipi": "1234567890",
        })
    }

    async fn requests(&self) -> Vec<Request> {
        self.server.received_requests().await.unwrap()
    }
}

fn pending() -> PendingLogin {
    PendingLogin {
        state: "the-state".to_string(),
        nonce: NONCE.to_string(),
        pkce_verifier: "the-verifier".into(),
    }
}

fn callback() -> OidcCallback {
    OidcCallback {
        state: "the-state".to_string(),
        code: Some("the-code".to_string()),
        error: None,
        iss: None,
    }
}

#[tokio::test]
async fn nist_ia8_authorization_url_carries_every_protection() {
    // NIST 800-53 Rev 5: IA-8 — Identification and Authentication
    // Evidence: the request binds the answer with state, nonce and PKCE.
    let idp = Idp::start().await;
    let (url, pending) = idp.client().begin().await.unwrap();
    assert_eq!(url.path(), "/authorize");
    let query: HashMap<_, _> = url.query_pairs().into_owned().collect();
    assert_eq!(query["response_type"], "code");
    assert_eq!(query["client_id"], CLIENT);
    assert_eq!(query["state"], pending.state);
    assert_eq!(query["nonce"], pending.nonce);
    assert_eq!(query["code_challenge_method"], "S256");
    assert_eq!(
        query["code_challenge"],
        pkce_challenge(&pending.pkce_verifier)
    );
    assert!(!url.as_str().contains(pending.pkce_verifier.expose_secret()));
}

#[tokio::test]
async fn nist_ia2_valid_tokens_are_accepted() {
    // NIST 800-53 Rev 5: IA-2 — Identification and Authentication
    let mut signers = vec![p256_signer("ec"), p384_signer("ec")];
    for alg in [
        Algorithm::RS256,
        Algorithm::RS384,
        Algorithm::RS512,
        Algorithm::PS384,
        Algorithm::PS512,
    ] {
        // Like Entra ID, which lists no `alg`.
        let mut signer = rsa_signer("rsa");
        signer.alg = alg;
        signer.jwk.as_object_mut().unwrap().remove("alg");
        signers.push(signer);
    }
    for signer in signers {
        let idp = Idp::with_signer(signer).await;
        idp.issue(&idp.signer.sign(&idp.claims())).await;
        let claims = idp.client().finish(&callback(), &pending()).await.unwrap();
        assert_eq!(claims.as_json()["edipi"], "1234567890");

        let requests = idp.requests().await;
        let form = String::from_utf8(requests.last().unwrap().body.clone()).unwrap();
        for part in [
            "grant_type=authorization_code",
            "code=the-code",
            "code_verifier=the-verifier",
        ] {
            assert!(form.contains(part), "{part}");
        }
    }
}

#[tokio::test]
async fn nist_ia8_tokens_with_bad_claims_are_rejected() {
    // NIST 800-53 Rev 5: IA-8 — Identification and Authentication
    // Evidence: a correctly signed token is rejected when any claim is wrong,
    // expired, replayed from another sign-in, or missing.
    let idp = Idp::start().await;
    let now = chrono::Utc::now().timestamp();
    let mut cases = vec![
        ("expired", json!({"exp": now - 120})),
        ("other issuer", json!({"iss": "https://evil.example"})),
        (
            "issuer in a list",
            json!({"iss": [idp.issuer(), "https://evil.example"]}),
        ),
        ("other audience", json!({"aud": "another-client"})),
        (
            "an audience we do not trust",
            json!({"aud": [CLIENT, "another-client"], "azp": CLIENT}),
        ),
        ("azp of another client", json!({"azp": "another-client"})),
        ("nonce of another sign-in", json!({"nonce": "other"})),
        ("nonce not a string", json!({"nonce": [NONCE]})),
        ("not valid yet", json!({"nbf": now + 300})),
        ("issued in the future", json!({"iat": now + 300})),
        ("empty subject", json!({"sub": ""})),
        ("exp as text", json!({"exp": (now + 300).to_string()})),
    ];
    for missing in ["iss", "sub", "aud", "exp", "iat", "nonce"] {
        cases.push((missing, json!({ missing: null })));
    }

    for (name, changes) in cases {
        let mut claims = idp.claims();
        for (claim, value) in changes.as_object().unwrap() {
            if value.is_null() {
                claims.as_object_mut().unwrap().remove(claim);
            } else {
                claims[claim] = value.clone();
            }
        }
        idp.publish(json!({}), std::slice::from_ref(&idp.signer.jwk))
            .await;
        idp.issue(&idp.signer.sign(&claims)).await;
        let result = idp.client().finish(&callback(), &pending()).await;
        assert!(
            matches!(
                result,
                Err(OidcError::InvalidToken(_) | OidcError::NonceMismatch)
            ),
            "{name}: {result:?}"
        );
    }
}

#[tokio::test]
async fn providers_may_vary_the_form_of_claims() {
    let idp = Idp::start().await;
    let mut claims = idp.claims();
    claims["aud"] = json!([CLIENT]);
    claims["azp"] = json!(CLIENT);
    claims["iat"] = json!(1_700_000_000.5);
    idp.issue(&idp.signer.sign(&claims)).await;
    assert!(idp.client().finish(&callback(), &pending()).await.is_ok());
}

#[tokio::test]
async fn nist_ia8_forged_tokens_are_rejected() {
    // NIST 800-53 Rev 5: IA-8 — Identification and Authentication
    // Evidence: only a token signed by the provider's published key, with an
    // allowed algorithm, is accepted.
    let idp = Idp::start().await;
    let claims = idp.claims();
    let genuine = idp.signer.sign(&claims);
    let parts: Vec<&str> = genuine.split('.').collect();
    let payload = base64_url(claims.to_string().as_bytes());

    let mut changed = claims.clone();
    changed["edipi"] = json!("0000000000");
    let changed = base64_url(changed.to_string().as_bytes());

    // Same key ID as the real key, different key.
    let impostor = rsa_signer("key-1").sign(&claims);
    let unknown = rsa_signer("key-2").sign(&claims);
    let unsigned = base64_url(br#"{"alg":"none","typ":"JWT"}"#);
    // The public key used as an HMAC secret.
    let modulus = idp.signer.jwk["n"].as_str().unwrap();
    let hmac = encode(
        &Header {
            kid: Some("key-1".to_string()),
            ..Header::new(Algorithm::HS256)
        },
        &claims,
        &EncodingKey::from_secret(modulus.as_bytes()).unwrap(),
    )
    .unwrap();
    // The right key, with an algorithm it is not meant for.
    let other_alg = encode(
        &Header {
            alg: Algorithm::RS512,
            ..idp.signer.header()
        },
        &claims,
        &idp.signer.key,
    )
    .unwrap();

    for (name, token) in [
        (
            "changed claims",
            format!("{}.{changed}.{}", parts[0], parts[2]),
        ),
        ("signature removed", format!("{}.{}.", parts[0], parts[1])),
        ("algorithm none", format!("{unsigned}.{payload}.")),
        ("another key with our key ID", impostor),
        ("unknown key ID", unknown),
        ("HMAC with the public key", hmac),
        ("algorithm the key is not for", other_alg),
        ("not a JWT", "garbage".to_string()),
    ] {
        idp.publish(json!({}), std::slice::from_ref(&idp.signer.jwk))
            .await;
        idp.issue(&token).await;
        let result = idp.client().finish(&callback(), &pending()).await;
        assert!(
            matches!(result, Err(OidcError::InvalidToken(_))),
            "{name}: {result:?}"
        );
    }
}

#[tokio::test]
async fn encryption_keys_do_not_verify_signatures() {
    let idp = Idp::start().await;
    let mut key = idp.signer.jwk.clone();
    key["use"] = json!("enc");
    idp.publish(json!({}), &[key]).await;
    idp.issue(&idp.signer.sign(&idp.claims())).await;
    let result = idp.client().finish(&callback(), &pending()).await;
    assert!(matches!(result, Err(OidcError::InvalidToken(_))));
}

#[tokio::test]
async fn answers_for_another_sign_in_are_refused_before_the_exchange() {
    let idp = Idp::start().await;
    idp.publish(
        json!({"authorization_response_iss_parameter_supported": true}),
        std::slice::from_ref(&idp.signer.jwk),
    )
    .await;
    idp.issue(&idp.signer.sign(&idp.claims())).await;
    let client = idp.client();

    let mut other_state = callback();
    other_state.state = "another".to_string();
    other_state.iss = Some(idp.issuer());
    let result = client.finish(&other_state, &pending()).await;
    assert!(matches!(result, Err(OidcError::StateMismatch)));

    // RFC 9207: a provider that sends `iss` must always send its own.
    for iss in [None, Some("https://evil.example".to_string())] {
        let answer = OidcCallback { iss, ..callback() };
        let result = client.finish(&answer, &pending()).await;
        assert!(matches!(result, Err(OidcError::ResponseIssuer)));
    }

    let refused = OidcCallback {
        code: None,
        error: Some("access_denied".to_string()),
        iss: Some(idp.issuer()),
        ..callback()
    };
    let result = client.finish(&refused, &pending()).await;
    assert!(matches!(result, Err(OidcError::Refused("access_denied"))));

    assert!(
        idp.requests()
            .await
            .iter()
            .all(|r| r.url.path() != "/token")
    );
}

#[tokio::test]
async fn token_endpoint_failures_are_told_apart() {
    let idp = Idp::start().await;
    let keys = [idp.signer.jwk.clone()];
    let elsewhere = format!("{}/keys", idp.server.uri());
    for (answer, rejected) in [
        (
            ResponseTemplate::new(400).set_body_json(json!({"error": "invalid_grant"})),
            true,
        ),
        (ResponseTemplate::new(503), false),
        (
            ResponseTemplate::new(307).insert_header("Location", elsewhere.as_str()),
            false,
        ),
        (
            ResponseTemplate::new(200).set_body_bytes(vec![b' '; MAX_RESPONSE + 1]),
            false,
        ),
    ] {
        idp.publish(json!({}), &keys).await;
        idp.answer_token_request(answer).await;
        match idp.client().finish(&callback(), &pending()).await {
            Err(OidcError::CodeRejected(_)) => assert!(rejected),
            Err(OidcError::Unavailable(_)) => assert!(!rejected),
            other => panic!("{other:?}"),
        }
    }
}

#[tokio::test]
async fn untrustworthy_discovery_documents_are_refused() {
    let idp = Idp::start().await;
    for changes in [
        json!({"issuer": "https://evil.example"}),
        json!({"token_endpoint": "http://idp.example.mil/token"}),
        json!({"jwks_uri": "http://idp.example.mil/keys"}),
    ] {
        idp.publish(changes, std::slice::from_ref(&idp.signer.jwk))
            .await;
        let result = idp.client().begin().await;
        assert!(matches!(result, Err(OidcError::Unavailable(_))));
    }
}

#[tokio::test]
async fn a_failed_read_is_not_repeated_by_every_sign_in() {
    let idp = Idp::start().await;
    idp.server.reset().await;
    let client = idp.client();
    for _ in 0..5 {
        assert!(client.begin().await.is_err());
    }
    assert_eq!(idp.requests().await.len(), 1);
}

#[tokio::test]
async fn new_signing_keys_are_picked_up() {
    let mut idp = Idp::start().await;
    let client = idp.client();
    client.begin().await.unwrap();

    let old = idp.signer.jwk.clone();
    idp.signer = rsa_signer("key-2");
    idp.publish(json!({}), &[old, idp.signer.jwk.clone()]).await;
    idp.issue(&idp.signer.sign(&idp.claims())).await;

    // Read a moment ago: unknown keys do not cause another read.
    let result = client.finish(&callback(), &pending()).await;
    assert!(matches!(result, Err(OidcError::InvalidToken(_))));

    let mut cached = client.provider.lock().await;
    let Cached::Ready(provider) = std::mem::take(&mut *cached) else {
        panic!("provider was read");
    };
    let mut provider = Arc::into_inner(provider).unwrap();
    provider.fetched_at -= KEY_REFRESH_INTERVAL;
    *cached = Cached::Ready(Arc::new(provider));
    drop(cached);
    assert!(client.finish(&callback(), &pending()).await.is_ok());
}

#[tokio::test]
async fn client_secret_is_sent_the_way_the_provider_wants() {
    let idp = Idp::start().await;
    let config = OidcConfig {
        client_secret: Some("test+secret".into()),
        ..idp.config()
    };
    let token = json!({"id_token": idp.signer.sign(&idp.claims())});
    let ok = || ResponseTemplate::new(200).set_body_json(&token);

    // "printforge-api:test%2Bsecret"
    Mock::given(method("POST"))
        .and(header(
            "Authorization",
            "Basic cHJpbnRmb3JnZS1hcGk6dGVzdCUyQnNlY3JldA==",
        ))
        .respond_with(ok())
        .mount(&idp.server)
        .await;
    let client = OidcClient::new(config.clone()).unwrap();
    assert!(client.finish(&callback(), &pending()).await.is_ok());

    idp.publish(
        json!({"token_endpoint_auth_methods_supported": ["client_secret_post"]}),
        std::slice::from_ref(&idp.signer.jwk),
    )
    .await;
    Mock::given(method("POST"))
        .and(body_string_contains("client_secret=test%2Bsecret"))
        .respond_with(ok())
        .mount(&idp.server)
        .await;
    let client = OidcClient::new(config).unwrap();
    assert!(client.finish(&callback(), &pending()).await.is_ok());
}

#[tokio::test]
async fn nist_sc8_insecure_settings_are_refused() {
    // NIST 800-53 Rev 5: SC-8 — Transmission Confidentiality
    let idp = Idp::start().await;
    for config in [
        OidcConfig {
            issuer: "http://idp.example.mil/realm".to_string(),
            ..idp.config()
        },
        OidcConfig {
            redirect_uri: "http://printforge.example.mil/cb".to_string(),
            ..idp.config()
        },
        OidcConfig {
            redirect_uri: "https://printforge.example.mil/cb#x".to_string(),
            ..idp.config()
        },
        OidcConfig {
            post_logout_redirect_uri: Some("http://printforge.example.mil/login".to_string()),
            ..idp.config()
        },
        OidcConfig {
            post_logout_redirect_uri: Some("https://printforge.example.mil/login#x".to_string()),
            ..idp.config()
        },
        OidcConfig {
            post_logout_redirect_uri: Some("/login".to_string()),
            ..idp.config()
        },
        OidcConfig {
            scopes: vec!["profile".to_string()],
            ..idp.config()
        },
        OidcConfig {
            ca_file: Some("/nonexistent/ca.pem".into()),
            ..idp.config()
        },
    ] {
        assert!(matches!(
            OidcClient::new(config),
            Err(AuthError::Configuration(_))
        ));
    }
}

#[tokio::test]
async fn nist_ac12_sign_out_url_names_the_client_and_nobody_else() {
    // NIST 800-53 Rev 5: AC-12 — Session Termination
    // Evidence: the browser is sent to the provider's sign-out page, and the
    // address holds the client and the configured return address only.
    let idp = Idp::start().await;
    let endpoint = format!("{}/logout", idp.server.uri());
    idp.publish(
        json!({ "end_session_endpoint": endpoint }),
        std::slice::from_ref(&idp.signer.jwk),
    )
    .await;

    let url = idp.client().end_session_url().await.unwrap().unwrap();
    assert_eq!(url.as_str(), format!("{endpoint}?client_id={CLIENT}"));

    let client = OidcClient::new(OidcConfig {
        post_logout_redirect_uri: Some("https://printforge.example.mil/login".to_string()),
        ..idp.config()
    })
    .unwrap();
    let url = client.end_session_url().await.unwrap().unwrap();
    assert_eq!(
        url.as_str(),
        format!(
            "{endpoint}?client_id={CLIENT}\
             &post_logout_redirect_uri=https%3A%2F%2Fprintforge.example.mil%2Flogin"
        )
    );
}

#[tokio::test]
async fn a_sign_out_address_keeps_its_own_query() {
    let idp = Idp::start().await;
    let endpoint = format!("{}/logout?policy=a%26b", idp.server.uri());
    idp.publish(
        json!({ "end_session_endpoint": endpoint }),
        std::slice::from_ref(&idp.signer.jwk),
    )
    .await;
    let url = idp.client().end_session_url().await.unwrap().unwrap();
    assert_eq!(url.as_str(), format!("{endpoint}&client_id={CLIENT}"));
}

#[tokio::test]
async fn providers_need_not_offer_a_sign_out() {
    let idp = Idp::start().await;
    assert!(idp.client().end_session_url().await.unwrap().is_none());
    idp.publish(
        json!({ "end_session_endpoint": null }),
        std::slice::from_ref(&idp.signer.jwk),
    )
    .await;
    assert!(idp.client().end_session_url().await.unwrap().is_none());
}

#[tokio::test]
async fn nist_sc8_insecure_sign_out_addresses_are_refused() {
    // NIST 800-53 Rev 5: SC-8 — Transmission Confidentiality
    // Evidence: the browser is not sent to such an address, and the sign-in
    // does not depend on it.
    let idp = Idp::start().await;
    for endpoint in [
        json!("http://idp.example.mil/logout"),
        json!("javascript:alert(1)"),
        json!("/logout"),
        json!(""),
        json!(5),
    ] {
        idp.publish(
            json!({ "end_session_endpoint": endpoint }),
            std::slice::from_ref(&idp.signer.jwk),
        )
        .await;
        let client = idp.client();
        let result = client.end_session_url().await;
        assert!(
            matches!(result, Err(OidcError::Unavailable(_))),
            "{endpoint}: {result:?}"
        );
        assert!(client.begin().await.is_ok(), "{endpoint}");
    }
}

/// A provider that answers over TLS with a certificate for `name`. Returns its
/// issuer and the file with its certificate.
async fn tls_idp(
    name: &str,
    version: &'static rustls::SupportedProtocolVersion,
    suite: rustls::SupportedCipherSuite,
) -> (String, std::path::PathBuf) {
    use rustls::pki_types::PrivateKeyDer;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let cert = rcgen::generate_simple_self_signed(vec![name.to_string()]).unwrap();
    let ca = std::env::temp_dir().join(format!("pf-oidc-ca-{}.pem", uuid::Uuid::new_v4()));
    std::fs::write(&ca, cert.cert.pem()).unwrap();

    let provider = CryptoProvider {
        cipher_suites: vec![suite],
        ..aws_lc_rs::default_provider()
    };
    let tls = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[version])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap(),
        )
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!(
        "https://localhost:{}",
        listener.local_addr().unwrap().port()
    );
    // Discovery document and key set in one.
    let body = json!({
        "issuer": issuer, "authorization_endpoint": format!("{issuer}/a"),
        "token_endpoint": format!("{issuer}/t"), "jwks_uri": format!("{issuer}/k"), "keys": [],
        "end_session_endpoint": "http://localhost:1/logout",
    })
    .to_string();
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            if let Ok(mut stream) = acceptor.accept(socket).await {
                let _ = stream.read(&mut [0; 4096]).await;
                let answer = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(answer.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        }
    });
    (issuer, ca)
}

#[tokio::test]
async fn nist_sc8_the_provider_is_authenticated_with_tls_1_3() {
    // NIST 800-53 Rev 5: SC-8, SC-8(1), SC-13
    // Evidence: a provider with another CA, another name, an older protocol or
    // a weaker cipher is not used.
    use super::aws_lc_rs::cipher_suite::{
        TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, TLS13_AES_128_GCM_SHA256, TLS13_AES_256_GCM_SHA384,
    };
    use rustls::version::{TLS12, TLS13};

    let config = Idp::start().await.config();
    let begin = |issuer: String, ca_file| {
        let client = OidcClient::new(OidcConfig {
            issuer,
            ca_file,
            ..config.clone()
        })
        .unwrap();
        async move { client.begin().await.map(|_| ()) }
    };

    let (issuer, ca) = tls_idp("localhost", &TLS13, TLS13_AES_256_GCM_SHA384).await;
    begin(issuer.clone(), Some(ca)).await.unwrap();
    // Public web CAs do not know it.
    assert!(begin(issuer.clone(), None).await.is_err());

    let (other_name, other_ca) = tls_idp("idp.example.mil", &TLS13, TLS13_AES_256_GCM_SHA384).await;
    assert!(begin(issuer, Some(other_ca.clone())).await.is_err());
    assert!(begin(other_name, Some(other_ca)).await.is_err());

    for (version, suite) in [
        (&TLS12, TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384),
        (&TLS13, TLS13_AES_128_GCM_SHA256),
    ] {
        let (issuer, ca) = tls_idp("localhost", version, suite).await;
        assert!(begin(issuer, Some(ca)).await.is_err(), "{suite:?}");
    }
}

#[tokio::test]
async fn nist_sc8_a_provider_with_https_cannot_sign_out_over_http() {
    // NIST 800-53 Rev 5: SC-8 — Transmission Confidentiality
    // Evidence: plain HTTP on this host is only for a provider on this host. The
    // other tests use such a provider and cannot show that.
    use super::aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384;

    let (issuer, ca) = tls_idp(
        "localhost",
        &rustls::version::TLS13,
        TLS13_AES_256_GCM_SHA384,
    )
    .await;
    let client = OidcClient::new(OidcConfig {
        issuer,
        ca_file: Some(ca),
        ..Idp::start().await.config()
    })
    .unwrap();
    client.begin().await.unwrap();
    let result = client.end_session_url().await;
    assert!(
        matches!(&result, Err(OidcError::Unavailable(why)) if why.contains("without https")),
        "{result:?}"
    );
}
