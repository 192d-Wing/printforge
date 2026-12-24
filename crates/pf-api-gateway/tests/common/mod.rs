// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 PrintForge Contributors

//! A mock identity provider and a browser stand-in for sign-in tests.

use std::path::PathBuf;

use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::signature::{ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use pf_api_gateway::config::{GatewayConfig, JwtValidationConfig, LoginConfig};
use pf_auth::config::OidcConfig;
use pf_user_provisioning::role_mapping::RoleMappingRule;
use serde_json::{Value, json};
use tower::ServiceExt;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// An identity provider that signs with a real P-384 key.
pub struct Idp {
    server: MockServer,
    key: EncodingKey,
}

impl Idp {
    pub async fn start() -> Self {
        Self::start_with(json!({})).await
    }

    /// A provider whose discovery document has these entries too.
    pub async fn start_with(more: Value) -> Self {
        let pair = EcdsaKeyPair::generate(&ECDSA_P384_SHA384_FIXED_SIGNING).unwrap();
        let point = pair.public_key().as_ref();
        let der = pair.to_pkcs8v1().unwrap();
        let idp = Self {
            server: MockServer::start().await,
            key: EncodingKey::from_ec_pem(pem("PRIVATE KEY", der.as_ref()).as_bytes()).unwrap(),
        };
        let uri = idp.server.uri();
        let mut metadata = json!({
            "issuer": uri,
            "authorization_endpoint": format!("{uri}/authorize"),
            "token_endpoint": format!("{uri}/token"),
            "jwks_uri": format!("{uri}/keys"),
        });
        metadata
            .as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        idp.get("/.well-known/openid-configuration", metadata).await;
        idp.get(
            "/keys",
            json!({"keys": [{
                "kty": "EC", "crv": "P-384", "kid": "k", "use": "sig",
                "x": URL_SAFE_NO_PAD.encode(&point[1..49]),
                "y": URL_SAFE_NO_PAD.encode(&point[49..97]),
            }]}),
        )
        .await;
        idp
    }

    async fn get(&self, at: &str, body: Value) {
        Mock::given(method("GET"))
            .and(path(at))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(&self.server)
            .await;
    }

    /// Answer the next token request with a token for `flow` that carries
    /// `claims`.
    pub async fn vouch(&self, flow: &Flow, claims: Value) {
        let now = chrono::Utc::now().timestamp();
        let mut all = json!({
            "iss": self.server.uri(), "sub": "opaque", "aud": "printforge-api",
            "exp": now + 300, "iat": now, "nonce": flow.nonce,
        });
        all.as_object_mut()
            .unwrap()
            .extend(claims.as_object().unwrap().clone());
        let header = Header {
            kid: Some("k".to_string()),
            ..Header::new(Algorithm::ES384)
        };
        let token = encode(&header, &all, &self.key).unwrap();
        Mock::given(method("POST"))
            .and(path("/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "id_token": token })))
            .up_to_n_times(1)
            .mount(&self.server)
            .await;
    }

    /// Gateway settings that use this provider and a fresh signing key.
    pub fn gateway_config(&self) -> GatewayConfig {
        let pair = EcdsaKeyPair::generate(&ECDSA_P384_SHA384_FIXED_SIGNING).unwrap();
        let private: PathBuf =
            std::env::temp_dir().join(format!("pf-login-test-{}.pem", uuid::Uuid::new_v4()));
        let der = pair.to_pkcs8v1().unwrap();
        std::fs::write(&private, pem("PRIVATE KEY", der.as_ref())).unwrap();
        let public: aws_lc_rs::encoding::PublicKeyX509Der<'_> = pair.public_key().as_der().unwrap();
        GatewayConfig {
            jwt: JwtValidationConfig {
                public_key_pem: pem("PUBLIC KEY", public.as_ref()),
                ..JwtValidationConfig::default()
            },
            login: Some(LoginConfig {
                oidc: OidcConfig {
                    issuer: self.server.uri(),
                    client_id: "printforge-api".to_string(),
                    client_secret: None,
                    redirect_uri: "https://pf.example.mil/login/callback".to_string(),
                    post_logout_redirect_uri: Some("https://pf.example.mil/login".to_string()),
                    scopes: vec!["openid".to_string()],
                    edipi_claim: "edipi".to_string(),
                    ca_file: None,
                },
                signing_key_path: private,
                session_ttl: std::time::Duration::from_hours(1),
                role_mappings: vec![RoleMappingRule {
                    group_pattern: "Admins".to_string(),
                    target_role: "FleetAdmin".to_string(),
                }],
            }),
            ..GatewayConfig::default()
        }
    }
}

fn pem(label: &str, der: &[u8]) -> String {
    format!(
        "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
        STANDARD.encode(der)
    )
}

/// What a browser knows after a sign-in was started.
#[derive(Clone)]
pub struct Flow {
    pub cookie: String,
    pub state: String,
    pub nonce: String,
}

/// Start a sign-in.
pub async fn start(app: &Router) -> Flow {
    let request = Request::post("/enroll/login")
        .header("Content-Type", "application/json")
        .body(Body::from(r#"{"banner_accepted":true}"#))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let set_cookie = response.headers()["set-cookie"].to_str().unwrap();
    for attribute in ["Path=/", "Secure", "HttpOnly", "SameSite=Strict"] {
        assert!(set_cookie.contains(attribute), "{attribute}");
    }
    assert_eq!(response.headers()["cache-control"], "no-store");
    let cookie = set_cookie.split(';').next().unwrap().to_string();
    let url: url::Url = body(response).await["redirect_url"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let param = |name: &str| {
        url.query_pairs()
            .find(|(n, _)| n == name)
            .unwrap()
            .1
            .into_owned()
    };
    Flow {
        cookie,
        state: param("state"),
        nonce: param("nonce"),
    }
}

/// Post the provider's answer.
pub async fn finish(app: &Router, cookie: &str, state: &str) -> (StatusCode, Value) {
    let request = Request::post("/enroll/callback/oidc")
        .header("Content-Type", "application/json")
        .header("Cookie", format!("other=1; {cookie}"))
        .body(Body::from(
            json!({ "state": state, "code": "the-code" }).to_string(),
        ))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.headers()["cache-control"], "no-store");
    (response.status(), body(response).await)
}

pub async fn body(response: axum::response::Response) -> Value {
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap_or(Value::Null)
}
