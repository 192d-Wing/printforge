// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 PrintForge Contributors

//! Integration tests for JWT authentication and RBAC.
//!
//! **NIST 800-53 Rev 5:** AC-3 — Access Enforcement, IA-2 — Identification and Authentication

mod keys;

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, encode};
use serde::{Deserialize, Serialize};
use tower::ServiceExt;

use pf_api_gateway::config::{GatewayConfig, JwtValidationConfig};
use pf_api_gateway::router::build_router;
use pf_api_gateway::server::AppState;
use pf_common::identity::{Edipi, Role};
use pf_user_provisioning::user::{ProvisioningSource, UserPreferences};
use pf_user_provisioning::{
    DefaultUserService, InMemoryUserRepository, ProvisionedUser, UserRepository, UserService,
    UserStatus,
};

/// JWT claims matching the `PrintForgeClaims` structure from pf-auth.
#[derive(Debug, Serialize, Deserialize)]
struct TestClaims {
    sub: String,
    iss: String,
    aud: String,
    exp: i64,
    iat: i64,
    nbf: i64,
    jti: String,
    scope: String,
    roles: Vec<String>,
}

/// Build a test `AppState` with a valid JWT decoding key.
fn test_state_with_key(dec: DecodingKey) -> AppState {
    let config = GatewayConfig {
        jwt: JwtValidationConfig {
            issuer: "printforge".to_string(),
            audience: "printforge-api".to_string(),
            public_key_pem: String::new(), // Key is loaded directly
        },
        ..GatewayConfig::default()
    };

    AppState {
        config: Arc::new(config),
        jwt_decoding_key: Some(Arc::new(dec)),
        user_service: Some(user_service()),
        job_service: None,
        fleet_service: None,
        accounting_service: None,
        audit_service: None,
        alert_service: None,
        report_service: None,
        enroll: None,
        login: None,
        web: None,
        db: None,
        audit_sink: None,
    }
}

/// The account every token in this file is issued for.
fn user_service() -> Arc<dyn UserService> {
    let now = chrono::Utc::now();
    let repo = InMemoryUserRepository::new();
    repo.create(&ProvisionedUser {
        id: uuid::Uuid::new_v4(),
        edipi: Edipi::new("1234567890").unwrap(),
        display_name: "DOE, TEST T.".to_string(),
        organization: "Test Unit".to_string(),
        site_id: String::new(),
        roles: vec![Role::User, Role::FleetAdmin],
        cost_centers: vec![],
        preferences: UserPreferences::default(),
        status: UserStatus::Active,
        provisioning_source: ProvisioningSource::Jit,
        created_at: now,
        updated_at: now,
        last_login_at: None,
    })
    .unwrap();
    Arc::new(DefaultUserService::new(Box::new(repo)))
}

/// Issue a test JWT with the given roles and expiry.
fn issue_test_token(enc: &EncodingKey, roles: &[&str], exp_offset_secs: i64) -> String {
    let now = chrono::Utc::now().timestamp();
    let claims = TestClaims {
        sub: "1234567890".to_string(),
        iss: "printforge".to_string(),
        aud: "printforge-api".to_string(),
        exp: now + exp_offset_secs,
        iat: now,
        nbf: now,
        jti: uuid::Uuid::new_v4().to_string(),
        scope: "session".to_string(),
        roles: roles.iter().copied().map(ToString::to_string).collect(),
    };

    let header = Header::new(Algorithm::ES384);
    encode(&header, &claims, enc).expect("sign token")
}

#[tokio::test]
async fn nist_ac3_valid_jwt_extracts_identity() {
    // NIST 800-53 Rev 5: AC-3, IA-2 — Valid JWT with correct signature
    // is accepted and the request reaches the route handler.
    let (enc, dec) = keys::generate_test_keys();
    let state = test_state_with_key(dec);
    let app = build_router(state);

    let token = issue_test_token(&enc, &["User"], 3600);
    let req = Request::builder()
        .uri("/api/v1/jobs")
        .header("Authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    // The route handler returns 200 (or whatever the stub returns).
    // The important thing is that it's NOT 401.
    assert_ne!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn nist_ac3_expired_jwt_returns_401() {
    // NIST 800-53 Rev 5: IA-5 — Expired tokens MUST be rejected.
    let (enc, dec) = keys::generate_test_keys();
    let state = test_state_with_key(dec);
    let app = build_router(state);

    // Token expired 1 hour ago.
    let token = issue_test_token(&enc, &["User"], -3600);
    let req = Request::builder()
        .uri("/api/v1/jobs")
        .header("Authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn nist_ac3_missing_token_returns_401() {
    // NIST 800-53 Rev 5: AC-3 — Requests without authentication are rejected.
    let (_, dec) = keys::generate_test_keys();
    let state = test_state_with_key(dec);
    let app = build_router(state);

    let req = Request::builder()
        .uri("/api/v1/jobs")
        .body(Body::empty())
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn nist_ac3_invalid_signature_returns_401() {
    // NIST 800-53 Rev 5: IA-5 — Tokens signed with a different key are rejected.
    let (enc, _) = keys::generate_test_keys();
    let (_, dec2) = keys::generate_test_keys(); // Different key pair
    let state = test_state_with_key(dec2);
    let app = build_router(state);

    let token = issue_test_token(&enc, &["User"], 3600);
    let req = Request::builder()
        .uri("/api/v1/jobs")
        .header("Authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn nist_ac3_insufficient_role_returns_403() {
    // NIST 800-53 Rev 5: AC-3 — User role cannot access FleetAdmin routes.
    let (enc, dec) = keys::generate_test_keys();
    let state = test_state_with_key(dec);
    let app = build_router(state);

    // User-only token trying to access /audit/events (requires Auditor)
    let token = issue_test_token(&enc, &["User"], 3600);
    let req = Request::builder()
        .uri("/api/v1/audit/events")
        .header("Authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn nist_ac3_higher_role_grants_lower_access() {
    // NIST 800-53 Rev 5: AC-3 — FleetAdmin can access User-level routes.
    let (enc, dec) = keys::generate_test_keys();
    let state = test_state_with_key(dec);
    let app = build_router(state);

    let token = issue_test_token(&enc, &["FleetAdmin"], 3600);
    let req = Request::builder()
        .uri("/api/v1/jobs")
        .header("Authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    assert_ne!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_ne!(resp.status(), StatusCode::FORBIDDEN);
}
