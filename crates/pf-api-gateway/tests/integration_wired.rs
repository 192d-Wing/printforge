// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 PrintForge Contributors

//! Integration tests with a mock `UserService` wired into the gateway.
//!
//! **NIST 800-53 Rev 5:** AC-2 — Account Management, AC-3 — Access Enforcement
//!
//! These tests exercise the full Axum router with a real JWT authentication
//! flow and a mock in-memory `UserService`, verifying end-to-end behavior
//! of the `/api/v1/users` routes.

mod keys;

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use chrono::Utc;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, encode};
use serde::{Deserialize, Serialize};
use tower::ServiceExt;
use uuid::Uuid;

use pf_api_gateway::config::{GatewayConfig, JwtValidationConfig};
use pf_api_gateway::middleware::audit::AuditSink;
use pf_api_gateway::router::build_router;
use pf_api_gateway::server::AppState;
use pf_audit::AuditError;
use pf_common::audit::{AuditEvent, EventKind, Outcome};
use pf_common::identity::{Edipi, Role};
use pf_common::job::CostCenter;
use pf_user_provisioning::user::{ProvisioningSource, UserPreferences};
use pf_user_provisioning::{
    DefaultUserService, InMemoryUserRepository, ProvisionedUser, UserRepository, UserService,
    UserStatus,
};

// ---------------------------------------------------------------------------
// JWT helpers (same pattern as integration_auth.rs)
// ---------------------------------------------------------------------------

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

/// Issue a test JWT with the given subject EDIPI, roles, and expiry offset.
fn issue_test_token(enc: &EncodingKey, sub: &str, roles: &[&str], exp_offset_secs: i64) -> String {
    let now = chrono::Utc::now().timestamp();
    let claims = TestClaims {
        sub: sub.to_string(),
        iss: "printforge".to_string(),
        aud: "printforge-api".to_string(),
        exp: now + exp_offset_secs,
        iat: now,
        nbf: now,
        jti: Uuid::new_v4().to_string(),
        scope: "session".to_string(),
        roles: roles.iter().copied().map(ToString::to_string).collect(),
    };

    let header = Header::new(Algorithm::ES384);
    encode(&header, &claims, enc).expect("sign token")
}

// ---------------------------------------------------------------------------
// Test user factory
// ---------------------------------------------------------------------------

fn make_test_user(edipi_str: &str, name: &str, org: &str) -> ProvisionedUser {
    let now = Utc::now();
    ProvisionedUser {
        id: Uuid::new_v4(),
        edipi: Edipi::new(edipi_str).unwrap(),
        display_name: name.to_string(),
        organization: org.to_string(),
        site_id: String::new(),
        roles: vec![Role::User],
        cost_centers: vec![CostCenter::new("CC001", "Test Center").unwrap()],
        preferences: UserPreferences::default(),
        status: UserStatus::Active,
        provisioning_source: ProvisioningSource::Jit,
        created_at: now,
        updated_at: now,
        last_login_at: None,
    }
}

// ---------------------------------------------------------------------------
// State builders
// ---------------------------------------------------------------------------

/// Build a test `AppState` with a wired `UserService` and the given decoding key.
fn wired_test_state_with_key(user_svc: Option<Arc<dyn UserService>>, dec: DecodingKey) -> AppState {
    let config = GatewayConfig {
        jwt: JwtValidationConfig {
            issuer: "printforge".to_string(),
            audience: "printforge-api".to_string(),
            public_key_pem: String::new(),
        },
        ..GatewayConfig::default()
    };

    AppState {
        config: Arc::new(config),
        jwt_decoding_key: Some(Arc::new(dec)),
        user_service: user_svc,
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

/// Create a `DefaultUserService` pre-populated with test users.
fn mock_user_service() -> Arc<dyn UserService> {
    let repo = InMemoryUserRepository::new();

    let mut alice = make_test_user(
        "1234567890",
        "DOE.ALICE.A.1234567890",
        "Test Unit, Test Base AFB",
    );
    let bob = make_test_user(
        "0987654321",
        "DOE.BOB.B.0987654321",
        "Test Unit, Test Base AFB",
    );
    let carol = make_test_user(
        "1111111111",
        "DOE.CAROL.C.1111111111",
        "Test Unit 2, Test Base AFB",
    );

    // Tokens in these tests carry User or FleetAdmin.
    alice.roles = vec![Role::User, Role::FleetAdmin];
    repo.create(&alice).unwrap();
    repo.create(&bob).unwrap();
    repo.create(&carol).unwrap();

    Arc::new(DefaultUserService::new(Box::new(repo)))
}

// ---------------------------------------------------------------------------
// Response deserialization types
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct ListUsersResp {
    users: Vec<UserSummaryResp>,
    total: u64,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct UserSummaryResp {
    edipi: String,
    name: String,
    org: String,
    roles: Vec<String>,
    suspended: bool,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct UserDetailResp {
    edipi: String,
    name: String,
    org: String,
    roles: Vec<String>,
    suspended: bool,
    total_pages: u64,
    total_jobs: u64,
}

#[derive(Debug, Deserialize)]
struct UpdateRolesResp {
    edipi: String,
    roles: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct SuspendResp {
    edipi: String,
    suspended: bool,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct ErrorResp {
    request_id: String,
    status: u16,
    message: String,
}

// ---------------------------------------------------------------------------
// Helper: read response body as bytes
// ---------------------------------------------------------------------------

async fn body_bytes(resp: axum::http::Response<Body>) -> Vec<u8> {
    axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap()
        .to_vec()
}

// ---------------------------------------------------------------------------
// Phase 7 — Integration tests with mock UserService
// ---------------------------------------------------------------------------

#[tokio::test]
async fn wired_list_users_returns_preloaded_users() {
    let svc = mock_user_service();
    let (enc, dec) = keys::generate_test_keys();
    let state = wired_test_state_with_key(Some(svc), dec);
    let app = build_router(state);

    let token = issue_test_token(&enc, "1234567890", &["FleetAdmin"], 3600);
    let req = Request::builder()
        .uri("/api/v1/users")
        .header("Authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let bytes = body_bytes(resp).await;
    let list: ListUsersResp = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(list.total, 3);
    assert_eq!(list.users.len(), 3);

    let edipis: Vec<&str> = list.users.iter().map(|u| u.edipi.as_str()).collect();
    assert!(edipis.contains(&"1234567890"));
    assert!(edipis.contains(&"0987654321"));
    assert!(edipis.contains(&"1111111111"));
}

#[tokio::test]
async fn wired_get_user_returns_specific_user() {
    let svc = mock_user_service();
    let (enc, dec) = keys::generate_test_keys();
    let state = wired_test_state_with_key(Some(svc), dec);
    let app = build_router(state);

    // FleetAdmin viewing another user's profile.
    let token = issue_test_token(&enc, "1234567890", &["FleetAdmin"], 3600);
    let req = Request::builder()
        .uri("/api/v1/users/0987654321")
        .header("Authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let bytes = body_bytes(resp).await;
    let detail: UserDetailResp = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(detail.edipi, "0987654321");
    assert_eq!(detail.name, "DOE.BOB.B.0987654321");
}

#[tokio::test]
async fn wired_get_nonexistent_user_returns_404() {
    let svc = mock_user_service();
    let (enc, dec) = keys::generate_test_keys();
    let state = wired_test_state_with_key(Some(svc), dec);
    let app = build_router(state);

    let token = issue_test_token(&enc, "1234567890", &["FleetAdmin"], 3600);
    let req = Request::builder()
        .uri("/api/v1/users/0000000000")
        .header("Authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn wired_update_roles_persists() {
    let svc = mock_user_service();
    let (enc, dec) = keys::generate_test_keys();
    let state = wired_test_state_with_key(Some(svc), dec);
    let app = build_router(state.clone());

    let token = issue_test_token(&enc, "1234567890", &["FleetAdmin"], 3600);
    let req = Request::builder()
        .method("PATCH")
        .uri("/api/v1/users/0987654321/roles")
        .header("Authorization", format!("Bearer {token}"))
        .header("Content-Type", "application/json")
        .body(Body::from(r#"{"roles": ["FleetAdmin", "User"]}"#))
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let bytes = body_bytes(resp).await;
    let updated: UpdateRolesResp = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(updated.edipi, "0987654321");
    assert!(updated.roles.contains(&"FleetAdmin".to_string()));
    assert!(updated.roles.contains(&"User".to_string()));
}

#[tokio::test]
async fn wired_suspend_user_succeeds() {
    let svc = mock_user_service();
    let (enc, dec) = keys::generate_test_keys();
    let state = wired_test_state_with_key(Some(svc), dec);
    let app = build_router(state);

    let token = issue_test_token(&enc, "1234567890", &["FleetAdmin"], 3600);
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/users/0987654321/suspend")
        .header("Authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let bytes = body_bytes(resp).await;
    let suspended: SuspendResp = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(suspended.edipi, "0987654321");
    assert!(suspended.suspended);
}

#[tokio::test]
async fn wired_user_route_returns_503_without_service() {
    let (enc, dec) = keys::generate_test_keys();
    let state = wired_test_state_with_key(None, dec);
    let app = build_router(state);

    let token = issue_test_token(&enc, "1234567890", &["FleetAdmin"], 3600);
    let req = Request::builder()
        .uri("/api/v1/users")
        .header("Authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn nist_ac2_list_users_requires_admin() {
    // NIST 800-53 Rev 5: AC-2 — Account Management
    // Evidence: A user with only the User role cannot list all users.
    let svc = mock_user_service();
    let (enc, dec) = keys::generate_test_keys();
    let state = wired_test_state_with_key(Some(svc), dec);
    let app = build_router(state);

    let token = issue_test_token(&enc, "1234567890", &["User"], 3600);
    let req = Request::builder()
        .uri("/api/v1/users")
        .header("Authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn nist_ac3_user_cannot_suspend_others() {
    // NIST 800-53 Rev 5: AC-3 — Access Enforcement
    // Evidence: A user with only the User role cannot suspend another user.
    let svc = mock_user_service();
    let (enc, dec) = keys::generate_test_keys();
    let state = wired_test_state_with_key(Some(svc), dec);
    let app = build_router(state);

    let token = issue_test_token(&enc, "1234567890", &["User"], 3600);
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/users/0987654321/suspend")
        .header("Authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

/// Send a request with `token` and return the status.
async fn status_of(
    state: &AppState,
    token: &str,
    method: &str,
    uri: &str,
    body: &str,
) -> StatusCode {
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header("Authorization", format!("Bearer {token}"))
        .header("Content-Type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    build_router(state.clone())
        .oneshot(req)
        .await
        .unwrap()
        .status()
}

#[tokio::test]
async fn nist_ac2_suspension_applies_to_tokens_already_issued() {
    // NIST 800-53 Rev 5: AC-2(3) — Disable Accounts
    // Evidence: a valid token stops working once its account is suspended.
    let (enc, dec) = keys::generate_test_keys();
    let state = wired_test_state_with_key(Some(mock_user_service()), dec);
    let admin = issue_test_token(&enc, "1234567890", &["FleetAdmin"], 3600);
    let target = issue_test_token(&enc, "0987654321", &["User"], 3600);
    let own_profile = "/api/v1/users/0987654321";

    let before = status_of(&state, &target, "GET", own_profile, "").await;
    assert_eq!(before, StatusCode::OK);
    let suspend = "/api/v1/users/0987654321/suspend";
    let suspended = status_of(&state, &admin, "POST", suspend, "").await;
    assert_eq!(suspended, StatusCode::OK);
    let after = status_of(&state, &target, "GET", own_profile, "").await;
    assert_eq!(after, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn nist_ac6_token_roles_the_account_lost_are_ignored() {
    // NIST 800-53 Rev 5: AC-6 — Least Privilege
    // Evidence: a FleetAdmin token for an account that holds only User gives
    // no admin access, on either set of routes.
    let (enc, dec) = keys::generate_test_keys();
    let state = wired_test_state_with_key(Some(mock_user_service()), dec);
    let token = issue_test_token(&enc, "0987654321", &["User", "FleetAdmin"], 3600);
    for uri in ["/api/v1/users", "/api/v1/admin/users"] {
        let status = status_of(&state, &token, "GET", uri, "").await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{uri}");
    }
}

#[tokio::test]
async fn nist_ac5_admin_cannot_change_own_roles() {
    // NIST 800-53 Rev 5: AC-5 — Separation of Duties
    let (enc, dec) = keys::generate_test_keys();
    let state = wired_test_state_with_key(Some(mock_user_service()), dec);
    let token = issue_test_token(&enc, "1234567890", &["FleetAdmin"], 3600);
    let body = r#"{"user_id": "1234567890", "roles": ["Auditor"], "reason": "test"}"#;
    for uri in [
        "/api/v1/users/1234567890/roles",
        "/api/v1/admin/users/1234567890/roles",
    ] {
        let status = status_of(&state, &token, "PATCH", uri, body).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{uri}");
    }
}

#[tokio::test]
async fn nist_ac3_printer_token_is_not_an_api_token() {
    // NIST 800-53 Rev 5: AC-3 — Access Enforcement
    // Evidence: a token issued to release jobs at one printer opens no route.
    let (enc, dec) = keys::generate_test_keys();
    let state = wired_test_state_with_key(Some(mock_user_service()), dec);
    let now = Utc::now().timestamp();
    let claims = TestClaims {
        sub: "1234567890".to_string(),
        iss: "printforge".to_string(),
        aud: "printforge-api".to_string(),
        exp: now + 900,
        iat: now,
        nbf: now,
        jti: Uuid::new_v4().to_string(),
        scope: "printer_release".to_string(),
        roles: vec!["FleetAdmin".to_string()],
    };
    let token = encode(&Header::new(Algorithm::ES384), &claims, &enc).unwrap();
    let status = status_of(&state, &token, "GET", "/api/v1/users", "").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn nist_sc5_oversized_body_is_refused() {
    // NIST 800-53 Rev 5: SC-5 — Denial-of-Service Protection
    let (enc, dec) = keys::generate_test_keys();
    let state = wired_test_state_with_key(Some(mock_user_service()), dec);
    let token = issue_test_token(&enc, "1234567890", &["User"], 3600);
    let body = format!(r#"{{"document_name": "{}"}}"#, "a".repeat(1_100_000));
    let status = status_of(&state, &token, "POST", "/api/v1/jobs", &body).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
}

/// Audit store that is down.
struct FailingSink;

impl AuditSink for FailingSink {
    fn record(&self, _: AuditEvent) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async {})
    }

    fn record_required(
        &self,
        _: AuditEvent,
    ) -> Pin<Box<dyn Future<Output = Result<(), AuditError>> + Send + '_>> {
        Box::pin(async {
            Err(AuditError::Validation {
                message: "store is down".to_string(),
            })
        })
    }
}

#[tokio::test]
async fn nist_au5_change_is_refused_when_it_cannot_be_audited() {
    // NIST 800-53 Rev 5: AU-5 — Response to Audit Logging Process Failures
    // Evidence: with the audit store down, a suspension does not happen.
    let users = mock_user_service();
    let (enc, dec) = keys::generate_test_keys();
    let mut state = wired_test_state_with_key(Some(users.clone()), dec);
    state.audit_sink = Some(Arc::new(FailingSink));
    let token = issue_test_token(&enc, "1234567890", &["FleetAdmin"], 3600);

    let uri = "/api/v1/users/0987654321/suspend";
    let status = status_of(&state, &token, "POST", uri, "").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    let user = users.get_user(&Edipi::new("0987654321").unwrap()).unwrap();
    assert_eq!(user.status, UserStatus::Active);

    // Reading is still possible.
    let status = status_of(&state, &token, "GET", "/api/v1/users", "").await;
    assert_eq!(status, StatusCode::OK);
}

/// Audit store that keeps events in memory.
#[derive(Default)]
struct RecordingSink(Mutex<Vec<AuditEvent>>);

impl AuditSink for RecordingSink {
    fn record(&self, event: AuditEvent) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        self.0.lock().unwrap().push(event);
        Box::pin(async {})
    }

    fn record_required(
        &self,
        event: AuditEvent,
    ) -> Pin<Box<dyn Future<Output = Result<(), AuditError>> + Send + '_>> {
        self.0.lock().unwrap().push(event);
        Box::pin(async { Ok(()) })
    }
}

const SIGN_OUT: &str = "/api/v1/session/sign-out";

/// A service that knows only 1234567890, with this status.
fn one_user(status: UserStatus) -> Arc<dyn UserService> {
    let repo = InMemoryUserRepository::new();
    let mut user = make_test_user("1234567890", "Test Person", "Test Unit");
    user.status = status;
    repo.create(&user).unwrap();
    Arc::new(DefaultUserService::new(Box::new(repo)))
}

#[tokio::test]
async fn nist_au2_a_sign_out_leaves_one_event_that_names_the_user() {
    // NIST 800-53 Rev 5: AU-2, AU-3, AC-12
    // Evidence: one successful event with the user, also when the account was
    // suspended meanwhile, does not exist or cannot be checked.
    let cases = [
        (Some(one_user(UserStatus::Active)), "1234567890"),
        (Some(one_user(UserStatus::Suspended)), "1234567890"),
        (Some(one_user(UserStatus::Active)), "0000000000"),
        (None, "1234567890"),
    ];
    for (i, (users, edipi)) in cases.into_iter().enumerate() {
        let (enc, dec) = keys::generate_test_keys();
        let sink = Arc::new(RecordingSink::default());
        let mut state = wired_test_state_with_key(users, dec);
        state.audit_sink = Some(sink.clone());
        let token = issue_test_token(&enc, edipi, &["User"], 3600);

        let status = status_of(&state, &token, "POST", SIGN_OUT, "").await;
        assert_eq!(status, StatusCode::NO_CONTENT, "case {i}");
        let events = sink.0.lock().unwrap();
        assert_eq!(events.len(), 1, "case {i}");
        assert_eq!(events[0].action, EventKind::SignedOut);
        assert_eq!(events[0].actor.as_ref().map(Edipi::as_str), Some(edipi));
        assert_eq!(events[0].outcome, Outcome::Success);
        assert_eq!(events[0].target, format!("POST {SIGN_OUT}"));
    }
}

#[tokio::test]
async fn nist_au2_nobody_can_record_a_sign_out_for_somebody_else() {
    // NIST 800-53 Rev 5: AU-2, IA-2
    // Evidence: without a valid token there is no event, and reading the
    // address is not a sign-out.
    let (enc, dec) = keys::generate_test_keys();
    let (other_key, _) = keys::generate_test_keys();
    let sink = Arc::new(RecordingSink::default());
    let mut state = wired_test_state_with_key(Some(one_user(UserStatus::Active)), dec);
    state.audit_sink = Some(sink.clone());

    let forged = issue_test_token(&other_key, "1234567890", &["User"], 3600);
    let expired = issue_test_token(&enc, "1234567890", &["User"], -3600);
    for token in [forged.as_str(), expired.as_str(), "", "not.a.token"] {
        let status = status_of(&state, token, "POST", SIGN_OUT, "").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let valid = issue_test_token(&enc, "1234567890", &["User"], 3600);
    let status = status_of(&state, &valid, "GET", SIGN_OUT, "").await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
    assert!(sink.0.lock().unwrap().is_empty());
}

#[tokio::test]
async fn nist_ac12_a_sign_out_is_not_refused_when_the_audit_store_is_down() {
    // NIST 800-53 Rev 5: AC-12 — Session Termination
    // Evidence: unlike a change, a sign-out does not depend on its record.
    let (enc, dec) = keys::generate_test_keys();
    let mut state = wired_test_state_with_key(Some(one_user(UserStatus::Active)), dec);
    state.audit_sink = Some(Arc::new(FailingSink));
    let token = issue_test_token(&enc, "1234567890", &["User"], 3600);
    let status = status_of(&state, &token, "POST", SIGN_OUT, "").await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}
