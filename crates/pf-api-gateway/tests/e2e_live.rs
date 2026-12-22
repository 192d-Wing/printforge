// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 PrintForge Contributors

//! End-to-end integration tests against real `PostgreSQL` and wired services.
//!
//! **NIST 800-53 Rev 5:** AC-2 — Account Management, AC-3 — Access Enforcement
//!
//! These tests drive the full Axum router with every service connected to a
//! live database. They are ignored by default and only run when
//! `PF_E2E_ENABLED=1` is set:
//!
//! ```bash
//! PF_E2E_ENABLED=1 cargo test -p pf-api-gateway --test e2e_live -- --ignored
//! ```
//!
//! **Prerequisites:**
//! - `scripts/dev-roles.sql`, `migrations/*.sql` and `scripts/seed-dev.sql`
//!   applied, in that order, by the database owner
//! - `PF_DB_*` pointing at that database, with `PF_DB_USER=printforge_gateway`

mod common;

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, encode};
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde::{Deserialize, Serialize};
use tower::ServiceExt;
use uuid::Uuid;

use pf_api_gateway::config::{GatewayConfig, JwtValidationConfig};
use pf_api_gateway::login::LoginFlowStore;
use pf_api_gateway::reports_generator::{ReportContext, build_report_generator};
use pf_api_gateway::router::build_router;
use pf_api_gateway::server::AppState;
use pf_common::audit::{AuditEvent, EventKind, Outcome};
use pf_common::config::DatabaseConfig;
use pf_common::identity::Edipi;
use pf_reports::{ReportState, ReportWorker};
use pf_user_provisioning::UserRepository;

// ---------------------------------------------------------------------------
// Guard: skip tests when infrastructure is not available
// ---------------------------------------------------------------------------

/// Returns `true` if `PF_E2E_ENABLED` is set to `"1"`.
fn e2e_enabled() -> bool {
    std::env::var("PF_E2E_ENABLED").is_ok_and(|v| v == "1")
}

// ---------------------------------------------------------------------------
// Database helpers
// ---------------------------------------------------------------------------

/// Create a connection pool from the `PF_DB_*` variables.
async fn live_pool() -> sqlx::PgPool {
    let cfg = DatabaseConfig::from_env().expect("PF_DB_* variables");
    pf_common::database::create_pool(&cfg)
        .await
        .expect("failed to connect to PostgreSQL")
}

// ---------------------------------------------------------------------------
// JWT helpers (local Ed25519 key pair, same pattern as integration_wired.rs)
// ---------------------------------------------------------------------------

/// JWT claims matching the `PrintForgeClaims` structure expected by the gateway.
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

/// Generate an Ed25519 key pair and return (`encoding_key`, `decoding_key`, `public_pem`).
fn generate_test_keys() -> (EncodingKey, DecodingKey, String) {
    let rng = ring::rand::SystemRandom::new();
    let pkcs8_doc = Ed25519KeyPair::generate_pkcs8(&rng).expect("keygen");
    let pkcs8_bytes = pkcs8_doc.as_ref();

    let private_pem = format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----",
        base64::engine::general_purpose::STANDARD.encode(pkcs8_bytes)
    );

    let kp = Ed25519KeyPair::from_pkcs8(pkcs8_bytes).expect("parse pkcs8");
    let public_key_bytes = kp.public_key().as_ref();

    // Wrap the raw Ed25519 public key in SPKI DER encoding.
    let mut spki = vec![
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    spki.extend_from_slice(public_key_bytes);

    let public_pem = format!(
        "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----",
        base64::engine::general_purpose::STANDARD.encode(&spki)
    );

    let enc = EncodingKey::from_ed_pem(private_pem.as_bytes()).expect("encoding key");
    let dec = DecodingKey::from_ed_pem(public_pem.as_bytes()).expect("decoding key");

    (enc, dec, public_pem)
}

/// Issue a test JWT with the given subject EDIPI and roles.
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

    let header = Header::new(Algorithm::EdDSA);
    encode(&header, &claims, enc).expect("sign token")
}

// ---------------------------------------------------------------------------
// AppState builder with real services
// ---------------------------------------------------------------------------

/// Build the same `AppState` the server builds, with every service connected.
async fn live_app_state(dec: DecodingKey) -> AppState {
    let config = GatewayConfig {
        jwt: JwtValidationConfig {
            issuer: "printforge".to_string(),
            audience: "printforge-api".to_string(),
            public_key_pem: String::new(),
        },
        ..GatewayConfig::default()
    };
    let pool = live_pool().await;
    AppState::with_database(Arc::new(config), Some(Arc::new(dec)), pool.clone(), pool)
        .expect("application state")
}

/// Send one request with a token for `sub` and return the status and body.
async fn call(
    app: &axum::Router,
    enc: &EncodingKey,
    (sub, roles): (&str, &[&str]),
    method: &str,
    uri: &str,
    body: Option<serde_json::Value>,
) -> (StatusCode, serde_json::Value) {
    let token = issue_test_token(enc, sub, roles, 3600);
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header("Authorization", format!("Bearer {token}"))
        .header("Content-Type", "application/json")
        .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = body_bytes(resp).await;
    let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, json)
}

const USER: (&str, &[&str]) = ("1234567890", &["User"]);
const FLEET_ADMIN: (&str, &[&str]) = ("0000000000", &["FleetAdmin"]);
const SITE_ADMIN: (&str, &[&str]) = ("0000000000", &["SiteAdmin:LANGLEY"]);
const AUDITOR: (&str, &[&str]) = ("0000000000", &["Auditor"]);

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
    roles: Vec<serde_json::Value>,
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

/// Read the full response body as bytes.
async fn body_bytes(resp: axum::http::Response<Body>) -> Vec<u8> {
    axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap()
        .to_vec()
}

// ---------------------------------------------------------------------------
// End-to-end tests — all #[ignore = "requires running PostgreSQL — set PF_E2E_ENABLED=1"] by default
// ---------------------------------------------------------------------------

/// Verify that GET /api/v1/users returns the seeded users from the real database.
///
/// **NIST 800-53 Rev 5:** AC-2 — Account Management
/// Evidence: The user provisioning service reads from a real `PostgreSQL` users table.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires running PostgreSQL — set PF_E2E_ENABLED=1"]
async fn e2e_list_users_from_database() {
    if !e2e_enabled() {
        eprintln!("skipping e2e test: PF_E2E_ENABLED is not set to 1");
        return;
    }

    let (enc, dec, _) = generate_test_keys();
    let state = live_app_state(dec).await;
    let app = build_router(state);

    // Issue a FleetAdmin JWT to authorize the list-users call.
    let token = issue_test_token(&enc, "0000000000", &["FleetAdmin"], 3600);
    let req = Request::builder()
        .uri("/api/v1/users")
        .header("Authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = body_bytes(resp).await;
    if status != StatusCode::OK {
        eprintln!("Response body: {}", String::from_utf8_lossy(&bytes));
    }
    assert_eq!(status, StatusCode::OK, "expected 200 from /api/v1/users");

    let list: ListUsersResp =
        serde_json::from_slice(&bytes).expect("failed to deserialize ListUsersResp");

    // The dev environment seeds 3 test users.
    assert!(
        list.total >= 3,
        "expected at least 3 seeded users, got {}",
        list.total
    );

    let edipis: Vec<&str> = list.users.iter().map(|u| u.edipi.as_str()).collect();
    assert!(
        edipis.contains(&"1234567890"),
        "seeded user DOE.JOHN.Q.1234567890 not found in response"
    );
    assert!(
        edipis.contains(&"0987654321"),
        "seeded user SMITH.JANE.A.0987654321 not found in response"
    );
    assert!(
        edipis.contains(&"1111111111"),
        "seeded user ADMIN.FLEET.X.1111111111 not found in response"
    );
}

/// Verify that GET /api/v1/users/:edipi returns the correct user details.
///
/// **NIST 800-53 Rev 5:** AC-2 — Account Management
/// Evidence: Individual user lookup by EDIPI works against a real database.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires running PostgreSQL — set PF_E2E_ENABLED=1"]
async fn e2e_get_user_by_edipi() {
    if !e2e_enabled() {
        eprintln!("skipping e2e test: PF_E2E_ENABLED is not set to 1");
        return;
    }

    let (enc, dec, _) = generate_test_keys();
    let state = live_app_state(dec).await;
    let app = build_router(state);

    let token = issue_test_token(&enc, "0000000000", &["FleetAdmin"], 3600);
    let req = Request::builder()
        .uri("/api/v1/users/1234567890")
        .header("Authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "expected 200 from /api/v1/users/1234567890"
    );

    let bytes = body_bytes(resp).await;
    let detail: UserDetailResp =
        serde_json::from_slice(&bytes).expect("failed to deserialize UserDetailResp");

    assert_eq!(detail.edipi, "1234567890");
    // The seeded user's display name should contain "DOE" (DOE.JOHN.Q.1234567890).
    assert!(
        detail.name.contains("DOE"),
        "expected display name to contain 'DOE', got '{}'",
        detail.name
    );
}

/// Verify that health and readiness endpoints work with real services wired.
///
/// When a `user_service` is present, `/readyz` should return `"ready"` (not
/// `"ready (no backends)"`).
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires running PostgreSQL — set PF_E2E_ENABLED=1"]
async fn e2e_health_check_with_services() {
    if !e2e_enabled() {
        eprintln!("skipping e2e test: PF_E2E_ENABLED is not set to 1");
        return;
    }

    let (_enc, dec, _) = generate_test_keys();
    let state = live_app_state(dec).await;
    let app = build_router(state);

    // --- /healthz ---
    let req = Request::builder()
        .uri("/healthz")
        .body(Body::empty())
        .unwrap();

    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK, "/healthz should return 200");

    // --- /readyz ---
    let req = Request::builder()
        .uri("/readyz")
        .body(Body::empty())
        .unwrap();

    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK, "/readyz should return 200");

    let bytes = body_bytes(resp).await;
    let text = String::from_utf8(bytes).expect("readyz body should be UTF-8");
    assert!(
        text.contains("ready"),
        "expected readyz body to contain 'ready', got '{text}'"
    );
    assert!(
        !text.contains("no backends"),
        "readyz should NOT report 'no backends' when user_service is wired, got '{text}'"
    );
}

/// Every read endpoint works against the real column types.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires running PostgreSQL — set PF_E2E_ENABLED=1"]
async fn e2e_every_read_endpoint_succeeds() {
    if !e2e_enabled() {
        return;
    }
    let (enc, dec, _) = generate_test_keys();
    let app = build_router(live_app_state(dec).await);

    // Each path with the callers it admits; the others must get 403.
    let site_scoped: &[_] = &[FLEET_ADMIN, SITE_ADMIN, AUDITOR];
    let everyone: &[_] = &[USER, FLEET_ADMIN, SITE_ADMIN, AUDITOR];
    let cases = [
        ("/api/v1/jobs", everyone),
        ("/api/v1/printers", everyone),
        ("/api/v1/printers/PRN-0001", everyone),
        ("/api/v1/printers/PRN-0001/status", everyone),
        ("/api/v1/users", &[FLEET_ADMIN]),
        ("/api/v1/accounting/reports/chargeback", &[FLEET_ADMIN]),
        ("/api/v1/audit/events", &[AUDITOR]),
        (
            "/api/v1/audit/events?actor=1234567890&action=PolicyAllow",
            &[AUDITOR],
        ),
        ("/api/v1/admin/dashboard/kpis", site_scoped),
        ("/api/v1/admin/fleet/overview", site_scoped),
        ("/api/v1/admin/fleet/printers", site_scoped),
        ("/api/v1/admin/jobs", site_scoped),
        ("/api/v1/admin/users", site_scoped),
        ("/api/v1/admin/users/1234567890/quota", site_scoped),
        ("/api/v1/admin/alerts", site_scoped),
    ];
    for (uri, admitted) in cases {
        for caller in everyone {
            let expected = if admitted.contains(caller) {
                StatusCode::OK
            } else {
                StatusCode::FORBIDDEN
            };
            let (status, body) = call(&app, &enc, *caller, "GET", uri, None).await;
            assert_eq!(status, expected, "GET {uri} as {}: {body}", caller.1[0]);
        }
    }

    // Unfinished, so it must not answer as if it had evidence.
    let uri = "/api/v1/audit/nist-evidence";
    let (status, _) = call(&app, &enc, AUDITOR, "GET", uri, None).await;
    assert_eq!(status, StatusCode::NOT_IMPLEMENTED);

    // SC-7: only fleet admins see printer addresses.
    let uri = "/api/v1/printers/PRN-0001";
    let (_, body) = call(&app, &enc, FLEET_ADMIN, "GET", uri, None).await;
    assert_eq!(body["ip_address"], "10.0.1.42");
    let (_, body) = call(&app, &enc, USER, "GET", uri, None).await;
    assert!(body.get("ip_address").is_none());

    let (status, body) = call(&app, &enc, USER, "GET", "/api/v1/accounting/quota", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// A job can be submitted, listed, released and cancelled.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires running PostgreSQL — set PF_E2E_ENABLED=1"]
async fn e2e_job_lifecycle() {
    if !e2e_enabled() {
        return;
    }
    let (enc, dec, _) = generate_test_keys();
    let app = build_router(live_app_state(dec).await);
    let submit = serde_json::json!({
        "document_name": "e2e.pdf",
        "cost_center_code": "CC-001",
        "cost_center_name": "Test",
    });

    let mut ids = Vec::new();
    for _ in 0..2 {
        let (status, body) = call(
            &app,
            &enc,
            USER,
            "POST",
            "/api/v1/jobs",
            Some(submit.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        ids.push(body["job_id"].as_str().expect("job_id").to_string());
    }

    let release = serde_json::json!({ "printer_id": "PRN-0001" });
    let uri = format!("/api/v1/jobs/{}/release", ids[0]);
    for caller in [SITE_ADMIN, FLEET_ADMIN] {
        let (status, _) = call(&app, &enc, caller, "POST", &uri, Some(release.clone())).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{}", caller.1[0]);
    }
    let (status, body) = call(&app, &enc, USER, "POST", &uri, Some(release)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "Waiting");

    let uri = format!("/api/v1/jobs/{}", ids[1]);
    let (status, body) = call(&app, &enc, USER, "DELETE", &uri, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// A report can be queued and read back.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires running PostgreSQL — set PF_E2E_ENABLED=1"]
async fn e2e_report_is_queued() {
    if !e2e_enabled() {
        return;
    }
    let (enc, dec, _) = generate_test_keys();
    let app = build_router(live_app_state(dec).await);
    let request = serde_json::json!({
        "kind": "Utilization",
        "format": "Json",
        "start_date": "2026-01-01",
        "end_date": "2026-01-31",
    });
    let uri = "/api/v1/admin/reports/generate";
    // Costs cannot be limited to a site, so a site's chargeback is refused.
    let chargeback = serde_json::json!({
        "kind": "Chargeback",
        "format": "Json",
        "start_date": "2026-01-01",
        "end_date": "2026-01-31",
        "site_id": "LANGLEY",
    });
    let (status, _) = call(&app, &enc, SITE_ADMIN, "POST", uri, Some(chargeback)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, body) = call(&app, &enc, FLEET_ADMIN, "POST", uri, Some(request)).await;
    assert!(status.is_success(), "{status}: {body}");

    // It covers every site, so a site admin may not read it.
    let id = body["report_id"]
        .as_str()
        .or(body["id"].as_str())
        .expect("id");
    let uri = format!("/api/v1/admin/reports/{id}");
    let (status, body) = call(&app, &enc, FLEET_ADMIN, "GET", &uri, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _) = call(&app, &enc, SITE_ADMIN, "GET", &uri, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

/// **NIST 800-53 Rev 5:** AC-6 — Least Privilege
/// Evidence: a site admin cannot give anyone a fleet-wide role on either
/// role endpoint, and a refused change leaves the stored roles as they were.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires running PostgreSQL — set PF_E2E_ENABLED=1"]
async fn nist_ac6_site_admin_cannot_escalate() {
    if !e2e_enabled() {
        return;
    }
    let (enc, dec, _) = generate_test_keys();
    let app = build_router(live_app_state(dec).await);

    for uri in [
        "/api/v1/users/1234567890/roles",
        "/api/v1/admin/users/1234567890/roles",
    ] {
        let body = serde_json::json!({
            "user_id": "1234567890",
            "roles": ["FleetAdmin"],
            "reason": "test",
        });
        let (status, _) = call(&app, &enc, SITE_ADMIN, "PATCH", uri, Some(body)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{uri}");
    }

    // An auditor cannot strip roles by sending none.
    let uri = "/api/v1/admin/users/1234567890/roles";
    let body = serde_json::json!({ "user_id": "1234567890", "roles": [], "reason": "test" });
    let (status, _) = call(&app, &enc, AUDITOR, "PATCH", uri, Some(body)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let uri = "/api/v1/users/1234567890";
    let (_, user) = call(&app, &enc, FLEET_ADMIN, "GET", uri, None).await;
    assert_eq!(user["roles"], serde_json::json!(["User"]));
}

/// **NIST 800-53 Rev 5:** AU-12 — Audit Record Generation
/// Evidence: an authenticated request is stored with its actor, resource and
/// outcome, and an unauthenticated one is not attributed to anybody.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires running PostgreSQL — set PF_E2E_ENABLED=1"]
async fn nist_au12_requests_are_stored() {
    if !e2e_enabled() {
        return;
    }
    let (enc, dec, _) = generate_test_keys();
    let state = live_app_state(dec).await;
    let pool = state.db.clone().expect("pool");
    let app = build_router(state);

    // A random job ID makes the target unique to this run.
    let path = format!("/api/v1/jobs/{}", Uuid::now_v7());
    let (status, _) = call(&app, &enc, USER, "GET", &path, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let anonymous = Request::builder().uri(&path).body(Body::empty()).unwrap();
    let resp = app.oneshot(anonymous).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    let rows: Vec<(String, String, String)> =
        sqlx::query_as("SELECT actor_edipi, action, outcome FROM audit_events WHERE target = $1")
            .bind(format!("GET {path}"))
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(
        rows,
        [(
            "1234567890".to_string(),
            "PolicyAllow".to_string(),
            "Failure".to_string()
        )]
    );
}

/// **NIST 800-53 Rev 5:** AU-9 — Protection of Audit Information
/// Evidence: the role the gateway connects as cannot change or remove audit
/// records.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires running PostgreSQL — set PF_E2E_ENABLED=1"]
async fn nist_au9_application_role_cannot_rewrite_audit_events() {
    if !e2e_enabled() {
        return;
    }
    let pool = live_pool().await;
    for statement in [
        "UPDATE audit_events SET outcome = 'Success' WHERE false",
        "DELETE FROM audit_events WHERE false",
        "TRUNCATE audit_events",
    ] {
        let err = sqlx::query(statement).execute(&pool).await.unwrap_err();
        let code = err
            .as_database_error()
            .and_then(|e| e.code().map(String::from));
        assert_eq!(code.as_deref(), Some("42501"), "{statement}");
    }
}

/// **NIST 800-53 Rev 5:** AU-3 — Content of Audit Records
/// Evidence: a role change is stored before it runs and again with its
/// outcome, including the previous roles, the requested roles and the reason.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires running PostgreSQL — set PF_E2E_ENABLED=1"]
async fn nist_au3_role_change_records_what_changed() {
    if !e2e_enabled() {
        return;
    }
    let (enc, dec, _) = generate_test_keys();
    let state = live_app_state(dec).await;
    let pool = state.db.clone().expect("pool");
    let app = build_router(state);

    // Same roles as before, so that parallel tests are not affected.
    let reason = Uuid::now_v7().to_string();
    let body = serde_json::json!({
        "user_id": "1234567890",
        "roles": ["User"],
        "reason": reason,
    });
    let uri = "/api/v1/admin/users/1234567890/roles";
    let (status, body) = call(&app, &enc, FLEET_ADMIN, "PATCH", uri, Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let completed: serde_json::Value = sqlx::query_scalar(
        "SELECT payload FROM audit_events \
         WHERE action = 'RoleChanged' AND payload->>'reason' = $1",
    )
    .bind(&reason)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(completed["previous_roles"], serde_json::json!(["User"]));
    assert_eq!(completed["requested_roles"], serde_json::json!(["User"]));
    assert_eq!(completed["status"], 200);

    let requested: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_events \
         WHERE payload->>'phase' = 'requested' \
         AND payload->>'correlation_id' = $1 AND target = $2",
    )
    .bind(completed["correlation_id"].as_str())
    .bind(format!("PATCH {uri}"))
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(requested, 1);
}

/// The background jobs' queries work: every kind of report is picked up and
/// generated, and resolved alerts past their retention are deleted.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires running PostgreSQL — set PF_E2E_ENABLED=1"]
async fn e2e_background_jobs() {
    if !e2e_enabled() {
        return;
    }
    let (enc, dec, _) = generate_test_keys();
    let state = live_app_state(dec).await;
    let app = build_router(state.clone());

    let mut queued = Vec::new();
    for kind in [
        "Chargeback",
        "Utilization",
        "QuotaCompliance",
        "WasteReduction",
    ] {
        let request = serde_json::json!({
            "kind": kind,
            "format": "Csv",
            "start_date": "2026-01-01",
            "end_date": "2026-01-31",
        });
        let uri = "/api/v1/admin/reports/generate";
        let (status, body) = call(&app, &enc, FLEET_ADMIN, "POST", uri, Some(request)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        queued.push(body["report_id"].as_str().expect("report_id").to_string());
    }

    let reports = state.report_service.clone().expect("reports");
    let worker = ReportWorker::new(
        reports.clone(),
        build_report_generator(ReportContext {
            accounting: state.accounting_service.clone().expect("accounting"),
            users: state.user_service.clone(),
            fleet: state.fleet_service.clone(),
            jobs: state.job_service.clone(),
            uploader: None,
        }),
    );
    while worker.run_one().await.unwrap().is_some() {}
    for id in queued {
        let record = reports.get(id.parse().unwrap()).await.unwrap();
        assert_eq!(record.state, ReportState::Ready, "{record:?}");
    }

    let long_ago = chrono::Utc::now() - chrono::Duration::days(36_500);
    state
        .alert_service
        .expect("alerts")
        .sweep_resolved_before(long_ago)
        .await
        .unwrap();
}

/// **NIST 800-53 Rev 5:** AU-12 — Audit Record Generation
/// Evidence: input chosen to break or flood the audit store does neither.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires running PostgreSQL — set PF_E2E_ENABLED=1"]
async fn nist_au12_hostile_input_cannot_suppress_or_flood_records() {
    if !e2e_enabled() {
        return;
    }
    let (enc, dec, _) = generate_test_keys();
    let state = live_app_state(dec).await;
    let pool = state.db.clone().expect("pool");
    let sink = state.audit_sink.clone().expect("sink");
    let app = build_router(state);

    let uri = "/api/v1/admin/users/1234567890/roles";
    let body = serde_json::json!({
        "user_id": "1234567890", "roles": ["User"], "reason": "a\u{0}b",
    });
    let (status, _) = call(&app, &enc, FLEET_ADMIN, "PATCH", uri, Some(body)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let uri = format!("/api/v1/jobs/{}/release", Uuid::now_v7());
    let body = serde_json::json!({ "printer_id": format!("PRN-{}", "9".repeat(500_000)) });
    let (status, _) = call(&app, &enc, USER, "POST", &uri, Some(body)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (rows, largest): (i64, i32) = sqlx::query_as(
        "SELECT COUNT(*), MAX(length(payload::text)) FROM audit_events WHERE target = $1",
    )
    .bind(format!("POST {uri}"))
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(rows, 2);
    assert!(largest < 1024, "{largest}");

    // Even if a handler lets such a value through, the event is stored.
    let id = Uuid::now_v7();
    let mut payload = serde_json::Map::new();
    payload.insert("reason".into(), "a\u{0}b".into());
    sink.record(AuditEvent {
        id,
        timestamp: chrono::Utc::now(),
        actor: Some(Edipi::new("0000000000").unwrap()),
        action: EventKind::PolicyAllow,
        target: "test".to_string(),
        outcome: Outcome::Success,
        source_ip: "127.0.0.1".parse().unwrap(),
        nist_control: None,
        payload,
    })
    .await;
    let stored: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_events WHERE id = $1")
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(stored, 1);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires running PostgreSQL — set PF_E2E_ENABLED=1"]
async fn nist_ia2_sign_in_works_with_the_application_role() {
    // NIST 800-53 Rev 5: IA-2, IA-8, AU-2
    // Evidence: a sign-in is stored, works once, and both it and an anonymous
    // failure reach the audit trail with the grants the application has.
    if !e2e_enabled() {
        return;
    }
    let pool = live_pool().await;
    let idp = common::Idp::start().await;
    let config = Arc::new(idp.gateway_config());
    let key = DecodingKey::from_ed_pem(config.jwt.public_key_pem.as_bytes()).unwrap();
    let state = AppState::with_database(config, Some(Arc::new(key)), pool.clone(), pool.clone())
        .expect("application state");
    let app = build_router(state);

    let (known, unknown): (i64, i64) = count_sign_ins(&pool).await;
    let flow = common::start(&app).await;
    // The seeded name, because other tests look for it.
    let person = serde_json::json!({"edipi": "1234567890", "name": "DOE.JOHN.Q.1234567890"});
    idp.vouch(&flow, person.clone()).await;
    let (status, session) = common::finish(&app, &flow.cookie, &flow.state).await;
    assert_eq!(status, StatusCode::OK, "{session}");

    // The session works.
    let request = Request::get("/api/v1/jobs")
        .header(
            "Authorization",
            format!("Bearer {}", session["access_token"].as_str().unwrap()),
        )
        .body(Body::empty())
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    // A replay does not.
    idp.vouch(&flow, person).await;
    let (status, _) = common::finish(&app, &flow.cookie, &flow.state).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(count_sign_ins(&pool).await, (known + 1, unknown + 1));

    // Neither does an answer that comes too late.
    let store = pf_api_gateway::login::PgLoginFlowStore::new(pool.clone());
    let hash = pf_common::crypto::sha384(Uuid::new_v4().as_bytes());
    sqlx::query(
        "INSERT INTO login_flows (browser_hash, state, nonce, pkce_verifier, expires_at) \
         VALUES ($1, 's', 'n', 'v', NOW() - INTERVAL '1 second')",
    )
    .bind(&hash)
    .execute(&pool)
    .await
    .unwrap();
    assert!(store.take(&hash, "s").await.unwrap().is_none());

    // Other events still need an actor, whoever writes them.
    let anonymous = sqlx::query(
        "INSERT INTO audit_events (id, timestamp, actor_edipi, action, target, outcome, source_ip) \
         VALUES (gen_random_uuid(), NOW(), NULL, 'AuthSuccess', 't', 'Success', '127.0.0.1')",
    )
    .execute(&pool)
    .await
    .unwrap_err();
    assert!(
        anonymous.to_string().contains("audit_events_actor_known"),
        "{anonymous}"
    );

    // The application may create accounts, but not twice.
    let users = pf_user_provisioning::pg_repo::PgUserRepository::new(pool);
    let user = users
        .find_by_edipi(&Edipi::new("1234567890").unwrap())
        .unwrap()
        .unwrap();
    let again = pf_user_provisioning::ProvisionedUser {
        id: Uuid::new_v4(),
        ..user
    };
    assert!(matches!(
        users.create(&again),
        Err(pf_user_provisioning::ProvisioningError::Conflict)
    ));
}

/// Successful sign-ins and failed ones without a user.
async fn count_sign_ins(pool: &sqlx::PgPool) -> (i64, i64) {
    sqlx::query_as(
        "SELECT COUNT(*) FILTER (WHERE action = 'AuthSuccess'), \
                COUNT(*) FILTER (WHERE action = 'AuthFailure' AND actor_edipi IS NULL) \
         FROM audit_events WHERE target = 'POST /enroll/callback/oidc'",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}
