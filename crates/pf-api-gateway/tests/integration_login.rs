// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 PrintForge Contributors

//! Sign-in through the gateway's router, with a mock identity provider and
//! in-memory stores.
//!
//! **NIST 800-53 Rev 5:** IA-2, IA-8, AC-2, AC-8, AC-12, AU-2

mod common;

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{Idp, finish, start};
use pf_api_gateway::config::GatewayConfig;
use pf_api_gateway::login::{LoginFlowStore, LoginService, StoredFlow};
use pf_api_gateway::middleware::audit::AuditSink;
use pf_api_gateway::router::build_router;
use pf_api_gateway::server::AppState;
use pf_audit::AuditError;
use pf_auth::PendingLogin;
use pf_common::audit::{AuditEvent, EventKind, Outcome};
use pf_common::identity::{Edipi, Role};
use pf_user_provisioning::{InMemoryUserRepository, UserRepository, UserStatus};
use serde_json::json;
use tower::ServiceExt;

type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Default)]
struct Flows(Mutex<Vec<(Vec<u8>, StoredFlow)>>);

impl LoginFlowStore for Flows {
    fn put<'a>(
        &'a self,
        browser: &'a [u8],
        login: &'a PendingLogin,
    ) -> BoxFuture<'a, Result<(), sqlx::Error>> {
        let flow = StoredFlow {
            login: login.clone(),
            banner_accepted_at: chrono::Utc::now(),
        };
        self.0.lock().unwrap().push((browser.to_vec(), flow));
        Box::pin(async { Ok(()) })
    }

    fn take<'a>(
        &'a self,
        browser: &'a [u8],
        state: &'a str,
    ) -> BoxFuture<'a, Result<Option<StoredFlow>, sqlx::Error>> {
        let mut flows = self.0.lock().unwrap();
        let found = flows
            .iter()
            .position(|(b, f)| b == browser && f.login.state == state)
            .map(|i| flows.remove(i).1);
        Box::pin(async { Ok(found) })
    }
}

#[derive(Default)]
struct Audit {
    events: Mutex<Vec<AuditEvent>>,
    broken: AtomicBool,
}

impl AuditSink for Audit {
    fn record(&self, event: AuditEvent) -> BoxFuture<'_, ()> {
        self.events.lock().unwrap().push(event);
        Box::pin(async {})
    }

    fn record_required(&self, event: AuditEvent) -> BoxFuture<'_, Result<(), AuditError>> {
        if self.broken.load(Ordering::Relaxed) {
            return Box::pin(async {
                Err(AuditError::Validation {
                    message: "store is down".to_string(),
                })
            });
        }
        self.events.lock().unwrap().push(event);
        Box::pin(async { Ok(()) })
    }
}

struct Setup {
    idp: Idp,
    app: Router,
    users: Arc<InMemoryUserRepository>,
    audit: Arc<Audit>,
}

/// A gateway without sign-in and without services.
fn app_state(config: GatewayConfig) -> AppState {
    let key = pf_auth::jwt::verifying_key(config.jwt.public_key_pem.as_bytes()).unwrap();
    AppState {
        config: Arc::new(config),
        jwt_decoding_key: Some(Arc::new(key)),
        user_service: None,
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

async fn setup() -> Setup {
    setup_with(Idp::start().await)
}

fn setup_with(idp: Idp) -> Setup {
    let config = idp.gateway_config();
    setup_from(idp, config)
}

fn setup_from(idp: Idp, config: GatewayConfig) -> Setup {
    let users = Arc::new(InMemoryUserRepository::new());
    let audit = Arc::new(Audit::default());
    let login = LoginService::from_config(
        &config,
        Arc::new(Flows::default()),
        users.clone(),
        audit.clone(),
    )
    .unwrap()
    .unwrap();
    let app = build_router(AppState {
        login: Some(Arc::new(login)),
        audit_sink: Some(audit.clone()),
        ..app_state(config)
    });
    Setup {
        idp,
        app,
        users,
        audit,
    }
}

impl Setup {
    /// Kind, whether the actor is known, and reason of every event so far.
    fn log(&self) -> Vec<(EventKind, bool, String)> {
        self.audit
            .events
            .lock()
            .unwrap()
            .iter()
            .map(|e| {
                let reason = e.payload.get("reason").and_then(|r| r.as_str());
                (
                    e.action,
                    e.actor.is_some(),
                    reason.unwrap_or_default().to_string(),
                )
            })
            .collect()
    }

    fn user(&self) -> Option<pf_user_provisioning::ProvisionedUser> {
        let edipi = Edipi::new("1234567890").unwrap();
        self.users.find_by_edipi(&edipi).unwrap()
    }
}

fn person() -> serde_json::Value {
    json!({"edipi": "1234567890", "name": "Test Person", "groups": ["Admins"]})
}

#[tokio::test]
async fn nist_ia2_first_sign_in_creates_the_account_and_a_session() {
    // NIST 800-53 Rev 5: IA-2, AC-2(4)
    // Evidence: a verified user gets an account and a session token with the
    // roles their groups give, and both are on record.
    let s = setup().await;
    let flow = start(&s.app).await;
    s.idp.vouch(&flow, person()).await;
    let (status, session) = finish(&s.app, &flow.cookie, &flow.state).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(session["token_type"], "Bearer");
    assert_eq!(session["expires_in"], 3600);
    let token = session["access_token"].as_str().unwrap();
    let claims: serde_json::Value = jsonwebtoken::dangerous::insecure_decode_claims(token).unwrap();
    assert_eq!(claims["scope"], "session");
    assert_eq!(claims["roles"], json!(["FleetAdmin"]));

    assert_eq!(s.user().unwrap().roles, vec![Role::FleetAdmin]);
    let none = String::new();
    assert_eq!(
        s.log(),
        vec![
            (EventKind::UserCreated, true, none.clone()),
            (EventKind::AuthSuccess, true, none),
        ]
    );
    let events = s.audit.events.lock().unwrap();
    assert_eq!(
        events[0].payload["correlation_id"],
        events[1].payload["correlation_id"]
    );
    assert!(events[1].payload.contains_key("banner_accepted_at"));
}

#[tokio::test]
async fn nist_ia8_an_answer_works_once_and_only_in_its_browser() {
    // NIST 800-53 Rev 5: IA-8, IA-2(8) — Replay Resistant
    // Evidence: replayed answers and answers carried to another browser are
    // refused and recorded.
    let s = setup().await;
    let mine = start(&s.app).await;
    let theirs = start(&s.app).await;
    s.idp.vouch(&mine, person()).await;

    let denied = StatusCode::UNAUTHORIZED;
    // The other browser's secret under the name that this sign-in uses.
    let secret = theirs.cookie.split_once('=').unwrap().1;
    let forged = format!("__Host-pf_login_{}={secret}", mine.state);
    for (cookie, state) in [
        (forged.as_str(), mine.state.as_str()),
        (theirs.cookie.as_str(), mine.state.as_str()),
        ("nothing=1", mine.state.as_str()),
    ] {
        assert_eq!(finish(&s.app, cookie, state).await.0, denied);
    }
    // None of that used up the real sign-in.
    let (status, _) = finish(&s.app, &mine.cookie, &mine.state).await;
    assert_eq!(status, StatusCode::OK);
    s.idp.vouch(&mine, person()).await;
    assert_eq!(finish(&s.app, &mine.cookie, &mine.state).await.0, denied);

    // A token from one sign-in does not work in another.
    // (The answer prepared for the replay above was never fetched.)
    assert_eq!(
        finish(&s.app, &theirs.cookie, &theirs.state).await.0,
        denied
    );

    let failures: Vec<_> = s
        .log()
        .into_iter()
        .filter(|(kind, ..)| *kind == EventKind::AuthFailure)
        .map(|(_, known, reason)| (known, reason))
        .collect();
    let expected = [
        "unknown_sign_in",
        "no_sign_in_started",
        "no_sign_in_started",
        "unknown_sign_in",
        "nonce_mismatch",
    ];
    assert_eq!(failures, expected.map(|r| (false, r.to_string())));
}

#[tokio::test]
async fn sign_ins_in_two_tabs_both_finish() {
    let s = setup().await;
    let first = start(&s.app).await;
    let second = start(&s.app).await;
    let cookies = format!("{}; {}", first.cookie, second.cookie);
    for flow in [&first, &second] {
        s.idp.vouch(flow, person()).await;
        let request = Request::post("/enroll/callback/oidc")
            .header("Content-Type", "application/json")
            .header("Cookie", &cookies)
            .body(Body::from(
                json!({"state": flow.state, "code": "the-code"}).to_string(),
            ))
            .unwrap();
        let response = s.app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        // Only the cookie of this sign-in is removed.
        let name = flow.cookie.split_once('=').unwrap().0;
        let removed: Vec<_> = response.headers().get_all("set-cookie").iter().collect();
        assert_eq!(removed.len(), 1);
        let removed = removed[0].to_str().unwrap();
        assert!(removed.starts_with(&format!("{name}=; ")), "{removed}");
        assert!(removed.contains("Max-Age=0"), "{removed}");
    }
}

#[tokio::test]
async fn a_state_cannot_add_attributes_to_a_cookie() {
    let s = setup().await;
    let flow = start(&s.app).await;
    let state = format!("{}=x; Domain=example.test", flow.state);
    let request = Request::post("/enroll/callback/oidc")
        .header("Content-Type", "application/json")
        .header("Cookie", &flow.cookie)
        .body(Body::from(json!({"state": state, "code": "c"}).to_string()))
        .unwrap();
    let response = s.app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(!response.headers().contains_key("set-cookie"));
    assert_eq!(response.headers()["cache-control"], "no-store");
}

#[tokio::test]
async fn nist_ac2_3_suspended_users_cannot_sign_in() {
    // NIST 800-53 Rev 5: AC-2(3) — Disable Accounts
    let s = setup().await;
    let flow = start(&s.app).await;
    s.idp.vouch(&flow, person()).await;
    finish(&s.app, &flow.cookie, &flow.state).await;
    let edipi = Edipi::new("1234567890").unwrap();
    s.users
        .update_status(&edipi, UserStatus::Suspended)
        .unwrap();

    let flow = start(&s.app).await;
    s.idp.vouch(&flow, person()).await;
    let (status, body) = finish(&s.app, &flow.cookie, &flow.state).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(body.get("access_token").is_none());
    assert_eq!(s.user().unwrap().status, UserStatus::Suspended);
    // The user is known by then, and is named.
    assert_eq!(
        s.log().last().unwrap(),
        &(
            EventKind::AuthFailure,
            true,
            "account_suspended".to_string()
        )
    );
}

#[tokio::test]
async fn nist_ac2_role_changes_are_recorded_with_the_old_roles() {
    // NIST 800-53 Rev 5: AC-2(4), AC-6
    // Evidence: leaving a group removes the role, and the record shows it.
    let s = setup().await;
    for groups in [json!(["Admins"]), json!([])] {
        let flow = start(&s.app).await;
        let mut claims = person();
        claims["groups"] = groups;
        s.idp.vouch(&flow, claims).await;
        let (status, _) = finish(&s.app, &flow.cookie, &flow.state).await;
        assert_eq!(status, StatusCode::OK);
    }
    assert_eq!(s.user().unwrap().roles, vec![Role::User]);
    let events = s.audit.events.lock().unwrap();
    let change = events
        .iter()
        .find(|e| e.action == EventKind::RoleChanged)
        .unwrap();
    assert_eq!(change.payload["previous_roles"], json!(["FleetAdmin"]));
    assert_eq!(change.payload["roles"], json!(["User"]));
}

#[tokio::test]
async fn nist_ia2_tokens_without_a_valid_edipi_are_refused() {
    // NIST 800-53 Rev 5: IA-2, SI-10
    // Evidence: no other claim stands in for a missing or malformed EDIPI.
    let s = setup().await;
    for (claims, reason) in [
        (
            json!({"preferred_username": "DOE.JOHN.Q.1234567890"}),
            "unusable_claims",
        ),
        (json!({"edipi": "12345"}), "invalid_edipi"),
        (
            json!({"edipi": "1234567890", "hasgroups": true}),
            "unusable_claims",
        ),
    ] {
        let flow = start(&s.app).await;
        s.idp.vouch(&flow, claims).await;
        let (status, _) = finish(&s.app, &flow.cookie, &flow.state).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let last = s.log().pop().unwrap();
        assert_eq!(last, (EventKind::AuthFailure, false, reason.to_string()));
    }
    assert!(s.user().is_none());
}

#[tokio::test]
async fn nist_au5_no_session_or_account_without_an_audit_record() {
    // NIST 800-53 Rev 5: AU-5 — Response to Audit Logging Process Failures
    let s = setup().await;
    let flow = start(&s.app).await;
    s.idp.vouch(&flow, person()).await;
    s.audit.broken.store(true, Ordering::Relaxed);
    let (status, body) = finish(&s.app, &flow.cookie, &flow.state).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(body.get("access_token").is_none());
    assert!(s.user().is_none());
}

#[tokio::test]
async fn nist_ac8_the_banner_must_be_accepted() {
    // NIST 800-53 Rev 5: AC-8 — System Use Notification
    let s = setup().await;
    let banner = Request::get("/enroll/banner").body(Body::empty()).unwrap();
    let response = s.app.clone().oneshot(banner).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let text = common::body(response).await["text"].to_string();
    assert!(text.contains("USG-authorized"));

    for body in [r#"{"banner_accepted":false}"#, "{}", ""] {
        let request = Request::post("/enroll/login")
            .header("Content-Type", "application/json")
            .body(Body::from(body))
            .unwrap();
        let response = s.app.clone().oneshot(request).await.unwrap();
        assert!(response.status().is_client_error(), "{body:?}");
        assert!(!response.headers().contains_key("set-cookie"));
    }
}

const SIGN_OUT_PAGE: &str = "https://idp.example.mil/logout";

/// What the gateway must answer when the provider's page is `SIGN_OUT_PAGE`.
fn sign_out_answer() -> serde_json::Value {
    json!({
        "redirect_url": format!(
            "{SIGN_OUT_PAGE}?client_id=printforge-api\
             &post_logout_redirect_uri=https%3A%2F%2Fpf.example.mil%2Flogin"
        )
    })
}

async fn sign_out(app: &Router, request: Request<Body>) -> (StatusCode, serde_json::Value) {
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.headers()["cache-control"], "no-store");
    (response.status(), common::body(response).await)
}

#[tokio::test]
async fn nist_ac12_the_gateway_names_the_providers_sign_out_page() {
    // NIST 800-53 Rev 5: AC-12 — Session Termination
    // Evidence: a user without a session gets the address, and it holds nothing
    // about them.
    let idp = Idp::start_with(json!({ "end_session_endpoint": SIGN_OUT_PAGE })).await;
    let s = setup_with(idp);
    let request = Request::get("/enroll/logout").body(Body::empty()).unwrap();
    let answer = sign_out(&s.app, request).await;
    assert_eq!(answer, (StatusCode::OK, sign_out_answer()));

    // Only a read: a form or script cannot make it do anything.
    let request = Request::post("/enroll/logout").body(Body::empty()).unwrap();
    let response = s.app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn nist_si10_the_return_address_is_never_taken_from_the_request() {
    // NIST 800-53 Rev 5: SI-10 — Information Input Validation
    // Evidence: no open redirect. Nothing in the request changes the answer.
    let idp = Idp::start_with(json!({ "end_session_endpoint": SIGN_OUT_PAGE })).await;
    let s = setup_with(idp);
    let request =
        Request::get("/enroll/logout?post_logout_redirect_uri=https://evil.example&client_id=evil")
            .header("Host", "evil.example")
            .header("X-Forwarded-Host", "evil.example")
            .header("Origin", "https://evil.example")
            .header("Referer", "https://evil.example/")
            .body(Body::empty())
            .unwrap();
    let answer = sign_out(&s.app, request).await;
    assert_eq!(answer, (StatusCode::OK, sign_out_answer()));
}

#[tokio::test]
async fn a_provider_without_sign_out_is_told_apart_from_one_that_fails() {
    // The page tells the user what is still open, so it must know which it is.
    let request = || Request::get("/enroll/logout").body(Body::empty()).unwrap();
    let s = setup().await;
    let answer = sign_out(&s.app, request()).await;
    assert_eq!(answer, (StatusCode::OK, json!({ "redirect_url": null })));

    let broken = [
        json!({ "end_session_endpoint": "http://idp.example.mil/logout" }),
        json!({ "jwks_uri": "http://idp.example.mil/keys" }),
    ];
    for changes in broken {
        let s = setup_with(Idp::start_with(changes).await);
        let (status, body) = sign_out(&s.app, request()).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(body["request_id"].is_string());
        assert!(!body.to_string().contains("idp.example.mil"), "{body}");
    }
}

#[tokio::test]
async fn nist_ac12_a_provider_that_is_down_is_reported() {
    // NIST 800-53 Rev 5: AC-12 — Session Termination
    // Evidence: the page learns that the sign-out did not start, and never gets
    // an address that the gateway could not check.
    let idp = Idp::start_with(json!({ "end_session_endpoint": SIGN_OUT_PAGE })).await;
    // Nothing listens there once the listener is gone.
    let closed = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let mut config = idp.gateway_config();
    config.login.as_mut().unwrap().oidc.issuer = format!("http://{closed}");
    let s = setup_from(idp, config);
    // The second answer comes from the remembered failure.
    for _ in 0..2 {
        let request = Request::get("/enroll/logout").body(Body::empty()).unwrap();
        let (status, body) = sign_out(&s.app, request).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(body.get("redirect_url").is_none(), "{body}");
        assert!(!body.to_string().contains("127.0.0.1"), "{body}");
    }
}

#[tokio::test]
async fn nist_ac12_signing_out_needs_no_valid_session() {
    // NIST 800-53 Rev 5: AC-12 — Session Termination
    // Evidence: a token that is refused elsewhere neither blocks the sign-out
    // nor shows up in the answer.
    let idp = Idp::start_with(json!({ "end_session_endpoint": SIGN_OUT_PAGE })).await;
    let s = setup_with(idp);
    let authorization = "Bearer not.a.token";
    let refused = Request::get("/api/v1/admin/users")
        .header("Authorization", authorization)
        .body(Body::empty())
        .unwrap();
    let response = s.app.clone().oneshot(refused).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    let request = Request::get("/enroll/logout")
        .header("Authorization", authorization)
        .header("Cookie", "pf_login=forged")
        .body(Body::empty())
        .unwrap();
    let response = s.app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(!response.headers().contains_key("set-cookie"));
    assert_eq!(common::body(response).await, sign_out_answer());
}

#[tokio::test]
async fn there_is_no_sign_out_page_without_a_provider() {
    let idp = Idp::start().await;
    let app = build_router(app_state(idp.gateway_config()));
    let request = Request::get("/enroll/logout").body(Body::empty()).unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn forms_from_other_sites_are_refused() {
    // A form cannot send JSON, and a script needs CORS permission to.
    let s = setup().await;
    for uri in ["/enroll/login", "/enroll/callback/oidc"] {
        let request = Request::post(uri)
            .header("Content-Type", "text/plain")
            .body(Body::from(r#"{"banner_accepted":true,"state":"x"}"#))
            .unwrap();
        let response = s.app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
}

#[tokio::test]
async fn nist_au4_failed_sign_ins_cannot_fill_the_audit_store() {
    // NIST 800-53 Rev 5: AU-4 — Audit Log Storage Capacity
    // Evidence: records per address are limited, and what is left out is
    // counted.
    let s = setup().await;
    for _ in 0..150 {
        finish(&s.app, "nothing=1", "x").await;
    }
    let stored = s.audit.events.lock().unwrap().len();
    assert!((60..100).contains(&stored), "{stored}");

    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    finish(&s.app, "nothing=1", "x").await;
    let events = s.audit.events.lock().unwrap();
    let total: u64 = events
        .iter()
        .map(|e| {
            assert_eq!(e.outcome, Outcome::Failure);
            1 + e
                .payload
                .get("earlier_failures_not_stored")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0)
        })
        .sum();
    assert_eq!(total, 151);
}

#[tokio::test]
async fn nist_au12_failures_of_known_users_cannot_be_hidden() {
    // NIST 800-53 Rev 5: AU-12, AU-2
    // Evidence: a suspended user who first uses up the limit for anonymous
    // failures is still named, and so is a refused answer to a real sign-in.
    let s = setup().await;
    let flow = start(&s.app).await;
    s.idp.vouch(&flow, person()).await;
    finish(&s.app, &flow.cookie, &flow.state).await;
    let edipi = Edipi::new("1234567890").unwrap();
    s.users
        .update_status(&edipi, UserStatus::Suspended)
        .unwrap();

    let suspended = start(&s.app).await;
    s.idp.vouch(&suspended, person()).await;
    let injected = start(&s.app).await;
    for _ in 0..150 {
        finish(&s.app, "nothing=1", "x").await;
    }
    finish(&s.app, &suspended.cookie, &suspended.state).await;
    let last = s.log().pop().unwrap();
    assert_eq!(last.2, "account_suspended");
    assert!(last.1);

    // The provider has no answer prepared for this one.
    finish(&s.app, &injected.cookie, &injected.state).await;
    assert_eq!(s.log().pop().unwrap().2, "code_rejected");
}

#[tokio::test]
async fn nist_ac2_roles_do_not_depend_on_the_number_of_groups() {
    // NIST 800-53 Rev 5: AC-2 — Account Management
    // Evidence: Entra ID sends up to 200 groups. All of them count, and a user
    // in more than are evaluated is refused rather than given fewer roles.
    let s = setup().await;
    for (others, allowed) in [(199, true), (1000, false)] {
        let mut groups: Vec<String> = (0..others).map(|i| format!("Other-{i}")).collect();
        groups.push("Admins".to_string());
        let flow = start(&s.app).await;
        let mut claims = person();
        claims["groups"] = json!(groups);
        s.idp.vouch(&flow, claims).await;
        let (status, _) = finish(&s.app, &flow.cookie, &flow.state).await;
        assert_eq!(status == StatusCode::OK, allowed, "{others}");
        assert_eq!(s.user().unwrap().roles, vec![Role::FleetAdmin]);
    }
}

#[tokio::test]
async fn nist_ac2_a_new_site_is_recorded() {
    // NIST 800-53 Rev 5: AC-2(4)
    // Evidence: the site decides who administers the user.
    let s = setup().await;
    for site in ["LANGLEY", "RAMSTEIN"] {
        let flow = start(&s.app).await;
        let mut claims = person();
        claims["site"] = json!(site);
        s.idp.vouch(&flow, claims).await;
        finish(&s.app, &flow.cookie, &flow.state).await;
    }
    let events = s.audit.events.lock().unwrap();
    let change = events
        .iter()
        .find(|e| e.action == EventKind::UserUpdated)
        .unwrap();
    assert_eq!(change.payload["previous_site"], "LANGLEY");
    assert_eq!(change.payload["site"], "RAMSTEIN");
}

#[tokio::test]
async fn nist_sc5_one_address_cannot_fill_the_flow_store() {
    // NIST 800-53 Rev 5: SC-5 — Denial-of-Service Protection
    let s = setup().await;
    let mut refused = 0;
    for _ in 0..150 {
        let request = Request::post("/enroll/login")
            .header("Content-Type", "application/json")
            .body(Body::from(r#"{"banner_accepted":true}"#))
            .unwrap();
        let response = s.app.clone().oneshot(request).await.unwrap();
        refused += u32::from(response.status() == StatusCode::TOO_MANY_REQUESTS);
    }
    assert!(refused > 20, "{refused}");
}

#[tokio::test]
async fn nist_ia5_a_signing_key_that_does_not_match_stops_the_start() {
    // NIST 800-53 Rev 5: IA-5, SC-12
    let idp = Idp::start().await;
    let mut config = idp.gateway_config();
    config.jwt.public_key_pem = idp.gateway_config().jwt.public_key_pem;
    let result = LoginService::from_config(
        &config,
        Arc::new(Flows::default()),
        Arc::new(InMemoryUserRepository::new()),
        Arc::new(Audit::default()),
    );
    assert!(result.is_err());
}
