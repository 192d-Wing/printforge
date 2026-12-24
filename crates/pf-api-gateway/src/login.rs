// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 PrintForge Contributors

//! Sign-in through an `OpenID Connect` provider.
//!
//! **NIST 800-53 Rev 5:** IA-2, IA-8 (Identification and Authentication),
//! AC-2 (Account Management), AC-8 (System Use Notification), AC-12 (Session
//! Termination), AU-2 (Event Logging)
//!
//! | Route | Purpose |
//! |---|---|
//! | `GET /enroll/banner` | The notice and consent banner |
//! | `POST /enroll/login` | Accept the banner and get the provider's URL |
//! | `POST /enroll/callback/oidc` | Trade the provider's answer for a session token |
//! | `GET /enroll/logout` | Get the URL that signs the user out at the provider |
//!
//! The provider sends the browser back to a page of the web application, which
//! posts the answer here. The session token is therefore never part of a URL.
//! A cookie ties the answer to the browser that started the sign-in.
//!
//! The routes exist only when an identity provider is configured.

use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::body::Body;
use axum::extract::{DefaultBodyLimit, FromRequest, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use ipnet::IpNet;
use pf_auth::config::JwtConfig;
use pf_auth::jwt::{JwtKeyPair, issue_token};
use pf_auth::middleware::role_to_string;
use pf_auth::{OidcCallback, OidcClient, OidcError, PendingLogin, TokenScope};
use pf_common::audit::{AuditEvent, EventKind, Outcome};
use pf_common::identity::{Edipi, Role};
use pf_enroll_portal::config::BannerConfig;
use pf_user_provisioning::claims::normalize_oidc_claims;
use pf_user_provisioning::{
    LoginPlan, ProvisioningConfig, ProvisioningError, UserRepository, apply_login, plan_login,
};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sqlx::PgPool;
use uuid::Uuid;

use crate::config::GatewayConfig;
use crate::error::ApiError;
use crate::middleware::audit::AuditSink;
use crate::middleware::client_ip::client_ip;
use crate::middleware::layers::{AuditCorrelation, event_payload, request_id};
use crate::middleware::rate_limit::{BucketConfig, RateLimitResult, RateLimiter};

/// Cookie that ties a sign-in to the browser that started it. The prefix makes
/// browsers refuse it from any other host and without `Secure`.
///
/// The `state` of the sign-in follows this prefix, so that sign-ins in several
/// tabs do not replace each other's cookie.
const COOKIE_PREFIX: &str = "__Host-pf_login_";

/// Time the user has to sign in at the provider, in seconds.
const FLOW_TTL_SECS: u32 = 600;

/// Largest request body accepted here. Authorization codes can be a few KiB.
const MAX_BODY: usize = 16 * 1024;

/// Failed sign-ins of unknown users stored per client address. Failures over
/// the limit are counted and reported with the next one stored, so that nobody
/// can fill the audit store from outside (NIST AU-4). Failures of a user whom
/// the provider has identified are always stored.
const FAILURE_RECORDS: BucketConfig = BucketConfig {
    refill_rate: 1,
    burst: 60,
};

/// Sign-ins started per client address. Each one is stored for ten minutes. A
/// whole site can share an address.
const STARTS: BucketConfig = BucketConfig {
    refill_rate: 5,
    burst: 100,
};

/// Most groups a user can be in. `Entra ID` sends up to 200. Users in more are
/// refused, because the group that gives their role could be left out.
const MAX_GROUPS: usize = 1000;

/// What the audit records of a sign-in name as its target.
const TARGET: &str = "POST /enroll/callback/oidc";

type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// A sign-in that waits for the provider's answer.
#[derive(Debug, Clone)]
pub struct StoredFlow {
    /// What the answer must match.
    pub login: PendingLogin,
    /// When the user accepted the banner.
    pub banner_accepted_at: DateTime<Utc>,
}

/// Remembers sign-ins between the redirect and the provider's answer.
///
/// `browser` is a hash of the browser's cookie.
pub trait LoginFlowStore: Send + Sync {
    /// Remember a sign-in for ten minutes.
    fn put<'a>(
        &'a self,
        browser: &'a [u8],
        login: &'a PendingLogin,
    ) -> BoxFuture<'a, Result<(), sqlx::Error>>;

    /// Remove and return the sign-in this browser started with `state`. A
    /// second call finds nothing, which is what stops replays.
    fn take<'a>(
        &'a self,
        browser: &'a [u8],
        state: &'a str,
    ) -> BoxFuture<'a, Result<Option<StoredFlow>, sqlx::Error>>;
}

/// `PostgreSQL` store, shared by all replicas.
pub struct PgLoginFlowStore(PgPool);

impl PgLoginFlowStore {
    /// Use the `login_flows` table behind `pool`.
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self(pool)
    }
}

impl LoginFlowStore for PgLoginFlowStore {
    fn put<'a>(
        &'a self,
        browser: &'a [u8],
        login: &'a PendingLogin,
    ) -> BoxFuture<'a, Result<(), sqlx::Error>> {
        Box::pin(async move {
            sqlx::query("DELETE FROM login_flows WHERE expires_at < NOW()")
                .execute(&self.0)
                .await?;
            sqlx::query(
                "INSERT INTO login_flows (browser_hash, state, nonce, pkce_verifier, expires_at) \
                 VALUES ($1, $2, $3, $4, NOW() + make_interval(secs => $5))",
            )
            .bind(browser)
            .bind(&login.state)
            .bind(&login.nonce)
            .bind(login.pkce_verifier.expose_secret())
            .bind(f64::from(FLOW_TTL_SECS))
            .execute(&self.0)
            .await?;
            Ok(())
        })
    }

    fn take<'a>(
        &'a self,
        browser: &'a [u8],
        state: &'a str,
    ) -> BoxFuture<'a, Result<Option<StoredFlow>, sqlx::Error>> {
        Box::pin(async move {
            let row: Option<(String, String, String, DateTime<Utc>)> = sqlx::query_as(
                "DELETE FROM login_flows \
                 WHERE browser_hash = $1 AND state = $2 AND expires_at >= NOW() \
                 RETURNING state, nonce, pkce_verifier, banner_accepted_at",
            )
            .bind(browser)
            .bind(state)
            .fetch_optional(&self.0)
            .await?;
            Ok(
                row.map(|(state, nonce, verifier, banner_accepted_at)| StoredFlow {
                    login: PendingLogin {
                        state,
                        nonce,
                        pkce_verifier: verifier.into(),
                    },
                    banner_accepted_at,
                }),
            )
        })
    }
}

/// Everything needed to sign users in.
pub struct LoginService {
    oidc: OidcClient,
    edipi_claim: String,
    flows: Arc<dyn LoginFlowStore>,
    users: Arc<dyn UserRepository>,
    provisioning: ProvisioningConfig,
    signing_keys: JwtKeyPair,
    jwt: JwtConfig,
    audit: Arc<dyn AuditSink>,
    starts: RateLimiter,
    /// For answers that belong to no sign-in, which cost nothing to send.
    stray_records: RateLimiter,
    /// For answers that do, so that the former cannot hide them.
    failure_records: RateLimiter,
    failures_not_stored: AtomicU64,
    trusted_proxies: Arc<[IpNet]>,
    banner: BannerConfig,
}

impl std::fmt::Debug for LoginService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginService")
            .field("oidc", &self.oidc)
            .finish_non_exhaustive()
    }
}

impl LoginService {
    /// Create the service from the gateway's settings. Returns `None` when no
    /// identity provider is configured.
    ///
    /// # Errors
    ///
    /// Returns an error if the settings are unusable, or if the signing key
    /// cannot be read or does not belong to the public key that verifies
    /// tokens.
    pub fn from_config(
        config: &GatewayConfig,
        flows: Arc<dyn LoginFlowStore>,
        users: Arc<dyn UserRepository>,
        audit: Arc<dyn AuditSink>,
    ) -> Result<Option<Self>, Box<dyn std::error::Error + Send + Sync>> {
        let Some(login) = &config.login else {
            return Ok(None);
        };
        // Details of an `AuthError` are only in its `Debug` output.
        let explain = |e: pf_auth::AuthError| format!("OIDC sign-in: {e:?}");

        let private_key: SecretString = std::fs::read_to_string(&login.signing_key_path)
            .map_err(|e| {
                format!(
                    "cannot read the token signing key {}: {e}",
                    login.signing_key_path.display()
                )
            })?
            .into();
        let signing_keys =
            JwtKeyPair::from_p384_pem(&private_key, config.jwt.public_key_pem.as_bytes())
                .map_err(explain)?;

        Ok(Some(Self {
            oidc: OidcClient::new(login.oidc.clone()).map_err(explain)?,
            edipi_claim: login.oidc.edipi_claim.clone(),
            flows,
            users,
            provisioning: ProvisioningConfig {
                role_mappings: login.role_mappings.clone(),
                max_groups_per_user: MAX_GROUPS,
                ..ProvisioningConfig::default()
            },
            signing_keys,
            jwt: JwtConfig {
                issuer: config.jwt.issuer.clone(),
                audience: config.jwt.audience.clone(),
                session_ttl: login.session_ttl,
                ..JwtConfig::default()
            },
            audit,
            starts: RateLimiter::new(STARTS),
            stray_records: RateLimiter::new(FAILURE_RECORDS),
            failure_records: RateLimiter::new(FAILURE_RECORDS),
            failures_not_stored: AtomicU64::new(0),
            trusted_proxies: config.trusted_proxies.as_slice().into(),
            banner: BannerConfig::default(),
        }))
    }
}

/// The sign-in routes, to be mounted under `/enroll`.
pub fn login_routes(service: Arc<LoginService>) -> Router {
    Router::new()
        .route("/banner", get(banner))
        .route("/login", post(start))
        .route("/callback/oidc", post(callback))
        .route("/logout", get(logout))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .with_state(service)
}

/// `GET /enroll/banner` — the notice to show before the user signs in.
///
/// **NIST 800-53 Rev 5:** AC-8 — System Use Notification
async fn banner(State(service): State<Arc<LoginService>>) -> Json<BannerConfig> {
    Json(service.banner.clone())
}

#[derive(Debug, Deserialize)]
struct StartRequest {
    /// The user accepted the banner.
    banner_accepted: bool,
}

#[derive(Debug, Serialize)]
struct StartResponse {
    /// Where to send the browser.
    redirect_url: String,
}

/// `POST /enroll/login` — start a sign-in.
///
/// **NIST 800-53 Rev 5:** AC-8 — System Use Notification, IA-8
async fn start(State(service): State<Arc<LoginService>>, req: Request<Body>) -> Response {
    let request_id = request_id(&req);
    let client = client_ip(&req, &service.trusted_proxies);
    if let RateLimitResult::Limited { retry_after_secs } = service.starts.check_ip(client) {
        return ApiError::too_many_requests(request_id, retry_after_secs).into_response();
    }
    let Json(body) = match Json::<StartRequest>::from_request(req, &()).await {
        Ok(body) => body,
        Err(rejection) => return rejection.into_response(),
    };
    if !body.banner_accepted {
        return ApiError::bad_request(request_id, "the banner must be accepted").into_response();
    }

    let (redirect_url, pending) = match service.oidc.begin().await {
        Ok(started) => started,
        Err(e) => {
            tracing::error!(%request_id, error = ?e, "cannot start a sign-in");
            return ApiError::service_unavailable(request_id).into_response();
        }
    };
    let secret = match pf_common::crypto::random_bytes(32) {
        Ok(bytes) => URL_SAFE_NO_PAD.encode(bytes),
        Err(e) => return ApiError::internal(request_id, e).into_response(),
    };
    if let Err(e) = service.flows.put(&browser_hash(&secret), &pending).await {
        tracing::error!(%request_id, error = %e, "cannot store a sign-in");
        return ApiError::service_unavailable(request_id).into_response();
    }

    let body = StartResponse {
        redirect_url: redirect_url.into(),
    };
    with_cookie(
        Json(body).into_response(),
        &pending.state,
        &secret,
        FLOW_TTL_SECS,
    )
}

#[derive(Serialize)]
struct SessionResponse {
    access_token: String,
    token_type: &'static str,
    expires_in: u64,
}

/// Facts about the request that every audit record of a sign-in carries.
#[derive(Clone, Copy)]
struct Attempt {
    source_ip: IpAddr,
    request_id: Uuid,
    correlation: AuditCorrelation,
}

/// Why a sign-in was refused.
struct Refusal {
    /// The user, once the provider has vouched for them.
    actor: Option<Edipi>,
    /// The answer belongs to no sign-in that was started here.
    stray: bool,
    reason: &'static str,
    status: StatusCode,
}

impl Refusal {
    fn new(reason: &'static str, status: StatusCode) -> Self {
        Self {
            actor: None,
            stray: false,
            reason,
            status,
        }
    }

    fn stray(reason: &'static str) -> Self {
        Self {
            stray: true,
            ..Self::new(reason, StatusCode::UNAUTHORIZED)
        }
    }

    fn of(self, actor: &Edipi) -> Self {
        Self {
            actor: Some(actor.clone()),
            ..self
        }
    }
}

/// `POST /enroll/callback/oidc` — finish a sign-in.
///
/// **NIST 800-53 Rev 5:** IA-2, IA-8, AC-2, AU-2
async fn callback(State(service): State<Arc<LoginService>>, req: Request<Body>) -> Response {
    let attempt = Attempt {
        source_ip: client_ip(&req, &service.trusted_proxies),
        request_id: request_id(&req),
        correlation: req
            .extensions()
            .get::<AuditCorrelation>()
            .copied()
            .unwrap_or_default(),
    };
    let (parts, body) = req.into_parts();
    let req = Request::from_parts(parts.clone(), body);
    let Json(answer) = match Json::<OidcCallback>::from_request(req, &()).await {
        Ok(answer) => answer,
        Err(rejection) => return rejection.into_response(),
    };

    let browser = cookie(&parts.headers, &answer.state).map(browser_hash);
    let started_here = browser.is_some();

    let mut response = match service.sign_in(attempt, browser, &answer).await {
        Ok(session) => Json(session).into_response(),
        Err(refusal) => {
            let status = refusal.status;
            service.record_failure(attempt, refusal).await;
            match status {
                StatusCode::FORBIDDEN => ApiError::forbidden(attempt.request_id),
                StatusCode::SERVICE_UNAVAILABLE => {
                    ApiError::service_unavailable(attempt.request_id)
                }
                _ => ApiError::unauthorized(attempt.request_id),
            }
            .into_response()
        }
    };
    if started_here {
        // The state is the name of a cookie that the browser sent, so it cannot
        // add attributes to this one.
        return with_cookie(response, &answer.state, "", 0);
    }
    no_store(&mut response);
    response
}

#[derive(Serialize)]
struct LogoutResponse {
    /// Where to send the browser, or `null` if the provider offers no sign-out.
    redirect_url: Option<String>,
}

/// `GET /enroll/logout` — where the user can sign out at the provider.
///
/// Public, because the web application ends its own session first. The answer
/// depends on nothing in the request, so nobody can choose where it leads.
///
/// **NIST 800-53 Rev 5:** AC-12 — Session Termination
async fn logout(State(service): State<Arc<LoginService>>, req: Request<Body>) -> Response {
    let request_id = request_id(&req);
    let mut response = match service.oidc.end_session_url().await {
        Ok(url) => Json(LogoutResponse {
            redirect_url: url.map(Into::into),
        })
        .into_response(),
        Err(e) => {
            tracing::error!(%request_id, error = ?e, "cannot start a sign-out at the provider");
            ApiError::service_unavailable(request_id).into_response()
        }
    };
    no_store(&mut response);
    response
}

impl LoginService {
    async fn sign_in(
        &self,
        attempt: Attempt,
        browser: Option<Vec<u8>>,
        answer: &OidcCallback,
    ) -> Result<SessionResponse, Refusal> {
        const DENIED: StatusCode = StatusCode::UNAUTHORIZED;
        const UNAVAILABLE: StatusCode = StatusCode::SERVICE_UNAVAILABLE;
        let request_id = attempt.request_id;

        let browser = browser.ok_or(Refusal::stray("no_sign_in_started"))?;
        let flow = self
            .flows
            .take(&browser, &answer.state)
            .await
            .map_err(|e| {
                tracing::error!(%request_id, error = %e, "cannot read a sign-in");
                Refusal::new("store_unavailable", UNAVAILABLE)
            })?
            // Unknown, expired, already used, or started by another browser.
            .ok_or(Refusal::stray("unknown_sign_in"))?;

        let claims = self.oidc.finish(answer, &flow.login).await.map_err(|e| {
            tracing::warn!(%request_id, error = ?e, "sign-in refused");
            let status = match e {
                OidcError::Unavailable(_) => UNAVAILABLE,
                _ => DENIED,
            };
            Refusal::new(e.reason(), status)
        })?;
        let claims = normalize_oidc_claims(claims.as_json(), &self.edipi_claim).map_err(|e| {
            tracing::warn!(%request_id, error = ?e, "the provider's claims cannot be used");
            Refusal::new("unusable_claims", DENIED)
        })?;
        // The error quotes the value, so it is not logged.
        let edipi =
            Edipi::new(&claims.edipi_raw).map_err(|_| Refusal::new("invalid_edipi", DENIED))?;

        let plan = self
            .update_account(attempt, &claims)
            .await
            .map_err(|refusal| refusal.of(&edipi))?;
        let user = plan.user();
        let roles: Vec<String> = user.roles.iter().map(role_to_string).collect();

        let access_token = issue_token(
            &self.jwt,
            &self.signing_keys,
            &edipi,
            &roles,
            TokenScope::Session,
            None,
        )
        .map_err(|e| {
            tracing::error!(%request_id, error = ?e, "cannot issue a session token");
            Refusal::new("token_not_issued", UNAVAILABLE).of(&edipi)
        })?;

        let mut facts = Map::new();
        facts.insert("roles".into(), roles.into());
        facts.insert(
            "banner_accepted_at".into(),
            flow.banner_accepted_at.to_rfc3339().into(),
        );
        // AU-5: nobody gets a session that is not on record.
        self.record_required(attempt, &edipi, EventKind::AuthSuccess, "completed", facts)
            .await
            .map_err(|refusal| refusal.of(&edipi))?;

        Ok(SessionResponse {
            access_token,
            token_type: "Bearer",
            expires_in: self.jwt.session_ttl.as_secs(),
        })
    }

    /// Create the account or bring it up to date. The change is on record
    /// before it is made.
    async fn update_account(
        &self,
        attempt: Attempt,
        claims: &pf_user_provisioning::NormalizedClaims,
    ) -> Result<LoginPlan, Refusal> {
        let request_id = attempt.request_id;
        let refuse = |e: ProvisioningError| match e {
            ProvisioningError::AccountSuspended => {
                Refusal::new("account_suspended", StatusCode::FORBIDDEN)
            }
            ProvisioningError::Repository { .. } | ProvisioningError::Conflict => {
                tracing::error!(%request_id, error = ?e, "cannot update the account");
                Refusal::new("account_store_unavailable", StatusCode::SERVICE_UNAVAILABLE)
            }
            _ => Refusal::new("unusable_claims", StatusCode::UNAUTHORIZED),
        };

        let mut retried = false;
        loop {
            let plan =
                plan_login(&self.provisioning, self.users.as_ref(), claims).map_err(refuse)?;
            self.record_change(attempt, &plan).await?;
            match apply_login(self.users.as_ref(), &plan) {
                Ok(()) => return Ok(plan),
                // Another request changed the account since it was read.
                Err(ProvisioningError::Conflict) if !retried => retried = true,
                Err(e) => return Err(refuse(e)),
            }
        }
    }

    /// Record that an account is about to be created or given other roles or
    /// another site. The site decides which administrators see the user.
    ///
    /// **NIST 800-53 Rev 5:** AC-2(4) — Automated Audit Actions
    async fn record_change(&self, attempt: Attempt, plan: &LoginPlan) -> Result<(), Refusal> {
        let names = |roles: &[Role]| roles.iter().map(role_to_string).collect::<Vec<_>>();
        let user = plan.user();
        let mut facts = Map::new();
        facts.insert("roles".into(), names(&user.roles).into());
        facts.insert("site".into(), user.site_id.clone().into());
        let kind = match plan {
            LoginPlan::Create(_) => EventKind::UserCreated,
            LoginPlan::Update {
                previous_roles,
                previous_site,
                ..
            } => {
                let new_site = *previous_site != user.site_id;
                if new_site {
                    facts.insert("previous_site".into(), previous_site.clone().into());
                }
                if *previous_roles != user.roles {
                    facts.insert("previous_roles".into(), names(previous_roles).into());
                    EventKind::RoleChanged
                } else if new_site {
                    EventKind::UserUpdated
                } else {
                    return Ok(());
                }
            }
        };
        self.record_required(attempt, &user.edipi, kind, "requested", facts)
            .await
    }

    async fn record_required(
        &self,
        attempt: Attempt,
        actor: &Edipi,
        action: EventKind,
        phase: &str,
        facts: Map<String, Value>,
    ) -> Result<(), Refusal> {
        let event = attempt.event(Some(actor.clone()), action, Outcome::Success, phase, facts);
        self.audit.record_required(event).await.map_err(|e| {
            tracing::error!(
                request_id = %attempt.request_id,
                error = %e,
                "AU-5: sign-in refused because it could not be audited"
            );
            Refusal::new("audit_unavailable", StatusCode::SERVICE_UNAVAILABLE)
        })
    }

    /// Record a failed sign-in.
    ///
    /// **NIST 800-53 Rev 5:** AU-2 — Event Logging, AC-7 — Unsuccessful Logon
    /// Attempts
    async fn record_failure(&self, attempt: Attempt, refusal: Refusal) {
        tracing::warn!(
            request_id = %attempt.request_id,
            client_ip = %attempt.source_ip,
            reason = refusal.reason,
            "sign-in failed"
        );
        let records = if refusal.stray {
            &self.stray_records
        } else {
            &self.failure_records
        };
        if refusal.actor.is_none()
            && records.check_ip(attempt.source_ip) != RateLimitResult::Allowed
        {
            self.failures_not_stored.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let mut facts = Map::new();
        facts.insert("reason".into(), refusal.reason.into());
        let not_stored = self.failures_not_stored.swap(0, Ordering::Relaxed);
        if not_stored > 0 {
            facts.insert("earlier_failures_not_stored".into(), json!(not_stored));
        }
        let event = attempt.event(
            refusal.actor,
            EventKind::AuthFailure,
            Outcome::Failure,
            "completed",
            facts,
        );
        self.audit.record(event).await;
    }
}

impl Attempt {
    fn event(
        self,
        actor: Option<Edipi>,
        action: EventKind,
        outcome: Outcome,
        phase: &str,
        facts: Map<String, Value>,
    ) -> AuditEvent {
        AuditEvent {
            id: Uuid::now_v7(),
            timestamp: Utc::now(),
            actor,
            action,
            target: TARGET.to_string(),
            outcome,
            source_ip: self.source_ip,
            nist_control: None,
            payload: event_payload(facts, phase, self.request_id, self.correlation),
        }
    }
}

/// The store sees only a hash, so its contents cannot be used as cookies.
fn browser_hash(cookie: &str) -> Vec<u8> {
    pf_common::crypto::sha384(cookie.as_bytes())
}

/// The value of the cookie that [`start`] set for the sign-in `state`.
fn cookie<'a>(headers: &'a HeaderMap, state: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find_map(|(name, value)| {
            (name.strip_prefix(COOKIE_PREFIX) == Some(state) && !value.is_empty()).then_some(value)
        })
}

/// Set the cookie of the sign-in `state`, or remove it when `max_age` is 0, and
/// keep the response out of every cache.
fn with_cookie(mut response: Response, state: &str, value: &str, max_age: u32) -> Response {
    let cookie = format!(
        "{COOKIE_PREFIX}{state}={value}; Path=/; Max-Age={max_age}; Secure; HttpOnly; SameSite=Strict"
    );
    if let Ok(cookie) = HeaderValue::from_str(&cookie) {
        response.headers_mut().insert(header::SET_COOKIE, cookie);
    }
    no_store(&mut response);
    response
}

fn no_store(response: &mut Response) {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
}
