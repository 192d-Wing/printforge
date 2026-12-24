// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 PrintForge Contributors

//! Rate-limit and audit middleware, installed by
//! [`build_router`](crate::router::build_router).
//!
//! **NIST 800-53 Rev 5:** AC-17 (Remote Access), SC-5 (`DoS` Protection),
//! AU-2 / AU-3 / AU-12 (Audit).

use std::sync::Arc;
use std::time::Instant;

use axum::body::Body;
use axum::extract::{FromRequestParts, MatchedPath, OriginalUri, State};
use axum::http::{HeaderValue, Method, Request, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use ipnet::IpNet;
use pf_auth::{ActorSlot, AuditDetails, RequireAuth};
use pf_common::audit::{AuditEvent, EventKind, Outcome};
use tracing::Instrument;
use uuid::Uuid;

use crate::middleware::audit::{AuditSink, RequestAuditEntry};
use crate::middleware::client_ip::client_ip;
use crate::middleware::rate_limit::{RateLimitResult, RateLimiter};
use crate::middleware::request_id::REQUEST_ID_HEADER;
use crate::routes::session::SIGN_OUT_PATH;
use crate::server::AppState;

/// Logged in place of the path when no route matched.
const UNMATCHED: &str = "<unmatched>";

/// Longest target the audit store accepts, in bytes.
const MAX_AUDIT_TARGET: usize = 1024;

/// State for [`rate_limit_mw`].
#[derive(Debug, Clone)]
pub struct RateLimitState {
    /// Per-client-IP bucket.
    pub per_ip: Arc<RateLimiter>,
    /// Peers whose `X-Forwarded-For` is believed.
    pub trusted_proxies: Arc<[IpNet]>,
}

/// Enforces the per-IP rate limit.
///
/// Returns 429 with a `Retry-After` header, without calling the handler, when
/// the caller's bucket is empty. The per-user limit is not enforced here: this
/// runs before the token is verified.
///
/// **NIST 800-53 Rev 5:** SC-5 — Denial-of-Service Protection
pub async fn rate_limit_mw(
    State(state): State<RateLimitState>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let ip = client_ip(&req, &state.trusted_proxies);
    match state.per_ip.check_ip(ip) {
        RateLimitResult::Allowed => next.run(req).await,
        RateLimitResult::Limited { retry_after_secs } => {
            tracing::warn!(client_ip = %ip, retry_after_secs, "rate limit exceeded");
            let mut response = (StatusCode::TOO_MANY_REQUESTS, "rate limited").into_response();
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from(retry_after_secs));
            response
        }
    }
}

/// State for [`audit_mw`].
#[derive(Clone)]
pub struct AuditState {
    /// Audit store. `None` leaves only the operational log.
    pub sink: Option<Arc<dyn AuditSink>>,
    /// Peers whose `X-Forwarded-For` is believed.
    pub trusted_proxies: Arc<[IpNet]>,
}

/// Records every request in the operational log, and every authenticated API
/// request in the append-only audit store.
///
/// The two records differ on purpose. The audit store names the caller and the
/// exact resource. The log gets the route template and a redacted actor,
/// because paths such as `/users/{edipi}` contain personal data.
///
/// The handler and the audit write run in their own task, so a client that
/// disconnects early cannot make a change and leave no record of it.
///
/// **NIST 800-53 Rev 5:** AU-2, AU-3, AU-12 — Audit Record Generation
pub async fn audit_mw(
    State(state): State<AuditState>,
    mut req: Request<Body>,
    next: Next,
) -> Response {
    let actor = ActorSlot::default();
    let details = AuditDetails::default();
    let correlation = AuditCorrelation::default();
    req.extensions_mut().insert(correlation);
    req.extensions_mut().insert(actor.clone());
    req.extensions_mut().insert(details.clone());

    let task = async move {
        let start = Instant::now();
        let timestamp = Utc::now();
        let method = req.method().clone();
        let route = route_template(&req).to_owned();
        let path = req.uri().path().to_owned();
        let source_ip = client_ip(&req, &state.trusted_proxies);
        let user_agent = header_value(&req, header::USER_AGENT.as_str()).map(String::from);
        let request_id = request_id(&req);

        let response = next.run(req).await;
        let status = response.status();

        RequestAuditEntry {
            request_id,
            timestamp,
            actor: actor.get().cloned(),
            method: method.to_string(),
            path: route.clone(),
            source_ip,
            status_code: status.as_u16(),
            duration_ms: start.elapsed().as_millis().try_into().unwrap_or(u64::MAX),
            user_agent,
        }
        .emit();

        if let (Some(sink), Some(actor)) = (state.sink, actor.get()) {
            let mut payload =
                event_payload(details.snapshot(), "completed", request_id, correlation);
            payload.insert("status".into(), status.as_u16().into());
            sink.record(AuditEvent {
                id: Uuid::now_v7(),
                timestamp,
                actor: Some(actor.clone()),
                action: event_kind(&method, &route, status),
                target: audit_target(&method, &path),
                outcome: if status.is_client_error() || status.is_server_error() {
                    Outcome::Failure
                } else {
                    Outcome::Success
                },
                source_ip,
                nist_control: None,
                payload,
            })
            .await;
        }

        response
    };

    tokio::spawn(task.in_current_span())
        .await
        .unwrap_or_else(|e| {
            tracing::error!(error = %e, "request task failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        })
}

/// State for [`audit_intent_mw`].
#[derive(Clone)]
pub struct AuditIntentState {
    /// Application state, used to authenticate the caller.
    pub app: AppState,
    /// Peers whose `X-Forwarded-For` is believed.
    pub trusted_proxies: Arc<[IpNet]>,
}

/// Stores a record of every authenticated request that may change data before
/// its handler runs, and refuses the request when that fails.
///
/// The record says who asked for what. [`audit_mw`] adds the outcome under the
/// same correlation ID, so a request whose outcome could not be stored still
/// leaves this one behind.
///
/// Unauthenticated requests are rejected here, as the handler would do.
///
/// **NIST 800-53 Rev 5:** AU-5, AU-12 — Audit Record Generation
pub async fn audit_intent_mw(
    State(state): State<AuditIntentState>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let Some(sink) = state.app.audit_sink.clone() else {
        return next.run(req).await;
    };
    if req.method().is_safe() {
        return next.run(req).await;
    }

    let source_ip = client_ip(&req, &state.trusted_proxies);
    let request_id = request_id(&req);
    let (mut parts, body) = req.into_parts();
    let RequireAuth(identity) = match RequireAuth::from_request_parts(&mut parts, &state.app).await
    {
        Ok(auth) => auth,
        // Also covers an account lookup that failed: calling the handler
        // could then succeed without a record.
        Err(rejection) => return rejection.into_response(),
    };

    // Nesting strips the prefix from the URI; the outcome record has it.
    let path = parts
        .extensions
        .get::<OriginalUri>()
        .map_or(parts.uri.path(), |uri| uri.path());
    let correlation = parts.extensions.get::<AuditCorrelation>().copied();
    let event = AuditEvent {
        id: Uuid::now_v7(),
        timestamp: Utc::now(),
        actor: Some(identity.edipi),
        action: EventKind::AuthSuccess,
        target: audit_target(&parts.method, path),
        outcome: Outcome::Success,
        source_ip,
        nist_control: None,
        payload: event_payload(
            serde_json::Map::new(),
            "requested",
            request_id,
            correlation.unwrap_or_default(),
        ),
    };
    if let Err(e) = sink.record_required(event).await {
        tracing::error!(error = %e, "AU-5: request refused because it could not be audited");
        return (StatusCode::SERVICE_UNAVAILABLE, "service unavailable").into_response();
    }

    next.run(Request::from_parts(parts, body)).await
}

/// Links the two records of one request. Generated here, because the request
/// ID may be chosen by the client and repeated.
#[derive(Debug, Clone, Copy)]
pub(crate) struct AuditCorrelation(Uuid);

impl Default for AuditCorrelation {
    fn default() -> Self {
        Self(Uuid::now_v7())
    }
}

/// Adds the fields common to both records of a request to `payload`.
pub(crate) fn event_payload(
    mut payload: serde_json::Map<String, serde_json::Value>,
    phase: &str,
    request_id: Uuid,
    correlation: AuditCorrelation,
) -> serde_json::Map<String, serde_json::Value> {
    payload.insert("phase".into(), phase.into());
    payload.insert("request_id".into(), request_id.to_string().into());
    payload.insert("correlation_id".into(), correlation.0.to_string().into());
    payload
}

pub(crate) fn request_id(req: &Request<Body>) -> Uuid {
    header_value(req, REQUEST_ID_HEADER)
        .and_then(|s| Uuid::parse_str(s).ok())
        .unwrap_or_else(Uuid::now_v7)
}

fn header_value<'a>(req: &'a Request<Body>, name: &str) -> Option<&'a str> {
    req.headers().get(name).and_then(|v| v.to_str().ok())
}

/// The route pattern for `req`, such as `/api/v1/users/{edipi}`.
pub(crate) fn route_template(req: &Request<Body>) -> &str {
    req.extensions()
        .get::<MatchedPath>()
        .map_or(UNMATCHED, MatchedPath::as_str)
}

/// Chooses the catalog entry that best describes a request.
///
/// Requests without a more specific entry are recorded as the access decision
/// they represent.
fn event_kind(method: &Method, route: &str, status: StatusCode) -> EventKind {
    let route = route.trim_end_matches('/');
    if *method == Method::PATCH && route.ends_with("/users/{edipi}/roles") {
        EventKind::RoleChanged
    } else if *method == Method::POST && route.ends_with("/users/{edipi}/suspend") {
        EventKind::UserSuspended
    } else if *method == Method::POST && route == "/api/v1/jobs" {
        EventKind::JobSubmitted
    } else if *method == Method::POST && route == "/api/v1/jobs/{id}/release" {
        EventKind::JobReleased
    } else if *method == Method::DELETE && route == "/api/v1/jobs/{id}" {
        EventKind::JobPurged
    } else if *method == Method::POST && route == SIGN_OUT_PATH {
        EventKind::SignedOut
    } else if route == "/api/v1/accounting/reports/chargeback" {
        EventKind::ChargebackGenerated
    } else if status == StatusCode::FORBIDDEN {
        EventKind::PolicyDeny
    } else {
        EventKind::PolicyAllow
    }
}

/// Builds the audit target from the method and the path, without the query
/// string, cut to the length the store accepts.
fn audit_target(method: &Method, path: &str) -> String {
    let mut target = format!("{method} {path}");
    if target.len() > MAX_AUDIT_TARGET {
        let mut end = MAX_AUDIT_TARGET;
        while !target.is_char_boundary(end) {
            end -= 1;
        }
        target.truncate(end);
    }
    target
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn role_change_is_recorded_as_such_even_when_denied() {
        let route = "/api/v1/admin/users/{edipi}/roles";
        for status in [StatusCode::OK, StatusCode::FORBIDDEN] {
            assert_eq!(
                event_kind(&Method::PATCH, route, status),
                EventKind::RoleChanged
            );
        }
    }

    #[test]
    fn other_requests_are_recorded_as_access_decisions() {
        let route = "/api/v1/audit/events";
        assert_eq!(
            event_kind(&Method::GET, route, StatusCode::OK),
            EventKind::PolicyAllow
        );
        assert_eq!(
            event_kind(&Method::GET, route, StatusCode::FORBIDDEN),
            EventKind::PolicyDeny
        );
    }

    #[test]
    fn collection_route_matches_with_trailing_slash() {
        assert_eq!(
            event_kind(&Method::POST, "/api/v1/jobs/", StatusCode::OK),
            EventKind::JobSubmitted
        );
    }

    #[test]
    fn long_target_is_cut_to_the_store_limit() {
        let target = audit_target(&Method::GET, &format!("/{}", "é".repeat(2000)));
        assert!(target.len() <= MAX_AUDIT_TARGET);
        assert!(target.starts_with("GET /é"));
    }
}
