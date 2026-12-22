// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 PrintForge Contributors

//! Audit routes: query audit events and export NIST compliance evidence.
//!
//! **NIST 800-53 Rev 5:** AU-6 — Audit Record Review,
//! AC-3 — Access Enforcement (auditor role required).

use axum::extract::{Query, State};
use axum::routing::get;
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use pf_common::audit::EventKind;
use pf_common::identity::Edipi;

use crate::error::ApiError;
use crate::middleware::auth::{RequireAuth, is_auditor};
use crate::server::AppState;

// ---------------------------------------------------------------------------
// Request / Response types
// ---------------------------------------------------------------------------

/// Query parameters for searching audit events.
#[derive(Debug, Deserialize)]
pub struct AuditEventsQuery {
    /// Filter by actor EDIPI.
    pub actor: Option<String>,
    /// Filter by event action type.
    pub action: Option<String>,
    /// Start of time range (inclusive).
    pub from: Option<DateTime<Utc>>,
    /// End of time range (inclusive).
    pub to: Option<DateTime<Utc>>,
    /// Maximum number of results (default 100).
    pub limit: Option<u32>,
    /// Pagination offset.
    pub offset: Option<u32>,
}

/// A single audit event in a query response.
#[derive(Debug, Serialize)]
pub struct AuditEventSummary {
    /// Event identifier.
    pub id: Uuid,
    /// When the event occurred.
    pub timestamp: DateTime<Utc>,
    /// The actor's EDIPI. `null` for a failed sign-in of an unknown user.
    pub actor: Option<String>,
    /// The action performed.
    pub action: String,
    /// The target resource.
    pub target: String,
    /// Whether the action succeeded.
    pub success: bool,
    /// Source IP address.
    pub source_ip: String,
    /// Facts specific to the event, such as the roles a change replaced.
    pub details: serde_json::Map<String, serde_json::Value>,
}

/// Response for listing audit events.
#[derive(Debug, Serialize)]
pub struct ListAuditEventsResponse {
    /// Matching audit events.
    pub events: Vec<AuditEventSummary>,
    /// Total count for pagination.
    pub total: u64,
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

/// Build the `/audit` router.
///
/// All routes require the `Auditor` role.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/events", get(list_audit_events))
        .route("/nist-evidence", get(export_nist_evidence))
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

/// Query audit events.
///
/// **NIST 800-53 Rev 5:** AU-6 — Audit Record Review, AC-3 — Access Enforcement.
///
/// # Errors
///
/// Returns `ApiError::forbidden` if the caller does not hold the `Auditor` role.
async fn list_audit_events(
    State(state): State<AppState>,
    RequireAuth(identity): RequireAuth,
    Query(params): Query<AuditEventsQuery>,
) -> Result<Json<ListAuditEventsResponse>, ApiError> {
    if !is_auditor(&identity) {
        return Err(ApiError::forbidden(Uuid::now_v7()));
    }

    let svc = state
        .audit_service
        .as_ref()
        .ok_or_else(|| ApiError::service_unavailable(Uuid::now_v7()))?;

    // A filter that cannot be applied is an error; ignoring it would return
    // events the caller did not ask for.
    let actor = params
        .actor
        .as_deref()
        .map(Edipi::new)
        .transpose()
        .map_err(|_| ApiError::bad_request(Uuid::now_v7(), "invalid actor filter"))?;
    let actions = params
        .action
        .map(|a| serde_json::from_value::<EventKind>(serde_json::Value::String(a)))
        .transpose()
        .map_err(|_| ApiError::bad_request(Uuid::now_v7(), "unknown action filter"))?
        .map(|a| vec![a]);

    let query = pf_audit::AuditQuery {
        actor,
        actions,
        from: params.from,
        to: params.to,
        limit: params.limit,
        offset: params.offset,
        ..Default::default()
    };

    let (events, total) = svc.query_events(query).await.map_err(|e| match e {
        pf_audit::AuditError::InvalidQuery { .. } => {
            ApiError::bad_request(Uuid::now_v7(), e.to_string())
        }
        other => ApiError::internal(Uuid::now_v7(), other),
    })?;

    let summaries = events
        .into_iter()
        .map(|e| AuditEventSummary {
            id: e.id,
            timestamp: e.timestamp,
            actor: e.actor.as_ref().map(|a| a.as_str().to_string()),
            action: format!("{:?}", e.action),
            target: e.target,
            success: e.outcome == pf_common::audit::Outcome::Success,
            source_ip: e.source_ip.to_string(),
            details: e.payload,
        })
        .collect();

    Ok(Json(ListAuditEventsResponse {
        events: summaries,
        total,
    }))
}

/// Export NIST 800-53 compliance evidence for eMASS artifacts.
///
/// Not implemented. `pf-audit` can assemble a report, but it matches no
/// events for a control family and describes controls that are still
/// placeholders, so its output must not reach an assessor.
///
/// **NIST 800-53 Rev 5:** AU-6 — Audit Record Review, AC-3 — Access Enforcement.
///
/// # Errors
///
/// Returns `ApiError::forbidden` if the caller does not hold the `Auditor`
/// role, and `ApiError::not_implemented` otherwise.
async fn export_nist_evidence(RequireAuth(identity): RequireAuth) -> Result<(), ApiError> {
    if !is_auditor(&identity) {
        return Err(ApiError::forbidden(Uuid::now_v7()));
    }
    Err(ApiError::not_implemented(Uuid::now_v7()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_events_query_defaults() {
        let json = "{}";
        let query: AuditEventsQuery = serde_json::from_str(json).unwrap();
        assert!(query.actor.is_none());
        assert!(query.action.is_none());
    }
}
