// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 PrintForge Contributors

//! User management route handlers.
//!
//! **NIST 800-53 Rev 5:** AC-2 — Account Management

use axum::extract::{Path, State};
use axum::routing::{get, patch};
use axum::{Json, Router};

use std::collections::HashMap;

use pf_accounting::QuotaStatusResponse;
use pf_auth::middleware::{AuditDetails, RequireAuth};
use pf_common::identity::{Edipi, SiteId};
use pf_common::policy::QuotaStatus;
use pf_user_provisioning::{ProvisionedUser, UserFilter, UserStatus};

use crate::error::AdminUiError;
use crate::scope::{
    derive_scope, derive_write_scope, require_can_change_roles, require_target_site_access,
    scope_to_installations, validate_requested_roles,
};
use crate::state::AdminState;
use crate::user_mgmt::{RoleAssignmentRequest, UserListResponse, UserSummary};

/// Default page size when the client does not specify one.
const DEFAULT_PAGE_SIZE: usize = 25;

/// Longest accepted reason for a role change, in bytes.
const MAX_REASON_LEN: usize = 1024;

/// Build the `/users` router.
pub fn router() -> Router<AdminState> {
    Router::new()
        .route("/", get(list_users))
        .route("/{edipi}/quota", get(get_user_quota))
        .route("/{edipi}/roles", patch(update_roles))
}

/// `GET /users` — List users scoped to the requester's authorized sites.
///
/// Backed by
/// [`UserService::list_users`](pf_user_provisioning::UserService::list_users)
/// with a `UserFilter.site_ids` filter derived from the caller's roles. The
/// quota field is reported as `None` for now — a batched quota lookup is
/// intentionally deferred to a later slice to avoid per-row round trips.
///
/// **NIST 800-53 Rev 5:** AC-2 — Account Management, AC-3 — Access Enforcement
///
/// # Errors
///
/// - `AdminUiError::AccessDenied` if the caller lacks an admin role.
/// - `AdminUiError::ServiceUnavailable` if the user service is not wired.
/// - `AdminUiError::Internal` on underlying user-service failure.
async fn list_users(
    State(state): State<AdminState>,
    RequireAuth(identity): RequireAuth,
) -> Result<Json<UserListResponse>, AdminUiError> {
    let scope = derive_scope(&identity.roles)?;
    let users_svc = state
        .users
        .as_ref()
        .ok_or(AdminUiError::ServiceUnavailable { service: "users" })?;

    let filter = UserFilter {
        status: None,
        site_ids: scope_to_installations(&scope),
    };

    let (page, total_count) = users_svc
        .list_users(&filter, DEFAULT_PAGE_SIZE, 0)
        .map_err(|e| AdminUiError::Internal {
            source: Box::new(e),
        })?;

    // Batched quota enrichment: one round-trip for the whole page, best
    // effort. Missing handle or failure -> blank quotas rather than 503,
    // since the listing is still useful without them.
    let quotas = match state.accounting.as_ref() {
        Some(svc) => {
            let edipis: Vec<Edipi> = page.iter().map(|u| u.edipi.clone()).collect();
            svc.get_quota_status_bulk(edipis)
                .await
                .unwrap_or_else(|err| {
                    tracing::warn!(error = %err, "quota lookup failed; rendering blank quotas");
                    HashMap::new()
                })
        }
        None => HashMap::new(),
    };

    let users = page
        .into_iter()
        .map(|u| to_user_summary(u, &quotas))
        .collect();

    Ok(Json(UserListResponse {
        users,
        total_count,
        page: 1,
        page_size: u32::try_from(DEFAULT_PAGE_SIZE).unwrap_or(25),
    }))
}

/// `PATCH /users/{edipi}/roles` — Update a user's role assignments.
///
/// Site Admins may only update users at their own sites; Fleet Admins may
/// update any user. The scope check happens after the user is fetched so we
/// know their `site_id` before comparing.
///
/// **NIST 800-53 Rev 5:** AC-2 — Account Management, AU-12 — Auditable event.
///
/// # Errors
///
/// - `AdminUiError::AccessDenied` if the caller lacks an admin role.
/// - `AdminUiError::ScopeViolation` if the target user is outside the
///   caller's site scope.
/// - `AdminUiError::NotFound` if no user exists for `edipi`.
/// - `AdminUiError::ServiceUnavailable` if the user service is not wired.
/// - `AdminUiError::Internal` on underlying user-service failure.
async fn update_roles(
    State(state): State<AdminState>,
    RequireAuth(identity): RequireAuth,
    audit: AuditDetails,
    Path(edipi_str): Path<String>,
    Json(request): Json<RoleAssignmentRequest>,
) -> Result<Json<UserSummary>, AdminUiError> {
    let scope = derive_write_scope(&identity.roles)?;
    let users_svc = state
        .users
        .as_ref()
        .ok_or(AdminUiError::ServiceUnavailable { service: "users" })?;

    let edipi = Edipi::new(&edipi_str).map_err(AdminUiError::Validation)?;

    // AC-5: nobody decides on their own privileges.
    if edipi == identity.edipi {
        return Err(AdminUiError::AccessDenied);
    }
    if request.reason.trim().is_empty()
        || request.reason.len() > MAX_REASON_LEN
        || request.reason.contains(char::is_control)
    {
        return Err(AdminUiError::InvalidRequest {
            message: "a single-line reason of at most 1024 bytes is required",
        });
    }
    validate_requested_roles(&request.roles)?;

    // Look up the target's site before applying the update so we can
    // enforce site scope. Fails closed on an unattributed target
    // (site_id = ""): only Fleet Admins may mutate users whose site
    // claim hasn't landed yet — a Site Admin must never reach them.
    let existing = users_svc.get_user(&edipi).map_err(map_user_error)?;
    require_target_site_access(&scope, &existing.site_id)?;

    // Role-ladder check: a caller may not grant a role they themselves
    // don't hold authority over. Site Admins may only grant User or
    // SiteAdmin at their own site; Fleet Admins may grant anything;
    // everyone else is rejected.
    // The same authority is needed to take a role away.
    require_can_change_roles(&identity.roles, &existing.roles, &request.roles)?;

    tracing::info!(
        caller = %identity.edipi,
        target = %edipi,
        role_count = request.roles.len(),
        "role assignment update"
    );
    // The reason is free text, so it goes to the audit store and not the log.
    audit.insert("previous_roles", serde_json::json!(existing.roles));
    audit.insert("requested_roles", serde_json::json!(request.roles));
    audit.insert("reason", request.reason);

    let updated = users_svc
        .update_roles(&edipi, &existing.roles, request.roles)
        .map_err(map_user_error)?;

    // Update responses render without a quota (single-user fetch path); the
    // SPA can refresh the listing or call a per-user quota endpoint if it
    // needs the freshest number.
    Ok(Json(to_user_summary(updated, &HashMap::new())))
}

/// `GET /users/{edipi}/quota` — Return the richer per-user quota status
/// (remaining, burst, period), not surfaced by the listing view.
///
/// Site-scope enforced: a Site Admin may only read quota for users at one
/// of their authorized sites. A user with no quota counter returns 404
/// rather than a sentinel body.
///
/// **NIST 800-53 Rev 5:** AC-3 — Access Enforcement, AU-12 — Quota status
/// queries are auditable.
///
/// # Errors
///
/// - `AdminUiError::AccessDenied` — caller lacks an admin role.
/// - `AdminUiError::ScopeViolation` — target user is outside caller's sites.
/// - `AdminUiError::NotFound` — no such user, or no quota counter for them.
/// - `AdminUiError::ServiceUnavailable` — user or accounting service not wired.
/// - `AdminUiError::Internal` — underlying service failure.
async fn get_user_quota(
    State(state): State<AdminState>,
    RequireAuth(identity): RequireAuth,
    Path(edipi_str): Path<String>,
) -> Result<Json<QuotaStatusResponse>, AdminUiError> {
    let scope = derive_scope(&identity.roles)?;
    let users_svc = state
        .users
        .as_ref()
        .ok_or(AdminUiError::ServiceUnavailable { service: "users" })?;
    let accounting = state
        .accounting
        .as_ref()
        .ok_or(AdminUiError::ServiceUnavailable {
            service: "accounting",
        })?;

    let edipi = Edipi::new(&edipi_str).map_err(AdminUiError::Validation)?;

    // Look up the target first so scope enforcement runs before the quota
    // query. Fails closed on unattributed users — a Site Admin cannot
    // read quota for a user whose site hasn't been assigned yet, only
    // Fleet Admins can.
    let target = users_svc.get_user(&edipi).map_err(map_user_error)?;
    require_target_site_access(&scope, &target.site_id)?;

    let quota = accounting
        .get_quota_status(edipi)
        .await
        .map_err(map_accounting_error)?;

    Ok(Json(quota))
}

/// Map a [`pf_user_provisioning::ProvisioningError`] onto the admin-ui error type.
fn map_user_error(err: pf_user_provisioning::ProvisioningError) -> AdminUiError {
    match err {
        pf_user_provisioning::ProvisioningError::UserNotFound { .. } => AdminUiError::NotFound {
            entity: "user".to_string(),
        },
        pf_user_provisioning::ProvisioningError::Conflict => AdminUiError::Conflict,
        other => AdminUiError::Internal {
            source: Box::new(other),
        },
    }
}

/// Map a [`pf_accounting::AccountingError`] onto the admin-ui error type.
///
/// `CostCenterNotFound` is the repository's "no row found" signal for quota
/// counter lookups; surface it as a 404 rather than a 500.
fn map_accounting_error(err: pf_accounting::AccountingError) -> AdminUiError {
    if matches!(
        err,
        pf_accounting::AccountingError::CostCenterNotFound { .. }
    ) {
        AdminUiError::NotFound {
            entity: "quota".to_string(),
        }
    } else {
        AdminUiError::Internal {
            source: Box::new(err),
        }
    }
}

/// Map a [`ProvisionedUser`] onto the admin-ui wire type, attaching quota
/// from the batched lookup if present. A user without a quota counter row
/// renders as `quota: None` — missing-row is not an error.
fn to_user_summary(
    user: ProvisionedUser,
    quotas: &HashMap<Edipi, QuotaStatusResponse>,
) -> UserSummary {
    let quota = quotas.get(&user.edipi).map(to_quota_status);
    UserSummary {
        user_id: user.edipi.as_str().to_string(),
        display_name: user.display_name,
        organization: user.organization,
        site_id: SiteId(user.site_id),
        roles: user.roles,
        active: user.status == UserStatus::Active,
        quota,
        last_login: user.last_login_at,
        provisioned_at: user.created_at,
    }
}

/// Map a [`QuotaStatusResponse`] onto the pf-common [`QuotaStatus`] wire type.
///
/// Burst / remaining / period fields are dropped here because
/// [`QuotaStatus`] is intentionally narrow for listing views. A dedicated
/// per-user quota endpoint can surface the richer response.
fn to_quota_status(q: &QuotaStatusResponse) -> QuotaStatus {
    QuotaStatus {
        limit: q.page_limit,
        used: q.pages_used,
        color_limit: q.color_page_limit,
        color_used: q.color_pages_used,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use pf_common::identity::Role;
    use pf_user_provisioning::user::{ProvisioningSource, UserPreferences};
    use uuid::Uuid;

    fn sample_provisioned(edipi: &str, site: &str, active: bool) -> ProvisionedUser {
        ProvisionedUser {
            id: Uuid::new_v4(),
            edipi: Edipi::new(edipi).unwrap(),
            display_name: "DOE, JOHN Q.".to_string(),
            organization: "Test Unit".to_string(),
            site_id: site.to_string(),
            roles: vec![Role::User],
            cost_centers: vec![],
            preferences: UserPreferences::default(),
            status: if active {
                UserStatus::Active
            } else {
                UserStatus::Suspended
            },
            provisioning_source: ProvisioningSource::Jit,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            last_login_at: Some(Utc::now()),
        }
    }

    #[test]
    fn to_user_summary_wraps_site_id() {
        let mapped = to_user_summary(
            sample_provisioned("1234567890", "langley", true),
            &HashMap::new(),
        );
        assert_eq!(mapped.site_id, SiteId("langley".to_string()));
        assert_eq!(mapped.user_id, "1234567890");
        assert!(mapped.active);
        assert!(mapped.quota.is_none());
    }

    #[test]
    fn to_user_summary_suspended_user_reports_inactive() {
        let mapped = to_user_summary(
            sample_provisioned("1234567890", "langley", false),
            &HashMap::new(),
        );
        assert!(!mapped.active);
    }

    #[test]
    fn to_user_summary_attaches_quota_when_present() {
        use chrono::Utc;
        let edipi = Edipi::new("1234567890").unwrap();
        let mut quotas = HashMap::new();
        quotas.insert(
            edipi.clone(),
            QuotaStatusResponse {
                edipi: edipi.clone(),
                page_limit: 500,
                pages_used: 120,
                pages_remaining: 380,
                color_page_limit: 100,
                color_pages_used: 30,
                color_pages_remaining: 70,
                burst_pages_used: 0,
                burst_limit: 50,
                burst_pages_remaining: 50,
                period_start: Utc::now(),
                period_end: Utc::now(),
            },
        );

        let mapped = to_user_summary(sample_provisioned("1234567890", "langley", true), &quotas);
        let quota = mapped.quota.expect("expected quota to be attached");
        assert_eq!(quota.limit, 500);
        assert_eq!(quota.used, 120);
        assert_eq!(quota.color_limit, 100);
        assert_eq!(quota.color_used, 30);
    }

    #[test]
    fn to_user_summary_missing_quota_renders_none() {
        // A user with no counter row is not an error — just render blank.
        let mapped = to_user_summary(
            sample_provisioned("0000000000", "langley", true),
            &HashMap::new(),
        );
        assert!(mapped.quota.is_none());
    }

    #[test]
    fn nist_ac2_role_assignment_preserves_roles() {
        // NIST 800-53 Rev 5: AC-2 — Account Management
        // Evidence: RoleAssignmentRequest roundtrips without loss so the
        // role_count audited on the server matches the roles applied.
        let req = RoleAssignmentRequest {
            user_id: "usr-001".to_string(),
            roles: vec![Role::SiteAdmin(SiteId("langley".to_string()))],
            reason: "Promoted to site administrator".to_string(),
        };
        let json = serde_json::to_string(&req).unwrap();
        let deserialized: RoleAssignmentRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized.roles.len(), 1);
        assert!(!deserialized.reason.is_empty());
    }

    #[test]
    fn user_list_response_serializes() {
        let response = UserListResponse {
            users: vec![],
            total_count: 0,
            page: 1,
            page_size: 25,
        };
        let json = serde_json::to_string(&response).unwrap();
        assert!(json.contains("\"page\":1"));
        assert!(json.contains("\"total_count\":0"));
    }

    #[test]
    fn map_accounting_error_missing_counter_becomes_not_found() {
        // Evidence: a user with no quota counter row returns 404, not 500.
        let err = pf_accounting::AccountingError::CostCenterNotFound {
            code: "quota counter not found for user".to_string(),
        };
        let mapped = map_accounting_error(err);
        assert!(matches!(mapped, AdminUiError::NotFound { .. }));
    }

    #[test]
    fn map_accounting_error_non_missing_becomes_internal() {
        let err = pf_accounting::AccountingError::InvalidChargebackPeriod {
            message: "unused".to_string(),
        };
        let mapped = map_accounting_error(err);
        assert!(matches!(mapped, AdminUiError::Internal { .. }));
    }
}
