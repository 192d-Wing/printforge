// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 PrintForge Contributors

//! Axum route handlers for the self-service enrollment portal.
//!
//! - `GET /drivers` — returns the driver catalog with download links. It does
//!   not require an authenticated `Identity`.
//!
//! The banner and `OIDC` sign-in are served by the API gateway. The `SAML`
//! callback and the profile endpoints are not mounted anywhere yet.

use std::sync::Arc;

use axum::extract::{Query, State};
use axum::routing::get;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use crate::config::EnrollPortalConfig;
use crate::driver_hub::{DriverDownloadLink, DriverPackage, OperatingSystem, build_download_links};
use crate::error::EnrollmentError;

/// Shared state for the enrollment portal router.
#[derive(Clone)]
pub struct EnrollState {
    /// Loaded portal configuration (enclave, `IdP` config, banner text,
    /// driver hub config).
    pub config: Arc<EnrollPortalConfig>,
    /// Catalog of available driver packages. Intentionally held as a
    /// snapshot rather than scanned from disk per-request.
    pub packages: Arc<Vec<DriverPackage>>,
}

impl std::fmt::Debug for EnrollState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnrollState")
            .field("enclave", &self.config.enclave)
            .field("package_count", &self.packages.len())
            .finish()
    }
}

/// Build the enrollment portal router.
///
/// Mount under a public-route prefix (e.g. `/enroll`); none of these
/// handlers require an authenticated `Identity`.
pub fn portal_routes() -> Router<EnrollState> {
    Router::new().route("/drivers", get(get_drivers))
}

/// Query parameters for `GET /drivers`.
#[derive(Debug, Deserialize)]
pub struct DriversQuery {
    /// `User-Agent` header value (populated by the caller) for OS
    /// auto-detection. Absent / unrecognized ⇒ no recommendation.
    pub user_agent: Option<String>,
}

/// Response body for `GET /drivers`.
#[derive(Debug, Serialize)]
pub struct DriversResponse {
    /// The detected operating system, if any.
    pub detected_os: Option<OperatingSystem>,
    /// All available packages with their signed download links. Entries
    /// matching the detected OS have `recommended = true`.
    pub links: Vec<DriverDownloadLink>,
}

/// `GET /drivers?user_agent=...` — Return the driver catalog with per-OS
/// download links. Unauthenticated (the catalog is public by design; the
/// platform is open-source and drivers are signed).
///
/// # Errors
///
/// Returns `EnrollmentError::Internal` if download URL construction fails.
async fn get_drivers(
    State(state): State<EnrollState>,
    Query(params): Query<DriversQuery>,
) -> Result<Json<DriversResponse>, EnrollmentError> {
    let detected_os = params
        .user_agent
        .as_deref()
        .and_then(OperatingSystem::from_user_agent);
    let links = build_download_links(&state.config.driver_hub, &state.packages, detected_os)?;
    Ok(Json(DriversResponse { detected_os, links }))
}

// ── IntoResponse for EnrollmentError ─────────────────────────────────

impl axum::response::IntoResponse for EnrollmentError {
    fn into_response(self) -> axum::response::Response {
        use axum::http::StatusCode;
        let (status, body) = match &self {
            EnrollmentError::BannerNotAcknowledged => {
                (StatusCode::BAD_REQUEST, "banner acknowledgment required")
            }
            EnrollmentError::DriverNotFound { .. } => (StatusCode::NOT_FOUND, "driver not found"),
            EnrollmentError::EnclaveConfigInvalid(_) => (
                StatusCode::SERVICE_UNAVAILABLE,
                "enrollment not configured for this enclave",
            ),
            EnrollmentError::AuthenticationFailed(_) => {
                (StatusCode::UNAUTHORIZED, "authentication failed")
            }
            EnrollmentError::Internal(_) => {
                tracing::error!(error = %self, "internal enrollment error");
                (StatusCode::INTERNAL_SERVER_ERROR, "internal error")
            }
            _ => {
                tracing::warn!(error = %self, "unhandled enrollment error");
                (StatusCode::BAD_REQUEST, "enrollment error")
            }
        };
        (status, body.to_string()).into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn portal_routes_builds_without_panic() {
        let _router: Router<EnrollState> = portal_routes();
    }
}
