// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 PrintForge Contributors

//! The record that a user signed out.
//!
//! **NIST 800-53 Rev 5:** AC-12 (Session Termination), AU-2 (Event Logging)

use axum::http::StatusCode;
use pf_auth::RequireAuth;
use pf_auth::middleware::AuthRejection;

/// Path of [`sign_out`].
pub const SIGN_OUT_PATH: &str = "/api/v1/session/sign-out";

/// `POST /api/v1/session/sign-out` — put a sign-out on record.
///
/// The web application calls this once it has dropped its session. The audit
/// middleware writes the event and takes the user from the verified token. The
/// token is not revoked: it stays valid until it expires.
///
/// Users whose account was suspended, or cannot be checked right now, sign out
/// like anybody else: their token is verified, and nothing is given to them.
///
/// **NIST 800-53 Rev 5:** AC-12, AU-2
///
/// # Errors
///
/// Returns the rejection if the token is missing or invalid. There is no event
/// then, because nobody is known to have signed out.
pub async fn sign_out(
    auth: Result<RequireAuth, AuthRejection>,
) -> Result<StatusCode, AuthRejection> {
    match auth {
        // The last two are only returned for a token that was verified.
        Ok(_) | Err(AuthRejection::InsufficientRole | AuthRejection::AccountCheckUnavailable) => {
            Ok(StatusCode::NO_CONTENT)
        }
        Err(rejection) => Err(rejection),
    }
}
