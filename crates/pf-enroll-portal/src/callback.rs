// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 PrintForge Contributors

//! `IdP` callback handling for the `SAML` flow. The API gateway handles `OIDC`.
//!
//! **NIST 800-53 Rev 5:** IA-8 — Identification and Authentication
//!
//! Processes the `IdP` redirect back to the enrollment portal after
//! user authentication. Not implemented: every callback is refused.

use pf_user_provisioning::NormalizedClaims;
use serde::Deserialize;

use crate::error::EnrollmentError;

/// Parameters received at the `SAML` Assertion Consumer Service endpoint.
#[derive(Debug, Clone, Deserialize)]
pub struct SamlCallbackParams {
    /// Base64-encoded SAML response.
    #[serde(rename = "SAMLResponse")]
    pub saml_response: String,
    /// Relay state (opaque value returned by the `IdP`).
    #[serde(rename = "RelayState")]
    pub relay_state: Option<String>,
}

/// The result of a successful `IdP` callback processing.
#[derive(Debug, Clone)]
pub struct CallbackResult {
    /// Normalized claims extracted from the `IdP` token or assertion.
    pub claims: NormalizedClaims,
}

/// Validate and process a `SAML` callback at the Assertion Consumer Service.
///
/// Validates the SAML response signature and `InResponseTo` attribute,
/// then extracts normalized claims from the assertion.
///
/// **NIST 800-53 Rev 5:** IA-8 — Identification and Authentication
///
/// # Errors
///
/// Returns `EnrollmentError::InResponseToMismatch` if the `InResponseTo` does not
/// match the original `AuthnRequest` ID.
/// Returns `EnrollmentError::AuthenticationFailed` if assertion validation fails.
pub fn process_saml_callback(
    params: &SamlCallbackParams,
    expected_request_id: &str,
) -> Result<CallbackResult, EnrollmentError> {
    // Validate that we received a SAML response.
    if params.saml_response.is_empty() {
        return Err(EnrollmentError::MissingCallbackData {
            detail: "empty SAMLResponse".to_string(),
        });
    }

    // In a full implementation, this would:
    // 1. Base64-decode and parse the SAML response XML
    // 2. Validate the XML signature against the IdP certificate
    // 3. Check InResponseTo matches expected_request_id
    // 4. Extract attributes from the assertion
    // 5. Normalize claims via pf_user_provisioning::claims::normalize_saml_claims
    //
    // For now, this is a stub.
    let _ = expected_request_id;

    tracing::info!("SAML callback received");

    Err(EnrollmentError::AuthenticationFailed(
        "SAML response validation not yet implemented".to_string(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saml_empty_response_rejected() {
        let params = SamlCallbackParams {
            saml_response: String::new(),
            relay_state: None,
        };

        let result = process_saml_callback(&params, "_pf_request-id");
        assert!(matches!(
            result,
            Err(EnrollmentError::MissingCallbackData { .. })
        ));
    }

    #[test]
    fn saml_callback_with_response_proceeds() {
        let params = SamlCallbackParams {
            saml_response: "PHNhbWxwOlJlc3BvbnNlPjwvc2FtbHA6UmVzcG9uc2U+".to_string(),
            relay_state: Some("enroll".to_string()),
        };

        let result = process_saml_callback(&params, "_pf_request-id");
        // Currently returns AuthenticationFailed because parsing is not implemented.
        assert!(matches!(
            result,
            Err(EnrollmentError::AuthenticationFailed(_))
        ));
    }
}
