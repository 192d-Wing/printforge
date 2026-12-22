// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 PrintForge Contributors

//! `IdP` redirect construction for the `SAML` flow.
//!
//! **NIST 800-53 Rev 5:** IA-8 — Identification and Authentication
//!
//! Builds the `SAML` `AuthnRequest` redirect URL for `SIPR` (DISA E-ICAM). The
//! `DoD` consent banner MUST be acknowledged before calling these functions.
//! `OIDC` sign-in is handled by the API gateway.

use pf_auth::config::SamlConfig;
use pf_auth::saml::{self, AuthnRequest};
use url::Url;

use crate::config::SamlEnrollConfig;
use crate::error::EnrollmentError;

/// Where to send the user, and what must be kept until the callback arrives.
#[derive(Debug)]
pub struct SamlRedirect {
    /// The `IdP` SSO URL with the `AuthnRequest`.
    pub redirect_url: Url,
    /// The `AuthnRequest` (store the ID for `InResponseTo` validation).
    pub authn_request: AuthnRequest,
}

/// Build a `SAML` `AuthnRequest` redirect URL.
///
/// **NIST 800-53 Rev 5:** IA-8 — Identification and Authentication
///
/// # Errors
///
/// Returns `EnrollmentError::AuthenticationFailed` if URL construction fails.
pub fn initiate_saml_redirect(
    enroll_config: &SamlEnrollConfig,
) -> Result<SamlRedirect, EnrollmentError> {
    let saml_config = to_saml_config(enroll_config);

    let authn_request = saml::build_authn_request(&saml_config, Some("enroll".to_string()))
        .map_err(|e| {
            tracing::error!("SAML AuthnRequest construction failed: {e:?}");
            EnrollmentError::AuthenticationFailed(format!("SAML redirect failed: {e}"))
        })?;

    let redirect_url = saml::build_redirect_url(&saml_config, &authn_request).map_err(|e| {
        tracing::error!("SAML redirect URL construction failed: {e:?}");
        EnrollmentError::AuthenticationFailed(format!("SAML redirect URL failed: {e}"))
    })?;

    tracing::info!("SAML redirect URL constructed for enrollment");

    Ok(SamlRedirect {
        redirect_url,
        authn_request,
    })
}

/// Convert enrollment `SAML` config to `pf-auth` `SamlConfig`.
fn to_saml_config(enroll: &SamlEnrollConfig) -> SamlConfig {
    SamlConfig {
        idp_metadata_url: enroll.idp_metadata_url.clone(),
        sp_entity_id: enroll.sp_entity_id.clone(),
        acs_url: enroll.acs_url.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_config() -> SamlEnrollConfig {
        SamlEnrollConfig {
            idp_metadata_url: Url::parse("https://idp.example.smil.mil/saml/sso").unwrap(),
            sp_entity_id: "https://printforge.local/saml/metadata".to_string(),
            acs_url: Url::parse("https://printforge.local/enroll/saml/acs").unwrap(),
        }
    }

    #[test]
    fn redirect_carries_the_request() {
        let redirect = initiate_saml_redirect(&test_config()).unwrap();
        assert!(redirect.redirect_url.as_str().contains("SAMLRequest="));
        assert!(redirect.authn_request.id.starts_with("_pf_"));
    }

    #[test]
    fn nist_ia8_saml_redirect_has_unique_request_id() {
        // NIST 800-53 Rev 5: IA-8 — Identification and Authentication
        // Evidence: Each SAML AuthnRequest has a unique ID.
        let first = initiate_saml_redirect(&test_config()).unwrap();
        let second = initiate_saml_redirect(&test_config()).unwrap();
        assert_ne!(first.authn_request.id, second.authn_request.id);
    }
}
