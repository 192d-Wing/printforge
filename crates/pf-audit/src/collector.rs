// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 PrintForge Contributors

//! Audit event collector: receives `AuditEvent` values from all crates,
//! validates the schema, and dispatches to the writer and SIEM exporter.
//!
//! **NIST 800-53 Rev 5:** AU-12 — Audit Record Generation
//! The collector is the single entry point for all audit events across
//! `PrintForge`. It validates each event against AU-3 requirements before
//! persisting.

use pf_common::audit::{AuditEvent, EventKind};
use serde_json::Value;
use tracing::{error, info};

use crate::error::AuditError;
use crate::event_catalog::primary_control_id;
use crate::siem_export::CefFormatter;
use crate::writer::AuditWriter;

/// Validates that an `AuditEvent` meets NIST AU-3 schema requirements.
///
/// **NIST 800-53 Rev 5:** AU-3 — Content of Audit Records
///
/// # Errors
///
/// Returns `AuditError::Validation` if any required field is missing or invalid.
pub fn validate_event(event: &AuditEvent) -> Result<(), AuditError> {
    // AU-3 requires: who, what, when, where, outcome
    // "who" — a validated EDIPI, unless a sign-in failed before the user was known
    // "what" — action (EventKind) is always present (enum)
    // "when" — timestamp is always present (DateTime<Utc>)
    // "where" — source_ip is always present (IpAddr)
    // "outcome" — always present (enum)

    if event.actor.is_none() && event.action != EventKind::AuthFailure {
        return Err(AuditError::Validation {
            message: "only a failed sign-in may have no actor".to_string(),
        });
    }

    // Target must not be empty
    if event.target.trim().is_empty() {
        return Err(AuditError::Validation {
            message: "event target must not be empty".to_string(),
        });
    }

    // Target must not exceed 1024 characters to prevent abuse
    if event.target.len() > 1024 {
        return Err(AuditError::Validation {
            message: "event target exceeds maximum length of 1024".to_string(),
        });
    }

    Ok(())
}

/// The audit collector receives events and dispatches them to the
/// persistence layer and optional SIEM export.
///
/// **NIST 800-53 Rev 5:** AU-12 — Audit Record Generation
pub struct AuditCollector<W: AuditWriter> {
    writer: W,
    cef_formatter: CefFormatter,
    siem_enabled: bool,
}

impl<W: AuditWriter> AuditCollector<W> {
    /// Create a new `AuditCollector` with the given writer and SIEM settings.
    #[must_use]
    pub fn new(writer: W, siem_enabled: bool) -> Self {
        Self {
            writer,
            cef_formatter: CefFormatter::new("PrintForge", "pf-audit", "0.1.0"),
            siem_enabled,
        }
    }

    /// Validate and persist an event, reporting any failure to the caller.
    ///
    /// Use this before an operation that must not happen unrecorded.
    ///
    /// **NIST 800-53 Rev 5:** AU-5 — Response to Audit Logging Process Failures
    ///
    /// # Errors
    ///
    /// Returns `AuditError::Validation` if the event fails schema validation,
    /// or the writer's error if it could not be stored.
    pub async fn collect_required(&self, event: AuditEvent) -> Result<(), AuditError> {
        self.writer.write(&prepare(event)?).await
    }

    /// Collect a single audit event: validate, persist, and optionally export.
    ///
    /// **NIST 800-53 Rev 5:** AU-12 — Audit Record Generation
    ///
    /// Per security requirements, if the write fails the originating operation
    /// MUST still succeed, but an alert is emitted. This method logs errors
    /// rather than propagating them to avoid blocking callers.
    ///
    /// # Errors
    ///
    /// Returns `AuditError::Validation` if the event fails schema validation.
    /// Persistence errors are logged but not propagated.
    pub async fn collect(&self, event: AuditEvent) -> Result<(), AuditError> {
        let event = prepare(event)?;

        // Persist — log errors but do not fail the caller
        if let Err(e) = self.writer.write(&event).await {
            error!(
                event_id = %event.id,
                action = ?event.action,
                "AU-9: audit write failed — event may be lost: {e}"
            );
        } else {
            info!(
                event_id = %event.id,
                action = ?event.action,
                "AU-12: audit event persisted"
            );
        }

        // SIEM export (best-effort)
        if self.siem_enabled {
            let cef_line = self.cef_formatter.format(&event);
            // In production this would be sent over TLS to the SIEM endpoint.
            // Here we log it as structured output for the SIEM forwarder to pick up.
            info!(cef = %cef_line, "AU-6: CEF event exported for SIEM");
        }

        Ok(())
    }
}

/// Largest event payload stored, in bytes of JSON. Records cannot be deleted by
/// the application, so nothing a caller sends may grow them without limit.
const MAX_PAYLOAD: usize = 16 * 1024;

/// Longest single value kept when a payload is over the limit.
const MAX_KEPT_VALUE: usize = 256;

/// Makes a payload storable, so that no value a caller controls can keep the
/// event itself from being recorded.
///
/// `PostgreSQL` rejects the NUL character in JSON; it is replaced. In a payload
/// over the limit, long values are replaced by a marker.
///
/// **NIST 800-53 Rev 5:** AU-4 — Audit Log Storage Capacity, AU-12
fn sanitize(payload: &mut serde_json::Map<String, Value>) {
    fn replace_nul(value: &mut Value) {
        match value {
            Value::String(s) if s.contains('\0') => *s = s.replace('\0', "\u{FFFD}"),
            Value::Array(items) => items.iter_mut().for_each(replace_nul),
            Value::Object(map) => {
                *map = std::mem::take(map)
                    .into_iter()
                    .map(|(k, mut v)| {
                        replace_nul(&mut v);
                        (k.replace('\0', "\u{FFFD}"), v)
                    })
                    .collect();
            }
            _ => {}
        }
    }
    let mut value = Value::Object(std::mem::take(payload));
    replace_nul(&mut value);
    let oversized = value.to_string().len() > MAX_PAYLOAD;
    if let Value::Object(map) = value {
        *payload = map;
    }
    if oversized {
        for value in payload.values_mut() {
            if value.to_string().len() > MAX_KEPT_VALUE {
                *value = "<omitted: too large>".into();
            }
        }
    }
}

/// Validates an event, makes its payload storable and fills in its NIST control
/// when it has none.
fn prepare(mut event: AuditEvent) -> Result<AuditEvent, AuditError> {
    validate_event(&event)?;
    sanitize(&mut event.payload);
    if event.nist_control.is_none() {
        event.nist_control = Some(primary_control_id(event.action).to_string());
    }
    Ok(event)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    #[test]
    fn nist_au12_payload_cannot_prevent_storage() {
        // NIST 800-53 Rev 5: AU-12 — Audit Record Generation
        // Evidence: NUL and oversized values are replaced; the rest is kept.
        let mut payload = json!({ "a": ["x\0y", { "k\0": "\0" }], "status": 200 })
            .as_object()
            .unwrap()
            .clone();
        sanitize(&mut payload);
        assert!(!json!(payload).to_string().contains("\\u0000"));

        payload.insert("big".into(), "z".repeat(MAX_PAYLOAD).into());
        sanitize(&mut payload);
        assert_eq!(payload["big"], "<omitted: too large>");
        assert_eq!(payload["status"], 200);
    }

    use std::net::{IpAddr, Ipv4Addr};

    use chrono::Utc;
    use pf_common::audit::{EventKind, Outcome};
    use pf_common::identity::Edipi;
    use uuid::Uuid;

    use super::*;
    use crate::writer::InMemoryWriter;

    fn sample_event() -> AuditEvent {
        AuditEvent {
            id: Uuid::new_v4(),
            timestamp: Utc::now(),
            actor: Some(Edipi::new("1234567890").unwrap()),
            action: EventKind::AuthSuccess,
            target: "login-portal".to_string(),
            outcome: Outcome::Success,
            source_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            nist_control: None,
            payload: serde_json::Map::default(),
        }
    }

    #[test]
    fn nist_au3_validates_non_empty_target() {
        // NIST 800-53 Rev 5: AU-3 — Content of Audit Records
        // Evidence: Events with empty targets are rejected
        let mut event = sample_event();
        event.target = String::new();
        assert!(validate_event(&event).is_err());
    }

    #[test]
    fn nist_au3_validates_target_max_length() {
        let mut event = sample_event();
        event.target = "x".repeat(1025);
        assert!(validate_event(&event).is_err());
    }

    #[test]
    fn nist_au3_accepts_valid_event() {
        // NIST 800-53 Rev 5: AU-3 — Content of Audit Records
        // Evidence: A fully-populated event passes validation
        let event = sample_event();
        assert!(validate_event(&event).is_ok());
    }

    #[tokio::test]
    async fn nist_au12_collector_persists_event() {
        // NIST 800-53 Rev 5: AU-12 — Audit Record Generation
        // Evidence: Collector writes event to the persistence layer
        let writer = InMemoryWriter::new();
        let collector = AuditCollector::new(writer.clone(), false);
        let event = sample_event();
        let event_id = event.id;

        collector.collect(event).await.unwrap();

        let events = writer.events();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].id, event_id);
    }

    #[tokio::test]
    async fn collector_enriches_nist_control() {
        let writer = InMemoryWriter::new();
        let collector = AuditCollector::new(writer.clone(), false);
        let event = sample_event();

        collector.collect(event).await.unwrap();

        let events = writer.events();
        assert_eq!(events[0].nist_control.as_deref(), Some("IA-2"));
    }

    #[tokio::test]
    async fn collector_preserves_existing_nist_control() {
        let writer = InMemoryWriter::new();
        let collector = AuditCollector::new(writer.clone(), false);
        let mut event = sample_event();
        event.nist_control = Some("AC-7".to_string());

        collector.collect(event).await.unwrap();

        let events = writer.events();
        assert_eq!(events[0].nist_control.as_deref(), Some("AC-7"));
    }
}
