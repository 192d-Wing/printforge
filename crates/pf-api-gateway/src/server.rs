// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 PrintForge Contributors

//! `Axum` server setup, TLS listener configuration, and graceful shutdown.
//!
//! **NIST 800-53 Rev 5:** SC-8 — Transmission Confidentiality,
//! AC-17 — Remote Access

use std::future::{Future, IntoFuture};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::serve::ListenerExt;
use jsonwebtoken::DecodingKey;
use pf_accounting::AccountingServiceImpl;
use pf_accounting::pg_repo::PgAccountingRepository;
use pf_audit::pg_repo::PgAuditRepository;
use pf_audit::{AuditCollector, AuditServiceImpl};
use pf_common::config::DatabaseConfig;
use pf_fleet_mgr::pg_alert_repo::PgAlertRepository;
use pf_fleet_mgr::pg_repo::PgPrinterRepository;
use pf_fleet_mgr::{AlertServiceImpl, FleetServiceImpl};
use pf_job_queue::JobServiceImpl;
use pf_job_queue::pg_repo::PgJobRepository;
use pf_reports::{PgReportRepository, ReportServiceImpl};
use pf_user_provisioning::DefaultUserService;
use pf_user_provisioning::pg_repo::PgUserRepository;
use sqlx::PgPool;
use tokio::signal;
use tokio::sync::{Notify, watch};
use tracing::{info, warn};

use crate::background;
use crate::config::GatewayConfig;
use crate::middleware::audit::AuditSink;
use crate::router::build_router;
use crate::tls::{CertificateStore, TlsListener, server_config};

/// Connections reserved for writing audit events.
const AUDIT_CONNECTIONS: u32 = 3;

/// System name written into exported NIST evidence.
const AUDIT_SYSTEM_NAME: &str = "PrintForge";

/// Shared application state available to all route handlers and middleware.
#[derive(Clone)]
pub struct AppState {
    /// Gateway configuration snapshot.
    pub config: Arc<GatewayConfig>,
    /// Ed25519 public key for JWT signature verification.
    ///
    /// **NIST 800-53 Rev 5:** IA-5 — Authenticator Management
    pub jwt_decoding_key: Option<Arc<DecodingKey>>,

    // -- Backend service handles ------------------------------------------------
    /// User provisioning service (object-safe).
    ///
    /// **NIST 800-53 Rev 5:** AC-2 — Account Management
    pub user_service: Option<Arc<dyn pf_user_provisioning::UserService>>,

    /// Job queue service (object-safe via `Pin<Box<dyn Future>>`).
    ///
    /// **NIST 800-53 Rev 5:** AC-3 — Access Enforcement
    pub job_service: Option<Arc<dyn pf_job_queue::JobService>>,

    /// Fleet management service (object-safe via `Pin<Box<dyn Future>>`).
    ///
    /// **NIST 800-53 Rev 5:** CM-8 — System Component Inventory
    pub fleet_service: Option<Arc<dyn pf_fleet_mgr::FleetService>>,

    /// Accounting service (object-safe via `Pin<Box<dyn Future>>`).
    ///
    /// **NIST 800-53 Rev 5:** AU-12 — Audit Record Generation
    pub accounting_service: Option<Arc<dyn pf_accounting::AccountingService>>,

    /// Audit service (object-safe via `Pin<Box<dyn Future>>`).
    ///
    /// **NIST 800-53 Rev 5:** AU-6 — Audit Record Review
    pub audit_service: Option<Arc<dyn pf_audit::AuditService>>,

    /// Fleet alert service (list / acknowledge).
    ///
    /// **NIST 800-53 Rev 5:** SI-4 — System Monitoring
    pub alert_service: Option<Arc<dyn pf_fleet_mgr::AlertService>>,

    /// Report service (enqueue + fetch).
    ///
    /// **NIST 800-53 Rev 5:** AU-12 — Audit Record Generation
    pub report_service: Option<Arc<dyn pf_reports::ReportService>>,

    /// Enrollment portal state (config + driver catalog). When `None` the
    /// `/enroll/*` routes are not mounted and the portal endpoints simply
    /// return 404 — unconfigured deployments stay silent rather than
    /// advertising a half-working portal.
    pub enroll: Option<pf_enroll_portal::EnrollState>,

    /// Connection pool checked by `/readyz`. The gateway is not ready without
    /// one.
    pub db: Option<PgPool>,

    /// Append-only store for authenticated requests.
    ///
    /// **NIST 800-53 Rev 5:** AU-12 — Audit Record Generation
    pub audit_sink: Option<Arc<dyn AuditSink>>,
}

impl AppState {
    /// Connect every backend service to `pool`. Audit events are written through
    /// `audit_pool`, so that slow queries cannot starve them of connections.
    ///
    /// The enrollment portal stays unmounted: its login callbacks are not
    /// implemented.
    #[must_use]
    pub fn with_database(
        config: Arc<GatewayConfig>,
        jwt_decoding_key: Option<Arc<DecodingKey>>,
        pool: PgPool,
        audit_pool: PgPool,
    ) -> Self {
        Self {
            config,
            jwt_decoding_key,
            user_service: Some(Arc::new(DefaultUserService::new(Box::new(
                PgUserRepository::new(pool.clone()),
            )))),
            job_service: Some(Arc::new(JobServiceImpl::new(PgJobRepository::new(
                pool.clone(),
            )))),
            fleet_service: Some(Arc::new(FleetServiceImpl::new(PgPrinterRepository::new(
                pool.clone(),
            )))),
            accounting_service: Some(Arc::new(AccountingServiceImpl::new(
                PgAccountingRepository::new(pool.clone()),
            ))),
            audit_service: Some(Arc::new(AuditServiceImpl::new(
                PgAuditRepository::new(pool.clone()),
                AUDIT_SYSTEM_NAME,
            ))),
            alert_service: Some(Arc::new(AlertServiceImpl::new(PgAlertRepository::new(
                pool.clone(),
            )))),
            report_service: Some(Arc::new(ReportServiceImpl::new(PgReportRepository::new(
                pool.clone(),
            )))),
            enroll: None,
            audit_sink: Some(Arc::new(AuditCollector::new(
                PgAuditRepository::new(audit_pool),
                false,
            ))),
            db: Some(pool),
        }
    }
}

/// Check that the database has the schema the gateway needs, and that the
/// connected role cannot rewrite the audit trail.
///
/// **NIST 800-53 Rev 5:** AU-9 — Protection of Audit Information
async fn check_schema(pool: &PgPool) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Migration 014 is the newest one the gateway's queries depend on.
    let migrated: bool = sqlx::query_scalar(
        "SELECT to_regclass('audit_events') IS NOT NULL AND EXISTS (\
             SELECT 1 FROM information_schema.columns \
             WHERE table_name = 'jobs' AND column_name = 'target_printer_id')",
    )
    .fetch_one(pool)
    .await?;
    if !migrated {
        return Err("database schema is missing or out of date: apply migrations/ first".into());
    }

    let can_rewrite: bool = sqlx::query_scalar(
        "SELECT bool_or(has_table_privilege(t, p)) \
         FROM unnest(ARRAY['audit_events', 'audit_events_archive']) AS t, \
              unnest(ARRAY['UPDATE', 'DELETE', 'TRUNCATE']) AS p",
    )
    .fetch_one(pool)
    .await?;
    if can_rewrite {
        return Err("AU-9: this database role can modify audit records: \
             connect as a member of printforge_app, not as the owner of the tables"
            .into());
    }
    Ok(())
}

impl std::fmt::Debug for AppState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppState")
            .field("config", &self.config)
            .field("jwt_decoding_key", &self.jwt_decoding_key.is_some())
            .field("user_service", &self.user_service.is_some())
            .field("job_service", &self.job_service.is_some())
            .field("fleet_service", &self.fleet_service.is_some())
            .field("accounting_service", &self.accounting_service.is_some())
            .field("audit_service", &self.audit_service.is_some())
            .field("alert_service", &self.alert_service.is_some())
            .field("report_service", &self.report_service.is_some())
            .field("enroll", &self.enroll.is_some())
            .field("db", &self.db.is_some())
            .field("audit_sink", &self.audit_sink.is_some())
            .finish()
    }
}

/// Loads the TLS certificate, or returns `None` if plain HTTP was asked for.
///
/// **NIST 800-53 Rev 5:** SC-8 — Transmission Confidentiality
fn load_certificate(
    config: &GatewayConfig,
) -> Result<Option<Arc<CertificateStore>>, Box<dyn std::error::Error + Send + Sync>> {
    match (&config.tls, config.insecure_http) {
        (Some(tls), false) => Ok(Some(Arc::new(CertificateStore::load(tls)?))),
        (None, true) => {
            warn!("SC-8: serving plain HTTP; TLS must be terminated in front of the gateway");
            Ok(None)
        }
        (Some(_), true) => Err("PF_GW_INSECURE_HTTP conflicts with PF_GW_TLS_CERT".into()),
        (None, false) => {
            Err("SC-8: no TLS certificate: set PF_GW_TLS_CERT and PF_GW_TLS_KEY".into())
        }
    }
}

/// Build and run the API gateway server.
///
/// Binds to the configured listen address with TLS, and performs graceful shutdown on `SIGTERM` / `SIGINT`.
///
/// **NIST 800-53 Rev 5:** SC-8 — Transmission Confidentiality
///
/// # Errors
///
/// Returns an error if the TLS certificate is missing or unacceptable, if the
/// database is unreachable or not migrated, or if the server fails to bind or
/// encounters a fatal I/O error during operation.
///
/// # Panics
///
/// This function does not panic under normal operation.
pub async fn run(config: GatewayConfig) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let shutdown_timeout = Duration::from_secs(config.shutdown_timeout_secs);
    let listen_addr = config.listen_addr;
    let trusted_proxies = config.trusted_proxies.clone();
    let certificate = load_certificate(&config)?;

    let jwt_decoding_key = if config.jwt.public_key_pem.is_empty() {
        warn!("no JWT public key configured — authentication will reject all requests");
        None
    } else {
        let key = DecodingKey::from_ed_pem(config.jwt.public_key_pem.as_bytes())
            .map_err(|e| format!("invalid JWT public key: {e}"))?;
        Some(Arc::new(key))
    };

    let pool = pf_common::database::create_pool(&config.database).await?;
    check_schema(&pool).await?;
    let audit_pool = pf_common::database::create_pool(&DatabaseConfig {
        max_connections: AUDIT_CONNECTIONS,
        ..config.database.clone()
    })
    .await?;

    let state = AppState::with_database(Arc::new(config), jwt_decoding_key, pool, audit_pool);

    // Spawn background tasks before the server so they're ready to accept
    // shutdown notifications alongside the Axum listener. Tasks that need a
    // service handle are no-ops when the handle is None.
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut background_handles: Vec<tokio::task::JoinHandle<()>> = Vec::new();
    if let Some(alerts) = state.alert_service.clone()
        && let Some(handle) =
            background::spawn_alert_retention(alerts, &state.config.background, shutdown_rx.clone())
    {
        background_handles.push(handle);
    }
    if let (Some(reports), Some(accounting)) = (
        state.report_service.clone(),
        state.accounting_service.clone(),
    ) {
        let uploader = build_report_uploader(&state.config.reports).await;
        let ctx = crate::reports_generator::ReportContext {
            accounting,
            users: state.user_service.clone(),
            fleet: state.fleet_service.clone(),
            jobs: state.job_service.clone(),
            uploader,
        };
        let generator = crate::reports_generator::build_report_generator(ctx);
        if let Some(handle) = background::spawn_report_worker(
            reports,
            generator,
            &state.config.background,
            shutdown_rx.clone(),
        ) {
            background_handles.push(handle);
        }
    }

    let app = build_router(state);

    info!(%listen_addr, tls = certificate.is_some(), "starting API gateway");

    let listener = tokio::net::TcpListener::bind(listen_addr).await?;

    // The peer address feeds the rate limiter and the audit trail.
    let service = app.into_make_service_with_connect_info::<SocketAddr>();
    let draining = Arc::new(Notify::new());
    if let Some(certificate) = certificate {
        let listener = TlsListener::new(
            listener,
            server_config(Arc::clone(&certificate))?,
            trusted_proxies,
        )?;
        background_handles.push(certificate.spawn_reload(shutdown_rx));
        // `tap_io` is what lets axum pass on the peer address of a custom listener.
        let server = axum::serve(listener.tap_io(|_| {}), service)
            .with_graceful_shutdown(shutdown_signal(Arc::clone(&draining)));
        drain(server.into_future(), &draining, shutdown_timeout).await?;
    } else {
        let server = axum::serve(listener, service)
            .with_graceful_shutdown(shutdown_signal(Arc::clone(&draining)));
        drain(server.into_future(), &draining, shutdown_timeout).await?;
    }

    // Fan out shutdown to background tasks and await their tick completion.
    let _ = shutdown_tx.send(true);
    for handle in background_handles {
        if let Err(e) = handle.await {
            warn!(error = %e, "background task did not shut down cleanly");
        }
    }

    info!("API gateway shut down cleanly");
    Ok(())
}

/// Construct a [`ReportUploader`] from config when a bucket is set.
///
/// Returns `None` when `bucket` is empty — this is the honest dev-mode
/// default, letting deployments without object storage run the gateway
/// and generate reports (row counts only) without failing at startup.
async fn build_report_uploader(
    cfg: &crate::config::ReportsConfig,
) -> Option<Arc<crate::reports_generator::ReportUploader>> {
    if cfg.bucket.is_empty() {
        return None;
    }

    let region = aws_sdk_s3::config::Region::new(cfg.region.clone());
    let mut loader = aws_config::defaults(aws_config::BehaviorVersion::latest()).region(region);
    if let Some(ref endpoint) = cfg.endpoint_url {
        loader = loader.endpoint_url(endpoint);
    }
    let shared = loader.load().await;
    let mut s3_builder = aws_sdk_s3::config::Builder::from(&shared);
    if cfg.endpoint_url.is_some() {
        // S3-compatible stores (MinIO, RustFS) need path-style addressing
        // because they can't do virtual-host-style DNS for arbitrary buckets.
        s3_builder = s3_builder.force_path_style(true);
    }
    let client = aws_sdk_s3::Client::from_conf(s3_builder.build());

    info!(bucket = %cfg.bucket, "report artifact uploads enabled");

    Some(Arc::new(crate::reports_generator::ReportUploader {
        client,
        bucket: cfg.bucket.clone(),
    }))
}

/// Run `server` until it stops. Once `draining` is notified, requests in flight
/// get `timeout` to finish, so that a stalled client cannot block shutdown.
async fn drain(
    server: impl Future<Output = std::io::Result<()>>,
    draining: &Notify,
    timeout: Duration,
) -> std::io::Result<()> {
    let expired = async {
        draining.notified().await;
        tokio::time::sleep(timeout).await;
    };
    tokio::select! {
        result = server => result,
        () = expired => {
            warn!("closing connections that did not finish in time");
            Ok(())
        }
    }
}

/// Wait for a shutdown signal (`SIGTERM` or `Ctrl+C`), then notify `draining`.
async fn shutdown_signal(draining: Arc<Notify>) {
    let ctrl_c = async {
        signal::ctrl_c()
            .await
            .expect("failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        signal::unix::signal(signal::unix::SignalKind::terminate())
            .expect("failed to install SIGTERM handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => { info!("received Ctrl+C, initiating graceful shutdown"); },
        () = terminate => { info!("received SIGTERM, initiating graceful shutdown"); },
    }

    draining.notify_one();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nist_sc8_plain_http_must_be_asked_for() {
        // NIST 800-53 Rev 5: SC-8 — Transmission Confidentiality
        // Evidence: without a certificate the gateway refuses to start.
        let mut config = GatewayConfig::default();
        assert!(load_certificate(&config).is_err());
        config.insecure_http = true;
        assert!(load_certificate(&config).unwrap().is_none());
        config.tls = Some(pf_common::config::TlsConfig {
            cert_path: "/nonexistent/tls.crt".into(),
            key_path: "/nonexistent/tls.key".into(),
            ca_bundle_path: None,
            require_client_cert: false,
        });
        assert!(load_certificate(&config).is_err());
        config.insecure_http = false;
        assert!(load_certificate(&config).is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_requests_do_not_block_shutdown() {
        let draining = Notify::new();
        draining.notify_one();
        let stalled = std::future::pending();
        drain(stalled, &draining, Duration::from_secs(30))
            .await
            .unwrap();
    }

    #[test]
    fn app_state_clones() {
        let state = AppState {
            config: Arc::new(GatewayConfig::default()),
            jwt_decoding_key: None,
            user_service: None,
            job_service: None,
            fleet_service: None,
            accounting_service: None,
            audit_service: None,
            alert_service: None,
            report_service: None,
            enroll: None,
            db: None,
            audit_sink: None,
        };
        let cloned = state.clone();
        assert_eq!(cloned.config.listen_addr, state.config.listen_addr);
    }
}
