// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 PrintForge Contributors

//! Database pool factory, migration runner, and health check.
//!
//! Provides shared database infrastructure used by all `PrintForge` crates
//! that connect to `PostgreSQL`.

use std::time::Duration;

use secrecy::ExposeSecret;
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use tracing::{info, warn};

use crate::config::{DatabaseConfig, DbSslMode};
use crate::error::CommonError;

/// How long to wait for a connection before giving up.
const ACQUIRE_TIMEOUT: Duration = Duration::from_secs(10);

/// Creates a `PostgreSQL` connection pool from the provided configuration.
///
/// Connects once before returning, so an unreachable database is an error.
/// The password is extracted via [`secrecy::ExposeSecret`] and never logged.
/// The pool is configured with `max_connections` from the [`DatabaseConfig`].
pub async fn create_pool(cfg: &DatabaseConfig) -> Result<PgPool, CommonError> {
    let pool = PgPoolOptions::new()
        .max_connections(cfg.max_connections)
        .acquire_timeout(ACQUIRE_TIMEOUT)
        .connect_with(connect_options(cfg))
        .await
        .map_err(|e| CommonError::Database(e.to_string()))?;

    if !cfg.ssl_mode.verifies_server() {
        warn!(
            ssl_mode = ?cfg.ssl_mode,
            "SC-8: the database server is not authenticated; set PF_DB_SSL_MODE=verify-full"
        );
    }

    info!(
        host = %cfg.host,
        port = cfg.port,
        database = %cfg.database,
        max_connections = cfg.max_connections,
        "database connection pool created"
    );

    Ok(pool)
}

/// Builds connection options field by field, so that no character in the
/// password can change the meaning of a connection URL.
fn connect_options(cfg: &DatabaseConfig) -> PgConnectOptions {
    let mut options = PgConnectOptions::new_without_pgpass()
        .host(&cfg.host)
        .port(cfg.port)
        .database(&cfg.database)
        .username(&cfg.username)
        .ssl_mode(match cfg.ssl_mode {
            DbSslMode::Disable => PgSslMode::Disable,
            DbSslMode::Prefer => PgSslMode::Prefer,
            DbSslMode::Require => PgSslMode::Require,
            DbSslMode::VerifyCa => PgSslMode::VerifyCa,
            DbSslMode::VerifyFull => PgSslMode::VerifyFull,
        });
    if let Some(ref password) = cfg.password {
        options = options.password(password.expose_secret());
    }
    if let Some(ref ca) = cfg.ca_bundle_path {
        options = options.ssl_root_cert(ca);
    }
    options
}

/// Runs embedded SQL migrations against the database.
///
/// Migrations are loaded at compile time from `../../migrations` (the workspace
/// root `migrations/` directory).
pub async fn run_migrations(pool: &PgPool) -> Result<(), CommonError> {
    sqlx::migrate!("../../migrations")
        .run(pool)
        .await
        .map_err(|e| CommonError::Database(e.to_string()))?;

    info!("database migrations applied successfully");
    Ok(())
}

/// Verifies database connectivity by executing `SELECT 1`.
///
/// Intended for use in health-check / readiness endpoints.
pub async fn health_check(pool: &PgPool) -> Result<(), CommonError> {
    sqlx::query_scalar::<_, i32>("SELECT 1")
        .fetch_one(pool)
        .await
        .map_err(|e| CommonError::Database(e.to_string()))?;

    Ok(())
}

// Compilation of this module verifies that create_pool, run_migrations, and
// health_check exist with correct signatures. No runtime test is needed —
// we cannot connect to a real database in unit tests.
