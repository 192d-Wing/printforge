// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 PrintForge Contributors

//! Gateway configuration: listen address, TLS, rate limits, CORS origins.
//!
//! **NIST 800-53 Rev 5:** AC-17 — Remote Access, SC-8 — Transmission Confidentiality

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use ipnet::IpNet;
use pf_auth::config::OidcConfig;
use pf_common::config::{DatabaseConfig, TlsConfig};
use pf_user_provisioning::role_mapping::RoleMappingRule;
use serde::{Deserialize, Serialize};

/// JWT validation configuration.
///
/// **NIST 800-53 Rev 5:** IA-5 — Authenticator Management
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwtValidationConfig {
    /// Expected issuer (`iss` claim).
    pub issuer: String,
    /// Expected audience (`aud` claim).
    pub audience: String,
    /// PEM-encoded P-384 public key for signature verification.
    pub public_key_pem: String,
}

impl Default for JwtValidationConfig {
    fn default() -> Self {
        Self {
            issuer: "printforge".to_string(),
            audience: "printforge-api".to_string(),
            public_key_pem: String::new(),
        }
    }
}

/// Sign-in through an identity provider.
///
/// **NIST 800-53 Rev 5:** IA-2, IA-8 — Identification and Authentication
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginConfig {
    /// The identity provider.
    pub oidc: OidcConfig,
    /// PEM file (PKCS#8) with the P-384 private key that signs session tokens.
    /// It must belong to `jwt.public_key_pem`.
    pub signing_key_path: PathBuf,
    /// How long a session lasts.
    pub session_ttl: Duration,
    /// Which of the provider's groups give which role.
    pub role_mappings: Vec<RoleMappingRule>,
}

/// Session length when none is configured.
const DEFAULT_SESSION_TTL: Duration = Duration::from_hours(1);

/// Longest session that can be configured: tokens cannot be withdrawn one by
/// one.
const MAX_SESSION_TTL: Duration = Duration::from_hours(1);

impl LoginConfig {
    /// Read the settings. Returns `None` when no identity provider is
    /// configured. `var` looks up a variable by name.
    fn from_vars(var: impl Fn(&str) -> Option<String>) -> Result<Option<Self>, anyhow::Error> {
        let Some(oidc) = OidcConfig::from_vars(&var).map_err(|e| anyhow::anyhow!("{e}"))? else {
            return Ok(None);
        };
        let get = |name: &str| var(name).filter(|v| !v.trim().is_empty());

        let session_ttl = match get("PF_AUTH_SESSION_TTL_SECS") {
            Some(v) => Duration::from_secs(
                v.parse()
                    .map_err(|e| anyhow::anyhow!("invalid PF_AUTH_SESSION_TTL_SECS '{v}': {e}"))?,
            ),
            None => DEFAULT_SESSION_TTL,
        };
        if session_ttl < Duration::from_mins(1) || session_ttl > MAX_SESSION_TTL {
            anyhow::bail!("PF_AUTH_SESSION_TTL_SECS must be between 60 and 3600");
        }

        Ok(Some(Self {
            oidc,
            signing_key_path: get("PF_GW_JWT_PRIVATE_KEY_FILE")
                .ok_or_else(|| {
                    anyhow::anyhow!("PF_GW_JWT_PRIVATE_KEY_FILE is required for OIDC sign-in")
                })?
                .into(),
            session_ttl,
            role_mappings: match get("PF_AUTH_ROLE_MAPPINGS") {
                Some(v) => parse_role_mappings(&v)?,
                None => default_role_mappings(),
            },
        }))
    }
}

/// The group names used when no mapping is configured.
fn default_role_mappings() -> Vec<RoleMappingRule> {
    [
        ("PrintForge-User", "User"),
        ("PrintForge-SiteAdmin-*", "SiteAdmin"),
        ("PrintForge-FleetAdmin", "FleetAdmin"),
        ("PrintForge-Auditor", "Auditor"),
    ]
    .into_iter()
    .map(|(group, role)| RoleMappingRule {
        group_pattern: group.to_string(),
        target_role: role.to_string(),
    })
    .collect()
}

/// Parses a JSON list of rules and refuses the ones that could never work or
/// would match every group.
fn parse_role_mappings(json: &str) -> Result<Vec<RoleMappingRule>, anyhow::Error> {
    let rules: Vec<RoleMappingRule> = serde_json::from_str(json)
        .map_err(|e| anyhow::anyhow!("invalid PF_AUTH_ROLE_MAPPINGS: {e}"))?;
    for rule in &rules {
        let pattern = rule.group_pattern.trim();
        let wildcard = pattern.ends_with('*');
        let usable = match rule.target_role.as_str() {
            "User" | "FleetAdmin" | "Auditor" => !wildcard,
            // The site is the part of the group name behind the prefix.
            "SiteAdmin" => wildcard,
            // Or it is named in the rule.
            role => {
                !wildcard
                    && role
                        .strip_prefix("SiteAdmin:")
                        .is_some_and(|site| !site.trim().is_empty())
            }
        };
        if !usable || matches!(pattern, "" | "*") {
            anyhow::bail!(
                "invalid PF_AUTH_ROLE_MAPPINGS: group '{}' cannot give role '{}'",
                rule.group_pattern,
                rule.target_role
            );
        }
    }
    Ok(rules)
}

/// Top-level configuration for the API gateway.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayConfig {
    /// Socket address to bind the HTTPS listener.
    pub listen_addr: SocketAddr,
    /// Certificate and key of the HTTPS listener. The gateway does not start
    /// without them unless `insecure_http` is set.
    ///
    /// **NIST 800-53 Rev 5:** SC-8 — Transmission Confidentiality
    pub tls: Option<TlsConfig>,
    /// Serve plain HTTP. Only for development, or where a proxy on the same
    /// host or a service mesh encrypts the traffic.
    pub insecure_http: bool,
    /// JWT validation configuration.
    ///
    /// **NIST 800-53 Rev 5:** IA-5 — Authenticator Management
    pub jwt: JwtValidationConfig,
    /// Sign-in through an identity provider. `None` leaves it disabled.
    pub login: Option<LoginConfig>,
    /// Rate-limiting configuration.
    pub rate_limit: RateLimitConfig,
    /// CORS configuration.
    pub cors: CorsConfig,
    /// Maximum request body size in bytes (default: 1 MiB for non-upload routes).
    pub max_body_size: usize,
    /// Maximum request body size for job upload routes (default: 50 MiB).
    pub max_upload_size: usize,
    /// Graceful shutdown timeout in seconds.
    pub shutdown_timeout_secs: u64,
    /// Background job configuration (retention sweeps, report worker).
    pub background: BackgroundConfig,
    /// Reports object-storage configuration.
    pub reports: ReportsConfig,
    /// `PostgreSQL` connection. The gateway does not start without it.
    pub database: DatabaseConfig,
    /// Networks of the proxies in front of the gateway. `X-Forwarded-For` is
    /// ignored unless the TCP peer is in this list. Empty by default.
    ///
    /// **NIST 800-53 Rev 5:** AU-3 — Content of Audit Records
    pub trusted_proxies: Vec<IpNet>,
    /// Timeouts and limits of client connections.
    pub connections: ConnectionConfig,
    /// Directory with the built admin web application. `None` leaves it out.
    pub web_dir: Option<PathBuf>,
}

/// What a client can hold open. Applies after the TLS handshake, which has
/// limits of its own.
///
/// **NIST 800-53 Rev 5:** SC-5 — Denial-of-Service Protection,
/// SC-10 — Network Disconnect
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct ConnectionConfig {
    /// Seconds a client has to send the headers of a request.
    pub header_read_timeout_secs: u32,
    /// Seconds a connection can stay open between requests, or without progress
    /// while the client should read a response or send a request body. Transfers
    /// that take longer must average 4 KiB per second.
    pub idle_timeout_secs: u32,
    /// Open connections in total.
    pub max_connections: u16,
    /// Open connections per client address, or per /64 for IPv6. The trusted
    /// proxies are exempt.
    pub max_connections_per_client: u16,
}

impl Default for ConnectionConfig {
    fn default() -> Self {
        Self {
            header_read_timeout_secs: 10,
            // Longer than the 60 seconds after which common proxies close idle
            // connections, so that they do not reuse one that is being closed.
            idle_timeout_secs: 75,
            max_connections: 4096,
            // Leaves room for an office behind one address.
            max_connections_per_client: 256,
        }
    }
}

impl ConnectionConfig {
    /// Reads the `PF_GW_*` variables listed at [`GatewayConfig::from_env`].
    fn from_env() -> Result<Self, anyhow::Error> {
        let mut cfg = Self::default();

        if let Ok(v) = std::env::var("PF_GW_HEADER_READ_TIMEOUT") {
            cfg.header_read_timeout_secs = v
                .parse()
                .map_err(|e| anyhow::anyhow!("invalid PF_GW_HEADER_READ_TIMEOUT '{v}': {e}"))?;
        }

        if let Ok(v) = std::env::var("PF_GW_IDLE_TIMEOUT") {
            cfg.idle_timeout_secs = v
                .parse()
                .map_err(|e| anyhow::anyhow!("invalid PF_GW_IDLE_TIMEOUT '{v}': {e}"))?;
        }

        if let Ok(v) = std::env::var("PF_GW_MAX_CONNECTIONS") {
            cfg.max_connections = v
                .parse()
                .map_err(|e| anyhow::anyhow!("invalid PF_GW_MAX_CONNECTIONS '{v}': {e}"))?;
        }

        if let Ok(v) = std::env::var("PF_GW_MAX_CONNECTIONS_PER_CLIENT") {
            cfg.max_connections_per_client = v.parse().map_err(|e| {
                anyhow::anyhow!("invalid PF_GW_MAX_CONNECTIONS_PER_CLIENT '{v}': {e}")
            })?;
        }

        cfg.check()?;
        Ok(cfg)
    }

    /// Checks that the limits let clients connect, and that one client cannot
    /// take every connection.
    ///
    /// # Errors
    ///
    /// Returns an error that names the unusable setting.
    pub fn check(&self) -> Result<(), anyhow::Error> {
        for (name, value) in [
            ("PF_GW_HEADER_READ_TIMEOUT", self.header_read_timeout_secs),
            ("PF_GW_IDLE_TIMEOUT", self.idle_timeout_secs),
            (
                "PF_GW_MAX_CONNECTIONS_PER_CLIENT",
                self.max_connections_per_client.into(),
            ),
        ] {
            anyhow::ensure!(value > 0, "SC-5: {name} must be at least 1");
        }
        anyhow::ensure!(
            self.max_connections > self.max_connections_per_client,
            "SC-5: PF_GW_MAX_CONNECTIONS must be greater than PF_GW_MAX_CONNECTIONS_PER_CLIENT"
        );
        Ok(())
    }
}

/// Configuration for the report artifact upload path.
///
/// When `bucket` is empty, the report worker still runs and marks rows
/// `Ready` with the correct row count, but `output_location` stays
/// `None` — no artifact is written. This is the honest dev-mode
/// default: deployments without object storage aren't blocked from
/// running reports, they just don't get downloadable files.
///
/// **NIST 800-53 Rev 5:** AU-11 — Audit Record Retention
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportsConfig {
    /// Object-storage bucket for report artifacts. Empty disables uploads.
    pub bucket: String,
    /// Optional endpoint override for S3-compatible stores (`MinIO`,
    /// `RustFS`). Absent ⇒ default AWS endpoints via `aws-config`.
    pub endpoint_url: Option<String>,
    /// AWS region. Required by the SDK even for S3-compatible stores;
    /// use `us-gov-west-1` for `GovCloud`, `us-east-1` for most dev
    /// setups.
    pub region: String,
}

impl Default for ReportsConfig {
    fn default() -> Self {
        Self {
            bucket: String::new(),
            endpoint_url: None,
            region: "us-east-1".to_string(),
        }
    }
}

/// Configuration for background cron-like tasks spawned at server startup.
///
/// Tasks are only spawned when the corresponding service handle is wired
/// into [`AppState`](crate::AppState); e.g., the alert retention sweep only
/// runs if [`AppState::alert_service`] is `Some`.
///
/// **NIST 800-53 Rev 5:** AU-11 — Audit Record Retention
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackgroundConfig {
    /// Whether background tasks run at all. Set to `false` for short-lived
    /// one-shot deployments (migrations, smoke tests).
    pub enabled: bool,
    /// How often the alert retention sweep runs, in seconds.
    pub alert_sweep_interval_secs: u64,
    /// How long Resolved alerts are retained, in days. Alerts older than
    /// this are deleted by the retention sweep. Active and Acknowledged
    /// alerts are never swept.
    pub alert_retention_days: i64,
    /// How often the report worker polls for Pending rows, in seconds.
    pub report_poll_interval_secs: u64,
}

impl Default for BackgroundConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            // 1 hour: sweeps rarely vs. alert churn. Can tighten in prod.
            alert_sweep_interval_secs: 3600,
            // 30 days: long enough for post-incident review, short enough
            // to keep the table compact.
            alert_retention_days: 30,
            // 5 seconds: low latency from enqueue to worker pickup without
            // hammering the DB.
            report_poll_interval_secs: 5,
        }
    }
}

impl Default for GatewayConfig {
    fn default() -> Self {
        Self {
            listen_addr: SocketAddr::from(([0, 0, 0, 0], 8443)),
            tls: None,
            insecure_http: false,
            jwt: JwtValidationConfig::default(),
            login: None,
            rate_limit: RateLimitConfig::default(),
            cors: CorsConfig::default(),
            max_body_size: 1_048_576,    // 1 MiB
            max_upload_size: 52_428_800, // 50 MiB
            shutdown_timeout_secs: 30,
            background: BackgroundConfig::default(),
            reports: ReportsConfig::default(),
            database: DatabaseConfig::default(),
            trusted_proxies: Vec::new(),
            connections: ConnectionConfig::default(),
            web_dir: None,
        }
    }
}

/// Token-bucket rate limiting configuration.
///
/// Applies per-IP and per-user limits independently.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RateLimitConfig {
    /// Whether rate limiting is enabled.
    pub enabled: bool,
    /// Maximum requests per second per client IP address.
    pub per_ip_rps: u32,
    /// Burst capacity for the per-IP bucket.
    pub per_ip_burst: u32,
    /// Maximum requests per second per authenticated user.
    pub per_user_rps: u32,
    /// Burst capacity for the per-user bucket.
    pub per_user_burst: u32,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            per_ip_rps: 100,
            per_ip_burst: 200,
            per_user_rps: 50,
            per_user_burst: 100,
        }
    }
}

/// CORS configuration for the API gateway.
///
/// **NIST 800-53 Rev 5:** SC-8 — no wildcard origins allowed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorsConfig {
    /// Allowed origins. Must not contain `*`.
    pub allowed_origins: Vec<String>,
    /// Maximum age (seconds) for preflight cache.
    pub max_age_secs: u64,
}

impl Default for CorsConfig {
    fn default() -> Self {
        Self {
            allowed_origins: Vec::new(),
            max_age_secs: 3600,
        }
    }
}

impl GatewayConfig {
    /// Load configuration from environment variables, falling back to defaults.
    ///
    /// | Variable | Field | Example |
    /// |---|---|---|
    /// | `PF_GW_LISTEN_ADDR` | `listen_addr` | `0.0.0.0:8443` |
    /// | `PF_GW_TLS_CERT` | `tls.cert_path` | `/etc/printforge/tls/tls.crt` |
    /// | `PF_GW_TLS_KEY` | `tls.key_path` | `/etc/printforge/tls/tls.key` |
    /// | `PF_GW_INSECURE_HTTP` | `insecure_http` | `false` |
    /// | `PF_GW_JWT_ISSUER` | `jwt.issuer` | `printforge` |
    /// | `PF_GW_JWT_AUDIENCE` | `jwt.audience` | `printforge-api` |
    /// | `PF_GW_JWT_PUBLIC_KEY_PEM` | `jwt.public_key_pem` | PEM string |
    /// | `PF_GW_RATE_LIMIT_ENABLED` | `rate_limit.enabled` | `true` |
    /// | `PF_GW_MAX_BODY_SIZE` | `max_body_size` | `1048576` |
    /// | `PF_GW_MAX_UPLOAD_SIZE` | `max_upload_size` | `52428800` |
    /// | `PF_GW_SHUTDOWN_TIMEOUT` | `shutdown_timeout_secs` | `30` |
    /// | `PF_GW_RATE_LIMIT_PER_IP_RPS` | `rate_limit.per_ip_rps` | `100` |
    /// | `PF_GW_RATE_LIMIT_PER_IP_BURST` | `rate_limit.per_ip_burst` | `200` |
    /// | `PF_GW_TRUSTED_PROXIES` | `trusted_proxies` | `10.42.0.0/16,192.0.2.10/32` |
    /// | `PF_GW_WEB_DIR` | `web_dir` | `/usr/share/printforge/web` |
    /// | `PF_GW_HEADER_READ_TIMEOUT` | `connections.header_read_timeout_secs` | `10` |
    /// | `PF_GW_IDLE_TIMEOUT` | `connections.idle_timeout_secs` | `75` |
    /// | `PF_GW_MAX_CONNECTIONS` | `connections.max_connections` | `4096` |
    /// | `PF_GW_MAX_CONNECTIONS_PER_CLIENT` | `connections.max_connections_per_client` | `256` |
    ///
    /// Sign-in stays disabled unless the variables of [`OidcConfig::from_vars`]
    /// are set. It also uses:
    ///
    /// | Variable | Field | Example |
    /// |---|---|---|
    /// | `PF_GW_JWT_PRIVATE_KEY_FILE` | `login.signing_key_path` | `/etc/printforge/jwt-signing/jwt-private-key` |
    /// | `PF_AUTH_SESSION_TTL_SECS` | `login.session_ttl` | `3600` |
    /// | `PF_AUTH_ROLE_MAPPINGS` | `login.role_mappings` | `[{"group_pattern":"Print-Admins","target_role":"FleetAdmin"}]` |
    ///
    /// The `PF_DB_*` variables are read by [`DatabaseConfig::from_env`].
    ///
    /// # Errors
    ///
    /// Returns an error if an environment variable is present but contains an
    /// unusable value.
    pub fn from_env() -> Result<Self, anyhow::Error> {
        let mut cfg = Self {
            database: DatabaseConfig::from_env()?,
            connections: ConnectionConfig::from_env()?,
            ..Self::default()
        };

        if let Ok(v) = std::env::var("PF_GW_LISTEN_ADDR") {
            cfg.listen_addr = v
                .parse()
                .map_err(|e| anyhow::anyhow!("invalid PF_GW_LISTEN_ADDR '{v}': {e}"))?;
        }

        cfg.tls = tls_files(
            std::env::var("PF_GW_TLS_CERT").ok(),
            std::env::var("PF_GW_TLS_KEY").ok(),
        )?;

        if let Ok(v) = std::env::var("PF_GW_INSECURE_HTTP") {
            cfg.insecure_http = v
                .parse()
                .map_err(|e| anyhow::anyhow!("invalid PF_GW_INSECURE_HTTP '{v}': {e}"))?;
        }

        if let Ok(v) = std::env::var("PF_GW_JWT_ISSUER") {
            cfg.jwt.issuer = v;
        }

        if let Ok(v) = std::env::var("PF_GW_JWT_AUDIENCE") {
            cfg.jwt.audience = v;
        }

        if let Ok(v) = std::env::var("PF_GW_JWT_PUBLIC_KEY_PEM") {
            cfg.jwt.public_key_pem = v;
        }

        cfg.login = LoginConfig::from_vars(|name| std::env::var(name).ok())?;

        if let Ok(v) = std::env::var("PF_GW_RATE_LIMIT_ENABLED") {
            cfg.rate_limit.enabled = v
                .parse()
                .map_err(|e| anyhow::anyhow!("invalid PF_GW_RATE_LIMIT_ENABLED '{v}': {e}"))?;
        }

        if let Ok(v) = std::env::var("PF_GW_RATE_LIMIT_PER_IP_RPS") {
            cfg.rate_limit.per_ip_rps = v
                .parse()
                .map_err(|e| anyhow::anyhow!("invalid PF_GW_RATE_LIMIT_PER_IP_RPS '{v}': {e}"))?;
        }

        if let Ok(v) = std::env::var("PF_GW_RATE_LIMIT_PER_IP_BURST") {
            cfg.rate_limit.per_ip_burst = v
                .parse()
                .map_err(|e| anyhow::anyhow!("invalid PF_GW_RATE_LIMIT_PER_IP_BURST '{v}': {e}"))?;
        }

        if let Ok(v) = std::env::var("PF_GW_TRUSTED_PROXIES") {
            cfg.trusted_proxies = parse_networks(&v)
                .map_err(|e| anyhow::anyhow!("invalid PF_GW_TRUSTED_PROXIES '{v}': {e}"))?;
        }

        cfg.web_dir = std::env::var_os("PF_GW_WEB_DIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);

        if let Ok(v) = std::env::var("PF_GW_MAX_BODY_SIZE") {
            cfg.max_body_size = v
                .parse()
                .map_err(|e| anyhow::anyhow!("invalid PF_GW_MAX_BODY_SIZE '{v}': {e}"))?;
        }

        if let Ok(v) = std::env::var("PF_GW_MAX_UPLOAD_SIZE") {
            cfg.max_upload_size = v
                .parse()
                .map_err(|e| anyhow::anyhow!("invalid PF_GW_MAX_UPLOAD_SIZE '{v}': {e}"))?;
        }

        if let Ok(v) = std::env::var("PF_GW_SHUTDOWN_TIMEOUT") {
            cfg.shutdown_timeout_secs = v
                .parse()
                .map_err(|e| anyhow::anyhow!("invalid PF_GW_SHUTDOWN_TIMEOUT '{v}': {e}"))?;
        }

        if let Ok(v) = std::env::var("PF_GW_BACKGROUND_ENABLED") {
            cfg.background.enabled = v
                .parse()
                .map_err(|e| anyhow::anyhow!("invalid PF_GW_BACKGROUND_ENABLED '{v}': {e}"))?;
        }

        if let Ok(v) = std::env::var("PF_GW_ALERT_SWEEP_INTERVAL") {
            cfg.background.alert_sweep_interval_secs = v
                .parse()
                .map_err(|e| anyhow::anyhow!("invalid PF_GW_ALERT_SWEEP_INTERVAL '{v}': {e}"))?;
        }

        if let Ok(v) = std::env::var("PF_GW_ALERT_RETENTION_DAYS") {
            cfg.background.alert_retention_days = v
                .parse()
                .map_err(|e| anyhow::anyhow!("invalid PF_GW_ALERT_RETENTION_DAYS '{v}': {e}"))?;
        }

        if let Ok(v) = std::env::var("PF_GW_REPORT_POLL_INTERVAL") {
            cfg.background.report_poll_interval_secs = v
                .parse()
                .map_err(|e| anyhow::anyhow!("invalid PF_GW_REPORT_POLL_INTERVAL '{v}': {e}"))?;
        }

        if let Ok(v) = std::env::var("PF_GW_REPORTS_S3_BUCKET") {
            cfg.reports.bucket = v;
        }
        if let Ok(v) = std::env::var("PF_GW_REPORTS_S3_ENDPOINT") {
            cfg.reports.endpoint_url = Some(v);
        }
        if let Ok(v) = std::env::var("PF_GW_REPORTS_S3_REGION") {
            cfg.reports.region = v;
        }

        Ok(cfg)
    }
}

/// Pairs the certificate and key paths. Setting only one is an error, so that a
/// typo cannot turn TLS off.
fn tls_files(
    cert: Option<String>,
    key: Option<String>,
) -> Result<Option<TlsConfig>, anyhow::Error> {
    let present = |path: Option<String>| path.filter(|p| !p.is_empty());
    match (present(cert), present(key)) {
        (Some(cert), Some(key)) => Ok(Some(TlsConfig {
            cert_path: cert.into(),
            key_path: key.into(),
            ca_bundle_path: None,
            require_client_cert: false,
        })),
        (None, None) => Ok(None),
        _ => anyhow::bail!("PF_GW_TLS_CERT and PF_GW_TLS_KEY must be set together"),
    }
}

/// Parses a comma-separated list of CIDR networks. Blank entries are skipped.
fn parse_networks(list: &str) -> Result<Vec<IpNet>, ipnet::AddrParseError> {
    list.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::parse)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trusted_proxies_parse_as_networks() {
        assert_eq!(parse_networks("").unwrap(), vec![]);
        assert_eq!(parse_networks("10.0.0.0/8, fd00::/8,").unwrap().len(), 2);
        assert!(parse_networks("10.0.0.0/8,proxy.example").is_err());
    }

    #[test]
    fn nist_sc8_tls_needs_both_files() {
        // NIST 800-53 Rev 5: SC-8 — Transmission Confidentiality
        // Evidence: half a TLS configuration is an error, not plain HTTP.
        let path = || Some("/tls/file".to_string());
        assert!(tls_files(path(), path()).unwrap().is_some());
        assert!(tls_files(None, Some(String::new())).unwrap().is_none());
        assert!(tls_files(path(), None).is_err());
        assert!(tls_files(Some(String::new()), path()).is_err());
        assert!(!GatewayConfig::default().insecure_http);
    }

    #[test]
    fn nist_sc5_connection_limits_cannot_be_turned_off() {
        // NIST 800-53 Rev 5: SC-5 — Denial-of-Service Protection
        // Evidence: zero is an error, and so is a client limit that lets one
        // client take every connection.
        let usable = ConnectionConfig::default();
        assert!(usable.check().is_ok());
        let unusable = [
            ConnectionConfig {
                header_read_timeout_secs: 0,
                ..usable
            },
            ConnectionConfig {
                idle_timeout_secs: 0,
                ..usable
            },
            ConnectionConfig {
                max_connections_per_client: 0,
                ..usable
            },
            ConnectionConfig {
                max_connections: usable.max_connections_per_client,
                ..usable
            },
        ];
        for config in unusable {
            assert!(config.check().is_err(), "{config:?}");
        }
    }

    #[test]
    fn default_config_binds_to_8443() {
        let cfg = GatewayConfig::default();
        assert_eq!(cfg.listen_addr.port(), 8443);
    }

    #[test]
    fn default_body_limits() {
        let cfg = GatewayConfig::default();
        assert_eq!(cfg.max_body_size, 1_048_576);
        assert_eq!(cfg.max_upload_size, 52_428_800);
    }

    #[test]
    fn nist_sc8_default_cors_has_no_wildcard() {
        // NIST 800-53 Rev 5: SC-8 — Transmission Confidentiality
        // Evidence: Default CORS config does not allow any origin (no wildcard).
        let cfg = CorsConfig::default();
        assert!(cfg.allowed_origins.is_empty());
        assert!(!cfg.allowed_origins.contains(&"*".to_string()));
    }

    #[test]
    fn config_serializes_round_trip() {
        let cfg = GatewayConfig::default();
        let json = serde_json::to_string(&cfg).unwrap();
        let parsed: GatewayConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.listen_addr, cfg.listen_addr);
        assert_eq!(parsed.max_body_size, cfg.max_body_size);
    }

    #[test]
    fn rate_limit_defaults_are_reasonable() {
        let cfg = RateLimitConfig::default();
        assert!(cfg.enabled);
        assert!(cfg.per_ip_rps > 0);
        assert!(cfg.per_ip_burst >= cfg.per_ip_rps);
    }

    fn login_from(extra: &[(&str, &str)]) -> Result<Option<LoginConfig>, anyhow::Error> {
        let mut vars = vec![
            ("PF_AUTH_OIDC_ISSUER_URL", "https://idp.example.mil"),
            ("PF_AUTH_OIDC_CLIENT_ID", "printforge-api"),
            ("PF_AUTH_OIDC_REDIRECT_URI", "https://pf.example.mil/cb"),
            ("PF_GW_JWT_PRIVATE_KEY_FILE", "/keys/jwt-private-key"),
        ];
        vars.retain(|(name, _)| !extra.iter().any(|(n, _)| n == name));
        vars.extend(extra);
        LoginConfig::from_vars(|name| {
            vars.iter()
                .find(|(n, _)| *n == name)
                .map(|(_, v)| (*v).to_string())
        })
    }

    #[test]
    fn login_is_disabled_without_a_provider() {
        assert!(LoginConfig::from_vars(|_| None).unwrap().is_none());
        assert!(login_from(&[]).unwrap().is_some());
        let uri = ("PF_AUTH_OIDC_REDIRECT_URI", "https://pf.example.mil/cb\n");
        let login = login_from(&[uri]).unwrap().unwrap();
        assert_eq!(login.oidc.redirect_uri, "https://pf.example.mil/cb");
    }

    #[test]
    fn unusable_login_settings_are_an_error() {
        for bad in [
            ("PF_GW_JWT_PRIVATE_KEY_FILE", ""),
            ("PF_AUTH_SESSION_TTL_SECS", "0"),
            ("PF_AUTH_SESSION_TTL_SECS", "3601"),
            ("PF_AUTH_ROLE_MAPPINGS", "not json"),
        ] {
            assert!(login_from(&[bad]).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn nist_ac6_role_mappings_that_match_too_much_are_refused() {
        // NIST 800-53 Rev 5: AC-6 — Least Privilege
        // Evidence: a typo cannot give a whole directory an admin role.
        for (group, role) in [
            ("*", "SiteAdmin"),
            ("Print-*", "FleetAdmin"),
            ("Print-Admins", "Fleetadmin"),
            ("Print-Site", "SiteAdmin"),
            ("Print-Site", "SiteAdmin:"),
            ("Print-*", "SiteAdmin:LANGLEY"),
            ("", "User"),
        ] {
            let json = format!(r#"[{{"group_pattern":"{group}","target_role":"{role}"}}]"#);
            assert!(parse_role_mappings(&json).is_err(), "{group} -> {role}");
        }
        for (group, role) in [("Site-*", "SiteAdmin"), ("5f0c-id", "SiteAdmin:LANGLEY")] {
            let json = format!(r#"[{{"group_pattern":"{group}","target_role":"{role}"}}]"#);
            assert!(parse_role_mappings(&json).is_ok(), "{group} -> {role}");
        }
    }
}
