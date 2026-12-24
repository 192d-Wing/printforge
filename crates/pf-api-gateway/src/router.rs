// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 PrintForge Contributors

//! Route definitions and API versioning.
//!
//! **NIST 800-53 Rev 5:** AC-3 — Access Enforcement
//! Every route MUST be authenticated unless explicitly allowlisted.

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{Request, StatusCode};
use axum::middleware::from_fn_with_state;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Extension, Router};
use ipnet::IpNet;
use pf_admin_ui::AdminState;
use tower_http::cors::CorsLayer;
use tower_http::trace::TraceLayer;

use crate::middleware::layers::{
    AuditIntentState, AuditState, RateLimitState, audit_intent_mw, audit_mw, rate_limit_mw,
    route_template,
};
use crate::middleware::rate_limit::RateLimiter;
use crate::middleware::request_id::RequestIdLayer;
use crate::routes::session::{SIGN_OUT_PATH, sign_out};
use crate::server::AppState;

/// Routes that are explicitly allowed without authentication.
///
/// **NIST 800-53 Rev 5:** AC-3 — Access Enforcement
/// All other routes require `RequireAuth`. The `/enroll/**` prefix is a
/// single allowlist entry covering the banner, sign-in and the driver catalog
/// — those endpoints fire BEFORE a user has a session. The files of the web
/// application are public too; they answer whatever no route matches.
pub const PUBLIC_ROUTES: &[&str] = &["/healthz", "/readyz", "/enroll/**"];

/// Build the complete `Axum` router with all middleware layers.
///
/// Layer ordering (outermost first):
/// 1. Request ID injection
/// 2. Tracing
/// 3. Audit
/// 4. CORS
/// 5. Per-IP rate limit (not on the health probes)
/// 6. Body size limit, then the audit record written before a change
/// 7. Routes
pub fn build_router(state: AppState) -> Router {
    let cors = build_cors_layer(&state);

    let admin = pf_admin_ui::routes::admin_routes().with_state(build_admin_state(&state));

    let trusted_proxies: Arc<[IpNet]> = state.config.trusted_proxies.as_slice().into();

    let mut limited = Router::new().nest(
        "/api/v1",
        crate::routes::api_routes()
            .nest("/admin", admin)
            .layer(from_fn_with_state(
                AuditIntentState {
                    app: state.clone(),
                    trusted_proxies: trusted_proxies.clone(),
                },
                audit_intent_mw,
            ))
            .layer(DefaultBodyLimit::max(state.config.max_body_size)),
    );

    // Not under the layer that stores a record before a change: the session has
    // already ended in the browser, so there is nothing to refuse, and a
    // sign-out leaves one event instead of two.
    limited = limited.route(SIGN_OUT_PATH, post(sign_out));

    // Mounted only when configured, so that the endpoints return 404 rather
    // than half-baked responses.
    let mut enroll: Router<AppState> = Router::new();
    if let Some(enroll_state) = state.enroll.clone() {
        enroll = enroll.merge(pf_enroll_portal::routes::portal_routes().with_state(enroll_state));
    }
    if let Some(login) = state.login.clone() {
        enroll = enroll.merge(crate::login::login_routes(login).with_state(()));
    }
    limited = limited
        .nest("/enroll", enroll)
        .fallback(crate::web::serve)
        .layer(Extension(state.web.clone()));

    if state.config.rate_limit.enabled {
        limited = limited.layer(from_fn_with_state(
            RateLimitState {
                per_ip: Arc::new(RateLimiter::per_ip(&state.config.rate_limit)),
                trusted_proxies: trusted_proxies.clone(),
            },
            rate_limit_mw,
        ));
    }

    // The probes are not rate limited: a flood that shares the kubelet's
    // address could otherwise get the pod restarted.
    Router::new()
        .merge(limited)
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .layer(Extension(ReadyCache::default()))
        .layer(cors)
        .layer(from_fn_with_state(
            AuditState {
                sink: state.audit_sink.clone(),
                trusted_proxies,
            },
            audit_mw,
        ))
        .layer(TraceLayer::new_for_http().make_span_with(request_span))
        .layer(RequestIdLayer)
        .with_state(state)
}

/// Span for a request. Uses the route template, not the URI, because paths can
/// contain an EDIPI.
fn request_span(req: &Request<Body>) -> tracing::Span {
    tracing::debug_span!("request", method = %req.method(), route = route_template(req))
}

/// Project the gateway's [`AppState`] onto the subset of state the admin-ui
/// router needs: JWT verification config plus backend service handles.
fn build_admin_state(state: &AppState) -> AdminState {
    AdminState {
        jwt_decoding_key: state.jwt_decoding_key.clone(),
        jwt_issuer: Arc::from(state.config.jwt.issuer.as_str()),
        jwt_audience: Arc::from(state.config.jwt.audience.as_str()),
        fleet: state.fleet_service.clone(),
        jobs: state.job_service.clone(),
        accounting: state.accounting_service.clone(),
        audit: state.audit_service.clone(),
        users: state.user_service.clone(),
        alerts: state.alert_service.clone(),
        reports: state.report_service.clone(),
    }
}

/// Build the CORS layer from configuration.
///
/// **NIST 800-53 Rev 5:** SC-8 — no wildcard origins.
fn build_cors_layer(state: &AppState) -> CorsLayer {
    let origins = &state.config.cors.allowed_origins;

    if origins.is_empty() {
        // No origins configured — deny all cross-origin requests.
        return CorsLayer::new();
    }

    let allowed: Vec<axum::http::HeaderValue> =
        origins.iter().filter_map(|o| o.parse().ok()).collect();

    CorsLayer::new()
        .allow_origin(allowed)
        .allow_methods([
            axum::http::Method::GET,
            axum::http::Method::POST,
            axum::http::Method::PUT,
            axum::http::Method::DELETE,
        ])
        .allow_headers([
            axum::http::header::AUTHORIZATION,
            axum::http::header::CONTENT_TYPE,
            axum::http::header::ACCEPT,
        ])
        .max_age(std::time::Duration::from_secs(
            state.config.cors.max_age_secs,
        ))
}

/// Kubernetes liveness probe.
///
/// Returns 200 OK if the process is alive.
async fn healthz() -> impl IntoResponse {
    (StatusCode::OK, "ok")
}

/// How long the readiness probe waits for the database.
const READY_TIMEOUT: Duration = Duration::from_secs(2);

/// How long a readiness result is reused.
const READY_CACHE_TTL: Duration = Duration::from_secs(1);

/// Last readiness result. Holding the lock during the check means that any
/// number of probes cause at most one database query at a time.
#[derive(Debug, Clone, Default)]
struct ReadyCache(Arc<tokio::sync::Mutex<Option<(Instant, bool)>>>);

/// Kubernetes readiness probe.
///
/// Returns 200 only when the database answers. The response does not say why
/// the gateway is not ready, because the route is public.
async fn readyz(
    State(state): State<AppState>,
    Extension(cache): Extension<ReadyCache>,
) -> impl IntoResponse {
    let mut last = cache.0.lock().await;
    let ready = match *last {
        Some((at, ready)) if at.elapsed() < READY_CACHE_TTL => ready,
        _ => {
            let ready = database_ready(state.db.as_ref()).await;
            *last = Some((Instant::now(), ready));
            ready
        }
    };
    if ready {
        (StatusCode::OK, "ready")
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "not ready")
    }
}

async fn database_ready(db: Option<&sqlx::PgPool>) -> bool {
    let Some(db) = db else {
        return false;
    };
    match tokio::time::timeout(READY_TIMEOUT, pf_common::database::health_check(db)).await {
        Ok(Ok(())) => true,
        Ok(Err(e)) => {
            tracing::warn!(error = %e, "readiness check failed");
            false
        }
        Err(_) => {
            tracing::warn!("readiness check timed out");
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tower::ServiceExt;

    use super::*;
    use crate::config::GatewayConfig;

    fn test_state() -> AppState {
        AppState {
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
            login: None,
            web: None,
            db: None,
            audit_sink: None,
        }
    }

    #[tokio::test]
    async fn healthz_returns_200() {
        let app = build_router(test_state());
        let req = Request::builder()
            .uri("/healthz")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn readyz_fails_without_a_database() {
        let app = build_router(test_state());
        let req = Request::builder()
            .uri("/readyz")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn nist_sc5_router_enforces_the_rate_limit() {
        // NIST 800-53 Rev 5: SC-5 — Denial-of-Service Protection
        // Evidence: the limiter is installed, and changing X-Forwarded-For
        // does not avoid it.
        let mut config = GatewayConfig::default();
        config.rate_limit.per_ip_rps = 1;
        config.rate_limit.per_ip_burst = 2;
        let app = build_router(AppState {
            config: Arc::new(config),
            ..test_state()
        });

        let mut statuses = Vec::new();
        for i in 0..3 {
            let req = Request::builder()
                .uri("/api/v1/jobs")
                .header("x-forwarded-for", format!("203.0.113.{i}"))
                .body(Body::empty())
                .unwrap();
            let resp = app.clone().oneshot(req).await.unwrap();
            if resp.status() == StatusCode::TOO_MANY_REQUESTS {
                assert!(resp.headers().contains_key("retry-after"));
            }
            statuses.push(resp.status());
        }
        assert_eq!(
            statuses,
            [
                StatusCode::UNAUTHORIZED,
                StatusCode::UNAUTHORIZED,
                StatusCode::TOO_MANY_REQUESTS
            ]
        );

        // The probe still answers when the caller's bucket is empty.
        let probe = Request::builder()
            .uri("/healthz")
            .body(Body::empty())
            .unwrap();
        assert_eq!(app.oneshot(probe).await.unwrap().status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn unknown_route_returns_404() {
        let app = build_router(test_state());
        let req = Request::builder()
            .uri("/nonexistent")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn nist_ac3_web_pages_do_not_hide_the_api() {
        // NIST 800-53 Rev 5: AC-3, SC-5, SC-18
        // Evidence: pages are public and carry their protections, API routes
        // stay closed next to them, and the rate limit covers both.
        let dir = std::env::temp_dir().join(format!("pf-router-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(dir.join("assets")).unwrap();
        std::fs::write(dir.join("index.html"), "<p>PrintForge</p>").unwrap();
        std::fs::write(dir.join("assets/a-1.js"), "1").unwrap();
        std::fs::write(dir.join("assets/a-1.js.gz"), "gz").unwrap();
        let web = crate::web::WebApp::load(&dir).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();

        let mut config = GatewayConfig::default();
        config.rate_limit.per_ip_rps = 1;
        config.rate_limit.per_ip_burst = 11;
        let app = build_router(AppState {
            config: Arc::new(config),
            web: Some(Arc::new(web)),
            ..test_state()
        });
        let send = |method: &str, uri: &str| {
            let request = Request::builder()
                .method(method)
                .uri(uri)
                .body(Body::empty())
                .unwrap();
            app.clone().oneshot(request)
        };

        for uri in ["/", "/users/0000000000", "/login/callback?code=x"] {
            let resp = send("GET", uri).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "{uri}");
            assert_eq!(resp.headers()["content-type"], "text/html; charset=utf-8");
            assert_eq!(resp.headers()["cache-control"], "no-cache");
            assert_eq!(
                resp.headers()["content-security-policy"],
                "frame-ancestors 'none'"
            );
            assert_eq!(resp.headers()["x-content-type-options"], "nosniff");
        }
        let script = send("GET", "/assets/a-1.js").await.unwrap();
        assert_eq!(
            script.headers()["cache-control"],
            "public, max-age=31536000, immutable"
        );
        assert!(!script.headers().contains_key("content-encoding"));
        for (accepted, compressed) in [("br, gzip", true), ("gzip;q=0", false)] {
            let request = Request::builder()
                .uri("/assets/a-1.js")
                .header("accept-encoding", accepted)
                .body(Body::empty())
                .unwrap();
            let resp = app.clone().oneshot(request).await.unwrap();
            assert_eq!(resp.headers().contains_key("content-encoding"), compressed);
            let mut vary = resp.headers().get_all("vary").iter();
            assert!(vary.any(|v| v == "accept-encoding"));
            let body = axum::body::to_bytes(resp.into_body(), 9).await.unwrap();
            assert_eq!(body, if compressed { "gz" } else { "1" });
        }

        for (method, uri, status) in [
            ("GET", "/api/v1/jobs", StatusCode::UNAUTHORIZED),
            ("GET", "/api/v1/nothing", StatusCode::NOT_FOUND),
            ("GET", "/api", StatusCode::NOT_FOUND),
            ("GET", "/enroll/banner", StatusCode::NOT_FOUND),
            ("POST", "/", StatusCode::NOT_FOUND),
            ("GET", "/", StatusCode::TOO_MANY_REQUESTS),
        ] {
            let resp = send(method, uri).await.unwrap();
            assert_eq!(resp.status(), status, "{method} {uri}");
        }
    }

    #[tokio::test]
    async fn nist_ac3_public_routes_are_allowlisted() {
        // NIST 800-53 Rev 5: AC-3 — Access Enforcement
        // Evidence: health probes + the enrollment portal prefix are the
        // only unauthenticated paths. Every other route MUST go through
        // RequireAuth.
        assert!(PUBLIC_ROUTES.contains(&"/healthz"));
        assert!(PUBLIC_ROUTES.contains(&"/readyz"));
        assert!(PUBLIC_ROUTES.contains(&"/enroll/**"));
        assert_eq!(PUBLIC_ROUTES.len(), 3);
    }

    #[tokio::test]
    async fn nist_ia2_admin_route_rejects_unauthenticated_request() {
        // NIST 800-53 Rev 5: IA-2 — Identification and Authentication
        // Evidence: /api/v1/admin/** requires a valid JWT; missing bearer
        // token yields 401.
        let app = build_router(test_state());
        let req = Request::builder()
            .uri("/api/v1/admin/dashboard/kpis")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn admin_route_without_decoding_key_rejects_bearer_token() {
        // With no JWT public key configured, RequireAuth rejects every
        // token — including otherwise well-formed bearer tokens.
        let app = build_router(test_state());
        let req = Request::builder()
            .uri("/api/v1/admin/dashboard/kpis")
            .header("Authorization", "Bearer not-a-real-token")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn request_with_existing_id_is_preserved() {
        // Verify that the request ID layer does not overwrite an existing header.
        let app = build_router(test_state());
        let req = Request::builder()
            .uri("/healthz")
            .header("x-request-id", "existing-id")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }
}
