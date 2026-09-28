//! Health-check routes.
//!
//! Four endpoints are exposed:
//!
//! - `GET /health` — bare alias useful for platform liveness probes
//!   that expect a single, top-level prefix. Never touches the DB.
//! - `GET /api/health` — versioned alias that matches the `/api/...`
//!   convention every feature module will follow. Never touches the DB.
//! - `GET /api/health/db` — readiness probe: runs a `SELECT 1` against
//!   the Postgres pool and reports connectivity. Returns HTTP 200 with
//!   `database: "connected"` on success, or HTTP 503 with
//!   `database: "disconnected"` when the round-trip fails.
//! - `GET /api/health/redis` — readiness probe: reports Redis
//!   connectivity status. Returns `redis: "disabled"` (HTTP 200) when
//!   `REDIS_ENABLED=false`, `redis: "connected"` (HTTP 200) when the
//!   PING succeeds, or `redis: "unavailable"` (HTTP 503) on error.

use axum::{extract::State, http::StatusCode, response::IntoResponse, routing::get, Json, Router};
use serde_json::{json, Value};

use crate::{common::redis, db, AppState};

const SERVICE_NAME: &str = "api";

/// Returns the merged health router. Liveness includes immutable build
/// metadata from `AppState`; readiness handlers use the same state for their
/// existing database and Redis checks.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/health", get(health))
        .route("/api/health", get(api_health))
        .route("/api/health/db", get(health_db))
        .route("/api/health/redis", get(health_redis))
}

/// Liveness probe — returns a static JSON payload indicating the
/// service is running. Never touches the database.
///
/// Response body example:
/// ```json
/// {"status": "ok", "service": "api"}
/// ```
#[utoipa::path(
    get,
    path = "/health",
    tag = "health",
    responses(
        (status = 200, description = "Service is running", body = String)
    )
)]
async fn health(State(state): State<AppState>) -> impl IntoResponse {
    // The shape is fixed by the public API contract; do not route
    // through `ApiResponse` (which would drop the `service` field).
    let body = with_build_info(
        json!({
            "status": "ok",
            "service": SERVICE_NAME,
        }),
        &state.config.api_source_fingerprint,
    );
    Json(body)
}

/// OpenAPI-documented thin wrapper around [`health`] for the
/// `/api/health` path so each mount point can carry its own
/// `#[utoipa::path]` annotation.
#[utoipa::path(
    get,
    path = "/api/health",
    tag = "health",
    responses(
        (status = 200, description = "Service is running", body = String)
    )
)]
async fn api_health(State(state): State<AppState>) -> impl IntoResponse {
    health(State(state)).await
}

/// Readiness probe that confirms the Postgres pool can serve a query.
///
/// Returns:
/// - `200 OK` with `{"status":"ok","service":"api","database":"connected"}`
///   when `SELECT 1` succeeds.
/// - `503 Service Unavailable` with the same body shape but
///   `status: "error"` and `database: "disconnected"` when the
///   round-trip fails (connection refused, auth failure, pool
///   exhaustion, etc.).
#[utoipa::path(
    get,
    path = "/api/health/db",
    tag = "health",
    responses(
        (status = 200, description = "Database is reachable", body = String),
        (status = 503, description = "Database is unreachable", body = String)
    )
)]
async fn health_db(State(state): State<AppState>) -> impl IntoResponse {
    match db::check_pool(&state.db).await {
        Ok(_) => {
            let body = with_build_info(
                json!({
                    "status": "ok",
                    "service": SERVICE_NAME,
                    "database": "connected",
                }),
                &state.config.api_source_fingerprint,
            );
            (StatusCode::OK, Json(body))
        }
        Err(err) => {
            // Log the underlying sqlx error so operators can correlate
            // the 503 with the actual failure mode; keep the wire
            // payload generic so we do not leak connection strings or
            // database internals to anonymous probers.
            tracing::error!(error = %err, "database readiness check failed");
            let body = with_build_info(
                json!({
                    "status": "error",
                    "service": SERVICE_NAME,
                    "database": "disconnected",
                }),
                &state.config.api_source_fingerprint,
            );
            (StatusCode::SERVICE_UNAVAILABLE, Json(body))
        }
    }
}

/// Reports Redis connectivity.
///
/// Returns:
/// - `200 OK` with `redis: "disabled"` when Redis is not configured.
/// - `200 OK` with `redis: "connected"` when PING succeeds.
/// - `503 Service Unavailable` with `redis: "unavailable"` when the
///   client is configured but the PING fails.
#[utoipa::path(
    get,
    path = "/api/health/redis",
    tag = "health",
    responses(
        (status = 200, description = "Redis is connected or disabled", body = String),
        (status = 503, description = "Redis is configured but unreachable", body = String)
    )
)]
async fn health_redis(State(state): State<AppState>) -> impl IntoResponse {
    match &state.redis {
        None => {
            let body = with_build_info(
                json!({
                    "status": "ok",
                    "service": SERVICE_NAME,
                    "redis": "disabled",
                }),
                &state.config.api_source_fingerprint,
            );
            (StatusCode::OK, Json(body))
        }
        Some(client) => {
            let mut c = client.clone();
            match redis::ping(&mut c).await {
                Ok(()) => {
                    let body = with_build_info(
                        json!({
                            "status": "ok",
                            "service": SERVICE_NAME,
                            "redis": "connected",
                        }),
                        &state.config.api_source_fingerprint,
                    );
                    (StatusCode::OK, Json(body))
                }
                Err(err) => {
                    tracing::error!(error = %err, "Redis readiness check failed");
                    let body = with_build_info(
                        json!({
                            "status": "error",
                            "service": SERVICE_NAME,
                            "redis": "unavailable",
                        }),
                        &state.config.api_source_fingerprint,
                    );
                    (StatusCode::SERVICE_UNAVAILABLE, Json(body))
                }
            }
        }
    }
}

fn with_build_info(mut body: Value, source_fingerprint: &str) -> Value {
    body.as_object_mut()
        .expect("health payloads must be JSON objects")
        .insert(
            "build".to_string(),
            json!({
                "source_fingerprint": source_fingerprint,
            }),
        );
    body
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_payload_preserves_existing_fields_and_adds_fingerprint() {
        let body = with_build_info(
            json!({
                "status": "ok",
                "service": SERVICE_NAME,
            }),
            &"a".repeat(64),
        );

        assert_eq!(body["status"], "ok");
        assert_eq!(body["service"], SERVICE_NAME);
        assert_eq!(body["build"]["source_fingerprint"], "a".repeat(64));
    }
}
