//! Security events module — audit-log retrieval for authenticated users.

pub mod dto;
pub mod repository;
pub mod service;

pub use repository::SecurityEventRow;

use std::collections::HashMap;
use std::net::SocketAddr;

use axum::{
    extract::{ConnectInfo, Query, State},
    http::HeaderMap,
    routing::get,
    Router,
};

use crate::common::errors::{AppError, AppResult};
use crate::common::{jwt, response::ApiResponse};
use crate::modules::openapi::dto::{ErrorResponse, SecurityEventListApiResponse};
use crate::modules::sessions;
use crate::AppState;

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

/// Build the Axum router for the security-events module.
///
/// Merge this into the main application router to activate the
/// `GET /auth/security-events` endpoint.
pub fn router() -> Router<AppState> {
    Router::new().route("/auth/security-events", get(list_handler))
}

// ---------------------------------------------------------------------------
// Private helpers
// ---------------------------------------------------------------------------

/// Extract a Bearer token from the `Authorization` header.
fn extract_bearer_token(headers: &HeaderMap) -> Option<String> {
    let value = headers.get("authorization")?.to_str().ok()?;
    let token = value.strip_prefix("Bearer ")?;
    if token.is_empty() {
        return None;
    }
    Some(token.to_string())
}

/// Parse a query parameter as `i64`, falling back to the provided default
/// when the key is absent or the value does not parse.
fn parse_i64_param(params: &HashMap<String, String>, key: &str, default: i64) -> i64 {
    params
        .get(key)
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(default)
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

/// `GET /auth/security-events` — list security events for the
/// authenticated user.
///
/// Supports optional `?limit`, `?offset`, and `?event_type` query params.
#[utoipa::path(
    get,
    path = "/auth/security-events",
    tag = "security-events",
    security(
        ("bearer_auth" = [])
    ),
    params(
        ("limit" = Option<i64>, Query, description = "Maximum number of events to return (default: 20)"),
        ("offset" = Option<i64>, Query, description = "Number of events to skip (default: 0)"),
        ("event_type" = Option<String>, Query, description = "Filter by event type"),
    ),
    responses(
        (status = 200, description = "Security events list returned", body = SecurityEventListApiResponse,
            example = json!({"data": {"events": [{"id": "11111111-1111-1111-1111-111111111111", "event_type": "login", "ip_address": "192.0.2.1", "user_agent": "Mozilla/5.0 ExampleBrowser", "metadata": {"provider": "credentials"}, "created_at": "2026-01-01T12:00:00Z"}, {"id": "22222222-2222-2222-2222-222222222222", "event_type": "password_changed", "ip_address": "192.0.2.1", "metadata": {}, "created_at": "2026-01-01T11:00:00Z"}], "pagination": {"total": 42, "limit": 20, "offset": 0}}, "status": "ok"})),
        (status = 400, description = "Bad request", body = ErrorResponse),
        (status = 401, description = "Unauthorized", body = ErrorResponse),
    )
)]
async fn list_handler(
    State(state): State<AppState>,
    ConnectInfo(_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> AppResult<ApiResponse<dto::SecurityEventListResponse>> {
    let token = extract_bearer_token(&headers)
        .ok_or_else(|| AppError::Validation("missing or invalid Authorization header".into()))?;

    let claims = jwt::decode_access_token(&token, &state.jwt_access_secret)
        .map_err(|_| AppError::Validation("invalid or expired access token".into()))?;

    let _session = sessions::repository::find_session_by_id(&state.db, claims.sid)
        .await?
        .ok_or_else(|| AppError::Validation("invalid or expired session".into()))?;

    let limit = parse_i64_param(&params, "limit", 20);
    let offset = parse_i64_param(&params, "offset", 0);
    let event_type = params.get("event_type").cloned();

    let resp = service::list(&state, claims.sub, limit, offset, event_type).await?;
    Ok(ApiResponse::ok(resp))
}
