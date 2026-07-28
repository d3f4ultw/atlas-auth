//! TOTP 2FA router — wires HTTP endpoints to the service layer.
//!
//! All handlers except [`challenge_verify_handler`] require a valid
//! Bearer JWT that resolves to a live session.

pub mod dto;
pub mod repository;
pub mod service;

use std::net::SocketAddr;

use axum::{
    extract::{ConnectInfo, State},
    http::HeaderMap,
    routing::{get, post},
    Json, Router,
};
use uuid::Uuid;

use crate::common::errors::{AppError, AppResult};
use crate::common::{self, response::ApiResponse};
use crate::modules::openapi::dto::{
    EmptyOkApiResponse, ErrorResponse, RecoveryCodesRegenerateApiResponse,
    TwoFactorChallengeVerifyApiResponse, TwoFactorConfirmApiResponse, TwoFactorEnrollApiResponse,
    TwoFactorStatusApiResponse,
};
use crate::modules::sessions;
use crate::AppState;

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

/// Build the Axum router for the TOTP 2FA module.
///
/// Merge this into the main application router to activate all 2FA endpoints.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/auth/2fa/status", get(status_handler))
        .route("/auth/2fa/enroll", post(enroll_handler))
        .route("/auth/2fa/confirm", post(confirm_handler))
        .route("/auth/2fa/disable", post(disable_handler))
        .route(
            "/auth/2fa/recovery-codes/regenerate",
            post(regenerate_handler),
        )
        .route(
            "/auth/challenge/status",
            post(challenge_status_handler),
        )
}

/// Returns only the challenge-verify route for per-IP rate limiting
/// (5 req / 60 s). Apply `common::middleware::two_factor_rate_limit_layer()`
/// before merging.
pub(crate) fn rate_limited_router() -> Router<AppState> {
    Router::new().route("/auth/2fa/challenge/verify", post(challenge_verify_handler))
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

/// Extract a request header value as an owned `String`.
fn header_to_str(headers: &HeaderMap, name: &str) -> Option<String> {
    headers.get(name)?.to_str().ok().map(|s| s.to_string())
}

/// Validate the user session from the `Authorization: Bearer <JWT>` header.
///
/// # Steps
/// 1. Extract the Bearer token.
/// 2. Decode the JWT access token (verifying expiry via the library).
/// 3. Look up the session row — the [`sessions::repository::find_session_by_id`]
///    query already filters `expires_at > NOW()` and `revoked_at IS NULL`,
///    so a `None` result means the session is invalid / expired / revoked.
///
/// # Returns
/// A tuple of `(user_id, session_row)` on success.
async fn validate_bearer_session(
    state: &AppState,
    headers: &HeaderMap,
) -> AppResult<(Uuid, sessions::SessionRow)> {
    let token = extract_bearer_token(headers).ok_or_else(|| {
        AppError::Authentication("missing or invalid Authorization header".into())
    })?;

    let claims = common::jwt::decode_access_token(&token, &state.jwt_access_secret)
        .map_err(|_| AppError::Authentication("invalid or expired access token".into()))?;

    let session = sessions::repository::find_session_by_id(&state.db, claims.sid)
        .await?
        .ok_or_else(|| AppError::Authentication("invalid or expired session".into()))?;

    Ok((claims.sub, session))
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

/// `GET /auth/2fa/status` — return whether TOTP is enabled and how many
/// recovery codes remain.
#[utoipa::path(
    get,
    path = "/auth/2fa/status",
    tag = "2fa",
    security(
        ("bearer_auth" = [])
    ),
    responses(
        (status = 200, description = "TOTP 2FA status returned", body = TwoFactorStatusApiResponse),
        (status = 401, description = "Unauthorized", body = ErrorResponse),
    )
)]
async fn status_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> AppResult<ApiResponse<dto::StatusResponse>> {
    let (user_id, _session) = validate_bearer_session(&state, &headers).await?;
    let resp = service::status(&state, user_id).await?;
    Ok(ApiResponse::ok(resp))
}

/// `POST /auth/2fa/enroll` — begin TOTP enrollment, returning the
/// `otpauth://` URI and a Base32 display secret.
#[utoipa::path(
    post,
    path = "/auth/2fa/enroll",
    tag = "2fa",
    security(
        ("bearer_auth" = [])
    ),
    responses(
        (status = 200, description = "TOTP enrollment initiated", body = TwoFactorEnrollApiResponse,
            example = json!({"data": {"secret_display": "JBSWY3DPEHPK3PXP", "uri": "otpauth://totp/AdvancedAuth:user@example.com?secret=JBSWY3DPEHPK3PXP&issuer=AdvancedAuth"}, "status": "ok"})),
        (status = 401, description = "Unauthorized", body = ErrorResponse),
    )
)]
async fn enroll_handler(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> AppResult<ApiResponse<dto::EnrollResponse>> {
    let (user_id, _session) = validate_bearer_session(&state, &headers).await?;
    let ip = addr.ip().to_string();
    let ua = header_to_str(&headers, "user-agent");
    let resp = service::enroll(&state, user_id, Some(&ip), ua.as_deref()).await?;
    Ok(ApiResponse::ok(resp))
}

/// `POST /auth/2fa/confirm` — verify the first TOTP code against the
/// pending secret and finalize enrollment (issuing recovery codes).
#[utoipa::path(
    post,
    path = "/auth/2fa/confirm",
    tag = "2fa",
    request_body = crate::modules::two_factor::dto::ConfirmRequest,
    security(
        ("bearer_auth" = [])
    ),
    responses(
        (status = 200, description = "TOTP enrollment confirmed, recovery codes issued", body = TwoFactorConfirmApiResponse,
            example = json!({"data": {"recovery_codes": ["XXXX-XXXX-XXXX-XXXX", "YYYY-YYYY-YYYY-YYYY"]}, "status": "ok"})),
        (status = 400, description = "Bad request", body = ErrorResponse),
        (status = 401, description = "Unauthorized", body = ErrorResponse),
    )
)]
async fn confirm_handler(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<dto::ConfirmRequest>,
) -> AppResult<ApiResponse<dto::ConfirmResponse>> {
    let (user_id, _session) = validate_bearer_session(&state, &headers).await?;
    let ip = addr.ip().to_string();
    let ua = header_to_str(&headers, "user-agent");
    let resp = service::confirm(&state, user_id, &body.code, Some(&ip), ua.as_deref()).await?;
    Ok(ApiResponse::ok(resp))
}

/// `POST /auth/2fa/disable` — turn off TOTP for the authenticated user.
/// A valid TOTP code (or recovery code) plus the account password are
/// required.
#[utoipa::path(
    post,
    path = "/auth/2fa/disable",
    tag = "2fa",
    request_body = crate::modules::two_factor::dto::DisableRequest,
    security(
        ("bearer_auth" = [])
    ),
    responses(
        (status = 200, description = "TOTP disabled successfully", body = EmptyOkApiResponse),
        (status = 400, description = "Bad request", body = ErrorResponse),
        (status = 401, description = "Unauthorized", body = ErrorResponse),
    )
)]
async fn disable_handler(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<dto::DisableRequest>,
) -> AppResult<ApiResponse<()>> {
    let (user_id, _session) = validate_bearer_session(&state, &headers).await?;
    let ip = addr.ip().to_string();
    let ua = header_to_str(&headers, "user-agent");
    service::disable(
        &state,
        user_id,
        &body.code,
        body.password.as_deref(),
        Some(&ip),
        ua.as_deref(),
    )
    .await?;
    Ok(ApiResponse::empty())
}

/// `POST /auth/2fa/recovery-codes/regenerate` — replace existing recovery
/// codes with a fresh set.  Requires a valid TOTP code (recovery codes are
/// NOT accepted for this operation).
#[utoipa::path(
    post,
    path = "/auth/2fa/recovery-codes/regenerate",
    tag = "2fa",
    request_body = crate::modules::two_factor::dto::RecoveryCodesRegenerateRequest,
    security(
        ("bearer_auth" = [])
    ),
    responses(
        (status = 200, description = "Recovery codes regenerated", body = RecoveryCodesRegenerateApiResponse,
            example = json!({"data": {"recovery_codes": ["AAAA-BBBB-CCCC-DDDD", "EEEE-FFFF-GGGG-HHHH"]}, "status": "ok"})),
        (status = 400, description = "Bad request", body = ErrorResponse),
        (status = 401, description = "Unauthorized", body = ErrorResponse),
    )
)]
async fn regenerate_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<dto::RecoveryCodesRegenerateRequest>,
) -> AppResult<ApiResponse<dto::RecoveryCodesRegenerateResponse>> {
    let (user_id, _session) = validate_bearer_session(&state, &headers).await?;
    let resp = service::regenerate_recovery_codes(&state, user_id, &body.code).await?;
    Ok(ApiResponse::ok(resp))
}

/// `POST /auth/2fa/challenge/verify` — complete a step-up TOTP challenge
/// and receive a full login session.
///
/// This is the **only** handler that does NOT require a Bearer token — the
/// challenge token embedded in the request body authorizes the operation.
#[utoipa::path(
    post,
    path = "/auth/2fa/challenge/verify",
    tag = "2fa",
    request_body = crate::modules::two_factor::dto::ChallengeVerifyRequest,
    responses(
        (status = 200, description = "Challenge verified, session created", body = TwoFactorChallengeVerifyApiResponse,
            example = json!({"data": {"user": {"id": "00000000-0000-0000-0000-000000000000", "email": "user@example.com", "status": "active", "created_at": "2026-01-01T00:00:00Z", "updated_at": "2026-01-01T00:00:00Z"}, "tokens": {"access_token": "eyJhbGciOiJIUzI1NiIs...", "refresh_token": "eyJhbGciOiJIUzI1NiIs...", "token_type": "Bearer", "expires_in": 3600}}, "status": "ok"})),
        (status = 400, description = "Bad request or invalid challenge", body = ErrorResponse),
    )
)]
pub(crate) async fn challenge_verify_handler(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<dto::ChallengeVerifyRequest>,
) -> AppResult<ApiResponse<dto::ChallengeVerifyResponse>> {
    let ip = addr.ip().to_string();
    let ua = header_to_str(&headers, "user-agent");
    let resp = service::verify_challenge(
        &state,
        body.challenge_token,
        &body.code,
        Some(&ip),
        ua.as_deref(),
    )
    .await?;
    Ok(ApiResponse::ok(resp))
}

/// `POST /auth/challenge/status` — check whether a challenge token is
/// still valid (not expired, not consumed).
///
/// READ-ONLY — no rate limiter, no auth, no side effects.
async fn challenge_status_handler(
    State(state): State<AppState>,
    Json(body): Json<dto::ChallengeStatusRequest>,
) -> AppResult<ApiResponse<dto::ChallengeStatusResponse>> {
    let token = *body.challenge_token.expose();
    let resp = service::check_challenge_status(&state, token).await?;
    Ok(ApiResponse::ok(resp))
}
