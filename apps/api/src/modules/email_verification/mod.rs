//! Email-verification router — wires HTTP endpoints to the service layer.
//!
//! All handlers require a valid Bearer JWT that resolves to a live
//! session (same pattern as the 2FA module). Both sub-routers are
//! per-IP rate limited in `lib.rs`: send/resend at 5 req / 60 s and
//! verify at 10 req / 60 s.

pub mod dto;
pub mod repository;
pub mod service;

use axum::{
    extract::{Extension, State},
    http::HeaderMap,
    routing::post,
    Json, Router,
};
use uuid::Uuid;

use crate::common::errors::{AppError, AppResult};
use crate::common::{self, middleware::CanonicalClientIp, response::ApiResponse};
use crate::modules::openapi::dto::{
    AuthUserApiResponse, EmptyOkApiResponse, ErrorResponse, LoginApiResponse,
};
use crate::modules::sessions;
use crate::AppState;

// ---------------------------------------------------------------------------
// Routers
// ---------------------------------------------------------------------------

/// Send + resend routes sharing one rate limiter (5 req / 60 s). Apply
/// `middleware::make_governor_layer(5, 12)` before merging.
pub(crate) fn send_router() -> Router<AppState> {
    Router::new()
        .route("/auth/email-verification/send", post(send_handler))
        .route("/auth/email-verification/resend", post(resend_handler))
}

/// Verify route with its own rate limiter (10 req / 60 s). Apply
/// `middleware::make_governor_layer(10, 6)` before merging.
pub(crate) fn verify_router() -> Router<AppState> {
    Router::new().route("/auth/email-verification/verify", post(verify_handler))
}

/// Challenge-based verify route (no session required). Rate-limited
/// separately by the caller in `lib.rs` via `middleware::make_governor_layer`.
pub(crate) fn challenge_verify_router() -> Router<AppState> {
    Router::new().route(
        "/auth/email-verification/challenge/verify",
        post(challenge_verify_handler),
    )
}

/// Challenge-based resend route (no session required). Rate-limited
/// separately by the caller in `lib.rs` via `middleware::make_governor_layer`.
pub(crate) fn challenge_resend_router() -> Router<AppState> {
    Router::new().route(
        "/auth/email-verification/challenge/resend",
        post(challenge_resend_handler),
    )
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
/// 1. Extract the Bearer token.
/// 2. Decode the JWT access token (verifying expiry via the library).
/// 3. Look up the session row — the [`sessions::repository::find_session_by_id`]
///    query already filters `expires_at > NOW()` and `revoked_at IS NULL`,
///    so a `None` result means the session is invalid / expired / revoked.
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

/// `POST /auth/email-verification/send` — email a verification code to
/// the authenticated user.
#[utoipa::path(
    post,
    path = "/auth/email-verification/send",
    tag = "email-verification",
    security(
        ("bearer_auth" = [])
    ),
    responses(
        (status = 200, description = "Verification code sent", body = EmptyOkApiResponse),
        (status = 400, description = "Email already verified", body = ErrorResponse),
        (status = 401, description = "Unauthorized", body = ErrorResponse),
        (status = 403, description = "Account has no local password (Google-only)", body = ErrorResponse),
        (status = 429, description = "Resend cooldown or per-IP rate limit", body = ErrorResponse),
        (status = 503, description = "Email delivery unavailable or failed", body = ErrorResponse),
    )
)]
pub(crate) async fn send_handler(
    State(state): State<AppState>,
    Extension(client_ip): Extension<CanonicalClientIp>,
    headers: HeaderMap,
) -> AppResult<ApiResponse<()>> {
    let (user_id, _session) = validate_bearer_session(&state, &headers).await?;
    let ip = client_ip.to_string();
    let ua = header_to_str(&headers, "user-agent");
    service::send_verification(&state, user_id, Some(&ip), ua.as_deref()).await?;
    Ok(ApiResponse::empty())
}

/// `POST /auth/email-verification/resend` — resend the verification
/// code. Delegates to the same internal function as `/send`.
#[utoipa::path(
    post,
    path = "/auth/email-verification/resend",
    tag = "email-verification",
    security(
        ("bearer_auth" = [])
    ),
    responses(
        (status = 200, description = "Verification code resent", body = EmptyOkApiResponse),
        (status = 400, description = "Email already verified", body = ErrorResponse),
        (status = 401, description = "Unauthorized", body = ErrorResponse),
        (status = 403, description = "Account has no local password (Google-only)", body = ErrorResponse),
        (status = 429, description = "Resend cooldown or per-IP rate limit", body = ErrorResponse),
        (status = 503, description = "Email delivery unavailable or failed", body = ErrorResponse),
    )
)]
pub(crate) async fn resend_handler(
    State(state): State<AppState>,
    Extension(client_ip): Extension<CanonicalClientIp>,
    headers: HeaderMap,
) -> AppResult<ApiResponse<()>> {
    let (user_id, _session) = validate_bearer_session(&state, &headers).await?;
    let ip = client_ip.to_string();
    let ua = header_to_str(&headers, "user-agent");
    service::resend_verification(&state, user_id, Some(&ip), ua.as_deref()).await?;
    Ok(ApiResponse::empty())
}

/// `POST /auth/email-verification/verify` — verify the emailed code and
/// mark the account's email as verified.
#[utoipa::path(
    post,
    path = "/auth/email-verification/verify",
    tag = "email-verification",
    request_body(
        content = dto::VerifyEmailRequest,
        description = "The 8-character verification code"
    ),
    security(
        ("bearer_auth" = [])
    ),
    responses(
        (status = 200, description = "Email verified", body = AuthUserApiResponse),
        (status = 400, description = "Invalid/expired code, locked token, or email already verified", body = ErrorResponse),
        (status = 401, description = "Unauthorized", body = ErrorResponse),
        (status = 422, description = "Malformed request body", body = ErrorResponse),
        (status = 429, description = "Per-IP rate limit", body = ErrorResponse),
    )
)]
pub(crate) async fn verify_handler(
    State(state): State<AppState>,
    Extension(client_ip): Extension<CanonicalClientIp>,
    headers: HeaderMap,
    Json(body): Json<dto::VerifyEmailRequest>,
) -> AppResult<ApiResponse<crate::modules::auth::dto::AuthUserResponse>> {
    let (user_id, _session) = validate_bearer_session(&state, &headers).await?;
    let ip = client_ip.to_string();
    let ua = header_to_str(&headers, "user-agent");
    let resp = service::verify_email(&state, user_id, &body.code, Some(&ip), ua.as_deref()).await?;
    Ok(ApiResponse::ok(resp))
}

/// `POST /auth/email-verification/challenge/verify` — verify the emailed
/// code using a challenge token instead of a Bearer session. Issues a full
/// session + tokens on success.
#[utoipa::path(
    post,
    path = "/auth/email-verification/challenge/verify",
    tag = "email-verification",
    request_body(
        content = dto::ChallengeVerifyRequest,
        description = "Challenge token (from register/login) and the 8-character verification code"
    ),
    responses(
        (status = 200, description = "Email verified — session + tokens issued", body = LoginApiResponse),
        (status = 400, description = "Invalid/expired code, locked token, challenge not found/expired/used, or email already verified", body = ErrorResponse),
        (status = 403, description = "Account has no local password (Google-only)", body = ErrorResponse),
        (status = 422, description = "Malformed request body", body = ErrorResponse),
        (status = 429, description = "Per-IP rate limit", body = ErrorResponse),
    )
)]
pub(crate) async fn challenge_verify_handler(
    State(state): State<AppState>,
    Extension(client_ip): Extension<CanonicalClientIp>,
    headers: HeaderMap,
    Json(body): Json<dto::ChallengeVerifyRequest>,
) -> AppResult<ApiResponse<crate::modules::auth::dto::LoginResponse>> {
    let ip = client_ip.to_string();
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

/// `POST /auth/email-verification/challenge/resend` — resend a
/// verification code using a challenge token instead of a Bearer session.
/// The challenge row is never consumed or modified.
#[utoipa::path(
    post,
    path = "/auth/email-verification/challenge/resend",
    tag = "email-verification",
    request_body(
        content = dto::ChallengeResendRequest,
        description = "A valid challenge token from register or login"
    ),
    responses(
        (status = 200, description = "Verification code resent", body = EmptyOkApiResponse),
        (status = 400, description = "Email already verified or challenge not found/expired/used", body = ErrorResponse),
        (status = 403, description = "Account has no local password (Google-only)", body = ErrorResponse),
        (status = 422, description = "Malformed request body", body = ErrorResponse),
        (status = 429, description = "Resend cooldown or per-IP rate limit", body = ErrorResponse),
        (status = 503, description = "Email delivery unavailable or failed", body = ErrorResponse),
    )
)]
pub(crate) async fn challenge_resend_handler(
    State(state): State<AppState>,
    Extension(client_ip): Extension<CanonicalClientIp>,
    headers: HeaderMap,
    Json(body): Json<dto::ChallengeResendRequest>,
) -> AppResult<ApiResponse<()>> {
    let ip = client_ip.to_string();
    let ua = header_to_str(&headers, "user-agent");
    service::resend_via_challenge(&state, body.challenge_token, Some(&ip), ua.as_deref()).await?;
    Ok(ApiResponse::empty())
}
