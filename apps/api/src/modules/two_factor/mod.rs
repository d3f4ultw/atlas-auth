//! TOTP 2FA router — wires HTTP endpoints to the service layer.
//!
//! All handlers except [`challenge_verify_handler`] require a valid
//! Bearer JWT that resolves to a live session.

pub mod dto;
pub mod repository;
pub mod service;

use axum::{
    extract::{Extension, State},
    http::HeaderMap,
    routing::{get, post},
    Json, Router,
};
use std::time::Instant;
use uuid::Uuid;

use crate::common::authz;
use crate::common::errors::{AppError, AppResult};
use crate::common::{middleware::CanonicalClientIp, response::ApiResponse};
use crate::modules::openapi::dto::{
    EmptyOkApiResponse, ErrorResponse, SensitiveReauthFinalizeApiResponse,
    SensitiveReauthPasswordApiResponse, SensitiveReauthStartApiResponse,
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
        .route("/auth/challenge/status", post(challenge_status_handler))
}

/// Returns only the challenge-verify route for per-IP rate limiting
/// (5 req / 60 s). Apply `common::middleware::two_factor_rate_limit_layer()`
/// before merging.
pub(crate) fn rate_limited_router() -> Router<AppState> {
    Router::new().route("/auth/2fa/challenge/verify", post(challenge_verify_handler))
}

/// Sensitive-action lifecycle routes are authenticated and session-bound, but
/// are not credential-attempt routes. Keep them outside the password/factor IP
/// Governors so opening, cancelling, or recreating a modal cannot consume a
/// credential verification budget.
pub(crate) fn sensitive_reauth_lifecycle_router() -> Router<AppState> {
    Router::new()
        .route(
            "/auth/2fa/sensitive/start",
            post(sensitive_reauth_start_handler),
        )
        .route(
            "/auth/2fa/sensitive/cancel",
            post(sensitive_reauth_cancel_handler),
        )
        .route(
            "/auth/2fa/sensitive/access",
            post(sensitive_reauth_access_handler),
        )
        .route(
            "/auth/2fa/sensitive/access/end",
            post(sensitive_reauth_access_end_handler),
        )
        .route(
            "/auth/2fa/sensitive/password-update/start",
            post(password_update_access_start_handler),
        )
        .route(
            "/auth/2fa/sensitive/password-update/cancel",
            post(password_update_access_cancel_handler),
        )
        .route(
            "/auth/2fa/sensitive/password-update/access",
            post(password_update_access_handler),
        )
        .route(
            "/auth/2fa/sensitive/password-update/access/end",
            post(password_update_access_end_handler),
        )
}

/// Password verification has its own canonical-IP Governor instance. The
/// service still applies the identity-scoped password-failure limiter.
pub(crate) fn sensitive_reauth_password_rate_limited_router() -> Router<AppState> {
    Router::new().route(
        "/auth/2fa/sensitive/password",
        post(sensitive_reauth_password_handler),
    )
}

/// Factor verification has its own canonical-IP Governor instance, separate
/// from the password route. The service still applies the existing
/// action-specific identity factor limiter.
pub(crate) fn sensitive_reauth_factor_rate_limited_router() -> Router<AppState> {
    Router::new()
        .route(
            "/auth/2fa/sensitive/finalize",
            post(sensitive_reauth_finalize_handler),
        )
        .route(
            "/auth/2fa/sensitive/password-update/finalize",
            post(password_update_access_finalize_handler),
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

fn request_correlation_id(headers: &HeaderMap) -> Option<String> {
    headers
        .get("x-correlation-id")
        .and_then(|value| value.to_str().ok())
        .filter(|value| Uuid::parse_str(value).is_ok())
        .map(ToOwned::to_owned)
}

fn emit_enrollment_timing(correlation_id: Option<&str>, phase: &'static str, start: Instant) {
    let Some(correlation_id) = correlation_id else {
        return;
    };

    tracing::info!(
        target: "two_factor_enrollment",
        correlation_id,
        phase,
        duration_us = start.elapsed().as_micros(),
        performed = true,
        "timing",
    );
}

/// Validate the user session from the `Authorization: Bearer <JWT>` header.
///
/// # Steps
/// 1. Extract the Bearer token.
/// 2. Decode the JWT access token (verifying expiry via the library).
/// 3. Resolve the live session and current active user through the shared
///    AuthServer authority path.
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

    let context = authz::require_live_session(state, &token).await?;
    Ok((context.user.id, context.session))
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
pub(crate) async fn status_handler(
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
            example = json!({"data": {"secret_display": "JBSWY3DPEHPK3PXP", "uri": "otpauth://totp/Application:user@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Application"}, "status": "ok"})),
        (status = 401, description = "Unauthorized", body = ErrorResponse),
    )
)]
pub(crate) async fn enroll_handler(
    State(state): State<AppState>,
    Extension(client_ip): Extension<CanonicalClientIp>,
    headers: HeaderMap,
) -> AppResult<ApiResponse<dto::EnrollResponse>> {
    let correlation_id = request_correlation_id(&headers);
    let handler_start = Instant::now();
    let session_validation_start = Instant::now();
    let (user_id, _session) = validate_bearer_session(&state, &headers).await?;
    emit_enrollment_timing(
        correlation_id.as_deref(),
        "authserver.enroll.authorization_session_validation",
        session_validation_start,
    );
    let ip = client_ip.to_string();
    let ua = header_to_str(&headers, "user-agent");
    let service_start = Instant::now();
    let resp = service::enroll(
        &state,
        user_id,
        Some(&ip),
        ua.as_deref(),
        correlation_id.as_deref(),
    )
    .await?;
    emit_enrollment_timing(
        correlation_id.as_deref(),
        "authserver.enroll.service_total",
        service_start,
    );

    let response = ApiResponse::ok(resp);
    let serialization_start = Instant::now();
    let _ = serde_json::to_vec(&response);
    emit_enrollment_timing(
        correlation_id.as_deref(),
        "authserver.enroll.response_serialization",
        serialization_start,
    );
    emit_enrollment_timing(
        correlation_id.as_deref(),
        "authserver.enroll.handler_total",
        handler_start,
    );
    Ok(response)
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
pub(crate) async fn confirm_handler(
    State(state): State<AppState>,
    Extension(client_ip): Extension<CanonicalClientIp>,
    headers: HeaderMap,
    Json(body): Json<dto::ConfirmRequest>,
) -> AppResult<ApiResponse<dto::ConfirmResponse>> {
    let (user_id, _session) = validate_bearer_session(&state, &headers).await?;
    let ip = client_ip.to_string();
    let ua = header_to_str(&headers, "user-agent");
    let resp = service::confirm(&state, user_id, &body.code, Some(&ip), ua.as_deref()).await?;
    Ok(ApiResponse::ok(resp))
}

/// Start server-backed re-authentication for one supported sensitive action.
/// The BFF receives the opaque challenge id and stores it in an HttpOnly
/// cookie; browser JavaScript receives only the next step.
#[utoipa::path(
    post,
    path = "/auth/2fa/sensitive/start",
    tag = "2fa",
    request_body = crate::modules::two_factor::dto::SensitiveReauthStartRequest,
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Sensitive-action re-authentication challenge started", body = SensitiveReauthStartApiResponse),
        (status = 400, description = "Bad request", body = ErrorResponse),
        (status = 401, description = "Unauthorized", body = ErrorResponse),
        (status = 403, description = "An active Two-Factor management visit is required", body = ErrorResponse),
        (status = 429, description = "Too many attempts", body = ErrorResponse),
    )
)]
pub(crate) async fn sensitive_reauth_start_handler(
    State(state): State<AppState>,
    Extension(client_ip): Extension<CanonicalClientIp>,
    headers: HeaderMap,
    Json(body): Json<dto::SensitiveReauthStartRequest>,
) -> AppResult<ApiResponse<dto::SensitiveReauthStartResponse>> {
    let (user_id, session) = validate_bearer_session(&state, &headers).await?;
    let ip = client_ip.to_string();
    let ua = header_to_str(&headers, "user-agent");
    let resp = service::start_sensitive_reauth(
        &state,
        user_id,
        session.id,
        body.action,
        body.access_grant_id.as_ref().map(|id| *id.expose()),
        Some(&ip),
        ua.as_deref(),
    )
    .await?;
    Ok(ApiResponse::ok(resp))
}

#[utoipa::path(
    post,
    path = "/auth/2fa/sensitive/password",
    tag = "2fa",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Password proof accepted; factor verification is next", body = SensitiveReauthPasswordApiResponse),
        (status = 400, description = "Bad request or invalid challenge", body = ErrorResponse),
        (status = 401, description = "Unauthorized", body = ErrorResponse),
        (status = 429, description = "Too many attempts", body = ErrorResponse),
    )
)]
pub(crate) async fn sensitive_reauth_password_handler(
    State(state): State<AppState>,
    Extension(client_ip): Extension<CanonicalClientIp>,
    headers: HeaderMap,
    Json(body): Json<dto::SensitiveReauthPasswordRequest>,
) -> AppResult<ApiResponse<dto::SensitiveReauthPasswordResponse>> {
    let (user_id, session) = validate_bearer_session(&state, &headers).await?;
    let ip = client_ip.to_string();
    let ua = header_to_str(&headers, "user-agent");
    let resp = service::verify_sensitive_reauth_password(
        &state,
        user_id,
        session.id,
        *body.challenge_id.expose(),
        body.password.expose(),
        Some(&ip),
        ua.as_deref(),
    )
    .await?;
    Ok(ApiResponse::ok(resp))
}

/// Validate a password-verified page-access grant without consuming it.
#[utoipa::path(
    post,
    path = "/auth/2fa/sensitive/access",
    tag = "2fa",
    request_body = crate::modules::two_factor::dto::SensitiveReauthAccessRequest,
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Sensitive page-access grant is valid", body = EmptyOkApiResponse),
        (status = 400, description = "Bad request or invalid grant", body = ErrorResponse),
        (status = 401, description = "Unauthorized", body = ErrorResponse),
    )
)]
pub(crate) async fn sensitive_reauth_access_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<dto::SensitiveReauthAccessRequest>,
) -> AppResult<ApiResponse<()>> {
    let (user_id, session) = validate_bearer_session(&state, &headers).await?;
    service::validate_sensitive_reauth_access(
        &state,
        user_id,
        session.id,
        *body.challenge_id.expose(),
    )
    .await?;
    Ok(ApiResponse::empty())
}

/// End the current Two-Factor management visit. The operation is
/// intentionally idempotent: only the exact current user/session and the
/// fixed page-access action can be marked terminal, while stale or mismatched
/// opaque handles reveal no state.
#[utoipa::path(
    post,
    path = "/auth/2fa/sensitive/access/end",
    tag = "2fa",
    request_body = crate::modules::two_factor::dto::SensitiveReauthAccessRequest,
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Two-Factor management visit ended", body = EmptyOkApiResponse),
        (status = 400, description = "Bad request", body = ErrorResponse),
        (status = 401, description = "Unauthorized", body = ErrorResponse),
    )
)]
pub(crate) async fn sensitive_reauth_access_end_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<dto::SensitiveReauthAccessRequest>,
) -> AppResult<ApiResponse<()>> {
    let (user_id, session) = validate_bearer_session(&state, &headers).await?;
    service::end_sensitive_reauth_access(&state, user_id, session.id, *body.challenge_id.expose())
        .await?;
    Ok(ApiResponse::empty())
}

#[utoipa::path(
    post,
    path = "/auth/2fa/sensitive/finalize",
    tag = "2fa",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Sensitive action completed", body = SensitiveReauthFinalizeApiResponse),
        (status = 400, description = "Bad request or invalid challenge/factor", body = ErrorResponse),
        (status = 401, description = "Unauthorized", body = ErrorResponse),
        (status = 429, description = "Too many attempts", body = ErrorResponse),
    )
)]
pub(crate) async fn sensitive_reauth_finalize_handler(
    State(state): State<AppState>,
    Extension(client_ip): Extension<CanonicalClientIp>,
    headers: HeaderMap,
    Json(body): Json<dto::SensitiveReauthFinalizeRequest>,
) -> AppResult<ApiResponse<dto::SensitiveReauthFinalizeResponse>> {
    let (user_id, session) = validate_bearer_session(&state, &headers).await?;
    let ip = client_ip.to_string();
    let ua = header_to_str(&headers, "user-agent");
    let resp = service::finalize_sensitive_reauth(
        &state,
        user_id,
        session.id,
        *body.challenge_id.expose(),
        body.code.expose(),
        Some(&ip),
        ua.as_deref(),
    )
    .await?;
    Ok(ApiResponse::ok(resp))
}

#[utoipa::path(
    post,
    path = "/auth/2fa/sensitive/cancel",
    tag = "2fa",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Sensitive-action challenge cancelled", body = EmptyOkApiResponse),
        (status = 400, description = "Bad request or invalid challenge", body = ErrorResponse),
        (status = 401, description = "Unauthorized", body = ErrorResponse),
    )
)]
pub(crate) async fn sensitive_reauth_cancel_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<dto::SensitiveReauthCancelRequest>,
) -> AppResult<ApiResponse<()>> {
    let (user_id, session) = validate_bearer_session(&state, &headers).await?;
    service::cancel_sensitive_reauth(&state, user_id, session.id, *body.challenge_id.expose())
        .await?;
    Ok(ApiResponse::empty())
}

// ---------------------------------------------------------------------------
// Password-update access handlers
// ---------------------------------------------------------------------------

/// Start the fixed `access_password_update` factor challenge. The action is
/// selected by this route, never by a browser-supplied action field.
#[utoipa::path(
    post,
    path = "/auth/2fa/sensitive/password-update/start",
    tag = "2fa",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Password-update factor challenge started", body = SensitiveReauthStartApiResponse),
        (status = 400, description = "Bad request", body = ErrorResponse),
        (status = 401, description = "Unauthorized", body = ErrorResponse),
        (status = 429, description = "Too many attempts", body = ErrorResponse),
    )
)]
pub(crate) async fn password_update_access_start_handler(
    State(state): State<AppState>,
    Extension(client_ip): Extension<CanonicalClientIp>,
    headers: HeaderMap,
) -> AppResult<ApiResponse<dto::SensitiveReauthStartResponse>> {
    let (user_id, session) = validate_bearer_session(&state, &headers).await?;
    let ip = client_ip.to_string();
    let ua = header_to_str(&headers, "user-agent");
    let resp = service::start_sensitive_reauth(
        &state,
        user_id,
        session.id,
        dto::SensitiveReauthAction::AccessPasswordUpdate,
        None,
        Some(&ip),
        ua.as_deref(),
    )
    .await?;
    Ok(ApiResponse::ok(resp))
}

/// Validate the password-update grant without consuming or extending it.
#[utoipa::path(
    post,
    path = "/auth/2fa/sensitive/password-update/access",
    tag = "2fa",
    request_body = crate::modules::two_factor::dto::PasswordUpdateAccessRequest,
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Password-update page access is valid", body = EmptyOkApiResponse),
        (status = 401, description = "Unauthorized", body = ErrorResponse),
        (status = 403, description = "Password-update access is required", body = ErrorResponse),
    )
)]
pub(crate) async fn password_update_access_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<dto::PasswordUpdateAccessRequest>,
) -> AppResult<ApiResponse<()>> {
    let (user_id, session) = validate_bearer_session(&state, &headers).await?;
    service::validate_password_update_access(
        &state,
        user_id,
        session.id,
        body.challenge_id.map(|id| *id.expose()),
    )
    .await?;
    Ok(ApiResponse::empty())
}

/// Verify a TOTP or recovery code and promote the same row into the active
/// password-update view grant.
#[utoipa::path(
    post,
    path = "/auth/2fa/sensitive/password-update/finalize",
    tag = "2fa",
    request_body = crate::modules::two_factor::dto::SensitiveReauthFinalizeRequest,
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Password-update access granted", body = SensitiveReauthFinalizeApiResponse),
        (status = 400, description = "Invalid factor or challenge", body = ErrorResponse),
        (status = 401, description = "Unauthorized", body = ErrorResponse),
        (status = 429, description = "Too many attempts", body = ErrorResponse),
    )
)]
pub(crate) async fn password_update_access_finalize_handler(
    State(state): State<AppState>,
    Extension(client_ip): Extension<CanonicalClientIp>,
    headers: HeaderMap,
    Json(body): Json<dto::SensitiveReauthFinalizeRequest>,
) -> AppResult<ApiResponse<dto::SensitiveReauthFinalizeResponse>> {
    let (user_id, session) = validate_bearer_session(&state, &headers).await?;
    let ip = client_ip.to_string();
    let ua = header_to_str(&headers, "user-agent");
    let resp = service::finalize_password_update_access(
        &state,
        user_id,
        session.id,
        *body.challenge_id.expose(),
        body.code.expose(),
        Some(&ip),
        ua.as_deref(),
    )
    .await?;
    Ok(ApiResponse::ok(resp))
}

/// Cancel a pending or active password-update grant. The action is fixed by
/// the handler and cannot cancel a management challenge.
#[utoipa::path(
    post,
    path = "/auth/2fa/sensitive/password-update/cancel",
    tag = "2fa",
    request_body = crate::modules::two_factor::dto::SensitiveReauthCancelRequest,
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Password-update access cancelled", body = EmptyOkApiResponse),
        (status = 401, description = "Unauthorized", body = ErrorResponse),
    )
)]
pub(crate) async fn password_update_access_cancel_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<dto::SensitiveReauthCancelRequest>,
) -> AppResult<ApiResponse<()>> {
    let (user_id, session) = validate_bearer_session(&state, &headers).await?;
    service::cancel_password_update_access(
        &state,
        user_id,
        session.id,
        *body.challenge_id.expose(),
    )
    .await?;
    Ok(ApiResponse::empty())
}

/// Revoke a password-update view grant when the protected route is exited.
/// Terminal/missing rows are intentionally treated as idempotent success.
#[utoipa::path(
    post,
    path = "/auth/2fa/sensitive/password-update/access/end",
    tag = "2fa",
    request_body = crate::modules::two_factor::dto::SensitiveReauthAccessRequest,
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Password-update access ended", body = EmptyOkApiResponse),
        (status = 401, description = "Unauthorized", body = ErrorResponse),
    )
)]
pub(crate) async fn password_update_access_end_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<dto::SensitiveReauthAccessRequest>,
) -> AppResult<ApiResponse<()>> {
    let (user_id, session) = validate_bearer_session(&state, &headers).await?;
    service::end_password_update_access(&state, user_id, session.id, *body.challenge_id.expose())
        .await?;
    Ok(ApiResponse::empty())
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
    Extension(client_ip): Extension<CanonicalClientIp>,
    headers: HeaderMap,
    Json(body): Json<dto::ChallengeVerifyRequest>,
) -> AppResult<ApiResponse<dto::ChallengeVerifyResponse>> {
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

/// `POST /auth/challenge/status` — check whether a challenge token is
/// still valid (not expired, not consumed).
///
/// READ-ONLY — no rate limiter, no auth, no side effects.
#[utoipa::path(
    post,
    path = "/auth/challenge/status",
    tag = "2fa",
    summary = "Check challenge status",
    description = "Read-only lookup by opaque challenge token. A valid email-verification login challenge may also return its type and email.",
    request_body(
        content = crate::modules::openapi::dto::ChallengeStatusRequest,
        description = "Challenge token to inspect"
    ),
    responses(
        (status = 200, description = "Challenge status; well-formed but unknown, expired, or consumed tokens return valid=false", body = crate::modules::openapi::dto::ChallengeStatusApiResponse),
        (status = 400, description = "Malformed JSON body", body = String, content_type = "text/plain"),
        (status = 413, description = "Request body exceeds the JSON extractor limit", body = String, content_type = "text/plain"),
        (status = 415, description = "Missing or unsupported application/json Content-Type", body = String, content_type = "text/plain"),
        (status = 422, description = "Valid JSON could not be deserialized, including a challenge_token that is not a UUID", body = String, content_type = "text/plain"),
        (status = 500, description = "Internal server error", body = crate::modules::openapi::dto::ErrorResponse)
    )
)]
async fn challenge_status_handler(
    State(state): State<AppState>,
    Json(body): Json<dto::ChallengeStatusRequest>,
) -> AppResult<ApiResponse<dto::ChallengeStatusResponse>> {
    let token = *body.challenge_token.expose();
    let resp = service::check_challenge_status(&state, token).await?;
    Ok(ApiResponse::ok(resp))
}

#[cfg(test)]
mod challenge_status_json_http_tests {
    use std::net::SocketAddr;

    use axum::{
        body::{to_bytes, Body},
        extract::ConnectInfo,
        http::{header::CONTENT_TYPE, HeaderValue, Request, StatusCode},
        response::Response,
        Router,
    };
    use sqlx::postgres::PgPoolOptions;
    use tower::ServiceExt;

    use crate::{common::email::DynEmailSender, config::AppConfig, AppState};

    const CHALLENGE_STATUS_PATH: &str = "/auth/challenge/status";

    fn test_app() -> Router {
        let pool = PgPoolOptions::new()
            .min_connections(0)
            .connect_lazy("postgres://test:test@127.0.0.1/challenge_status_rejection_tests")
            .expect("valid lazy test database URL");
        let state = AppState::new(
            AppConfig::default(),
            pool,
            None,
            reqwest::Client::new(),
            DynEmailSender::Disabled,
        );

        crate::build_app(state)
    }

    fn request(body: impl Into<Body>, content_type: Option<&'static str>) -> Request<Body> {
        let mut request = Request::post(CHALLENGE_STATUS_PATH)
            .body(body.into())
            .expect("valid challenge status request");
        if let Some(content_type) = content_type {
            request
                .headers_mut()
                .insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
        }
        request
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 41_002))));
        request
    }

    async fn assert_plain_text_rejection(response: Response, status: StatusCode) {
        assert_eq!(response.status(), status);
        let media_type = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next());
        assert_eq!(media_type, Some("text/plain"));

        let body = to_bytes(response.into_body(), 2 * 1024 * 1024)
            .await
            .expect("extractor rejection body is readable");
        assert!(!body.is_empty());
    }

    #[tokio::test]
    async fn challenge_status_json_extractor_rejections_match_openapi() {
        let app = test_app();

        for (body, content_type, status) in [
            (
                Body::from("{"),
                Some("application/json"),
                StatusCode::BAD_REQUEST,
            ),
            (
                Body::from(r#"{"challenge_token":"not-a-uuid"}"#),
                Some("application/json"),
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            (Body::from("{}"), None, StatusCode::UNSUPPORTED_MEDIA_TYPE),
            (
                Body::from(vec![b' '; 1024 * 1024 + 1]),
                Some("application/json"),
                StatusCode::PAYLOAD_TOO_LARGE,
            ),
        ] {
            let response = app
                .clone()
                .oneshot(request(body, content_type))
                .await
                .expect("challenge status request completes");
            assert_plain_text_rejection(response, status).await;
        }
    }
}
