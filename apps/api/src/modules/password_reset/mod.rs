pub(crate) mod administrative;
pub mod dto;
pub mod repository;
pub mod service;

use axum::{
    extract::{Extension, State},
    http::HeaderMap,
    routing::post,
    Json, Router,
};

use crate::common::errors::AppResult;
use crate::common::middleware::CanonicalClientIp;
use crate::common::response::ApiResponse;
use crate::modules::openapi::dto::{
    ErrorResponse, PasswordResetMessageApiResponse, PasswordResetVerifyApiResponse,
};
use crate::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/auth/password-reset/request", post(request_handler))
        .route("/auth/password-reset/verify", post(verify_handler))
        .route("/auth/password-reset/confirm", post(confirm_handler))
}

/// Request a password-reset code.
///
/// Sends a one-time code to the given email address if an account
/// exists. The response is always 200 OK regardless of whether the
/// email is registered, to prevent user enumeration.
#[utoipa::path(
    post,
    path = "/auth/password-reset/request",
    tag = "password-reset",
    request_body(
        content = dto::PasswordResetRequestRequest,
        description = "Email address for password reset"
    ),
    responses(
        (status = 200, description = "Reset code sent (or silently ignored if email is unregistered)",
         body = PasswordResetMessageApiResponse),
        (status = 400, description = "Validation error (e.g. invalid email format)", body = ErrorResponse),
        (status = 422, description = "Malformed request body", body = ErrorResponse)
    )
)]
pub(crate) async fn request_handler(
    State(state): State<AppState>,
    Extension(client_ip): Extension<CanonicalClientIp>,
    headers: HeaderMap,
    Json(body): Json<dto::PasswordResetRequestRequest>,
) -> AppResult<ApiResponse<dto::PasswordResetMessageResponse>> {
    let ip = client_ip.to_string();
    let ua = header_to_str(&headers, "user-agent");
    let resp = service::request_password_reset(&state, body, Some(&ip), ua.as_deref()).await?;
    Ok(ApiResponse::ok(resp))
}

/// Verify a password-reset code.
///
/// Checks whether the given email + code combination is valid and
/// has not expired. Returns `valid: true` or `valid: false`.
#[utoipa::path(
    post,
    path = "/auth/password-reset/verify",
    tag = "password-reset",
    request_body(
        content = dto::PasswordResetVerifyRequest,
        description = "Email and reset code to verify"
    ),
    responses(
        (status = 200, description = "Verification result",
         body = PasswordResetVerifyApiResponse),
        (status = 400, description = "Validation error (e.g. missing fields)", body = ErrorResponse),
        (status = 422, description = "Malformed request body", body = ErrorResponse)
    )
)]
pub(crate) async fn verify_handler(
    State(state): State<AppState>,
    Extension(client_ip): Extension<CanonicalClientIp>,
    headers: HeaderMap,
    Json(body): Json<dto::PasswordResetVerifyRequest>,
) -> AppResult<ApiResponse<dto::PasswordResetVerifyResponse>> {
    let ip = client_ip.to_string();
    let ua = header_to_str(&headers, "user-agent");
    let resp = service::verify_password_reset(&state, body, Some(&ip), ua.as_deref()).await?;
    Ok(ApiResponse::ok(resp))
}

/// Confirm a password reset with code and new password.
///
/// After the code has been verified via the `/verify` endpoint,
/// call this endpoint with the same email, code, and the new
/// password to complete the reset flow.
#[utoipa::path(
    post,
    path = "/auth/password-reset/confirm",
    tag = "password-reset",
    request_body(
        content = dto::PasswordResetConfirmRequest,
        description = "Email, reset code, and new password"
    ),
    responses(
        (status = 200, description = "Password reset confirmed",
         body = PasswordResetMessageApiResponse),
        (status = 400, description = "Invalid or expired code, or weak new password", body = ErrorResponse),
        (status = 422, description = "Malformed request body", body = ErrorResponse)
    )
)]
pub(crate) async fn confirm_handler(
    State(state): State<AppState>,
    Extension(client_ip): Extension<CanonicalClientIp>,
    headers: HeaderMap,
    Json(body): Json<dto::PasswordResetConfirmRequest>,
) -> AppResult<ApiResponse<dto::PasswordResetMessageResponse>> {
    let ip = client_ip.to_string();
    let ua = header_to_str(&headers, "user-agent");
    let resp = service::confirm_password_reset(&state, body, Some(&ip), ua.as_deref()).await?;
    Ok(ApiResponse::ok(resp))
}

fn header_to_str(headers: &HeaderMap, name: &str) -> Option<String> {
    headers.get(name)?.to_str().ok().map(|s| s.to_string())
}
