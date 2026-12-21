pub mod dto;
pub mod service;

use axum::{
    extract::{Extension, Path, State},
    http::HeaderMap,
    routing::{delete, get, post},
    Json, Router,
};

use crate::common::errors::{AppError, AppResult};
use crate::common::middleware::CanonicalClientIp;
use crate::common::response::ApiResponse;
use crate::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/auth/logout", post(logout_handler))
        .route("/auth/me", get(auth_me_handler).patch(update_name_handler))
        .route("/auth/sessions", get(list_sessions_handler))
        .route("/auth/sessions/{id}", delete(revoke_session_handler))
        .route("/auth/sessions/logout-others", post(logout_others_handler))
}

/// Returns only the auth routes that should be rate-limited
/// (login, register, refresh, change password). Apply `common::middleware::auth_rate_limit_layer()`
/// before merging.
pub(crate) fn rate_limited_router() -> Router<AppState> {
    Router::new()
        .route("/auth/register", post(register_handler))
        .route("/auth/login", post(login_handler))
        .route("/auth/refresh", post(refresh_handler))
        .route("/auth/change-password", post(change_password_handler))
}

#[utoipa::path(
    post,
    path = "/auth/register",
    tag = "auth",
    request_body(
        content = dto::RegisterRequest,
        description = "User registration details"
    ),
    responses(
        (status = 200, description = "Registration intake durably accepted. Processing and email delivery occur asynchronously; the response contains only an opaque registration continuation.", body = crate::modules::openapi::dto::RegisterApiResponse),
        (status = 400, description = "Validation error (e.g. weak password, invalid email)", body = crate::modules::openapi::dto::ErrorResponse),
        (status = 422, description = "Malformed request body", body = crate::modules::openapi::dto::ErrorResponse)
    )
)]
pub(crate) async fn register_handler(
    State(state): State<AppState>,
    Extension(client_ip): Extension<CanonicalClientIp>,
    headers: HeaderMap,
    Json(body): Json<dto::RegisterRequest>,
) -> AppResult<ApiResponse<dto::RegisterResponse>> {
    let ip = client_ip.to_string();
    let ua = header_to_str(&headers, "user-agent");

    let resp = service::register(&state, body, Some(&ip), ua.as_deref()).await?;
    Ok(ApiResponse::ok(resp))
}

#[utoipa::path(
    post,
    path = "/auth/login",
    tag = "auth",
    request_body(
        content = dto::LoginRequest,
        description = "Login credentials"
    ),
    responses(
        (status = 200, description = "Login response — returns tokens on success, or challenge_token/challenge_type when 2FA is required", body = crate::modules::openapi::dto::LoginApiResponse),
        (status = 400, description = "Validation error", body = crate::modules::openapi::dto::ErrorResponse),
        (status = 401, description = "Invalid credentials", body = crate::modules::openapi::dto::ErrorResponse),
        (status = 422, description = "Malformed request body", body = crate::modules::openapi::dto::ErrorResponse)
    )
)]
pub(crate) async fn login_handler(
    State(state): State<AppState>,
    Extension(client_ip): Extension<CanonicalClientIp>,
    headers: HeaderMap,
    Json(body): Json<dto::LoginRequest>,
) -> AppResult<ApiResponse<dto::LoginResponse>> {
    let ip = client_ip.to_string();
    let ua = header_to_str(&headers, "user-agent");

    let resp = service::login(&state, body, Some(&ip), ua.as_deref()).await?;
    Ok(ApiResponse::ok(resp))
}

#[utoipa::path(
    post,
    path = "/auth/refresh",
    tag = "auth",
    request_body(
        content = dto::RefreshRequest,
        description = "Refresh token"
    ),
    responses(
        (status = 200, description = "Token refresh successful", body = crate::modules::openapi::dto::RefreshApiResponse),
        (status = 401, description = "Invalid or expired refresh token", body = crate::modules::openapi::dto::ErrorResponse),
        (status = 422, description = "Malformed request body", body = crate::modules::openapi::dto::ErrorResponse)
    )
)]
pub(crate) async fn refresh_handler(
    State(state): State<AppState>,
    Extension(client_ip): Extension<CanonicalClientIp>,
    headers: HeaderMap,
    Json(body): Json<dto::RefreshRequest>,
) -> AppResult<ApiResponse<dto::TokenResponse>> {
    let ip = client_ip.to_string();
    let ua = header_to_str(&headers, "user-agent");

    let resp = service::refresh(&state, body, Some(&ip), ua.as_deref()).await?;
    Ok(ApiResponse::ok(resp))
}

#[utoipa::path(
    post,
    path = "/auth/change-password",
    tag = "auth",
    security(
        ("bearer_auth" = [])
    ),
    request_body(
        content = dto::ChangePasswordRequest,
        description = "Current and new passwords"
    ),
    responses(
        (status = 200, description = "Password changed successfully", body = crate::modules::openapi::dto::EmptyOkApiResponse),
        (status = 400, description = "Validation error", body = crate::modules::openapi::dto::ErrorResponse),
        (status = 401, description = "Missing or invalid bearer token, or incorrect current password", body = crate::modules::openapi::dto::ErrorResponse),
        (status = 403, description = "An active password-update access grant is required when 2FA is enabled", body = crate::modules::openapi::dto::ErrorResponse),
        (status = 404, description = "User not found", body = crate::modules::openapi::dto::ErrorResponse),
        (status = 429, description = "Too many requests", body = crate::modules::openapi::dto::ErrorResponse),
        (status = 500, description = "Internal server error", body = crate::modules::openapi::dto::ErrorResponse),
        (status = 422, description = "Malformed request body", body = crate::modules::openapi::dto::ErrorResponse)
    )
)]
async fn change_password_handler(
    State(state): State<AppState>,
    Extension(client_ip): Extension<CanonicalClientIp>,
    headers: HeaderMap,
    Json(body): Json<dto::ChangePasswordRequest>,
) -> AppResult<ApiResponse<()>> {
    let token = extract_bearer_token(&headers).ok_or_else(|| {
        AppError::Authentication("missing or invalid Authorization header".into())
    })?;
    let ip = client_ip.to_string();
    let ua = header_to_str(&headers, "user-agent");

    service::change_password(&state, body, &token, Some(&ip), ua.as_deref()).await?;
    Ok(ApiResponse::empty())
}

#[utoipa::path(
    post,
    path = "/auth/logout",
    tag = "auth",
    request_body(
        content = dto::LogoutRequest,
        description = "Refresh token to revoke"
    ),
    responses(
        (status = 200, description = "Logout successful", body = crate::modules::openapi::dto::EmptyOkApiResponse),
        (status = 400, description = "Validation error", body = crate::modules::openapi::dto::ErrorResponse),
        (status = 401, description = "Invalid or already revoked token", body = crate::modules::openapi::dto::ErrorResponse),
        (status = 422, description = "Malformed request body", body = crate::modules::openapi::dto::ErrorResponse)
    )
)]
async fn logout_handler(
    State(state): State<AppState>,
    Extension(client_ip): Extension<CanonicalClientIp>,
    headers: HeaderMap,
    Json(body): Json<dto::LogoutRequest>,
) -> AppResult<ApiResponse<()>> {
    let ip = client_ip.to_string();
    let ua = header_to_str(&headers, "user-agent");

    service::logout(&state, body, Some(&ip), ua.as_deref()).await?;
    Ok(ApiResponse::empty())
}

#[utoipa::path(
    get,
    path = "/auth/me",
    tag = "auth",
    security(
        ("bearer_auth" = [])
    ),
    responses(
        (status = 200, description = "Current user profile", body = crate::modules::openapi::dto::AuthUserApiResponse),
        (status = 401, description = "Missing or invalid bearer token", body = crate::modules::openapi::dto::ErrorResponse),
        (status = 404, description = "User not found", body = crate::modules::openapi::dto::ErrorResponse)
    )
)]
async fn auth_me_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> AppResult<ApiResponse<dto::AuthUserResponse>> {
    let token = extract_bearer_token(&headers).ok_or_else(|| {
        AppError::Authentication("missing or invalid Authorization header".into())
    })?;

    let user = service::me(&state, &token).await?;
    Ok(ApiResponse::ok(user))
}

#[utoipa::path(
    patch,
    path = "/auth/me",
    tag = "auth",
    security(("bearer_auth" = [])),
    request_body = dto::UpdateNameRequest,
    responses(
        (status = 200, description = "Updated identity", body = crate::modules::openapi::dto::AuthUserApiResponse),
        (status = 400, description = "Invalid name", body = crate::modules::openapi::dto::ErrorResponse),
        (status = 401, description = "Invalid session", body = crate::modules::openapi::dto::ErrorResponse),
        (status = 422, description = "Malformed body", body = crate::modules::openapi::dto::ErrorResponse)
    )
)]
async fn update_name_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<dto::UpdateNameRequest>,
) -> AppResult<ApiResponse<dto::AuthUserResponse>> {
    let token = extract_bearer_token(&headers).ok_or_else(|| {
        AppError::Authentication("missing or invalid Authorization header".into())
    })?;
    Ok(ApiResponse::ok(
        service::update_name(&state, &token, body).await?,
    ))
}

fn extract_bearer_token(headers: &HeaderMap) -> Option<String> {
    let value = headers.get("authorization")?.to_str().ok()?;
    let token = value.strip_prefix("Bearer ")?;
    if token.is_empty() {
        return None;
    }
    Some(token.to_string())
}

fn header_to_str(headers: &HeaderMap, name: &str) -> Option<String> {
    headers.get(name)?.to_str().ok().map(|s| s.to_string())
}

#[utoipa::path(
    get,
    path = "/auth/sessions",
    tag = "auth",
    security(
        ("bearer_auth" = [])
    ),
    responses(
        (status = 200, description = "List of active sessions", body = crate::modules::openapi::dto::SessionListApiResponse),
        (status = 401, description = "Missing or invalid bearer token", body = crate::modules::openapi::dto::ErrorResponse)
    )
)]
async fn list_sessions_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> AppResult<ApiResponse<dto::SessionListResponse>> {
    let token = extract_bearer_token(&headers).ok_or_else(|| {
        AppError::Authentication("missing or invalid Authorization header".into())
    })?;

    let resp = service::list_sessions(&state, &token).await?;
    Ok(ApiResponse::ok(resp))
}

#[utoipa::path(
    delete,
    path = "/auth/sessions/{id}",
    tag = "auth",
    security(
        ("bearer_auth" = [])
    ),
    params(
        ("id" = uuid::Uuid, Path, description = "Session ID to revoke")
    ),
    responses(
        (status = 200, description = "Session revoked", body = crate::modules::openapi::dto::RevokeSessionApiResponse),
        (status = 401, description = "Missing or invalid bearer token", body = crate::modules::openapi::dto::ErrorResponse),
        (status = 404, description = "Session not found", body = crate::modules::openapi::dto::ErrorResponse)
    )
)]
async fn revoke_session_handler(
    State(state): State<AppState>,
    Extension(client_ip): Extension<CanonicalClientIp>,
    headers: HeaderMap,
    Path(session_id): Path<uuid::Uuid>,
) -> AppResult<ApiResponse<dto::RevokeSessionResponse>> {
    let token = extract_bearer_token(&headers).ok_or_else(|| {
        AppError::Authentication("missing or invalid Authorization header".into())
    })?;
    let ip = client_ip.to_string();
    let ua = header_to_str(&headers, "user-agent");

    let resp =
        service::revoke_session(&state, &token, session_id, Some(&ip), ua.as_deref()).await?;
    Ok(ApiResponse::ok(resp))
}

#[utoipa::path(
    post,
    path = "/auth/sessions/logout-others",
    tag = "auth",
    security(
        ("bearer_auth" = [])
    ),
    responses(
        (status = 200, description = "All other sessions revoked", body = crate::modules::openapi::dto::LogoutOthersApiResponse),
        (status = 401, description = "Missing or invalid bearer token", body = crate::modules::openapi::dto::ErrorResponse)
    )
)]
async fn logout_others_handler(
    State(state): State<AppState>,
    Extension(client_ip): Extension<CanonicalClientIp>,
    headers: HeaderMap,
) -> AppResult<ApiResponse<dto::LogoutOthersResponse>> {
    let token = extract_bearer_token(&headers).ok_or_else(|| {
        AppError::Authentication("missing or invalid Authorization header".into())
    })?;
    let ip = client_ip.to_string();
    let ua = header_to_str(&headers, "user-agent");

    let resp = service::logout_others(&state, &token, Some(&ip), ua.as_deref()).await?;
    Ok(ApiResponse::ok(resp))
}
