//! Documentation-only wrapper schemas for the OpenAPI spec.
//!
//! Each struct mirrors the `{ data, status: "ok" }` runtime envelope
//! produced by [`ApiResponse<T>`](crate::common::response::ApiResponse).
//! These types are never instantiated at runtime — they serve exclusively
//! as `body = ...` targets in `#[utoipa::path(...)]` annotations.

use serde::Serialize;
use utoipa::ToSchema;

// ---------------------------------------------------------------------------
// Auth module envelope wrappers
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, ToSchema)]
pub struct LoginApiResponse {
    pub data: crate::modules::auth::dto::LoginResponse,
    pub status: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct RefreshApiResponse {
    pub data: crate::modules::auth::dto::TokenResponse,
    pub status: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AuthUserApiResponse {
    pub data: crate::modules::auth::dto::AuthUserResponse,
    pub status: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SessionListApiResponse {
    pub data: crate::modules::auth::dto::SessionListResponse,
    pub status: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct RevokeSessionApiResponse {
    pub data: crate::modules::auth::dto::RevokeSessionResponse,
    pub status: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct LogoutOthersApiResponse {
    pub data: crate::modules::auth::dto::LogoutOthersResponse,
    pub status: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct RegisterApiResponse {
    pub data: crate::modules::auth::dto::RegisterResponse,
    pub status: String,
}

// ---------------------------------------------------------------------------
// Password reset module envelope wrappers
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, ToSchema)]
pub struct PasswordResetMessageApiResponse {
    pub data: crate::modules::password_reset::dto::PasswordResetMessageResponse,
    pub status: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PasswordResetVerifyApiResponse {
    pub data: crate::modules::password_reset::dto::PasswordResetVerifyResponse,
    pub status: String,
}

// ---------------------------------------------------------------------------
// OAuth module envelope wrappers
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, ToSchema)]
pub struct OAuthCallbackApiResponse {
    pub data: crate::modules::oauth::dto::OAuthCallbackResponse,
    pub status: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct OAuthCapabilitiesApiResponse {
    pub data: crate::modules::oauth::dto::OAuthCapabilitiesResponse,
    pub status: String,
}

// ---------------------------------------------------------------------------
// 2FA module envelope wrappers
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, ToSchema)]
pub struct TwoFactorStatusApiResponse {
    pub data: crate::modules::two_factor::dto::StatusResponse,
    pub status: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct TwoFactorEnrollApiResponse {
    pub data: crate::modules::two_factor::dto::EnrollResponse,
    pub status: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct TwoFactorConfirmApiResponse {
    pub data: crate::modules::two_factor::dto::ConfirmResponse,
    pub status: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SensitiveReauthStartApiResponse {
    pub data: crate::modules::two_factor::dto::SensitiveReauthStartResponse,
    pub status: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SensitiveReauthPasswordApiResponse {
    pub data: crate::modules::two_factor::dto::SensitiveReauthPasswordResponse,
    pub status: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SensitiveReauthFinalizeApiResponse {
    pub data: crate::modules::two_factor::dto::SensitiveReauthFinalizeResponse,
    pub status: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct TwoFactorChallengeVerifyApiResponse {
    pub data: crate::modules::auth::dto::LoginResponse,
    pub status: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct RecoveryCodesRegenerateApiResponse {
    pub data: crate::modules::two_factor::dto::RecoveryCodesRegenerateResponse,
    pub status: String,
}

// ---------------------------------------------------------------------------
// Security events module envelope wrappers
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, ToSchema)]
pub struct SecurityEventListApiResponse {
    pub data: crate::modules::security_events::dto::SecurityEventListResponse,
    pub status: String,
}

// ---------------------------------------------------------------------------
// Empty success envelope (no data field)
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, ToSchema)]
pub struct EmptyOkApiResponse {
    pub status: String,
}

// ---------------------------------------------------------------------------
// Error envelope (matches AppError::into_response() JSON shape)
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, ToSchema)]
pub struct ErrorResponse {
    pub error: ErrorDetail,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ErrorDetail {
    pub code: String,
    pub message: String,
}
