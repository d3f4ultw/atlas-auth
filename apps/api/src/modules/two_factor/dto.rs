use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::common::email::Sensitive;

// ---------------------------------------------------------------------------
// Enroll
// ---------------------------------------------------------------------------

/// Response after initiating TOTP enrollment.
/// No request body needed — GET/POST with empty body.
#[derive(Debug, Serialize, ToSchema)]
pub struct EnrollResponse {
    /// Base32-encoded secret for manual entry.
    pub secret_display: String,
    /// otpauth:// URI for QR-code rendering.
    pub uri: String,
}

// ---------------------------------------------------------------------------
// Confirm enrollment
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, ToSchema)]
pub struct ConfirmRequest {
    /// TOTP code from the authenticator app.
    pub code: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ConfirmResponse {
    /// One-time-use recovery codes the user should save offline.
    pub recovery_codes: Vec<String>,
}

// ---------------------------------------------------------------------------
// Disable TOTP
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, ToSchema)]
pub struct DisableRequest {
    /// Valid TOTP code OR a recovery code.
    pub code: String,
    /// Current password — required when the user has a `password_hash`
    /// (password-based account); omitted for OAuth-only users who have no
    /// local password.
    #[serde(default)]
    pub password: Option<String>,
}

// ---------------------------------------------------------------------------
// Status
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, ToSchema)]
pub struct StatusResponse {
    pub enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub totp_enrolled_at: Option<DateTime<Utc>>,
    pub recovery_codes_count: usize,
}

// ---------------------------------------------------------------------------
// Challenge verification (step-up after partial login)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, ToSchema)]
pub struct ChallengeVerifyRequest {
    pub challenge_token: Uuid,
    pub code: String,
}

/// After successful challenge verification the server issues the same
/// session + tokens as a normal login.
pub type ChallengeVerifyResponse = crate::modules::auth::dto::LoginResponse;

// ---------------------------------------------------------------------------
// Recovery codes regeneration
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, ToSchema)]
pub struct RecoveryCodesRegenerateRequest {
    /// Valid current TOTP code to authorize regeneration.
    pub code: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct RecoveryCodesRegenerateResponse {
    pub recovery_codes: Vec<String>,
}

// ---------------------------------------------------------------------------
// Challenge status checking (read-only, no auth required)
// ---------------------------------------------------------------------------

/// Request body for `POST /auth/challenge/status`.
///
/// `challenge_token` is wrapped in [`Sensitive`] so the derived `Debug` never
/// leaks the token into logs or traces.
#[derive(Debug, Deserialize)]
pub struct ChallengeStatusRequest {
    pub challenge_token: Sensitive<Uuid>,
}

#[derive(Debug, Serialize)]
pub struct ChallengeStatusResponse {
    pub valid: bool,
    #[serde(skip_serializing_if = "Option::is_none", rename = "type")]
    pub r#type: Option<String>,
}
