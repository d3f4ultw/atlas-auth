use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::common::email::Sensitive;

// ---------------------------------------------------------------------------
// Sensitive-action re-authentication
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SensitiveReauthAction {
    DisableTwoFactor,
    RegenerateRecoveryCodes,
    AccessTwoFactorManagement,
    AccessPasswordUpdate,
}

impl SensitiveReauthAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DisableTwoFactor => "disable_two_factor",
            Self::RegenerateRecoveryCodes => "regenerate_recovery_codes",
            Self::AccessTwoFactorManagement => "access_two_factor_management",
            Self::AccessPasswordUpdate => "access_password_update",
        }
    }
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum SensitiveReauthStep {
    Password,
    Factor,
    Access,
    Google,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct SensitiveReauthStartRequest {
    pub action: SensitiveReauthAction,
    /// Optional page-access proof supplied by the BFF only when starting a
    /// mutation challenge. AuthServer still validates the handle against the
    /// current user, session, action, expiry, and password proof.
    #[serde(default)]
    #[schema(value_type = Option<String>)]
    pub access_grant_id: Option<Sensitive<Uuid>>,
}

/// Internal AuthServer -> BFF response. The BFF stores `challenge_id` in an
/// HttpOnly cookie and returns only `step` to browser JavaScript.
#[derive(Debug, Serialize, ToSchema)]
pub struct SensitiveReauthStartResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub challenge_id: Option<Uuid>,
    pub step: SensitiveReauthStep,
}

/// Request credentials are wrapped in `Sensitive` so accidental Debug output
/// cannot reveal the password, code, or opaque challenge handle.
#[derive(Deserialize, ToSchema)]
pub struct SensitiveReauthPasswordRequest {
    #[schema(value_type = String)]
    pub challenge_id: Sensitive<Uuid>,
    #[schema(value_type = String)]
    pub password: Sensitive<String>,
}

#[derive(Deserialize, ToSchema)]
pub struct SensitiveReauthFinalizeRequest {
    #[schema(value_type = String)]
    pub challenge_id: Sensitive<Uuid>,
    #[schema(value_type = String)]
    pub code: Sensitive<String>,
}

#[derive(Deserialize, ToSchema)]
pub struct SensitiveReauthCancelRequest {
    #[schema(value_type = String)]
    pub challenge_id: Sensitive<Uuid>,
}

#[derive(Deserialize, ToSchema)]
pub struct SensitiveReauthAccessRequest {
    #[schema(value_type = String)]
    pub challenge_id: Sensitive<Uuid>,
}

/// Optional server-supplied password-update handle for the combined access
/// check. The BFF reads the handle from its HttpOnly cookie; browser clients
/// never send this value directly.
#[derive(Deserialize, ToSchema)]
pub struct PasswordUpdateAccessRequest {
    #[serde(default)]
    #[schema(value_type = Option<String>)]
    pub challenge_id: Option<Sensitive<Uuid>>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SensitiveReauthPasswordResponse {
    pub step: SensitiveReauthStep,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SensitiveReauthFinalizeResponse {
    pub action: SensitiveReauthAction,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recovery_codes: Option<Vec<String>>,
}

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
    /// Safe presentation-only identity for an email-verification challenge.
    /// Challenge credentials and verification material are never included.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
}
