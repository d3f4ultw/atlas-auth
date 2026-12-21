use serde::Deserialize;
use utoipa::ToSchema;
use uuid::Uuid;

#[derive(Debug, Deserialize, ToSchema)]
pub struct VerifyEmailRequest {
    /// The 8-character code emailed to the user. Newly issued codes are
    /// lowercase hexadecimal; legacy codes remain accepted with exact case.
    pub code: String,
}

/// Sessionless challenge-based email verification request.
/// Uses the challenge token returned during register or login
/// (when `challenge_type == "email_verification"`) instead of a
/// Bearer session token.
#[derive(Debug, Deserialize, ToSchema)]
pub struct ChallengeVerifyRequest {
    pub challenge_token: Uuid,
    pub code: String,
}

/// Sessionless challenge-based email-verification resend request.
/// Resolves the user from a valid challenge token (no Bearer
/// session required) and triggers a new verification code email.
/// Does NOT consume or modify the challenge row.
#[derive(Debug, Deserialize, ToSchema)]
pub struct ChallengeResendRequest {
    pub challenge_token: Uuid,
}
