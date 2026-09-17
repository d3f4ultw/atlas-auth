use utoipa::openapi::security::{HttpAuthScheme, HttpBuilder, SecurityScheme};
use utoipa::{Modify, OpenApi};

/// Root OpenAPI documentation struct.
///
/// Registers every annotated handler path and every documented schema so
/// the auto-generated OpenAPI 3.x JSON at `/api-docs/openapi.json`
/// contains a complete contract.
#[derive(OpenApi)]
#[openapi(
    info(
        title = "Application API",
        description = "Production-grade authentication API with JWT, OAuth, 2FA, and security audit logging.",
        version = "1.0.0",
    ),
    tags(
        (name = "auth", description = "Authentication endpoints (register, login, refresh, logout, sessions)"),
        (name = "oauth", description = "OAuth 2.0 endpoints (Google)"),
        (name = "password-reset", description = "Password reset flow"),
        (name = "2fa", description = "TOTP 2FA enrollment and challenge"),
        (name = "email-verification", description = "Email verification flow"),
        (name = "security-events", description = "Security audit log"),
        (name = "health", description = "Health check endpoints"),
    ),
    paths(
        // ── Health (4) ────────────────────────────────────────────────
        crate::modules::health::health,
        crate::modules::health::api_health,
        crate::modules::health::health_db,
        crate::modules::health::health_redis,
        // ── Auth (8) ──────────────────────────────────────────────────
        crate::modules::auth::register_handler,
        crate::modules::auth::login_handler,
        crate::modules::auth::refresh_handler,
        crate::modules::auth::logout_handler,
        crate::modules::auth::auth_me_handler,
        crate::modules::auth::update_name_handler,
        crate::modules::auth::list_sessions_handler,
        crate::modules::auth::revoke_session_handler,
        crate::modules::auth::logout_others_handler,
        // ── OAuth (3) ─────────────────────────────────────────────────
        crate::modules::oauth::capabilities_handler,
        crate::modules::oauth::initiate_handler,
        crate::modules::oauth::callback_handler,
        // ── Password Reset (3) ────────────────────────────────────────
        crate::modules::password_reset::request_handler,
        crate::modules::password_reset::verify_handler,
        crate::modules::password_reset::confirm_handler,
        // ── Two Factor (10) ───────────────────────────────────────────
        crate::modules::two_factor::status_handler,
        crate::modules::two_factor::enroll_handler,
        crate::modules::two_factor::confirm_handler,
        crate::modules::two_factor::sensitive_reauth_start_handler,
        crate::modules::two_factor::sensitive_reauth_password_handler,
        crate::modules::two_factor::sensitive_reauth_access_handler,
        crate::modules::two_factor::sensitive_reauth_access_end_handler,
        crate::modules::two_factor::sensitive_reauth_finalize_handler,
        crate::modules::two_factor::sensitive_reauth_cancel_handler,
        crate::modules::two_factor::password_update_access_start_handler,
        crate::modules::two_factor::password_update_access_handler,
        crate::modules::two_factor::password_update_access_finalize_handler,
        crate::modules::two_factor::password_update_access_cancel_handler,
        crate::modules::two_factor::password_update_access_end_handler,
        crate::modules::two_factor::challenge_verify_handler,
        // ── Email Verification (5) ────────────────────────────────────
        crate::modules::email_verification::send_handler,
        crate::modules::email_verification::resend_handler,
        crate::modules::email_verification::verify_handler,
        crate::modules::email_verification::challenge_verify_handler,
        crate::modules::email_verification::challenge_resend_handler,
        // ── Security Events (1) ───────────────────────────────────────
        crate::modules::security_events::list_handler,
    ),
    components(
        schemas(
            // ── Wrapper schemas (openapi::dto) ────────────────────────
            crate::modules::openapi::dto::LoginApiResponse,
            crate::modules::openapi::dto::RefreshApiResponse,
            crate::modules::openapi::dto::AuthUserApiResponse,
            crate::modules::openapi::dto::SessionListApiResponse,
            crate::modules::openapi::dto::RevokeSessionApiResponse,
            crate::modules::openapi::dto::LogoutOthersApiResponse,
            crate::modules::openapi::dto::RegisterApiResponse,
            crate::modules::openapi::dto::PasswordResetMessageApiResponse,
            crate::modules::openapi::dto::PasswordResetVerifyApiResponse,
            crate::modules::openapi::dto::OAuthCallbackApiResponse,
            crate::modules::openapi::dto::OAuthCapabilitiesApiResponse,
            crate::modules::openapi::dto::TwoFactorStatusApiResponse,
            crate::modules::openapi::dto::TwoFactorEnrollApiResponse,
            crate::modules::openapi::dto::TwoFactorConfirmApiResponse,
            crate::modules::openapi::dto::SensitiveReauthStartApiResponse,
            crate::modules::openapi::dto::SensitiveReauthPasswordApiResponse,
            crate::modules::openapi::dto::SensitiveReauthFinalizeApiResponse,
            crate::modules::openapi::dto::TwoFactorChallengeVerifyApiResponse,
            crate::modules::openapi::dto::SecurityEventListApiResponse,
            crate::modules::openapi::dto::EmptyOkApiResponse,
            crate::modules::openapi::dto::ErrorResponse,
            crate::modules::openapi::dto::ErrorDetail,
            // ── Auth inner DTOs ───────────────────────────────────────
            crate::modules::auth::dto::RegisterResponse,
            crate::modules::auth::dto::RegisterRequest,
            crate::modules::auth::dto::LoginRequest,
            crate::modules::auth::dto::RefreshRequest,
            crate::modules::auth::dto::LogoutRequest,
            crate::modules::auth::dto::AuthUserResponse,
            crate::modules::auth::dto::SessionResponse,
            crate::modules::auth::dto::TokenResponse,
            crate::modules::auth::dto::LoginResponse,
            crate::modules::auth::dto::SessionListItem,
            crate::modules::auth::dto::SessionListResponse,
            crate::modules::auth::dto::RevokeSessionResponse,
            crate::modules::auth::dto::LogoutOthersResponse,
            // ── OAuth inner DTOs ──────────────────────────────────────
            crate::modules::oauth::dto::OAuthCallbackQuery,
            crate::modules::oauth::dto::OAuthCallbackResponse,
            crate::modules::oauth::dto::OAuthCapabilitiesResponse,
            crate::modules::oauth::dto::GoogleUserInfo,
            // ── Password Reset inner DTOs ─────────────────────────────
            crate::modules::password_reset::dto::PasswordResetRequestRequest,
            crate::modules::password_reset::dto::PasswordResetVerifyRequest,
            crate::modules::password_reset::dto::PasswordResetConfirmRequest,
            crate::modules::password_reset::dto::PasswordResetMessageResponse,
            crate::modules::password_reset::dto::PasswordResetVerifyResponse,
            // ── Two Factor inner DTOs ─────────────────────────────────
            crate::modules::two_factor::dto::EnrollResponse,
            crate::modules::two_factor::dto::ConfirmRequest,
            crate::modules::two_factor::dto::ConfirmResponse,
            crate::modules::two_factor::dto::SensitiveReauthAction,
            crate::modules::two_factor::dto::SensitiveReauthStep,
            crate::modules::two_factor::dto::SensitiveReauthStartRequest,
            crate::modules::two_factor::dto::SensitiveReauthStartResponse,
            crate::modules::two_factor::dto::SensitiveReauthPasswordResponse,
            crate::modules::two_factor::dto::SensitiveReauthAccessRequest,
            crate::modules::two_factor::dto::PasswordUpdateAccessRequest,
            crate::modules::two_factor::dto::SensitiveReauthFinalizeResponse,
            crate::modules::two_factor::dto::StatusResponse,
            crate::modules::two_factor::dto::ChallengeVerifyRequest,
            // ── Email Verification inner DTOs ─────────────────────────
            crate::modules::email_verification::dto::VerifyEmailRequest,
            crate::modules::email_verification::dto::ChallengeVerifyRequest,
            crate::modules::email_verification::dto::ChallengeResendRequest,
            // ── Security Events inner DTOs ────────────────────────────
            crate::modules::security_events::dto::SecurityEventResponse,
            crate::modules::security_events::dto::PaginationMeta,
            crate::modules::security_events::dto::SecurityEventListResponse,
        )
    ),
    modifiers(&SecurityAddon),
)]
pub struct ApiDoc;

/// Registers the JWT Bearer security scheme so that `#[utoipa::path]`
/// annotations can reference `bearer_auth` in their `security` attribute.
struct SecurityAddon;

impl Modify for SecurityAddon {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        if let Some(components) = openapi.components.as_mut() {
            components.add_security_scheme(
                "bearer_auth",
                SecurityScheme::Http(
                    HttpBuilder::new()
                        .scheme(HttpAuthScheme::Bearer)
                        .bearer_format("JWT")
                        .build(),
                ),
            );
        }
    }
}
