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
        (name = "admin", description = "Administrative endpoints"),
    ),
    paths(
        crate::modules::rbac::admin_http::operation_reference_handler,
        crate::modules::rbac::admin_http::operation_reference_v2_handler,
        crate::modules::rbac::admin_http::confirmation_handler,
        crate::modules::rbac::admin_http::confirmation_v2_handler,
        crate::modules::rbac::admin_http::password_recovery_handler,
        crate::modules::rbac::admin_http::email_verification_handler,
        crate::modules::rbac::admin_http::change_role_handler,
        crate::modules::rbac::admin_http::suspend_handler,
        crate::modules::rbac::admin_http::disable_handler,
        crate::modules::rbac::admin_http::reactivate_handler,
        crate::modules::rbac::admin_http::revoke_managed_session_handler,
        crate::modules::rbac::admin_http::manageable_sessions_handler,
        crate::modules::rbac::admin_http::operation_handler,
        crate::modules::rbac::admin_http::operation_ledger_handler,
        crate::modules::rbac::admin_http::resolve_operation_handler,
        crate::modules::rbac::admin_http::context_handler,
        crate::modules::rbac::admin_http::users_handler,
        crate::modules::rbac::admin_http::user_handler,
        crate::modules::rbac::admin_http::sessions_handler,
        crate::modules::rbac::admin_http::audit_handler,
        // ── Health (4) ────────────────────────────────────────────────
        crate::modules::health::health,
        crate::modules::health::api_health,
        crate::modules::health::health_db,
        crate::modules::health::health_redis,
        // ── Auth (10) ─────────────────────────────────────────────────
        crate::modules::auth::register_handler,
        crate::modules::auth::login_handler,
        crate::modules::auth::refresh_handler,
        crate::modules::auth::change_password_handler,
        crate::modules::auth::logout_handler,
        crate::modules::auth::auth_me_handler,
        crate::modules::auth::update_name_handler,
        crate::modules::auth::list_sessions_handler,
        crate::modules::auth::revoke_session_handler,
        crate::modules::auth::logout_others_handler,
        // ── OAuth (5) ─────────────────────────────────────────────────
        crate::modules::oauth::capabilities_handler,
        crate::modules::oauth::initiate_handler,
        crate::modules::oauth::callback_handler,
        crate::modules::oauth::sensitive_google_start_handler,
        crate::modules::oauth::sensitive_google_callback_handler,
        // ── Password Reset (3) ────────────────────────────────────────
        crate::modules::password_reset::request_handler,
        crate::modules::password_reset::verify_handler,
        crate::modules::password_reset::confirm_handler,
        // ── Two Factor (16) ───────────────────────────────────────────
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
        crate::modules::two_factor::challenge_status_handler,
        // ── Email Verification (5) ────────────────────────────────────
        crate::modules::email_verification::send_handler,
        crate::modules::email_verification::resend_handler,
        crate::modules::email_verification::verify_handler,
        crate::modules::email_verification::challenge_verify_handler,
        crate::modules::email_verification::challenge_resend_handler,
        // ── Registration Continuation (3) ─────────────────────────────
        crate::modules::registration::status_handler,
        crate::modules::registration::verify_handler,
        crate::modules::registration::resend_handler,
        // ── Security Events (1) ───────────────────────────────────────
        crate::modules::security_events::list_handler,
    ),
    components(
        schemas(
            crate::modules::rbac::admin_http::ExpectedTargetInput,
            crate::modules::rbac::admin_http::RoleParameters,
            crate::modules::rbac::admin_http::EmptyParameters,
            crate::modules::rbac::admin_http::SessionParameters,
            crate::modules::rbac::admin_http::ChangeRoleAction,
            crate::modules::rbac::admin_http::RevokeSessionAction,
            crate::modules::rbac::admin_http::UnsupportedEmptyAction,
            crate::modules::rbac::admin_http::RoleConfirmationInput,
            crate::modules::rbac::admin_http::SessionConfirmationInput,
            crate::modules::rbac::admin_http::EmptyConfirmationInput,
            crate::modules::rbac::admin_http::ConfirmationInput,
            crate::modules::rbac::admin_http::OperationReferenceInput,
            crate::modules::rbac::admin_http::RoleReferencePrepareInput,
            crate::modules::rbac::admin_http::SessionReferencePrepareInput,
            crate::modules::rbac::admin_http::EmptyReferencePrepareInput,
            crate::modules::rbac::admin_http::OperationReferenceRequest,
            crate::modules::rbac::admin_http::OperationReferenceResult,
            crate::modules::rbac::admin_http::OperationReferenceResponse,
            crate::modules::rbac::admin_http::OperationReferenceV2Result,
            crate::modules::rbac::admin_http::OperationReferenceV2Response,
            crate::modules::rbac::admin_http::ProofInput,
            crate::modules::rbac::admin_http::RoleChangeInput,
            crate::modules::rbac::admin_http::MutationInput,
            crate::modules::rbac::admin_http::ConfirmationResult,
            crate::modules::rbac::admin_http::OperationOutcome,
            crate::modules::rbac::admin_http::OperationResult,
            crate::modules::rbac::admin_http::VersionedOperationStatus,
            crate::modules::rbac::admin_http::VersionedOperationResponse,
            crate::modules::rbac::admin_http::OperationRegistrationStatus,
            crate::modules::rbac::admin_http::OperationLedgerCursor,
            crate::modules::rbac::admin_http::OperationLedgerItem,
            crate::modules::rbac::admin_http::OperationLedgerPage,
            crate::modules::rbac::admin_http::OperationLedgerResponse,
            crate::modules::rbac::admin_http::DispatchState,
            crate::modules::rbac::admin_http::DurableAcceptance,
            crate::modules::rbac::admin_http::EmailAcceptance,
            crate::modules::rbac::admin_http::EmailAcceptanceResponse,
            crate::modules::rbac::admin_http::ConfirmationResponse,
            crate::modules::rbac::admin_http::OperationResponse,
            crate::modules::rbac::admin_http::AdminSessionAssurance,
            crate::modules::rbac::admin_http::AdminSuccessStatus,
            crate::modules::rbac::admin_http::AdminFailureStatus,
            crate::modules::rbac::admin_http::AdminErrorCode,
            crate::modules::rbac::admin_http::AssignedRole,
            crate::modules::rbac::admin_http::EffectiveRole,
            crate::modules::rbac::admin_http::AuditRoleSnapshot,
            crate::modules::rbac::admin_http::AccountStatus,
            crate::modules::rbac::admin_http::AdminCapability,
            crate::modules::rbac::admin_http::AdminOperation,
            crate::modules::rbac::admin_http::AdminContext,
            crate::modules::rbac::admin_http::AdminAccount,
            crate::modules::rbac::admin_http::UsersPage,
            crate::modules::rbac::admin_http::AdminUserDetail,
            crate::modules::rbac::admin_http::DeviceCategory,
            crate::modules::rbac::admin_http::SessionState,
            crate::modules::rbac::admin_http::SessionView,
            crate::modules::rbac::admin_http::SessionPage,
            crate::modules::rbac::admin_http::ManageableSessionView,
            crate::modules::rbac::admin_http::ManageableSessionPage,
            crate::modules::rbac::admin_http::ManageableSessionsResponse,
            crate::modules::rbac::admin_http::AuditActorKind,
            crate::modules::rbac::admin_http::AuditAction,
            crate::modules::rbac::admin_http::AuditOutcome,
            crate::modules::rbac::admin_http::AuditReason,
            crate::modules::rbac::admin_http::AuditIdentity,
            crate::modules::rbac::admin_http::AuditView,
            crate::modules::rbac::admin_http::AuditPage,
            crate::modules::rbac::admin_http::ContextResponse,
            crate::modules::rbac::admin_http::UsersResponse,
            crate::modules::rbac::admin_http::UserResponse,
            crate::modules::rbac::admin_http::SessionsResponse,
            crate::modules::rbac::admin_http::AuditResponse,
            crate::modules::rbac::admin_http::AdminErrorDetail,
            crate::modules::rbac::admin_http::AdminErrorResponse,
            // ── Wrapper schemas (openapi::dto) ────────────────────────
            crate::modules::openapi::dto::LoginApiResponse,
            crate::modules::openapi::dto::RefreshApiResponse,
            crate::modules::openapi::dto::AuthUserApiResponse,
            crate::modules::openapi::dto::SessionListApiResponse,
            crate::modules::openapi::dto::RevokeSessionApiResponse,
            crate::modules::openapi::dto::LogoutOthersApiResponse,
            crate::modules::openapi::dto::RegisterApiResponse,
            crate::modules::openapi::dto::RegistrationContinuationStatusApiResponse,
            crate::modules::openapi::dto::RegistrationContinuationAcceptedApiResponse,
            crate::modules::openapi::dto::PasswordResetMessageApiResponse,
            crate::modules::openapi::dto::PasswordResetVerifyApiResponse,
            crate::modules::openapi::dto::OAuthCallbackApiResponse,
            crate::modules::openapi::dto::OAuthCapabilitiesApiResponse,
            crate::modules::openapi::dto::SensitiveGoogleReauthStartApiResponse,
            crate::modules::openapi::dto::SensitiveGoogleReauthCallbackApiResponse,
            crate::modules::openapi::dto::TwoFactorStatusApiResponse,
            crate::modules::openapi::dto::TwoFactorEnrollApiResponse,
            crate::modules::openapi::dto::TwoFactorConfirmApiResponse,
            crate::modules::openapi::dto::SensitiveReauthStartApiResponse,
            crate::modules::openapi::dto::SensitiveReauthPasswordApiResponse,
            crate::modules::openapi::dto::SensitiveReauthFinalizeApiResponse,
            crate::modules::openapi::dto::TwoFactorChallengeVerifyApiResponse,
            crate::modules::openapi::dto::ChallengeStatusApiResponse,
            crate::modules::openapi::dto::SecurityEventListApiResponse,
            crate::modules::openapi::dto::EmptyOkApiResponse,
            crate::modules::openapi::dto::ErrorResponse,
            crate::modules::openapi::dto::ErrorDetail,
            // ── Auth inner DTOs ───────────────────────────────────────
            crate::modules::auth::dto::RegisterResponse,
            crate::modules::auth::dto::RegisterRequest,
            crate::modules::auth::dto::LoginRequest,
            crate::modules::auth::dto::RefreshRequest,
            crate::modules::auth::dto::ChangePasswordRequest,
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
            crate::modules::oauth::dto::SensitiveGoogleReauthStartResponse,
            crate::modules::oauth::dto::SensitiveGoogleReauthCallbackRequest,
            crate::modules::oauth::dto::SensitiveGoogleReauthCallbackResponse,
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
            crate::modules::openapi::dto::ChallengeStatusRequest,
            crate::modules::openapi::dto::ChallengeStatusData,
            // ── Registration continuation documentation DTOs ─────────
            crate::modules::openapi::dto::RegistrationContinuationRequest,
            crate::modules::openapi::dto::RegistrationContinuationVerifyRequest,
            crate::modules::openapi::dto::RegistrationContinuationStatusData,
            crate::modules::openapi::dto::RegistrationContinuationAcceptedData,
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
    modifiers(
        &SecurityAddon,
        &AdministrativeQueryDefaults,
        &AdministrativeOperationResponseUnion
    ),
)]
pub struct ApiDoc;

/// Supplies machine-readable defaults for the administrative page parameters
struct AdministrativeQueryDefaults;

impl Modify for AdministrativeQueryDefaults {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        use utoipa::openapi::{schema::Schema, RefOr};

        for path in [
            "/admin/users",
            "/admin/users/{user_id}/sessions",
            "/admin/users/{user_id}/manageable-sessions",
            "/admin/audit",
            "/admin/operations",
        ] {
            let Some(parameters) = openapi
                .paths
                .paths
                .get_mut(path)
                .and_then(|item| item.get.as_mut())
                .and_then(|operation| operation.parameters.as_mut())
            else {
                continue;
            };
            for parameter in parameters {
                let default = match parameter.name.as_str() {
                    "limit" if path == "/admin/operations" => 50,
                    "limit" => 20,
                    "offset" => 0,
                    _ => continue,
                };
                if let Some(RefOr::T(Schema::Object(schema))) = parameter.schema.as_mut() {
                    schema.default = Some(default.into());
                }
            }
        }
    }
}

struct AdministrativeOperationResponseUnion;

impl Modify for AdministrativeOperationResponseUnion {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        use utoipa::openapi::{
            schema::{AnyOf, Ref, Schema},
            RefOr,
        };

        let Some(RefOr::T(response)) = openapi
            .paths
            .paths
            .get_mut("/admin/operations/{operation_id}")
            .and_then(|path| path.get.as_mut())
            .and_then(|operation| operation.responses.responses.get_mut("200"))
        else {
            return;
        };
        let Some(media_type) = response.content.get_mut("application/json") else {
            return;
        };
        let mut any_of = AnyOf::with_capacity(2);
        any_of
            .items
            .push(Ref::from_schema_name("OperationResponse").into());
        any_of
            .items
            .push(Ref::from_schema_name("VersionedOperationResponse").into());
        media_type.schema = Some(Schema::AnyOf(any_of).into());
    }
}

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

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::ApiDoc;
    use utoipa::OpenApi;

    #[test]
    fn documented_operations_match_the_router_inventory() {
        let spec = serde_json::to_value(ApiDoc::openapi()).expect("OpenAPI document serializes");
        let paths = spec["paths"].as_object().expect("OpenAPI paths object");
        let methods = [
            "get", "post", "put", "patch", "delete", "options", "head", "trace",
        ];
        let mut actual = BTreeSet::new();

        for (path, path_item) in paths {
            let operations = path_item.as_object().expect("OpenAPI path item object");
            for method in methods {
                if operations.contains_key(method) {
                    actual.insert(format!("{} {path}", method.to_ascii_uppercase()));
                }
            }
        }

        // This inventory mirrors the route declarations merged by build_app
        let expected: BTreeSet<String> = [
            "POST /admin/operation-references",
            "POST /admin/operation-references/v2",
            "POST /admin/confirmations",
            "POST /admin/confirmations/v2",
            "POST /admin/users/{user_id}/password-recovery",
            "POST /admin/users/{user_id}/email-verification",
            "PATCH /admin/users/{user_id}/role",
            "POST /admin/users/{user_id}/suspend",
            "POST /admin/users/{user_id}/disable",
            "POST /admin/users/{user_id}/reactivate",
            "POST /admin/users/{user_id}/sessions/{management_id}/revoke",
            "GET /admin/users/{user_id}/manageable-sessions",
            "GET /admin/operations/{operation_id}",
            "POST /admin/operations/{operation_id}/resolve",
            "GET /admin/operations",
            "GET /admin/context",
            "GET /admin/users",
            "GET /admin/users/{user_id}",
            "GET /admin/users/{user_id}/sessions",
            "GET /admin/audit",
            "GET /health",
            "GET /api/health",
            "GET /api/health/db",
            "GET /api/health/redis",
            "POST /auth/register",
            "POST /auth/login",
            "POST /auth/refresh",
            "POST /auth/change-password",
            "POST /auth/logout",
            "GET /auth/me",
            "PATCH /auth/me",
            "GET /auth/sessions",
            "DELETE /auth/sessions/{id}",
            "POST /auth/sessions/logout-others",
            "GET /auth/oauth/capabilities",
            "GET /auth/oauth/google",
            "GET /auth/oauth/google/callback",
            "POST /auth/2fa/sensitive/google/start",
            "POST /auth/2fa/sensitive/google/callback",
            "POST /auth/password-reset/request",
            "POST /auth/password-reset/verify",
            "POST /auth/password-reset/confirm",
            "GET /auth/2fa/status",
            "POST /auth/2fa/enroll",
            "POST /auth/2fa/confirm",
            "POST /auth/2fa/sensitive/start",
            "POST /auth/2fa/sensitive/password",
            "POST /auth/2fa/sensitive/access",
            "POST /auth/2fa/sensitive/access/end",
            "POST /auth/2fa/sensitive/finalize",
            "POST /auth/2fa/sensitive/cancel",
            "POST /auth/2fa/sensitive/password-update/start",
            "POST /auth/2fa/sensitive/password-update/access",
            "POST /auth/2fa/sensitive/password-update/finalize",
            "POST /auth/2fa/sensitive/password-update/cancel",
            "POST /auth/2fa/sensitive/password-update/access/end",
            "POST /auth/2fa/challenge/verify",
            "POST /auth/challenge/status",
            "POST /auth/email-verification/send",
            "POST /auth/email-verification/resend",
            "POST /auth/email-verification/verify",
            "POST /auth/email-verification/challenge/verify",
            "POST /auth/email-verification/challenge/resend",
            "POST /auth/registration-continuation/status",
            "POST /auth/registration-continuation/verify",
            "POST /auth/registration-continuation/resend",
            "GET /auth/security-events",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();

        assert_eq!(actual, expected);

        let challenge_status = &paths["/auth/challenge/status"]["post"];
        assert!(challenge_status.get("security").is_none());
        let challenge_status_responses = &challenge_status["responses"];
        assert_eq!(
            challenge_status_responses["200"]["content"]["application/json"]["schema"]["$ref"],
            "#/components/schemas/ChallengeStatusApiResponse"
        );
        assert!(challenge_status_responses["200"]["description"]
            .as_str()
            .expect("challenge status 200 description")
            .contains("well-formed but unknown"));
        for status in ["400", "413", "415", "422"] {
            let content = challenge_status_responses[status]["content"]
                .as_object()
                .unwrap_or_else(|| panic!("challenge status {status} response content"));
            assert_eq!(
                content["text/plain"]["schema"]["type"], "string",
                "challenge status {status} text body"
            );
            assert!(!content.contains_key("application/json"));
        }
        assert_eq!(
            challenge_status_responses["500"]["content"]["application/json"]["schema"]["$ref"],
            "#/components/schemas/ErrorResponse"
        );

        let sensitive_start = &paths["/auth/2fa/sensitive/google/start"]["post"];
        assert!(sensitive_start["security"].as_array().is_some());
        assert!(sensitive_start["parameters"]
            .as_array()
            .is_some_and(|parameters| {
                parameters.iter().any(|parameter| {
                    parameter["name"] == "x-auth-sensitive-oidc-browser-proof"
                        && parameter["in"] == "header"
                        && parameter["required"] == true
                })
            }));

        let sensitive_callback = &paths["/auth/2fa/sensitive/google/callback"]["post"];
        let bad_request_content = sensitive_callback["responses"]["400"]["content"]
            .as_object()
            .expect("callback 400 response content");
        assert!(bad_request_content.contains_key("application/json"));
        assert!(bad_request_content.contains_key("text/plain"));
        assert_eq!(
            bad_request_content["application/json"]["schema"]["$ref"],
            "#/components/schemas/ErrorResponse"
        );
        assert_eq!(
            bad_request_content["text/plain"]["schema"]["type"],
            "string"
        );
        for status in ["413", "415", "422"] {
            let content = sensitive_callback["responses"][status]["content"]
                .as_object()
                .unwrap_or_else(|| panic!("callback {status} response content"));
            assert_eq!(
                content["text/plain"]["schema"]["type"], "string",
                "callback {status}"
            );
        }

        for (path, verify_route) in [
            ("/auth/registration-continuation/status", false),
            ("/auth/registration-continuation/verify", true),
            ("/auth/registration-continuation/resend", false),
        ] {
            let responses = &paths[path]["post"]["responses"];
            for status in ["400", "413", "415", "422"] {
                let content = responses[status]["content"]
                    .as_object()
                    .unwrap_or_else(|| panic!("registration continuation {path} {status} content"));
                assert_eq!(
                    content["text/plain"]["schema"]["type"], "string",
                    "registration continuation {path} {status} text body"
                );
                assert_eq!(
                    content.contains_key("application/json"),
                    status == "400" && verify_route,
                    "registration continuation {path} {status} JSON body presence"
                );
            }

            if verify_route {
                assert_eq!(
                    responses["400"]["content"]["application/json"]["schema"]["$ref"],
                    "#/components/schemas/ErrorResponse"
                );

                let unauthorized = &responses["401"];
                assert_eq!(
                    unauthorized["content"]["application/json"]["schema"]["$ref"],
                    "#/components/schemas/ErrorResponse"
                );
                let description = unauthorized["description"]
                    .as_str()
                    .expect("registration continuation verify 401 description");
                assert!(description.contains("Email verification succeeded"));
                assert!(description.contains("no session was issued"));
                assert!(description.contains(
                    "This can happen when a privileged account lacks current local-password proof"
                ));
                assert!(description.contains("Log in separately"));
                assert!(description.contains("do not resend the verification code"));
            }
        }

        let challenge_data = &spec["components"]["schemas"]["ChallengeStatusData"];
        let challenge_properties = challenge_data["properties"]
            .as_object()
            .expect("challenge status data properties");
        assert!(challenge_properties.contains_key("valid"));
        assert!(challenge_properties.contains_key("type"));
        assert!(challenge_properties.contains_key("email"));
        let required: BTreeSet<&str> = challenge_data["required"]
            .as_array()
            .expect("required challenge status fields")
            .iter()
            .map(|field| field.as_str().expect("required field name"))
            .collect();
        assert_eq!(required, BTreeSet::from(["valid"]));
    }
}
