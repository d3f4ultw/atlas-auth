//! Global application error type.
//!
//! Every fallible handler should return `Result<T, AppError>` (the
//! alias re-exported as [`AppResult`]) so a single `IntoResponse`
//! implementation can serialize errors into a consistent JSON shape.
//!
//! The response body is:
//! ```json
//! { "error": { "code": "validation", "message": "..." } }
//! ```
//! and the HTTP status is derived from the variant:
//!
//! | Variant         | Status |
//! |-----------------|--------|
//! | `Validation`    | 400    |
//! | `Authentication`| 401    |
//! | `Forbidden`     | 403    |
//! | `TwoFactorVisitRequired` | 403 |
//! | `PasswordUpdateAccessRequired` | 403 |
//! | `NotFound`      | 404    |
//! | `Conflict`      | 409    |
//! | `RateLimited`   | 429    |
//! | `ResendCooldown`| 429    |
//! | `ResendLimitReached`| 429    |
//! | `AccountResendLimitReached`| 429    |
//! | `Config`        | 500    |
//! | `Internal`      | 500    |
//! | `Unavailable`   | 503    |
//!
//! `From` impls for `anyhow::Error` and the common configuration
//! errors live in their own modules to keep this file dependency-free.

use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use serde_json::json;

/// All errors that can escape a route handler in this crate.
#[derive(Debug, thiserror::Error)]
pub enum AppError {
    /// Failure to load or parse configuration. Maps to HTTP 500.
    #[error("configuration error: {0}")]
    Config(String),

    /// Unexpected server-side failure. Maps to HTTP 500.
    #[error("internal error: {0}")]
    Internal(String),

    /// Client-side input failed validation. Maps to HTTP 400.
    #[error("validation error: {0}")]
    Validation(String),

    /// Requested resource does not exist. Maps to HTTP 404.
    #[error("not found: {0}")]
    NotFound(String),

    /// Authentication failure (wrong credentials, expired/missing token).
    /// Maps to HTTP 401 while preserving `error.code = "validation"`.
    #[error("authentication error: {0}")]
    Authentication(String),

    /// Resource conflict (e.g. duplicate registration). Maps to HTTP 409
    /// while preserving `error.code = "validation"`.
    #[error("conflict: {0}")]
    Conflict(String),

    /// Authenticated but not allowed to perform this action (e.g.
    /// email verification on a Google-only account). Maps to HTTP 403
    /// while preserving `error.code = "validation"`.
    #[error("forbidden: {0}")]
    Forbidden(String),

    /// Two-Factor management was requested without an active, server-side
    /// management visit. Maps to HTTP 403 with a stable machine-readable
    /// code so the BFF can return the user to Confirm Access.
    #[error("an active two-factor management visit is required")]
    TwoFactorVisitRequired,

    /// Password mutation or protected-page access was requested without an
    /// active, action-bound password-update grant.
    #[error("an active password-update access grant is required")]
    PasswordUpdateAccessRequired,

    /// Request rejected by an in-service rate limit (e.g. the resend
    /// cooldown). Maps to HTTP 429 with `error.code = "rate_limited"`,
    /// matching the body produced by the Governor middleware.
    #[error("too many requests")]
    RateLimited,

    /// Resend rejected because the 180-second resend cooldown is still
    /// active. Maps to HTTP 429 with `error.code = "resend_cooldown"`.
    #[error("resend cooldown active")]
    ResendCooldown,

    /// Resend rejected because the per-challenge resend limit (2
    /// successful resends) has been reached. Maps to HTTP 429 with
    /// `error.code = "resend_limit_reached"`.
    #[error("resend limit reached")]
    ResendLimitReached,

    /// Resend rejected because the account has three retained delivery-token
    /// rows in the rolling 20-minute window. Maps to HTTP 429 with
    /// `error.code = "account_resend_limit_reached"`.
    #[error("account resend limit reached. Please try again later.")]
    AccountResendLimitReached,

    /// A required external service is not configured or unreachable
    /// (e.g. email delivery disabled). Maps to HTTP 503. The message is
    /// controlled and client-safe, so it is returned as-is (like
    /// `Validation`) rather than sanitized.
    #[error("service unavailable: {0}")]
    Unavailable(String),
}

impl AppError {
    /// Short, machine-friendly code embedded in the JSON body.
    pub fn code(&self) -> &'static str {
        match self {
            AppError::Config(_) => "config",
            AppError::Internal(_) => "internal",
            AppError::Validation(_) => "validation",
            AppError::NotFound(_) => "not_found",
            AppError::Authentication(_) => "validation",
            AppError::Conflict(_) => "validation",
            AppError::Forbidden(_) => "validation",
            AppError::TwoFactorVisitRequired => "two_factor_visit_required",
            AppError::PasswordUpdateAccessRequired => "password_update_access_required",
            AppError::RateLimited => "rate_limited",
            AppError::ResendCooldown => "resend_cooldown",
            AppError::ResendLimitReached => "resend_limit_reached",
            AppError::AccountResendLimitReached => "account_resend_limit_reached",
            AppError::Unavailable(_) => "unavailable",
        }
    }

    /// HTTP status code paired with this variant.
    pub fn status(&self) -> StatusCode {
        match self {
            AppError::Config(_) | AppError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
            AppError::Validation(_) => StatusCode::BAD_REQUEST,
            AppError::NotFound(_) => StatusCode::NOT_FOUND,
            AppError::Authentication(_) => StatusCode::UNAUTHORIZED,
            AppError::Conflict(_) => StatusCode::CONFLICT,
            AppError::Forbidden(_) => StatusCode::FORBIDDEN,
            AppError::TwoFactorVisitRequired => StatusCode::FORBIDDEN,
            AppError::PasswordUpdateAccessRequired => StatusCode::FORBIDDEN,
            AppError::RateLimited => StatusCode::TOO_MANY_REQUESTS,
            AppError::ResendCooldown => StatusCode::TOO_MANY_REQUESTS,
            AppError::ResendLimitReached => StatusCode::TOO_MANY_REQUESTS,
            AppError::AccountResendLimitReached => StatusCode::TOO_MANY_REQUESTS,
            AppError::Unavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
        }
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        // Log server-side failures with their full chain so they are
        // visible in the tracing output. Client errors are expected
        // and stay quiet.
        if matches!(self, AppError::Internal(_) | AppError::Config(_)) {
            tracing::error!(error.code = self.code(), error.message = %self, "request failed");
        } else {
            tracing::debug!(error.code = self.code(), error.message = %self, "request rejected");
        }

        // Sanitize server-side error messages in the response body so
        // internal diagnostic detail is never leaked to clients. The
        // full original message has already been emitted to the trace
        // log above. Capture `status` and `code` first because the
        // sanitization match below consumes `self`.
        let status = self.status();
        let code = self.code();
        let message = match self {
            AppError::Internal(_) | AppError::Config(_) => "An internal error occurred".to_string(),
            other => other.to_string(),
        };

        let body = Json(json!({
            "error": {
                "code": code,
                "message": message,
            }
        }));

        (status, body).into_response()
    }
}

/// Convenience alias for `Result<T, AppError>`.
pub type AppResult<T> = std::result::Result<T, AppError>;

// ---------------------------------------------------------------------------
// Conversions from external error types
// ---------------------------------------------------------------------------

impl From<sqlx::Error> for AppError {
    fn from(err: sqlx::Error) -> Self {
        tracing::error!(%err, "database error");
        AppError::Internal(format!("database error: {err}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;
    use serde_json::Value;

    #[test]
    fn status_mapping_is_stable() {
        assert_eq!(
            AppError::Config("x".into()).status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
        assert_eq!(
            AppError::Internal("x".into()).status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
        assert_eq!(
            AppError::Validation("x".into()).status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            AppError::NotFound("x".into()).status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            AppError::Authentication("x".into()).status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            AppError::Conflict("x".into()).status(),
            StatusCode::CONFLICT
        );
        assert_eq!(
            AppError::Forbidden("x".into()).status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            AppError::RateLimited.status(),
            StatusCode::TOO_MANY_REQUESTS
        );
        assert_eq!(
            AppError::ResendCooldown.status(),
            StatusCode::TOO_MANY_REQUESTS
        );
        assert_eq!(
            AppError::ResendLimitReached.status(),
            StatusCode::TOO_MANY_REQUESTS
        );
        assert_eq!(
            AppError::AccountResendLimitReached.status(),
            StatusCode::TOO_MANY_REQUESTS
        );
        assert_eq!(
            AppError::Unavailable("x".into()).status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
    }

    #[test]
    fn code_is_stable() {
        assert_eq!(AppError::Config("x".into()).code(), "config");
        assert_eq!(AppError::Validation("x".into()).code(), "validation");
        assert_eq!(AppError::NotFound("x".into()).code(), "not_found");
        assert_eq!(AppError::Internal("x".into()).code(), "internal");
        assert_eq!(AppError::Authentication("x".into()).code(), "validation");
        assert_eq!(AppError::Conflict("x".into()).code(), "validation");
        assert_eq!(AppError::Forbidden("x".into()).code(), "validation");
        assert_eq!(AppError::RateLimited.code(), "rate_limited");
        assert_eq!(AppError::ResendCooldown.code(), "resend_cooldown");
        assert_eq!(AppError::ResendLimitReached.code(), "resend_limit_reached");
        assert_eq!(
            AppError::AccountResendLimitReached.code(),
            "account_resend_limit_reached"
        );
        assert_eq!(AppError::Unavailable("x".into()).code(), "unavailable");
    }

    #[tokio::test]
    async fn internal_response_hides_original_message() {
        let err = AppError::Internal("sensitive diagnostic".into());
        let response = err.into_response();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);

        let body_bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let body: Value = serde_json::from_slice(&body_bytes).unwrap();

        assert_eq!(body["error"]["code"], "internal");
        assert_eq!(body["error"]["message"], "An internal error occurred");

        let body_str = std::str::from_utf8(&body_bytes).unwrap();
        assert!(
            !body_str.contains("sensitive diagnostic"),
            "response body leaked the original diagnostic message: {body_str}",
        );
    }

    #[tokio::test]
    async fn config_response_hides_original_message() {
        let err = AppError::Config("sensitive diagnostic".into());
        let response = err.into_response();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);

        let body_bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let body: Value = serde_json::from_slice(&body_bytes).unwrap();

        assert_eq!(body["error"]["code"], "config");
        assert_eq!(body["error"]["message"], "An internal error occurred");

        let body_str = std::str::from_utf8(&body_bytes).unwrap();
        assert!(
            !body_str.contains("sensitive diagnostic"),
            "response body leaked the original diagnostic message: {body_str}",
        );
    }

    #[tokio::test]
    async fn account_resend_limit_response_uses_standard_envelope() {
        // Given: the payload-free account-level resend error.
        let err = AppError::AccountResendLimitReached;

        // When: Axum serializes it through the shared error responder.
        let response = err.into_response();
        let status = response.status();
        let body_bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let body: Value = serde_json::from_slice(&body_bytes).unwrap();

        // Then: the stable 429 contract has exactly the standard envelope fields.
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            body,
            serde_json::json!({
                "error": {
                    "code": "account_resend_limit_reached",
                    "message": "account resend limit reached. Please try again later."
                }
            })
        );
    }

    #[tokio::test]
    async fn non_internal_messages_unchanged() {
        let cases: [(AppError, StatusCode, &str); 10] = [
            (
                AppError::Validation("bad input".into()),
                StatusCode::BAD_REQUEST,
                "validation",
            ),
            (
                AppError::Authentication("bad creds".into()),
                StatusCode::UNAUTHORIZED,
                "validation",
            ),
            (
                AppError::NotFound("user".into()),
                StatusCode::NOT_FOUND,
                "not_found",
            ),
            (
                AppError::Conflict("dup".into()),
                StatusCode::CONFLICT,
                "validation",
            ),
            (
                AppError::Forbidden("no local password".into()),
                StatusCode::FORBIDDEN,
                "validation",
            ),
            (
                AppError::RateLimited,
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
            ),
            (
                AppError::ResendCooldown,
                StatusCode::TOO_MANY_REQUESTS,
                "resend_cooldown",
            ),
            (
                AppError::ResendLimitReached,
                StatusCode::TOO_MANY_REQUESTS,
                "resend_limit_reached",
            ),
            (
                AppError::AccountResendLimitReached,
                StatusCode::TOO_MANY_REQUESTS,
                "account_resend_limit_reached",
            ),
            (
                AppError::Unavailable("Email delivery is not configured.".into()),
                StatusCode::SERVICE_UNAVAILABLE,
                "unavailable",
            ),
        ];

        for (err, expected_status, expected_code) in cases {
            let expected_message = err.to_string();
            let response = err.into_response();
            assert_eq!(response.status(), expected_status);

            let body_bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
            let body: Value = serde_json::from_slice(&body_bytes).unwrap();

            assert_eq!(body["error"]["code"], expected_code);
            assert_eq!(body["error"]["message"], expected_message);
        }
    }
}
