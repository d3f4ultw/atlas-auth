//! Email template layer — typed contexts, rendering, and the
//! provider-agnostic [`OutgoingEmail`] message type.
//!
//! # Architecture
//!
//! This module is a self-contained template engine with zero knowledge
//! of how emails are transported.  The delivery providers
//! ([`LogSender`](super::log::LogSender), [`SmtpSender`](super::smtp::SmtpSender))
//! receive a pre-rendered [`OutgoingEmail`] and transport it — they
//! never choose, render, or inspect templates.
//!
//! The service layer (email-verification, password-reset) owns the
//! decision of *which* template to render: it builds a typed context,
//! calls the public render function, constructs an [`OutgoingEmail`],
//! and passes it to
//! [`DynEmailSender::send`](super::DynEmailSender::send).
//!
//! # Supported templates
//!
//! | Template kind                | Render function                         | Subject                     |
//! |------------------------------|-----------------------------------------|-----------------------------|
//! | Email verification           | [`render_verification_email`]           | `Verify your email address` |
//! | Password reset               | [`render_password_reset_email`]         | `Reset your password`       |
//!
//! # HTML escaping
//!
//! Every dynamic value interpolated into the HTML bodies goes through
//! [`html_escape`] first (user email, user name / fallback, code,
//! application name).  Plain-text bodies are **not** escaped — they
//! cannot execute code in a mail client.
//!
//! # Application-name fallback chain
//!
//! [`resolve_app_name`] implements the following fallback chain:
//!
//! 1. `AppConfig::email_from_name` (non-empty) — display name configured
//!    for the `From` header, serving double duty as the application name.
//! 2. `AppConfig::totp_issuer` — brand name shown in authenticator apps
//!    (default: `"Application"`).
//! 3. Static fallback `"Application"` — never reached with current
//!    defaults (totp_issuer is always populated), but guards against a
//!    future where the default becomes empty.
//!
//! ---
//!
//! ## Complete Variable Reference — Email Verification
//!
//! | Variable | Type | Source | Optional | Example |
//! |----------|------|--------|----------|---------|
//! | `{user_email}` | `&str` | `UserRow.email` | No | `"user@example.com"` |
//! | `{user_name_or_fallback}` | `&str` | Canonical display identity or `"there"` | Yes (falls back) | `"Jane"` or `"there"` |
//! | `{verification_code}` | `&str` | 8-char lowercase hexadecimal from `generate_verification_code()` | No | `"9b4e4bc2"` |
//! | `{expires_in_minutes}` | `i64` | Hardcoded 15 (from `repository.rs` — the token INSERT uses `NOW() + INTERVAL '15 minutes'`) | No | `15` |
//! | `{application_name}` | `&str` | `AppConfig.email_from_name` → `AppConfig.totp_issuer` → `"Application"` | No (fallback chain) | `"Application"` |
//!
//! ## Complete Variable Reference — Password Reset
//!
//! | Variable | Type | Source | Optional | Example |
//! |----------|------|--------|----------|---------|
//! | `{user_email}` | `&str` | `UserRow.email` | No | `"user@example.com"` |
//! | `{user_name_or_fallback}` | `&str` | Canonical display identity or `"there"` | Yes (falls back) | `"Jane"` or `"there"` |
//! | `{reset_code}` | `&str` | 8-digit numeric from `generate_reset_code()` | No | `"38472915"` |
//! | `{expires_in_minutes}` | `i64` | `AppConfig.password_reset_token_ttl_minutes` (default 15) | No | `15` |
//! | `{application_name}` | `&str` | `AppConfig.email_from_name` → `AppConfig.totp_issuer` → `"Application"` | No (fallback chain) | `"Application"` |

pub mod context;
pub mod templates;

// Re-export everything callers need.
pub use context::{resolve_app_name, EmailVerificationContext, PasswordResetContext};
pub use templates::{render_password_reset_email, render_verification_email};

/// A pre-rendered email ready for delivery.
///
/// The sender never inspects or modifies the bodies — it only
/// transports them.  The template-choice and rendering are owned by
/// the service layer.
///
/// # Fields
///
/// | Field | Purpose |
/// |-------|---------|
/// | `to` | Recipient address (already validated by the caller) |
/// | `subject` | Subject line (rendered by the template, not by the sender) |
/// | `plain_body` | UTF-8 plain-text body (rendered by the template) |
/// | `html_body` | UTF-8 HTML body (rendered by the template, all dynamic values HTML-escaped) |
/// | `template_kind` | Logical template name for observability (e.g. `"email_verification"`, `"password_reset"`) |
/// | `sensitive_code` | The sensitive code sent to the user. Log senders may emit this; transport senders must not. Empty when the code is already embedded in the bodies. |
#[derive(Debug, Clone)]
pub struct OutgoingEmail {
    /// Recipient address (already validated by the caller).
    pub to: String,
    /// Subject line (rendered by the template, not by the sender).
    pub subject: String,
    /// UTF-8 plain-text body (rendered by the template, HTML-escaped where needed).
    pub plain_body: String,
    /// UTF-8 HTML body (rendered by the template, HTML-escaped where needed).
    pub html_body: String,
    /// Logical template name for observability (e.g. `"email_verification"`, `"password_reset"`).
    pub template_kind: String,
    /// The sensitive code sent to the user. Log senders may emit this;
    /// transport senders should not.  Empty string when the code is
    /// not available at the send site or is embedded in the bodies.
    pub sensitive_code: String,
}
