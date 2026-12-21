//! Typed context structs for each email template.
//!
//! Every field is documented with its source, optionality, and an
//! example value.  The service layer is responsible for populating
//! these structs from available data ([`UserRow`], [`AppConfig`],
//! generated codes) before passing them to the render functions in
//! [`super::templates`].
//!
//! [`UserRow`]: crate::modules::users::repository::UserRow
//! [`AppConfig`]: crate::config::AppConfig

use crate::config::AppConfig;

/// Context for the email-verification template.
///
/// Populated by the email-verification service layer before calling
/// [`render_verification_email`](super::templates::render_verification_email).
///
/// # Field reference
///
/// | Field | Type | Source | Optionality | Example |
/// |-------|------|--------|-------------|---------|
/// | `user_email` | `&str` | `UserRow.email` | Required | `"user@example.com"` |
/// | `user_name` | `Option<&str>` | Canonical display identity | Optional; falls back to `"there"` in greeting | `"Jane"` or `None` |
/// | `verification_code` | `&str` | Random 8-character lowercase hexadecimal code | Required | `"9b4e4bc2"` |
/// | `expires_in_minutes` | `i64` | **Hardcoded 15** — must stay in sync with the `email_verification_tokens` INSERT in `repository.rs` which uses `NOW() + INTERVAL '15 minutes'`. Changing one without the other will cause the email to display an incorrect expiry. | Required | `15` |
/// | `application_name` | `&str` | [`resolve_app_name`] | Required (with fallback chain) | `"Application"` |
#[derive(Debug, Clone)]
pub struct EmailVerificationContext<'a> {
    /// Recipient email address from `UserRow.email`.
    pub user_email: &'a str,
    /// Display name from `UserRow.name`. Falls back to `"there"` in
    /// the greeting when `None`.
    pub user_name: Option<&'a str>,
    /// 8-character lowercase hexadecimal verification code.
    pub verification_code: &'a str,
    /// Expiry in minutes — hardcoded 15, must stay in sync with the
    /// `email_verification_tokens` INSERT in `repository.rs` which
    /// uses `NOW() + INTERVAL '15 minutes'`.
    pub expires_in_minutes: i64,
    /// Human-readable application name (fallback chain via
    /// [`resolve_app_name`]).
    pub application_name: &'a str,
}

/// Context for the password-reset template.
///
/// Populated by the password-reset service layer before calling
/// [`render_password_reset_email`](super::templates::render_password_reset_email).
///
/// # Field reference
///
/// | Field | Type | Source | Optionality | Example |
/// |-------|------|--------|-------------|---------|
/// | `user_email` | `&str` | `UserRow.email` | Required | `"user@example.com"` |
/// | `user_name` | `Option<&str>` | Canonical display identity | Optional; falls back to `"there"` in greeting | `"Jane"` or `None` |
/// | `reset_code` | `&str` | Random 8-digit numerical code | Required | `"38472915"` |
/// | `expires_in_minutes` | `i64` | `AppConfig.password_reset_token_ttl_minutes` (default 15) | Required | `15` |
/// | `application_name` | `&str` | [`resolve_app_name`] | Required (with fallback chain) | `"Application"` |
#[derive(Debug, Clone)]
pub struct PasswordResetContext<'a> {
    /// Recipient email address from `UserRow.email`.
    pub user_email: &'a str,
    /// Display name from `UserRow.name`. Falls back to `"there"` in
    /// the greeting when `None`.
    pub user_name: Option<&'a str>,
    /// 8-digit numerical password-reset code.
    pub reset_code: &'a str,
    /// Expiry in minutes sourced from
    /// `AppConfig.password_reset_token_ttl_minutes` (default 15).
    pub expires_in_minutes: i64,
    /// Human-readable application name (fallback chain via
    /// [`resolve_app_name`]).
    pub application_name: &'a str,
}

/// Resolves a human-readable application name from configuration,
/// falling back through available fields.
///
/// # Fallback chain
///
/// 1. `AppConfig::email_from_name` (non-empty) — the `From` display name
///    serves double duty as the application name.
/// 2. `AppConfig::totp_issuer` — brand name shown in authenticator apps
///    (default: `"Application"`).
/// 3. Static `"Application"` — unreachable with current defaults
///    (`totp_issuer` is always populated), but safe if it becomes empty
///    in the future.
///
/// # Examples
///
/// ```ignore
/// let name = resolve_app_name(&config);
/// // With EMAIL_FROM_NAME="MyApp":  returns "MyApp"
/// // With EMAIL_FROM_NAME="" (or unset): returns config.totp_issuer (e.g. "Application")
/// // With both empty: returns "Application"
/// ```
pub fn resolve_app_name(config: &AppConfig) -> &str {
    config
        .email_from_name
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            if config.totp_issuer.is_empty() {
                "Application"
            } else {
                &config.totp_issuer
            }
        })
}

/// Replaces HTML-special characters with their entity equivalents.
///
/// Applied to **every** dynamic value before interpolation into the
/// HTML template bodies (user email, user name / fallback, code,
/// application name).  This prevents HTML injection through
/// user-controlled or configured values.
///
/// | Character | Replacement |
/// |-----------|-------------|
/// | `&`       | `&amp;`     |
/// | `<`       | `&lt;`      |
/// | `>`       | `&gt;`      |
/// | `"`       | `&quot;`    |
/// | `'`       | `&#x27;`    |
///
/// # Examples
///
/// ```ignore
/// assert_eq!(html_escape("<b>name</b>"), "&lt;b&gt;name&lt;/b&gt;");
/// assert_eq!(html_escape("a & b"), "a &amp; b");
/// ```
pub fn html_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}

#[cfg(test)]
mod tests {
    use super::resolve_app_name;
    use crate::config::AppConfig;

    #[test]
    fn email_from_name_is_the_first_application_name_source() {
        let config = AppConfig {
            email_from_name: Some("Mail Brand".to_string()),
            totp_issuer: "TOTP Brand".to_string(),
            ..AppConfig::default()
        };

        assert_eq!(resolve_app_name(&config), "Mail Brand");
    }

    #[test]
    fn totp_issuer_is_the_second_application_name_source() {
        let config = AppConfig {
            email_from_name: None,
            totp_issuer: "TOTP Brand".to_string(),
            ..AppConfig::default()
        };

        assert_eq!(resolve_app_name(&config), "TOTP Brand");
    }

    #[test]
    fn empty_identity_values_use_neutral_application_fallback() {
        let config = AppConfig {
            email_from_name: None,
            totp_issuer: String::new(),
            ..AppConfig::default()
        };

        assert_eq!(resolve_app_name(&config), "Application");
    }
}
