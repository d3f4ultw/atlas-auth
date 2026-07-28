//! Shared configuration types for the email subsystem.
//!
//! These types are consumed by [`crate::config::AppConfig`] (which owns
//! the raw environment parsing) and by the senders in
//! [`crate::common::email`]. Keeping them here lets the config loader
//! validate email settings without depending on the transport code.

use std::fmt;

use serde::Deserialize;

/// Maximum accepted length (in Unicode scalar values) for the optional
/// `EMAIL_FROM_NAME` display name. Longer values are rejected at load
/// time with a `ConfigError`.
pub const MAX_EMAIL_FROM_NAME_LEN: usize = 255;

/// Newtype wrapper that keeps a secret out of `Debug` output.
///
/// `AppConfig` derives `Debug`, so any field holding a credential
/// (e.g. the SMTP password) is stored as `Sensitive<String>`: the
/// derived `Debug` then prints `Sensitive(***)` instead of the value.
/// The inner value is only reachable through the explicit
/// [`Sensitive::expose`] accessor.
#[derive(Clone, Deserialize)]
#[serde(transparent)]
pub struct Sensitive<T>(T);

impl<T> Sensitive<T> {
    /// Wraps a value so it is hidden from `Debug` output.
    pub fn new(value: T) -> Self {
        Self(value)
    }

    /// Returns a reference to the wrapped secret. Call sites should
    /// keep the value out of logs and error messages.
    pub fn expose(&self) -> &T {
        &self.0
    }
}

impl<T> fmt::Debug for Sensitive<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Sensitive(***)")
    }
}

/// Email delivery provider selected by the `EMAIL_PROVIDER` variable.
///
/// The loader stores the provider as a normalized (trimmed, lowercase)
/// string on `AppConfig`; this enum is the parsed view used by
/// [`crate::common::email::DynEmailSender::from_config`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EmailProvider {
    /// No delivery. Verification endpoints return 503 `unavailable`.
    #[default]
    Disabled,
    /// Codes are written to the `email_verification` tracing target.
    /// Intended for development only.
    Log,
    /// Real delivery over SMTP via `lettre`.
    Smtp,
}

impl EmailProvider {
    /// Parses a raw `EMAIL_PROVIDER` value, tolerating surrounding
    /// whitespace and mixed case. Returns `None` for unknown values so
    /// the caller can surface a `ConfigError` at load time.
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_lowercase().as_str() {
            "disabled" => Some(Self::Disabled),
            "log" => Some(Self::Log),
            "smtp" => Some(Self::Smtp),
            _ => None,
        }
    }

    /// Canonical lowercase form stored back onto `AppConfig`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::Log => "log",
            Self::Smtp => "smtp",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sensitive_debug_never_leaks_inner_value() {
        let secret = Sensitive::new("s3cr3t-p@ssw0rd".to_string());
        let rendered = format!("{secret:?}");
        assert_eq!(rendered, "Sensitive(***)");
        assert!(
            !rendered.contains("s3cr3t-p@ssw0rd"),
            "Debug output leaked the wrapped secret: {rendered}"
        );
    }

    #[test]
    fn sensitive_expose_returns_inner_value() {
        let secret = Sensitive::new("token".to_string());
        assert_eq!(secret.expose(), "token");
        let cloned = secret.clone();
        assert_eq!(cloned.expose(), "token");
    }

    #[test]
    fn provider_parse_accepts_known_values() {
        assert_eq!(
            EmailProvider::parse("disabled"),
            Some(EmailProvider::Disabled)
        );
        assert_eq!(EmailProvider::parse("log"), Some(EmailProvider::Log));
        assert_eq!(EmailProvider::parse("smtp"), Some(EmailProvider::Smtp));
    }

    #[test]
    fn provider_parse_normalizes_case_and_whitespace() {
        assert_eq!(EmailProvider::parse("  SMTP "), Some(EmailProvider::Smtp));
        assert_eq!(EmailProvider::parse("Log"), Some(EmailProvider::Log));
        assert_eq!(
            EmailProvider::parse("DISABLED"),
            Some(EmailProvider::Disabled)
        );
    }

    #[test]
    fn provider_parse_rejects_unknown_values() {
        assert_eq!(EmailProvider::parse("sendgrid"), None);
        assert_eq!(EmailProvider::parse(""), None);
    }

    #[test]
    fn provider_as_str_roundtrips_through_parse() {
        for provider in [
            EmailProvider::Disabled,
            EmailProvider::Log,
            EmailProvider::Smtp,
        ] {
            assert_eq!(EmailProvider::parse(provider.as_str()), Some(provider));
        }
    }

    #[test]
    fn provider_default_is_disabled() {
        assert_eq!(EmailProvider::default(), EmailProvider::Disabled);
    }
}
