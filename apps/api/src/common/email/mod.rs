//! Email delivery abstraction.
//!
//! The service layer talks to [`DynEmailSender`], a `Clone`-able enum
//! that dispatches to one of three providers selected by
//! `EMAIL_PROVIDER`:
//!
//! | Provider   | Sender                    | Behavior on `send`               |
//! |------------|---------------------------|-----------------------------------|
//! | `disabled` | (none)                    | Returns [`EmailError::Unavailable`] |
//! | `log`      | [`LogSender`]             | Writes only the template kind and a hashed recipient identifier |
//! | `smtp`     | [`SmtpSender`]            | Delivers over SMTP via `lettre`, building multipart/alternative from provided bodies |
//!
//! Native `async fn` in traits is not dyn-compatible, so dynamic
//! dispatch goes through the enum's inherent async method instead of
//! `Box<dyn EmailSender>` — no `async_trait` dependency needed.
//!
//! # Architecture: provider-agnostic message boundary
//!
//! The [`template`] module and delivery providers are fully separated
//! by [`OutgoingEmail`].  The template module *what*, the service
//! layer decides *when*, and the sender transports *how* — it never
//! chooses or renders templates.

pub mod config;
pub mod log;
pub mod smtp;
pub mod template;

use std::future::Future;

use crate::common::errors::AppError;
use crate::config::AppConfig;

use self::config::EmailProvider;
pub use self::config::Sensitive;
use self::log::LogSender;
use self::smtp::SmtpSender;
pub use self::template::OutgoingEmail;

/// Evidence available after one administrative SMTP attempt
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdministrativeSubmission {
    Submitted,
    TransientNonacceptance,
    PermanentNonacceptance,
    Unknown,
}

/// Errors produced while delivering an email.
///
/// Messages are controlled and client-safe; they never contain
/// credentials (the SMTP password only enters lettre via
/// [`Sensitive::expose`] at construction time).
#[derive(Debug, thiserror::Error)]
pub enum EmailError {
    /// Delivery is not configured (provider `disabled`) or the active
    /// provider is misconfigured. Maps to HTTP 503.
    #[error("email delivery unavailable: {0}")]
    Unavailable(String),

    /// The provider accepted the request but delivery failed
    /// (network, TLS, SMTP response). Maps to HTTP 503.
    #[error("email delivery failed: {0}")]
    Delivery(String),

    /// An SMTP 5xx response or locally invalid message/recipient; retrying
    /// the same payload cannot make this delivery succeed.
    #[error("email delivery failed permanently")]
    PermanentDelivery,

    /// An SMTP 4xx response; the outbox should retry with backoff.
    #[error("email delivery temporarily unavailable")]
    TemporaryDelivery,

    /// Network or provider timeout; the outbox should retry with backoff.
    #[error("email delivery timed out")]
    Timeout,
}

impl From<EmailError> for AppError {
    fn from(err: EmailError) -> Self {
        AppError::Unavailable(err.to_string())
    }
}

/// Common interface implemented by every concrete sender.
///
/// Uses `impl Future` return (RPITIT) rather than `async fn` so the
/// `Send` bound is explicit and the trait stays usable on Rust 1.80
/// without extra lints.
pub trait EmailSender {
    /// Deliver a pre-rendered email. The sender MUST NOT inspect,
    /// modify, or interpret the bodies, subject, or template_kind.
    fn send<'a>(
        &'a self,
        email: OutgoingEmail,
    ) -> impl Future<Output = Result<(), EmailError>> + Send + 'a;
}

/// Provider-dispatched sender stored in `AppState`
///
/// `Clone` is required by Axum's `Router::with_state`; the SMTP variant
/// clones transport configuration while each send owns its connection
#[derive(Debug, Clone)]
pub enum DynEmailSender {
    /// No delivery configured — every send returns
    /// [`EmailError::Unavailable`] without side effects.
    Disabled,
    /// Development sender logging only non-secret delivery metadata.
    Log(LogSender),
    /// Production sender delivering over SMTP, boxed to keep the enum small
    /// The sender holds validated transport configuration and a parsed mailbox
    Smtp(Box<SmtpSender>),
}

impl DynEmailSender {
    pub fn administrative_delivery_available(&self) -> bool {
        matches!(self, Self::Smtp(_))
    }

    /// Separates definite SMTP rejection from an uncertain submission outcome
    pub async fn submit_administrative(
        &self,
        email: OutgoingEmail,
        message_id: &str,
    ) -> AdministrativeSubmission {
        match self {
            Self::Disabled | Self::Log(_) => AdministrativeSubmission::PermanentNonacceptance,
            Self::Smtp(sender) => sender.submit_administrative(email, message_id).await,
        }
    }

    /// Message returned when the provider is `disabled`.
    const DISABLED_MESSAGE: &'static str = "Email delivery is not configured.";

    /// Builds the sender for the provider named by
    /// `EMAIL_PROVIDER`. Unknown values fall back to [`Self::Disabled`]
    /// (the loader rejects them first, so this is only a defense in
    /// depth). Misconfigured `log`/`smtp` providers fail fast with
    /// [`EmailError::Unavailable`].
    pub fn from_config(config: &AppConfig) -> Result<Self, EmailError> {
        match EmailProvider::parse(&config.email_provider).unwrap_or_default() {
            EmailProvider::Disabled => Ok(Self::Disabled),
            EmailProvider::Log => {
                if config.email_from.trim().is_empty() {
                    return Err(EmailError::Unavailable(
                        "EMAIL_FROM must be set when EMAIL_PROVIDER=log".to_string(),
                    ));
                }
                Ok(Self::Log(LogSender::new(
                    config.email_from.trim().to_string(),
                )))
            }
            EmailProvider::Smtp => Ok(Self::Smtp(Box::new(SmtpSender::from_config(config)?))),
        }
    }

    /// Delivers a pre-rendered [`OutgoingEmail`] via the configured
    /// provider.
    ///
    /// The sender is never told what kind of email it is delivering;
    /// template choice and rendering are owned by the service layer.
    pub async fn send(&self, email: OutgoingEmail) -> Result<(), EmailError> {
        match self {
            Self::Disabled => Err(EmailError::Unavailable(Self::DISABLED_MESSAGE.to_string())),
            Self::Log(sender) => sender.send(email).await,
            Self::Smtp(sender) => sender.send(email).await,
        }
    }

    /// Delivers an outbox message with its persisted stable Message-ID.
    pub async fn send_with_message_id(
        &self,
        email: OutgoingEmail,
        message_id: &str,
    ) -> Result<(), EmailError> {
        match self {
            Self::Disabled => Err(EmailError::Unavailable(Self::DISABLED_MESSAGE.to_string())),
            Self::Log(sender) => sender.send(email).await,
            Self::Smtp(sender) => sender.send_with_message_id(email, message_id).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn disabled_sender_returns_unavailable_without_side_effects() {
        let sender = DynEmailSender::Disabled;
        let email = OutgoingEmail {
            to: "user@example.com".to_string(),
            subject: "Verify your email address".to_string(),
            plain_body: "plain".to_string(),
            html_body: "<p>html</p>".to_string(),
            template_kind: "email_verification".to_string(),
            sensitive_code: "9b4e4bc2".to_string(),
        };
        let result = sender.send(email).await;
        match result {
            Err(EmailError::Unavailable(message)) => {
                assert_eq!(message, DynEmailSender::DISABLED_MESSAGE);
            }
            other => panic!("expected EmailError::Unavailable, got {other:?}"),
        }
    }

    #[test]
    fn from_config_defaults_to_disabled() {
        let sender = DynEmailSender::from_config(&AppConfig::default());
        assert!(matches!(sender, Ok(DynEmailSender::Disabled)));
    }

    #[test]
    fn from_config_unknown_provider_falls_back_to_disabled() {
        let sender = DynEmailSender::from_config(&AppConfig {
            email_provider: "sendgrid".to_string(),
            ..AppConfig::default()
        });
        assert!(matches!(sender, Ok(DynEmailSender::Disabled)));
    }

    #[test]
    fn from_config_log_requires_email_from() {
        let result = DynEmailSender::from_config(&AppConfig {
            email_provider: "log".to_string(),
            ..AppConfig::default()
        });
        assert!(matches!(result, Err(EmailError::Unavailable(_))));
    }

    #[tokio::test]
    async fn from_config_log_sender_delivers_via_generic_send() {
        let sender = DynEmailSender::from_config(&AppConfig {
            email_provider: "log".to_string(),
            email_from: "no-reply@example.com".to_string(),
            ..AppConfig::default()
        })
        .unwrap();
        let email = OutgoingEmail {
            to: "user@example.com".to_string(),
            subject: "Verify your email address".to_string(),
            plain_body: "plain".to_string(),
            html_body: "<p>html</p>".to_string(),
            template_kind: "email_verification".to_string(),
            sensitive_code: "9b4e4bc2".to_string(),
        };
        let result = sender.send(email).await;
        assert!(result.is_ok());
    }

    #[test]
    fn email_error_converts_to_app_error_unavailable() {
        let err: AppError = EmailError::Delivery("boom".to_string()).into();
        assert!(matches!(err, AppError::Unavailable(_)));
        assert_eq!(err.code(), "unavailable");
    }
}
