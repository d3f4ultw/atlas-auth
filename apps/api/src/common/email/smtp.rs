//! SMTP sender backed by `lettre`'s async transport on the existing
//! Tokio runtime.
//!
//! Selected with `EMAIL_PROVIDER=smtp`. TLS mode follows `SMTP_SECURE`:
//!
//! | `SMTP_SECURE` | Constructor                              | Typical port |
//! |---------------|------------------------------------------|--------------|
//! | `true`        | [`AsyncSmtpTransport::relay`] (implicit TLS) | 465       |
//! | `false`       | [`AsyncSmtpTransport::starttls_relay`] (STARTTLS) | 587 |
//!
//! The SMTP password is only ever read through [`Sensitive::expose`]
//! when building lettre credentials; it is never logged or included in
//! error messages.
//!
//! This module has **zero template knowledge**.  It receives a
//! pre-rendered [`OutgoingEmail`](super::OutgoingEmail), builds a
//! multipart/alternative MIME message from the provided bodies, and
//! delivers it.

use lettre::{
    address::Address,
    message::{Mailbox, Message, MultiPart},
    transport::smtp::{authentication::Credentials, AsyncSmtpTransport},
    AsyncTransport, Tokio1Executor,
};
use std::time::Duration;

use crate::config::AppConfig;

use super::{EmailError, EmailSender, OutgoingEmail};

const SMTP_TIMEOUT: Duration = Duration::from_secs(30);

/// Sends pre-rendered emails over SMTP.
///
/// `Clone` is cheap (the transport holds an internal connection pool
/// behind an `Arc`), so `AppState` can share one sender across requests.
#[derive(Debug, Clone)]
pub struct SmtpSender {
    transport: AsyncSmtpTransport<Tokio1Executor>,
    from: Mailbox,
}

impl SmtpSender {
    /// Builds a sender from the validated application configuration.
    ///
    /// Validates that the mandatory fields are non-empty and that
    /// `email_from` parses as an address. The lettre builders validate
    /// the host for TLS purposes but do not open a connection, so this
    /// never performs network I/O.
    pub fn from_config(config: &AppConfig) -> Result<Self, EmailError> {
        if config.smtp_host.trim().is_empty() {
            return Err(EmailError::Unavailable(
                "SMTP_HOST must be set when EMAIL_PROVIDER=smtp".to_string(),
            ));
        }
        if config.email_from.trim().is_empty() {
            return Err(EmailError::Unavailable(
                "EMAIL_FROM must be set when EMAIL_PROVIDER=smtp".to_string(),
            ));
        }

        let address: Address = config.email_from.trim().parse().map_err(|err| {
            EmailError::Unavailable(format!("EMAIL_FROM is not a valid address: {err}"))
        })?;
        let from = Mailbox::new(config.email_from_name.clone(), address);

        let builder = if config.smtp_secure {
            AsyncSmtpTransport::<Tokio1Executor>::relay(&config.smtp_host)
        } else {
            AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&config.smtp_host)
        }
        .map_err(|err| EmailError::Unavailable(format!("invalid SMTP configuration: {err}")))?
        .port(config.smtp_port)
        .timeout(Some(SMTP_TIMEOUT));

        let builder = if config.smtp_user.is_empty() {
            builder
        } else {
            builder.credentials(Credentials::new(
                config.smtp_user.clone(),
                config.smtp_pass.expose().clone(),
            ))
        };

        Ok(Self {
            transport: builder.build::<Tokio1Executor>(),
            from,
        })
    }

    pub async fn send_with_message_id(
        &self,
        email: OutgoingEmail,
        message_id: &str,
    ) -> Result<(), EmailError> {
        self.send_inner(email, Some(message_id)).await
    }

    async fn send_inner(
        &self,
        email: OutgoingEmail,
        message_id: Option<&str>,
    ) -> Result<(), EmailError> {
        let to: Mailbox = email
            .to
            .parse()
            .map_err(|_| EmailError::PermanentDelivery)?;

        let mut builder = Message::builder()
            .from(self.from.clone())
            .to(to)
            .subject(&email.subject);
        if let Some(message_id) = message_id {
            builder = builder.message_id(Some(message_id.to_string()));
        }
        let message = builder
            .multipart(MultiPart::alternative_plain_html(
                email.plain_body,
                email.html_body,
            ))
            .map_err(|_| EmailError::PermanentDelivery)?;

        self.transport
            .send(message)
            .await
            .map_err(classify_smtp_error)?;
        Ok(())
    }
}

fn classify_smtp_error(error: lettre::transport::smtp::Error) -> EmailError {
    if error.is_permanent() {
        EmailError::PermanentDelivery
    } else if error.is_timeout() {
        EmailError::Timeout
    } else if error.is_transient() {
        EmailError::TemporaryDelivery
    } else {
        // Connection, TLS, protocol, and transport errors are retryable.
        EmailError::Delivery("SMTP transport failure".to_string())
    }
}

impl EmailSender for SmtpSender {
    /// Builds a multipart/alternative MIME message from the provided
    /// [`OutgoingEmail`] bodies and delivers it over SMTP.
    ///
    /// The sender has zero template knowledge; it trusts the caller
    /// to have already rendered the subject, plain body, and HTML body.
    async fn send(&self, email: OutgoingEmail) -> Result<(), EmailError> {
        self.send_inner(email, None).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn smtp_config() -> AppConfig {
        AppConfig {
            email_provider: "smtp".to_string(),
            email_from: "no-reply@example.com".to_string(),
            email_from_name: Some("Example App".to_string()),
            smtp_host: "smtp.example.com".to_string(),
            smtp_port: 465,
            smtp_user: "mailer".to_string(),
            smtp_pass: crate::common::email::config::Sensitive::new("secret".to_string()),
            smtp_secure: true,
            ..AppConfig::default()
        }
    }

    fn outgoing_email(to: &str) -> OutgoingEmail {
        OutgoingEmail {
            to: to.to_string(),
            subject: "Verify your email address".to_string(),
            plain_body: "Hello!".to_string(),
            html_body: "<p>Hello!</p>".to_string(),
            template_kind: "email_verification".to_string(),
            sensitive_code: "9b4e4bc2".to_string(),
        }
    }

    #[test]
    fn builds_transport_for_secure_and_starttls_modes() {
        let secure = SmtpSender::from_config(&smtp_config());
        assert!(secure.is_ok());

        let starttls = SmtpSender::from_config(&AppConfig {
            smtp_secure: false,
            smtp_port: 587,
            ..smtp_config()
        });
        assert!(starttls.is_ok());
    }

    #[test]
    fn rejects_empty_host_and_from() {
        let missing_host = SmtpSender::from_config(&AppConfig {
            smtp_host: String::new(),
            ..smtp_config()
        });
        assert!(matches!(missing_host, Err(EmailError::Unavailable(_))));

        let missing_from = SmtpSender::from_config(&AppConfig {
            email_from: String::new(),
            ..smtp_config()
        });
        assert!(matches!(missing_from, Err(EmailError::Unavailable(_))));
    }

    #[test]
    fn rejects_invalid_from_address() {
        let result = SmtpSender::from_config(&AppConfig {
            email_from: "not-an-address".to_string(),
            ..smtp_config()
        });
        assert!(matches!(result, Err(EmailError::Unavailable(_))));
    }

    #[tokio::test]
    async fn rejects_invalid_recipient_before_network_io() {
        let sender = SmtpSender::from_config(&smtp_config()).unwrap();
        let email = outgoing_email("not-an-address");
        let result = sender.send(email).await;
        assert!(matches!(result, Err(EmailError::PermanentDelivery)));
    }
}
