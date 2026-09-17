//! Development-only sender that "delivers" emails to the tracing log
//! instead of a real mailbox.
//!
//! Selected with `EMAIL_PROVIDER=log`. The boot sequence rejects this
//! provider when `APP_ENV=production` so codes can never leak into
//! production logs by misconfiguration.
//!
//! # What is logged
//!
//! Only `template_kind`, `sensitive_code`, and a hashed recipient
//! identifier (`sha256_first_8`) are logged — never the full
//! recipient address, subject, user name, plain body, or HTML body.

use sha2::{Digest, Sha256};

use super::{EmailError, EmailSender, OutgoingEmail};

/// Tracing target for logged email deliveries.  Filter with
/// `RUST_LOG=email_sensitive=info` to watch deliveries.
pub const LOG_TARGET: &str = "email_sensitive";

/// Writes minimal structured email delivery information to the
/// [`LOG_TARGET`] tracing target.
///
/// The write is infallible in practice, but the `Result` API is kept
/// so the service layer can treat every provider uniformly.
#[derive(Debug, Clone)]
pub struct LogSender {
    /// Sender address — retained for structural parity with
    /// `SmtpSender` (required by `DynEmailSender::from_config`), but
    /// **never logged**.
    #[allow(dead_code)]
    from_email: String,
}

impl LogSender {
    /// Creates a sender that attributes logged deliveries to `from_email`.
    pub fn new(from_email: String) -> Self {
        Self { from_email }
    }
}

impl EmailSender for LogSender {
    async fn send(&self, email: OutgoingEmail) -> Result<(), EmailError> {
        // Emit only minimal structured fields through the dedicated
        // sensitive target.  The full recipient, user name, plain
        // body, and HTML body are NEVER logged.
        tracing::info!(
            target: LOG_TARGET,
            template_kind = %email.template_kind,
            sensitive_code = %email.sensitive_code,
            recipient_hash = %sha256_first_8(&email.to),
            "email log delivery",
        );
        Ok(())
    }
}

/// Returns the first 8 hex characters of the SHA-256 digest of
/// `input`.  Provides a stable, non-reversible recipient identifier
/// for audit correlation without exposing the full address.
fn sha256_first_8(input: &str) -> String {
    hex::encode(Sha256::digest(input.as_bytes()))[..8].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn log_sender_delivers_successfully_via_generic_send() {
        let sender = LogSender::new("no-reply@example.com".to_string());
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
}
