//! SMTP sender backed by `lettre`'s async transport on the existing
//! Tokio runtime.
//!
//! Selected with `EMAIL_PROVIDER=smtp`. Transport mode follows `SMTP_TLS_MODE`:
//!
//! | `SMTP_TLS_MODE` | Constructor                                  | Typical port |
//! |-----------------|----------------------------------------------|--------------|
//! | `implicit`      | [`AsyncSmtpTransport::relay`]                | 465          |
//! | `starttls`      | [`AsyncSmtpTransport::starttls_relay`]       | 587          |
//! | `none`          | local loopback plaintext without auth       | 1025         |
//!
//! `none` is restricted to development with a literal loopback IP and empty
//! SMTP credentials. The other modes require their selected TLS behavior and
//! never fall back to plaintext. The SMTP password is only read through
//! [`Sensitive::expose`] when building credentials; it is never logged.
//!
//! This module has **zero template knowledge**.  It receives a
//! pre-rendered [`OutgoingEmail`](super::OutgoingEmail), builds a
//! multipart/alternative MIME message from the provided bodies, and
//! delivers it.

use lettre::{
    address::Address,
    message::{Mailbox, Message, MultiPart},
    transport::smtp::{
        authentication::{Credentials, DEFAULT_MECHANISMS},
        client::{AsyncSmtpConnection, Tls, TlsParameters},
        commands::{Auth, Data, Mail, Quit, Rcpt},
        extension::{ClientId, Extension, MailBodyParameter, MailParameter},
        response::Severity,
        AsyncSmtpTransport,
    },
    AsyncTransport, Tokio1Executor,
};
use std::time::Duration;
use tokio::time::{timeout_at, Instant};

use crate::config::{AppConfig, SmtpTlsMode};

use super::{AdministrativeSubmission, EmailError, EmailSender, OutgoingEmail};

const SMTP_TIMEOUT: Duration = Duration::from_secs(30);
const SMTP_PROTOCOL_BUDGET: Duration = Duration::from_secs(28);
const SMTP_CLEANUP_BUDGET: Duration = Duration::from_secs(1);

/// Sends pre-rendered emails over SMTP
///
/// The locked Cargo features disable lettre's pool, so every send owns a
/// fresh connection and cancellation drops that connection without reuse
/// Clones retain the validated transport configuration for application state
#[derive(Debug, Clone)]
pub struct SmtpSender {
    transport: AsyncSmtpTransport<Tokio1Executor>,
    from: Mailbox,
    host: String,
    port: u16,
    tls_mode: SmtpTlsMode,
    credentials: Option<Credentials>,
}

impl SmtpSender {
    /// Only SMTP negative completion replies demonstrate remote nonacceptance
    pub async fn submit_administrative(
        &self,
        email: OutgoingEmail,
        message_id: &str,
    ) -> AdministrativeSubmission {
        let to: Mailbox = match email.to.parse() {
            Ok(to) => to,
            Err(_) => return AdministrativeSubmission::PermanentNonacceptance,
        };
        let message = match Message::builder()
            .from(self.from.clone())
            .to(to)
            .subject(&email.subject)
            .message_id(Some(message_id.to_string()))
            .multipart(MultiPart::alternative_plain_html(
                email.plain_body,
                email.html_body,
            )) {
            Ok(message) => message,
            Err(_) => return AdministrativeSubmission::PermanentNonacceptance,
        };
        self.submit_with_data_acknowledgement(message).await
    }

    async fn submit_with_data_acknowledgement(&self, message: Message) -> AdministrativeSubmission {
        let started_at = Instant::now();
        let protocol_deadline = started_at + SMTP_PROTOCOL_BUDGET;
        let protocol = timeout_at(protocol_deadline, self.open_and_submit(&message)).await;
        let (mut connection, outcome) = match protocol {
            Ok(Ok(result)) => result,
            Ok(Err(outcome)) => return outcome,
            // If DATA may have been written, a deadline cannot prove nonacceptance
            Err(_) => return AdministrativeSubmission::Unknown,
        };

        // A QUIT failure or timeout cannot replace the authoritative DATA result
        let cleanup_deadline =
            (Instant::now() + SMTP_CLEANUP_BUDGET).min(protocol_deadline + SMTP_CLEANUP_BUDGET);
        let _ = timeout_at(cleanup_deadline, connection.command(Quit)).await;
        outcome
    }

    async fn open_and_submit(
        &self,
        message: &Message,
    ) -> Result<(AsyncSmtpConnection, AdministrativeSubmission), AdministrativeSubmission> {
        let hello_name = ClientId::default();
        let tls_parameters = match self.tls_mode {
            SmtpTlsMode::Implicit => {
                Some(TlsParameters::new(self.host.clone()).map_err(classify_pre_data_error)?)
            }
            SmtpTlsMode::Starttls | SmtpTlsMode::None => None,
        };
        let mut connection = AsyncSmtpConnection::connect_tokio1(
            (self.host.as_str(), self.port),
            Some(SMTP_PROTOCOL_BUDGET),
            &hello_name,
            tls_parameters,
            None,
        )
        .await
        .map_err(classify_pre_data_error)?;

        if self.tls_mode == SmtpTlsMode::Starttls {
            let tls_parameters =
                TlsParameters::new(self.host.clone()).map_err(classify_pre_data_error)?;
            if let Err(error) = connection.starttls(tls_parameters, &hello_name).await {
                return Ok((connection, classify_pre_data_error(error)));
            }
        }

        if let Some(credentials) = &self.credentials {
            match authenticate(&mut connection, credentials).await {
                Ok(()) => {}
                Err(outcome) => return Ok((connection, outcome)),
            }
        }

        let envelope = message.envelope();
        let formatted = message.formatted();
        let mut mail_options = Vec::new();
        let has_non_ascii_addresses = envelope.from().is_some_and(|address| {
            let address: &str = address.as_ref();
            !address.is_ascii()
        }) || envelope.to().iter().any(|address| {
            let address: &str = address.as_ref();
            !address.is_ascii()
        });
        if has_non_ascii_addresses {
            if !connection
                .server_info()
                .supports_feature(Extension::SmtpUtfEight)
            {
                return Ok((connection, AdministrativeSubmission::PermanentNonacceptance));
            }
            mail_options.push(MailParameter::SmtpUtfEight);
        }
        if !formatted.is_ascii() {
            if !connection
                .server_info()
                .supports_feature(Extension::EightBitMime)
            {
                return Ok((connection, AdministrativeSubmission::PermanentNonacceptance));
            }
            mail_options.push(MailParameter::Body(MailBodyParameter::EightBitMime));
        }

        match connection
            .command(Mail::new(envelope.from().cloned(), mail_options))
            .await
        {
            Ok(response) if response.has_code(250) => {}
            Ok(response) => return Ok((connection, classify_pre_data_response(response))),
            Err(error) => return Ok((connection, classify_pre_data_error(error))),
        }

        for recipient in envelope.to() {
            match connection
                .command(Rcpt::new(recipient.clone(), vec![]))
                .await
            {
                Ok(response)
                    if response.has_code(250)
                        || response.has_code(251)
                        || response.has_code(252) => {}
                Ok(response) => {
                    return Ok((connection, classify_pre_data_response(response)));
                }
                Err(error) => return Ok((connection, classify_pre_data_error(error))),
            }
        }

        match connection.command(Data).await {
            Ok(response) if response.has_code(354) => {}
            Ok(response) => return Ok((connection, classify_pre_data_response(response))),
            Err(error) => return Ok((connection, classify_pre_data_error(error))),
        }

        let outcome = match connection.message(&formatted).await {
            Ok(response) if response.has_code(250) => AdministrativeSubmission::Submitted,
            Ok(_) => AdministrativeSubmission::Unknown,
            Err(error) => classify_data_error(error),
        };
        Ok((connection, outcome))
    }

    /// Builds a sender from the validated application configuration.
    ///
    /// Validates that the mandatory fields are non-empty and that
    /// `email_from` parses as an address. The lettre builders validate
    /// the host for TLS purposes but do not open a connection, so this
    /// never performs network I/O.
    pub fn from_config(config: &AppConfig) -> Result<Self, EmailError> {
        config.validate_smtp_transport().map_err(|_| {
            EmailError::Unavailable("invalid SMTP transport configuration".to_string())
        })?;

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

        let builder = match config.smtp_tls_mode {
            SmtpTlsMode::Implicit => AsyncSmtpTransport::<Tokio1Executor>::relay(&config.smtp_host),
            SmtpTlsMode::Starttls => {
                AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&config.smtp_host)
            }
            SmtpTlsMode::None => Ok(AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(
                &config.smtp_host,
            )
            .tls(Tls::None)),
        }
        .map_err(|err| EmailError::Unavailable(format!("invalid SMTP configuration: {err}")))?
        .port(config.smtp_port)
        .timeout(Some(SMTP_TIMEOUT));

        let credentials =
            if config.smtp_tls_mode == SmtpTlsMode::None || config.smtp_user.is_empty() {
                None
            } else {
                Some(Credentials::new(
                    config.smtp_user.clone(),
                    config.smtp_pass.expose().clone(),
                ))
            };
        let builder = match &credentials {
            Some(credentials) => builder.credentials(credentials.clone()),
            None => builder,
        };

        Ok(Self {
            transport: builder.build::<Tokio1Executor>(),
            from,
            host: config.smtp_host.clone(),
            port: config.smtp_port,
            tls_mode: config.smtp_tls_mode,
            credentials,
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

async fn authenticate(
    connection: &mut AsyncSmtpConnection,
    credentials: &Credentials,
) -> Result<(), AdministrativeSubmission> {
    let mechanism = connection
        .server_info()
        .get_auth_mechanism(DEFAULT_MECHANISMS)
        .ok_or(AdministrativeSubmission::PermanentNonacceptance)?;
    let mut response = connection
        .command(Auth::new(mechanism, credentials.clone(), None).map_err(classify_pre_data_error)?)
        .await
        .map_err(classify_pre_data_error)?;
    let mut challenges = 10;
    while response.has_code(334) && challenges > 0 {
        challenges -= 1;
        let command = Auth::new_from_response(mechanism, credentials.clone(), &response)
            .map_err(classify_pre_data_error)?;
        response = connection
            .command(command)
            .await
            .map_err(classify_pre_data_error)?;
    }
    if response.has_code(235) {
        Ok(())
    } else {
        Err(classify_pre_data_response(response))
    }
}

fn classify_pre_data_response(
    response: lettre::transport::smtp::response::Response,
) -> AdministrativeSubmission {
    match response.code().severity {
        Severity::TransientNegativeCompletion => AdministrativeSubmission::TransientNonacceptance,
        Severity::PermanentNegativeCompletion => AdministrativeSubmission::PermanentNonacceptance,
        Severity::PositiveCompletion | Severity::PositiveIntermediate => {
            AdministrativeSubmission::TransientNonacceptance
        }
    }
}

fn classify_pre_data_error(error: lettre::transport::smtp::Error) -> AdministrativeSubmission {
    match error.status().map(|code| code.severity) {
        Some(Severity::TransientNegativeCompletion) => {
            AdministrativeSubmission::TransientNonacceptance
        }
        Some(Severity::PermanentNegativeCompletion) => {
            AdministrativeSubmission::PermanentNonacceptance
        }
        _ => {
            // No message content was submitted, so transport failures are safe to retry
            AdministrativeSubmission::TransientNonacceptance
        }
    }
}

fn classify_data_error(error: lettre::transport::smtp::Error) -> AdministrativeSubmission {
    match error.status().map(|code| code.severity) {
        Some(Severity::TransientNegativeCompletion) => {
            AdministrativeSubmission::TransientNonacceptance
        }
        Some(Severity::PermanentNegativeCompletion) => {
            AdministrativeSubmission::PermanentNonacceptance
        }
        _ => {
            // Loss of the DATA acknowledgement can follow remote acceptance
            AdministrativeSubmission::Unknown
        }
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
            smtp_tls_mode: SmtpTlsMode::Implicit,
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
    fn s04_pre_data_response_severity_classifies_auth_and_command_rejections() {
        for (raw_response, expected) in [
            (
                "451 temporary rejection\r\n",
                AdministrativeSubmission::TransientNonacceptance,
            ),
            (
                "535 authentication rejected\r\n",
                AdministrativeSubmission::PermanentNonacceptance,
            ),
            (
                "550 command rejected\r\n",
                AdministrativeSubmission::PermanentNonacceptance,
            ),
            (
                "250 unexpected positive response\r\n",
                AdministrativeSubmission::TransientNonacceptance,
            ),
            (
                "354 unexpected intermediate response\r\n",
                AdministrativeSubmission::TransientNonacceptance,
            ),
        ] {
            let response: lettre::transport::smtp::response::Response =
                raw_response.parse().unwrap();
            assert_eq!(classify_pre_data_response(response), expected);
        }
    }

    #[test]
    fn builds_transport_for_secure_and_starttls_modes() {
        let secure = SmtpSender::from_config(&smtp_config());
        assert!(secure.is_ok());

        let starttls = SmtpSender::from_config(&AppConfig {
            smtp_tls_mode: SmtpTlsMode::Starttls,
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

    #[tokio::test]
    async fn s04_administrative_submission_distinguishes_rejection_and_lost_acknowledgement() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;

        for (reply, expected) in [
            (
                Some("250 accepted\r\n"),
                AdministrativeSubmission::Submitted,
            ),
            (
                Some("451 unavailable\r\n"),
                AdministrativeSubmission::TransientNonacceptance,
            ),
            (
                Some("550 rejected\r\n"),
                AdministrativeSubmission::PermanentNonacceptance,
            ),
            (
                Some("354 unexpected intermediate\r\n"),
                AdministrativeSubmission::Unknown,
            ),
            (None, AdministrativeSubmission::Unknown),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let receiver = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let mut reader = BufReader::new(stream);
                reader
                    .get_mut()
                    .write_all(b"220 private SMTP\r\n")
                    .await
                    .unwrap();
                loop {
                    let mut line = String::new();
                    assert_ne!(reader.read_line(&mut line).await.unwrap(), 0);
                    let command = line.to_ascii_uppercase();
                    if command.starts_with("EHLO ") {
                        reader
                            .get_mut()
                            .write_all(b"250 private SMTP\r\n")
                            .await
                            .unwrap();
                    } else if command.starts_with("MAIL FROM:") || command.starts_with("RCPT TO:") {
                        reader
                            .get_mut()
                            .write_all(b"250 accepted\r\n")
                            .await
                            .unwrap();
                    } else if command == "DATA\r\n" {
                        reader
                            .get_mut()
                            .write_all(b"354 continue\r\n")
                            .await
                            .unwrap();
                        let mut has_message_id = false;
                        loop {
                            let mut line = String::new();
                            assert_ne!(reader.read_line(&mut line).await.unwrap(), 0);
                            has_message_id |= line == "Message-ID: <s04-probe@atlas.test>\r\n";
                            if line == ".\r\n" {
                                break;
                            }
                        }
                        if let Some(reply) = reply {
                            reader.get_mut().write_all(reply.as_bytes()).await.unwrap();
                        }
                        return has_message_id;
                    } else {
                        panic!("unexpected SMTP command");
                    }
                }
            });
            let sender = SmtpSender::from_config(&AppConfig {
                app_env: "development".into(),
                email_provider: "smtp".into(),
                email_from: "sender@atlas.test".into(),
                smtp_host: "127.0.0.1".into(),
                smtp_port: port,
                smtp_user: String::new(),
                smtp_pass: crate::common::email::config::Sensitive::new(String::new()),
                smtp_tls_mode: SmtpTlsMode::None,
                ..AppConfig::default()
            })
            .unwrap();
            let observed = tokio::time::timeout(
                Duration::from_secs(5),
                sender.submit_administrative(
                    outgoing_email("s04@atlas.test"),
                    "<s04-probe@atlas.test>",
                ),
            )
            .await
            .unwrap();
            assert_eq!(observed, expected);
            assert!(
                receiver.await.unwrap(),
                "receiver must observe the stable message identity"
            );
        }
    }

    #[tokio::test]
    async fn s04_permanent_recipient_rejection_never_submits_data() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let receiver = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            reader
                .get_mut()
                .write_all(b"220 private SMTP\r\n")
                .await
                .unwrap();
            let mut saw_data = false;
            loop {
                let mut line = String::new();
                assert_ne!(reader.read_line(&mut line).await.unwrap(), 0);
                let command = line.to_ascii_uppercase();
                if command.starts_with("EHLO ") || command.starts_with("MAIL FROM:") {
                    reader
                        .get_mut()
                        .write_all(b"250 accepted\r\n")
                        .await
                        .unwrap();
                } else if command.starts_with("RCPT TO:") {
                    reader
                        .get_mut()
                        .write_all(b"550 recipient rejected\r\n")
                        .await
                        .unwrap();
                } else if command == "DATA\r\n" {
                    saw_data = true;
                    reader
                        .get_mut()
                        .write_all(b"354 continue\r\n")
                        .await
                        .unwrap();
                } else if command == "QUIT\r\n" {
                    return saw_data;
                } else {
                    panic!("unexpected SMTP command");
                }
            }
        });
        let sender = SmtpSender::from_config(&AppConfig {
            app_env: "development".into(),
            email_provider: "smtp".into(),
            email_from: "sender@atlas.test".into(),
            smtp_host: "127.0.0.1".into(),
            smtp_port: port,
            smtp_user: String::new(),
            smtp_pass: crate::common::email::config::Sensitive::new(String::new()),
            smtp_tls_mode: SmtpTlsMode::None,
            ..AppConfig::default()
        })
        .unwrap();

        assert_eq!(
            sender
                .submit_administrative(outgoing_email("s04@atlas.test"), "<s04-reject@atlas.test>",)
                .await,
            AdministrativeSubmission::PermanentNonacceptance
        );
        assert!(!receiver.await.unwrap());
    }

    #[tokio::test]
    async fn s04_data_acknowledgement_survives_quit_rejection_interruption_and_timeout() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;

        #[derive(Clone, Copy)]
        enum QuitBehavior {
            Reject,
            Close,
            Stall,
        }

        for (data_reply, quit_behavior, expected) in [
            (
                "250 accepted\r\n",
                QuitBehavior::Reject,
                AdministrativeSubmission::Submitted,
            ),
            (
                "250 accepted\r\n",
                QuitBehavior::Close,
                AdministrativeSubmission::Submitted,
            ),
            (
                "250 accepted\r\n",
                QuitBehavior::Stall,
                AdministrativeSubmission::Submitted,
            ),
            (
                "451 unavailable\r\n",
                QuitBehavior::Stall,
                AdministrativeSubmission::TransientNonacceptance,
            ),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let receiver = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let mut reader = BufReader::new(stream);
                reader
                    .get_mut()
                    .write_all(b"220 private SMTP\r\n")
                    .await
                    .unwrap();
                let mut has_message_id = false;
                loop {
                    let mut line = String::new();
                    assert_ne!(reader.read_line(&mut line).await.unwrap(), 0);
                    let command = line.to_ascii_uppercase();
                    if command.starts_with("EHLO ") {
                        reader
                            .get_mut()
                            .write_all(b"250 private SMTP\r\n")
                            .await
                            .unwrap();
                    } else if command.starts_with("MAIL FROM:") || command.starts_with("RCPT TO:") {
                        reader
                            .get_mut()
                            .write_all(b"250 accepted\r\n")
                            .await
                            .unwrap();
                    } else if command == "DATA\r\n" {
                        reader
                            .get_mut()
                            .write_all(b"354 continue\r\n")
                            .await
                            .unwrap();
                        loop {
                            let mut line = String::new();
                            assert_ne!(reader.read_line(&mut line).await.unwrap(), 0);
                            has_message_id |= line == "Message-ID: <s04-probe@atlas.test>\r\n";
                            if line == ".\r\n" {
                                break;
                            }
                        }
                        reader
                            .get_mut()
                            .write_all(data_reply.as_bytes())
                            .await
                            .unwrap();
                        let mut quit = String::new();
                        assert_ne!(reader.read_line(&mut quit).await.unwrap(), 0);
                        assert_eq!(quit, "QUIT\r\n");
                        match quit_behavior {
                            QuitBehavior::Reject => {
                                reader
                                    .get_mut()
                                    .write_all(b"500 QUIT rejected\r\n")
                                    .await
                                    .unwrap();
                            }
                            QuitBehavior::Close => {}
                            QuitBehavior::Stall => tokio::time::sleep(Duration::from_secs(2)).await,
                        }
                        return has_message_id;
                    } else {
                        panic!("unexpected SMTP command");
                    }
                }
            });
            let sender = SmtpSender::from_config(&AppConfig {
                app_env: "development".into(),
                email_provider: "smtp".into(),
                email_from: "sender@atlas.test".into(),
                smtp_host: "127.0.0.1".into(),
                smtp_port: port,
                smtp_user: String::new(),
                smtp_pass: crate::common::email::config::Sensitive::new(String::new()),
                smtp_tls_mode: SmtpTlsMode::None,
                ..AppConfig::default()
            })
            .unwrap();
            let started_at = tokio::time::Instant::now();
            let observed = tokio::time::timeout(
                Duration::from_secs(4),
                sender.submit_administrative(
                    outgoing_email("s04@atlas.test"),
                    "<s04-probe@atlas.test>",
                ),
            )
            .await
            .unwrap();
            assert_eq!(observed, expected);
            if matches!(quit_behavior, QuitBehavior::Stall) {
                assert!(started_at.elapsed() < Duration::from_millis(1800));
            }
            assert!(
                receiver.await.unwrap(),
                "receiver must observe the stable message identity"
            );
        }
    }

    #[tokio::test]
    async fn plaintext_loopback_transport_sends_without_auth_or_starttls() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            reader
                .get_mut()
                .write_all(b"220 local test SMTP\r\n")
                .await
                .unwrap();

            let mut commands = Vec::new();
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).await.unwrap() == 0 {
                    break;
                }
                let command = line.trim_end().to_string();
                let upper = command.to_ascii_uppercase();
                commands.push(upper.clone());

                if upper.starts_with("EHLO ") {
                    reader
                        .get_mut()
                        .write_all(b"250-local test\r\n250 SIZE 1000000\r\n")
                        .await
                        .unwrap();
                } else if upper.starts_with("MAIL FROM:") || upper.starts_with("RCPT TO:") {
                    reader
                        .get_mut()
                        .write_all(b"250 accepted\r\n")
                        .await
                        .unwrap();
                } else if upper == "DATA" {
                    reader
                        .get_mut()
                        .write_all(b"354 send data\r\n")
                        .await
                        .unwrap();
                    loop {
                        let mut data_line = String::new();
                        if reader.read_line(&mut data_line).await.unwrap() == 0 {
                            break;
                        }
                        if data_line == ".\r\n" {
                            break;
                        }
                    }
                    reader
                        .get_mut()
                        .write_all(b"250 message accepted\r\n")
                        .await
                        .unwrap();
                } else if upper == "QUIT" {
                    reader
                        .get_mut()
                        .write_all(b"221 goodbye\r\n")
                        .await
                        .unwrap();
                    break;
                } else {
                    reader
                        .get_mut()
                        .write_all(b"500 unsupported\r\n")
                        .await
                        .unwrap();
                }
            }
            commands
        });

        let config = AppConfig {
            app_env: "development".to_string(),
            email_provider: "smtp".to_string(),
            email_from: "no-reply@atlas.test".to_string(),
            smtp_host: "127.0.0.1".to_string(),
            smtp_port: port,
            smtp_user: String::new(),
            smtp_pass: crate::common::email::config::Sensitive::new(String::new()),
            smtp_tls_mode: SmtpTlsMode::None,
            ..AppConfig::default()
        };
        let sender = SmtpSender::from_config(&config).unwrap();
        sender
            .send(outgoing_email("smtp-probe@atlas.test"))
            .await
            .unwrap();

        let commands = server.await.unwrap();
        assert!(commands.iter().any(|command| command.starts_with("EHLO ")));
        assert!(commands.iter().any(|command| command == "DATA"));
        assert!(!commands.iter().any(|command| command.starts_with("AUTH")));
        assert!(!commands.iter().any(|command| command == "STARTTLS"));
    }

    #[tokio::test]
    async fn starttls_mode_rejects_server_without_tls_before_mail_data() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            reader
                .get_mut()
                .write_all(b"220 local test SMTP\r\n")
                .await
                .unwrap();

            let mut commands = Vec::new();
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).await.unwrap() == 0 {
                    break;
                }
                let command = line.trim_end().to_ascii_uppercase();
                commands.push(command.clone());
                if command.starts_with("EHLO ") {
                    reader
                        .get_mut()
                        .write_all(b"250-local test\r\n250 SIZE 1000000\r\n")
                        .await
                        .unwrap();
                } else if command == "STARTTLS" {
                    reader
                        .get_mut()
                        .write_all(b"454 TLS not available\r\n")
                        .await
                        .unwrap();
                    break;
                } else if command.starts_with("MAIL FROM:") {
                    reader
                        .get_mut()
                        .write_all(b"250 unexpected plaintext mail\r\n")
                        .await
                        .unwrap();
                    break;
                } else {
                    reader
                        .get_mut()
                        .write_all(b"500 unsupported\r\n")
                        .await
                        .unwrap();
                    break;
                }
            }
            commands
        });

        let config = AppConfig {
            app_env: "development".to_string(),
            smtp_host: "127.0.0.1".to_string(),
            smtp_port: port,
            smtp_user: String::new(),
            smtp_tls_mode: SmtpTlsMode::Starttls,
            ..smtp_config()
        };
        let sender = SmtpSender::from_config(&config).unwrap();
        assert!(sender
            .send(outgoing_email("smtp-probe@atlas.test"))
            .await
            .is_err());

        let commands = server.await.unwrap();
        assert!(commands.iter().any(|command| command.starts_with("EHLO ")));
        assert!(!commands
            .iter()
            .any(|command| command.starts_with("MAIL FROM:")));
        assert!(!commands.iter().any(|command| command.starts_with("AUTH")));
    }

    #[tokio::test]
    #[ignore = "requires the configured loopback Mailpit SMTP sink"]
    async fn configured_development_transport_delivers_to_mailpit() {
        let recipient = std::env::var("ATLAS_SMTP_PROBE_RECIPIENT")
            .expect("set a unique synthetic ATLAS_SMTP_PROBE_RECIPIENT");
        let subject = std::env::var("ATLAS_SMTP_PROBE_SUBJECT")
            .expect("set a unique ATLAS_SMTP_PROBE_SUBJECT");
        dotenvy::dotenv().expect("load the API .env configuration");
        let config = AppConfig::from_env().expect("parse the local API configuration");
        assert_eq!(config.email_provider, "smtp");
        assert_eq!(config.smtp_tls_mode, SmtpTlsMode::None);

        let sender = SmtpSender::from_config(&config).unwrap();
        sender
            .send(OutgoingEmail {
                to: recipient,
                subject,
                plain_body: "Local AuthServer SMTP transport probe".to_string(),
                html_body: "<p>Local AuthServer SMTP transport probe</p>".to_string(),
                template_kind: "local_smtp_probe".to_string(),
                sensitive_code: String::new(),
            })
            .await
            .unwrap();
    }
}
