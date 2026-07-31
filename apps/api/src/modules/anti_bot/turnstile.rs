//! Server-side Cloudflare Turnstile verification.
//!
//! Sends the user's `turnstile_token` to Cloudflare's Siteverify
//! endpoint and returns whether the challenge was solved successfully.
//! The secret key is never logged — only a token prefix appears in
//! security-event metadata for forensic correlation.

use reqwest::Client;
use serde::Deserialize;

use crate::common::errors::{AppError, AppResult};

/// Cloudflare Turnstile Siteverify response.
///
/// `success: true` means the challenge was passed. On failure,
/// `error-codes` provides machine-readable reason codes (e.g.
/// `"invalid-input-response"`, `"timeout-or-duplicate"`).
#[derive(Debug, Deserialize)]
struct TurnstileResponse {
    success: bool,
    #[serde(rename = "error-codes")]
    #[serde(default)]
    #[allow(dead_code)]
    error_codes: Vec<String>,
}

/// Calls the Cloudflare Turnstile Siteverify endpoint.
///
/// Returns `Ok(true)` when Cloudflare confirms the challenge was
/// solved, `Ok(false)` when the token is invalid or expired, and
/// `Err(AppError::Internal)` when the HTTP call itself fails.
///
/// `canonical_ip` is forwarded as the `remoteip` parameter when present,
/// which helps Cloudflare with bot-detection accuracy. Callers obtain this
/// value from the validated AuthServer request identity extension before
/// adapting it to this string-based provider boundary.
pub async fn verify_turnstile(
    client: &Client,
    verify_url: &str,
    secret_key: &str,
    token: &str,
    canonical_ip: Option<&str>,
) -> AppResult<bool> {
    let form = build_turnstile_form(secret_key, token, canonical_ip);

    let resp = client
        .post(verify_url)
        .form(&form)
        .send()
        .await
        .map_err(|e| AppError::Internal(format!("Turnstile verification request failed: {e}")))?;

    let body: TurnstileResponse = resp.json().await.map_err(|e| {
        AppError::Internal(format!("Turnstile verification response parse failed: {e}"))
    })?;

    Ok(body.success)
}

fn build_turnstile_form<'a>(
    secret_key: &'a str,
    token: &'a str,
    canonical_ip: Option<&'a str>,
) -> Vec<(&'a str, &'a str)> {
    let mut form = vec![("secret", secret_key), ("response", token)];

    if let Some(remote_ip) = canonical_ip {
        form.push(("remoteip", remote_ip));
    }

    form
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_turnstile_success_response() {
        let json = r#"{"success": true}"#;
        let resp: TurnstileResponse = serde_json::from_str(json).unwrap();
        assert!(resp.success);
        assert!(resp.error_codes.is_empty());
    }

    #[test]
    fn parse_turnstile_failure_response() {
        let json = r#"{"success": false, "error-codes": ["invalid-input-response"]}"#;
        let resp: TurnstileResponse = serde_json::from_str(json).unwrap();
        assert!(!resp.success);
        assert_eq!(resp.error_codes.len(), 1);
        assert_eq!(resp.error_codes[0], "invalid-input-response");
    }

    #[test]
    fn parse_turnstile_timeout_response() {
        let json = r#"{"success": false, "error-codes": ["timeout-or-duplicate", "invalid-input-response"]}"#;
        let resp: TurnstileResponse = serde_json::from_str(json).unwrap();
        assert!(!resp.success);
        assert_eq!(resp.error_codes.len(), 2);
    }

    #[test]
    fn parse_turnstile_missing_error_codes_defaults_to_empty() {
        let json = r#"{"success": false}"#;
        let resp: TurnstileResponse = serde_json::from_str(json).unwrap();
        assert!(!resp.success);
        assert!(resp.error_codes.is_empty());
    }

    /// Verify that the TurnstileResponse struct correctly maps the
    /// hyphenated `error-codes` JSON field via serde rename.
    #[test]
    fn turnstile_response_error_codes_rename() {
        let json = r#"{"success": false, "error-codes": ["missing-input-secret"]}"#;
        let resp: TurnstileResponse = serde_json::from_str(json).unwrap();
        assert_eq!(resp.error_codes, vec!["missing-input-secret"]);
    }

    #[test]
    fn canonical_ip_is_forwarded_as_turnstile_remoteip() {
        let form = build_turnstile_form("secret", "challenge", Some("2001:db8::7"));

        assert_eq!(
            form,
            vec![
                ("secret", "secret"),
                ("response", "challenge"),
                ("remoteip", "2001:db8::7"),
            ]
        );
    }
}
