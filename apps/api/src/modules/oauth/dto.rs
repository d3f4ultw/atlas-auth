use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::modules::auth::dto::{AuthUserResponse, SessionResponse, TokenResponse};

#[derive(Debug, Deserialize, ToSchema)]
pub struct OAuthCallbackQuery {
    /// Authorization code from Google (absent on cancellation).
    pub code: Option<String>,
    /// CSRF state token for verification.
    pub state: String,
    /// Google error parameter (e.g. "access_denied" when the user cancels).
    pub error: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct OAuthCallbackResponse {
    pub user: AuthUserResponse,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session: Option<SessionResponse>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tokens: Option<TokenResponse>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub challenge_token: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub challenge_type: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct GoogleUserInfo {
    #[serde(alias = "id")]
    pub sub: String,
    pub email: String,
    #[serde(alias = "verified_email")]
    pub email_verified: bool,
    pub name: Option<String>,
    #[serde(default)]
    pub given_name: Option<String>,
    #[serde(default)]
    pub family_name: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct OAuthCapabilitiesResponse {
    pub google_oauth_enabled: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SensitiveGoogleReauthStartResponse {
    /// Internal handoff only: the BFF stores this in an HttpOnly cookie and
    /// never returns it to browser JavaScript.
    pub transaction_id: Uuid,
    pub authorization_url: String,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct SensitiveGoogleReauthCallbackRequest {
    #[schema(value_type = String)]
    pub transaction_id: crate::common::email::Sensitive<Uuid>,
    pub code: Option<String>,
    pub state: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SensitiveGoogleReauthCallbackResponse {
    /// Internal handoff only: the BFF converts this opaque id into the
    /// existing HttpOnly management-access cookie.
    pub access_grant_id: Uuid,
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── GoogleUserInfo tests ─────────────────────────────────────────────

    #[test]
    fn google_user_info_deserializes_v2_response() {
        let payload = r#"{
            "id": "123",
            "email": "a@b.c",
            "verified_email": true,
            "name": "A B",
            "given_name": "A",
            "family_name": "B",
            "picture": "https://...",
            "locale": "en"
        }"#;

        let userinfo: GoogleUserInfo =
            serde_json::from_str(payload).expect("v2 payload should deserialize");

        assert_eq!(userinfo.sub, "123");
        assert_eq!(userinfo.email, "a@b.c");
        assert!(userinfo.email_verified);
        assert_eq!(userinfo.name.as_deref(), Some("A B"));
        assert_eq!(userinfo.given_name.as_deref(), Some("A"));
        assert_eq!(userinfo.family_name.as_deref(), Some("B"));
    }

    #[test]
    fn google_user_info_deserializes_legacy_response() {
        let payload = r#"{
            "sub": "legacy-123",
            "email": "legacy@b.c",
            "email_verified": false,
            "name": "Legacy User"
        }"#;

        let userinfo: GoogleUserInfo =
            serde_json::from_str(payload).expect("legacy payload should deserialize");

        assert_eq!(userinfo.sub, "legacy-123");
        assert_eq!(userinfo.email, "legacy@b.c");
        assert!(!userinfo.email_verified);
        assert_eq!(userinfo.name.as_deref(), Some("Legacy User"));
        assert!(userinfo.given_name.is_none());
        assert!(userinfo.family_name.is_none());
    }

    // ── OAuthCallbackQuery construction tests ──────────────────────────

    #[test]
    fn happy_path_query_has_code_and_state() {
        let query = OAuthCallbackQuery {
            code: Some("auth-code-123".into()),
            state: "csrf-state-456".into(),
            error: None,
        };

        assert!(query.code.is_some());
        assert_eq!(query.state, "csrf-state-456");
        assert!(query.error.is_none());
    }

    #[test]
    fn cancellation_query_access_denied_with_state() {
        let query = OAuthCallbackQuery {
            code: None,
            state: "csrf-state-456".into(),
            error: Some("access_denied".into()),
        };

        assert_eq!(query.error.as_deref(), Some("access_denied"));
        assert_eq!(query.state, "csrf-state-456");
        assert!(query.code.is_none());
    }

    #[test]
    fn other_google_error_preserved() {
        let query = OAuthCallbackQuery {
            code: None,
            state: "state".into(),
            error: Some("server_error".into()),
        };

        assert_eq!(query.error.as_deref(), Some("server_error"));
        assert_eq!(query.state, "state");
    }

    // ── Handler decision logic (pure, no DB required) ─────────────────

    /// Replicates the query→error decision logic from `callback_handler`.
    /// `state` is always required by the query contract, so we only check
    /// error and code.
    fn classify_query(query: &OAuthCallbackQuery) -> Result<(), &'static str> {
        if let Some(ref error) = query.error {
            if error == "access_denied" {
                return Err("oauth authorization denied");
            }
            return Err("oauth error");
        }
        if query.code.is_none() {
            return Err("missing oauth authorization code");
        }
        Ok(())
    }

    #[test]
    fn happy_query_classified_ok() {
        let query = OAuthCallbackQuery {
            code: Some("code".into()),
            state: "state".into(),
            error: None,
        };
        assert!(classify_query(&query).is_ok());
    }

    #[test]
    fn access_denied_classified_as_validation_error() {
        let query = OAuthCallbackQuery {
            code: None,
            state: "state".into(),
            error: Some("access_denied".into()),
        };
        assert_eq!(
            classify_query(&query).unwrap_err(),
            "oauth authorization denied"
        );
    }

    #[test]
    fn other_google_error_classified_as_validation() {
        let query = OAuthCallbackQuery {
            code: None,
            state: "state".into(),
            error: Some("server_error".into()),
        };
        let err = classify_query(&query).unwrap_err();
        assert!(err.contains("oauth error"));
    }

    #[test]
    fn missing_code_without_error_rejected() {
        let query = OAuthCallbackQuery {
            code: None,
            state: "state".into(),
            error: None,
        };
        assert_eq!(
            classify_query(&query).unwrap_err(),
            "missing oauth authorization code"
        );
    }
}
