use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

#[derive(Debug, Deserialize, ToSchema)]
pub struct RegisterRequest {
    pub email: String,
    pub password: String,
    pub name: Option<String>,
    /// Turnstile anti-bot challenge token from the frontend widget.
    /// Optional when `TURNSTILE_ENABLED=false`, required otherwise.
    #[serde(default)]
    pub turnstile_token: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct LoginRequest {
    pub email: String,
    pub password: String,
    /// Turnstile anti-bot challenge token from the frontend widget.
    /// Optional when `TURNSTILE_ENABLED=false`, required otherwise.
    #[serde(default)]
    pub turnstile_token: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct RefreshRequest {
    pub refresh_token: String,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct LogoutRequest {
    pub refresh_token: String,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct ChangePasswordRequest {
    pub current_password: String,
    pub new_password: String,
    #[serde(default)]
    pub totp_code: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AuthUserResponse {
    pub id: Uuid,
    pub email: String,
    pub has_password: bool,
    pub email_verified_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub status: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SessionResponse {
    pub id: Uuid,
    pub user_id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip_address: Option<String>,
    pub expires_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct TokenResponse {
    pub access_token: String,
    pub refresh_token: String,
    pub token_type: String,
    pub expires_in: i64,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct LoginResponse {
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

#[derive(Debug, Serialize, ToSchema)]
pub struct SessionListItem {
    pub id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_seen_at: Option<DateTime<Utc>>,
    pub expires_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub is_current: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SessionListResponse {
    pub sessions: Vec<SessionListItem>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct RevokeSessionResponse {
    pub revoked: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct LogoutOthersResponse {
    pub revoked_count: usize,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct RegisterResponse {
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub challenge_token: Option<Uuid>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn register_response_omits_absent_challenge_token() {
        let response = RegisterResponse {
            message: "If this email can be registered, the next steps have been initiated."
                .to_string(),
            challenge_token: None,
        };

        let json = serde_json::to_value(response).unwrap();

        assert_eq!(
            json,
            serde_json::json!({
                "message": "If this email can be registered, the next steps have been initiated."
            })
        );
    }

    #[test]
    fn login_request_without_turnstile_token() {
        let json = r#"{"email": "user@example.com", "password": "hunter2"}"#;
        let req: LoginRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.email, "user@example.com");
        assert_eq!(req.password, "hunter2");
        assert!(req.turnstile_token.is_none());
    }

    #[test]
    fn login_request_with_turnstile_token() {
        let json =
            r#"{"email": "user@example.com", "password": "hunter2", "turnstile_token": "tok123"}"#;
        let req: LoginRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.email, "user@example.com");
        assert_eq!(req.password, "hunter2");
        assert_eq!(req.turnstile_token.as_deref(), Some("tok123"));
    }

    #[test]
    fn login_request_with_null_turnstile_token() {
        let json =
            r#"{"email": "user@example.com", "password": "hunter2", "turnstile_token": null}"#;
        let req: LoginRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.email, "user@example.com");
        assert!(req.turnstile_token.is_none());
    }

    #[test]
    fn login_request_with_empty_turnstile_token() {
        let json = r#"{"email": "user@example.com", "password": "hunter2", "turnstile_token": ""}"#;
        let req: LoginRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.email, "user@example.com");
        assert_eq!(req.turnstile_token.as_deref(), Some(""));
    }
}
