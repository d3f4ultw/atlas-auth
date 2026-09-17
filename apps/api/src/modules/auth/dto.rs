use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::common::email::Sensitive;
use crate::modules::users::repository::UserRow;

#[derive(Debug, Deserialize, ToSchema)]
pub struct RegisterRequest {
    pub email: String,
    pub password: String,
    pub first_name: String,
    pub last_name: String,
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
    #[schema(value_type = Option<String>)]
    pub password_update_access_grant_id: Option<Sensitive<Uuid>>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AuthUserResponse {
    pub id: Uuid,
    pub email: String,
    pub has_password: bool,
    pub email_verified_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_name: Option<String>,
    pub status: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateNameRequest {
    pub first_name: String,
    pub last_name: String,
}

impl AuthUserResponse {
    /// The single AuthServer identity projection used by all auth responses.
    /// No legacy name is derived or rewritten here; `name` remains exactly as
    /// stored for backwards compatibility.
    pub fn from_user(user: &UserRow) -> Self {
        Self {
            id: user.id,
            email: user.email.clone(),
            has_password: user.password_hash.is_some(),
            email_verified_at: user.email_verified_at,
            name: user.name.clone(),
            first_name: user.first_name.clone(),
            last_name: user.last_name.clone(),
            status: user.status.clone(),
            created_at: user.created_at,
            updated_at: user.updated_at,
        }
    }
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
    fn register_request_requires_first_and_last_name() {
        let missing_first_name =
            r#"{"email":"user@example.com","password":"Password123","last_name":"User"}"#;
        let missing_last_name =
            r#"{"email":"user@example.com","password":"Password123","first_name":"New"}"#;

        assert!(serde_json::from_str::<RegisterRequest>(missing_first_name).is_err());
        assert!(serde_json::from_str::<RegisterRequest>(missing_last_name).is_err());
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
