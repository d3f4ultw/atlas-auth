use chrono::{DateTime, Utc};
use sqlx::Executor;
use uuid::Uuid;

use crate::common::errors::{AppError, AppResult};

#[derive(Debug, sqlx::FromRow)]
pub struct OAuthAccountRow {
    pub id: Uuid,
    pub user_id: Uuid,
    pub provider: String,
    pub provider_account_id: String,
    pub provider_email: Option<String>,
    pub provider_email_verified: Option<bool>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

pub async fn find_by_provider_and_account_id<'c, E>(
    executor: E,
    provider: &str,
    provider_account_id: &str,
) -> AppResult<Option<OAuthAccountRow>>
where
    E: Executor<'c, Database = sqlx::Postgres>,
{
    sqlx::query_as::<_, OAuthAccountRow>(
        "SELECT id, user_id, provider, provider_account_id, \
                provider_email, provider_email_verified, created_at, updated_at \
         FROM oauth_accounts \
         WHERE provider = $1 AND provider_account_id = $2",
    )
    .bind(provider)
    .bind(provider_account_id)
    .fetch_optional(executor)
    .await
    .map_err(AppError::from)
}

pub async fn create_oauth_account<'c, E>(
    executor: E,
    user_id: Uuid,
    provider: &str,
    provider_account_id: &str,
    provider_email: Option<&str>,
    provider_email_verified: Option<bool>,
) -> AppResult<OAuthAccountRow>
where
    E: Executor<'c, Database = sqlx::Postgres>,
{
    sqlx::query_as::<_, OAuthAccountRow>(
        "INSERT INTO oauth_accounts \
         (id, user_id, provider, provider_account_id, provider_email, provider_email_verified) \
         VALUES ($1, $2, $3, $4, $5, $6) \
         RETURNING id, user_id, provider, provider_account_id, \
                   provider_email, provider_email_verified, created_at, updated_at",
    )
    .bind(Uuid::new_v4())
    .bind(user_id)
    .bind(provider)
    .bind(provider_account_id)
    .bind(provider_email)
    .bind(provider_email_verified)
    .fetch_one(executor)
    .await
    .map_err(AppError::from)
}
