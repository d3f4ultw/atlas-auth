use chrono::{DateTime, Utc};
use sqlx::PgPool;
use uuid::Uuid;

use crate::common::errors::{AppError, AppResult};

#[derive(Debug, sqlx::FromRow)]
pub struct OAuthStateRow {
    pub id: Uuid,
    pub state_hash: String,
    pub nonce: String,
    pub expires_at: DateTime<Utc>,
    pub used_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

pub async fn create_oauth_state(
    pool: &PgPool,
    state_hash: &str,
    nonce: &str,
    expires_at: DateTime<Utc>,
) -> AppResult<OAuthStateRow> {
    sqlx::query_as::<_, OAuthStateRow>(
        "INSERT INTO oauth_states (id, state_hash, nonce, expires_at) \
         VALUES ($1, $2, $3, $4) \
         RETURNING id, state_hash, nonce, expires_at, used_at, created_at",
    )
    .bind(Uuid::new_v4())
    .bind(state_hash)
    .bind(nonce)
    .bind(expires_at)
    .fetch_one(pool)
    .await
    .map_err(AppError::from)
}

pub async fn find_valid_oauth_state(
    pool: &PgPool,
    state_hash: &str,
) -> AppResult<Option<OAuthStateRow>> {
    sqlx::query_as::<_, OAuthStateRow>(
        "SELECT id, state_hash, nonce, expires_at, used_at, created_at \
         FROM oauth_states \
         WHERE state_hash = $1 \
           AND expires_at > NOW() \
           AND used_at IS NULL \
         ORDER BY created_at DESC \
         LIMIT 1",
    )
    .bind(state_hash)
    .fetch_optional(pool)
    .await
    .map_err(AppError::from)
}

pub async fn mark_oauth_state_used(pool: &PgPool, id: Uuid) -> AppResult<()> {
    sqlx::query("UPDATE oauth_states SET used_at = NOW() WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await
        .map_err(AppError::from)?;
    Ok(())
}
