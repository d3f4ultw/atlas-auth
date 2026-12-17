use chrono::{DateTime, Duration, Utc};
use sqlx::{Executor, PgPool};
use uuid::Uuid;

use crate::common::errors::{AppError, AppResult};

#[derive(Debug, sqlx::FromRow)]
pub struct RefreshTokenRow {
    pub id: Uuid,
    pub session_id: Uuid,
    pub token_hash: String,
    pub token_family_id: Uuid,
    pub previous_token_hash: Option<String>,
    pub expires_at: DateTime<Utc>,
    pub used_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub reuse_detected_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

pub async fn create_refresh_token(
    executor: impl Executor<'_, Database = sqlx::Postgres>,
    session_id: Uuid,
    token_hash: &str,
    token_family_id: Uuid,
    previous_token_hash: Option<&str>,
    ttl_days: i64,
) -> AppResult<RefreshTokenRow> {
    let expires_at = Utc::now() + Duration::days(ttl_days);
    sqlx::query_as::<_, RefreshTokenRow>(
        "INSERT INTO refresh_tokens \
         (id, session_id, token_hash, token_family_id, previous_token_hash, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6) \
         RETURNING id, session_id, token_hash, token_family_id, previous_token_hash, \
                   expires_at, used_at, revoked_at, reuse_detected_at, created_at",
    )
    .bind(Uuid::new_v4())
    .bind(session_id)
    .bind(token_hash)
    .bind(token_family_id)
    .bind(previous_token_hash)
    .bind(expires_at)
    .fetch_one(executor)
    .await
    .map_err(AppError::from)
}

pub async fn find_refresh_token_by_hash(
    pool: &PgPool,
    token_hash: &str,
) -> AppResult<Option<RefreshTokenRow>> {
    sqlx::query_as::<_, RefreshTokenRow>(
        "SELECT id, session_id, token_hash, token_family_id, previous_token_hash, \
                expires_at, used_at, revoked_at, reuse_detected_at, created_at \
         FROM refresh_tokens \
         WHERE token_hash = $1",
    )
    .bind(token_hash)
    .fetch_optional(pool)
    .await
    .map_err(AppError::from)
}

pub async fn find_refresh_token_by_hash_for_update(
    executor: impl Executor<'_, Database = sqlx::Postgres>,
    token_hash: &str,
) -> AppResult<Option<RefreshTokenRow>> {
    sqlx::query_as::<_, RefreshTokenRow>(
        "SELECT id, session_id, token_hash, token_family_id, previous_token_hash, \
                expires_at, used_at, revoked_at, reuse_detected_at, created_at \
         FROM refresh_tokens \
         WHERE token_hash = $1 \
         FOR UPDATE",
    )
    .bind(token_hash)
    .fetch_optional(executor)
    .await
    .map_err(AppError::from)
}

pub async fn mark_refresh_token_used(
    executor: impl Executor<'_, Database = sqlx::Postgres>,
    id: Uuid,
) -> AppResult<()> {
    sqlx::query("UPDATE refresh_tokens SET used_at = NOW() WHERE id = $1")
        .bind(id)
        .execute(executor)
        .await
        .map_err(AppError::from)?;
    Ok(())
}

pub async fn revoke_refresh_token(pool: &PgPool, id: Uuid) -> AppResult<()> {
    sqlx::query("UPDATE refresh_tokens SET revoked_at = NOW() WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await
        .map_err(AppError::from)?;
    Ok(())
}

pub async fn set_reuse_detected(
    executor: impl Executor<'_, Database = sqlx::Postgres>,
    id: Uuid,
) -> AppResult<()> {
    sqlx::query("UPDATE refresh_tokens SET reuse_detected_at = NOW() WHERE id = $1")
        .bind(id)
        .execute(executor)
        .await
        .map_err(AppError::from)?;
    Ok(())
}

pub async fn revoke_all_tokens_for_session(
    executor: impl Executor<'_, Database = sqlx::Postgres>,
    session_id: Uuid,
) -> AppResult<()> {
    revoke_all_tokens_for_session_raw(executor, session_id)
        .await
        .map_err(AppError::from)
}

/// Preserve SQLSTATE for guarded operations that can retry acknowledged rollbacks
pub(crate) async fn revoke_all_tokens_for_session_raw(
    executor: impl Executor<'_, Database = sqlx::Postgres>,
    session_id: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE refresh_tokens SET revoked_at = NOW() WHERE session_id = $1")
        .bind(session_id)
        .execute(executor)
        .await?;
    Ok(())
}

pub async fn revoke_tokens_for_session_ids(
    executor: impl sqlx::Executor<'_, Database = sqlx::Postgres>,
    session_ids: &[Uuid],
) -> AppResult<()> {
    if session_ids.is_empty() {
        return Ok(());
    }
    sqlx::query("UPDATE refresh_tokens SET revoked_at = NOW() WHERE session_id = ANY($1)")
        .bind(session_ids)
        .execute(executor)
        .await
        .map_err(AppError::from)?;
    Ok(())
}

pub async fn revoke_all_tokens_for_user(
    executor: impl sqlx::Executor<'_, Database = sqlx::Postgres>,
    user_id: Uuid,
) -> AppResult<()> {
    sqlx::query(
        "UPDATE refresh_tokens SET revoked_at = NOW() \
         WHERE session_id IN (SELECT id FROM sessions WHERE user_id = $1) \
           AND revoked_at IS NULL",
    )
    .bind(user_id)
    .execute(executor)
    .await
    .map_err(AppError::from)?;
    Ok(())
}
