use chrono::{DateTime, Utc};
use sqlx::PgPool;
use uuid::Uuid;

use crate::common::errors::{AppError, AppResult};

#[derive(Debug, sqlx::FromRow)]
pub struct EmailVerificationTokenRow {
    pub id: Uuid,
    pub user_id: Uuid,
    pub token_hash: String,
    pub expires_at: DateTime<Utc>,
    pub used_at: Option<DateTime<Utc>>,
    pub failed_attempts: i32,
    pub locked_until: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

/// Resend cooldown: true when the user's latest unused token was created
/// within the last 180 seconds (3-minute resend cooldown; PostgreSQL clock
/// is the source of truth).
pub async fn latest_unused_token_within_cooldown(
    executor: impl sqlx::Executor<'_, Database = sqlx::Postgres>,
    user_id: Uuid,
) -> AppResult<bool> {
    sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS( \
             SELECT 1 FROM email_verification_tokens \
             WHERE user_id = $1 \
               AND used_at IS NULL \
               AND created_at > NOW() - INTERVAL '180 seconds' \
         )",
    )
    .bind(user_id)
    .fetch_one(executor)
    .await
    .map_err(AppError::from)
}

/// Counts all retained token rows for one user in the rolling 20-minute
/// account delivery window, regardless of expiry or usage state.
pub async fn count_tokens_in_window(
    executor: impl sqlx::Executor<'_, Database = sqlx::Postgres>,
    user_id: Uuid,
) -> AppResult<i64> {
    sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM email_verification_tokens \
         WHERE user_id = $1 \
           AND created_at > NOW() - INTERVAL '20 minutes'",
    )
    .bind(user_id)
    .fetch_one(executor)
    .await
    .map_err(AppError::from)
}

/// Inserts a new token with a 15-minute TTL and returns its id.
pub async fn insert_token(
    executor: impl sqlx::Executor<'_, Database = sqlx::Postgres>,
    user_id: Uuid,
    token_hash: &str,
) -> AppResult<Uuid> {
    sqlx::query_scalar::<_, Uuid>(
        "INSERT INTO email_verification_tokens (user_id, token_hash, expires_at) \
         VALUES ($1, $2, NOW() + INTERVAL '15 minutes') \
         RETURNING id",
    )
    .bind(user_id)
    .bind(token_hash)
    .fetch_one(executor)
    .await
    .map_err(AppError::from)
}

/// Rolls back a freshly inserted token after a delivery failure, so the
/// previous token (if any) remains the active one.
pub async fn delete_token(pool: &PgPool, id: Uuid) -> AppResult<()> {
    sqlx::query("DELETE FROM email_verification_tokens WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await
        .map_err(AppError::from)?;
    Ok(())
}

/// Counts verification tokens created at or after `since` for the user.
/// Used to enforce the per-challenge resend limit: each successful resend
/// inserts one token (failed deliveries are deleted and never counted).
pub async fn count_tokens_created_since(
    executor: impl sqlx::Executor<'_, Database = sqlx::Postgres>,
    user_id: Uuid,
    since: DateTime<Utc>,
) -> AppResult<i64> {
    sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM email_verification_tokens \
         WHERE user_id = $1 AND created_at >= $2",
    )
    .bind(user_id)
    .bind(since)
    .fetch_one(executor)
    .await
    .map_err(AppError::from)
}

/// After a successful delivery, invalidates every other unused token for
/// the user so only the newly emailed code remains valid.
pub async fn invalidate_other_tokens(pool: &PgPool, user_id: Uuid, keep_id: Uuid) -> AppResult<()> {
    sqlx::query(
        "UPDATE email_verification_tokens SET used_at = NOW() \
         WHERE user_id = $1 AND id != $2 AND used_at IS NULL",
    )
    .bind(user_id)
    .bind(keep_id)
    .execute(pool)
    .await
    .map_err(AppError::from)?;
    Ok(())
}

/// Loads the latest active (unused, unexpired) token for a user, locking
/// the row with `FOR UPDATE` so concurrent verify requests serialize.
pub async fn find_latest_active_for_update(
    executor: impl sqlx::Executor<'_, Database = sqlx::Postgres>,
    user_id: Uuid,
) -> AppResult<Option<EmailVerificationTokenRow>> {
    sqlx::query_as::<_, EmailVerificationTokenRow>(
        "SELECT id, user_id, token_hash, expires_at, used_at, \
                failed_attempts, locked_until, created_at \
         FROM email_verification_tokens \
         WHERE user_id = $1 AND used_at IS NULL AND expires_at > NOW() \
         ORDER BY created_at DESC \
         LIMIT 1 \
         FOR UPDATE",
    )
    .bind(user_id)
    .fetch_optional(executor)
    .await
    .map_err(AppError::from)
}

/// Atomically increments `failed_attempts`, locking the token for
/// 15 minutes once the 5th consecutive failure is recorded.
pub async fn increment_failed_attempts(
    executor: impl sqlx::Executor<'_, Database = sqlx::Postgres>,
    id: Uuid,
) -> AppResult<()> {
    sqlx::query(
        "UPDATE email_verification_tokens SET \
             failed_attempts = failed_attempts + 1, \
             locked_until = CASE WHEN failed_attempts + 1 >= 5 \
                 THEN NOW() + INTERVAL '15 minutes' END \
         WHERE id = $1",
    )
    .bind(id)
    .execute(executor)
    .await
    .map_err(AppError::from)?;
    Ok(())
}

pub async fn mark_token_used(
    executor: impl sqlx::Executor<'_, Database = sqlx::Postgres>,
    id: Uuid,
) -> AppResult<()> {
    sqlx::query("UPDATE email_verification_tokens SET used_at = NOW() WHERE id = $1")
        .bind(id)
        .execute(executor)
        .await
        .map_err(AppError::from)?;
    Ok(())
}

pub async fn mark_email_verified(
    executor: impl sqlx::Executor<'_, Database = sqlx::Postgres>,
    user_id: Uuid,
) -> AppResult<()> {
    sqlx::query("UPDATE users SET email_verified_at = NOW(), updated_at = NOW() WHERE id = $1")
        .bind(user_id)
        .execute(executor)
        .await
        .map_err(AppError::from)?;
    Ok(())
}
