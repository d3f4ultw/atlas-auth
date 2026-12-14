use chrono::{DateTime, Duration, Utc};
use sqlx::{Executor, PgPool};
use uuid::Uuid;

use crate::common::errors::{AppError, AppResult};
use crate::common::redis::RedisClient;

// allow: SIZE_OK — this scoped repository owns the password-reset PostgreSQL and Redis adapters.

#[derive(Debug, sqlx::FromRow)]
pub struct PasswordResetTokenRow {
    pub id: Uuid,
    pub user_id: Uuid,
    pub token_hash: String,
    pub expires_at: DateTime<Utc>,
    pub used_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, sqlx::FromRow)]
pub struct PasswordResetCycleRow {
    pub confirmed_delivery_count: i32,
    pub locked_until: Option<DateTime<Utc>>,
}

// ── PostgreSQL storage ──────────────────────────────────────────

pub async fn create_reset_token_pg(
    executor: impl sqlx::Executor<'_, Database = sqlx::Postgres>,
    user_id: Uuid,
    token_hash: &str,
    ttl_minutes: i64,
) -> AppResult<PasswordResetTokenRow> {
    let expires_at = Utc::now() + Duration::minutes(ttl_minutes);
    sqlx::query_as::<_, PasswordResetTokenRow>(
        "INSERT INTO password_reset_tokens (id, user_id, token_hash, expires_at, created_at) \
         VALUES ($1, $2, $3, $4, clock_timestamp()) \
         RETURNING id, user_id, token_hash, expires_at, used_at, created_at",
    )
    .bind(Uuid::new_v4())
    .bind(user_id)
    .bind(token_hash)
    .bind(expires_at)
    .fetch_one(executor)
    .await
    .map_err(AppError::from)
}

pub async fn get_or_create_cycle(
    executor: impl sqlx::Executor<'_, Database = sqlx::Postgres>,
    user_id: Uuid,
) -> AppResult<PasswordResetCycleRow> {
    sqlx::query_as::<_, PasswordResetCycleRow>(
        "INSERT INTO password_reset_cycles (user_id) \
         VALUES ($1) \
         ON CONFLICT (user_id) DO UPDATE SET updated_at = NOW() \
         RETURNING confirmed_delivery_count, locked_until",
    )
    .bind(user_id)
    .fetch_one(executor)
    .await
    .map_err(AppError::from)
}

pub async fn reset_expired_cycle(
    executor: impl sqlx::Executor<'_, Database = sqlx::Postgres>,
    user_id: Uuid,
) -> AppResult<()> {
    sqlx::query(
        "UPDATE password_reset_cycles \
         SET confirmed_delivery_count = 0, locked_until = NULL, updated_at = NOW() \
         WHERE user_id = $1 AND locked_until <= NOW()",
    )
    .bind(user_id)
    .execute(executor)
    .await
    .map_err(AppError::from)?;
    Ok(())
}

pub async fn reset_cycle_on_completion(
    executor: impl sqlx::Executor<'_, Database = sqlx::Postgres>,
    user_id: Uuid,
) -> AppResult<()> {
    sqlx::query(
        "UPDATE password_reset_cycles \
         SET confirmed_delivery_count = 0, locked_until = NULL, updated_at = NOW() \
         WHERE user_id = $1",
    )
    .bind(user_id)
    .execute(executor)
    .await
    .map_err(AppError::from)?;
    Ok(())
}

pub async fn delete_expired_reservations(
    executor: impl sqlx::Executor<'_, Database = sqlx::Postgres>,
    user_id: Uuid,
) -> AppResult<()> {
    sqlx::query(
        "DELETE FROM password_reset_delivery_reservations \
         WHERE user_id = $1 AND created_at < NOW() - INTERVAL '5 minutes' AND NOT EXISTS (SELECT 1 FROM administrative_email_intents i JOIN password_reset_tokens t ON t.id=i.recovery_token_id WHERE i.recovery_token_id=token_id AND i.state IN ('pending','dispatching','retry_pending','dispatch_unknown','submitted') AND i.token_finalized_at IS NULL AND t.expires_at>clock_timestamp())",
    )
    .bind(user_id)
    .execute(executor)
    .await
    .map_err(AppError::from)?;
    Ok(())
}

pub async fn delete_all_reservations_for_user(
    executor: impl sqlx::Executor<'_, Database = sqlx::Postgres>,
    user_id: Uuid,
) -> AppResult<()> {
    sqlx::query(
        "DELETE FROM password_reset_delivery_reservations \
         WHERE user_id = $1",
    )
    .bind(user_id)
    .execute(executor)
    .await
    .map_err(AppError::from)?;
    Ok(())
}

pub async fn count_active_reservations(
    executor: impl sqlx::Executor<'_, Database = sqlx::Postgres>,
    user_id: Uuid,
) -> AppResult<i64> {
    sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) \
         FROM password_reset_delivery_reservations \
         WHERE user_id = $1",
    )
    .bind(user_id)
    .fetch_one(executor)
    .await
    .map_err(AppError::from)
}

pub async fn insert_reservation(
    executor: impl sqlx::Executor<'_, Database = sqlx::Postgres>,
    token_id: Uuid,
    user_id: Uuid,
) -> AppResult<()> {
    sqlx::query(
        "INSERT INTO password_reset_delivery_reservations (token_id, user_id) \
         VALUES ($1, $2)",
    )
    .bind(token_id)
    .bind(user_id)
    .execute(executor)
    .await
    .map_err(AppError::from)?;
    Ok(())
}

pub async fn delete_reservation(
    executor: impl sqlx::Executor<'_, Database = sqlx::Postgres>,
    token_id: Uuid,
) -> AppResult<()> {
    sqlx::query("DELETE FROM password_reset_delivery_reservations WHERE token_id = $1")
        .bind(token_id)
        .execute(executor)
        .await
        .map_err(AppError::from)?;
    Ok(())
}

pub async fn cleanup_failed_delivery(
    executor: impl sqlx::Executor<'_, Database = sqlx::Postgres>,
    token_id: Uuid,
) -> AppResult<()> {
    sqlx::query(
        "WITH deleted_reservation AS ( \
             DELETE FROM password_reset_delivery_reservations WHERE token_id = $1 \
         ) \
         DELETE FROM password_reset_tokens WHERE id = $1",
    )
    .bind(token_id)
    .execute(executor)
    .await
    .map_err(AppError::from)?;
    Ok(())
}

pub async fn update_cycle_after_confirm(
    executor: impl sqlx::Executor<'_, Database = sqlx::Postgres>,
    user_id: Uuid,
    token_id: Uuid,
) -> AppResult<()> {
    sqlx::query(
        "WITH deleted_reservation AS ( \
             DELETE FROM password_reset_delivery_reservations \
             WHERE token_id = $1 \
             RETURNING token_id \
         ) \
         UPDATE password_reset_cycles \
         SET confirmed_delivery_count = confirmed_delivery_count + 1, \
             locked_until = CASE \
                 WHEN confirmed_delivery_count + 1 >= 3 THEN NOW() + INTERVAL '20 minutes' \
                 ELSE locked_until \
                 END, \
             updated_at = NOW() \
         WHERE user_id = $2 \
           AND EXISTS (SELECT 1 FROM deleted_reservation)",
    )
    .bind(token_id)
    .bind(user_id)
    .execute(executor)
    .await
    .map_err(AppError::from)?;
    Ok(())
}

pub async fn latest_reset_token_within_cooldown(
    executor: impl sqlx::Executor<'_, Database = sqlx::Postgres>,
    user_id: Uuid,
) -> AppResult<bool> {
    sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS( \
         SELECT 1 FROM password_reset_tokens \
         WHERE user_id = $1 AND created_at > NOW() - INTERVAL '180 seconds' \
         ) OR EXISTS(SELECT 1 FROM administrative_email_intents i JOIN password_reset_tokens t ON t.id=i.recovery_token_id WHERE i.target_user_id=$1 AND i.kind='password_recovery' AND i.state IN ('pending','dispatching','retry_pending','dispatch_unknown') AND t.expires_at>clock_timestamp())",
    )
    .bind(user_id)
    .fetch_one(executor)
    .await
    .map_err(AppError::from)
}

/// Administrative recovery remains PostgreSQL-authoritative even with legacy Redis enabled
pub(crate) async fn has_usable_administrative_token(
    pool: &PgPool,
    user_id: Uuid,
    token_hash: &str,
) -> AppResult<bool> {
    Ok(sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM password_reset_tokens t JOIN administrative_email_intents i ON i.recovery_token_id=t.id WHERE t.user_id=$1 AND t.token_hash=$2 AND t.used_at IS NULL AND t.expires_at>clock_timestamp() AND i.kind='password_recovery' AND i.state IN ('submitted','dispatch_unknown'))").bind(user_id).bind(token_hash).fetch_one(pool).await?)
}

pub async fn find_valid_token_pg(
    pool: &PgPool,
    user_id: Uuid,
    token_hash: &str,
) -> AppResult<Option<PasswordResetTokenRow>> {
    sqlx::query_as::<_, PasswordResetTokenRow>(
        "SELECT id, user_id, token_hash, expires_at, used_at, created_at \
         FROM password_reset_tokens \
         WHERE user_id = $1 \
           AND token_hash = $2 \
           AND NOT EXISTS(SELECT 1 FROM administrative_email_intents i WHERE i.recovery_token_id=password_reset_tokens.id AND i.state IN ('pending','dispatching','retry_pending','failed','cancelled')) \
           AND used_at IS NULL \
           AND expires_at > NOW() \
         ORDER BY created_at DESC \
         LIMIT 1",
    )
    .bind(user_id)
    .bind(token_hash)
    .fetch_optional(pool)
    .await
    .map_err(AppError::from)
}

/// Authoritative PostgreSQL lookup for reset confirmation. The caller must
/// keep the transaction alive through token consumption and the password
/// mutation so a concurrent confirmation cannot observe the same active row.
pub async fn find_valid_token_pg_for_update(
    executor: impl Executor<'_, Database = sqlx::Postgres>,
    user_id: Uuid,
    token_hash: &str,
) -> AppResult<Option<PasswordResetTokenRow>> {
    sqlx::query_as::<_, PasswordResetTokenRow>(
        "SELECT id, user_id, token_hash, expires_at, used_at, created_at \
         FROM password_reset_tokens \
         WHERE user_id = $1 \
           AND token_hash = $2 \
           AND NOT EXISTS(SELECT 1 FROM administrative_email_intents i WHERE i.recovery_token_id=password_reset_tokens.id AND i.state IN ('pending','dispatching','retry_pending','failed','cancelled')) \
           AND used_at IS NULL \
           AND expires_at > clock_timestamp() \
         ORDER BY created_at DESC \
         LIMIT 1 \
         FOR UPDATE",
    )
    .bind(user_id)
    .bind(token_hash)
    .fetch_optional(executor)
    .await
    .map_err(AppError::from)
}

/// Identity-only lookup: returns the UUID of any active (not used, not
/// expired) reset-token row for the user.  Does NOT inspect `token_hash` —
/// this is safe for building rate-limit identity keys without validating or
/// consuming the submitted proof.
pub async fn find_active_token_identity_pg(
    pool: &PgPool,
    user_id: Uuid,
) -> AppResult<Option<Uuid>> {
    sqlx::query_scalar::<_, Uuid>(
        "SELECT id FROM password_reset_tokens \
         WHERE user_id = $1 \
           AND used_at IS NULL \
           AND expires_at > NOW() \
         ORDER BY created_at DESC \
         LIMIT 1",
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await
    .map_err(AppError::from)
}

pub async fn mark_token_used_pg(
    executor: impl Executor<'_, Database = sqlx::Postgres>,
    id: Uuid,
) -> AppResult<()> {
    sqlx::query("UPDATE password_reset_tokens SET used_at = NOW() WHERE id = $1")
        .bind(id)
        .execute(executor)
        .await
        .map_err(AppError::from)?;
    Ok(())
}

pub async fn mark_all_tokens_for_user_used_pg(
    executor: impl Executor<'_, Database = sqlx::Postgres>,
    user_id: Uuid,
) -> AppResult<()> {
    sqlx::query(
        "UPDATE password_reset_tokens SET used_at = NOW() WHERE user_id = $1 AND used_at IS NULL",
    )
    .bind(user_id)
    .execute(executor)
    .await
    .map_err(AppError::from)?;
    Ok(())
}

pub async fn delete_reset_token_pg(pool: &PgPool, id: Uuid) -> AppResult<()> {
    sqlx::query("DELETE FROM password_reset_tokens WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await
        .map_err(AppError::from)?;
    Ok(())
}

pub async fn invalidate_other_reset_tokens_pg(
    pool: &PgPool,
    user_id: Uuid,
    keep_id: Uuid,
) -> AppResult<()> {
    sqlx::query(
        "UPDATE password_reset_tokens \
         SET used_at = NOW() \
         WHERE user_id = $1 AND id <> $2 AND used_at IS NULL",
    )
    .bind(user_id)
    .bind(keep_id)
    .execute(pool)
    .await
    .map_err(AppError::from)?;
    Ok(())
}

// ── Redis storage ───────────────────────────────────────────────

pub async fn store_reset_token_redis(
    redis: &mut RedisClient,
    user_id: Uuid,
    token_hash: &str,
    ttl_minutes: i64,
) -> AppResult<()> {
    let key = reset_token_key(user_id);
    crate::common::redis::set_ex(redis, &key, token_hash, (ttl_minutes * 60) as u64)
        .await
        .map_err(|e| AppError::Internal(format!("redis setex error: {e}")))?;
    Ok(())
}

pub async fn find_valid_token_redis(
    redis: &mut RedisClient,
    user_id: Uuid,
    token_hash: &str,
) -> AppResult<bool> {
    let key = reset_token_key(user_id);
    let stored = crate::common::redis::get(redis, &key)
        .await
        .map_err(|e| AppError::Internal(format!("redis get error: {e}")))?;
    match stored {
        Some(hash) => Ok(hash == token_hash),
        None => Ok(false),
    }
}

pub async fn delete_reset_token_redis(redis: &mut RedisClient, user_id: Uuid) -> AppResult<()> {
    let key = reset_token_key(user_id);
    crate::common::redis::del(redis, &key)
        .await
        .map_err(|e| AppError::Internal(format!("redis del error: {e}")))?;
    Ok(())
}

fn reset_token_key(user_id: Uuid) -> String {
    format!("password_reset:{}", user_id)
}
