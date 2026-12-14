use chrono::{DateTime, Utc};
use sqlx::PgPool;
use uuid::Uuid;

use crate::common::errors::{AppError, AppResult};

#[derive(Debug, sqlx::FromRow)]
pub struct EmailVerificationTokenRow {
    pub id: Uuid,
    pub user_id: Uuid,
    pub token_hash: String,
    pub generation: i64,
    pub expires_at: DateTime<Utc>,
    pub used_at: Option<DateTime<Utc>>,
    pub failed_attempts: i32,
    pub locked_until: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

/// Shared resend cooldown: true when any verification token was created within
/// the last 180 seconds or a registration or administrative delivery is pending
/// PostgreSQL's clock is the source of truth.
pub async fn resend_cooldown_active(
    executor: impl sqlx::Executor<'_, Database = sqlx::Postgres>,
    user_id: Uuid,
) -> AppResult<bool> {
    sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (
             SELECT 1
             FROM email_verification_tokens
             WHERE user_id = $1
               AND created_at > NOW() - INTERVAL '180 seconds'
         )
         OR EXISTS (
             SELECT 1
             FROM email_outbox
             WHERE user_id = $1
               AND state IN ('pending', 'processing', 'retry')
         ) OR EXISTS (SELECT 1 FROM administrative_email_intents i JOIN email_verification_tokens t ON t.id=i.verification_token_id WHERE i.target_user_id=$1 AND i.kind='email_verification' AND i.state IN ('pending','dispatching','retry_pending','dispatch_unknown') AND t.expires_at>clock_timestamp())",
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
    generation: i64,
) -> AppResult<Uuid> {
    sqlx::query_scalar::<_, Uuid>(
        "INSERT INTO email_verification_tokens \
             (user_id, token_hash, generation, expires_at) \
         VALUES ($1, $2, $3, NOW() + INTERVAL '15 minutes') \
         RETURNING id",
    )
    .bind(user_id)
    .bind(token_hash)
    .bind(generation)
    .fetch_one(executor)
    .await
    .map_err(AppError::from)
}

/// Reserves a direct resend token from verification lookup until delivery is confirmed
/// Matching `used_at` and `created_at` values distinguish this reservation from a used token
pub async fn insert_pending_delivery_token(
    executor: impl sqlx::Executor<'_, Database = sqlx::Postgres>,
    user_id: Uuid,
    token_hash: &str,
    generation: i64,
) -> AppResult<Uuid> {
    sqlx::query_scalar::<_, Uuid>(
        "INSERT INTO email_verification_tokens \
             (user_id, token_hash, generation, expires_at, used_at) \
         VALUES ($1, $2, $3, NOW() + INTERVAL '15 minutes', NOW()) \
         RETURNING id",
    )
    .bind(user_id)
    .bind(token_hash)
    .bind(generation)
    .fetch_one(executor)
    .await
    .map_err(AppError::from)
}

/// Allocates the next verification generation for a user.
///
/// Callers hold the existing user-row `FOR UPDATE` lock before invoking this
/// helper. The UPDATE is deliberately the shared allocation path for every
/// verification origin.
pub async fn allocate_generation(
    executor: impl sqlx::Executor<'_, Database = sqlx::Postgres>,
    user_id: Uuid,
) -> AppResult<i64> {
    sqlx::query_scalar::<_, i64>(
        "UPDATE users
         SET email_verification_generation = email_verification_generation + 1,
             updated_at = NOW()
         WHERE id = $1
         RETURNING email_verification_generation",
    )
    .bind(user_id)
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

/// Finalizes a directly-sent token after delivery.
///
/// The user row is the serialization point shared with resend allocation and
/// verification. A confirmed send retires only older generations, never a
/// newer generation that may still be awaiting delivery.
pub async fn finalize_token_delivery(
    pool: &PgPool,
    user_id: Uuid,
    token_id: Uuid,
) -> AppResult<()> {
    let generation = sqlx::query_scalar::<_, i64>(
        "SELECT generation FROM email_verification_tokens WHERE id = $1 AND user_id = $2",
    )
    .bind(token_id)
    .bind(user_id)
    .fetch_optional(pool)
    .await
    .map_err(AppError::from)?;

    if let Some(generation) = generation {
        finalize_token_delivery_for_generation(pool, user_id, token_id, generation).await?;
    }

    Ok(())
}

/// Finalizes only the exact generation whose SMTP acceptance was confirmed
/// Repeated database attempts never resend the email
pub async fn finalize_token_delivery_for_generation(
    pool: &PgPool,
    user_id: Uuid,
    token_id: Uuid,
    expected_generation: i64,
) -> AppResult<()> {
    const MAX_ATTEMPTS: u8 = 3;

    for attempt in 0..MAX_ATTEMPTS {
        match finalize_token_delivery_attempt(pool, user_id, token_id, expected_generation).await {
            Ok(()) => return Ok(()),
            Err(error) if attempt + 1 < MAX_ATTEMPTS && retryable_finalization_error(&error) => {
                let delay = std::time::Duration::from_millis(10_u64 << attempt);
                tracing::warn!(
                    attempt = attempt + 1,
                    "email verification token finalization failed; retrying database operation"
                );
                tokio::time::sleep(delay).await;
            }
            Err(error) => return Err(AppError::from(error)),
        }
    }

    unreachable!("the bounded finalization loop returns on every attempt")
}

async fn finalize_token_delivery_attempt(
    pool: &PgPool,
    user_id: Uuid,
    token_id: Uuid,
    expected_generation: i64,
) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;

    let user_verified = sqlx::query_scalar::<_, bool>(
        "SELECT email_verified_at IS NOT NULL
         FROM users
         WHERE id = $1
         FOR UPDATE",
    )
    .bind(user_id)
    .fetch_one(&mut *tx)
    .await?;

    if user_verified {
        tx.commit().await?;
        return Ok(());
    }

    let current = sqlx::query_as::<_, (i64, DateTime<Utc>, Option<DateTime<Utc>>, DateTime<Utc>)>(
        "SELECT generation, expires_at, used_at, created_at
         FROM email_verification_tokens
         WHERE id = $1 AND user_id = $2
         FOR UPDATE",
    )
    .bind(token_id)
    .bind(user_id)
    .fetch_optional(&mut *tx)
    .await?;

    let Some((generation, expires_at, used_at, created_at)) = current else {
        tx.commit().await?;
        return Ok(());
    };

    if generation != expected_generation {
        tx.commit().await?;
        return Ok(());
    }

    if expires_at <= Utc::now() {
        tx.commit().await?;
        return Ok(());
    }

    if used_at.is_some_and(|used_at| used_at != created_at) {
        tx.commit().await?;
        return Ok(());
    }

    let newer_confirmed_generation = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (
             SELECT 1
             FROM email_verification_tokens AS newer
             WHERE newer.user_id = $1
               AND newer.generation > $2
               AND newer.used_at IS NULL
               AND newer.expires_at > clock_timestamp()
               AND NOT EXISTS (
                   SELECT 1
                   FROM administrative_email_intents AS intent
                   WHERE intent.verification_token_id = newer.id
                     AND intent.state IN (
                         'pending', 'dispatching', 'retry_pending',
                         'dispatch_unknown', 'failed', 'cancelled'
                     )
               )
         )",
    )
    .bind(user_id)
    .bind(generation)
    .fetch_one(&mut *tx)
    .await?;
    if newer_confirmed_generation {
        tx.commit().await?;
        return Ok(());
    }

    let activated = sqlx::query(
        "UPDATE email_verification_tokens
         SET used_at = NULL
         WHERE id = $1
           AND user_id = $2
           AND generation = $3
           AND (used_at IS NULL OR used_at = created_at)
           AND expires_at > clock_timestamp()",
    )
    .bind(token_id)
    .bind(user_id)
    .bind(generation)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if activated != 1 {
        tx.commit().await?;
        return Ok(());
    }

    sqlx::query(
        "UPDATE email_verification_tokens
         SET used_at = NOW()
         WHERE user_id = $1
           AND generation < $2
           AND used_at IS NULL",
    )
    .bind(user_id)
    .bind(generation)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(())
}

fn retryable_finalization_error(error: &sqlx::Error) -> bool {
    match error {
        sqlx::Error::PoolTimedOut | sqlx::Error::Io(_) => true,
        sqlx::Error::Database(database_error) => database_error.code().is_some_and(|code| {
            code.starts_with("08")
                || code.starts_with("40")
                || matches!(code.as_ref(), "55P03" | "57P03")
        }),
        _ => false,
    }
}

/// Loads the latest active (unused, unexpired) token for a user, locking
/// the row with `FOR UPDATE` so concurrent verify requests serialize.
pub async fn find_latest_active_for_update(
    executor: impl sqlx::Executor<'_, Database = sqlx::Postgres>,
    user_id: Uuid,
) -> AppResult<Option<EmailVerificationTokenRow>> {
    sqlx::query_as::<_, EmailVerificationTokenRow>(
        "SELECT id, user_id, token_hash, generation, expires_at, used_at, \
                failed_attempts, locked_until, created_at \
         FROM email_verification_tokens \
         WHERE user_id = $1 AND used_at IS NULL AND expires_at > NOW() \
           AND NOT EXISTS(SELECT 1 FROM administrative_email_intents i WHERE i.verification_token_id=email_verification_tokens.id AND i.state IN ('pending','dispatching','retry_pending','failed','cancelled')) \
           AND NOT (
               EXISTS (
                   SELECT 1 FROM administrative_email_intents unresolved_intent \
                   WHERE unresolved_intent.verification_token_id = email_verification_tokens.id \
                     AND unresolved_intent.state = 'dispatch_unknown' \
                     AND unresolved_intent.token_finalized_at IS NULL
               )
               AND EXISTS (
                   SELECT 1 FROM email_verification_tokens older_token \
                   WHERE older_token.user_id = email_verification_tokens.user_id \
                     AND older_token.generation < email_verification_tokens.generation \
                     AND older_token.used_at IS NULL \
                     AND older_token.expires_at > NOW() \
                     AND NOT EXISTS (
                         SELECT 1 FROM administrative_email_intents older_intent \
                         WHERE older_intent.verification_token_id = older_token.id \
                           AND older_intent.state IN ('pending','dispatching','retry_pending','failed','cancelled')
                     )
               )
           ) \
         ORDER BY generation DESC \
         LIMIT 1 \
         FOR UPDATE",
    )
    .bind(user_id)
    .fetch_optional(executor)
    .await
    .map_err(AppError::from)
}

/// Loads one exact active generation and locks it for consumption.
pub async fn find_active_for_update(
    executor: impl sqlx::Executor<'_, Database = sqlx::Postgres>,
    user_id: Uuid,
    token_id: Uuid,
    generation: i64,
) -> AppResult<Option<EmailVerificationTokenRow>> {
    sqlx::query_as::<_, EmailVerificationTokenRow>(
        "SELECT id, user_id, token_hash, generation, expires_at, used_at, \
                failed_attempts, locked_until, created_at \
         FROM email_verification_tokens \
         WHERE id = $1
           AND user_id = $2
           AND generation = $3
           AND used_at IS NULL
           AND expires_at > NOW() \
         FOR UPDATE",
    )
    .bind(token_id)
    .bind(user_id)
    .bind(generation)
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

/// Keeps prior codes usable while an administrative submission remains unresolved
pub(crate) async fn find_matching_during_administrative_dispatch(
    connection: &mut sqlx::PgConnection,
    user_id: Uuid,
    exact_hash: &str,
    lowercase_hash: Option<&str>,
    cutover: Option<DateTime<Utc>>,
) -> AppResult<Option<EmailVerificationTokenRow>> {
    Ok(sqlx::query_as::<_, EmailVerificationTokenRow>(
        "SELECT t.id,t.user_id,t.token_hash,t.generation,t.expires_at,t.used_at,t.failed_attempts,t.locked_until,t.created_at FROM email_verification_tokens t \
         WHERE t.user_id=$1 AND t.used_at IS NULL AND t.expires_at>clock_timestamp() \
         AND (t.token_hash=$2 OR (t.token_hash=$3 AND t.created_at >= $4)) \
         AND EXISTS(SELECT 1 FROM administrative_email_intents a WHERE a.target_user_id=$1 AND a.kind='email_verification' AND a.token_finalized_at IS NULL AND a.state IN ('pending','dispatching','retry_pending','dispatch_unknown','submitted')) \
         AND NOT EXISTS(SELECT 1 FROM administrative_email_intents a WHERE a.verification_token_id=t.id AND a.state IN ('pending','dispatching','retry_pending','failed','cancelled')) \
         ORDER BY t.generation DESC LIMIT 1 FOR UPDATE OF t"
    ).bind(user_id).bind(exact_hash).bind(lowercase_hash).bind(cutover).fetch_optional(connection).await?)
}

/// An unresolved administrative generation cannot bypass an existing code lock
pub(crate) async fn administrative_dispatch_code_locked(
    connection: &mut sqlx::PgConnection,
    user_id: Uuid,
) -> AppResult<bool> {
    Ok(sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM administrative_email_intents a WHERE a.target_user_id=$1 AND a.kind='email_verification' AND a.token_finalized_at IS NULL AND a.state IN ('pending','dispatching','retry_pending','dispatch_unknown','submitted')) AND EXISTS(SELECT 1 FROM email_verification_tokens t WHERE t.user_id=$1 AND t.used_at IS NULL AND t.expires_at>clock_timestamp() AND t.locked_until>clock_timestamp())").bind(user_id).fetch_one(connection).await?)
}
