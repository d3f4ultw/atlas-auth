use chrono::{DateTime, Utc};
use sqlx::PgPool;
use uuid::Uuid;

use crate::common::errors::{AppError, AppResult};

// ---------------------------------------------------------------------------
// Row types
// ---------------------------------------------------------------------------

/// Row from `two_factor_pending` — a TOTP secret held while the user confirms
/// enrollment (not yet committed to `users.totp_secret_encrypted`).
#[derive(Debug, sqlx::FromRow)]
pub struct PendingSecretRow {
    pub user_id: Uuid,
    pub secret_encrypted: String,
    pub expires_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
}

/// Row from `recovery_codes` — a single one-time-use code hash.
///
/// `used_by_ip` is stored as `INET` in Postgres; SELECT queries cast it via
/// `used_by_ip::TEXT AS used_by_ip` so the Rust field stays a plain `String`.
#[derive(Debug, sqlx::FromRow)]
pub struct RecoveryCodeHashRow {
    pub id: Uuid,
    pub code_hash: String,
    pub used_at: Option<DateTime<Utc>>,
    pub used_by_ip: Option<String>,
}

/// Row from `auth_challenges` — a step-up challenge issued during a
/// sensitive operation (login, disable 2FA, etc.).
#[derive(Debug, sqlx::FromRow)]
pub struct ChallengeRow {
    pub id: Uuid,
    pub user_id: Uuid,
    pub challenge_type: String,
    pub failed_attempts: i32,
    pub expires_at: DateTime<Utc>,
    pub used_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

// ---------------------------------------------------------------------------
// two_factor_pending
// ---------------------------------------------------------------------------

/// Insert or overwrite a pending TOTP secret for a user.
///
/// If the user already has a pending enrollment, the existing row is updated
/// in-place (new secret + expiry). Otherwise a new row is inserted.
pub async fn upsert_pending_secret(
    pool: &PgPool,
    user_id: Uuid,
    secret_encrypted: &str,
    expires_at: DateTime<Utc>,
) -> AppResult<()> {
    sqlx::query(
        "INSERT INTO two_factor_pending (user_id, secret_encrypted, expires_at) \
         VALUES ($1, $2, $3) \
         ON CONFLICT (user_id) DO UPDATE \
           SET secret_encrypted = EXCLUDED.secret_encrypted, \
               expires_at       = EXCLUDED.expires_at",
    )
    .bind(user_id)
    .bind(secret_encrypted)
    .bind(expires_at)
    .execute(pool)
    .await
    .map_err(AppError::from)?;
    Ok(())
}

/// Look up a non-expired pending secret for the given user.
pub async fn find_pending_secret(
    pool: &PgPool,
    user_id: Uuid,
) -> AppResult<Option<PendingSecretRow>> {
    sqlx::query_as::<_, PendingSecretRow>(
        "SELECT user_id, secret_encrypted, expires_at, created_at \
         FROM two_factor_pending \
         WHERE user_id = $1 AND expires_at > NOW()",
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await
    .map_err(AppError::from)
}

/// Remove a user's pending TOTP enrollment row (after confirm, cancel, or
/// expiry sweep).
pub async fn delete_pending_secret(pool: &PgPool, user_id: Uuid) -> AppResult<()> {
    sqlx::query("DELETE FROM two_factor_pending WHERE user_id = $1")
        .bind(user_id)
        .execute(pool)
        .await
        .map_err(AppError::from)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// recovery_codes
// ---------------------------------------------------------------------------

/// Batch-insert recovery-code hashes for a user (typically 8 codes).
///
/// Each row receives a fresh UUID via `gen_random_uuid()` inside a single
/// multi-row INSERT … SELECT FROM UNNEST.
pub async fn insert_recovery_codes(
    pool: &PgPool,
    user_id: Uuid,
    code_hashes: &[String],
) -> AppResult<()> {
    sqlx::query(
        "INSERT INTO recovery_codes (id, user_id, code_hash) \
         SELECT gen_random_uuid(), $1, h \
         FROM UNNEST($2::text[]) AS h",
    )
    .bind(user_id)
    .bind(code_hashes)
    .execute(pool)
    .await
    .map_err(AppError::from)?;
    Ok(())
}

/// Locate an unused recovery code for a user by its SHA-256 hash.
///
/// Returns the row so the caller can mark it used via
/// `mark_recovery_code_used`.
pub async fn find_usable_recovery_code<'c, E>(
    executor: E,
    user_id: Uuid,
    code_hash: &str,
) -> AppResult<Option<RecoveryCodeHashRow>>
where
    E: sqlx::Executor<'c, Database = sqlx::Postgres>,
{
    sqlx::query_as::<_, RecoveryCodeHashRow>(
        "SELECT id, code_hash, used_at, used_by_ip::TEXT AS used_by_ip \
         FROM recovery_codes \
         WHERE user_id = $1 AND code_hash = $2 AND used_at IS NULL \
         LIMIT 1",
    )
    .bind(user_id)
    .bind(code_hash)
    .fetch_optional(executor)
    .await
    .map_err(AppError::from)
}

/// Mark a recovery code as consumed, recording the client IP address.
pub async fn mark_recovery_code_used<'c, E>(
    executor: E,
    id: Uuid,
    ip_address: &str,
) -> AppResult<()>
where
    E: sqlx::Executor<'c, Database = sqlx::Postgres>,
{
    sqlx::query(
        "UPDATE recovery_codes SET used_at = NOW(), used_by_ip = CAST($2 AS inet) \
         WHERE id = $1",
    )
    .bind(id)
    .bind(ip_address)
    .execute(executor)
    .await
    .map_err(AppError::from)?;
    Ok(())
}

/// Delete every recovery code belonging to a user (used when TOTP is disabled
/// or codes are regenerated).
pub async fn delete_recovery_codes_for_user(pool: &PgPool, user_id: Uuid) -> AppResult<()> {
    sqlx::query("DELETE FROM recovery_codes WHERE user_id = $1")
        .bind(user_id)
        .execute(pool)
        .await
        .map_err(AppError::from)?;
    Ok(())
}

/// Count how many recovery codes are still unused for the given user.
pub async fn count_recovery_codes_for_user(pool: &PgPool, user_id: Uuid) -> AppResult<i64> {
    sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*)::BIGINT \
         FROM recovery_codes \
         WHERE user_id = $1 AND used_at IS NULL",
    )
    .bind(user_id)
    .fetch_one(pool)
    .await
    .map_err(AppError::from)
}

// ---------------------------------------------------------------------------
// auth_challenges
// ---------------------------------------------------------------------------

/// Create a new step-up challenge and return the full row.
pub async fn create_challenge(
    pool: &PgPool,
    user_id: Uuid,
    challenge_type: &str,
    expires_at: DateTime<Utc>,
) -> AppResult<ChallengeRow> {
    sqlx::query_as::<_, ChallengeRow>(
        "INSERT INTO auth_challenges (id, user_id, challenge_type, expires_at) \
         VALUES ($1, $2, $3, $4) \
         RETURNING id, user_id, challenge_type, failed_attempts, \
                   expires_at, used_at, created_at",
    )
    .bind(Uuid::new_v4())
    .bind(user_id)
    .bind(challenge_type)
    .bind(expires_at)
    .fetch_one(pool)
    .await
    .map_err(AppError::from)
}

/// Fetch a challenge that is still valid (not expired, not yet consumed).
pub async fn find_valid_challenge<'c, E>(
    executor: E,
    challenge_id: Uuid,
) -> AppResult<Option<ChallengeRow>>
where
    E: sqlx::Executor<'c, Database = sqlx::Postgres>,
{
    sqlx::query_as::<_, ChallengeRow>(
        "SELECT id, user_id, challenge_type, failed_attempts, \
                expires_at, used_at, created_at \
         FROM auth_challenges \
         WHERE id = $1 AND expires_at > NOW() AND used_at IS NULL",
    )
    .bind(challenge_id)
    .fetch_optional(executor)
    .await
    .map_err(AppError::from)
}

/// Mark a challenge as successfully completed.  Returns `true` if the row
/// was updated, `false` if it was already consumed or locked.
pub async fn mark_challenge_used<'c, E>(executor: E, challenge_id: Uuid) -> AppResult<bool>
where
    E: sqlx::Executor<'c, Database = sqlx::Postgres>,
{
    let result =
        sqlx::query("UPDATE auth_challenges SET used_at = NOW() WHERE id = $1 AND used_at IS NULL")
            .bind(challenge_id)
            .execute(executor)
            .await
            .map_err(AppError::from)?;
    Ok(result.rows_affected() > 0)
}

/// Atomically bump the failed-attempt counter (tracked for audit; rate-limiting is out of scope for this phase).
pub async fn increment_challenge_failed_attempts<'c, E>(
    executor: E,
    challenge_id: Uuid,
) -> AppResult<()>
where
    E: sqlx::Executor<'c, Database = sqlx::Postgres>,
{
    sqlx::query(
        "UPDATE auth_challenges SET failed_attempts = failed_attempts + 1 \
         WHERE id = $1",
    )
    .bind(challenge_id)
    .execute(executor)
    .await
    .map_err(AppError::from)?;
    Ok(())
}

/// Remove a challenge row entirely (cleanup after expiry / abuse).
pub async fn delete_challenge(pool: &PgPool, challenge_id: Uuid) -> AppResult<()> {
    sqlx::query("DELETE FROM auth_challenges WHERE id = $1")
        .bind(challenge_id)
        .execute(pool)
        .await
        .map_err(AppError::from)?;
    Ok(())
}

/// Find a challenge by its ID — simple SELECT, no mutation and no
/// validity filtering (expiry / consumption checks are done by the caller).
pub async fn find_challenge_by_id(
    pool: &PgPool,
    challenge_id: Uuid,
) -> AppResult<Option<ChallengeRow>> {
    sqlx::query_as::<_, ChallengeRow>(
        "SELECT id, user_id, challenge_type, failed_attempts, \
                expires_at, used_at, created_at \
         FROM auth_challenges \
         WHERE id = $1",
    )
    .bind(challenge_id)
    .fetch_optional(pool)
    .await
    .map_err(AppError::from)
}

// ---------------------------------------------------------------------------
// users TOTP fields
// ---------------------------------------------------------------------------

/// Persist the confirmed TOTP secret on the user record and mark 2FA as
/// active (`totp_enabled_at = NOW()`).
pub async fn set_user_totp_enabled(
    pool: &PgPool,
    user_id: Uuid,
    encrypted_secret: &str,
) -> AppResult<()> {
    sqlx::query(
        "UPDATE users \
         SET totp_secret_encrypted = $1, \
             totp_enabled_at      = NOW() \
         WHERE id = $2",
    )
    .bind(encrypted_secret)
    .bind(user_id)
    .execute(pool)
    .await
    .map_err(AppError::from)?;
    Ok(())
}

/// Completely remove TOTP from a user (disable 2FA).
pub async fn clear_user_totp(pool: &PgPool, user_id: Uuid) -> AppResult<()> {
    sqlx::query(
        "UPDATE users \
         SET totp_secret_encrypted = NULL, \
             totp_enabled_at      = NULL \
         WHERE id = $1",
    )
    .bind(user_id)
    .execute(pool)
    .await
    .map_err(AppError::from)?;
    Ok(())
}

/// Return `(secret_encrypted, enabled_at)` for a user who has 2FA active,
/// or `None` if 2FA is not enabled.
pub async fn get_user_totp_status(
    pool: &PgPool,
    user_id: Uuid,
) -> AppResult<Option<(String, DateTime<Utc>)>> {
    sqlx::query_as::<_, (String, DateTime<Utc>)>(
        "SELECT totp_secret_encrypted, totp_enabled_at \
         FROM users \
         WHERE id = $1 AND totp_enabled_at IS NOT NULL",
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await
    .map_err(AppError::from)
}
