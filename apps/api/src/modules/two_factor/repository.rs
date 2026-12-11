use chrono::{DateTime, Utc};
use sqlx::{Executor, PgConnection, PgPool};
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

/// Server-side state for a sensitive profile action. The challenge id is an
/// opaque handle kept in an HttpOnly BFF cookie; no submitted credential is
/// stored in this row.
#[derive(sqlx::FromRow)]
pub struct SensitiveReauthChallengeRow {
    pub id: Uuid,
    pub user_id: Uuid,
    pub session_id: Uuid,
    pub action: String,
    pub password_required: bool,
    pub password_verified_at: Option<DateTime<Utc>>,
    pub password_proof_source_challenge_id: Option<Uuid>,
    pub proof_method: String,
    pub proof_verified_at: Option<DateTime<Utc>>,
    pub proof_source_challenge_id: Option<Uuid>,
    pub expires_at: DateTime<Utc>,
    pub visit_expires_at: Option<DateTime<Utc>>,
    pub access_granted_at: Option<DateTime<Utc>>,
    pub factor_recovery_code_id: Option<Uuid>,
    pub used_at: Option<DateTime<Utc>>,
    pub failed_attempts: i32,
    pub created_at: DateTime<Utc>,
}

// ---------------------------------------------------------------------------
// two_factor_pending
// ---------------------------------------------------------------------------

/// Insert or overwrite a pending TOTP secret only while TOTP is disabled.
///
/// If the user already has a pending enrollment, the existing row is updated
/// in-place (new secret + expiry). Otherwise a new row is inserted. The
/// `users.totp_enabled_at IS NULL` predicate is part of the same statement so
/// an enabled authenticator cannot be replaced by starting enrollment.
pub async fn upsert_pending_secret<'c, E>(
    executor: E,
    user_id: Uuid,
    secret_encrypted: &str,
    expires_at: DateTime<Utc>,
) -> AppResult<()>
where
    E: Executor<'c, Database = sqlx::Postgres>,
{
    let result = sqlx::query(
        "INSERT INTO two_factor_pending (user_id, secret_encrypted, expires_at) \
         SELECT $1, $2, $3 \
         WHERE EXISTS (\
             SELECT 1 FROM users \
             WHERE id = $1 AND totp_enabled_at IS NULL\
         ) \
         ON CONFLICT (user_id) DO UPDATE \
           SET secret_encrypted = EXCLUDED.secret_encrypted, \
               expires_at       = EXCLUDED.expires_at",
    )
    .bind(user_id)
    .bind(secret_encrypted)
    .bind(expires_at)
    .execute(executor)
    .await
    .map_err(AppError::from)?;

    if result.rows_affected() == 0 {
        return Err(AppError::Validation(
            "TOTP is already enabled; disable it with re-authentication before enrolling a new authenticator".into(),
        ));
    }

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

/// Lock and load the current non-expired pending secret for a user.
///
/// This helper is authoritative for enrollment confirmation. Callers must use
/// it inside the transaction that already owns the user's row lock so a setup
/// restart cannot replace the row between validation and finalization.
pub async fn find_pending_secret_for_update<'c, E>(
    executor: E,
    user_id: Uuid,
) -> AppResult<Option<PendingSecretRow>>
where
    E: Executor<'c, Database = sqlx::Postgres>,
{
    sqlx::query_as::<_, PendingSecretRow>(
        "SELECT user_id, secret_encrypted, expires_at, created_at \
         FROM two_factor_pending \
         WHERE user_id = $1 AND expires_at > clock_timestamp() \
         FOR UPDATE",
    )
    .bind(user_id)
    .fetch_optional(executor)
    .await
    .map_err(AppError::from)
}

/// Remove a user's pending TOTP enrollment row (after confirm, cancel, or
/// expiry sweep).
pub async fn delete_pending_secret<'c, E>(executor: E, user_id: Uuid) -> AppResult<()>
where
    E: Executor<'c, Database = sqlx::Postgres>,
{
    sqlx::query("DELETE FROM two_factor_pending WHERE user_id = $1")
        .bind(user_id)
        .execute(executor)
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
pub async fn insert_recovery_codes<'c, E>(
    executor: E,
    user_id: Uuid,
    code_hashes: &[String],
) -> AppResult<()>
where
    E: Executor<'c, Database = sqlx::Postgres>,
{
    sqlx::query(
        "INSERT INTO recovery_codes (id, user_id, code_hash) \
         SELECT gen_random_uuid(), $1, h \
         FROM UNNEST($2::text[]) AS h",
    )
    .bind(user_id)
    .bind(code_hashes)
    .execute(executor)
    .await
    .map_err(AppError::from)?;
    Ok(())
}

/// Locate an unused recovery code for a user by its SHA-256 hash.
///
/// Returns the row so the caller can conditionally consume it with consume_recovery_code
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

/// Delete every recovery code belonging to a user (used when TOTP is disabled
/// or codes are regenerated).
pub async fn delete_recovery_codes_for_user<'c, E>(executor: E, user_id: Uuid) -> AppResult<()>
where
    E: Executor<'c, Database = sqlx::Postgres>,
{
    sqlx::query("DELETE FROM recovery_codes WHERE user_id = $1")
        .bind(user_id)
        .execute(executor)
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
pub async fn create_challenge<'c, E>(
    executor: E,
    user_id: Uuid,
    challenge_type: &str,
    expires_at: DateTime<Utc>,
) -> AppResult<ChallengeRow>
where
    E: Executor<'c, Database = sqlx::Postgres>,
{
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
    .fetch_one(executor)
    .await
    .map_err(AppError::from)
}

/// Bind a just-verified primary proof to its own newly created challenge
pub(crate) async fn record_challenge_primary_authentication<'c, E>(
    executor: E,
    challenge_id: Uuid,
    user_id: Uuid,
    method: &str,
    verified_at: DateTime<Utc>,
    security_epoch: i64,
) -> AppResult<()>
where
    E: Executor<'c, Database = sqlx::Postgres>,
{
    let result = sqlx::query(
        "UPDATE auth_challenges SET primary_authentication_method = $3, \
             primary_authentication_verified_at = $4, administrative_security_epoch = $5 \
         WHERE id = $1 AND user_id = $2 AND used_at IS NULL \
           AND challenge_type IN ('totp', 'email_verification_login')",
    )
    .bind(challenge_id)
    .bind(user_id)
    .bind(method)
    .bind(verified_at)
    .bind(security_epoch)
    .execute(executor)
    .await?;
    if result.rows_affected() != 1 {
        return Err(AppError::Internal(
            "challenge authentication binding failed".into(),
        ));
    }
    Ok(())
}

pub(crate) async fn challenge_primary_authentication<'c, E>(
    executor: E,
    challenge_id: Uuid,
    user_id: Uuid,
) -> AppResult<Option<(Option<String>, Option<DateTime<Utc>>, Option<i64>)>>
where
    E: Executor<'c, Database = sqlx::Postgres>,
{
    sqlx::query_as(
        "SELECT primary_authentication_method, primary_authentication_verified_at, \
                administrative_security_epoch FROM auth_challenges WHERE id = $1 AND user_id = $2",
    )
    .bind(challenge_id)
    .bind(user_id)
    .fetch_optional(executor)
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

/// Fetch the exact challenge row while holding its row lock.
///
/// Callers must use this helper inside an active PostgreSQL transaction and
/// perform validity checks after the lock is acquired.
pub async fn find_challenge_by_id_for_update<'c, E>(
    executor: E,
    challenge_id: Uuid,
) -> AppResult<Option<ChallengeRow>>
where
    E: Executor<'c, Database = sqlx::Postgres>,
{
    sqlx::query_as::<_, ChallengeRow>(
        "SELECT id, user_id, challenge_type, failed_attempts, \
                expires_at, used_at, created_at \
         FROM auth_challenges \
         WHERE id = $1 \
         FOR UPDATE",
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

/// Atomically consume an unused recovery code and record the client IP
/// Callers accept the proof only when this conditional update changes one row
pub async fn consume_recovery_code<'c, E>(
    executor: E,
    id: Uuid,
    ip_address: &str,
) -> AppResult<bool>
where
    E: Executor<'c, Database = sqlx::Postgres>,
{
    let result = sqlx::query(
        "UPDATE recovery_codes SET used_at = NOW(), used_by_ip = CAST($2 AS inet) \
         WHERE id = $1 AND used_at IS NULL",
    )
    .bind(id)
    .bind(ip_address)
    .execute(executor)
    .await
    .map_err(AppError::from)?;
    Ok(result.rows_affected() > 0)
}

// ---------------------------------------------------------------------------
// sensitive_reauth_challenges
// ---------------------------------------------------------------------------

/// Invalidate older challenges for this exact user/session/action before a
/// new modal flow starts. The caller owns the transaction when this operation
/// must be paired with insertion of the replacement row.
pub async fn invalidate_sensitive_reauth_challenges<'c, E>(
    executor: E,
    user_id: Uuid,
    session_id: Uuid,
    action: &str,
) -> AppResult<()>
where
    E: Executor<'c, Database = sqlx::Postgres>,
{
    sqlx::query(
        "UPDATE sensitive_reauth_challenges SET used_at = NOW() \
         WHERE user_id = $1 AND session_id = $2 AND action = $3 AND used_at IS NULL",
    )
    .bind(user_id)
    .bind(session_id)
    .bind(action)
    .execute(executor)
    .await
    .map_err(AppError::from)?;
    Ok(())
}

pub async fn create_sensitive_reauth_challenge<'c, E>(
    executor: E,
    user_id: Uuid,
    session_id: Uuid,
    action: &str,
    password_required: bool,
    password_verified_at: Option<DateTime<Utc>>,
    password_proof_source_challenge_id: Option<Uuid>,
    proof_method: &str,
    proof_verified_at: Option<DateTime<Utc>>,
    proof_source_challenge_id: Option<Uuid>,
    expires_at: DateTime<Utc>,
) -> AppResult<Uuid>
where
    E: Executor<'c, Database = sqlx::Postgres>,
{
    sqlx::query_scalar(
        "INSERT INTO sensitive_reauth_challenges \
         (user_id, session_id, action, password_required, password_verified_at, \
          password_proof_source_challenge_id, proof_method, proof_verified_at, \
          proof_source_challenge_id, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING id",
    )
    .bind(user_id)
    .bind(session_id)
    .bind(action)
    .bind(password_required)
    .bind(password_verified_at)
    .bind(password_proof_source_challenge_id)
    .bind(proof_method)
    .bind(proof_verified_at)
    .bind(proof_source_challenge_id)
    .bind(expires_at)
    .fetch_one(executor)
    .await
    .map_err(AppError::from)
}

/// Create the active management visit after a successful sensitive Google
/// OIDC proof. The action and proof method are fixed in this helper; callers
/// cannot turn provider proof into another sensitive capability.
pub async fn create_google_oidc_access_grant(
    executor: &mut PgConnection,
    user_id: Uuid,
    session_id: Uuid,
    proof_verified_at: DateTime<Utc>,
    visit_expires_at: DateTime<Utc>,
) -> AppResult<Uuid> {
    invalidate_sensitive_reauth_challenges(
        &mut *executor,
        user_id,
        session_id,
        "access_two_factor_management",
    )
    .await?;

    sqlx::query_scalar(
        "INSERT INTO sensitive_reauth_challenges \
         (user_id, session_id, action, password_required, password_verified_at, \
          password_proof_source_challenge_id, proof_method, proof_verified_at, \
          proof_source_challenge_id, expires_at, visit_expires_at) \
         VALUES ($1, $2, 'access_two_factor_management', FALSE, NULL, NULL, \
                 'google_oidc', $3, NULL, $4, $4) RETURNING id",
    )
    .bind(user_id)
    .bind(session_id)
    .bind(proof_verified_at)
    .bind(visit_expires_at)
    .fetch_one(&mut *executor)
    .await
    .map_err(AppError::from)
}

/// Locate and lock an unused recovery code while a sensitive access grant is
/// being promoted. The lock prevents a concurrent regeneration/consumption
/// from racing the server-side reference that is stored on the grant.
pub async fn find_usable_recovery_code_for_update<'c, E>(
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
         LIMIT 1 FOR UPDATE",
    )
    .bind(user_id)
    .bind(code_hash)
    .fetch_optional(executor)
    .await
    .map_err(AppError::from)
}

/// Verify that a previously referenced recovery code is still unused and
/// belongs to the current user, taking a row lock for final mutation.
pub async fn find_usable_recovery_code_by_id_for_update<'c, E>(
    executor: E,
    id: Uuid,
    user_id: Uuid,
) -> AppResult<bool>
where
    E: sqlx::Executor<'c, Database = sqlx::Postgres>,
{
    let row: Option<(Uuid,)> = sqlx::query_as(
        "SELECT id FROM recovery_codes \
         WHERE id = $1 AND user_id = $2 AND used_at IS NULL \
         FOR UPDATE",
    )
    .bind(id)
    .bind(user_id)
    .fetch_optional(executor)
    .await
    .map_err(AppError::from)?;
    Ok(row.is_some())
}

/// Lock and load a live challenge bound to the current user and session.
/// Action is intentionally not accepted from the request; the finalizer reads
/// it from this row and dispatches the operation server-side.
pub async fn find_sensitive_reauth_for_update<'c, E>(
    executor: E,
    challenge_id: Uuid,
    user_id: Uuid,
    session_id: Uuid,
) -> AppResult<Option<SensitiveReauthChallengeRow>>
where
    E: Executor<'c, Database = sqlx::Postgres>,
{
    sqlx::query_as::<_, SensitiveReauthChallengeRow>(
        "SELECT id, user_id, session_id, action, password_required, \
                password_verified_at, password_proof_source_challenge_id, proof_method, \
                proof_verified_at, proof_source_challenge_id, expires_at, \
                visit_expires_at, access_granted_at, factor_recovery_code_id, used_at, \
                failed_attempts, created_at \
         FROM sensitive_reauth_challenges \
         WHERE id = $1 AND user_id = $2 AND session_id = $3 \
           AND expires_at > NOW() AND used_at IS NULL \
         FOR UPDATE",
    )
    .bind(challenge_id)
    .bind(user_id)
    .bind(session_id)
    .fetch_optional(executor)
    .await
    .map_err(AppError::from)
}

/// Read a live challenge without taking its row lock. The finalizer uses this
/// short pre-read to discover mutation lineage, then locks the source visit
/// before locking the target challenge so its lock order matches mutation
/// challenge creation.
pub async fn find_sensitive_reauth<'c, E>(
    executor: E,
    challenge_id: Uuid,
    user_id: Uuid,
    session_id: Uuid,
) -> AppResult<Option<SensitiveReauthChallengeRow>>
where
    E: Executor<'c, Database = sqlx::Postgres>,
{
    sqlx::query_as::<_, SensitiveReauthChallengeRow>(
        "SELECT id, user_id, session_id, action, password_required, \
                password_verified_at, password_proof_source_challenge_id, proof_method, \
                proof_verified_at, proof_source_challenge_id, expires_at, \
                visit_expires_at, access_granted_at, factor_recovery_code_id, used_at, \
                failed_attempts, created_at \
         FROM sensitive_reauth_challenges \
         WHERE id = $1 AND user_id = $2 AND session_id = $3 \
           AND expires_at > NOW() AND used_at IS NULL",
    )
    .bind(challenge_id)
    .bind(user_id)
    .bind(session_id)
    .fetch_optional(executor)
    .await
    .map_err(AppError::from)
}

/// Lock and load the verified page-access grant that may seed a mutation
/// challenge. The access action is fixed here rather than accepted from the
/// request so a mutation can never reuse a different challenge type.
pub async fn find_verified_sensitive_reauth_access_for_update<'c, E>(
    executor: E,
    challenge_id: Uuid,
    user_id: Uuid,
    session_id: Uuid,
) -> AppResult<Option<SensitiveReauthChallengeRow>>
where
    E: Executor<'c, Database = sqlx::Postgres>,
{
    sqlx::query_as::<_, SensitiveReauthChallengeRow>(
        "SELECT id, user_id, session_id, action, password_required, \
                password_verified_at, password_proof_source_challenge_id, proof_method, \
                proof_verified_at, proof_source_challenge_id, expires_at, \
         visit_expires_at, access_granted_at, factor_recovery_code_id, used_at, \
         failed_attempts, created_at \
         FROM sensitive_reauth_challenges \
         WHERE id = $1 AND user_id = $2 AND session_id = $3 \
           AND action = 'access_two_factor_management' \
           AND proof_method IN ('local_password', 'google_oidc') \
           AND proof_verified_at IS NOT NULL \
           AND visit_expires_at > NOW() AND used_at IS NULL \
         FOR UPDATE",
    )
    .bind(challenge_id)
    .bind(user_id)
    .bind(session_id)
    .fetch_optional(executor)
    .await
    .map_err(AppError::from)
}

/// Check whether the exact current user/session still owns an active,
/// proof-verified Two-Factor management visit. This is intentionally a
/// read-only lookup: route access validation may run more than once during
/// SSR, hydration, or reload without consuming the visit.
pub async fn has_active_sensitive_reauth_visit(
    pool: &PgPool,
    challenge_id: Uuid,
    user_id: Uuid,
    session_id: Uuid,
) -> AppResult<bool> {
    sqlx::query_scalar(
        "SELECT EXISTS (\
            SELECT 1 FROM sensitive_reauth_challenges \
            WHERE id = $1 AND user_id = $2 AND session_id = $3 \
              AND action = 'access_two_factor_management' \
              AND proof_method IN ('local_password', 'google_oidc') \
              AND proof_verified_at IS NOT NULL \
              AND visit_expires_at > NOW() AND used_at IS NULL\
        )",
    )
    .bind(challenge_id)
    .bind(user_id)
    .bind(session_id)
    .fetch_one(pool)
    .await
    .map_err(AppError::from)
}

/// Check the active password-update grant without consuming it. The action,
/// user, session, and live-session predicates are fixed in this query; the
/// caller cannot turn this into a management-visit lookup by supplying an
/// action value.
pub async fn has_active_password_update_access(
    pool: &PgPool,
    challenge_id: Uuid,
    user_id: Uuid,
    session_id: Uuid,
) -> AppResult<bool> {
    sqlx::query_scalar(
        "SELECT EXISTS (\
            SELECT 1 FROM sensitive_reauth_challenges c \
            JOIN sessions s ON s.id = c.session_id \
              AND s.user_id = c.user_id \
              AND s.expires_at > NOW() \
              AND s.revoked_at IS NULL \
            LEFT JOIN recovery_codes r ON r.id = c.factor_recovery_code_id \
              AND r.user_id = c.user_id \
            WHERE c.id = $1 AND c.user_id = $2 AND c.session_id = $3 \
              AND c.action = 'access_password_update' \
              AND c.password_required = FALSE \
              AND c.password_verified_at IS NULL \
              AND c.password_proof_source_challenge_id IS NULL \
              AND c.access_granted_at IS NOT NULL \
              AND c.expires_at > NOW() AND c.used_at IS NULL \
              AND (c.factor_recovery_code_id IS NULL OR (r.id IS NOT NULL AND r.used_at IS NULL))\
        )",
    )
    .bind(challenge_id)
    .bind(user_id)
    .bind(session_id)
    .fetch_one(pool)
    .await
    .map_err(AppError::from)
}

/// Lock an active password-update grant for final mutation. The recovery
/// reference is checked again by the caller inside the same transaction.
pub async fn find_password_update_access_for_update<'c, E>(
    executor: E,
    challenge_id: Uuid,
    user_id: Uuid,
    session_id: Uuid,
) -> AppResult<Option<SensitiveReauthChallengeRow>>
where
    E: Executor<'c, Database = sqlx::Postgres>,
{
    sqlx::query_as::<_, SensitiveReauthChallengeRow>(
        "SELECT c.id, c.user_id, c.session_id, c.action, c.password_required, \
                c.password_verified_at, c.password_proof_source_challenge_id, c.proof_method, \
                c.proof_verified_at, c.proof_source_challenge_id, c.expires_at, \
                c.visit_expires_at, c.access_granted_at, c.factor_recovery_code_id, c.used_at, \
                c.failed_attempts, c.created_at \
         FROM sensitive_reauth_challenges c \
         JOIN sessions s ON s.id = c.session_id \
           AND s.user_id = c.user_id \
           AND s.expires_at > NOW() AND s.revoked_at IS NULL \
         WHERE c.id = $1 AND c.user_id = $2 AND c.session_id = $3 \
           AND c.action = 'access_password_update' \
           AND c.password_required = FALSE \
           AND c.password_verified_at IS NULL \
           AND c.password_proof_source_challenge_id IS NULL \
           AND c.access_granted_at IS NOT NULL \
           AND c.expires_at > NOW() AND c.used_at IS NULL \
         FOR UPDATE",
    )
    .bind(challenge_id)
    .bind(user_id)
    .bind(session_id)
    .fetch_optional(executor)
    .await
    .map_err(AppError::from)
}

/// Promote the factor-verified password-update row into an active view grant.
/// The expiry is the bound session's existing immutable expiry, not a new
/// product TTL. A recovery row id is stored only on successful recovery proof.
pub async fn promote_password_update_access<'c, E>(
    executor: E,
    challenge_id: Uuid,
    session_expires_at: DateTime<Utc>,
    recovery_code_id: Option<Uuid>,
) -> AppResult<bool>
where
    E: Executor<'c, Database = sqlx::Postgres>,
{
    let result = sqlx::query(
        "UPDATE sensitive_reauth_challenges \
         SET access_granted_at = NOW(), expires_at = $2, factor_recovery_code_id = $3 \
         WHERE id = $1 AND action = 'access_password_update' \
           AND password_required = FALSE AND password_verified_at IS NULL \
           AND password_proof_source_challenge_id IS NULL \
           AND access_granted_at IS NULL AND used_at IS NULL AND expires_at > NOW()",
    )
    .bind(challenge_id)
    .bind(session_expires_at)
    .bind(recovery_code_id)
    .execute(executor)
    .await
    .map_err(AppError::from)?;
    Ok(result.rows_affected() > 0)
}

/// Mark a password-update grant terminal on route exit or cancellation.
/// Matching user/session/action makes the operation idempotent without
/// allowing a stale handle to affect another sensitive action.
pub async fn end_password_update_access<'c, E>(
    executor: E,
    challenge_id: Uuid,
    user_id: Uuid,
    session_id: Uuid,
) -> AppResult<()>
where
    E: Executor<'c, Database = sqlx::Postgres>,
{
    sqlx::query(
        "UPDATE sensitive_reauth_challenges SET used_at = NOW() \
         WHERE id = $1 AND user_id = $2 AND session_id = $3 \
           AND action = 'access_password_update' AND used_at IS NULL",
    )
    .bind(challenge_id)
    .bind(user_id)
    .bind(session_id)
    .execute(executor)
    .await
    .map_err(AppError::from)?;
    Ok(())
}

/// Consume a password-update grant only when it is still active for the
/// exact user and session. The mutation caller locks the row first, then uses
/// this conditional update inside its password transaction.
pub async fn mark_password_update_access_used<'c, E>(
    executor: E,
    challenge_id: Uuid,
    user_id: Uuid,
    session_id: Uuid,
) -> AppResult<bool>
where
    E: Executor<'c, Database = sqlx::Postgres>,
{
    let result = sqlx::query(
        "UPDATE sensitive_reauth_challenges SET used_at = NOW() \
         WHERE id = $1 AND user_id = $2 AND session_id = $3 \
           AND action = 'access_password_update' AND used_at IS NULL",
    )
    .bind(challenge_id)
    .bind(user_id)
    .bind(session_id)
    .execute(executor)
    .await
    .map_err(AppError::from)?;
    Ok(result.rows_affected() > 0)
}

pub async fn mark_sensitive_reauth_password_verified<'c, E>(
    executor: E,
    challenge_id: Uuid,
    visit_expires_at: Option<DateTime<Utc>>,
) -> AppResult<bool>
where
    E: Executor<'c, Database = sqlx::Postgres>,
{
    let result = sqlx::query(
        "UPDATE sensitive_reauth_challenges \
         SET password_verified_at = NOW(), \
             proof_verified_at = NOW(), \
             visit_expires_at = CASE \
                 WHEN action = 'access_two_factor_management' THEN $2 \
                 ELSE visit_expires_at \
             END \
         WHERE id = $1 AND used_at IS NULL AND expires_at > NOW() \
           AND password_required = TRUE AND password_verified_at IS NULL \
           AND proof_method = 'local_password' AND proof_verified_at IS NULL",
    )
    .bind(challenge_id)
    .bind(visit_expires_at)
    .execute(executor)
    .await
    .map_err(AppError::from)?;
    Ok(result.rows_affected() > 0)
}

/// Mark a page-access row terminal when the user leaves the management
/// section. The update is intentionally idempotent and action-fixed: a stale
/// or mismatched opaque handle reveals nothing and cannot affect a mutation
/// challenge or another action.
pub async fn end_sensitive_reauth_access<'c, E>(
    executor: E,
    challenge_id: Uuid,
    user_id: Uuid,
    session_id: Uuid,
) -> AppResult<()>
where
    E: Executor<'c, Database = sqlx::Postgres>,
{
    sqlx::query(
        "UPDATE sensitive_reauth_challenges SET used_at = NOW() \
         WHERE id = $1 AND user_id = $2 AND session_id = $3 \
           AND action = 'access_two_factor_management' AND used_at IS NULL",
    )
    .bind(challenge_id)
    .bind(user_id)
    .bind(session_id)
    .execute(executor)
    .await
    .map_err(AppError::from)?;
    Ok(())
}

pub async fn increment_sensitive_reauth_failed_attempts<'c, E>(
    executor: E,
    challenge_id: Uuid,
    max_failed_attempts: i32,
) -> AppResult<()>
where
    E: Executor<'c, Database = sqlx::Postgres>,
{
    sqlx::query(
        "UPDATE sensitive_reauth_challenges \
         SET failed_attempts = failed_attempts + 1, \
             used_at = CASE WHEN failed_attempts + 1 >= $2 THEN NOW() ELSE used_at END \
         WHERE id = $1 AND used_at IS NULL",
    )
    .bind(challenge_id)
    .bind(max_failed_attempts)
    .execute(executor)
    .await
    .map_err(AppError::from)?;
    Ok(())
}

pub async fn mark_sensitive_reauth_used<'c, E>(executor: E, challenge_id: Uuid) -> AppResult<bool>
where
    E: Executor<'c, Database = sqlx::Postgres>,
{
    let result = sqlx::query(
        "UPDATE sensitive_reauth_challenges SET used_at = NOW() \
         WHERE id = $1 AND used_at IS NULL",
    )
    .bind(challenge_id)
    .execute(executor)
    .await
    .map_err(AppError::from)?;
    Ok(result.rows_affected() > 0)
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
pub async fn set_user_totp_enabled<'c, E>(
    executor: E,
    user_id: Uuid,
    encrypted_secret: &str,
) -> AppResult<()>
where
    E: Executor<'c, Database = sqlx::Postgres>,
{
    let result = sqlx::query(
        "UPDATE users \
         SET totp_secret_encrypted = $1, \
              totp_enabled_at = NOW(), \
              administrative_security_epoch = administrative_security_epoch + 1 \
         WHERE id = $2 AND totp_enabled_at IS NULL",
    )
    .bind(encrypted_secret)
    .bind(user_id)
    .execute(executor)
    .await
    .map_err(AppError::from)?;

    if result.rows_affected() == 0 {
        return Err(AppError::Validation(
            "TOTP is already enabled; disable it with re-authentication before enrolling a new authenticator".into(),
        ));
    }

    Ok(())
}

/// Completely remove TOTP from a user (disable 2FA).
pub async fn clear_user_totp<'c, E>(executor: E, user_id: Uuid) -> AppResult<()>
where
    E: Executor<'c, Database = sqlx::Postgres>,
{
    sqlx::query(
        "UPDATE users \
         SET totp_secret_encrypted = NULL, \
             totp_enabled_at = NULL, \
             administrative_security_epoch = CASE \
                 WHEN totp_secret_encrypted IS NOT NULL OR totp_enabled_at IS NOT NULL \
                 THEN administrative_security_epoch + 1 \
                 ELSE administrative_security_epoch END \
         WHERE id = $1",
    )
    .bind(user_id)
    .execute(executor)
    .await
    .map_err(AppError::from)?;
    Ok(())
}

/// Return `(secret_encrypted, enabled_at)` for a user who has 2FA active,
/// or `None` if 2FA is not enabled.
pub async fn get_user_totp_status<'c, E>(
    executor: E,
    user_id: Uuid,
) -> AppResult<Option<(String, DateTime<Utc>)>>
where
    E: Executor<'c, Database = sqlx::Postgres>,
{
    sqlx::query_as::<_, (String, DateTime<Utc>)>(
        "SELECT totp_secret_encrypted, totp_enabled_at \
         FROM users \
         WHERE id = $1 AND totp_enabled_at IS NOT NULL",
    )
    .bind(user_id)
    .fetch_optional(executor)
    .await
    .map_err(AppError::from)
}
