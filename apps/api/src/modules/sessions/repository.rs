use chrono::{DateTime, Duration, Utc};
use sqlx::{Executor, PgPool};
use uuid::Uuid;

use crate::common::errors::{AppError, AppResult};

pub const SESSION_DURATION_DAYS: i64 = 7;

#[derive(Debug, sqlx::FromRow)]
pub struct SessionRow {
    pub id: Uuid,
    pub user_id: Uuid,
    pub user_agent: Option<String>,
    pub ip_address: Option<String>,
    pub last_seen_at: Option<DateTime<Utc>>,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

pub async fn create_session(
    executor: impl Executor<'_, Database = sqlx::Postgres>,
    user_id: Uuid,
    user_agent: Option<&str>,
    ip_address: Option<&str>,
) -> AppResult<SessionRow> {
    let expires_at = Utc::now() + Duration::days(SESSION_DURATION_DAYS);

    sqlx::query_as::<_, SessionRow>(
        "INSERT INTO sessions (id, user_id, user_agent, ip_address, expires_at) \
         VALUES ($1, $2, $3, CAST($4 AS inet), $5) \
         RETURNING id, user_id, user_agent, ip_address::TEXT AS ip_address, \
                   last_seen_at, expires_at, revoked_at, created_at",
    )
    .bind(Uuid::new_v4())
    .bind(user_id)
    .bind(user_agent)
    .bind(ip_address)
    .bind(expires_at)
    .fetch_one(executor)
    .await
    .map_err(AppError::from)
}

/// Record proof only on the session and account created in the same transaction
pub(crate) async fn record_authentication(
    executor: impl Executor<'_, Database = sqlx::Postgres>,
    session_id: Uuid,
    user_id: Uuid,
    primary_method: Option<&str>,
    primary_verified_at: Option<DateTime<Utc>>,
    second_factor: Option<&str>,
    second_factor_verified_at: Option<DateTime<Utc>>,
    security_epoch: i64,
) -> AppResult<()> {
    let result = sqlx::query(
        "UPDATE sessions SET primary_authentication_method = $3, \
             primary_authentication_verified_at = $4, second_factor_type = $5, \
             second_factor_verified_at = $6, administrative_security_epoch = $7 \
         WHERE id = $1 AND user_id = $2",
    )
    .bind(session_id)
    .bind(user_id)
    .bind(primary_method)
    .bind(primary_verified_at)
    .bind(second_factor)
    .bind(second_factor_verified_at)
    .bind(security_epoch)
    .execute(executor)
    .await?;
    if result.rows_affected() != 1 {
        return Err(AppError::Internal(
            "session authentication binding failed".into(),
        ));
    }
    Ok(())
}

pub async fn revoke_session(
    executor: impl Executor<'_, Database = sqlx::Postgres>,
    id: Uuid,
) -> AppResult<()> {
    sqlx::query("UPDATE sessions SET revoked_at = NOW() WHERE id = $1")
        .bind(id)
        .execute(executor)
        .await
        .map_err(AppError::from)?;
    Ok(())
}

pub async fn find_session_by_id(
    executor: impl Executor<'_, Database = sqlx::Postgres>,
    id: Uuid,
) -> AppResult<Option<SessionRow>> {
    sqlx::query_as::<_, SessionRow>(
        "SELECT id, user_id, user_agent, ip_address::TEXT AS ip_address, \
                last_seen_at, expires_at, revoked_at, created_at \
         FROM sessions \
         WHERE id = $1 AND expires_at > NOW() AND revoked_at IS NULL",
    )
    .bind(id)
    .fetch_optional(executor)
    .await
    .map_err(AppError::from)
}

pub async fn list_sessions_for_user(pool: &PgPool, user_id: Uuid) -> AppResult<Vec<SessionRow>> {
    sqlx::query_as::<_, SessionRow>(
        "SELECT id, user_id, user_agent, ip_address::TEXT AS ip_address, \
                last_seen_at, expires_at, revoked_at, created_at \
         FROM sessions \
         WHERE user_id = $1 \
           AND (revoked_at IS NULL OR revoked_at > NOW() - INTERVAL '7 days') \
         ORDER BY created_at DESC",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await
    .map_err(AppError::from)
}

pub async fn revoke_session_for_user(
    pool: &PgPool,
    session_id: Uuid,
    user_id: Uuid,
) -> AppResult<bool> {
    let result = sqlx::query(
        "UPDATE sessions SET revoked_at = NOW() \
         WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL",
    )
    .bind(session_id)
    .bind(user_id)
    .execute(pool)
    .await
    .map_err(AppError::from)?;
    Ok(result.rows_affected() > 0)
}

pub async fn revoke_other_sessions_for_user(
    executor: impl sqlx::Executor<'_, Database = sqlx::Postgres>,
    user_id: Uuid,
    current_session_id: Uuid,
) -> AppResult<Vec<Uuid>> {
    let rows: Vec<(Uuid,)> = sqlx::query_as(
        "UPDATE sessions \
         SET revoked_at = NOW() \
         WHERE user_id = $1 AND id != $2 AND revoked_at IS NULL \
         RETURNING id",
    )
    .bind(user_id)
    .bind(current_session_id)
    .fetch_all(executor)
    .await
    .map_err(AppError::from)?;

    Ok(rows.into_iter().map(|(id,)| id).collect())
}

pub async fn update_last_seen(
    executor: impl Executor<'_, Database = sqlx::Postgres>,
    session_id: Uuid,
) -> AppResult<()> {
    sqlx::query("UPDATE sessions SET last_seen_at = NOW() WHERE id = $1")
        .bind(session_id)
        .execute(executor)
        .await
        .map_err(AppError::from)?;
    Ok(())
}

pub async fn revoke_all_sessions_for_user(
    executor: impl sqlx::Executor<'_, Database = sqlx::Postgres>,
    user_id: Uuid,
) -> AppResult<()> {
    sqlx::query("UPDATE sessions SET revoked_at = NOW() WHERE user_id = $1 AND revoked_at IS NULL")
        .bind(user_id)
        .execute(executor)
        .await
        .map_err(AppError::from)?;
    Ok(())
}
