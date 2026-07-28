use chrono::{DateTime, Utc};
use serde_json::Value;
use sqlx::PgPool;
use uuid::Uuid;

use crate::common::errors::{AppError, AppResult};

#[derive(Debug, sqlx::FromRow)]
pub struct SecurityEventRow {
    pub id: Uuid,
    pub user_id: Option<Uuid>,
    pub session_id: Option<Uuid>,
    pub event_type: String,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
    pub metadata: Value,
    pub created_at: DateTime<Utc>,
}

pub async fn create_security_event(
    executor: impl sqlx::Executor<'_, Database = sqlx::Postgres>,
    user_id: Option<Uuid>,
    session_id: Option<Uuid>,
    event_type: &str,
    ip_address: Option<&str>,
    user_agent: Option<&str>,
    metadata: Value,
) -> AppResult<SecurityEventRow> {
    sqlx::query_as::<_, SecurityEventRow>(
        "INSERT INTO security_events \
         (id, user_id, session_id, event_type, ip_address, user_agent, metadata) \
         VALUES ($1, $2, $3, $4, CAST($5 AS inet), $6, $7) \
         RETURNING id, user_id, session_id, event_type, \
                   ip_address::TEXT AS ip_address, user_agent, metadata, created_at",
    )
    .bind(Uuid::new_v4())
    .bind(user_id)
    .bind(session_id)
    .bind(event_type)
    .bind(ip_address)
    .bind(user_agent)
    .bind(metadata)
    .fetch_one(executor)
    .await
    .map_err(AppError::from)
}

pub async fn list_for_user(
    pool: &PgPool,
    user_id: Uuid,
    limit: i64,
    offset: i64,
    event_type_filter: Option<&str>,
) -> AppResult<Vec<SecurityEventRow>> {
    if let Some(event_type) = event_type_filter {
        sqlx::query_as::<_, SecurityEventRow>(
            "SELECT id, user_id, session_id, event_type, \
             ip_address::TEXT AS ip_address, user_agent, metadata, created_at \
             FROM security_events \
             WHERE user_id = $1 AND event_type = $2 \
             ORDER BY created_at DESC \
             LIMIT $3 OFFSET $4",
        )
        .bind(user_id)
        .bind(event_type)
        .bind(limit)
        .bind(offset)
        .fetch_all(pool)
        .await
        .map_err(AppError::from)
    } else {
        sqlx::query_as::<_, SecurityEventRow>(
            "SELECT id, user_id, session_id, event_type, \
             ip_address::TEXT AS ip_address, user_agent, metadata, created_at \
             FROM security_events \
             WHERE user_id = $1 \
             ORDER BY created_at DESC \
             LIMIT $2 OFFSET $3",
        )
        .bind(user_id)
        .bind(limit)
        .bind(offset)
        .fetch_all(pool)
        .await
        .map_err(AppError::from)
    }
}

pub async fn count_for_user(
    pool: &PgPool,
    user_id: Uuid,
    event_type_filter: Option<&str>,
) -> AppResult<i64> {
    if let Some(event_type) = event_type_filter {
        sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*)::BIGINT \
             FROM security_events \
             WHERE user_id = $1 AND event_type = $2",
        )
        .bind(user_id)
        .bind(event_type)
        .fetch_one(pool)
        .await
        .map_err(AppError::from)
    } else {
        sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*)::BIGINT \
             FROM security_events \
             WHERE user_id = $1",
        )
        .bind(user_id)
        .fetch_one(pool)
        .await
        .map_err(AppError::from)
    }
}
