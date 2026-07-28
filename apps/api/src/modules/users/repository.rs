use chrono::{DateTime, Utc};
use sqlx::PgPool;
use uuid::Uuid;

use crate::common::errors::{AppError, AppResult};

#[derive(Debug, sqlx::FromRow)]
pub struct UserRow {
    pub id: Uuid,
    pub email: String,
    pub email_verified_at: Option<DateTime<Utc>>,
    pub password_hash: Option<String>,
    pub name: Option<String>,
    pub status: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

pub async fn create_user(
    pool: &PgPool,
    email: &str,
    password_hash: &str,
    name: Option<&str>,
    status: &str,
) -> AppResult<UserRow> {
    sqlx::query_as::<_, UserRow>(
        "INSERT INTO users (id, email, password_hash, name, status) \
         VALUES ($1, $2, $3, $4, $5) \
         RETURNING id, email, email_verified_at, password_hash, name, status, created_at, updated_at",
    )
    .bind(Uuid::new_v4())
    .bind(email)
    .bind(password_hash)
    .bind(name)
    .bind(status)
    .fetch_one(pool)
    .await
    .map_err(|err| match &err {
        sqlx::Error::Database(db_err)
            if db_err
                .constraint()
                .is_some_and(|c| c.contains("email")) =>
        {
            AppError::Conflict("email already in use".into())
        }
        _ => AppError::from(err),
    })
}

pub async fn find_user_by_email(
    executor: impl sqlx::Executor<'_, Database = sqlx::Postgres>,
    email: &str,
) -> AppResult<Option<UserRow>> {
    sqlx::query_as::<_, UserRow>(
        "SELECT id, email, email_verified_at, password_hash, name, status, created_at, updated_at \
         FROM users WHERE email = $1",
    )
    .bind(email)
    .fetch_optional(executor)
    .await
    .map_err(AppError::from)
}

pub async fn find_user_by_id(pool: &PgPool, id: Uuid) -> AppResult<Option<UserRow>> {
    sqlx::query_as::<_, UserRow>(
        "SELECT id, email, email_verified_at, password_hash, name, status, created_at, updated_at \
         FROM users WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(pool)
    .await
    .map_err(AppError::from)
}

pub async fn find_user_by_id_for_update(
    executor: impl sqlx::Executor<'_, Database = sqlx::Postgres>,
    id: Uuid,
) -> AppResult<Option<UserRow>> {
    sqlx::query_as::<_, UserRow>(
        "SELECT id, email, email_verified_at, password_hash, name, status, created_at, updated_at \
         FROM users WHERE id = $1 FOR UPDATE",
    )
    .bind(id)
    .fetch_optional(executor)
    .await
    .map_err(AppError::from)
}

pub async fn update_password_hash(
    executor: impl sqlx::Executor<'_, Database = sqlx::Postgres>,
    user_id: Uuid,
    password_hash: &str,
) -> AppResult<()> {
    sqlx::query("UPDATE users SET password_hash = $1, updated_at = NOW() WHERE id = $2")
        .bind(password_hash)
        .bind(user_id)
        .execute(executor)
        .await
        .map_err(AppError::from)?;
    Ok(())
}

pub async fn update_email(
    executor: impl sqlx::Executor<'_, Database = sqlx::Postgres>,
    user_id: Uuid,
    email: &str,
) -> AppResult<()> {
    sqlx::query(
        "UPDATE users \
         SET email = $1, email_verified_at = NOW(), updated_at = NOW() \
         WHERE id = $2",
    )
    .bind(email)
    .bind(user_id)
    .execute(executor)
    .await
    .map_err(|err| match &err {
        sqlx::Error::Database(db_err)
            if db_err.constraint().is_some_and(|c| c.contains("email")) =>
        {
            AppError::Conflict("email already in use".into())
        }
        _ => AppError::from(err),
    })?;
    Ok(())
}
