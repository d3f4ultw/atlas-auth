use chrono::{DateTime, Utc};
use sqlx::PgPool;
use uuid::Uuid;

use crate::common::errors::{AppError, AppResult};
use crate::modules::rbac::policy::AssignedRole;

#[derive(Debug, sqlx::FromRow)]
pub struct UserRow {
    pub id: Uuid,
    pub email: String,
    pub email_verified_at: Option<DateTime<Utc>>,
    pub password_hash: Option<String>,
    pub name: Option<String>,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub status: String,
    pub(crate) role: AssignedRole,
    pub(crate) administrative_security_epoch: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

pub async fn create_user(
    pool: &PgPool,
    email: &str,
    password_hash: &str,
    first_name: &str,
    last_name: &str,
    name: Option<&str>,
    status: &str,
) -> AppResult<UserRow> {
    sqlx::query_as::<_, UserRow>(
        "INSERT INTO users (id, email, password_hash, first_name, last_name, name, status, role) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, 'user') \
         RETURNING id, email, email_verified_at, password_hash, name, first_name, last_name, status, role, administrative_security_epoch, created_at, updated_at",
    )
    .bind(Uuid::new_v4())
    .bind(email)
    .bind(password_hash)
    .bind(first_name)
    .bind(last_name)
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
        "SELECT id, email, email_verified_at, password_hash, name, first_name, last_name, status, role, administrative_security_epoch, created_at, updated_at \
         FROM users WHERE email = $1",
    )
    .bind(email)
    .fetch_optional(executor)
    .await
    .map_err(AppError::from)
}

pub async fn find_user_by_id<'c, E>(executor: E, id: Uuid) -> AppResult<Option<UserRow>>
where
    E: sqlx::Executor<'c, Database = sqlx::Postgres>,
{
    sqlx::query_as::<_, UserRow>(
        "SELECT id, email, email_verified_at, password_hash, name, first_name, last_name, status, role, administrative_security_epoch, created_at, updated_at \
         FROM users WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(executor)
    .await
    .map_err(AppError::from)
}

pub async fn find_user_by_id_for_update(
    executor: impl sqlx::Executor<'_, Database = sqlx::Postgres>,
    id: Uuid,
) -> AppResult<Option<UserRow>> {
    sqlx::query_as::<_, UserRow>(
        "SELECT id, email, email_verified_at, password_hash, name, first_name, last_name, status, role, administrative_security_epoch, created_at, updated_at \
         FROM users WHERE id = $1 FOR UPDATE",
    )
    .bind(id)
    .fetch_optional(executor)
    .await
    .map_err(AppError::from)
}

pub async fn update_user_name(
    executor: impl sqlx::Executor<'_, Database = sqlx::Postgres>,
    user_id: Uuid,
    first_name: &str,
    last_name: &str,
    compatibility_name: &str,
) -> AppResult<UserRow> {
    sqlx::query_as::<_, UserRow>(
        "UPDATE users SET first_name = $1, last_name = $2, name = $3, updated_at = NOW() \
         WHERE id = $4 \
         RETURNING id, email, email_verified_at, password_hash, name, first_name, last_name, status, role, administrative_security_epoch, created_at, updated_at",
    )
    .bind(first_name)
    .bind(last_name)
    .bind(compatibility_name)
    .bind(user_id)
    .fetch_one(executor)
    .await
    .map_err(AppError::from)
}

/// Fills only missing separated name parts from a trusted provider profile
/// Existing values and the assigned role remain authoritative during login
pub async fn fill_missing_user_name_parts(
    executor: impl sqlx::Executor<'_, Database = sqlx::Postgres>,
    user_id: Uuid,
    first_name: Option<&str>,
    last_name: Option<&str>,
) -> AppResult<UserRow> {
    sqlx::query_as::<_, UserRow>(
        "UPDATE users SET first_name = COALESCE(first_name, $1), \
         last_name = COALESCE(last_name, $2), updated_at = NOW() \
         WHERE id = $3 \
         RETURNING id, email, email_verified_at, password_hash, name, first_name, last_name, status, role, administrative_security_epoch, created_at, updated_at",
    )
    .bind(first_name)
    .bind(last_name)
    .bind(user_id)
    .fetch_one(executor)
    .await
    .map_err(AppError::from)
}

pub async fn update_password_hash(
    executor: impl sqlx::Executor<'_, Database = sqlx::Postgres>,
    user_id: Uuid,
    password_hash: &str,
) -> AppResult<()> {
    sqlx::query(
        "UPDATE users SET password_hash = $1, \
         administrative_security_epoch = administrative_security_epoch + 1, updated_at = NOW() \
         WHERE id = $2",
    )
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_row_keeps_legacy_name_with_optional_separated_fields() {
        let row = UserRow {
            id: Uuid::new_v4(),
            email: "user@example.com".to_string(),
            email_verified_at: None,
            password_hash: None,
            name: Some("Juan Pérez".to_string()),
            first_name: None,
            last_name: None,
            status: "active".to_string(),
            role: AssignedRole::User,
            administrative_security_epoch: 0,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };

        assert_eq!(row.name.as_deref(), Some("Juan Pérez"));
        assert!(row.first_name.is_none());
        assert!(row.last_name.is_none());
    }

    #[test]
    fn phase_one_migration_is_additive_and_does_not_rewrite_name() {
        let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let migration = std::fs::read_to_string(
            manifest_dir.join("migrations/20260903000001_split_user_name.up.sql"),
        )
        .expect("phase-one migration should be readable");
        let normalized = migration.to_ascii_lowercase();

        assert!(normalized.contains("add column first_name text null"));
        assert!(normalized.contains("add column last_name  text null"));
        assert!(!normalized.contains("update users"));
        assert!(!normalized.contains("drop column name"));
        assert!(!normalized.contains("string_to_array"));
        assert!(!normalized.contains("regexp_split_to_table"));
    }
}
