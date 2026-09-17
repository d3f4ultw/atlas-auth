//! Shared canonical API migration execution.
//!
//! The SQLx migrator below is the only migration implementation used by the
//! development command and the explicitly authorized production command. The
//! migration bytes are embedded at compile time from `apps/api/migrations/`.

use anyhow::{Context, Result};
use sqlx::postgres::PgPoolOptions;

pub const PRODUCTION_MIGRATION_MODE_ENV: &str = "API_MIGRATION_MODE";
pub const PRODUCTION_MIGRATION_AUTHORIZED_ENV: &str = "API_MIGRATION_AUTHORIZED";

/// Require the complete, explicit production migration authorization tuple.
///
/// This is intentionally a pure function so the fail-closed contract can be
/// tested without touching process-wide environment variables or a database.
pub fn require_production_migration_intent(
    app_env: Option<&str>,
    migration_mode: Option<&str>,
    authorization: Option<&str>,
) -> Result<()> {
    if app_env != Some("production") {
        anyhow::bail!("APP_ENV=production is required for the production migration runner");
    }

    if migration_mode != Some("production") {
        anyhow::bail!(
            "{PRODUCTION_MIGRATION_MODE_ENV}=production is required for the production migration runner"
        );
    }

    if authorization != Some("true") {
        anyhow::bail!(
            "{PRODUCTION_MIGRATION_AUTHORIZED_ENV}=true is required for the production migration runner"
        );
    }

    Ok(())
}

/// Apply the embedded canonical SQLx migration chain and close the pool.
pub async fn run_migrations(database_url: &str) -> Result<()> {
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(database_url)
        .await
        .context("failed to connect to the API PostgreSQL database")?;

    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .context("API database migrations failed")?;

    pool.close().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::require_production_migration_intent;

    #[test]
    fn production_runner_requires_every_authorization_field() {
        assert!(require_production_migration_intent(None, None, None).is_err());
        assert!(require_production_migration_intent(Some("production"), None, None).is_err());
        assert!(
            require_production_migration_intent(Some("production"), Some("production"), None,)
                .is_err()
        );
        assert!(require_production_migration_intent(
            Some("development"),
            Some("production"),
            Some("true"),
        )
        .is_err());
        assert!(require_production_migration_intent(
            Some("production"),
            Some("production"),
            Some("false"),
        )
        .is_err());
        assert!(require_production_migration_intent(
            Some("production"),
            Some("production"),
            Some("true"),
        )
        .is_ok());
    }
}
