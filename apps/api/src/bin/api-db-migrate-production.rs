//! Explicit, one-shot production API database migration command.
//!
//! This executable is deliberately separate from the normal AuthServer and
//! from the development migration command. It must be invoked with the full
//! production authorization contract and exits after the embedded canonical
//! SQLx migration chain completes.

use anyhow::{Context, Result};
use api::db::migrate::{
    require_production_migration_intent, run_migrations, PRODUCTION_MIGRATION_AUTHORIZED_ENV,
    PRODUCTION_MIGRATION_MODE_ENV,
};

#[tokio::main]
async fn main() -> Result<()> {
    let app_env = std::env::var("APP_ENV").ok();
    let migration_mode = std::env::var(PRODUCTION_MIGRATION_MODE_ENV).ok();
    let authorization = std::env::var(PRODUCTION_MIGRATION_AUTHORIZED_ENV).ok();

    require_production_migration_intent(
        app_env.as_deref(),
        migration_mode.as_deref(),
        authorization.as_deref(),
    )?;

    let database_url = std::env::var("DATABASE_URL")
        .context("DATABASE_URL must be set for production API database migrations")?;

    run_migrations(&database_url).await?;
    println!("Production API database migrations complete.");
    Ok(())
}
