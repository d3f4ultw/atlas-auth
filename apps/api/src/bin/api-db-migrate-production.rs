//! Explicit, one-shot production API database migration command.
//!
//! This executable is deliberately separate from the normal AuthServer and
//! from the development migration command. It must be invoked with the full
//! production authorization contract and exits after the embedded canonical
//! SQLx migration chain completes.

use anyhow::Result;
use api::config::read_required_secret_from_file;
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

    let database_url = read_required_secret_from_file("DATABASE_URL")?;

    if run_migrations(&database_url).await.is_err() {
        anyhow::bail!("Production API database migrations failed");
    }
    println!("Production API database migrations complete.");
    Ok(())
}
