//! Development-only API database migration command.
//!
//! This binary deliberately owns no schema definitions. It embeds and runs the
//! canonical SQLx migrations from `apps/api/migrations/`, then exits. The
//! development container invokes it before starting the API server. The
//! production runtime has a separate explicitly authorized one-shot migration
//! executable, so this remains a development-only migration path.

use anyhow::{Context, Result};
use api::db::migrate::run_migrations;

#[tokio::main]
async fn main() -> Result<()> {
    if std::env::var("APP_ENV").as_deref() == Ok("production") {
        anyhow::bail!("api-db-migrate is development-only and cannot run in production");
    }

    let database_url = std::env::var("DATABASE_URL")
        .context("DATABASE_URL must be set for API database migrations")?;

    run_migrations(&database_url).await?;
    println!("API database migrations complete.");
    Ok(())
}
