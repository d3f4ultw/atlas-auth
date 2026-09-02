//! Development-only API database migration command.
//!
//! This binary deliberately owns no schema definitions. It embeds and runs the
//! canonical SQLx migrations from `apps/api/migrations/`, then exits. The
//! development container invokes it before starting the API server. The
//! production runtime image copies only the API server executable, so this is
//! not a production startup migration path.

use anyhow::{Context, Result};
use sqlx::postgres::PgPoolOptions;

#[tokio::main]
async fn main() -> Result<()> {
    if std::env::var("APP_ENV").as_deref() == Ok("production") {
        anyhow::bail!("api-db-migrate is development-only and cannot run in production");
    }

    let database_url = std::env::var("DATABASE_URL")
        .context("DATABASE_URL must be set for API database migrations")?;

    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(&database_url)
        .await
        .context("failed to connect to the API PostgreSQL database")?;

    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .context("API database migrations failed")?;

    pool.close().await;
    println!("API database migrations complete.");
    Ok(())
}
