//! Postgres connection pool factory and readiness probe.
//!
//! The pool is built once at boot (see `main.rs`) and cloned into the
//! `AppState` that every Axum handler receives. We deliberately avoid
//! the `sqlx::query!` / `sqlx::query_as!` macros here so the crate
//! compiles without a live database or `DATABASE_URL` set at build
//! time — those macros require compile-time verification against a
//! running Postgres instance.

use sqlx::postgres::PgPoolOptions;

use super::PgPool;

/// Builds a `PgPool` from the supplied Postgres connection string.
///
/// The pool is configured with a conservative `max_connections = 20`
/// ceiling; Phase 3+ may tune this per environment but a single sane
/// default keeps the boot sequence deterministic.
///
/// On a missing or unreachable database the underlying `sqlx` call
/// returns a `sqlx::Error` which is bubbled up untouched so callers can
/// surface it as an `anyhow::Error` (in `main.rs`) or translate it to
/// an `AppError::Internal` (from a handler).
pub async fn create_pool(database_url: &str) -> Result<PgPool, sqlx::Error> {
    PgPoolOptions::new()
        .max_connections(20)
        .connect(database_url)
        .await
}

/// Runs a trivial `SELECT 1` round-trip against the pool and reports
/// connectivity as a `bool`.
///
/// Returns `Ok(true)` on a healthy round-trip and `Err(sqlx::Error)`
/// on any failure (connection refused, auth error, pool exhaustion).
/// The boolean return value is intentionally unused inside the crate;
/// it exists so the readiness endpoint can produce a JSON response
/// without inventing its own success/failure signal.
pub async fn check_pool(pool: &PgPool) -> Result<bool, sqlx::Error> {
    // `query_scalar::<_, i32>` is the runtime-checked equivalent of
    // `query_scalar!` and therefore does not require a live database
    // at compile time.
    let _: i32 = sqlx::query_scalar("SELECT 1").fetch_one(pool).await?;
    Ok(true)
}
