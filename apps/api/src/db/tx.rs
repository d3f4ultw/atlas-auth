//! Transaction helpers.
//!
//! The typed alias keeps handler signatures readable: instead of
//! writing `sqlx::Transaction<'static, sqlx::Postgres>` every time a
//! route wants to scope a few writes atomically, callers just use
//! `db::Tx`. The `begin` wrapper is a thin shim around `pool.begin()`
//! that exists so module consumers depend only on `api::db`.

use sqlx::{PgPool, Postgres};

/// Concrete transaction type used throughout the API.
///
/// The `'static` lifetime matches `PgPool`'s own lifetime: the pool
/// owns the connection and the transaction borrows from it, so once
/// `Transaction` is detached from the pool it carries a `'static`
/// borrow against the connection it captured at `begin` time.
pub type Tx = sqlx::Transaction<'static, Postgres>;

/// Begins a new transaction on the supplied pool.
///
/// Equivalent to `pool.begin().await` but routed through `api::db` so
/// handler code does not need to import `sqlx` directly for what is
/// a routine operation.
pub async fn begin(pool: &PgPool) -> Result<Tx, sqlx::Error> {
    pool.begin().await
}
