//! Database access layer.
//!
//! This module owns the `sqlx::PgPool` lifecycle:
//!
//! - [`pool::create_pool`] builds a connection pool from a Postgres URL.
//!   It is called once at boot in `main.rs` and the resulting handle is
//!   stored on `AppState` for handler-side use.
//! - [`pool::check_pool`] runs a trivial `SELECT 1` round-trip used by
//!   the readiness endpoint (`GET /api/health/db`).
//! - [`tx::Tx`] and [`tx::begin`] provide a typed alias for the
//!   `sqlx::Transaction` so handlers can compose multi-step writes
//!   without spelling out the full generic every time.
//!
//! Schema management is intentionally external: the canonical
//! migrations live under `apps/api/migrations/` and are applied with
//! `sqlx migrate run` once a running Postgres instance is available.

pub mod migrate;
pub mod pool;
pub mod tx;

pub use pool::{check_pool, create_pool};
pub use tx::{begin, Tx};

/// Re-export the concrete pool type so call sites that need to name it
/// (state structs, handler signatures) only depend on `api::db`.
pub use sqlx::PgPool;
