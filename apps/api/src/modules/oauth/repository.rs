use chrono::{DateTime, Utc};
use sqlx::PgPool;
use uuid::Uuid;

use crate::common::errors::{AppError, AppResult};

#[derive(Debug, sqlx::FromRow)]
pub struct OAuthStateRow {
    pub id: Uuid,
    pub state_hash: String,
    pub browser_proof_hash: String,
    pub nonce: String,
    pub pkce_verifier_encrypted: String,
    pub expires_at: DateTime<Utc>,
    pub used_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

pub async fn create_oauth_state(
    pool: &PgPool,
    state_hash: &str,
    browser_proof_hash: &str,
    nonce: &str,
    pkce_verifier_encrypted: &str,
    expires_at: DateTime<Utc>,
) -> AppResult<OAuthStateRow> {
    sqlx::query_as::<_, OAuthStateRow>(
        "INSERT INTO oauth_states \
             (id, state_hash, browser_proof_hash, nonce, pkce_verifier_encrypted, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6) \
         RETURNING id, state_hash, browser_proof_hash, nonce, pkce_verifier_encrypted, \
                   expires_at, used_at, created_at",
    )
    .bind(Uuid::new_v4())
    .bind(state_hash)
    .bind(browser_proof_hash)
    .bind(nonce)
    .bind(pkce_verifier_encrypted)
    .bind(expires_at)
    .fetch_one(pool)
    .await
    .map_err(AppError::from)
}

pub async fn consume_valid_oauth_state(
    pool: &PgPool,
    state_hash: &str,
    browser_proof_hash: &str,
) -> AppResult<Option<OAuthStateRow>> {
    sqlx::query_as::<_, OAuthStateRow>(
        "UPDATE oauth_states \
         SET used_at = NOW() \
         WHERE state_hash = $1 \
           AND browser_proof_hash = $2 \
           AND expires_at > NOW() \
           AND used_at IS NULL \
         RETURNING id, state_hash, browser_proof_hash, nonce, pkce_verifier_encrypted, \
                   expires_at, used_at, created_at",
    )
    .bind(state_hash)
    .bind(browser_proof_hash)
    .fetch_optional(pool)
    .await
    .map_err(AppError::from)
}
