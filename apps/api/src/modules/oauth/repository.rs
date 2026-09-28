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

#[derive(Debug, sqlx::FromRow)]
pub(crate) struct SensitiveOidcReauthTransactionRow {
    pub id: Uuid,
    pub user_id: Uuid,
    pub session_id: Uuid,
    pub action: String,
    pub oauth_account_id: Uuid,
    pub state_hash: String,
    pub browser_proof_hash: String,
    pub nonce: String,
    pub pkce_verifier_encrypted: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub used_at: Option<DateTime<Utc>>,
}

pub(crate) async fn create_sensitive_oidc_reauth_transaction<'c, E>(
    executor: E,
    user_id: Uuid,
    session_id: Uuid,
    oauth_account_id: Uuid,
    state_hash: &str,
    browser_proof_hash: &str,
    nonce: &str,
    pkce_verifier_encrypted: &str,
    created_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
) -> AppResult<SensitiveOidcReauthTransactionRow>
where
    E: sqlx::Executor<'c, Database = sqlx::Postgres>,
{
    sqlx::query_as::<_, SensitiveOidcReauthTransactionRow>(
        "INSERT INTO sensitive_oidc_reauth_transactions \
         (user_id, session_id, action, oauth_account_id, state_hash, browser_proof_hash, \
          nonce, pkce_verifier_encrypted, created_at, expires_at) \
         VALUES ($1, $2, 'access_two_factor_management', $3, $4, $5, $6, $7, $8, $9) \
         RETURNING id, user_id, session_id, action, oauth_account_id, state_hash, \
                   browser_proof_hash, nonce, pkce_verifier_encrypted, created_at, \
                   expires_at, used_at",
    )
    .bind(user_id)
    .bind(session_id)
    .bind(oauth_account_id)
    .bind(state_hash)
    .bind(browser_proof_hash)
    .bind(nonce)
    .bind(pkce_verifier_encrypted)
    .bind(created_at)
    .bind(expires_at)
    .fetch_one(executor)
    .await
    .map_err(AppError::from)
}

pub(crate) async fn consume_sensitive_oidc_reauth_transaction<'c, E>(
    executor: E,
    transaction_id: Uuid,
    user_id: Uuid,
    session_id: Uuid,
    state_hash: &str,
    browser_proof_hash: &str,
) -> AppResult<Option<SensitiveOidcReauthTransactionRow>>
where
    E: sqlx::Executor<'c, Database = sqlx::Postgres>,
{
    sqlx::query_as::<_, SensitiveOidcReauthTransactionRow>(
        "UPDATE sensitive_oidc_reauth_transactions \
         SET used_at = NOW() \
         WHERE id = $1 AND user_id = $2 AND session_id = $3 \
           AND action = 'access_two_factor_management' \
           AND state_hash = $4 AND browser_proof_hash = $5 \
           AND expires_at > NOW() AND used_at IS NULL \
         RETURNING id, user_id, session_id, action, oauth_account_id, state_hash, \
                   browser_proof_hash, nonce, pkce_verifier_encrypted, created_at, \
                   expires_at, used_at",
    )
    .bind(transaction_id)
    .bind(user_id)
    .bind(session_id)
    .bind(state_hash)
    .bind(browser_proof_hash)
    .fetch_optional(executor)
    .await
    .map_err(AppError::from)
}

pub(crate) async fn find_sensitive_oidc_reauth_transaction_by_id<'c, E>(
    executor: E,
    transaction_id: Uuid,
) -> AppResult<Option<SensitiveOidcReauthTransactionRow>>
where
    E: sqlx::Executor<'c, Database = sqlx::Postgres>,
{
    sqlx::query_as::<_, SensitiveOidcReauthTransactionRow>(
        "SELECT id, user_id, session_id, action, oauth_account_id, state_hash, \
                browser_proof_hash, nonce, pkce_verifier_encrypted, created_at, \
                expires_at, used_at \
         FROM sensitive_oidc_reauth_transactions \
         WHERE id = $1",
    )
    .bind(transaction_id)
    .fetch_optional(executor)
    .await
    .map_err(AppError::from)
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
