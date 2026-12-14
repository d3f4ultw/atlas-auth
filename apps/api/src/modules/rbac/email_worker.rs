//! Bounded administrative email dispatch with conservative SMTP reconciliation

use std::time::Duration;

use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection};
use tokio::sync::watch;
use uuid::Uuid;

use crate::common::crypto::outbox as outbox_crypto;
use crate::common::email::{AdministrativeSubmission, OutgoingEmail};
use crate::common::errors::{AppError, AppResult};
use crate::modules::{email_verification, password_reset};
use crate::AppState;

const MAX_ATTEMPTS: i32 = 3;
const SEND_DEADLINE: Duration = Duration::from_secs(30);
const IDLE_DELAY: Duration = Duration::from_millis(500);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct EmailPayload {
    to: String,
    subject: String,
    plain_body: String,
    html_body: String,
    template_kind: String,
    sensitive_code: String,
}

impl EmailPayload {
    pub(super) fn from_email(email: OutgoingEmail) -> Self {
        Self {
            to: email.to,
            subject: email.subject,
            plain_body: email.plain_body,
            html_body: email.html_body,
            template_kind: email.template_kind,
            sensitive_code: email.sensitive_code,
        }
    }

    fn into_email(self) -> OutgoingEmail {
        OutgoingEmail {
            to: self.to,
            subject: self.subject,
            plain_body: self.plain_body,
            html_body: self.html_body,
            template_kind: self.template_kind,
            sensitive_code: self.sensitive_code,
        }
    }
}

#[derive(FromRow)]
struct Intent {
    operation_id: Uuid,
    target_user_id: Uuid,
    kind: String,
    recovery_token_id: Option<Uuid>,
    verification_token_id: Option<Uuid>,
    key_version: i16,
    nonce: Vec<u8>,
    ciphertext: Vec<u8>,
    message_id: String,
    attempt_count: i32,
    claim_id: Option<Uuid>,
}

impl Intent {
    fn token_id(&self) -> Option<Uuid> {
        match self.kind.as_str() {
            "password_recovery" => self.recovery_token_id,
            "email_verification" => self.verification_token_id,
            _ => None,
        }
    }
}

struct Claim {
    intent: Intent,
    email: OutgoingEmail,
    id: Uuid,
}

/// The composition root owns cancellation and joins this single bounded loop
pub async fn worker_loop(state: AppState, mut shutdown: watch::Receiver<bool>) {
    loop {
        if *shutdown.borrow() {
            return;
        }
        match process_one(&state).await {
            Ok(true) => continue,
            Ok(false) => {}
            Err(_) => tracing::warn!(
                category = "administrative_email_processing_failed",
                "administrative email worker iteration failed"
            ),
        }
        tokio::select! {
            _ = tokio::time::sleep(IDLE_DELAY) => {},
            changed = shutdown.changed() => if changed.is_err() || *shutdown.borrow() { return; },
        }
    }
}

/// Processes at most one submission or one finalization, without replaying unknown sends
pub async fn process_one(state: &AppState) -> AppResult<bool> {
    tokio::time::timeout(Duration::from_secs(45), process_one_inner(state))
        .await
        .map_err(|_| {
            AppError::Internal("administrative email processing deadline exceeded".into())
        })?
}

async fn process_one_inner(state: &AppState) -> AppResult<bool> {
    recover_expired_claims(state).await?;
    if finalize_one(state).await? {
        return Ok(true);
    }
    if cleanup_one_failed(state).await? {
        return Ok(true);
    }
    if !state.email_sender.administrative_delivery_available() {
        return Ok(false);
    }
    let Some(claim) = claim_one(state).await? else {
        return Ok(false);
    };
    let outcome = match tokio::time::timeout(
        SEND_DEADLINE,
        state
            .email_sender
            .submit_administrative(claim.email, &claim.intent.message_id),
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(_) => AdministrativeSubmission::Unknown,
    };
    complete_claim(state, &claim.intent, claim.id, outcome).await?;
    Ok(true)
}

async fn recover_expired_claims(state: &AppState) -> AppResult<()> {
    // Never reclaim a lease whose previous worker could already have sent DATA
    sqlx::query(
        "WITH candidates AS (SELECT operation_id,claim_id FROM administrative_email_intents \
         WHERE state='dispatching' AND lease_expires_at<=NOW() \
         ORDER BY lease_expires_at LIMIT 16 FOR UPDATE SKIP LOCKED) \
         UPDATE administrative_email_intents AS intent SET state='dispatch_unknown', \
         last_error_category='lease_expired' FROM candidates \
         WHERE intent.operation_id=candidates.operation_id AND intent.claim_id=candidates.claim_id \
         AND intent.state='dispatching' AND intent.lease_expires_at<=NOW()",
    )
    .execute(&state.db)
    .await?;
    Ok(())
}

async fn claim_one(state: &AppState) -> AppResult<Option<Claim>> {
    // Candidate discovery does not hold the intent lock before the account lock
    let candidate = sqlx::query_as::<_, (Uuid, Uuid)>(
        "SELECT operation_id, target_user_id FROM administrative_email_intents \
         WHERE state IN ('pending','retry_pending') AND next_attempt_at <= NOW() \
         AND attempt_count < 3 ORDER BY next_attempt_at, created_at LIMIT 1",
    )
    .fetch_optional(&state.db)
    .await?;
    let Some((operation_id, user_id)) = candidate else {
        return Ok(None);
    };
    let mut tx = state.db.begin().await?;
    constrain_transaction(&mut tx).await?;
    let account = sqlx::query_as::<_, (String, String, bool, bool, bool)>(
        "SELECT email, status, password_hash IS NOT NULL, email_verified_at IS NOT NULL, \
         EXISTS(SELECT 1 FROM owner_assignment WHERE user_id=users.id) \
         FROM users WHERE id = $1 FOR UPDATE",
    )
    .bind(user_id)
    .fetch_optional(&mut *tx)
    .await?;
    let snapshot = sqlx::query_as::<_, Intent>(
        "SELECT operation_id,target_user_id,kind,recovery_token_id,verification_token_id, \
         key_version,nonce,ciphertext,message_id,attempt_count,claim_id \
         FROM administrative_email_intents WHERE operation_id = $1 \
         AND state IN ('pending','retry_pending') AND next_attempt_at <= NOW() AND attempt_count < 3",
    ).bind(operation_id).fetch_optional(&mut *tx).await?;
    let Some(intent) = snapshot else {
        tx.commit().await?;
        return Ok(None);
    };
    let payload = decrypt_payload(state, &intent);
    let expected_hash = payload
        .as_ref()
        .map(|payload| crate::common::tokens::sha256_hex(&payload.sensitive_code))
        .unwrap_or_default();
    let token_valid = if account.is_some() {
        validate_token(&mut tx, &intent, &expected_hash).await?
    } else {
        false
    };
    let mut eligible = false;
    if let (Some((email, status, has_password, verified, owner)), Ok(payload)) =
        (&account, &payload)
    {
        if !owner
            && status == "active"
            && *has_password
            && *email == payload.to
            && (intent.kind != "email_verification" || !verified)
        {
            eligible = token_valid;
        }
    }
    // The final row lock follows the account and owning lifecycle locks
    let owned = sqlx::query_scalar::<_, Uuid>(
        "SELECT operation_id FROM administrative_email_intents WHERE operation_id = $1 \
         AND state IN ('pending','retry_pending') AND next_attempt_at <= NOW() \
         AND attempt_count < 3 FOR UPDATE SKIP LOCKED",
    )
    .bind(operation_id)
    .fetch_optional(&mut *tx)
    .await?;
    if owned.is_none() {
        tx.commit().await?;
        return Ok(None);
    }
    if !eligible {
        let cancelled = sqlx::query(
            "UPDATE administrative_email_intents SET state='cancelled', \
            last_error_category='inapplicable' WHERE operation_id=$1 \
            AND claim_id IS NOT DISTINCT FROM $2 AND state IN ('pending','retry_pending')",
        )
        .bind(operation_id)
        .bind(intent.claim_id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if cancelled != 1 {
            tx.rollback().await?;
            return Ok(None);
        }
        cleanup_token(&mut tx, &intent).await?;
        tx.commit().await?;
        return Ok(None);
    }
    let id = Uuid::new_v4();
    let count = sqlx::query(
        "UPDATE administrative_email_intents SET state='dispatching', claim_id=$2, last_error_category=NULL WHERE operation_id=$1 \
         AND claim_id IS NOT DISTINCT FROM $3 AND state IN ('pending','retry_pending') AND next_attempt_at<=NOW() AND attempt_count<3",
    ).bind(operation_id).bind(id).bind(intent.claim_id).execute(&mut *tx).await?.rows_affected();
    if count != 1 {
        tx.rollback().await?;
        return Ok(None);
    }
    // An unacknowledged claim commit cannot authorize SMTP
    tx.commit().await?;
    let mut intent = intent;
    intent.attempt_count += 1;
    intent.claim_id = Some(id);
    Ok(Some(Claim {
        intent,
        email: payload?.into_email(),
        id,
    }))
}

fn decrypt_payload(state: &AppState, intent: &Intent) -> AppResult<EmailPayload> {
    if intent.key_version != outbox_crypto::KEY_VERSION {
        return Err(AppError::Internal(
            "unsupported administrative email key version".into(),
        ));
    }
    let key = outbox_crypto::parse_key(state.config.email_outbox_encryption_key.expose())?;
    let bytes = outbox_crypto::decrypt(
        &key,
        &intent.nonce,
        &intent.ciphertext,
        intent.operation_id.as_bytes(),
    )?;
    serde_json::from_slice(&bytes)
        .map_err(|_| AppError::Internal("invalid administrative email payload".into()))
}

async fn complete_claim(
    state: &AppState,
    intent: &Intent,
    claim_id: Uuid,
    outcome: AdministrativeSubmission,
) -> AppResult<()> {
    let (next_state, category) = match outcome {
        AdministrativeSubmission::Submitted => ("submitted", None),
        AdministrativeSubmission::Unknown => ("dispatch_unknown", Some("smtp_uncertain")),
        AdministrativeSubmission::PermanentNonacceptance => ("failed", Some("smtp_rejected")),
        AdministrativeSubmission::TransientNonacceptance
            if intent.attempt_count >= MAX_ATTEMPTS =>
        {
            ("failed", Some("attempts_exhausted"))
        }
        AdministrativeSubmission::TransientNonacceptance => {
            ("retry_pending", Some("smtp_transient"))
        }
    };
    let result = sqlx::query(
        "UPDATE administrative_email_intents SET state=$3,last_error_category=$4 \
         WHERE operation_id=$1 AND claim_id=$2 AND state='dispatching' AND lease_expires_at>NOW()",
    )
    .bind(intent.operation_id)
    .bind(claim_id)
    .bind(next_state)
    .bind(category)
    .execute(&state.db)
    .await;
    if result.is_err() {
        // Read the same identity after an uncertain database acknowledgement; never repeat SMTP
        let persisted = sqlx::query_as::<_, (String, Option<Uuid>)>(
            "SELECT state,claim_id FROM administrative_email_intents WHERE operation_id=$1",
        )
        .bind(intent.operation_id)
        .fetch_optional(&state.db)
        .await?;
        if !matches!(persisted, Some((ref current, Some(id))) if current == next_state && id == claim_id)
        {
            return Err(AppError::Internal(
                "administrative email completion not established".into(),
            ));
        }
    }
    if next_state == "submitted" {
        finalize_claim(state, intent.operation_id, claim_id).await?;
    } else if next_state == "failed" {
        cleanup_failed(state, intent.operation_id, claim_id).await?;
    }
    Ok(())
}

async fn finalize_one(state: &AppState) -> AppResult<bool> {
    let candidate = sqlx::query_as::<_, (Uuid, Uuid)>(
        "SELECT operation_id,claim_id FROM administrative_email_intents WHERE state='submitted' \
         AND token_finalized_at IS NULL ORDER BY submitted_at LIMIT 1",
    )
    .fetch_optional(&state.db)
    .await?;
    let Some((operation_id, claim_id)) = candidate else {
        return Ok(false);
    };
    finalize_claim(state, operation_id, claim_id).await?;
    Ok(true)
}

async fn finalize_claim(state: &AppState, operation_id: Uuid, claim_id: Uuid) -> AppResult<()> {
    let mut tx = state.db.begin().await?;
    constrain_transaction(&mut tx).await?;
    let intent = load_terminal(&mut tx, operation_id, claim_id, "submitted").await?;
    let Some(intent) = intent else {
        tx.commit().await?;
        return Ok(());
    };
    if let Some(token_id) = intent.token_id() {
        match intent.kind.as_str() {
            "password_recovery" => {
                password_reset::administrative::finalize(&mut tx, intent.target_user_id, token_id)
                    .await?
            }
            "email_verification" => {
                email_verification::administrative::finalize(
                    &mut tx,
                    intent.target_user_id,
                    token_id,
                )
                .await?
            }
            _ => {
                return Err(AppError::Internal(
                    "invalid administrative email kind".into(),
                ))
            }
        }
    }
    sqlx::query(
        "UPDATE administrative_email_intents SET token_finalized_at=NOW() \
        WHERE operation_id=$1 AND claim_id=$2 AND state='submitted' AND token_finalized_at IS NULL",
    )
    .bind(operation_id)
    .bind(claim_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

async fn cleanup_failed(state: &AppState, operation_id: Uuid, claim_id: Uuid) -> AppResult<()> {
    let mut tx = state.db.begin().await?;
    constrain_transaction(&mut tx).await?;
    if let Some(intent) = load_terminal(&mut tx, operation_id, claim_id, "failed").await? {
        cleanup_token(&mut tx, &intent).await?;
        sqlx::query("UPDATE administrative_email_intents SET recovery_token_id=NULL,verification_token_id=NULL \
            WHERE operation_id=$1 AND claim_id=$2 AND state='failed' \
            AND (recovery_token_id IS NOT NULL OR verification_token_id IS NOT NULL)")
            .bind(operation_id).bind(claim_id).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    Ok(())
}

async fn cleanup_one_failed(state: &AppState) -> AppResult<bool> {
    let candidate = sqlx::query_as::<_, (Uuid, Uuid)>(
        "SELECT operation_id,claim_id FROM administrative_email_intents WHERE state='failed' \
         AND (recovery_token_id IS NOT NULL OR verification_token_id IS NOT NULL) \
         ORDER BY updated_at LIMIT 1",
    )
    .fetch_optional(&state.db)
    .await?;
    let Some((operation_id, claim_id)) = candidate else {
        return Ok(false);
    };
    cleanup_failed(state, operation_id, claim_id).await?;
    Ok(true)
}

async fn load_terminal(
    connection: &mut PgConnection,
    operation_id: Uuid,
    claim_id: Uuid,
    state: &str,
) -> AppResult<Option<Intent>> {
    let user_id = sqlx::query_scalar::<_, Uuid>(
        "SELECT target_user_id FROM administrative_email_intents WHERE operation_id=$1",
    )
    .bind(operation_id)
    .fetch_optional(&mut *connection)
    .await?;
    let Some(user_id) = user_id else {
        return Ok(None);
    };
    sqlx::query("SELECT id FROM users WHERE id=$1 FOR UPDATE")
        .bind(user_id)
        .execute(&mut *connection)
        .await?;
    let intent = sqlx::query_as::<_, Intent>(
        "SELECT operation_id,target_user_id,kind,recovery_token_id,verification_token_id,key_version, \
         nonce,ciphertext,message_id,attempt_count,claim_id FROM administrative_email_intents \
         WHERE operation_id=$1 AND claim_id=$2 AND state=$3 \
         AND ($3 <> 'submitted' OR token_finalized_at IS NULL)",
    ).bind(operation_id).bind(claim_id).bind(state).fetch_optional(&mut *connection).await?;
    // Account serialization protects token lifecycle; exact claim CAS fences the eventual marker
    Ok(intent)
}

async fn validate_token(
    connection: &mut PgConnection,
    intent: &Intent,
    expected_hash: &str,
) -> AppResult<bool> {
    let Some(token_id) = intent.token_id() else {
        return Ok(false);
    };
    match intent.kind.as_str() {
        "password_recovery" => {
            password_reset::administrative::validate(
                connection,
                intent.target_user_id,
                token_id,
                expected_hash,
            )
            .await
        }
        "email_verification" => {
            email_verification::administrative::validate(
                connection,
                intent.target_user_id,
                token_id,
                expected_hash,
            )
            .await
        }
        _ => Ok(false),
    }
}

async fn cleanup_token(connection: &mut PgConnection, intent: &Intent) -> AppResult<()> {
    let Some(token_id) = intent.token_id() else {
        return Ok(());
    };
    match intent.kind.as_str() {
        "password_recovery" => {
            password_reset::administrative::cleanup(connection, intent.target_user_id, token_id)
                .await
        }
        "email_verification" => {
            email_verification::administrative::cleanup(connection, intent.target_user_id, token_id)
                .await
        }
        _ => Ok(()),
    }
}

async fn constrain_transaction(connection: &mut PgConnection) -> AppResult<()> {
    sqlx::query("SET LOCAL lock_timeout='2s'")
        .execute(&mut *connection)
        .await?;
    sqlx::query("SET LOCAL statement_timeout='5s'")
        .execute(&mut *connection)
        .await?;
    sqlx::query("SET LOCAL idle_in_transaction_session_timeout='5s'")
        .execute(&mut *connection)
        .await?;
    Ok(())
}

#[cfg(test)]
#[path = "email_worker_tests.rs"]
mod tests;
