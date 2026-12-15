//! Bounded administrative email dispatch with conservative SMTP reconciliation

use std::{
    collections::VecDeque,
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection};
use tokio::sync::watch;
use uuid::Uuid;

use super::operation::{
    ADMIN_RECOVERY_MINIMUM_TOKEN_REMAINING_SECONDS, ADMIN_RECOVERY_SEND_DEADLINE_SECONDS,
};
use crate::common::crypto::outbox as outbox_crypto;
use crate::common::email::{AdministrativeSubmission, OutgoingEmail};
use crate::common::errors::{AppError, AppResult};
use crate::modules::{email_verification, password_reset};
use crate::AppState;

const MAX_ATTEMPTS: i32 = 3;
const SEND_DEADLINE: Duration = Duration::from_secs(ADMIN_RECOVERY_SEND_DEADLINE_SECONDS);
const IDLE_DELAY: Duration = Duration::from_millis(500);
const TERMINAL_RETRY_BASE: Duration = Duration::from_secs(1);
const TERMINAL_RETRY_MAX: Duration = Duration::from_secs(60);
const DEFERRED_OPERATION_LIMIT: usize = 256;
const COMPLETION_PERSISTENCE_ATTEMPTS: usize = 3;
const COMPLETION_PERSISTENCE_RETRY_DELAY: Duration = Duration::from_millis(100);
const COMPLETION_PERSISTENCE_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(1);
/// Bounds retained SMTP outcomes before the worker pauses new submissions
const PENDING_COMPLETION_LIMIT: usize = 8;
const SHUTDOWN_COMPLETION_DRAIN_BUDGET: Duration = Duration::from_secs(5);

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

#[derive(Default)]
struct RetryBackoff {
    retry_at: Option<Instant>,
    next_delay: Option<Duration>,
}

impl RetryBackoff {
    fn defer(&mut self) {
        let delay = self.next_delay.unwrap_or(TERMINAL_RETRY_BASE);
        self.retry_at = Some(Instant::now() + delay);
        self.next_delay = Some(delay.saturating_mul(2).min(TERMINAL_RETRY_MAX));
    }
}

struct DeferredOperation {
    operation_id: Uuid,
    backoff: RetryBackoff,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct CompletionTarget {
    state: &'static str,
    category: Option<&'static str>,
}

struct PendingCompletion {
    operation_id: Uuid,
    claim_id: Uuid,
    target: CompletionTarget,
    backoff: RetryBackoff,
}

enum CompletionPersistence {
    Established,
    Retry,
    Superseded,
}

#[derive(Default)]
pub(super) struct WorkerProgress {
    claim_cursor: Option<Uuid>,
    finalization_cursor: Option<Uuid>,
    cleanup_cursor: Option<Uuid>,
    pending_completions: VecDeque<PendingCompletion>,
    finalization_backoff: VecDeque<DeferredOperation>,
    cleanup_backoff: VecDeque<DeferredOperation>,
    decryption_backoff: VecDeque<DeferredOperation>,
}

impl WorkerProgress {
    fn defer_decryption(&mut self, operation_id: Uuid) {
        defer_operation(&mut self.decryption_backoff, operation_id);
    }

    fn clear_decryption_defer(&mut self, operation_id: Uuid) {
        clear_deferred_operation(&mut self.decryption_backoff, operation_id);
    }

    fn deferred_decryption_ids(&self) -> Vec<Uuid> {
        deferred_operation_ids(&self.decryption_backoff)
    }

    fn defer_finalization(&mut self, operation_id: Uuid) {
        defer_operation(&mut self.finalization_backoff, operation_id);
    }

    fn clear_finalization_defer(&mut self, operation_id: Uuid) {
        clear_deferred_operation(&mut self.finalization_backoff, operation_id);
    }

    fn deferred_finalization_ids(&self) -> Vec<Uuid> {
        deferred_operation_ids(&self.finalization_backoff)
    }

    fn defer_cleanup(&mut self, operation_id: Uuid) {
        defer_operation(&mut self.cleanup_backoff, operation_id);
    }

    fn clear_cleanup_defer(&mut self, operation_id: Uuid) {
        clear_deferred_operation(&mut self.cleanup_backoff, operation_id);
    }

    fn deferred_cleanup_ids(&self) -> Vec<Uuid> {
        deferred_operation_ids(&self.cleanup_backoff)
    }
}

fn defer_operation(queue: &mut VecDeque<DeferredOperation>, operation_id: Uuid) {
    if let Some(deferred) = queue
        .iter_mut()
        .find(|deferred| deferred.operation_id == operation_id)
    {
        deferred.backoff.defer();
        return;
    }
    if queue.len() == DEFERRED_OPERATION_LIMIT {
        queue.pop_front();
    }
    let mut backoff = RetryBackoff::default();
    backoff.defer();
    queue.push_back(DeferredOperation {
        operation_id,
        backoff,
    });
}

fn clear_deferred_operation(queue: &mut VecDeque<DeferredOperation>, operation_id: Uuid) {
    queue.retain(|deferred| deferred.operation_id != operation_id);
}

fn deferred_operation_ids(queue: &VecDeque<DeferredOperation>) -> Vec<Uuid> {
    let now = Instant::now();
    queue
        .iter()
        .filter(|deferred| {
            deferred
                .backoff
                .retry_at
                .is_some_and(|retry_at| retry_at > now)
        })
        .map(|deferred| deferred.operation_id)
        .collect()
}

/// The composition root owns cancellation and joins this single bounded loop
pub async fn worker_loop(state: AppState, mut shutdown: watch::Receiver<bool>) {
    let mut progress = WorkerProgress::default();
    loop {
        if *shutdown.borrow() {
            drain_pending_completions_on_shutdown(&state, &mut progress).await;
            return;
        }
        match process_one_with_progress(&state, &mut progress).await {
            Ok(true) => continue,
            Ok(false) => {}
            Err(_) => tracing::warn!(
                category = "administrative_email_processing_failed",
                "administrative email worker iteration failed"
            ),
        }
        tokio::select! {
            _ = tokio::time::sleep(IDLE_DELAY) => {},
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    drain_pending_completions_on_shutdown(&state, &mut progress).await;
                    return;
                }
            },
        }
    }
}

async fn drain_pending_completions_on_shutdown(state: &AppState, progress: &mut WorkerProgress) {
    let deadline = Instant::now() + SHUTDOWN_COMPLETION_DRAIN_BUDGET;
    let pending = progress
        .pending_completions
        .iter()
        .map(|item| (item.operation_id, item.claim_id, item.target))
        .collect::<Vec<_>>();
    let mut established = Vec::new();

    for (operation_id, claim_id, target) in pending {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let result = tokio::time::timeout(
            remaining,
            establish_claim_completion(state, operation_id, claim_id, target),
        )
        .await;
        match result {
            Ok(CompletionPersistence::Established) => {
                progress
                    .pending_completions
                    .retain(|item| item.operation_id != operation_id || item.claim_id != claim_id);
                established.push((operation_id, claim_id, target));
            }
            Ok(CompletionPersistence::Retry) => {
                tracing::warn!(
                    category = "administrative_email_shutdown_completion_retry_pending",
                    "queued SMTP outcome remains unresolved during bounded shutdown"
                );
            }
            Ok(CompletionPersistence::Superseded) => {
                progress
                    .pending_completions
                    .retain(|item| item.operation_id != operation_id || item.claim_id != claim_id);
                tracing::warn!(
                    category = "administrative_email_shutdown_completion_superseded",
                    "queued SMTP outcome is fenced by a missing or superseding claim"
                );
            }
            Err(_) => {
                tracing::warn!(
                    category = "administrative_email_shutdown_completion_deadline",
                    "queued SMTP outcome remains unresolved at the shutdown deadline"
                );
                break;
            }
        }
    }

    for (operation_id, claim_id, target) in established {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        if tokio::time::timeout(
            remaining,
            finish_claim_completion(state, operation_id, claim_id, target, progress),
        )
        .await
        .is_err()
        {
            tracing::warn!(
                category = "administrative_email_shutdown_finalization_deadline",
                "durable SMTP outcome was saved but follow-up work remains for worker restart"
            );
            break;
        }
    }

    if !progress.pending_completions.is_empty() {
        tracing::warn!(
            category = "administrative_email_shutdown_completion_drain_incomplete",
            "some queued SMTP outcomes will be reconciled by same-claim lease recovery"
        );
    }
}

/// Processes at most one submission or one finalization, without replaying unknown sends
pub async fn process_one(state: &AppState) -> AppResult<bool> {
    process_one_with_progress(state, &mut WorkerProgress::default()).await
}

pub(super) async fn process_one_with_progress(
    state: &AppState,
    progress: &mut WorkerProgress,
) -> AppResult<bool> {
    tokio::time::timeout(Duration::from_secs(45), process_one_inner(state, progress))
        .await
        .map_err(|_| {
            AppError::Internal("administrative email processing deadline exceeded".into())
        })?
}

async fn process_one_inner(state: &AppState, progress: &mut WorkerProgress) -> AppResult<bool> {
    recover_expired_claims(state).await?;
    if finalize_one(state, progress).await? {
        return Ok(true);
    }
    if cleanup_one_failed(state, progress).await? {
        return Ok(true);
    }
    if retry_pending_completion(state, progress).await? {
        return Ok(true);
    }
    if progress.pending_completions.len() >= PENDING_COMPLETION_LIMIT {
        return Ok(false);
    }
    if !state.email_sender.administrative_delivery_available() {
        return Ok(false);
    }
    let Some(claim) = claim_one(state, progress).await? else {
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
    complete_claim(state, &claim.intent, claim.id, outcome, progress).await?;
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

async fn claim_one(state: &AppState, progress: &mut WorkerProgress) -> AppResult<Option<Claim>> {
    // A process-local keyset cursor keeps a repeatedly unreadable row from pinning the queue
    let deferred_ids = progress.deferred_decryption_ids();
    let candidate = sqlx::query_as::<_, (Uuid, Uuid)>(
        "SELECT operation_id, target_user_id FROM administrative_email_intents \
         WHERE state IN ('pending','retry_pending') AND next_attempt_at <= NOW() \
         AND attempt_count < 3 AND NOT (operation_id = ANY($1::uuid[])) \
         AND ($2::uuid IS NULL OR operation_id > $2::uuid) \
         ORDER BY operation_id LIMIT 1",
    )
    .bind(deferred_ids.clone())
    .bind(progress.claim_cursor)
    .fetch_optional(&state.db)
    .await?;
    let candidate = match candidate {
        Some(candidate) => Some(candidate),
        None => {
            sqlx::query_as::<_, (Uuid, Uuid)>(
                "SELECT operation_id, target_user_id FROM administrative_email_intents \
                 WHERE state IN ('pending','retry_pending') AND next_attempt_at <= NOW() \
                 AND attempt_count < 3 AND NOT (operation_id = ANY($1::uuid[])) \
                 ORDER BY operation_id LIMIT 1",
            )
            .bind(deferred_ids.clone())
            .fetch_optional(&state.db)
            .await?
        }
    };
    let Some((operation_id, user_id)) = candidate else {
        return Ok(None);
    };
    progress.claim_cursor = Some(operation_id);
    let mut tx = state.db.begin().await?;
    constrain_transaction(&mut tx).await?;
    let account = sqlx::query_as::<_, (String, String, bool, bool)>(
        "SELECT email, status, password_hash IS NOT NULL, email_verified_at IS NOT NULL \
         FROM users WHERE id = $1 FOR UPDATE",
    )
    .bind(user_id)
    .fetch_optional(&mut *tx)
    .await?;
    // READ COMMITTED gives this separate Owner lookup a fresh snapshot after the user lock wait
    let is_owner = if account.is_some() {
        sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM owner_assignment WHERE user_id=$1)",
        )
        .bind(user_id)
        .fetch_one(&mut *tx)
        .await?
    } else {
        false
    };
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
    let target_can_receive = account
        .as_ref()
        .is_some_and(|(_, status, has_password, verified)| {
            !is_owner
                && status == "active"
                && *has_password
                && (intent.kind != "email_verification" || !*verified)
        });
    if !target_can_receive {
        lock_token_for_cleanup(&mut tx, &intent).await?;
    }
    let payload = if target_can_receive {
        match decrypt_payload(state, &intent) {
            Ok(payload) => {
                progress.clear_decryption_defer(operation_id);
                Some(payload)
            }
            Err(_) => {
                if token_can_still_be_used(&mut tx, &intent).await?
                    && token_has_minimum_lifetime(&mut tx, &intent).await?
                {
                    tx.rollback().await?;
                    progress.defer_decryption(operation_id);
                    tracing::warn!(
                        category = "administrative_email_payload_decryption_failed",
                        "eligible administrative email intent remains pending for recovery"
                    );
                    return Ok(None);
                }
                None
            }
        }
    } else {
        None
    };
    let token_valid = if let Some(payload) = &payload {
        let expected_hash = crate::common::tokens::sha256_hex(&payload.sensitive_code);
        validate_token(&mut tx, &intent, &expected_hash).await?
    } else {
        false
    };
    let token_has_useful_lifetime = if token_valid {
        token_has_minimum_lifetime(&mut tx, &intent).await?
    } else {
        false
    };
    let target_email_matches = account
        .as_ref()
        .zip(payload.as_ref())
        .is_some_and(|((email, _, _, _), payload)| email == &payload.to);
    let eligible =
        target_can_receive && target_email_matches && token_valid && token_has_useful_lifetime;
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
    let payload = payload.ok_or_else(|| {
        AppError::Internal("eligible administrative email payload is missing".into())
    })?;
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
        email: payload.into_email(),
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
    progress: &mut WorkerProgress,
) -> AppResult<()> {
    let target = match outcome {
        AdministrativeSubmission::Submitted => CompletionTarget {
            state: "submitted",
            category: None,
        },
        AdministrativeSubmission::Unknown => CompletionTarget {
            state: "dispatch_unknown",
            category: Some("smtp_uncertain"),
        },
        AdministrativeSubmission::PermanentNonacceptance => CompletionTarget {
            state: "failed",
            category: Some("smtp_rejected"),
        },
        AdministrativeSubmission::TransientNonacceptance
            if intent.attempt_count >= MAX_ATTEMPTS =>
        {
            CompletionTarget {
                state: "failed",
                category: Some("attempts_exhausted"),
            }
        }
        AdministrativeSubmission::TransientNonacceptance => CompletionTarget {
            state: "retry_pending",
            category: Some("smtp_transient"),
        },
    };

    // Record the known SMTP result before the first cancellable persistence await
    queue_pending_completion(progress, intent.operation_id, claim_id, target)?;
    match establish_claim_completion(state, intent.operation_id, claim_id, target).await {
        CompletionPersistence::Established => {
            clear_pending_completion(progress, intent.operation_id, claim_id);
            finish_claim_completion(state, intent.operation_id, claim_id, target, progress).await;
        }
        CompletionPersistence::Retry => {
            tracing::warn!(
                category = "administrative_email_completion_persistence_pending",
                "SMTP outcome awaits durable state confirmation"
            );
        }
        CompletionPersistence::Superseded => {
            clear_pending_completion(progress, intent.operation_id, claim_id);
            tracing::warn!(
                category = "administrative_email_completion_superseded",
                "SMTP outcome is fenced by a missing or superseding claim"
            );
        }
    }
    Ok(())
}

fn queue_pending_completion(
    progress: &mut WorkerProgress,
    operation_id: Uuid,
    claim_id: Uuid,
    target: CompletionTarget,
) -> AppResult<()> {
    if let Some(pending) = progress
        .pending_completions
        .iter_mut()
        .find(|pending| pending.operation_id == operation_id && pending.claim_id == claim_id)
    {
        if pending.target != target {
            return Err(AppError::Internal(
                "administrative email completion target conflicts for one claim".into(),
            ));
        }
        pending.backoff.defer();
        return Ok(());
    }
    if progress.pending_completions.len() >= PENDING_COMPLETION_LIMIT {
        return Err(AppError::Internal(
            "administrative email completion queue capacity invariant failed".into(),
        ));
    }
    let mut backoff = RetryBackoff::default();
    backoff.defer();
    progress.pending_completions.push_back(PendingCompletion {
        operation_id,
        claim_id,
        target,
        backoff,
    });
    Ok(())
}

fn clear_pending_completion(progress: &mut WorkerProgress, operation_id: Uuid, claim_id: Uuid) {
    progress
        .pending_completions
        .retain(|pending| pending.operation_id != operation_id || pending.claim_id != claim_id);
}

async fn establish_claim_completion(
    state: &AppState,
    operation_id: Uuid,
    claim_id: Uuid,
    target: CompletionTarget,
) -> CompletionPersistence {
    for attempt in 0..COMPLETION_PERSISTENCE_ATTEMPTS {
        let result = tokio::time::timeout(
            COMPLETION_PERSISTENCE_ATTEMPT_TIMEOUT,
            sqlx::query(
                "UPDATE administrative_email_intents SET state=$3,last_error_category=$4 \
                 WHERE operation_id=$1 AND claim_id=$2 AND (state='dispatching' \
                 OR (state='dispatch_unknown' AND last_error_category='lease_expired' \
                     AND $3 IN ('submitted','retry_pending','failed')))",
            )
            .bind(operation_id)
            .bind(claim_id)
            .bind(target.state)
            .bind(target.category)
            .execute(&state.db),
        )
        .await;
        if matches!(result, Ok(Ok(ref result)) if result.rows_affected() == 1) {
            return CompletionPersistence::Established;
        }

        let persisted = tokio::time::timeout(
            COMPLETION_PERSISTENCE_ATTEMPT_TIMEOUT,
            sqlx::query_as::<_, (String, Option<String>)>(
                "SELECT state,last_error_category FROM administrative_email_intents \
                 WHERE operation_id=$1 AND claim_id=$2",
            )
            .bind(operation_id)
            .bind(claim_id)
            .fetch_optional(&state.db),
        )
        .await;
        match persisted {
            Ok(Ok(Some((ref current, ref category))))
                if completion_target_is_established(target, current, category.as_deref()) =>
            {
                return CompletionPersistence::Established;
            }
            Ok(Ok(Some((ref current, _)))) if current == "dispatching" => {}
            Ok(Ok(Some((ref current, Some(ref category)))))
                if target.state != "dispatch_unknown"
                    && current == "dispatch_unknown"
                    && category == "lease_expired" => {}
            Ok(Ok(Some(_))) | Ok(Ok(None)) => {
                return CompletionPersistence::Superseded;
            }
            Ok(Err(_)) | Err(_) => {}
        }

        if attempt + 1 < COMPLETION_PERSISTENCE_ATTEMPTS {
            tokio::time::sleep(COMPLETION_PERSISTENCE_RETRY_DELAY).await;
        }
    }

    CompletionPersistence::Retry
}

fn completion_target_is_established(
    target: CompletionTarget,
    persisted_state: &str,
    persisted_category: Option<&str>,
) -> bool {
    if persisted_state != target.state {
        return false;
    }
    if target.state == "dispatch_unknown" {
        matches!(persisted_category, Some("smtp_uncertain" | "lease_expired"))
    } else {
        persisted_category == target.category
    }
}

async fn finish_claim_completion(
    state: &AppState,
    operation_id: Uuid,
    claim_id: Uuid,
    target: CompletionTarget,
    progress: &mut WorkerProgress,
) {
    if target.state == "submitted" {
        match finalize_claim(state, operation_id, claim_id).await {
            Ok(()) => progress.clear_finalization_defer(operation_id),
            Err(_) => {
                progress.finalization_cursor = Some(operation_id);
                progress.defer_finalization(operation_id);
                tracing::warn!(
                    category = "administrative_email_finalization_failed",
                    "submitted administrative email remains durably pending finalization"
                );
            }
        }
    } else if target.state == "failed" {
        match cleanup_failed(state, operation_id, claim_id).await {
            Ok(()) => progress.clear_cleanup_defer(operation_id),
            Err(_) => {
                progress.cleanup_cursor = Some(operation_id);
                progress.defer_cleanup(operation_id);
                tracing::warn!(
                    category = "administrative_email_cleanup_failed",
                    "failed administrative email token cleanup remains pending"
                );
            }
        }
    }
}

async fn retry_pending_completion(
    state: &AppState,
    progress: &mut WorkerProgress,
) -> AppResult<bool> {
    let now = Instant::now();
    let pending_index = progress.pending_completions.iter().position(|pending| {
        pending
            .backoff
            .retry_at
            .is_none_or(|retry_at| retry_at <= now)
    });
    let Some(pending_index) = pending_index else {
        return Ok(false);
    };
    let pending = &mut progress.pending_completions[pending_index];
    let (operation_id, claim_id, target) = (pending.operation_id, pending.claim_id, pending.target);
    // Keep a bounded retry deadline even if the persistence future is canceled
    pending.backoff.defer();

    match establish_claim_completion(state, operation_id, claim_id, target).await {
        CompletionPersistence::Established => {
            clear_pending_completion(progress, operation_id, claim_id);
            finish_claim_completion(state, operation_id, claim_id, target, progress).await;
            Ok(true)
        }
        CompletionPersistence::Retry => {
            tracing::warn!(
                category = "administrative_email_completion_persistence_retry_failed",
                "SMTP outcome remains pending durable state confirmation"
            );
            Ok(false)
        }
        CompletionPersistence::Superseded => {
            clear_pending_completion(progress, operation_id, claim_id);
            tracing::warn!(
                category = "administrative_email_completion_superseded",
                "pending SMTP outcome is fenced by a missing or superseding claim"
            );
            Ok(false)
        }
    }
}

async fn finalize_one(state: &AppState, progress: &mut WorkerProgress) -> AppResult<bool> {
    let deferred_ids = progress.deferred_finalization_ids();
    let candidate = sqlx::query_as::<_, (Uuid, Uuid)>(
        "SELECT operation_id,claim_id FROM administrative_email_intents WHERE state='submitted' \
         AND token_finalized_at IS NULL AND NOT (operation_id = ANY($1::uuid[])) \
         AND ($2::uuid IS NULL OR operation_id > $2::uuid) \
         ORDER BY operation_id LIMIT 1",
    )
    .bind(deferred_ids.clone())
    .bind(progress.finalization_cursor)
    .fetch_optional(&state.db)
    .await?;
    let candidate = match candidate {
        Some(candidate) => Some(candidate),
        None => {
            sqlx::query_as::<_, (Uuid, Uuid)>(
                "SELECT operation_id,claim_id FROM administrative_email_intents \
                 WHERE state='submitted' AND token_finalized_at IS NULL \
                 AND NOT (operation_id = ANY($1::uuid[])) \
                 ORDER BY operation_id LIMIT 1",
            )
            .bind(deferred_ids.clone())
            .fetch_optional(&state.db)
            .await?
        }
    };
    let Some((operation_id, claim_id)) = candidate else {
        return Ok(false);
    };
    progress.finalization_cursor = Some(operation_id);
    match finalize_claim(state, operation_id, claim_id).await {
        Ok(()) => {
            progress.clear_finalization_defer(operation_id);
            Ok(true)
        }
        Err(_) => {
            progress.defer_finalization(operation_id);
            tracing::warn!(
                category = "administrative_email_finalization_failed",
                "submitted administrative email remains durably pending finalization"
            );
            Ok(false)
        }
    }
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

async fn cleanup_one_failed(state: &AppState, progress: &mut WorkerProgress) -> AppResult<bool> {
    let deferred_ids = progress.deferred_cleanup_ids();
    let candidate = sqlx::query_as::<_, (Uuid, Uuid)>(
        "SELECT operation_id,claim_id FROM administrative_email_intents WHERE state='failed' \
         AND (recovery_token_id IS NOT NULL OR verification_token_id IS NOT NULL) \
         AND NOT (operation_id = ANY($1::uuid[])) \
         AND ($2::uuid IS NULL OR operation_id > $2::uuid) \
         ORDER BY operation_id LIMIT 1",
    )
    .bind(deferred_ids.clone())
    .bind(progress.cleanup_cursor)
    .fetch_optional(&state.db)
    .await?;
    let candidate = match candidate {
        Some(candidate) => Some(candidate),
        None => {
            sqlx::query_as::<_, (Uuid, Uuid)>(
                "SELECT operation_id,claim_id FROM administrative_email_intents \
                 WHERE state='failed' AND (recovery_token_id IS NOT NULL OR verification_token_id IS NOT NULL) \
                 AND NOT (operation_id = ANY($1::uuid[])) \
                 ORDER BY operation_id LIMIT 1",
            )
            .bind(deferred_ids.clone())
            .fetch_optional(&state.db)
            .await?
        }
    };
    let Some((operation_id, claim_id)) = candidate else {
        return Ok(false);
    };
    progress.cleanup_cursor = Some(operation_id);
    match cleanup_failed(state, operation_id, claim_id).await {
        Ok(()) => {
            progress.clear_cleanup_defer(operation_id);
            Ok(true)
        }
        Err(_) => {
            progress.defer_cleanup(operation_id);
            tracing::warn!(
                category = "administrative_email_cleanup_failed",
                "failed administrative email token cleanup remains pending"
            );
            Ok(false)
        }
    }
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

async fn lock_token_for_cleanup(connection: &mut PgConnection, intent: &Intent) -> AppResult<()> {
    let Some(token_id) = intent.token_id() else {
        return Ok(());
    };
    match intent.kind.as_str() {
        "password_recovery" => {
            sqlx::query_scalar::<_, Uuid>(
                "SELECT id FROM password_reset_tokens WHERE id=$1 AND user_id=$2 FOR UPDATE",
            )
            .bind(token_id)
            .bind(intent.target_user_id)
            .fetch_optional(&mut *connection)
            .await?;
        }
        "email_verification" => {
            sqlx::query_scalar::<_, Uuid>(
                "SELECT id FROM email_verification_tokens WHERE id=$1 AND user_id=$2 FOR UPDATE",
            )
            .bind(token_id)
            .bind(intent.target_user_id)
            .fetch_optional(&mut *connection)
            .await?;
        }
        _ => {}
    }
    Ok(())
}

async fn token_can_still_be_used(
    connection: &mut PgConnection,
    intent: &Intent,
) -> AppResult<bool> {
    let Some(token_id) = intent.token_id() else {
        return Ok(false);
    };
    let eligible = match intent.kind.as_str() {
        "password_recovery" => {
            sqlx::query_scalar::<_, bool>(
                "SELECT token.used_at IS NULL AND token.expires_at > clock_timestamp() \
             AND EXISTS(SELECT 1 FROM public.password_reset_delivery_reservations reservation \
                       WHERE reservation.token_id=token.id) \
             AND EXISTS(SELECT 1 FROM public.users user_row WHERE user_row.id=token.user_id \
                       AND user_row.status='active' AND user_row.password_hash IS NOT NULL) \
             FROM public.password_reset_tokens token \
             WHERE token.id=$1 AND token.user_id=$2 FOR UPDATE OF token",
            )
            .bind(token_id)
            .bind(intent.target_user_id)
            .fetch_optional(&mut *connection)
            .await?
        }
        "email_verification" => {
            sqlx::query_scalar::<_, bool>(
                "SELECT token.used_at IS NULL AND token.expires_at > clock_timestamp() \
             AND EXISTS(SELECT 1 FROM public.users user_row WHERE user_row.id=token.user_id \
                       AND user_row.status='active' AND user_row.password_hash IS NOT NULL \
                       AND user_row.email_verified_at IS NULL \
                       AND user_row.email_verification_generation=token.generation) \
             FROM public.email_verification_tokens token \
             WHERE token.id=$1 AND token.user_id=$2 FOR UPDATE OF token",
            )
            .bind(token_id)
            .bind(intent.target_user_id)
            .fetch_optional(&mut *connection)
            .await?
        }
        _ => None,
    };
    Ok(eligible.unwrap_or(false))
}

async fn token_has_minimum_lifetime(
    connection: &mut PgConnection,
    intent: &Intent,
) -> AppResult<bool> {
    let Some(token_id) = intent.token_id() else {
        return Ok(false);
    };
    let minimum_seconds = ADMIN_RECOVERY_MINIMUM_TOKEN_REMAINING_SECONDS as f64;
    let remaining = match intent.kind.as_str() {
        "password_recovery" => sqlx::query_scalar::<_, bool>(
            "SELECT expires_at > clock_timestamp() + (interval '1 second' * $3::double precision) \
                 FROM password_reset_tokens WHERE id=$1 AND user_id=$2 FOR UPDATE",
        )
        .bind(token_id)
        .bind(intent.target_user_id)
        .bind(minimum_seconds)
        .fetch_optional(&mut *connection)
        .await?,
        "email_verification" => sqlx::query_scalar::<_, bool>(
            "SELECT expires_at > clock_timestamp() + (interval '1 second' * $3::double precision) \
                 FROM email_verification_tokens WHERE id=$1 AND user_id=$2 FOR UPDATE",
        )
        .bind(token_id)
        .bind(intent.target_user_id)
        .bind(minimum_seconds)
        .fetch_optional(&mut *connection)
        .await?,
        _ => None,
    };
    Ok(remaining.unwrap_or(false))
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
