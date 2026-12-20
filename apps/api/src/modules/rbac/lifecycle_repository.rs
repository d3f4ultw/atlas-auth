use chrono::{DateTime, Utc};
use sqlx::{Postgres, Transaction};
use thiserror::Error;
use uuid::Uuid;

const REGISTERED_PROOF_SECRET_DOMAIN: &str = "atlas-auth:admin-operation-proof:v2\0";

pub(crate) const MAX_OPEN_PER_ACTOR: i64 = 16;
pub(crate) const MAX_RETAINED_PER_ACTOR: i64 = 4096;
pub(crate) const MAX_PAGE_SIZE: i64 = 100;
const RECOVERY_TERMINAL_TAIL_SIZE: i64 = 8;

pub(crate) fn registered_proof_hash(secret: &str) -> String {
    crate::common::tokens::hash_refresh_token(&format!("{REGISTERED_PROOF_SECRET_DOMAIN}{secret}"))
}

pub(crate) struct NewLifecycleRecord {
    pub(crate) operation_id: Uuid,
    pub(crate) actor_user_id: Uuid,
    pub(crate) actor_session_id: Uuid,
    pub(crate) administrative_security_epoch: i64,
    pub(crate) target_user_id: Uuid,
    pub(crate) action: &'static str,
    pub(crate) intent_fingerprint: [u8; 32],
}

#[derive(Debug, Error)]
pub(crate) enum RegistrationError {
    #[error("an operation is already registered for this target")]
    Conflict,
    #[error("the actor lifecycle registration quota is full")]
    RateLimited,
    #[error(transparent)]
    Database(#[from] sqlx::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LifecycleStatus {
    Prepared,
    Committed,
    NotExecuted,
}

impl LifecycleStatus {
    fn from_database(value: &str) -> Result<Self, ReadError> {
        match value {
            "prepared" => Ok(Self::Prepared),
            "committed" => Ok(Self::Committed),
            "not_executed" => Ok(Self::NotExecuted),
            _ => Err(ReadError::InvalidStatus),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LockedLifecycleRecord {
    pub(crate) operation_id: Uuid,
    pub(crate) actor_user_id: Uuid,
    pub(crate) actor_session_id: Uuid,
    pub(crate) target_user_id: Uuid,
    pub(crate) action: String,
    pub(crate) administrative_security_epoch: i64,
    pub(crate) intent_fingerprint: Vec<u8>,
    pub(crate) status: LifecycleStatus,
    pub(crate) expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OwnedLifecycleRecord {
    pub(crate) operation_id: Uuid,
    pub(crate) status: LifecycleStatus,
    pub(crate) registered_at: DateTime<Utc>,
    pub(crate) expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LifecycleCursor {
    pub(crate) registered_at: DateTime<Utc>,
    pub(crate) operation_id: Uuid,
}

#[derive(Debug)]
pub(crate) struct LifecyclePage {
    pub(crate) items: Vec<OwnedLifecycleRecord>,
    pub(crate) has_more: bool,
    pub(crate) next_cursor: Option<LifecycleCursor>,
}

#[derive(Debug, Error)]
pub(crate) enum ReadError {
    #[error("lifecycle page limit is outside the supported range")]
    InvalidPageLimit,
    #[error("stored lifecycle status is invalid")]
    InvalidStatus,
    #[error(transparent)]
    Database(#[from] sqlx::Error),
}

#[derive(sqlx::FromRow)]
struct LifecycleRow {
    operation_id: Uuid,
    status: String,
    registered_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
}

impl TryFrom<LifecycleRow> for OwnedLifecycleRecord {
    type Error = ReadError;

    fn try_from(row: LifecycleRow) -> Result<Self, Self::Error> {
        Ok(Self {
            operation_id: row.operation_id,
            status: LifecycleStatus::from_database(&row.status)?,
            registered_at: row.registered_at,
            expires_at: row.expires_at,
        })
    }
}

#[derive(sqlx::FromRow)]
struct RegistrationCapacity {
    same_target_open: bool,
    open_count: i64,
    retained_count: i64,
}

#[derive(sqlx::FromRow)]
struct LockedLifecycleRow {
    operation_id: Uuid,
    actor_user_id: Uuid,
    actor_session_id: Uuid,
    target_user_id: Uuid,
    action: String,
    administrative_security_epoch: i64,
    intent_fingerprint: Vec<u8>,
    status: String,
    expires_at: DateTime<Utc>,
}

impl TryFrom<LockedLifecycleRow> for LockedLifecycleRecord {
    type Error = sqlx::Error;

    fn try_from(row: LockedLifecycleRow) -> Result<Self, Self::Error> {
        let status =
            LifecycleStatus::from_database(&row.status).map_err(|_| sqlx::Error::ColumnDecode {
                index: "status".into(),
                source: Box::new(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "stored lifecycle status is invalid",
                )),
            })?;
        if row.intent_fingerprint.len() != 32 {
            return Err(sqlx::Error::ColumnDecode {
                index: "intent_fingerprint".into(),
                source: Box::new(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "stored lifecycle fingerprint has an invalid length",
                )),
            });
        }

        Ok(Self {
            operation_id: row.operation_id,
            actor_user_id: row.actor_user_id,
            actor_session_id: row.actor_session_id,
            target_user_id: row.target_user_id,
            action: row.action,
            administrative_security_epoch: row.administrative_security_epoch,
            intent_fingerprint: row.intent_fingerprint,
            status,
            expires_at: row.expires_at,
        })
    }
}

/// Register only after the caller authenticates and acquires the actor and target row locks
/// The actor row lock serializes conflict and quota checks across that actor's sessions
pub(crate) async fn register_prepared(
    transaction: &mut Transaction<'_, Postgres>,
    record: &NewLifecycleRecord,
) -> Result<DateTime<Utc>, RegistrationError> {
    let retained_count = sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM public.administrative_operation_lifecycle
         WHERE actor_user_id = $1",
    )
    .bind(record.actor_user_id)
    .fetch_one(&mut **transaction)
    .await?;

    if retained_count >= MAX_RETAINED_PER_ACTOR {
        sqlx::query_scalar::<_, i64>(
            "SELECT public.prune_unrecoverable_administrative_operations($1, $2)",
        )
        .bind(record.actor_user_id)
        .bind(record.actor_session_id)
        .fetch_one(&mut **transaction)
        .await?;
    }

    finalize_expired_same_scope(transaction, record.actor_user_id, record.target_user_id).await?;

    let capacity = sqlx::query_as::<_, RegistrationCapacity>(
        "SELECT EXISTS (
             SELECT 1 FROM public.administrative_operation_lifecycle
             WHERE actor_user_id = $1 AND target_user_id = $2
               AND status = 'prepared' AND expires_at > statement_timestamp()
         ) AS same_target_open,
         (SELECT COUNT(*) FROM public.administrative_operation_lifecycle
          WHERE actor_user_id = $1 AND status = 'prepared'
            AND expires_at > statement_timestamp()) AS open_count,
         (SELECT COUNT(*) FROM public.administrative_operation_lifecycle
          WHERE actor_user_id = $1) AS retained_count",
    )
    .bind(record.actor_user_id)
    .bind(record.target_user_id)
    .fetch_one(&mut **transaction)
    .await?;

    if capacity.same_target_open {
        return Err(RegistrationError::Conflict);
    }
    if capacity.open_count >= MAX_OPEN_PER_ACTOR
        || capacity.retained_count >= MAX_RETAINED_PER_ACTOR
    {
        return Err(RegistrationError::RateLimited);
    }

    let expires_at = sqlx::query_scalar::<_, DateTime<Utc>>(
        "INSERT INTO public.administrative_operation_lifecycle
             (operation_id, actor_user_id, actor_session_id, administrative_security_epoch,
              target_user_id, action, intent_fingerprint)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         RETURNING expires_at",
    )
    .bind(record.operation_id)
    .bind(record.actor_user_id)
    .bind(record.actor_session_id)
    .bind(record.administrative_security_epoch)
    .bind(record.target_user_id)
    .bind(record.action)
    .bind(record.intent_fingerprint.as_slice())
    .fetch_one(&mut **transaction)
    .await?;

    Ok(expires_at)
}

/// Lock the exact session-owned row before an effect or resolution transition
pub(crate) async fn lock_registered(
    transaction: &mut Transaction<'_, Postgres>,
    actor_user_id: Uuid,
    actor_session_id: Uuid,
    operation_id: Uuid,
) -> Result<Option<LockedLifecycleRecord>, sqlx::Error> {
    let row = sqlx::query_as::<_, LockedLifecycleRow>(
        r#"SELECT operation_id, actor_user_id, actor_session_id, target_user_id, action,
                  administrative_security_epoch, intent_fingerprint, status, expires_at
           FROM public.administrative_operation_lifecycle
           WHERE actor_user_id = $1 AND actor_session_id = $2 AND operation_id = $3
           FOR UPDATE"#,
    )
    .bind(actor_user_id)
    .bind(actor_session_id)
    .bind(operation_id)
    .fetch_optional(&mut **transaction)
    .await?;

    row.map(LockedLifecycleRecord::try_from).transpose()
}

/// Commit only a still-open registration with its consumed proof and success audit
pub(crate) async fn mark_committed(
    transaction: &mut Transaction<'_, Postgres>,
    operation_id: Uuid,
) -> Result<bool, sqlx::Error> {
    let updated = sqlx::query_scalar::<_, Uuid>(
        r#"WITH sampled_time AS MATERIALIZED (
               SELECT clock_timestamp() AS at
           )
           UPDATE public.administrative_operation_lifecycle AS lifecycle
           SET status = 'committed', terminal_at = sampled_time.at
           FROM sampled_time
           WHERE lifecycle.operation_id = $1
             AND lifecycle.status = 'prepared'
             AND lifecycle.expires_at > sampled_time.at
             AND EXISTS (
                 SELECT 1 FROM public.administrative_action_proofs AS proof
                 WHERE proof.id = lifecycle.operation_id
                   AND proof.actor_user_id = lifecycle.actor_user_id
                   AND proof.actor_session_id = lifecycle.actor_session_id
                   AND proof.target_user_id = lifecycle.target_user_id
                   AND proof.action = lifecycle.action
                   AND proof.administrative_security_epoch = lifecycle.administrative_security_epoch
                   AND proof.consumed_at IS NOT NULL
                   AND proof.consumed_at <= sampled_time.at
                   AND proof.expires_at > sampled_time.at
             )
             AND EXISTS (
                 SELECT 1 FROM public.administrative_audit_events AS event
                 WHERE event.event_id = lifecycle.operation_id
                   AND event.actor_kind = 'user'
                   AND event.actor_user_id = lifecycle.actor_user_id
                   AND event.actor_session_id = lifecycle.actor_session_id
                   AND event.target_user_id = lifecycle.target_user_id
                   AND event.correlation_id = lifecycle.operation_id
                   AND event.request_id = lifecycle.operation_id
                   AND event.outcome = 'success'
                   AND event.action = CASE lifecycle.action
                       WHEN 'suspend_account' THEN 'user_suspended'
                       WHEN 'disable_account' THEN 'user_disabled'
                       WHEN 'reactivate_account' THEN 'user_reactivated'
                       WHEN 'revoke_session' THEN 'sessions_revoked'
                       WHEN 'send_password_recovery_email' THEN 'password_recovery_requested'
                       WHEN 'resend_email_verification' THEN 'email_verification_requested'
                       WHEN 'change_role' THEN 'role_changed'
                       ELSE NULL
                   END
             )
             AND CASE lifecycle.action
                 WHEN 'send_password_recovery_email' THEN EXISTS (
                     SELECT 1 FROM public.administrative_email_intents AS intent
                     WHERE intent.operation_id = lifecycle.operation_id
                       AND intent.target_user_id = lifecycle.target_user_id
                       AND intent.kind = 'password_recovery'
                       AND intent.state = 'pending'
                 )
                 WHEN 'resend_email_verification' THEN EXISTS (
                     SELECT 1 FROM public.administrative_email_intents AS intent
                     WHERE intent.operation_id = lifecycle.operation_id
                       AND intent.target_user_id = lifecycle.target_user_id
                       AND intent.kind = 'email_verification'
                       AND intent.state = 'pending'
                 )
                 ELSE TRUE
             END
           RETURNING lifecycle.operation_id"#,
    )
    .bind(operation_id)
    .fetch_optional(&mut **transaction)
    .await?;

    Ok(updated.is_some())
}

/// Resolve an owned operation only after its immutable deadline has passed
pub(crate) async fn resolve_owned(
    transaction: &mut Transaction<'_, Postgres>,
    actor_user_id: Uuid,
    actor_session_id: Uuid,
    operation_id: Uuid,
) -> Result<Option<LifecycleStatus>, sqlx::Error> {
    let Some(record) =
        lock_registered(transaction, actor_user_id, actor_session_id, operation_id).await?
    else {
        return Ok(None);
    };

    if record.status != LifecycleStatus::Prepared {
        return Ok(Some(record.status));
    }

    let terminalized = terminalize_expired_operation(transaction, operation_id).await?;
    Ok(Some(if terminalized {
        LifecycleStatus::NotExecuted
    } else {
        LifecycleStatus::Prepared
    }))
}

/// Serialize same-target preparation with effects and terminalize expired registrations
async fn finalize_expired_same_scope(
    transaction: &mut Transaction<'_, Postgres>,
    actor_user_id: Uuid,
    target_user_id: Uuid,
) -> Result<(), sqlx::Error> {
    let _locked_operations = sqlx::query_scalar::<_, Uuid>(
        r#"SELECT operation_id
           FROM public.administrative_operation_lifecycle
           WHERE actor_user_id = $1 AND target_user_id = $2 AND status = 'prepared'
           ORDER BY operation_id
           FOR UPDATE"#,
    )
    .bind(actor_user_id)
    .bind(target_user_id)
    .fetch_all(&mut **transaction)
    .await?;

    sqlx::query(
        r#"WITH sampled_time AS MATERIALIZED (
               SELECT clock_timestamp() AS at
           )
           UPDATE public.administrative_operation_lifecycle AS lifecycle
           SET status = 'not_executed', terminal_at = sampled_time.at
           FROM sampled_time
           WHERE lifecycle.actor_user_id = $1
             AND lifecycle.target_user_id = $2
             AND lifecycle.status = 'prepared'
             AND lifecycle.expires_at <= sampled_time.at"#,
    )
    .bind(actor_user_id)
    .bind(target_user_id)
    .execute(&mut **transaction)
    .await?;

    Ok(())
}

async fn terminalize_expired_operation(
    transaction: &mut Transaction<'_, Postgres>,
    operation_id: Uuid,
) -> Result<bool, sqlx::Error> {
    let updated = sqlx::query_scalar::<_, Uuid>(
        r#"WITH sampled_time AS MATERIALIZED (
               SELECT clock_timestamp() AS at
           )
           UPDATE public.administrative_operation_lifecycle AS lifecycle
           SET status = 'not_executed', terminal_at = sampled_time.at
           FROM sampled_time
           WHERE lifecycle.operation_id = $1
             AND lifecycle.status = 'prepared'
             AND lifecycle.expires_at <= sampled_time.at
           RETURNING lifecycle.operation_id"#,
    )
    .bind(operation_id)
    .fetch_optional(&mut **transaction)
    .await?;

    Ok(updated.is_some())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registered_proof_hash_is_purpose_separated_from_legacy_proofs() {
        let secret = crate::common::tokens::generate_refresh_token();
        let registered = registered_proof_hash(&secret);

        assert_eq!(registered.len(), 64);
        assert!(!crate::common::tokens::constant_time_eq(
            &registered,
            &crate::common::tokens::hash_refresh_token(&secret),
        ));
        assert_eq!(registered, registered_proof_hash(&secret));
    }
}

pub(crate) async fn find_owned_by_session(
    transaction: &mut Transaction<'_, Postgres>,
    actor_user_id: Uuid,
    actor_session_id: Uuid,
    operation_id: Uuid,
) -> Result<Option<OwnedLifecycleRecord>, ReadError> {
    let row = sqlx::query_as::<_, LifecycleRow>(
        "SELECT operation_id, status, registered_at, expires_at
         FROM public.administrative_operation_lifecycle
         WHERE actor_user_id = $1 AND actor_session_id = $2 AND operation_id = $3",
    )
    .bind(actor_user_id)
    .bind(actor_session_id)
    .bind(operation_id)
    .fetch_optional(&mut **transaction)
    .await?;

    row.map(OwnedLifecycleRecord::try_from).transpose()
}

pub(crate) async fn list_owned_by_session(
    transaction: &mut Transaction<'_, Postgres>,
    actor_user_id: Uuid,
    actor_session_id: Uuid,
    cursor: Option<&LifecycleCursor>,
    limit: i64,
    recovery: bool,
) -> Result<LifecyclePage, ReadError> {
    if !(1..=MAX_PAGE_SIZE).contains(&limit) {
        return Err(ReadError::InvalidPageLimit);
    }

    let fetch_limit = limit + 1;
    let rows = if recovery {
        if let Some(cursor) = cursor {
            sqlx::query_as::<_, LifecycleRow>(
                "WITH recent_terminal AS MATERIALIZED (
                     SELECT operation_id
                     FROM public.administrative_operation_lifecycle
                     WHERE actor_user_id = $1 AND actor_session_id = $2
                       AND status IN ('committed', 'not_executed')
                     ORDER BY terminal_at DESC, operation_id DESC
                     LIMIT $5
                 ), prepared_page AS MATERIALIZED (
                     SELECT operation_id, status, registered_at, expires_at
                     FROM public.administrative_operation_lifecycle
                     WHERE actor_user_id = $1 AND actor_session_id = $2
                       AND status = 'prepared'
                       AND (registered_at, operation_id) > ($3, $4)
                     ORDER BY registered_at, operation_id
                     LIMIT $6
                 ), terminal_page AS MATERIALIZED (
                     SELECT lifecycle.operation_id, lifecycle.status,
                            lifecycle.registered_at, lifecycle.expires_at
                     FROM public.administrative_operation_lifecycle AS lifecycle
                     INNER JOIN recent_terminal USING (operation_id)
                     WHERE lifecycle.actor_user_id = $1
                       AND lifecycle.actor_session_id = $2
                       AND (lifecycle.registered_at, lifecycle.operation_id) > ($3, $4)
                     ORDER BY lifecycle.registered_at, lifecycle.operation_id
                     LIMIT $6
                 )
                 SELECT operation_id, status, registered_at, expires_at
                 FROM (
                     SELECT * FROM prepared_page
                     UNION ALL
                     SELECT * FROM terminal_page
                 ) AS recovery_page
                 ORDER BY registered_at, operation_id
                 LIMIT $6",
            )
            .bind(actor_user_id)
            .bind(actor_session_id)
            .bind(cursor.registered_at)
            .bind(cursor.operation_id)
            .bind(RECOVERY_TERMINAL_TAIL_SIZE)
            .bind(fetch_limit)
            .fetch_all(&mut **transaction)
            .await?
        } else {
            sqlx::query_as::<_, LifecycleRow>(
                "WITH recent_terminal AS MATERIALIZED (
                     SELECT operation_id
                     FROM public.administrative_operation_lifecycle
                     WHERE actor_user_id = $1 AND actor_session_id = $2
                       AND status IN ('committed', 'not_executed')
                     ORDER BY terminal_at DESC, operation_id DESC
                     LIMIT $3
                 ), prepared_page AS MATERIALIZED (
                     SELECT operation_id, status, registered_at, expires_at
                     FROM public.administrative_operation_lifecycle
                     WHERE actor_user_id = $1 AND actor_session_id = $2
                       AND status = 'prepared'
                     ORDER BY registered_at, operation_id
                     LIMIT $4
                 ), terminal_page AS MATERIALIZED (
                     SELECT lifecycle.operation_id, lifecycle.status,
                            lifecycle.registered_at, lifecycle.expires_at
                     FROM public.administrative_operation_lifecycle AS lifecycle
                     INNER JOIN recent_terminal USING (operation_id)
                     WHERE lifecycle.actor_user_id = $1
                       AND lifecycle.actor_session_id = $2
                     ORDER BY lifecycle.registered_at, lifecycle.operation_id
                     LIMIT $4
                 )
                 SELECT operation_id, status, registered_at, expires_at
                 FROM (
                     SELECT * FROM prepared_page
                     UNION ALL
                     SELECT * FROM terminal_page
                 ) AS recovery_page
                 ORDER BY registered_at, operation_id
                 LIMIT $4",
            )
            .bind(actor_user_id)
            .bind(actor_session_id)
            .bind(RECOVERY_TERMINAL_TAIL_SIZE)
            .bind(fetch_limit)
            .fetch_all(&mut **transaction)
            .await?
        }
    } else if let Some(cursor) = cursor {
        sqlx::query_as::<_, LifecycleRow>(
            "SELECT operation_id, status, registered_at, expires_at
             FROM public.administrative_operation_lifecycle
             WHERE actor_user_id = $1 AND actor_session_id = $2
               AND (registered_at, operation_id) > ($3, $4)
             ORDER BY registered_at, operation_id
             LIMIT $5",
        )
        .bind(actor_user_id)
        .bind(actor_session_id)
        .bind(cursor.registered_at)
        .bind(cursor.operation_id)
        .bind(fetch_limit)
        .fetch_all(&mut **transaction)
        .await?
    } else {
        sqlx::query_as::<_, LifecycleRow>(
            "SELECT operation_id, status, registered_at, expires_at
             FROM public.administrative_operation_lifecycle
             WHERE actor_user_id = $1 AND actor_session_id = $2
             ORDER BY registered_at, operation_id
             LIMIT $3",
        )
        .bind(actor_user_id)
        .bind(actor_session_id)
        .bind(fetch_limit)
        .fetch_all(&mut **transaction)
        .await?
    };

    let has_more = rows.len() > limit as usize;
    let mut items = rows
        .into_iter()
        .map(OwnedLifecycleRecord::try_from)
        .collect::<Result<Vec<_>, _>>()?;
    items.truncate(limit as usize);
    let next_cursor = if has_more {
        items.last().map(|item| LifecycleCursor {
            registered_at: item.registered_at,
            operation_id: item.operation_id,
        })
    } else {
        None
    };

    Ok(LifecyclePage {
        items,
        has_more,
        next_cursor,
    })
}
