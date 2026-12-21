#[path = "email_effect.rs"]
mod email_effect;
pub(crate) use email_effect::execute_email;

use sqlx::{Connection, PgConnection, PgPool, Postgres, Transaction};
use std::sync::atomic::{AtomicBool, Ordering};
use uuid::Uuid;

use crate::{
    common::{
        errors::{AppError, AppResult},
        tokens,
    },
    AppState,
};

use super::{
    operation::{target_state_digest, ExpectedTarget, MutationError, SensitiveOperation},
    policy::{AssignedRole, EffectiveRole, TargetAccount, TargetScope},
    repository,
};

const MAX_GUARDED_ATTEMPTS: usize = 3;

enum GuardedError {
    Database(sqlx::Error),
    Application(AppError),
    Rollback(sqlx::Error),
    Commit(sqlx::Error),
    AuthRequired,
    SessionExpired,
    SessionRevoked,
    Forbidden,
    AssuranceRequired,
    TargetNotFound,
    TargetIneligible,
    StateConflict,
    ProofInvalid,
    ProofAlreadyConsumed,
    ProofExpired,
    OperationConflict,
}

impl GuardedError {
    fn retryable(&self) -> bool {
        matches!(self, Self::Database(error)
            if matches!(error.as_database_error().and_then(|error| error.code()).as_deref(),
                Some("40P01" | "40001")))
    }

    fn into_app(self) -> AppError {
        match self {
            Self::Database(error) => AppError::from(error),
            Self::Application(error) => error,
            Self::Rollback(_) => {
                AppError::Internal("administrative transaction rollback failed".into())
            }
            Self::Commit(_) => {
                AppError::Internal("administrative transaction commit outcome is unknown".into())
            }
            Self::AuthRequired | Self::SessionExpired | Self::SessionRevoked => {
                AppError::Authentication("invalid or expired administrative session".into())
            }
            Self::Forbidden
            | Self::AssuranceRequired
            | Self::TargetNotFound
            | Self::TargetIneligible
            | Self::StateConflict
            | Self::ProofInvalid
            | Self::ProofAlreadyConsumed
            | Self::ProofExpired
            | Self::OperationConflict => denied(),
        }
    }

    fn into_mutation(self) -> MutationError {
        match self {
            Self::Application(error) => MutationError::App(error),
            Self::Database(error) => MutationError::App(AppError::from(error)),
            Self::Rollback(_) | Self::Commit(_) => MutationError::OutcomeUnknown,
            Self::AuthRequired => MutationError::AuthRequired,
            Self::SessionExpired => MutationError::SessionExpired,
            Self::SessionRevoked => MutationError::SessionRevoked,
            Self::Forbidden => MutationError::Forbidden,
            Self::AssuranceRequired => MutationError::AssuranceRequired,
            Self::TargetNotFound => MutationError::TargetNotFound,
            Self::TargetIneligible => MutationError::TargetIneligible,
            Self::StateConflict => MutationError::StateConflict,
            Self::ProofInvalid => MutationError::ProofInvalid,
            Self::ProofAlreadyConsumed => MutationError::ProofConsumed,
            Self::ProofExpired => MutationError::ProofExpired,
            Self::OperationConflict => MutationError::OperationConflict,
        }
    }
}

impl From<sqlx::Error> for GuardedError {
    fn from(error: sqlx::Error) -> Self {
        Self::Database(error)
    }
}

impl From<AppError> for GuardedError {
    fn from(error: AppError) -> Self {
        Self::Application(error)
    }
}

impl From<repository::AuthorityError> for GuardedError {
    fn from(error: repository::AuthorityError) -> Self {
        match error {
            repository::AuthorityError::Database(error) => Self::Database(error),
            repository::AuthorityError::Policy(error) => Self::Application(error),
        }
    }
}

type GuardedResult<T> = Result<T, GuardedError>;

fn denied() -> AppError {
    AppError::Forbidden("administrative authorization denied".into())
}

/// An issuance observation only, never a capability to mutate or commit
pub(super) struct LockedScope {
    pub(super) actor_epoch: i64,
    pub(super) actor_role: EffectiveRole,
    pub(super) target_state_digest: [u8; 32],
}

/// Lock and recheck the account and session facts in a caller-owned transaction
/// The returned observation does not survive the locks as mutation authority
pub(super) async fn lock_scope(
    transaction: &mut Transaction<'_, Postgres>,
    actor_id: Uuid,
    actor_session_id: Uuid,
    target_id: Uuid,
    operation: SensitiveOperation,
) -> AppResult<LockedScope> {
    lock_scope_checked(
        transaction,
        actor_id,
        actor_session_id,
        target_id,
        operation,
        None,
    )
    .await
    .map_err(GuardedError::into_app)
}

pub(super) async fn lock_scope_for_expected(
    transaction: &mut Transaction<'_, Postgres>,
    actor_id: Uuid,
    actor_session_id: Uuid,
    target_id: Uuid,
    operation: SensitiveOperation,
    expected: &ExpectedTarget,
) -> Result<LockedScope, MutationError> {
    lock_scope_checked(
        transaction,
        actor_id,
        actor_session_id,
        target_id,
        operation,
        Some(expected),
    )
    .await
    .map_err(GuardedError::into_mutation)
}

pub(super) async fn lock_scope_for_issuance(
    transaction: &mut Transaction<'_, Postgres>,
    actor_id: Uuid,
    actor_session_id: Uuid,
    target_id: Uuid,
    operation: SensitiveOperation,
) -> Result<LockedScope, MutationError> {
    lock_scope_checked(
        transaction,
        actor_id,
        actor_session_id,
        target_id,
        operation,
        None,
    )
    .await
    .map_err(GuardedError::into_mutation)
}

/// Recheck issuance liveness without acquiring authority or target row locks
pub(super) async fn recheck_registered_issuance(
    transaction: &mut Transaction<'_, Postgres>,
    actor_id: Uuid,
    session_id: Uuid,
    target_id: Uuid,
    operation: SensitiveOperation,
    epoch: i64,
) -> Result<(), MutationError> {
    recheck_liveness(
        transaction,
        actor_id,
        session_id,
        target_id,
        operation,
        epoch,
        None,
        true,
    )
    .await
    .map_err(GuardedError::into_mutation)
}

async fn lock_scope_checked(
    transaction: &mut Transaction<'_, Postgres>,
    actor_id: Uuid,
    actor_session_id: Uuid,
    target_id: Uuid,
    operation: SensitiveOperation,
    expected: Option<&ExpectedTarget>,
) -> GuardedResult<LockedScope> {
    if actor_id.is_nil() || actor_session_id.is_nil() || target_id.is_nil() || actor_id == target_id
    {
        return Err(GuardedError::TargetNotFound);
    }

    // Reject inadmissible callers before they can wait on another account's row
    // Locked authorization below remains definitive for every protected effect
    let preliminary_actor = repository::find_account_authority_raw(&mut **transaction, actor_id)
        .await?
        .ok_or(GuardedError::SessionRevoked)?;
    if preliminary_actor.status != "active" {
        return Err(GuardedError::SessionRevoked);
    }
    if !preliminary_actor.email_verified
        || !preliminary_actor.has_local_password
        || !preliminary_actor.has_current_local_totp_proof
        || !preliminary_actor.local_origin_proven
        || (matches!(operation, SensitiveOperation::ChangeRole { .. })
            && preliminary_actor.role != EffectiveRole::Owner)
        || (matches!(
            operation,
            SensitiveOperation::SuspendAccount
                | SensitiveOperation::DisableAccount
                | SensitiveOperation::ReactivateAccount
                | SensitiveOperation::RevokeSession { .. }
        ) && !matches!(
            preliminary_actor.role,
            EffectiveRole::Owner | EffectiveRole::Admin
        ))
    {
        return Err(GuardedError::Forbidden);
    }
    let preliminary_epoch: i64 =
        sqlx::query_scalar("SELECT administrative_security_epoch FROM public.users WHERE id=$1")
            .bind(actor_id)
            .fetch_one(&mut **transaction)
            .await?;
    recheck_liveness(
        transaction,
        actor_id,
        actor_session_id,
        target_id,
        operation,
        preliminary_epoch,
        None,
        false,
    )
    .await?;
    if repository::find_account_in_scope(
        &mut **transaction,
        TargetScope::new(actor_id, preliminary_actor.role),
        target_id,
    )
    .await?
    .is_none()
    {
        return Err(GuardedError::TargetNotFound);
    }

    let (first, second) = if actor_id < target_id {
        (actor_id, target_id)
    } else {
        (target_id, actor_id)
    };
    for user_id in [first, second] {
        let locked =
            sqlx::query_scalar::<_, Uuid>("SELECT id FROM public.users WHERE id = $1 FOR UPDATE")
                .bind(user_id)
                .fetch_optional(&mut **transaction)
                .await?;
        if locked.is_none() && user_id == actor_id {
            return Err(GuardedError::SessionRevoked);
        }
    }

    let actor = repository::find_account_authority_raw(&mut **transaction, actor_id)
        .await?
        .ok_or_else(denied)?;
    if actor.status != "active" {
        return Err(GuardedError::SessionRevoked);
    }
    if !actor.email_verified
        || !actor.has_local_password
        || !actor.has_current_local_totp_proof
        || !actor.local_origin_proven
        || actor.role != EffectiveRole::Owner
            && matches!(operation, SensitiveOperation::ChangeRole { .. })
        || (matches!(
            operation,
            SensitiveOperation::SuspendAccount
                | SensitiveOperation::DisableAccount
                | SensitiveOperation::ReactivateAccount
                | SensitiveOperation::RevokeSession { .. }
        ) && !matches!(actor.role, EffectiveRole::Owner | EffectiveRole::Admin))
    {
        return Err(GuardedError::Forbidden);
    }
    let session = sqlx::query_scalar::<_, Uuid>(
        "SELECT id FROM public.sessions WHERE id = $1 AND user_id = $2 FOR UPDATE",
    )
    .bind(actor_session_id)
    .bind(actor_id)
    .fetch_optional(&mut **transaction)
    .await?;
    if session.is_none() {
        return Err(GuardedError::SessionRevoked);
    }

    let epoch = sqlx::query_scalar::<_, i64>(
        "SELECT administrative_security_epoch FROM public.users WHERE id = $1",
    )
    .bind(actor_id)
    .fetch_one(&mut **transaction)
    .await?;
    recheck_liveness(
        transaction,
        actor_id,
        actor_session_id,
        target_id,
        operation,
        epoch,
        None,
        false,
    )
    .await?;
    let target = repository::find_account_authority_raw(&mut **transaction, target_id)
        .await?
        .ok_or(GuardedError::TargetNotFound)?;
    let (target_email, target_epoch): (String, i64) = sqlx::query_as(
        "SELECT email, administrative_security_epoch FROM public.users WHERE id = $1",
    )
    .bind(target_id)
    .fetch_one(&mut **transaction)
    .await?;
    let target_account = TargetAccount {
        id: target.user_id,
        role: target.role,
        status: &target.status,
        email_verified: target.email_verified,
        has_local_password: target.has_local_password,
        has_current_local_totp_proof: target.has_current_local_totp_proof,
        local_origin_proven: target.local_origin_proven,
    };
    if !TargetScope::new(actor_id, actor.role).allows(target_id, target.role, &target.status) {
        return Err(GuardedError::TargetNotFound);
    }
    if let Some(expected) = expected {
        if target.role != EffectiveRole::from(expected.assigned_role)
            || target.status != expected.status
            || target.email_verified != expected.email_verified
            || target_email != expected.email
        {
            return Err(GuardedError::StateConflict);
        }
    }
    if !operation.allows(actor_id, actor.role, &target_account) {
        return Err(GuardedError::TargetIneligible);
    }
    if let SensitiveOperation::RevokeSession { target_session_id } = operation {
        let session = sqlx::query_scalar::<_, Uuid>(
            "SELECT id FROM public.sessions WHERE id = $1 AND user_id = $2 FOR UPDATE",
        )
        .bind(target_session_id)
        .bind(target_id)
        .fetch_optional(&mut **transaction)
        .await?;
        if session.is_none() {
            return Err(denied().into());
        }
    }

    recheck_liveness(
        transaction,
        actor_id,
        actor_session_id,
        target_id,
        operation,
        epoch,
        None,
        true,
    )
    .await?;
    Ok(LockedScope {
        actor_epoch: epoch,
        actor_role: actor.role,
        target_state_digest: target_state_digest(&target_account, &target_email, target_epoch),
    })
}

/// Recheck time-sensitive facts after the final potentially blocking lock
async fn recheck_liveness(
    transaction: &mut Transaction<'_, Postgres>,
    actor_id: Uuid,
    actor_session_id: Uuid,
    target_id: Uuid,
    operation: SensitiveOperation,
    epoch: i64,
    revoked_session_at: Option<chrono::DateTime<chrono::Utc>>,
    check_target_session: bool,
) -> GuardedResult<()> {
    let eligible = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM public.users u JOIN public.sessions s ON s.user_id = u.id \
         WHERE u.id = $1 AND s.id = $2 AND u.status = 'active' \
           AND u.email_verified_at IS NOT NULL \
           AND u.password_hash IS NOT NULL AND u.password_hash <> '' \
           AND u.totp_enabled_at IS NOT NULL AND u.totp_enabled_at <= clock_timestamp() \
           AND u.totp_secret_encrypted IS NOT NULL \
           AND u.totp_secret_encrypted <> '' \
           AND ( \
               NOT EXISTS ( \
                   SELECT 1 FROM public.oauth_accounts google_identity \
                   WHERE google_identity.user_id = u.id \
                     AND google_identity.provider = 'google' \
               ) \
               OR EXISTS ( \
                   SELECT 1 FROM public.sessions local_origin \
                   WHERE local_origin.user_id = u.id \
                     AND local_origin.primary_authentication_method = 'password' \
                     AND local_origin.primary_authentication_verified_at IS NOT NULL \
                     AND local_origin.created_at < ( \
                         SELECT MIN(google_identity.created_at) \
                         FROM public.oauth_accounts google_identity \
                         WHERE google_identity.user_id = u.id \
                           AND google_identity.provider = 'google' \
                     ) \
                     AND local_origin.created_at <= clock_timestamp() \
               ) \
           ) \
           AND u.administrative_security_epoch = $3 AND u.administrative_security_epoch >= 0 \
           AND s.revoked_at IS NULL AND s.expires_at > clock_timestamp() \
           AND s.primary_authentication_method = 'password' \
           AND s.primary_authentication_verified_at IS NOT NULL \
           AND s.second_factor_type = 'totp' AND s.second_factor_verified_at IS NOT NULL \
           AND s.created_at >= u.totp_enabled_at AND s.created_at <= clock_timestamp() \
           AND s.primary_authentication_verified_at <= s.second_factor_verified_at \
           AND s.second_factor_verified_at <= clock_timestamp() \
           AND s.administrative_security_epoch = u.administrative_security_epoch)",
    )
    .bind(actor_id)
    .bind(actor_session_id)
    .bind(epoch)
    .fetch_one(&mut **transaction)
    .await?;
    if !eligible {
        let session = sqlx::query_as::<_, (bool, bool)>("SELECT revoked_at IS NOT NULL, expires_at > clock_timestamp() FROM public.sessions WHERE id = $1 AND user_id = $2")
            .bind(actor_session_id).bind(actor_id).fetch_optional(&mut **transaction).await?;
        return Err(match session {
            None | Some((true, _)) => GuardedError::SessionRevoked,
            Some((false, false)) => GuardedError::SessionExpired,
            Some((false, true)) => GuardedError::AssuranceRequired,
        });
    }

    if let (true, SensitiveOperation::RevokeSession { target_session_id }) =
        (check_target_session, operation)
    {
        let target_live = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT 1 FROM public.sessions WHERE id = $1 AND user_id = $2 \
             AND (($3::timestamptz IS NULL AND revoked_at IS NULL AND expires_at > clock_timestamp()) \
                  OR ($3::timestamptz IS NOT NULL AND revoked_at = $3)) \
             AND ($3::timestamptz IS NULL OR NOT EXISTS \
               (SELECT 1 FROM public.refresh_tokens WHERE session_id = $1 AND revoked_at IS NULL)))",
        )
        .bind(target_session_id)
        .bind(target_id)
        .bind(revoked_session_at)
        .fetch_one(&mut **transaction)
        .await?;
        if !target_live {
            return Err(denied().into());
        }
    }
    Ok(())
}

#[derive(sqlx::FromRow)]
struct ProofBinding {
    secret_hash: String,
    actor_user_id: Uuid,
    actor_session_id: Uuid,
    target_user_id: Uuid,
    action: String,
    parameters_digest: Vec<u8>,
    target_state_digest: Vec<u8>,
    administrative_security_epoch: i64,
}

/// Owns the transaction and cannot expose or reuse its authorization
struct GuardedTransaction<'pool> {
    transaction: Transaction<'pool, Postgres>,
    scope: LockedScope,
    actor_id: Uuid,
    actor_session_id: Uuid,
    target_id: Uuid,
    operation: SensitiveOperation,
    proof_id: Uuid,
    revoked_session_at: Option<chrono::DateTime<chrono::Utc>>,
    registered_operation: bool,
}

impl<'pool> GuardedTransaction<'pool> {
    /// Authenticate the bearer and revalidate every authorization fact under locks
    async fn begin(
        state: &'pool AppState,
        access_token: &str,
        target_id: Uuid,
        operation: SensitiveOperation,
        proof_id: Uuid,
        proof_secret: &str,
        expected: Option<&ExpectedTarget>,
        proof_consumption_available: bool,
        identity_checked: Option<&AtomicBool>,
    ) -> GuardedResult<Self> {
        let live = super::operation::authenticated_claims(state, access_token).map_err(
            |error| match error {
                MutationError::SessionExpired => GuardedError::SessionExpired,
                _ => GuardedError::AuthRequired,
            },
        )?;
        Self::begin_with_identity(
            &state.db,
            live.sub,
            live.sid,
            target_id,
            operation,
            proof_id,
            proof_secret,
            expected,
            proof_consumption_available,
            identity_checked,
        )
        .await
    }

    async fn begin_with_identity(
        pool: &'pool PgPool,
        actor_id: Uuid,
        actor_session_id: Uuid,
        target_id: Uuid,
        operation: SensitiveOperation,
        proof_id: Uuid,
        proof_secret: &str,
        expected: Option<&ExpectedTarget>,
        proof_consumption_available: bool,
        identity_checked: Option<&AtomicBool>,
    ) -> GuardedResult<Self> {
        let transaction = pool.begin().await?;
        Self::begin_in_transaction(
            transaction,
            actor_id,
            actor_session_id,
            target_id,
            operation,
            proof_id,
            proof_secret,
            expected,
            proof_consumption_available,
            identity_checked,
        )
        .await
    }

    async fn begin_on_connection(
        state: &AppState,
        connection: &'pool mut PgConnection,
        access_token: &str,
        target_id: Uuid,
        operation: SensitiveOperation,
        proof_id: Uuid,
        proof_secret: &str,
        expected: Option<&ExpectedTarget>,
        proof_consumption_available: bool,
        identity_checked: Option<&AtomicBool>,
    ) -> GuardedResult<Self> {
        let claims = super::operation::authenticated_claims(state, access_token).map_err(
            |error| match error {
                MutationError::SessionExpired => GuardedError::SessionExpired,
                _ => GuardedError::AuthRequired,
            },
        )?;
        let transaction = connection.begin().await?;
        Self::begin_in_transaction(
            transaction,
            claims.sub,
            claims.sid,
            target_id,
            operation,
            proof_id,
            proof_secret,
            expected,
            proof_consumption_available,
            identity_checked,
        )
        .await
    }

    async fn begin_in_transaction(
        mut transaction: Transaction<'pool, Postgres>,
        actor_id: Uuid,
        actor_session_id: Uuid,
        target_id: Uuid,
        operation: SensitiveOperation,
        proof_id: Uuid,
        proof_secret: &str,
        expected: Option<&ExpectedTarget>,
        proof_consumption_available: bool,
        identity_checked: Option<&AtomicBool>,
    ) -> GuardedResult<Self> {
        if proof_id.is_nil() || proof_secret.len() != tokens::RAW_REFRESH_TOKEN_LEN {
            transaction
                .rollback()
                .await
                .map_err(GuardedError::Rollback)?;
            return Err(GuardedError::ProofInvalid);
        }
        let checked: GuardedResult<(LockedScope, bool)> = async {
            sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
                .execute(&mut *transaction)
                .await?;
            sqlx::query("SET LOCAL lock_timeout = '2s'")
                .execute(&mut *transaction)
                .await?;
            sqlx::query("SET LOCAL statement_timeout = '10s'")
                .execute(&mut *transaction)
                .await?;
            sqlx::query("SET LOCAL idle_in_transaction_session_timeout = '10s'")
                .execute(&mut *transaction)
                .await?;
            let scope = lock_scope_checked(
                &mut transaction,
                actor_id,
                actor_session_id,
                target_id,
                operation,
                expected,
            )
            .await?;

            // Authority and target rows precede the lifecycle row in the lock order
            let lifecycle = super::lifecycle_repository::lock_registered(
                &mut transaction,
                actor_id,
                actor_session_id,
                proof_id,
            )
            .await?;
            let registered_operation = if let Some(record) = lifecycle {
                if record.operation_id != proof_id
                    || record.actor_user_id != actor_id
                    || record.actor_session_id != actor_session_id
                    || record.target_user_id != target_id
                    || record.action != operation.action_tag()
                    || record.administrative_security_epoch != scope.actor_epoch
                {
                    return Err(GuardedError::ProofInvalid);
                }
                if record.status != super::lifecycle_repository::LifecycleStatus::Prepared {
                    return Err(GuardedError::OperationConflict);
                }
                let reference_is_fresh: bool = sqlx::query_scalar(
                    "SELECT $1::timestamptz > clock_timestamp()",
                )
                .bind(record.expires_at)
                .fetch_one(&mut *transaction)
                .await?;
                if !reference_is_fresh {
                    return Err(GuardedError::ProofExpired);
                }
                true
            } else {
                false
            };

            let proof = sqlx::query_as::<_, ProofBinding>(
                "SELECT secret_hash, actor_user_id, actor_session_id, target_user_id, action, \
                    parameters_digest, target_state_digest, administrative_security_epoch \
             FROM public.administrative_action_proofs WHERE id = $1 FOR UPDATE",
            )
            .bind(proof_id)
            .fetch_optional(&mut *transaction)
            .await?
            .ok_or(GuardedError::ProofInvalid)?;
            let supplied_hash = if registered_operation {
                super::lifecycle_repository::registered_proof_hash(proof_secret)
            } else {
                tokens::hash_refresh_token(proof_secret)
            };
            if !tokens::constant_time_eq(&proof.secret_hash, &supplied_hash)
                || proof.actor_user_id != actor_id
                || proof.actor_session_id != actor_session_id
                || proof.target_user_id != target_id
                || proof.action != operation.action_tag()
                || proof.parameters_digest != operation.parameters_digest()
                || proof.target_state_digest != scope.target_state_digest
                || proof.administrative_security_epoch != scope.actor_epoch
            {
                return Err(GuardedError::ProofInvalid);
            }

            recheck_liveness(
                &mut transaction,
                actor_id,
                actor_session_id,
                target_id,
                operation,
                scope.actor_epoch,
                None,
                true,
            )
            .await?;
            if let Some(identity_checked) = identity_checked {
                identity_checked.store(true, Ordering::Release);
            }
            if !proof_consumption_available {
                return Err(AppError::Unavailable("administrative email unavailable".into()).into());
            }
            let consumed = sqlx::query_scalar::<_, Uuid>(
                "UPDATE public.administrative_action_proofs SET consumed_at = clock_timestamp() \
             WHERE id = $1 AND consumed_at IS NULL \
               AND primary_verified_at <= totp_verified_at \
               AND totp_verified_at <= confirmed_at \
               AND primary_verified_at > clock_timestamp() - INTERVAL '5 minutes' \
               AND totp_verified_at > clock_timestamp() - INTERVAL '5 minutes' \
               AND confirmed_at <= clock_timestamp() \
               AND expires_at > clock_timestamp() \
               AND expires_at <= confirmed_at + INTERVAL '5 minutes' \
             RETURNING id",
            )
            .bind(proof_id)
            .fetch_optional(&mut *transaction)
            .await?;
            if consumed.is_none() {
                let was_consumed = sqlx::query_scalar::<_, bool>(
                    "SELECT consumed_at IS NOT NULL FROM public.administrative_action_proofs WHERE id = $1",
                )
                .bind(proof_id)
                .fetch_one(&mut *transaction)
                .await?;
                if was_consumed {
                    return Err(GuardedError::ProofAlreadyConsumed);
                }
                return Err(GuardedError::ProofExpired);
            }

            Ok((scope, registered_operation))
        }
        .await;
        let (scope, registered_operation) = match checked {
            Ok(checked) => checked,
            Err(error) => {
                transaction
                    .rollback()
                    .await
                    .map_err(GuardedError::Rollback)?;
                return Err(error);
            }
        };

        Ok(Self {
            transaction,
            scope,
            actor_id,
            actor_session_id,
            target_id,
            operation,
            proof_id,
            revoked_session_at: None,
            registered_operation,
        })
    }
}

mod sealed {
    pub(super) trait Sealed {}
}

/// Only operations implemented within this module can use the transaction
trait GuardedEffect: sealed::Sealed {
    fn operation(&self) -> SensitiveOperation;

    fn proof_consumption_available(&self) -> bool {
        true
    }

    fn expected_target(&self) -> Option<&ExpectedTarget> {
        None
    }

    fn identity_marker(&self) -> Option<&AtomicBool> {
        None
    }

    async fn apply(
        &self,
        guard: &mut GuardedTransaction<'_>,
        attempt: usize,
    ) -> GuardedResult<RequiredAudit>;

    #[cfg(test)]
    fn test_control(&self) -> Option<&TestRetryControl> {
        None
    }
}

enum RequiredAudit {
    Email {
        recovery: bool,
    },
    S03 {
        action: &'static str,
        before_status: Option<String>,
        after_status: Option<&'static str>,
        target_session_id: Option<Uuid>,
    },
    RoleChange(crate::modules::administrative_audit::repository::GuardedRoleChangeAudit),
    RoleChangeWithId(
        crate::modules::administrative_audit::repository::GuardedRoleChangeAudit,
        Uuid,
    ),
    #[cfg(test)]
    SyntheticStatusChange {
        actor_user_id: Uuid,
        actor_session_id: Uuid,
        target_user_id: Uuid,
        actor_effective_role: EffectiveRole,
        correlation_id: Uuid,
    },
}

async fn append_required_audit(
    guard: &mut GuardedTransaction<'_>,
    audit: RequiredAudit,
) -> GuardedResult<Uuid> {
    match audit {
        RequiredAudit::Email { recovery } => crate::modules::administrative_audit::repository::insert_guarded_email_raw(&mut guard.transaction, guard.actor_id, guard.actor_session_id, guard.target_id, guard.scope.actor_role, guard.proof_id, recovery).await.map_err(|error| {
            if error.as_database_error().is_some_and(|db| db.code().as_deref()==Some("23505") && db.constraint()==Some("administrative_audit_events_pkey")) { GuardedError::OperationConflict } else { GuardedError::Database(error) }
        }),
        RequiredAudit::S03 { action, before_status, after_status, target_session_id } => {
            use crate::modules::administrative_audit::repository::{AdministrativeAction, GuardedAccountSessionAudit, insert_guarded_account_session_raw};
            let action = match action {
                "user_suspended" => AdministrativeAction::UserSuspended,
                "user_disabled" => AdministrativeAction::UserDisabled,
                "user_reactivated" => AdministrativeAction::UserReactivated,
                "sessions_revoked" => AdministrativeAction::SessionsRevoked,
                _ => return Err(GuardedError::TargetIneligible),
            };
            insert_guarded_account_session_raw(&mut guard.transaction, GuardedAccountSessionAudit {
                actor_user_id: guard.actor_id, actor_session_id: guard.actor_session_id,
                target_user_id: guard.target_id, actor_effective_role: guard.scope.actor_role,
                action, before_status, after_status: after_status.map(str::to_owned),
                target_session_id, operation_id: guard.proof_id,
            }).await.map_err(|error| {
                if error.as_database_error().is_some_and(|database| database.code().as_deref() == Some("23505") && database.constraint() == Some("administrative_audit_events_pkey")) {
                    GuardedError::OperationConflict
                } else { GuardedError::Database(error) }
            })
        },
        RequiredAudit::RoleChangeWithId(event, event_id) => {
            crate::modules::administrative_audit::repository::insert_guarded_role_change_with_id_raw(
                &mut guard.transaction, event, event_id,
            ).await.map_err(|error| {
                if error.as_database_error().is_some_and(|database| database.code().as_deref() == Some("23505") && database.constraint() == Some("administrative_audit_events_pkey")) {
                    GuardedError::OperationConflict
                } else {
                    GuardedError::Database(error)
                }
            })
        },
        RequiredAudit::RoleChange(event) => Ok(
            crate::modules::administrative_audit::repository::insert_guarded_role_change_raw(
                &mut guard.transaction,
                event,
            )
            .await?,
        ),
        #[cfg(test)]
        RequiredAudit::SyntheticStatusChange {
            actor_user_id,
            actor_session_id,
            target_user_id,
            actor_effective_role,
            correlation_id,
        } => Ok(sqlx::query_scalar::<_, Uuid>(
            "INSERT INTO public.administrative_audit_events \
             (actor_kind, actor_user_id, actor_session_id, target_user_id, action, outcome, \
              reason, before_status, after_status, correlation_id, actor_effective_role) \
             VALUES ('user', $1, $2, $3, 'user_suspended', 'success', 'status_change', \
                     'active', 'suspended', $4, $5) RETURNING event_id",
        )
        .bind(actor_user_id)
        .bind(actor_session_id)
        .bind(target_user_id)
        .bind(correlation_id)
        .bind(actor_effective_role.as_str())
        .fetch_one(&mut *guard.transaction)
        .await?),
    }
}

/// Expiry remains authoritative after the effect and audit have waited for locks
async fn recheck_before_commit(guard: &mut GuardedTransaction<'_>) -> GuardedResult<()> {
    recheck_liveness(
        &mut guard.transaction,
        guard.actor_id,
        guard.actor_session_id,
        guard.target_id,
        guard.operation,
        guard.scope.actor_epoch,
        guard.revoked_session_at,
        true,
    )
    .await?;
    let fresh = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM public.administrative_action_proofs \
         WHERE id = $1 AND consumed_at IS NOT NULL \
           AND primary_verified_at <= totp_verified_at \
           AND totp_verified_at <= confirmed_at \
           AND primary_verified_at > clock_timestamp() - INTERVAL '5 minutes' \
           AND totp_verified_at > clock_timestamp() - INTERVAL '5 minutes' \
           AND confirmed_at <= clock_timestamp() \
           AND expires_at > clock_timestamp() \
           AND expires_at <= confirmed_at + INTERVAL '5 minutes')",
    )
    .bind(guard.proof_id)
    .fetch_one(&mut *guard.transaction)
    .await?;
    if !fresh {
        return Err(GuardedError::ProofExpired);
    }
    Ok(())
}

enum GuardedPrincipal<'a> {
    Borrowed {
        state: &'a AppState,
        connection: &'a mut PgConnection,
        access_token: &'a str,
    },
    Bearer {
        state: &'a AppState,
        access_token: &'a str,
    },
    #[cfg(test)]
    Fixture {
        pool: &'a PgPool,
        actor_id: Uuid,
        actor_session_id: Uuid,
    },
}

impl<'a> GuardedPrincipal<'a> {
    async fn begin(
        &mut self,
        target_id: Uuid,
        operation: SensitiveOperation,
        proof_id: Uuid,
        proof_secret: &str,
        expected: Option<&ExpectedTarget>,
        proof_consumption_available: bool,
        identity_checked: Option<&AtomicBool>,
    ) -> GuardedResult<GuardedTransaction<'_>> {
        match self {
            Self::Borrowed {
                state,
                connection,
                access_token,
            } => {
                GuardedTransaction::begin_on_connection(
                    state,
                    connection,
                    access_token,
                    target_id,
                    operation,
                    proof_id,
                    proof_secret,
                    expected,
                    proof_consumption_available,
                    identity_checked,
                )
                .await
            }
            Self::Bearer {
                state,
                access_token,
            } => {
                GuardedTransaction::begin(
                    state,
                    access_token,
                    target_id,
                    operation,
                    proof_id,
                    proof_secret,
                    expected,
                    proof_consumption_available,
                    identity_checked,
                )
                .await
            }
            #[cfg(test)]
            Self::Fixture {
                pool,
                actor_id,
                actor_session_id,
            } => {
                GuardedTransaction::begin_with_identity(
                    pool,
                    *actor_id,
                    *actor_session_id,
                    target_id,
                    operation,
                    proof_id,
                    proof_secret,
                    expected,
                    proof_consumption_available,
                    identity_checked,
                )
                .await
            }
        }
    }
}

/// Each retry starts with fresh authentication and a fully rolled-back attempt
async fn run_guarded<E: GuardedEffect>(
    state: &AppState,
    access_token: &str,
    target_id: Uuid,
    proof_id: Uuid,
    proof_secret: &str,
    effect: &E,
) -> AppResult<Uuid> {
    run_guarded_for_principal(
        GuardedPrincipal::Bearer {
            state,
            access_token,
        },
        target_id,
        proof_id,
        proof_secret,
        effect,
    )
    .await
    .map_err(GuardedError::into_app)
}

async fn run_guarded_for_principal<E: GuardedEffect>(
    mut principal: GuardedPrincipal<'_>,
    target_id: Uuid,
    proof_id: Uuid,
    proof_secret: &str,
    effect: &E,
) -> GuardedResult<Uuid> {
    for attempt in 1..=MAX_GUARDED_ATTEMPTS {
        #[cfg(test)]
        if let Some(control) = effect.test_control() {
            control
                .attempts
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }

        let guard = principal
            .begin(
                target_id,
                effect.operation(),
                proof_id,
                proof_secret,
                effect.expected_target(),
                effect.proof_consumption_available(),
                effect.identity_marker(),
            )
            .await;
        let mut guard = match guard {
            Ok(guard) => guard,
            Err(error) => {
                #[cfg(test)]
                observe_database_sqlstate(effect.test_control(), &error);
                if error.retryable() && attempt < MAX_GUARDED_ATTEMPTS {
                    #[cfg(test)]
                    wait_after_rollback(effect.test_control(), attempt).await?;
                    continue;
                }
                return Err(error);
            }
        };
        #[cfg(test)]
        if let Some(control) = effect.test_control() {
            let identity: (i32, String) =
                sqlx::query_as("SELECT pg_backend_pid(), pg_current_xact_id()::text")
                    .fetch_one(&mut *guard.transaction)
                    .await
                    .map_err(GuardedError::Database)?;
            control
                .attempt_transaction_ids
                .lock()
                .expect("attempt transaction identity lock")
                .push(identity);
        }
        let effect_and_audit: GuardedResult<Uuid> = async {
            #[cfg(test)]
            inject_pre_effect_retry_fault(effect.test_control(), attempt, &mut guard.transaction)
                .await?;
            let audit = effect.apply(&mut guard, attempt).await?;
            let event = append_required_audit(&mut guard, audit).await?;
            #[cfg(test)]
            inject_retry_fault(effect.test_control(), attempt, &mut guard.transaction).await?;
            recheck_before_commit(&mut guard).await?;
            if guard.registered_operation
                && !super::lifecycle_repository::mark_committed(
                    &mut guard.transaction,
                    guard.proof_id,
                )
                .await?
            {
                return Err(GuardedError::OperationConflict);
            }
            Ok(event)
        }
        .await;
        let event = match effect_and_audit {
            Ok(event) => event,
            Err(error) => {
                let rollback = guard
                    .transaction
                    .rollback()
                    .await
                    .map_err(GuardedError::Rollback);
                #[cfg(test)]
                let rollback = if matches!(
                    effect.test_control().map(|control| control.fault),
                    Some(TestRetryFault::RollbackAckLost)
                ) {
                    match rollback {
                        Ok(()) => Err(GuardedError::Rollback(sqlx::Error::Protocol(
                            "isolated rollback acknowledgement was lost".into(),
                        ))),
                        Err(error) => Err(error),
                    }
                } else {
                    rollback
                };
                rollback?;
                #[cfg(test)]
                observe_database_sqlstate(effect.test_control(), &error);
                if error.retryable() && attempt < MAX_GUARDED_ATTEMPTS {
                    #[cfg(test)]
                    wait_after_rollback(effect.test_control(), attempt).await?;
                    continue;
                }
                return Err(error);
            }
        };
        // SQLx consumes the transaction on commit, so no commit error is retried
        let commit_result = guard.transaction.commit().await;
        #[cfg(test)]
        if let Err(error) = &commit_result {
            observe_commit_sqlstate(effect.test_control(), error);
        }
        commit_result.map_err(GuardedError::Commit)?;
        #[cfg(test)]
        if matches!(
            effect.test_control().map(|control| control.fault),
            Some(TestRetryFault::CommitAckLost)
        ) {
            return Err(GuardedError::Commit(sqlx::Error::Protocol(
                "administrative transaction commit outcome is unknown".into(),
            )));
        }
        return Ok(event);
    }
    Err(AppError::Internal("administrative retry limit exhausted".into()).into())
}

struct ChangeRoleEffect<'a> {
    previous_role: AssignedRole,
    new_role: AssignedRole,
    expected: &'a ExpectedTarget,
    operation_id: Uuid,
    identity_checked: &'a AtomicBool,
    #[cfg(test)]
    control: Option<&'a TestRetryControl>,
}

impl sealed::Sealed for ChangeRoleEffect<'_> {}

impl GuardedEffect for ChangeRoleEffect<'_> {
    fn operation(&self) -> SensitiveOperation {
        SensitiveOperation::ChangeRole {
            previous_role: self.previous_role,
            new_role: self.new_role,
        }
    }

    fn expected_target(&self) -> Option<&ExpectedTarget> {
        Some(self.expected)
    }

    fn identity_marker(&self) -> Option<&AtomicBool> {
        Some(self.identity_checked)
    }

    #[cfg(test)]
    fn test_control(&self) -> Option<&TestRetryControl> {
        self.control
    }

    async fn apply(
        &self,
        guard: &mut GuardedTransaction<'_>,
        _attempt: usize,
    ) -> GuardedResult<RequiredAudit> {
        use crate::modules::administrative_audit::repository::GuardedRoleChangeAudit;
        let updated = sqlx::query(
            "UPDATE public.users SET role = $2, updated_at = clock_timestamp() WHERE id = $1 AND role = $3",
        )
        .bind(guard.target_id)
        .bind(self.new_role.as_str())
        .bind(self.previous_role.as_str())
        .execute(&mut *guard.transaction)
        .await?;
        if updated.rows_affected() != 1 {
            return Err(GuardedError::StateConflict);
        }
        Ok(RequiredAudit::RoleChangeWithId(
            GuardedRoleChangeAudit {
                actor_user_id: guard.actor_id,
                actor_session_id: guard.actor_session_id,
                target_user_id: guard.target_id,
                actor_effective_role: guard.scope.actor_role,
                before_role: self.previous_role,
                after_role: self.new_role,
                correlation_id: self.operation_id,
                request_id: Some(guard.proof_id),
            },
            self.operation_id,
        ))
    }
}

pub(crate) async fn change_role(
    state: &AppState,
    connection: &mut PgConnection,
    access_token: &str,
    target_id: Uuid,
    previous_role: AssignedRole,
    new_role: AssignedRole,
    expected: &ExpectedTarget,
    proof_id: Uuid,
    proof_secret: &str,
    operation_id: Uuid,
    identity_checked: &AtomicBool,
) -> Result<Uuid, MutationError> {
    if operation_id.is_nil() || operation_id != proof_id || previous_role != expected.assigned_role
    {
        return Err(MutationError::App(AppError::Validation(
            "invalid role operation".into(),
        )));
    }
    let effect = ChangeRoleEffect {
        previous_role,
        new_role,
        expected,
        operation_id,
        identity_checked,
        #[cfg(test)]
        control: None,
    };
    run_guarded_for_principal(
        GuardedPrincipal::Borrowed {
            state,
            connection,
            access_token,
        },
        target_id,
        proof_id,
        proof_secret,
        &effect,
    )
    .await
    .map_err(GuardedError::into_mutation)
}

#[cfg(test)]
pub(crate) async fn change_role_with_retry_control(
    state: &AppState,
    connection: &mut PgConnection,
    access_token: &str,
    target_id: Uuid,
    previous_role: AssignedRole,
    new_role: AssignedRole,
    expected: &ExpectedTarget,
    proof_id: Uuid,
    proof_secret: &str,
    operation_id: Uuid,
    identity_checked: &AtomicBool,
    control: &TestRetryControl,
) -> Result<Uuid, MutationError> {
    if operation_id.is_nil() || operation_id != proof_id || previous_role != expected.assigned_role
    {
        return Err(MutationError::App(AppError::Validation(
            "invalid role operation".into(),
        )));
    }
    let effect = ChangeRoleEffect {
        previous_role,
        new_role,
        expected,
        operation_id,
        identity_checked,
        control: Some(control),
    };
    run_guarded_for_principal(
        GuardedPrincipal::Borrowed {
            state,
            connection,
            access_token,
        },
        target_id,
        proof_id,
        proof_secret,
        &effect,
    )
    .await
    .map_err(GuardedError::into_mutation)
}

struct S03Effect<'a> {
    operation: SensitiveOperation,
    expected: &'a ExpectedTarget,
    identity_checked: &'a AtomicBool,
}

impl sealed::Sealed for S03Effect<'_> {}

impl GuardedEffect for S03Effect<'_> {
    fn operation(&self) -> SensitiveOperation {
        self.operation
    }
    fn expected_target(&self) -> Option<&ExpectedTarget> {
        Some(self.expected)
    }
    fn identity_marker(&self) -> Option<&AtomicBool> {
        Some(self.identity_checked)
    }

    async fn apply(
        &self,
        guard: &mut GuardedTransaction<'_>,
        _attempt: usize,
    ) -> GuardedResult<RequiredAudit> {
        if let SensitiveOperation::RevokeSession { target_session_id } = self.operation {
            let revoked_at = sqlx::query_scalar::<_, chrono::DateTime<chrono::Utc>>(
                "UPDATE public.sessions SET revoked_at = clock_timestamp() WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL AND expires_at > clock_timestamp() RETURNING revoked_at",
            ).bind(target_session_id).bind(guard.target_id).fetch_optional(&mut *guard.transaction).await?
                .ok_or(GuardedError::TargetIneligible)?;
            crate::modules::refresh_tokens::repository::revoke_all_tokens_for_session_raw(
                &mut *guard.transaction,
                target_session_id,
            )
            .await?;
            guard.revoked_session_at = Some(revoked_at);
            return Ok(RequiredAudit::S03 {
                action: "sessions_revoked",
                before_status: None,
                after_status: None,
                target_session_id: Some(target_session_id),
            });
        }
        let (action, new_status) = match self.operation {
            SensitiveOperation::SuspendAccount => ("user_suspended", "suspended"),
            SensitiveOperation::DisableAccount => ("user_disabled", "disabled"),
            SensitiveOperation::ReactivateAccount => ("user_reactivated", "active"),
            _ => return Err(GuardedError::TargetIneligible),
        };
        let old_status = self.expected.status.as_str();
        if !matches!(
            (self.operation, old_status),
            (
                SensitiveOperation::SuspendAccount | SensitiveOperation::DisableAccount,
                "active"
            ) | (
                SensitiveOperation::ReactivateAccount,
                "suspended" | "disabled"
            )
        ) {
            return Err(GuardedError::TargetIneligible);
        }
        let updated = sqlx::query("UPDATE public.users SET status = $2, updated_at = clock_timestamp() WHERE id = $1 AND status = $3")
            .bind(guard.target_id).bind(new_status).bind(old_status).execute(&mut *guard.transaction).await?;
        if updated.rows_affected() != 1 {
            return Err(GuardedError::StateConflict);
        }
        Ok(RequiredAudit::S03 {
            action,
            before_status: Some(old_status.to_owned()),
            after_status: Some(new_status),
            target_session_id: None,
        })
    }
}

pub(crate) async fn execute_s03(
    state: &AppState,
    connection: &mut PgConnection,
    access_token: &str,
    target_id: Uuid,
    operation: SensitiveOperation,
    expected: &ExpectedTarget,
    proof_id: Uuid,
    proof_secret: &str,
    operation_id: Uuid,
    identity_checked: &AtomicBool,
) -> Result<Uuid, MutationError> {
    if operation_id.is_nil()
        || operation_id != proof_id
        || !matches!(
            operation,
            SensitiveOperation::SuspendAccount
                | SensitiveOperation::DisableAccount
                | SensitiveOperation::ReactivateAccount
                | SensitiveOperation::RevokeSession { .. }
        )
    {
        return Err(MutationError::App(AppError::Validation(
            "invalid administrative operation".into(),
        )));
    }
    let effect = S03Effect {
        operation,
        expected,
        identity_checked,
    };
    run_guarded_for_principal(
        GuardedPrincipal::Borrowed {
            state,
            connection,
            access_token,
        },
        target_id,
        proof_id,
        proof_secret,
        &effect,
    )
    .await
    .map_err(GuardedError::into_mutation)
}

/// Classifies proof consumption outcomes for isolated tests without exposing a public reason
#[cfg(test)]
#[derive(Debug)]
pub(crate) enum ProofConsumptionTestError {
    AlreadyConsumed,
    Rejected,
}

/// Consume only the proof in an isolated concurrency test, without an effect or audit
#[cfg(test)]
pub(crate) async fn consume_proof_only_for_test(
    pool: &PgPool,
    actor_id: Uuid,
    actor_session_id: Uuid,
    target_id: Uuid,
    operation: SensitiveOperation,
    proof_id: Uuid,
    proof_secret: &str,
) -> Result<(), ProofConsumptionTestError> {
    let mut guard = match GuardedTransaction::begin_with_identity(
        pool,
        actor_id,
        actor_session_id,
        target_id,
        operation,
        proof_id,
        proof_secret,
        None,
        true,
        None,
    )
    .await
    {
        Ok(guard) => guard,
        Err(GuardedError::ProofAlreadyConsumed) => {
            return Err(ProofConsumptionTestError::AlreadyConsumed);
        }
        Err(_) => return Err(ProofConsumptionTestError::Rejected),
    };

    if recheck_before_commit(&mut guard).await.is_err() {
        guard
            .transaction
            .rollback()
            .await
            .map_err(|_| ProofConsumptionTestError::Rejected)?;
        return Err(ProofConsumptionTestError::Rejected);
    }
    guard
        .transaction
        .commit()
        .await
        .map_err(|_| ProofConsumptionTestError::Rejected)
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TestRetryFault {
    None,
    DeadlockBeforeEffectOnce,
    DeadlockOnce,
    SerializationOnce,
    DeadlockAlways,
    NonRetryableOnce,
    RollbackAckLost,
    CommitAckLost,
}

#[cfg(test)]
pub(crate) struct TestRetryBarrier {
    pub(crate) reached: tokio::sync::Notify,
    pub(crate) resume: tokio::sync::Notify,
}

#[cfg(test)]
pub(crate) struct TestRetryControl {
    pub(crate) fault: TestRetryFault,
    pub(crate) attempts: std::sync::atomic::AtomicUsize,
    pub(crate) observed_sqlstates: std::sync::Mutex<Vec<String>>,
    pub(crate) commit_sqlstates: std::sync::Mutex<Vec<String>>,
    pub(crate) attempt_transaction_ids: std::sync::Mutex<Vec<(i32, String)>>,
    pub(crate) after_rollback: Option<std::sync::Arc<TestRetryBarrier>>,
}

#[cfg(test)]
impl TestRetryControl {
    pub(crate) fn new(fault: TestRetryFault) -> Self {
        Self {
            fault,
            attempts: std::sync::atomic::AtomicUsize::new(0),
            observed_sqlstates: std::sync::Mutex::new(Vec::new()),
            commit_sqlstates: std::sync::Mutex::new(Vec::new()),
            attempt_transaction_ids: std::sync::Mutex::new(Vec::new()),
            after_rollback: None,
        }
    }
}

#[cfg(test)]
async fn inject_retry_fault(
    control: Option<&TestRetryControl>,
    attempt: usize,
    transaction: &mut Transaction<'_, Postgres>,
) -> GuardedResult<()> {
    let code = match control.map(|control| control.fault) {
        Some(TestRetryFault::DeadlockOnce | TestRetryFault::RollbackAckLost) if attempt == 1 => {
            Some("40P01")
        }
        Some(TestRetryFault::SerializationOnce) if attempt == 1 => Some("40001"),
        Some(TestRetryFault::DeadlockAlways) => Some("40P01"),
        Some(TestRetryFault::NonRetryableOnce) if attempt == 1 => Some("23514"),
        _ => None,
    };
    let Some(code) = code else {
        return Ok(());
    };
    let statement = match code {
        "40P01" => {
            "DO $$ BEGIN RAISE EXCEPTION 'isolated retry fault' USING ERRCODE='40P01'; END $$"
        }
        "40001" => {
            "DO $$ BEGIN RAISE EXCEPTION 'isolated retry fault' USING ERRCODE='40001'; END $$"
        }
        "23514" => {
            "DO $$ BEGIN RAISE EXCEPTION 'isolated retry fault' USING ERRCODE='23514'; END $$"
        }
        _ => unreachable!("retry fault SQLSTATE is fixed by the test control"),
    };
    sqlx::query(statement).execute(&mut **transaction).await?;
    Err(AppError::Internal("isolated retry fault did not fire".into()).into())
}

#[cfg(test)]
async fn inject_pre_effect_retry_fault(
    control: Option<&TestRetryControl>,
    attempt: usize,
    transaction: &mut Transaction<'_, Postgres>,
) -> GuardedResult<()> {
    if !matches!(
        control.map(|control| control.fault),
        Some(TestRetryFault::DeadlockBeforeEffectOnce) if attempt == 1
    ) {
        return Ok(());
    }
    sqlx::query("DO $$ BEGIN RAISE EXCEPTION 'isolated pre-effect retry fault' USING ERRCODE='40P01'; END $$")
        .execute(&mut **transaction)
        .await?;
    Err(AppError::Internal("isolated pre-effect retry fault did not fire".into()).into())
}

#[cfg(test)]
fn observe_database_sqlstate(control: Option<&TestRetryControl>, error: &GuardedError) {
    if let (Some(control), GuardedError::Database(error)) = (control, error) {
        if let Some(code) = error.as_database_error().and_then(|error| error.code()) {
            control
                .observed_sqlstates
                .lock()
                .expect("database SQLSTATE observation lock")
                .push(code.into_owned());
        }
    }
}

#[cfg(test)]
fn observe_commit_sqlstate(control: Option<&TestRetryControl>, error: &sqlx::Error) {
    if let (Some(control), Some(code)) = (
        control,
        error.as_database_error().and_then(|error| error.code()),
    ) {
        control
            .commit_sqlstates
            .lock()
            .expect("commit SQLSTATE observation lock")
            .push(code.into_owned());
    }
}

#[cfg(test)]
async fn wait_after_rollback(control: Option<&TestRetryControl>, attempt: usize) -> AppResult<()> {
    if attempt == 1 {
        if let Some(barrier) = control.and_then(|control| control.after_rollback.as_ref()) {
            barrier.reached.notify_one();
            tokio::time::timeout(
                std::time::Duration::from_secs(10),
                barrier.resume.notified(),
            )
            .await
            .map_err(|_| AppError::Internal("isolated retry gate timed out".into()))?;
        }
    }
    Ok(())
}

#[cfg(test)]
const SYNTHETIC_STATUS_EFFECT_GATE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

#[cfg(test)]
pub(crate) struct SyntheticStatusGate {
    reached: std::sync::Mutex<Option<tokio::sync::oneshot::Sender<i32>>>,
    reached_receiver: std::sync::Mutex<Option<tokio::sync::oneshot::Receiver<i32>>>,
    release: std::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    release_receiver: std::sync::Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
}

#[cfg(test)]
impl SyntheticStatusGate {
    pub(crate) fn new() -> Self {
        let (reached, reached_receiver) = tokio::sync::oneshot::channel();
        let (release, release_receiver) = tokio::sync::oneshot::channel();
        Self {
            reached: std::sync::Mutex::new(Some(reached)),
            reached_receiver: std::sync::Mutex::new(Some(reached_receiver)),
            release: std::sync::Mutex::new(Some(release)),
            release_receiver: std::sync::Mutex::new(Some(release_receiver)),
        }
    }

    pub(crate) async fn wait_until_entered(&self) -> AppResult<i32> {
        let reached = self
            .reached_receiver
            .lock()
            .expect("synthetic status gate observer lock")
            .take()
            .ok_or_else(|| {
                AppError::Internal("synthetic status gate was already observed".into())
            })?;
        tokio::time::timeout(SYNTHETIC_STATUS_EFFECT_GATE_TIMEOUT, reached)
            .await
            .map_err(|_| AppError::Internal("synthetic status effect entry timed out".into()))?
            .map_err(|_| AppError::Internal("synthetic status effect was dropped".into()))
    }

    pub(crate) fn release(&self) -> AppResult<()> {
        let release = self
            .release
            .lock()
            .expect("synthetic status gate release lock")
            .take()
            .ok_or_else(|| {
                AppError::Internal("synthetic status gate was already released".into())
            })?;
        release
            .send(())
            .map_err(|_| AppError::Internal("synthetic status effect is no longer waiting".into()))
    }

    async fn wait_after_update(&self, backend_pid: i32) -> GuardedResult<()> {
        let reached = self
            .reached
            .lock()
            .expect("synthetic status gate signal lock")
            .take()
            .ok_or_else(|| {
                AppError::Internal("synthetic status gate was already signaled".into())
            })?;
        let release_receiver = self
            .release_receiver
            .lock()
            .expect("synthetic status gate waiter lock")
            .take()
            .ok_or_else(|| {
                AppError::Internal("synthetic status gate was already awaited".into())
            })?;
        reached
            .send(backend_pid)
            .map_err(|_| AppError::Internal("synthetic status gate observer was dropped".into()))?;
        tokio::time::timeout(SYNTHETIC_STATUS_EFFECT_GATE_TIMEOUT, release_receiver)
            .await
            .map_err(|_| AppError::Internal("synthetic status effect gate timed out".into()))?
            .map_err(|_| {
                AppError::Internal("synthetic status effect release was dropped".into())
            })?;
        Ok(())
    }
}

#[cfg(test)]
struct SyntheticSuspendAccountEffect<'a> {
    correlation_id: Uuid,
    gate: Option<&'a SyntheticStatusGate>,
    control: Option<&'a TestRetryControl>,
}

#[cfg(test)]
impl sealed::Sealed for SyntheticSuspendAccountEffect<'_> {}

#[cfg(test)]
impl GuardedEffect for SyntheticSuspendAccountEffect<'_> {
    fn operation(&self) -> SensitiveOperation {
        SensitiveOperation::SuspendAccount
    }

    fn test_control(&self) -> Option<&TestRetryControl> {
        self.control
    }

    async fn apply(
        &self,
        guard: &mut GuardedTransaction<'_>,
        _attempt: usize,
    ) -> GuardedResult<RequiredAudit> {
        if guard.operation != SensitiveOperation::SuspendAccount
            || guard.scope.actor_role != EffectiveRole::Admin
        {
            return Err(denied().into());
        }

        let updated = sqlx::query(
            "UPDATE public.users SET status = 'suspended', updated_at = clock_timestamp() \
             WHERE id = $1 AND status = 'active'",
        )
        .bind(guard.target_id)
        .execute(&mut *guard.transaction)
        .await?;
        if updated.rows_affected() != 1 {
            return Err(denied().into());
        }

        if let Some(gate) = &self.gate {
            let backend_pid = sqlx::query_scalar::<_, i32>("SELECT pg_backend_pid()")
                .fetch_one(&mut *guard.transaction)
                .await?;
            gate.wait_after_update(backend_pid).await?;
        }

        Ok(RequiredAudit::SyntheticStatusChange {
            actor_user_id: guard.actor_id,
            actor_session_id: guard.actor_session_id,
            target_user_id: guard.target_id,
            actor_effective_role: guard.scope.actor_role,
            correlation_id: self.correlation_id,
        })
    }
}

#[cfg(test)]
pub(crate) async fn execute_synthetic_status_change(
    state: &AppState,
    access_token: &str,
    target_id: Uuid,
    proof_id: Uuid,
    proof_secret: &str,
    correlation_id: Uuid,
    gate: Option<&SyntheticStatusGate>,
) -> AppResult<Uuid> {
    let effect = SyntheticSuspendAccountEffect {
        correlation_id,
        gate,
        control: None,
    };
    run_guarded(
        state,
        access_token,
        target_id,
        proof_id,
        proof_secret,
        &effect,
    )
    .await
}

#[cfg(test)]
pub(crate) async fn execute_synthetic_status_change_with_retry_control(
    state: &AppState,
    access_token: &str,
    target_id: Uuid,
    proof_id: Uuid,
    proof_secret: &str,
    correlation_id: Uuid,
    control: &TestRetryControl,
) -> AppResult<Uuid> {
    let effect = SyntheticSuspendAccountEffect {
        correlation_id,
        gate: None,
        control: Some(control),
    };
    run_guarded(
        state,
        access_token,
        target_id,
        proof_id,
        proof_secret,
        &effect,
    )
    .await
}

#[cfg(test)]
struct SyntheticRoleEffect<'a> {
    operation: SensitiveOperation,
    correlation_id: Uuid,
    fail_effect: bool,
    control: Option<&'a TestRetryControl>,
}

#[cfg(test)]
impl sealed::Sealed for SyntheticRoleEffect<'_> {}

#[cfg(test)]
impl GuardedEffect for SyntheticRoleEffect<'_> {
    fn operation(&self) -> SensitiveOperation {
        self.operation
    }

    fn test_control(&self) -> Option<&TestRetryControl> {
        self.control
    }

    async fn apply(
        &self,
        guard: &mut GuardedTransaction<'_>,
        _attempt: usize,
    ) -> GuardedResult<RequiredAudit> {
        use crate::modules::administrative_audit::repository::GuardedRoleChangeAudit;

        let SensitiveOperation::ChangeRole {
            previous_role,
            new_role,
        } = guard.operation
        else {
            return Err(
                AppError::Internal("synthetic effect unavailable for this action".into()).into(),
            );
        };
        if self.fail_effect {
            sqlx::query("UPDATE public.users SET role = NULL WHERE id = $1")
                .bind(guard.target_id)
                .execute(&mut *guard.transaction)
                .await?;
            return Err(AppError::Internal("synthetic effect fault did not fire".into()).into());
        }
        let updated = sqlx::query(
            "UPDATE public.users SET role = $2, updated_at = clock_timestamp() WHERE id = $1 AND role = $3",
        )
        .bind(guard.target_id)
        .bind(new_role.as_str())
        .bind(previous_role.as_str())
        .execute(&mut *guard.transaction)
        .await?;
        if updated.rows_affected() != 1 {
            return Err(denied().into());
        }
        Ok(RequiredAudit::RoleChange(GuardedRoleChangeAudit {
            actor_user_id: guard.actor_id,
            actor_session_id: guard.actor_session_id,
            target_user_id: guard.target_id,
            actor_effective_role: guard.scope.actor_role,
            before_role: previous_role,
            after_role: new_role,
            correlation_id: self.correlation_id,
            request_id: None,
        }))
    }
}

/// Exercise the guarded effect only against explicitly isolated test fixtures
#[cfg(test)]
pub(crate) async fn execute_synthetic(
    pool: &PgPool,
    actor_id: Uuid,
    actor_session_id: Uuid,
    target_id: Uuid,
    operation: SensitiveOperation,
    proof_id: Uuid,
    proof_secret: &str,
    correlation_id: Uuid,
    fail_effect: bool,
) -> AppResult<Uuid> {
    let effect = SyntheticRoleEffect {
        operation,
        correlation_id,
        fail_effect,
        control: None,
    };
    run_guarded_for_principal(
        GuardedPrincipal::Fixture {
            pool,
            actor_id,
            actor_session_id,
        },
        target_id,
        proof_id,
        proof_secret,
        &effect,
    )
    .await
    .map_err(GuardedError::into_app)
}

#[cfg(test)]
pub(crate) async fn execute_synthetic_with_bearer(
    state: &AppState,
    access_token: &str,
    target_id: Uuid,
    operation: SensitiveOperation,
    proof_id: Uuid,
    proof_secret: &str,
    correlation_id: Uuid,
    fail_effect: bool,
) -> AppResult<Uuid> {
    let effect = SyntheticRoleEffect {
        operation,
        correlation_id,
        fail_effect,
        control: None,
    };
    run_guarded(
        state,
        access_token,
        target_id,
        proof_id,
        proof_secret,
        &effect,
    )
    .await
}

#[cfg(test)]
pub(crate) async fn execute_synthetic_with_retry_control(
    state: &AppState,
    access_token: &str,
    target_id: Uuid,
    operation: SensitiveOperation,
    proof_id: Uuid,
    proof_secret: &str,
    correlation_id: Uuid,
    control: &TestRetryControl,
) -> AppResult<Uuid> {
    let effect = SyntheticRoleEffect {
        operation,
        correlation_id,
        fail_effect: false,
        control: Some(control),
    };
    run_guarded(
        state,
        access_token,
        target_id,
        proof_id,
        proof_secret,
        &effect,
    )
    .await
}

#[cfg(test)]
mod outcome_classification_tests {
    use super::{GuardedError, MutationError};

    #[test]
    fn acknowledgement_failures_are_unknown_and_never_retryable() {
        let commit = GuardedError::Commit(sqlx::Error::Protocol("acknowledgement lost".into()));
        assert!(!commit.retryable());
        assert!(matches!(
            commit.into_mutation(),
            MutationError::OutcomeUnknown
        ));

        let rollback = GuardedError::Rollback(sqlx::Error::Protocol("acknowledgement lost".into()));
        assert!(!rollback.retryable());
        assert!(matches!(
            rollback.into_mutation(),
            MutationError::OutcomeUnknown
        ));
    }
}
