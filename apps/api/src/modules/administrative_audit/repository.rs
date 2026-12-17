use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::{
    common::errors::{AppError, AppResult},
    modules::rbac::policy::{AssignedRole, EffectiveRole},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AdministrativeAction {
    OwnerProvisioned,
    RoleChanged,
    UserSuspended,
    UserDisabled,
    UserReactivated,
    SessionsRevoked,
    AdministrativeRecoveryDispatched,
    EmailVerificationDispatched,
    PasswordRecoveryRequested,
    EmailVerificationRequested,
}

impl AdministrativeAction {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::OwnerProvisioned => "owner_provisioned",
            Self::RoleChanged => "role_changed",
            Self::UserSuspended => "user_suspended",
            Self::UserDisabled => "user_disabled",
            Self::UserReactivated => "user_reactivated",
            Self::SessionsRevoked => "sessions_revoked",
            Self::AdministrativeRecoveryDispatched => "administrative_recovery_dispatched",
            Self::EmailVerificationDispatched => "email_verification_dispatched",
            Self::PasswordRecoveryRequested => "password_recovery_requested",
            Self::EmailVerificationRequested => "email_verification_requested",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AdministrativeOutcome {
    Success,
    Denied,
}

impl AdministrativeOutcome {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Denied => "denied",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AdministrativeReason {
    OwnerProvisioning,
    RoleAssignment,
    StatusChange,
    SessionRevocation,
    RecoveryDispatch,
    VerificationDispatch,
    Unauthorized,
    InvalidTarget,
    InvalidState,
    ProtectedOwner,
}

impl AdministrativeReason {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::OwnerProvisioning => "owner_provisioning",
            Self::RoleAssignment => "role_assignment",
            Self::StatusChange => "status_change",
            Self::SessionRevocation => "session_revocation",
            Self::RecoveryDispatch => "recovery_dispatch",
            Self::VerificationDispatch => "verification_dispatch",
            Self::Unauthorized => "unauthorized",
            Self::InvalidTarget => "invalid_target",
            Self::InvalidState => "invalid_state",
            Self::ProtectedOwner => "protected_owner",
        }
    }
}

pub(crate) struct GuardedRoleChangeAudit {
    pub(crate) actor_user_id: Uuid,
    pub(crate) actor_session_id: Uuid,
    pub(crate) target_user_id: Uuid,
    pub(crate) actor_effective_role: EffectiveRole,
    pub(crate) before_role: AssignedRole,
    pub(crate) after_role: AssignedRole,
    pub(crate) correlation_id: Uuid,
    pub(crate) request_id: Option<Uuid>,
}

pub(crate) struct GuardedAccountSessionAudit {
    pub(crate) actor_user_id: Uuid,
    pub(crate) actor_session_id: Uuid,
    pub(crate) target_user_id: Uuid,
    pub(crate) actor_effective_role: EffectiveRole,
    pub(crate) action: AdministrativeAction,
    pub(crate) before_status: Option<String>,
    pub(crate) after_status: Option<String>,
    pub(crate) target_session_id: Option<Uuid>,
    pub(crate) operation_id: Uuid,
}

/// Persist the confirmed intention and its authoritative effect in the caller transaction
pub(crate) async fn insert_guarded_account_session_raw(
    transaction: &mut Transaction<'_, Postgres>,
    event: GuardedAccountSessionAudit,
) -> Result<Uuid, sqlx::Error> {
    let reason = match event.action {
        AdministrativeAction::UserSuspended
        | AdministrativeAction::UserDisabled
        | AdministrativeAction::UserReactivated => AdministrativeReason::StatusChange,
        AdministrativeAction::SessionsRevoked => AdministrativeReason::SessionRevocation,
        _ => {
            return Err(sqlx::Error::Protocol(
                "invalid account/session audit action".into(),
            ))
        }
    };
    let session_effect = event.action == AdministrativeAction::SessionsRevoked;
    sqlx::query_scalar(
        "INSERT INTO public.administrative_audit_events \
         (event_id, actor_kind, actor_user_id, actor_session_id, target_user_id, \
          actor_effective_role, action, outcome, reason, before_status, after_status, \
          target_session_id, before_session_state, after_session_state, correlation_id, request_id) \
         VALUES ($1, 'user', $2, $3, $4, $5, $6, 'success', $7, $8, $9, $10, $11, $12, $1, $1) \
         RETURNING event_id",
    )
    .bind(event.operation_id)
    .bind(event.actor_user_id)
    .bind(event.actor_session_id)
    .bind(event.target_user_id)
    .bind(event.actor_effective_role.as_str())
    .bind(event.action.as_str())
    .bind(reason.as_str())
    .bind(event.before_status)
    .bind(event.after_status)
    .bind(event.target_session_id)
    .bind(session_effect.then_some("live"))
    .bind(session_effect.then_some("revoked"))
    .fetch_one(&mut **transaction)
    .await
}

/// Records the actor role obtained by the guarded transaction with the effect
/// Database defaults and guards own time, database identity and empty metadata
/// An insertion error propagates and must abort the protected operation
pub(crate) async fn insert_guarded_role_change(
    transaction: &mut Transaction<'_, Postgres>,
    event: GuardedRoleChangeAudit,
) -> AppResult<Uuid> {
    insert_guarded_role_change_raw(transaction, event)
        .await
        .map_err(AppError::from)
}

/// Preserve database error codes until the guarded transaction resolves retries
pub(crate) async fn insert_guarded_role_change_raw(
    transaction: &mut Transaction<'_, Postgres>,
    event: GuardedRoleChangeAudit,
) -> Result<Uuid, sqlx::Error> {
    insert_guarded_role_change_inner(transaction, event, None).await
}

pub(crate) async fn insert_guarded_role_change_with_id_raw(
    transaction: &mut Transaction<'_, Postgres>,
    event: GuardedRoleChangeAudit,
    event_id: Uuid,
) -> Result<Uuid, sqlx::Error> {
    insert_guarded_role_change_inner(transaction, event, Some(event_id)).await
}

async fn insert_guarded_role_change_inner(
    transaction: &mut Transaction<'_, Postgres>,
    event: GuardedRoleChangeAudit,
    event_id: Option<Uuid>,
) -> Result<Uuid, sqlx::Error> {
    sqlx::query_scalar::<_, Uuid>(
        "INSERT INTO public.administrative_audit_events \
         (event_id, actor_kind, actor_user_id, actor_session_id, target_user_id, action, outcome, \
          reason, before_role, after_role, correlation_id, request_id, actor_effective_role) \
         VALUES (COALESCE($12, gen_random_uuid()), 'user', $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) RETURNING event_id",
    )
    .bind(event.actor_user_id)
    .bind(event.actor_session_id)
    .bind(event.target_user_id)
    .bind(AdministrativeAction::RoleChanged.as_str())
    .bind(AdministrativeOutcome::Success.as_str())
    .bind(AdministrativeReason::RoleAssignment.as_str())
    .bind(event.before_role.as_str())
    .bind(event.after_role.as_str())
    .bind(event.correlation_id)
    .bind(event.request_id)
    .bind(event.actor_effective_role.as_str())
    .bind(event_id)
    .fetch_one(&mut **transaction)
    .await
}

/// Required acceptance audit belongs to the same transaction as the encrypted intent
pub(crate) async fn insert_guarded_email_raw(
    transaction: &mut Transaction<'_, Postgres>,
    actor_user_id: Uuid,
    actor_session_id: Uuid,
    target_user_id: Uuid,
    actor_role: EffectiveRole,
    operation_id: Uuid,
    recovery: bool,
) -> Result<Uuid, sqlx::Error> {
    let action = if recovery {
        AdministrativeAction::PasswordRecoveryRequested
    } else {
        AdministrativeAction::EmailVerificationRequested
    };
    let reason = if recovery {
        AdministrativeReason::RecoveryDispatch
    } else {
        AdministrativeReason::VerificationDispatch
    };
    sqlx::query_scalar("INSERT INTO public.administrative_audit_events (event_id,actor_kind,actor_user_id,actor_session_id,target_user_id,actor_effective_role,action,outcome,reason,correlation_id,request_id) VALUES ($1,'user',$2,$3,$4,$5,$6,'success',$7,$1,$1) RETURNING event_id")
        .bind(operation_id).bind(actor_user_id).bind(actor_session_id).bind(target_user_id).bind(actor_role.as_str()).bind(action.as_str()).bind(reason.as_str()).fetch_one(&mut **transaction).await
}
