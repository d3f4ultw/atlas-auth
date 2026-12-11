//! Current RBAC policy eligibility, without administrative access or mutation authority
//!
//! These read-only results do not provide transactional revalidation, proof of
//! intent, or authorization to perform an operation
//! A later concurrent change may invalidate a read-only evaluation immediately

use uuid::Uuid;

use crate::{common::authz, common::errors::AppResult, AppState};

use super::{
    policy::{
        allows_permission, allows_role_change, allows_target_action, session_visibility,
        AssignedRole, Permission, SessionVisibility, TargetAccount, TargetAction, TargetScope,
    },
    projections::{self, AuditProjectionPage, ProjectionPageRequest, SessionProjectionPage},
    repository::{self, AccountAuthority},
};

/// Authenticate every evaluation and reload the actor's current database authority
async fn eligible_actor(
    state: &AppState,
    access_token: &str,
) -> AppResult<Option<AccountAuthority>> {
    let live = authz::require_live_session(state, access_token).await?;
    if live.user.id.is_nil() || live.session.id.is_nil() {
        return Ok(None);
    }
    let actor =
        repository::find_live_actor_authority(&state.db, live.user.id, live.session.id).await?;
    Ok(actor.filter(|actor| {
        authz::is_active_status(&actor.status)
            && actor.email_verified
            && actor.has_local_password
            && actor.has_current_local_totp_proof
            && actor.local_origin_proven
    }))
}

async fn actor_and_target(
    state: &AppState,
    access_token: &str,
    target_id: Uuid,
) -> AppResult<Option<(AccountAuthority, AccountAuthority)>> {
    let Some(actor) = eligible_actor(state, access_token).await? else {
        return Ok(None);
    };
    let Some(target) = repository::find_account_authority(&state.db, target_id).await? else {
        return Ok(None);
    };
    Ok(Some((actor, target)))
}

fn target_account(account: &AccountAuthority) -> TargetAccount<'_> {
    TargetAccount {
        id: account.user_id,
        role: account.role,
        status: &account.status,
        email_verified: account.email_verified,
        has_local_password: account.has_local_password,
        has_current_local_totp_proof: account.has_current_local_totp_proof,
        local_origin_proven: account.local_origin_proven,
    }
}

/// Evaluate only capabilities that do not refer to a particular account
pub(crate) async fn evaluate_global_policy(
    state: &AppState,
    access_token: &str,
    permission: Permission,
) -> AppResult<bool> {
    if !matches!(
        permission,
        Permission::AccessAdministrativePanel
            | Permission::ListUsers
            | Permission::ViewAdministrativeAudit
    ) {
        return Ok(false);
    }
    let Some(actor) = eligible_actor(state, access_token).await? else {
        return Ok(false);
    };
    Ok(allows_permission(actor.role, permission))
}

/// Return listing scope metadata for the current evaluation, not a reusable grant
/// Future list, search and count queries must enforce it at the database boundary
pub(crate) async fn evaluate_listing_scope(
    state: &AppState,
    access_token: &str,
) -> AppResult<Option<TargetScope>> {
    let Some(actor) = eligible_actor(state, access_token).await? else {
        return Ok(None);
    };
    if !allows_permission(actor.role, Permission::ListUsers) {
        return Ok(None);
    }
    Ok(Some(TargetScope::new(actor.user_id, actor.role)))
}

/// Evaluate a target action against current account data without authorizing it
/// Session data additionally requires the matching visibility policy
pub(crate) async fn evaluate_target_policy(
    state: &AppState,
    access_token: &str,
    action: TargetAction,
    target_id: Uuid,
) -> AppResult<bool> {
    let Some((actor, target)) = actor_and_target(state, access_token, target_id).await? else {
        return Ok(false);
    };
    Ok(allows_target_action(
        actor.user_id,
        actor.role,
        action,
        &target_account(&target),
    ))
}

/// Describe the permitted session metadata for one currently eligible target
pub(crate) async fn session_visibility_for_target(
    state: &AppState,
    access_token: &str,
    target_id: Uuid,
) -> AppResult<Option<SessionVisibility>> {
    Ok(session_projection_access(state, access_token, target_id)
        .await?
        .map(|(_, _, visibility)| visibility))
}

/// Return bounded cross-account session metadata only after current target policy allows it
pub(crate) async fn list_session_projection(
    state: &AppState,
    access_token: &str,
    target_id: Uuid,
    limit: i64,
    offset: i64,
) -> AppResult<Option<SessionProjectionPage>> {
    let Some((actor, target, _visibility)) =
        session_projection_access(state, access_token, target_id).await?
    else {
        return Ok(None);
    };

    let scope = TargetScope::new(actor.user_id, actor.role);
    Ok(Some(
        projections::list_target_sessions(
            &state.db,
            scope,
            target.user_id,
            ProjectionPageRequest::new(limit, offset),
        )
        .await?,
    ))
}

async fn session_projection_access(
    state: &AppState,
    access_token: &str,
    target_id: Uuid,
) -> AppResult<Option<(AccountAuthority, AccountAuthority, SessionVisibility)>> {
    let Some((actor, target)) = actor_and_target(state, access_token, target_id).await? else {
        return Ok(None);
    };
    if !allows_target_action(
        actor.user_id,
        actor.role,
        TargetAction::ViewSessions,
        &target_account(&target),
    ) {
        return Ok(None);
    }
    let Some(visibility) = session_visibility(actor.role) else {
        return Ok(None);
    };
    Ok(Some((actor, target, visibility)))
}

/// Return a global minimized audit projection only for Owner/Admin audit viewers
pub(crate) async fn list_administrative_audit_projection(
    state: &AppState,
    access_token: &str,
    limit: i64,
    offset: i64,
) -> AppResult<Option<AuditProjectionPage>> {
    if !evaluate_global_policy(state, access_token, Permission::ViewAdministrativeAudit).await? {
        return Ok(None);
    }

    Ok(Some(
        projections::list_administrative_audit(
            &state.db,
            ProjectionPageRequest::new(limit, offset),
        )
        .await?,
    ))
}

/// Evaluate role-change policy without producing a mutation authorization
pub(crate) async fn evaluate_role_change_policy(
    state: &AppState,
    access_token: &str,
    target_id: Uuid,
    assigned_role: AssignedRole,
) -> AppResult<bool> {
    let Some((actor, target)) = actor_and_target(state, access_token, target_id).await? else {
        return Ok(false);
    };
    Ok(allows_role_change(
        actor.user_id,
        actor.role,
        &target_account(&target),
        assigned_role,
    ))
}
