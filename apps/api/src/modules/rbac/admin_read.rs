use sqlx::{Connection, PgConnection, Postgres, Transaction};
use uuid::Uuid;

use super::{
    admin_http::{self as dto, AdminError},
    lifecycle_repository::{self, LifecycleCursor, LifecycleStatus},
    policy::{self, AssignedRole, EffectiveRole, Permission, TargetScope},
    projections::{self, CoarseDeviceCategory},
    repository::{self, AccountAuthority, ScopedAccount},
};
use crate::{common::jwt, AppState};

struct ReadScope<'a> {
    transaction: Transaction<'a, Postgres>,
    actor_id: Uuid,
    session_id: Uuid,
    role: EffectiveRole,
}

fn database_error<T>(_: T) -> AdminError {
    AdminError::ServiceUnavailable
}
fn eligible(actor: &AccountAuthority) -> bool {
    actor.status == "active"
        && actor.email_verified
        && actor.has_local_password
        && actor.has_current_local_totp_proof
        && actor.local_origin_proven
}

async fn session_denial(
    transaction: &mut Transaction<'_, Postgres>,
    actor_id: Uuid,
    session_id: Uuid,
) -> AdminError {
    let state = sqlx::query_as::<_, (bool, bool)>(
        "SELECT revoked_at IS NOT NULL, expires_at > clock_timestamp() FROM public.sessions WHERE id = $1 AND user_id = $2",
    )
    .bind(session_id)
    .bind(actor_id)
    .fetch_optional(&mut **transaction)
    .await;
    match state {
        Err(_) => AdminError::ServiceUnavailable,
        Ok(None | Some((true, _))) => AdminError::SessionRevoked,
        Ok(Some((false, false))) => AdminError::SessionExpired,
        Ok(Some((false, true))) => AdminError::AssuranceRequired,
    }
}

impl<'a> ReadScope<'a> {
    async fn begin(
        state: &AppState,
        connection: &'a mut PgConnection,
        token: &str,
        permission: Permission,
    ) -> Result<Self, AdminError> {
        let claims = jwt::decode_access_token(token, &state.jwt_access_secret).map_err(
            |error| match error.kind() {
                jsonwebtoken::errors::ErrorKind::ExpiredSignature => AdminError::SessionExpired,
                _ => AdminError::AuthRequired,
            },
        )?;
        if claims.sub.is_nil() || claims.sid.is_nil() {
            return Err(AdminError::AuthRequired);
        }
        let mut transaction = connection.begin().await.map_err(database_error)?;
        for command in [
            "SET TRANSACTION ISOLATION LEVEL READ COMMITTED",
            "SET LOCAL statement_timeout = '5s'",
            "SET LOCAL lock_timeout = '2s'",
            "SET LOCAL transaction_timeout = '10s'",
        ] {
            sqlx::query(command)
                .execute(&mut *transaction)
                .await
                .map_err(database_error)?;
        }
        let user =
            sqlx::query_scalar::<_, Uuid>("SELECT id FROM public.users WHERE id = $1 FOR SHARE")
                .bind(claims.sub)
                .fetch_optional(&mut *transaction)
                .await
                .map_err(database_error)?;
        if user.is_none() {
            return Err(AdminError::SessionRevoked);
        }
        let session = sqlx::query_as::<_, (bool, bool)>("SELECT revoked_at IS NOT NULL, expires_at > clock_timestamp() FROM public.sessions WHERE id = $1 AND user_id = $2 FOR SHARE")
            .bind(claims.sid).bind(claims.sub).fetch_optional(&mut *transaction).await.map_err(database_error)?
            .ok_or(AdminError::SessionRevoked)?;
        if session.0 {
            return Err(AdminError::SessionRevoked);
        }
        if !session.1 {
            return Err(AdminError::SessionExpired);
        }
        let account = repository::find_account_authority(&mut *transaction, claims.sub)
            .await
            .map_err(database_error)?
            .ok_or(AdminError::SessionRevoked)?;
        if account.status != "active" {
            return Err(AdminError::SessionRevoked);
        }
        if !policy::allows_permission(account.role, permission) {
            return Err(AdminError::Forbidden);
        }
        if !eligible(&account) {
            return Err(AdminError::Forbidden);
        }
        let actor = repository::find_live_actor_authority_for_read(
            &mut *transaction,
            claims.sub,
            claims.sid,
        )
        .await
        .map_err(database_error)?;
        let Some(actor) = actor else {
            return Err(session_denial(&mut transaction, claims.sub, claims.sid).await);
        };
        if !eligible(&actor) || actor.role != account.role {
            return Err(AdminError::Forbidden);
        }
        Ok(Self {
            transaction,
            actor_id: claims.sub,
            session_id: claims.sid,
            role: actor.role,
        })
    }

    fn target_scope(&self) -> TargetScope {
        TargetScope::new(self.actor_id, self.role)
    }

    async fn finish<T>(mut self, result: T) -> Result<T, AdminError> {
        let live = repository::find_live_actor_authority_for_read(
            &mut *self.transaction,
            self.actor_id,
            self.session_id,
        )
        .await
        .map_err(database_error)?;
        let Some(live) = live else {
            return Err(
                session_denial(&mut self.transaction, self.actor_id, self.session_id).await,
            );
        };
        if !eligible(&live) || live.role != self.role {
            return Err(AdminError::Forbidden);
        }
        self.transaction.commit().await.map_err(database_error)?;
        Ok(result)
    }
}

fn account(account: ScopedAccount) -> Result<dto::AdminAccount, AdminError> {
    let assigned_role = match account.assigned_role {
        AssignedRole::User => dto::AssignedRole::User,
        AssignedRole::Admin => dto::AssignedRole::Admin,
        AssignedRole::Support => dto::AssignedRole::Support,
    };
    let status = status(&account.status)?;
    Ok(dto::AdminAccount {
        user_id: account.user_id,
        email: account.email,
        assigned_role,
        status,
        email_verified: account.email_verified,
    })
}
fn status(value: &str) -> Result<dto::AccountStatus, AdminError> {
    match value {
        "active" => Ok(dto::AccountStatus::Active),
        "pending_verification" => Ok(dto::AccountStatus::PendingVerification),
        "disabled" => Ok(dto::AccountStatus::Disabled),
        "locked" => Ok(dto::AccountStatus::Locked),
        "suspended" => Ok(dto::AccountStatus::Suspended),
        _ => Err(AdminError::Internal),
    }
}
fn capabilities(role: EffectiveRole) -> Vec<dto::AdminCapability> {
    use dto::AdminCapability as C;
    let all = [
        (
            Permission::AccessAdministrativePanel,
            C::AccessAdministrativePanel,
        ),
        (Permission::ListUsers, C::ListUsers),
        (Permission::ViewAccountDetails, C::ViewAccountDetails),
        (
            Permission::SendPasswordRecoveryEmail,
            C::SendPasswordRecoveryEmail,
        ),
        (
            Permission::ResendEmailVerification,
            C::ResendEmailVerification,
        ),
        (
            Permission::ViewThirdPartySessions,
            C::ViewThirdPartySessions,
        ),
        (
            Permission::RevokeThirdPartySessions,
            C::RevokeThirdPartySessions,
        ),
        (Permission::SuspendAccounts, C::SuspendAccounts),
        (Permission::DisableAccounts, C::DisableAccounts),
        (Permission::ReactivateAccounts, C::ReactivateAccounts),
        (Permission::AssignAdminRole, C::AssignAdminRole),
        (Permission::AssignSupportRole, C::AssignSupportRole),
        (
            Permission::ViewAdministrativeAudit,
            C::ViewAdministrativeAudit,
        ),
    ];
    all.into_iter()
        .filter_map(|(permission, capability)| {
            policy::allows_permission(role, permission).then_some(capability)
        })
        .collect()
}

fn available_operations(state: &AppState, role: EffectiveRole) -> Vec<dto::AdminOperation> {
    use super::operation::SensitiveOperation as Op;
    let mut operations = Vec::new();
    if role == EffectiveRole::Owner
        && (Op::ChangeRole {
            previous_role: AssignedRole::User,
            new_role: AssignedRole::Admin,
        })
        .configured_available(state)
    {
        operations.push(dto::AdminOperation::ChangeRole);
    }
    for (operation, permission, action) in [
        (
            Op::SuspendAccount,
            Permission::SuspendAccounts,
            dto::AdminOperation::SuspendAccount,
        ),
        (
            Op::DisableAccount,
            Permission::DisableAccounts,
            dto::AdminOperation::DisableAccount,
        ),
        (
            Op::ReactivateAccount,
            Permission::ReactivateAccounts,
            dto::AdminOperation::ReactivateAccount,
        ),
        (
            Op::RevokeSession {
                target_session_id: Uuid::from_u128(1),
            },
            Permission::RevokeThirdPartySessions,
            dto::AdminOperation::RevokeSession,
        ),
    ] {
        if operation.configured_available(state) && policy::allows_permission(role, permission) {
            operations.push(action);
        }
    }
    for (operation, permission, action) in [
        (
            Op::SendPasswordRecoveryEmail,
            Permission::SendPasswordRecoveryEmail,
            dto::AdminOperation::SendPasswordRecoveryEmail,
        ),
        (
            Op::ResendEmailVerification,
            Permission::ResendEmailVerification,
            dto::AdminOperation::ResendEmailVerification,
        ),
    ] {
        if operation.configured_available(state) && policy::allows_permission(role, permission) {
            operations.push(action);
        }
    }
    operations
}

pub(crate) async fn context(
    state: &AppState,
    connection: &mut PgConnection,
    token: &str,
) -> Result<dto::AdminContext, AdminError> {
    let scope = ReadScope::begin(
        state,
        connection,
        token,
        Permission::AccessAdministrativePanel,
    )
    .await?;
    let (assigned_role, effective_role) = match scope.role {
        EffectiveRole::Owner => (dto::AssignedRole::User, dto::EffectiveRole::Owner),
        EffectiveRole::Admin => (dto::AssignedRole::Admin, dto::EffectiveRole::Admin),
        EffectiveRole::Support => (dto::AssignedRole::Support, dto::EffectiveRole::Support),
        EffectiveRole::User => return Err(AdminError::Forbidden),
    };
    let result = dto::AdminContext {
        actor_user_id: scope.actor_id,
        assigned_role,
        effective_role,
        account_eligible: true,
        session_assurance: "local_password_totp_current_epoch",
        capabilities: capabilities(scope.role),
        available_operations: available_operations(state, scope.role),
    };
    scope.finish(result).await
}

pub(crate) async fn list_users(
    state: &AppState,
    connection: &mut PgConnection,
    token: &str,
    query: dto::UsersQuery,
) -> Result<dto::UsersPage, AdminError> {
    let mut scope = ReadScope::begin(state, connection, token, Permission::ListUsers).await?;
    let target_scope = scope.target_scope();
    let (items, total) = repository::list_accounts_with_total_in_scope(
        &mut *scope.transaction,
        target_scope,
        query.search.as_deref(),
        query.limit,
        query.offset,
    )
    .await
    .map_err(database_error)?;
    let items = items
        .into_iter()
        .map(account)
        .collect::<Result<Vec<_>, _>>()?;
    scope
        .finish(dto::UsersPage {
            items,
            total,
            limit: query.limit,
            offset: query.offset,
        })
        .await
}

pub(crate) async fn user_detail(
    state: &AppState,
    connection: &mut PgConnection,
    token: &str,
    user_id: Uuid,
) -> Result<dto::AdminUserDetail, AdminError> {
    let mut scope =
        ReadScope::begin(state, connection, token, Permission::ViewAccountDetails).await?;
    let target_scope = scope.target_scope();
    let (item, authority) = repository::find_account_and_authority_in_scope(
        &mut *scope.transaction,
        target_scope,
        user_id,
    )
    .await
    .map_err(database_error)?
    .ok_or(AdminError::TargetNotFound)?;
    let target = policy::TargetAccount {
        id: authority.user_id,
        role: authority.role,
        status: &authority.status,
        email_verified: authority.email_verified,
        has_local_password: authority.has_local_password,
        has_current_local_totp_proof: authority.has_current_local_totp_proof,
        local_origin_proven: authority.local_origin_proven,
    };
    use super::operation::SensitiveOperation as Op;
    let mut available_actions = Vec::new();
    if [
        AssignedRole::User,
        AssignedRole::Admin,
        AssignedRole::Support,
    ]
    .into_iter()
    .any(|new_role| {
        let operation = Op::ChangeRole {
            previous_role: item.assigned_role,
            new_role,
        };
        operation.configured_available(state)
            && operation.allows(scope.actor_id, scope.role, &target)
    }) {
        available_actions.push(dto::AdminOperation::ChangeRole);
    }
    for (operation, action) in [
        (Op::SuspendAccount, dto::AdminOperation::SuspendAccount),
        (Op::DisableAccount, dto::AdminOperation::DisableAccount),
        (
            Op::ReactivateAccount,
            dto::AdminOperation::ReactivateAccount,
        ),
        (
            Op::RevokeSession {
                target_session_id: Uuid::from_u128(1),
            },
            dto::AdminOperation::RevokeSession,
        ),
    ] {
        if operation.configured_available(state)
            && operation.allows(scope.actor_id, scope.role, &target)
        {
            available_actions.push(action);
        }
    }
    for (operation, action) in [
        (
            Op::SendPasswordRecoveryEmail,
            dto::AdminOperation::SendPasswordRecoveryEmail,
        ),
        (
            Op::ResendEmailVerification,
            dto::AdminOperation::ResendEmailVerification,
        ),
    ] {
        if operation.configured_available(state)
            && operation.allows(scope.actor_id, scope.role, &target)
        {
            available_actions.push(action);
        }
    }
    let result = dto::AdminUserDetail {
        account: account(item)?,
        available_actions,
    };
    scope.finish(result).await
}

#[derive(sqlx::FromRow)]
struct SessionRow {
    user_agent: Option<String>,
    created_at: Option<chrono::DateTime<chrono::Utc>>,
    last_seen_at: Option<chrono::DateTime<chrono::Utc>>,
    expires_at: Option<chrono::DateTime<chrono::Utc>>,
    revoked_at: Option<chrono::DateTime<chrono::Utc>>,
}

fn scope_parameters(scope: TargetScope) -> (Uuid, Vec<String>, Vec<String>) {
    (
        scope.excluded_actor_id(),
        scope
            .allowed_assigned_roles()
            .iter()
            .map(|r| r.as_str().to_owned())
            .collect(),
        scope
            .allowed_statuses()
            .iter()
            .map(|s| (*s).to_owned())
            .collect(),
    )
}

pub(crate) async fn user_sessions(
    state: &AppState,
    connection: &mut PgConnection,
    token: &str,
    user_id: Uuid,
    query: dto::SmallPageQuery,
) -> Result<dto::SessionPage, AdminError> {
    let mut scope =
        ReadScope::begin(state, connection, token, Permission::ViewThirdPartySessions).await?;
    let (actor, roles, statuses) = scope_parameters(scope.target_scope());
    let rows = sqlx::query_as::<_, SessionRow>(
        "WITH target AS MATERIALIZED (SELECT id FROM public.users u WHERE u.id = $1 \
         AND u.id <> $2 AND u.id <> '00000000-0000-0000-0000-000000000000'::uuid \
         AND u.role = ANY($3::text[]) AND u.status = ANY($4::text[]) \
         AND NOT EXISTS (SELECT 1 FROM public.owner_assignment o WHERE o.user_id = u.id)) \
         SELECT s.user_agent, s.created_at, s.last_seen_at, s.expires_at, s.revoked_at \
         FROM target t LEFT JOIN LATERAL (SELECT s.id, s.user_agent, s.created_at, s.last_seen_at, s.expires_at, s.revoked_at \
         FROM public.sessions s WHERE s.user_id = t.id AND (s.revoked_at IS NOT NULL OR s.expires_at > statement_timestamp()) \
         ORDER BY s.created_at DESC, s.id DESC LIMIT $5 OFFSET $6) s ON TRUE ORDER BY s.created_at DESC, s.id DESC")
        .bind(user_id).bind(actor).bind(roles).bind(statuses).bind(query.limit + 1).bind(query.offset)
        .fetch_all(&mut *scope.transaction).await.map_err(database_error)?;
    if rows.is_empty() {
        return Err(AdminError::TargetNotFound);
    }
    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        let Some(created_at) = row.created_at else {
            continue;
        };
        let expires_at = row.expires_at.ok_or(AdminError::Internal)?;
        let device_category = match projections::coarse_device_category(row.user_agent.as_deref()) {
            CoarseDeviceCategory::Desktop => dto::DeviceCategory::Desktop,
            CoarseDeviceCategory::Mobile => dto::DeviceCategory::Mobile,
            CoarseDeviceCategory::Tablet => dto::DeviceCategory::Tablet,
            CoarseDeviceCategory::Unknown => dto::DeviceCategory::Unknown,
        };
        items.push(dto::SessionView {
            device_category,
            created_at,
            last_seen_at: row.last_seen_at,
            expires_at,
            state: if row.revoked_at.is_some() {
                dto::SessionState::Revoked
            } else {
                dto::SessionState::Active
            },
        });
    }
    let has_more = items.len() > query.limit as usize;
    items.truncate(query.limit as usize);
    scope
        .finish(dto::SessionPage {
            items,
            has_more,
            limit: query.limit,
            offset: query.offset,
        })
        .await
}

#[derive(sqlx::FromRow)]
struct ManageableSessionRow {
    id: Option<Uuid>,
    user_agent: Option<String>,
    created_at: Option<chrono::DateTime<chrono::Utc>>,
    last_seen_at: Option<chrono::DateTime<chrono::Utc>>,
    expires_at: Option<chrono::DateTime<chrono::Utc>>,
}

pub(crate) async fn manageable_sessions(
    state: &AppState,
    connection: &mut PgConnection,
    token: &str,
    user_id: Uuid,
    query: dto::SmallPageQuery,
) -> Result<dto::ManageableSessionPage, AdminError> {
    let mut scope = ReadScope::begin(
        state,
        connection,
        token,
        Permission::RevokeThirdPartySessions,
    )
    .await?;
    let (actor, roles, statuses) = scope_parameters(scope.target_scope());
    let rows = sqlx::query_as::<_, ManageableSessionRow>(
        "WITH target AS MATERIALIZED (SELECT id FROM public.users u WHERE u.id = $1 \
         AND u.id <> $2 AND u.id <> '00000000-0000-0000-0000-000000000000'::uuid \
         AND u.role = ANY($3::text[]) AND u.status = ANY($4::text[]) \
         AND NOT EXISTS (SELECT 1 FROM public.owner_assignment o WHERE o.user_id = u.id)) \
         SELECT s.id, s.user_agent, s.created_at, s.last_seen_at, s.expires_at \
         FROM target t LEFT JOIN LATERAL (SELECT s.id, s.user_agent, s.created_at, s.last_seen_at, s.expires_at \
         FROM public.sessions s WHERE s.user_id = t.id AND s.revoked_at IS NULL AND s.expires_at > statement_timestamp() \
         ORDER BY s.created_at DESC, s.id DESC LIMIT $5 OFFSET $6) s ON TRUE ORDER BY s.created_at DESC, s.id DESC")
        .bind(user_id).bind(actor).bind(roles).bind(statuses).bind(query.limit + 1).bind(query.offset)
        .fetch_all(&mut *scope.transaction).await.map_err(database_error)?;
    if rows.is_empty() {
        return Err(AdminError::TargetNotFound);
    }
    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        let Some(management_id) = row.id else {
            continue;
        };
        let device_category = match projections::coarse_device_category(row.user_agent.as_deref()) {
            CoarseDeviceCategory::Desktop => dto::DeviceCategory::Desktop,
            CoarseDeviceCategory::Mobile => dto::DeviceCategory::Mobile,
            CoarseDeviceCategory::Tablet => dto::DeviceCategory::Tablet,
            CoarseDeviceCategory::Unknown => dto::DeviceCategory::Unknown,
        };
        items.push(dto::ManageableSessionView {
            management_id,
            device_category,
            created_at: row.created_at.ok_or(AdminError::Internal)?,
            last_seen_at: row.last_seen_at,
            expires_at: row.expires_at.ok_or(AdminError::Internal)?,
            state: dto::SessionState::Active,
        });
    }
    let has_more = items.len() > query.limit as usize;
    items.truncate(query.limit as usize);
    scope
        .finish(dto::ManageableSessionPage {
            items,
            has_more,
            limit: query.limit,
            offset: query.offset,
        })
        .await
}

#[derive(sqlx::FromRow)]
struct AuditRow {
    event_id: Uuid,
    happened_at: chrono::DateTime<chrono::Utc>,
    actor_kind: String,
    actor_user_id: Option<Uuid>,
    target_user_id: Uuid,
    action: String,
    outcome: String,
    reason: String,
    before_role: Option<String>,
    after_role: Option<String>,
    before_status: Option<String>,
    after_status: Option<String>,
    actor_effective_role: Option<String>,
    actor_email: Option<String>,
    actor_first_name: Option<String>,
    actor_last_name: Option<String>,
    actor_name: Option<String>,
    target_email: Option<String>,
    target_first_name: Option<String>,
    target_last_name: Option<String>,
    target_name: Option<String>,
}
fn audit_role(role: Option<String>) -> Result<Option<dto::AuditRoleSnapshot>, AdminError> {
    role.as_deref()
        .map(|v| match v {
            "user" => Ok(dto::AuditRoleSnapshot::User),
            "admin" => Ok(dto::AuditRoleSnapshot::Admin),
            "support" => Ok(dto::AuditRoleSnapshot::Support),
            "owner" => Ok(dto::AuditRoleSnapshot::Owner),
            _ => Err(AdminError::Internal),
        })
        .transpose()
}
fn audit_identity(
    email: Option<String>,
    first: Option<String>,
    last: Option<String>,
    name: Option<String>,
) -> Option<dto::AuditIdentity> {
    email.map(|email| dto::AuditIdentity {
        display_name: crate::common::identity::display_name(
            first.as_deref(),
            last.as_deref(),
            name.as_deref(),
        ),
        email,
    })
}
fn audit_item(row: AuditRow) -> Result<dto::AuditView, AdminError> {
    let action = match row.action.as_str() {
        "owner_provisioned" => dto::AuditAction::OwnerProvisioned,
        "role_changed" => dto::AuditAction::RoleChanged,
        "user_suspended" => dto::AuditAction::UserSuspended,
        "user_disabled" => dto::AuditAction::UserDisabled,
        "user_reactivated" => dto::AuditAction::UserReactivated,
        "sessions_revoked" => dto::AuditAction::SessionsRevoked,
        "administrative_recovery_dispatched" => dto::AuditAction::AdministrativeRecoveryDispatched,
        "email_verification_dispatched" => dto::AuditAction::EmailVerificationDispatched,
        "password_recovery_requested" => dto::AuditAction::PasswordRecoveryRequested,
        "email_verification_requested" => dto::AuditAction::EmailVerificationRequested,
        _ => return Err(AdminError::Internal),
    };
    let reason = match row.reason.as_str() {
        "owner_provisioning" => dto::AuditReason::OwnerProvisioning,
        "role_assignment" => dto::AuditReason::RoleAssignment,
        "status_change" => dto::AuditReason::StatusChange,
        "session_revocation" => dto::AuditReason::SessionRevocation,
        "recovery_dispatch" => dto::AuditReason::RecoveryDispatch,
        "verification_dispatch" => dto::AuditReason::VerificationDispatch,
        "unauthorized" => dto::AuditReason::Unauthorized,
        "invalid_target" => dto::AuditReason::InvalidTarget,
        "invalid_state" => dto::AuditReason::InvalidState,
        "protected_owner" => dto::AuditReason::ProtectedOwner,
        _ => return Err(AdminError::Internal),
    };
    let outcome = match row.outcome.as_str() {
        "success" => dto::AuditOutcome::Success,
        "denied" => dto::AuditOutcome::Denied,
        _ => return Err(AdminError::Internal),
    };
    let actor_kind = match row.actor_kind.as_str() {
        "user" => dto::AuditActorKind::User,
        "private_provisioner" => dto::AuditActorKind::PrivateProvisioner,
        _ => return Err(AdminError::Internal),
    };
    Ok(dto::AuditView {
        event_id: row.event_id,
        happened_at: row.happened_at,
        actor_kind,
        actor_user_id: row.actor_user_id,
        target_user_id: row.target_user_id,
        action,
        outcome,
        reason,
        before_role: audit_role(row.before_role)?,
        after_role: audit_role(row.after_role)?,
        before_status: row.before_status.as_deref().map(status).transpose()?,
        after_status: row.after_status.as_deref().map(status).transpose()?,
        actor_effective_role_at_event: audit_role(row.actor_effective_role)?,
        actor_current_identity: audit_identity(
            row.actor_email,
            row.actor_first_name,
            row.actor_last_name,
            row.actor_name,
        ),
        target_current_identity: audit_identity(
            row.target_email,
            row.target_first_name,
            row.target_last_name,
            row.target_name,
        ),
    })
}

pub(crate) async fn audit(
    state: &AppState,
    connection: &mut PgConnection,
    token: &str,
    query: dto::AuditQuery,
) -> Result<dto::AuditPage, AdminError> {
    let mut scope = ReadScope::begin(
        state,
        connection,
        token,
        Permission::ViewAdministrativeAudit,
    )
    .await?;
    let (actor, roles, statuses) = scope_parameters(scope.target_scope());
    let rows = sqlx::query_as::<_, AuditRow>(
        "SELECT e.event_id, e.happened_at, e.actor_kind, e.actor_user_id, e.target_user_id, e.action, e.outcome, e.reason, \
         e.before_role, e.after_role, e.before_status, e.after_status, e.actor_effective_role, \
         au.email AS actor_email, au.first_name AS actor_first_name, au.last_name AS actor_last_name, au.name AS actor_name, \
         tu.email AS target_email, tu.first_name AS target_first_name, tu.last_name AS target_last_name, tu.name AS target_name \
         FROM public.administrative_audit_events e \
         LEFT JOIN public.users au ON au.id = e.actor_user_id AND au.id <> $1 AND au.id <> '00000000-0000-0000-0000-000000000000'::uuid \
         AND au.role = ANY($2::text[]) AND au.status = ANY($3::text[]) \
         AND NOT EXISTS (SELECT 1 FROM public.owner_assignment o WHERE o.user_id = au.id) \
         LEFT JOIN public.users tu ON tu.id = e.target_user_id AND tu.id <> $1 AND tu.id <> '00000000-0000-0000-0000-000000000000'::uuid \
         AND tu.role = ANY($2::text[]) AND tu.status = ANY($3::text[]) \
         AND NOT EXISTS (SELECT 1 FROM public.owner_assignment o WHERE o.user_id = tu.id) \
         WHERE ($4::uuid IS NULL OR e.target_user_id = $4) \
         ORDER BY e.happened_at DESC, e.event_id DESC LIMIT $5 OFFSET $6")
        .bind(actor).bind(roles).bind(statuses).bind(query.target_user_id).bind(query.limit + 1).bind(query.offset)
        .fetch_all(&mut *scope.transaction).await.map_err(database_error)?;
    let mut items = rows
        .into_iter()
        .map(audit_item)
        .collect::<Result<Vec<_>, _>>()?;
    let has_more = items.len() > query.limit as usize;
    items.truncate(query.limit as usize);
    scope
        .finish(dto::AuditPage {
            items,
            has_more,
            limit: query.limit,
            offset: query.offset,
        })
        .await
}

pub(crate) async fn operation_status(
    state: &AppState,
    connection: &mut PgConnection,
    token: &str,
    operation_id: Uuid,
) -> Result<dto::OperationResult, AdminError> {
    let mut scope = ReadScope::begin(
        state,
        connection,
        token,
        Permission::AccessAdministrativePanel,
    )
    .await?;
    let result = legacy_operation_result(&mut scope, operation_id).await?;
    scope.finish(result).await
}

async fn legacy_operation_result(
    scope: &mut ReadScope<'_>,
    operation_id: Uuid,
) -> Result<dto::OperationResult, AdminError> {
    #[derive(sqlx::FromRow)]
    struct Binding {
        parameters_digest: Vec<u8>,
        intent_kind: Option<String>,
        intent_state: Option<String>,
        action: String,
        audit_action: String,
        before_role: Option<AssignedRole>,
        after_role: Option<AssignedRole>,
        before_status: Option<String>,
        after_status: Option<String>,
        target_session_id: Option<Uuid>,
        before_session_state: Option<String>,
        after_session_state: Option<String>,
    }
    let binding = sqlx::query_as::<_, Binding>(
        "SELECT i.kind AS intent_kind, i.state AS intent_state, p.parameters_digest, p.action, e.action AS audit_action, e.before_role, e.after_role, \
         e.before_status, e.after_status, e.target_session_id, e.before_session_state, e.after_session_state \
         FROM public.administrative_action_proofs p JOIN public.administrative_audit_events e ON e.event_id = p.id \
         LEFT JOIN public.administrative_email_intents i ON i.operation_id=p.id AND i.target_user_id=p.target_user_id \
         WHERE p.id = $1 AND p.actor_user_id = $2 AND p.actor_session_id = $3 AND p.consumed_at IS NOT NULL \
         AND e.request_id = p.id AND e.correlation_id = p.id AND e.actor_kind = 'user' \
         AND e.actor_user_id = p.actor_user_id AND e.actor_session_id = p.actor_session_id \
         AND e.target_user_id = p.target_user_id AND e.outcome = 'success'"
    ).bind(operation_id).bind(scope.actor_id).bind(scope.session_id)
        .fetch_optional(&mut *scope.transaction).await.map_err(database_error)?;
    use super::operation::SensitiveOperation as Op;
    let mut dispatch_state = None;
    let committed = binding.is_some_and(|b| {
        let operation = match (b.action.as_str(), b.audit_action.as_str()) {
            ("send_password_recovery_email", "password_recovery_requested")
                if b.intent_kind.as_deref() == Some("password_recovery") =>
            {
                Some(Op::SendPasswordRecoveryEmail)
            }
            ("resend_email_verification", "email_verification_requested")
                if b.intent_kind.as_deref() == Some("email_verification") =>
            {
                Some(Op::ResendEmailVerification)
            }
            ("change_role", "role_changed") => match (b.before_role, b.after_role) {
                (Some(previous_role), Some(new_role)) => Some(Op::ChangeRole {
                    previous_role,
                    new_role,
                }),
                _ => None,
            },
            ("suspend_account", "user_suspended")
                if b.before_status.as_deref() == Some("active")
                    && b.after_status.as_deref() == Some("suspended") =>
            {
                Some(Op::SuspendAccount)
            }
            ("disable_account", "user_disabled")
                if b.before_status.as_deref() == Some("active")
                    && b.after_status.as_deref() == Some("disabled") =>
            {
                Some(Op::DisableAccount)
            }
            ("reactivate_account", "user_reactivated")
                if matches!(b.before_status.as_deref(), Some("disabled" | "suspended"))
                    && b.after_status.as_deref() == Some("active") =>
            {
                Some(Op::ReactivateAccount)
            }
            ("revoke_session", "sessions_revoked")
                if b.before_session_state.as_deref() == Some("live")
                    && b.after_session_state.as_deref() == Some("revoked") =>
            {
                b.target_session_id
                    .map(|target_session_id| Op::RevokeSession { target_session_id })
            }
            _ => None,
        };
        let valid = operation.is_some_and(|op| b.parameters_digest == op.parameters_digest());
        if valid
            && matches!(
                operation,
                Some(Op::SendPasswordRecoveryEmail | Op::ResendEmailVerification)
            )
        {
            dispatch_state = match b.intent_state.as_deref() {
                Some("pending" | "dispatching" | "retry_pending") => {
                    Some(dto::DispatchState::Pending)
                }
                Some("submitted") => Some(dto::DispatchState::Submitted),
                Some("failed") => Some(dto::DispatchState::Failed),
                Some("dispatch_unknown") => Some(dto::DispatchState::DispatchUnknown),
                Some("cancelled") => Some(dto::DispatchState::Cancelled),
                _ => None,
            };
            return dispatch_state.is_some();
        }
        valid
    });
    Ok(dto::OperationResult {
        operation_id,
        dispatch_state,
        outcome: if committed {
            dto::OperationOutcome::Committed
        } else {
            dto::OperationOutcome::Unknown
        },
    })
}

pub(crate) async fn versioned_operation_status(
    state: &AppState,
    connection: &mut PgConnection,
    token: &str,
    operation_id: Uuid,
) -> Result<dto::VersionedOperationStatus, AdminError> {
    let mut scope = ReadScope::begin(
        state,
        connection,
        token,
        Permission::AccessAdministrativePanel,
    )
    .await?;
    let record = lifecycle_repository::find_owned_by_session(
        &mut scope.transaction,
        scope.actor_id,
        scope.session_id,
        operation_id,
    )
    .await
    .map_err(database_error)?;
    let result =
        versioned_projection(&mut scope, operation_id, record.map(|row| row.status)).await?;
    scope.finish(result).await
}

pub(crate) async fn resolve_registered_operation(
    state: &AppState,
    connection: &mut PgConnection,
    token: &str,
    operation_id: Uuid,
) -> Result<dto::VersionedOperationStatus, AdminError> {
    let mut scope = ReadScope::begin(
        state,
        connection,
        token,
        Permission::AccessAdministrativePanel,
    )
    .await?;
    let status = lifecycle_repository::resolve_owned(
        &mut scope.transaction,
        scope.actor_id,
        scope.session_id,
        operation_id,
    )
    .await
    .map_err(database_error)?;
    let result = versioned_projection(&mut scope, operation_id, status).await?;
    scope.finish(result).await
}

async fn versioned_projection(
    scope: &mut ReadScope<'_>,
    operation_id: Uuid,
    status: Option<LifecycleStatus>,
) -> Result<dto::VersionedOperationStatus, AdminError> {
    use dto::VersionedOperationStatus as Status;

    Ok(match status {
        Some(LifecycleStatus::Prepared) => Status::Pending { operation_id },
        Some(LifecycleStatus::NotExecuted) => Status::NotExecuted { operation_id },
        Some(LifecycleStatus::Committed) | None => {
            let legacy = legacy_operation_result(scope, operation_id).await?;
            match legacy.outcome {
                dto::OperationOutcome::Committed => Status::Committed {
                    operation_id,
                    dispatch_state: legacy.dispatch_state,
                },
                dto::OperationOutcome::Unknown => Status::Unknown { operation_id },
            }
        }
    })
}

pub(crate) async fn operation_ledger(
    state: &AppState,
    connection: &mut PgConnection,
    token: &str,
    query: dto::OperationLedgerQuery,
) -> Result<dto::OperationLedgerPage, AdminError> {
    let mut scope = ReadScope::begin(
        state,
        connection,
        token,
        Permission::AccessAdministrativePanel,
    )
    .await?;
    let cursor = query.cursor.map(|cursor| LifecycleCursor {
        registered_at: cursor.registered_at,
        operation_id: cursor.operation_id,
    });
    let page = lifecycle_repository::list_owned_by_session(
        &mut scope.transaction,
        scope.actor_id,
        scope.session_id,
        cursor.as_ref(),
        query.limit,
        query.recovery,
    )
    .await
    .map_err(database_error)?;
    let result = dto::OperationLedgerPage {
        items: page
            .items
            .into_iter()
            .map(|record| dto::OperationLedgerItem {
                operation_id: record.operation_id,
                status: if query.recovery && record.status == LifecycleStatus::Prepared {
                    dto::OperationRegistrationStatus::Prepared
                } else {
                    dto::OperationRegistrationStatus::Registered
                },
                registered_at: record.registered_at,
                expires_at: record.expires_at,
            })
            .collect(),
        next_cursor: page.next_cursor.map(|cursor| dto::OperationLedgerCursor {
            registered_at: cursor.registered_at,
            operation_id: cursor.operation_id,
        }),
    };
    scope.finish(result).await
}
