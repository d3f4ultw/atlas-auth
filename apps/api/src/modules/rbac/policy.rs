use std::str::FromStr;

use sqlx::{
    decode::Decode,
    error::BoxDynError,
    postgres::{PgTypeInfo, PgValueRef},
    Postgres, Type,
};
use uuid::Uuid;

/// The ordinary role stored on a user, independent of status and owner identity
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AssignedRole {
    User,
    Admin,
    Support,
}

#[derive(Debug, thiserror::Error)]
#[error("invalid persisted assigned role")]
pub(crate) struct InvalidAssignedRole;

impl AssignedRole {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Admin => "admin",
            Self::Support => "support",
        }
    }
}

impl FromStr for AssignedRole {
    type Err = InvalidAssignedRole;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "user" => Ok(Self::User),
            "admin" => Ok(Self::Admin),
            "support" => Ok(Self::Support),
            _ => Err(InvalidAssignedRole),
        }
    }
}

impl Type<Postgres> for AssignedRole {
    fn type_info() -> PgTypeInfo {
        <str as Type<Postgres>>::type_info()
    }

    fn compatible(type_info: &PgTypeInfo) -> bool {
        <str as Type<Postgres>>::compatible(type_info)
    }
}

impl<'row> Decode<'row, Postgres> for AssignedRole {
    fn decode(value: PgValueRef<'row>) -> Result<Self, BoxDynError> {
        <&str as Decode<Postgres>>::decode(value)?
            .parse()
            .map_err(Into::into)
    }
}

/// Owner is resolved from the protected singleton rather than users.role
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum EffectiveRole {
    User,
    Admin,
    Support,
    Owner,
}

impl EffectiveRole {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Admin => "admin",
            Self::Support => "support",
            Self::Owner => "owner",
        }
    }
}

impl From<AssignedRole> for EffectiveRole {
    fn from(role: AssignedRole) -> Self {
        match role {
            AssignedRole::User => Self::User,
            AssignedRole::Admin => Self::Admin,
            AssignedRole::Support => Self::Support,
        }
    }
}

/// A closed set of administrative policy capabilities
/// Untrusted permission names must be rejected when they cannot be mapped to one of these values
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Permission {
    AccessAdministrativePanel,
    ListUsers,
    ViewAccountDetails,
    SendPasswordRecoveryEmail,
    ResendEmailVerification,
    ViewThirdPartySessions,
    RevokeThirdPartySessions,
    SuspendAccounts,
    DisableAccounts,
    ReactivateAccounts,
    AssignAdminRole,
    AssignSupportRole,
    ViewAdministrativeAudit,
    ModifyOwner,
}

/// Evaluates a fixed role allowlist, without authenticating or authorizing an operation
pub(crate) const fn allows_permission(role: EffectiveRole, permission: Permission) -> bool {
    match role {
        EffectiveRole::Owner => matches!(
            permission,
            Permission::AccessAdministrativePanel
                | Permission::ListUsers
                | Permission::ViewAccountDetails
                | Permission::SendPasswordRecoveryEmail
                | Permission::ResendEmailVerification
                | Permission::ViewThirdPartySessions
                | Permission::RevokeThirdPartySessions
                | Permission::SuspendAccounts
                | Permission::DisableAccounts
                | Permission::ReactivateAccounts
                | Permission::AssignAdminRole
                | Permission::AssignSupportRole
                | Permission::ViewAdministrativeAudit
        ),
        EffectiveRole::Admin => matches!(
            permission,
            Permission::AccessAdministrativePanel
                | Permission::ListUsers
                | Permission::ViewAccountDetails
                | Permission::SendPasswordRecoveryEmail
                | Permission::ResendEmailVerification
                | Permission::ViewThirdPartySessions
                | Permission::RevokeThirdPartySessions
                | Permission::SuspendAccounts
                | Permission::DisableAccounts
                | Permission::ReactivateAccounts
                | Permission::ViewAdministrativeAudit
        ),
        EffectiveRole::Support => matches!(
            permission,
            Permission::AccessAdministrativePanel
                | Permission::ListUsers
                | Permission::ViewAccountDetails
                | Permission::SendPasswordRecoveryEmail
                | Permission::ResendEmailVerification
                | Permission::ViewThirdPartySessions
        ),
        EffectiveRole::User => false,
    }
}

/// Describes a future session-list projection, not a session identifier or grant
/// Full visibility permits only necessary management metadata, never credentials or token hashes
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SessionVisibility {
    Full,
    Minimized,
}

/// Support may receive only coarse device category, timestamps and session state
pub(crate) const fn session_visibility(role: EffectiveRole) -> Option<SessionVisibility> {
    match role {
        EffectiveRole::Owner | EffectiveRole::Admin => Some(SessionVisibility::Full),
        EffectiveRole::Support => Some(SessionVisibility::Minimized),
        EffectiveRole::User => None,
    }
}

/// Target scope for account listings, searches, counts and detail lookups
/// Queries must apply role and status allowlists and exclude the owner, actor and nil targets
/// Apply these restrictions before counts, searches, lists and detail lookups
#[derive(Clone, Copy, Debug)]
pub(crate) struct TargetScope {
    actor_id: Uuid,
    actor_role: EffectiveRole,
}

impl TargetScope {
    pub(crate) const fn new(actor_id: Uuid, actor_role: EffectiveRole) -> Self {
        Self {
            actor_id,
            actor_role,
        }
    }

    pub(crate) fn allows(self, target_id: Uuid, target_role: EffectiveRole, status: &str) -> bool {
        !self.actor_id.is_nil()
            && !target_id.is_nil()
            && self.actor_id != target_id
            && self.allowed_statuses().contains(&status)
            && match self.actor_role {
                EffectiveRole::Owner => matches!(
                    target_role,
                    EffectiveRole::Admin | EffectiveRole::Support | EffectiveRole::User
                ),
                EffectiveRole::Admin => {
                    matches!(target_role, EffectiveRole::Support | EffectiveRole::User)
                }
                EffectiveRole::Support => target_role == EffectiveRole::User,
                EffectiveRole::User => false,
            }
    }

    /// SQL queries MUST also apply allowed_statuses and exclude owner_assignment, actor and nil targets
    /// Apply every restriction before counts, searches, lists and detail lookups
    pub(crate) fn allowed_assigned_roles(self) -> &'static [AssignedRole] {
        if self.actor_id.is_nil() {
            return &[];
        }
        match self.actor_role {
            EffectiveRole::Owner => &[
                AssignedRole::Admin,
                AssignedRole::Support,
                AssignedRole::User,
            ],
            EffectiveRole::Admin => &[AssignedRole::Support, AssignedRole::User],
            EffectiveRole::Support => &[AssignedRole::User],
            EffectiveRole::User => &[],
        }
    }

    /// The suspended value expresses a future policy input and creates no status transition
    pub(crate) fn allowed_statuses(self) -> &'static [&'static str] {
        if self.actor_id.is_nil() || self.actor_role == EffectiveRole::User {
            return &[];
        }
        &[
            "active",
            "pending_verification",
            "disabled",
            "locked",
            "suspended",
        ]
    }

    pub(crate) const fn excluded_actor_id(self) -> Uuid {
        self.actor_id
    }
}

/// Current target facts resolved at the trusted database boundary
#[derive(Clone, Copy, Debug)]
pub(crate) struct TargetAccount<'a> {
    pub(crate) id: Uuid,
    pub(crate) role: EffectiveRole,
    pub(crate) status: &'a str,
    pub(crate) email_verified: bool,
    pub(crate) has_local_password: bool,
    pub(crate) has_current_local_totp_proof: bool,
    pub(crate) local_origin_proven: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TargetAction {
    ViewAccountDetails,
    SendPasswordRecoveryEmail,
    ResendEmailVerification,
    ViewSessions,
    RevokeSessions,
    SuspendAccount,
    DisableAccount,
    ReactivateAccount,
}

/// Returns policy eligibility only; delivery, proof and mutation controls remain separate
pub(crate) fn allows_target_action(
    actor_id: Uuid,
    actor_role: EffectiveRole,
    action: TargetAction,
    target: &TargetAccount<'_>,
) -> bool {
    let permission = match action {
        TargetAction::ViewAccountDetails => Permission::ViewAccountDetails,
        TargetAction::SendPasswordRecoveryEmail => Permission::SendPasswordRecoveryEmail,
        TargetAction::ResendEmailVerification => Permission::ResendEmailVerification,
        TargetAction::ViewSessions => Permission::ViewThirdPartySessions,
        TargetAction::RevokeSessions => Permission::RevokeThirdPartySessions,
        TargetAction::SuspendAccount => Permission::SuspendAccounts,
        TargetAction::DisableAccount => Permission::DisableAccounts,
        TargetAction::ReactivateAccount => Permission::ReactivateAccounts,
    };
    if !allows_permission(actor_role, permission)
        || !TargetScope::new(actor_id, actor_role).allows(target.id, target.role, target.status)
    {
        return false;
    }

    match action {
        TargetAction::ViewAccountDetails
        | TargetAction::ViewSessions
        | TargetAction::RevokeSessions => true,
        TargetAction::SendPasswordRecoveryEmail => {
            target.status == "active" && target.has_local_password
        }
        TargetAction::ResendEmailVerification => {
            target.status == "active" && !target.email_verified && target.has_local_password
        }
        TargetAction::SuspendAccount | TargetAction::DisableAccount => target.status == "active",
        TargetAction::ReactivateAccount => matches!(target.status, "disabled" | "suspended"),
    }
}

/// Evaluates ordinary role changes without creating a reusable mutation grant
pub(crate) fn allows_role_change(
    actor_id: Uuid,
    actor_role: EffectiveRole,
    target: &TargetAccount<'_>,
    new_role: AssignedRole,
) -> bool {
    if actor_role != EffectiveRole::Owner
        || !TargetScope::new(actor_id, actor_role).allows(target.id, target.role, target.status)
    {
        return false;
    }

    let current_role_permitted = match target.role {
        EffectiveRole::Admin => allows_permission(actor_role, Permission::AssignAdminRole),
        EffectiveRole::Support => allows_permission(actor_role, Permission::AssignSupportRole),
        EffectiveRole::User => true,
        EffectiveRole::Owner => false,
    };
    let new_role_permitted = match new_role {
        AssignedRole::Admin => allows_permission(actor_role, Permission::AssignAdminRole),
        AssignedRole::Support => allows_permission(actor_role, Permission::AssignSupportRole),
        AssignedRole::User => true,
    };
    if !current_role_permitted || !new_role_permitted {
        return false;
    }

    match (target.role, new_role) {
        (EffectiveRole::User, AssignedRole::Admin | AssignedRole::Support)
        | (EffectiveRole::Admin, AssignedRole::Support)
        | (EffectiveRole::Support, AssignedRole::Admin) => {
            target.status == "active"
                && target.email_verified
                && target.has_local_password
                && target.has_current_local_totp_proof
                && target.local_origin_proven
        }
        (EffectiveRole::Admin | EffectiveRole::Support, AssignedRole::User) => true,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assigned_role_accepts_only_exact_ordinary_storage_values() {
        for role in [
            AssignedRole::User,
            AssignedRole::Admin,
            AssignedRole::Support,
        ] {
            assert_eq!(role.as_str().parse::<AssignedRole>().unwrap(), role);
            assert_eq!(EffectiveRole::from(role).as_str(), role.as_str());
        }
        for invalid in ["", "owner", "ADMIN", " admin", "support ", "unknown"] {
            assert!(invalid.parse::<AssignedRole>().is_err());
        }
    }

    #[test]
    fn owner_is_not_an_assignable_base_role() {
        assert_eq!(EffectiveRole::Owner.as_str(), "owner");
        assert!(EffectiveRole::Owner
            .as_str()
            .parse::<AssignedRole>()
            .is_err());
    }

    #[test]
    fn permission_matrix_has_an_explicit_entry_for_every_role() {
        use EffectiveRole::{Admin, Owner, Support, User};
        use Permission::*;

        let roles = [Owner, Admin, Support, User];
        let cases = [
            (AccessAdministrativePanel, [true, true, true, false]),
            (ListUsers, [true, true, true, false]),
            (ViewAccountDetails, [true, true, true, false]),
            (SendPasswordRecoveryEmail, [true, true, true, false]),
            (ResendEmailVerification, [true, true, true, false]),
            (ViewThirdPartySessions, [true, true, true, false]),
            (RevokeThirdPartySessions, [true, true, false, false]),
            (SuspendAccounts, [true, true, false, false]),
            (DisableAccounts, [true, true, false, false]),
            (ReactivateAccounts, [true, true, false, false]),
            (AssignAdminRole, [true, false, false, false]),
            (AssignSupportRole, [true, false, false, false]),
            (ViewAdministrativeAudit, [true, true, false, false]),
            (ModifyOwner, [false, false, false, false]),
        ];
        for (permission, expected) in cases {
            for (role, allowed) in roles.into_iter().zip(expected) {
                assert_eq!(
                    allows_permission(role, permission),
                    allowed,
                    "{role:?} {permission:?}"
                );
            }
        }
    }

    #[test]
    fn target_scopes_exclude_self_peers_superiors_and_the_owner() {
        use EffectiveRole::{Admin, Owner, Support, User};

        let actor_id = Uuid::new_v4();
        let target_id = Uuid::new_v4();
        let roles = [Owner, Admin, Support, User];
        let expected = [
            [false, true, true, true],
            [false, false, true, true],
            [false, false, false, true],
            [false, false, false, false],
        ];
        for (actor, expected_targets) in roles.into_iter().zip(expected) {
            let scope = TargetScope::new(actor_id, actor);
            assert_eq!(scope.excluded_actor_id(), actor_id);
            for (target, allowed) in roles.into_iter().zip(expected_targets) {
                assert_eq!(
                    scope.allows(target_id, target, "active"),
                    allowed,
                    "{actor:?} {target:?}"
                );
                assert!(!scope.allows(actor_id, target, "active"));
                assert!(!scope.allows(Uuid::nil(), target, "active"));
                assert!(!scope.allows(target_id, target, "unknown"));
            }
            assert!(!TargetScope::new(Uuid::nil(), actor).allows(target_id, User, "active"));
            assert!(TargetScope::new(Uuid::nil(), actor)
                .allowed_assigned_roles()
                .is_empty());
            assert!(TargetScope::new(Uuid::nil(), actor)
                .allowed_statuses()
                .is_empty());
        }

        for actor in roles {
            let scope = TargetScope::new(actor_id, actor);
            for (assigned, effective) in [
                (AssignedRole::Admin, Admin),
                (AssignedRole::Support, Support),
                (AssignedRole::User, User),
            ] {
                assert_eq!(
                    scope.allowed_assigned_roles().contains(&assigned),
                    scope.allows(target_id, effective, "active")
                );
            }
            // A protected Owner has base role User and requires a separate SQL exclusion
            assert!(!scope.allows(target_id, Owner, "active"));
            if actor == User {
                assert!(scope.allowed_statuses().is_empty());
            } else {
                assert_eq!(
                    scope.allowed_statuses(),
                    &[
                        "active",
                        "pending_verification",
                        "disabled",
                        "locked",
                        "suspended"
                    ]
                );
                for status in scope.allowed_statuses() {
                    assert!(scope.allows(target_id, User, status));
                }
            }
        }
    }

    fn target<'a>(
        role: EffectiveRole,
        status: &'a str,
        verified: bool,
        password: bool,
    ) -> TargetAccount<'a> {
        TargetAccount {
            id: Uuid::new_v4(),
            role,
            status,
            email_verified: verified,
            has_local_password: password,
            has_current_local_totp_proof: true,
            local_origin_proven: true,
        }
    }

    #[test]
    fn session_visibility_is_limited_for_support() {
        assert_eq!(
            session_visibility(EffectiveRole::Owner),
            Some(SessionVisibility::Full)
        );
        assert_eq!(
            session_visibility(EffectiveRole::Admin),
            Some(SessionVisibility::Full)
        );
        assert_eq!(
            session_visibility(EffectiveRole::Support),
            Some(SessionVisibility::Minimized)
        );
        assert_eq!(session_visibility(EffectiveRole::User), None);
    }

    #[test]
    fn target_actions_check_matrix_scope_and_account_eligibility() {
        use EffectiveRole::{Admin, Owner, Support, User};
        use TargetAction::*;

        let actor_id = Uuid::new_v4();
        let mut account = target(User, "active", false, true);
        for action in [
            ViewAccountDetails,
            SendPasswordRecoveryEmail,
            ResendEmailVerification,
            ViewSessions,
            RevokeSessions,
            SuspendAccount,
            DisableAccount,
        ] {
            assert!(
                allows_target_action(actor_id, Owner, action, &account),
                "{action:?}"
            );
            assert!(
                allows_target_action(actor_id, Admin, action, &account),
                "{action:?}"
            );
            assert!(
                !allows_target_action(actor_id, User, action, &account),
                "{action:?}"
            );
        }
        for action in [
            ViewAccountDetails,
            SendPasswordRecoveryEmail,
            ResendEmailVerification,
            ViewSessions,
        ] {
            assert!(allows_target_action(actor_id, Support, action, &account));
        }
        for action in [
            RevokeSessions,
            SuspendAccount,
            DisableAccount,
            ReactivateAccount,
        ] {
            assert!(!allows_target_action(actor_id, Support, action, &account));
        }
        assert!(!allows_target_action(
            actor_id,
            Owner,
            ReactivateAccount,
            &account
        ));

        account.email_verified = true;
        assert!(!allows_target_action(
            actor_id,
            Owner,
            ResendEmailVerification,
            &account
        ));
        account.email_verified = false;
        account.has_local_password = false;
        assert!(!allows_target_action(
            actor_id,
            Owner,
            SendPasswordRecoveryEmail,
            &account
        ));
        assert!(!allows_target_action(
            actor_id,
            Owner,
            ResendEmailVerification,
            &account
        ));

        account.has_local_password = true;
        for status in ["disabled", "suspended", "locked", "pending_verification"] {
            account.status = status;
            assert!(allows_target_action(
                actor_id,
                Owner,
                ViewAccountDetails,
                &account
            ));
            assert!(!allows_target_action(
                actor_id,
                Owner,
                SuspendAccount,
                &account
            ));
            assert!(!allows_target_action(
                actor_id,
                Owner,
                DisableAccount,
                &account
            ));
            assert!(!allows_target_action(
                actor_id,
                Owner,
                SendPasswordRecoveryEmail,
                &account
            ));
            assert!(!allows_target_action(
                actor_id,
                Owner,
                ResendEmailVerification,
                &account
            ));
            assert_eq!(
                allows_target_action(actor_id, Owner, ReactivateAccount, &account),
                matches!(status, "disabled" | "suspended")
            );
        }
        for status in ["", "ACTIVE", "unknown", "active "] {
            account.status = status;
            for action in [
                ViewAccountDetails,
                ViewSessions,
                RevokeSessions,
                ReactivateAccount,
            ] {
                assert!(!allows_target_action(actor_id, Owner, action, &account));
            }
        }
        account.status = "active";
        account.role = Owner;
        assert!(!allows_target_action(
            actor_id,
            Owner,
            ViewAccountDetails,
            &account
        ));
        account.role = Admin;
        assert!(!allows_target_action(
            actor_id,
            Admin,
            ViewAccountDetails,
            &account
        ));
        account.role = Support;
        assert!(!allows_target_action(
            actor_id,
            Support,
            ViewSessions,
            &account
        ));
        account.id = actor_id;
        account.role = User;
        assert!(!allows_target_action(
            actor_id,
            Owner,
            ViewAccountDetails,
            &account
        ));
    }

    #[test]
    fn role_changes_require_owner_and_local_origin_credentials_and_factor_proof_for_promotions() {
        use AssignedRole::{
            Admin as AssignedAdmin, Support as AssignedSupport, User as AssignedUser,
        };
        use EffectiveRole::{Admin, Owner, Support, User};

        let actor_id = Uuid::new_v4();
        for (from, to) in [
            (User, AssignedAdmin),
            (User, AssignedSupport),
            (Admin, AssignedSupport),
            (Support, AssignedAdmin),
        ] {
            let mut account = target(from, "active", true, true);
            assert!(allows_role_change(actor_id, Owner, &account, to));
            for other_actor in [Admin, Support, User] {
                assert!(!allows_role_change(actor_id, other_actor, &account, to));
            }
            account.email_verified = false;
            assert!(!allows_role_change(actor_id, Owner, &account, to));
            account.email_verified = true;
            for status in [
                "disabled",
                "locked",
                "pending_verification",
                "suspended",
                "unknown",
            ] {
                account.status = status;
                assert!(!allows_role_change(actor_id, Owner, &account, to));
            }
            account.status = "active";
            account.has_local_password = false;
            assert!(!allows_role_change(actor_id, Owner, &account, to));
            account.has_local_password = true;
            account.has_current_local_totp_proof = false;
            assert!(!allows_role_change(actor_id, Owner, &account, to));
            account.has_current_local_totp_proof = true;
            account.local_origin_proven = false;
            assert!(!allows_role_change(actor_id, Owner, &account, to));
        }
        for (from, to) in [(Admin, AssignedUser), (Support, AssignedUser)] {
            let mut account = target(from, "active", false, false);
            for status in [
                "active",
                "disabled",
                "locked",
                "pending_verification",
                "suspended",
            ] {
                account.status = status;
                assert!(allows_role_change(actor_id, Owner, &account, to));
            }
            account.status = "unknown";
            assert!(!allows_role_change(actor_id, Owner, &account, to));
        }
        for (from, to) in [
            (User, AssignedUser),
            (Admin, AssignedAdmin),
            (Support, AssignedSupport),
        ] {
            assert!(!allows_role_change(
                actor_id,
                Owner,
                &target(from, "active", true, true),
                to
            ));
        }
        assert!(!allows_role_change(
            actor_id,
            Owner,
            &target(Owner, "active", true, true),
            AssignedUser
        ));
        let mut self_target = target(User, "active", true, true);
        self_target.id = actor_id;
        assert!(!allows_role_change(
            actor_id,
            Owner,
            &self_target,
            AssignedAdmin
        ));
    }
}
