use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::policy::{
    allows_role_change, allows_target_action, AssignedRole, EffectiveRole, TargetAccount,
    TargetAction,
};

pub(super) const ADMIN_RECOVERY_SEND_DEADLINE_SECONDS: u64 = 30;
pub(super) const ADMIN_RECOVERY_RECIPIENT_USE_INTERVAL_SECONDS: u64 = 120;
pub(super) const ADMIN_RECOVERY_MINIMUM_TOKEN_REMAINING_SECONDS: u64 =
    ADMIN_RECOVERY_SEND_DEADLINE_SECONDS + ADMIN_RECOVERY_RECIPIENT_USE_INTERVAL_SECONDS;
pub(super) const ADMIN_RECOVERY_MINIMUM_TOKEN_TTL_MINUTES: i64 =
    (ADMIN_RECOVERY_MINIMUM_TOKEN_REMAINING_SECONDS / 60 + 1) as i64;

const fn administrative_recovery_ttl_available(ttl_minutes: i64) -> bool {
    ttl_minutes >= ADMIN_RECOVERY_MINIMUM_TOKEN_TTL_MINUTES
}

pub(crate) struct ExpectedTarget {
    pub(crate) assigned_role: AssignedRole,
    pub(crate) status: String,
    pub(crate) email_verified: bool,
    pub(crate) email: String,
}

#[derive(Debug)]
pub(crate) enum MutationError {
    App(crate::common::errors::AppError),
    AuthRequired,
    SessionExpired,
    SessionRevoked,
    Forbidden,
    AssuranceRequired,
    TargetNotFound,
    TargetIneligible,
    ConfirmationFailed,
    StateConflict,
    ProofInvalid,
    ProofConsumed,
    ProofExpired,
    OperationConflict,
    OutcomeUnknown,
}

impl From<crate::common::errors::AppError> for MutationError {
    fn from(error: crate::common::errors::AppError) -> Self {
        Self::App(error)
    }
}

/// Closed administrative intent, without authority to execute the operation
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SensitiveOperation {
    SuspendAccount,
    DisableAccount,
    ReactivateAccount,
    RevokeSession {
        target_session_id: Uuid,
    },
    SendPasswordRecoveryEmail,
    ResendEmailVerification,
    ChangeRole {
        previous_role: AssignedRole,
        new_role: AssignedRole,
    },
}

impl SensitiveOperation {
    pub(crate) const fn production_available(self) -> bool {
        true
    }

    pub(crate) fn configured_available(self, state: &crate::AppState) -> bool {
        self.production_available()
            && match self {
                Self::SendPasswordRecoveryEmail => {
                    state.email_sender.administrative_delivery_available()
                        && administrative_recovery_ttl_available(
                            state.config.password_reset_token_ttl_minutes,
                        )
                }
                Self::ResendEmailVerification => {
                    state.email_sender.administrative_delivery_available()
                }
                _ => true,
            }
    }

    pub(crate) const fn action_tag(self) -> &'static str {
        match self {
            Self::SuspendAccount => "suspend_account",
            Self::DisableAccount => "disable_account",
            Self::ReactivateAccount => "reactivate_account",
            Self::RevokeSession { .. } => "revoke_session",
            Self::SendPasswordRecoveryEmail => "send_password_recovery_email",
            Self::ResendEmailVerification => "resend_email_verification",
            Self::ChangeRole { .. } => "change_role",
        }
    }

    /// Fixed, domain-separated encoding covers every operation parameter
    pub(crate) fn parameters_digest(self) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"atlas-rbac-operation-v1\0");
        hash.update(self.action_tag().as_bytes());
        hash.update([0]);
        match self {
            Self::RevokeSession { target_session_id } => hash.update(target_session_id.as_bytes()),
            Self::ChangeRole {
                previous_role,
                new_role,
            } => {
                hash.update(previous_role.as_str().as_bytes());
                hash.update([0]);
                hash.update(new_role.as_str().as_bytes());
            }
            _ => {}
        }
        hash.finalize().into()
    }

    pub(crate) fn allows(
        self,
        actor_id: Uuid,
        actor_role: EffectiveRole,
        target: &TargetAccount<'_>,
    ) -> bool {
        match self {
            Self::ChangeRole {
                previous_role,
                new_role,
            } => {
                target.role == EffectiveRole::from(previous_role)
                    && allows_role_change(actor_id, actor_role, target, new_role)
            }
            Self::RevokeSession { target_session_id } => {
                !target_session_id.is_nil()
                    && allows_target_action(
                        actor_id,
                        actor_role,
                        TargetAction::RevokeSessions,
                        target,
                    )
            }
            Self::SuspendAccount => {
                allows_target_action(actor_id, actor_role, TargetAction::SuspendAccount, target)
            }
            Self::DisableAccount => {
                allows_target_action(actor_id, actor_role, TargetAction::DisableAccount, target)
            }
            Self::ReactivateAccount => allows_target_action(
                actor_id,
                actor_role,
                TargetAction::ReactivateAccount,
                target,
            ),
            Self::SendPasswordRecoveryEmail => allows_target_action(
                actor_id,
                actor_role,
                TargetAction::SendPasswordRecoveryEmail,
                target,
            ),
            Self::ResendEmailVerification => allows_target_action(
                actor_id,
                actor_role,
                TargetAction::ResendEmailVerification,
                target,
            ),
        }
    }
}

/// Bind the target facts and destination without persisting the address
pub(crate) fn target_state_digest(
    target: &TargetAccount<'_>,
    email: &str,
    security_epoch: i64,
) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"atlas-rbac-target-state-v2\0");
    hash.update(target.id.as_bytes());
    hash.update(target.role.as_str().as_bytes());
    hash.update([0]);
    hash.update((target.status.len() as u64).to_be_bytes());
    hash.update(target.status.as_bytes());
    hash.update([
        u8::from(target.email_verified),
        u8::from(target.has_local_password),
        u8::from(target.has_current_local_totp_proof),
        u8::from(target.local_origin_proven),
    ]);
    hash.update((email.len() as u64).to_be_bytes());
    hash.update(email.as_bytes());
    hash.update(security_epoch.to_be_bytes());
    hash.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn administrative_recovery_ttl_boundary_matches_worker_send_and_use_budget() {
        assert_eq!(ADMIN_RECOVERY_SEND_DEADLINE_SECONDS, 30);
        assert_eq!(ADMIN_RECOVERY_RECIPIENT_USE_INTERVAL_SECONDS, 120);
        assert_eq!(ADMIN_RECOVERY_MINIMUM_TOKEN_REMAINING_SECONDS, 150);
        assert_eq!(ADMIN_RECOVERY_MINIMUM_TOKEN_TTL_MINUTES, 3);
        assert!(!administrative_recovery_ttl_available(2));
        assert!(administrative_recovery_ttl_available(3));
        assert!(administrative_recovery_ttl_available(15));
    }

    #[test]
    fn operation_digest_distinguishes_action_session_and_both_roles() {
        let session = Uuid::new_v4();
        let other = Uuid::new_v4();
        assert_ne!(
            SensitiveOperation::SuspendAccount.parameters_digest(),
            SensitiveOperation::DisableAccount.parameters_digest()
        );
        assert_ne!(
            SensitiveOperation::RevokeSession {
                target_session_id: session
            }
            .parameters_digest(),
            SensitiveOperation::RevokeSession {
                target_session_id: other
            }
            .parameters_digest()
        );
        assert_ne!(
            SensitiveOperation::ChangeRole {
                previous_role: AssignedRole::User,
                new_role: AssignedRole::Admin,
            }
            .parameters_digest(),
            SensitiveOperation::ChangeRole {
                previous_role: AssignedRole::Admin,
                new_role: AssignedRole::User,
            }
            .parameters_digest()
        );
    }

    #[test]
    fn target_digest_binds_each_policy_fact() {
        let target = TargetAccount {
            id: Uuid::new_v4(),
            role: EffectiveRole::User,
            status: "active",
            email_verified: true,
            has_local_password: true,
            has_current_local_totp_proof: true,
            local_origin_proven: true,
        };
        let expected = target_state_digest(&target, "first@example.invalid", 2);
        for changed in [
            TargetAccount {
                id: Uuid::new_v4(),
                ..target
            },
            TargetAccount {
                role: EffectiveRole::Support,
                ..target
            },
            TargetAccount {
                status: "disabled",
                ..target
            },
            TargetAccount {
                email_verified: false,
                ..target
            },
            TargetAccount {
                has_local_password: false,
                ..target
            },
            TargetAccount {
                has_current_local_totp_proof: false,
                ..target
            },
            TargetAccount {
                local_origin_proven: false,
                ..target
            },
        ] {
            assert_ne!(
                expected,
                target_state_digest(&changed, "first@example.invalid", 2)
            );
        }
        assert_ne!(
            expected,
            target_state_digest(&target, "second@example.invalid", 2)
        );
        assert_ne!(
            expected,
            target_state_digest(&target, "first@example.invalid", 3)
        );
    }
}

pub(super) fn authenticated_claims(
    state: &crate::AppState,
    token: &str,
) -> Result<crate::common::jwt::AccessTokenClaims, MutationError> {
    let claims = crate::common::jwt::decode_access_token(token, &state.jwt_access_secret).map_err(
        |error| match error.kind() {
            jsonwebtoken::errors::ErrorKind::ExpiredSignature => MutationError::SessionExpired,
            _ => MutationError::AuthRequired,
        },
    )?;
    if claims.sub.is_nil() || claims.sid.is_nil() {
        return Err(MutationError::AuthRequired);
    }
    Ok(claims)
}
