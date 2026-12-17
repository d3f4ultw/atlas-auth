//! Internal action-bound administrative identity confirmation
//!
//! These entry points do not expose an HTTP route or authorize a mutation

use chrono::{DateTime, Duration, Utc};
use sqlx::{Connection, PgConnection, Postgres, Transaction};
use std::time::Instant;
use uuid::Uuid;

#[cfg(test)]
use crate::common::rate_limit::VolatileRateLimiter;

use crate::{
    common::{
        authz, crypto,
        errors::{AppError, AppResult},
        rate_limit::{key::MfaOperation, RateLimitFlow, RateLimitKey, RateLimitPolicy},
        tokens,
    },
    modules::{two_factor, users},
    AppState,
};

use super::{
    operation::{ExpectedTarget, MutationError, SensitiveOperation},
    transaction::{lock_scope, lock_scope_for_expected, lock_scope_for_issuance, LockedScope},
};

const CONFIRMATION_SECONDS: i64 = 300;
const OPERATION_REFERENCE_SECONDS: i64 = 300;
const OPERATION_REFERENCE_KEY_DOMAIN: &[u8] = b"atlas-auth:admin-operation-reference:key:v1";

/// A prepared reference authenticates intent and carries no action authority
pub(crate) struct OperationReference {
    pub(crate) operation_id: Uuid,
    pub(crate) expires_at: DateTime<Utc>,
    pub(crate) tag: String,
}

#[derive(Clone, Copy)]
struct ReferenceIntent<'a> {
    actor_id: Uuid,
    session_id: Uuid,
    security_epoch: i64,
    target_id: Uuid,
    operation: SensitiveOperation,
    expected: &'a ExpectedTarget,
}

impl ReferenceIntent<'_> {
    fn tag(&self, secret: &[u8], operation_id: Uuid, expires_at: DateTime<Utc>) -> String {
        let key = crypto::hmac_sha256(secret, OPERATION_REFERENCE_KEY_DOMAIN);
        let mut message = Vec::new();
        message.extend_from_slice(operation_id.as_bytes());
        message.extend_from_slice(&expires_at.timestamp().to_be_bytes());
        message.extend_from_slice(&expires_at.timestamp_subsec_nanos().to_be_bytes());
        message.extend_from_slice(self.actor_id.as_bytes());
        message.extend_from_slice(self.session_id.as_bytes());
        message.extend_from_slice(&self.security_epoch.to_be_bytes());
        message.extend_from_slice(self.target_id.as_bytes());
        message.extend_from_slice(&self.operation.parameters_digest());
        message.push(u8::from(self.expected.email_verified));
        for field in [
            self.operation.action_tag(),
            self.expected.assigned_role.as_str(),
            self.expected.status.as_str(),
            self.expected.email.as_str(),
        ] {
            message.extend_from_slice(&(field.len() as u64).to_be_bytes());
            message.extend_from_slice(field.as_bytes());
        }
        hex::encode(crypto::hmac_sha256(&key, &message))
    }

    fn validate(
        &self,
        secret: &[u8],
        reference: &OperationReference,
        now: DateTime<Utc>,
    ) -> Result<(), MutationError> {
        if reference.operation_id.is_nil()
            || reference.expires_at <= now
            || !tokens::constant_time_eq(
                &self.tag(secret, reference.operation_id, reference.expires_at),
                &reference.tag,
            )
        {
            return Err(invalid_operation_reference());
        }
        Ok(())
    }
}

fn invalid_operation_reference() -> MutationError {
    AppError::Validation("invalid administrative operation reference".into()).into()
}

/// The secret is intentionally neither serializable, cloneable nor printable
pub(crate) struct IssuedActionProof {
    id: Uuid,
    secret: String,
    expires_at: DateTime<Utc>,
}

impl IssuedActionProof {
    pub(crate) fn id(&self) -> Uuid {
        self.id
    }

    pub(crate) fn secret(&self) -> &str {
        &self.secret
    }

    pub(crate) fn expires_at(&self) -> DateTime<Utc> {
        self.expires_at
    }
}

struct VerifiedPrimary {
    actor_id: Uuid,
    session_id: Uuid,
    target_id: Uuid,
    action: &'static str,
    parameters_digest: [u8; 32],
    target_state_digest: [u8; 32],
    security_epoch: i64,
    verified_at: DateTime<Utc>,
}

fn confirmation_denied() -> AppError {
    AppError::Forbidden("administrative confirmation denied".into())
}

fn failure_key(actor_id: Uuid, operation: MfaOperation) -> RateLimitKey {
    RateLimitKey::Composite(Box::new([
        RateLimitKey::Flow(RateLimitFlow::Mfa),
        RateLimitKey::UserId(actor_id),
        RateLimitKey::MfaOperation(operation),
        RateLimitKey::Flow(RateLimitFlow::Session),
    ]))
}

fn limit_attempt(state: &AppState, key: &RateLimitKey) -> AppResult<()> {
    if state
        .rate_limiter
        .check_and_increment(key, &RateLimitPolicy::five_per_sixty(), Instant::now())
        .is_allowed()
    {
        Ok(())
    } else {
        Err(AppError::RateLimited)
    }
}

#[cfg(test)]
fn limit_google_attempt(limiter: &VolatileRateLimiter, actor_id: Uuid) -> AppResult<()> {
    let key = RateLimitKey::Composite(Box::new([
        RateLimitKey::Flow(RateLimitFlow::OAuth),
        RateLimitKey::UserId(actor_id),
    ]));
    if limiter
        .check_and_increment(&key, &RateLimitPolicy::ten_per_sixty(), Instant::now())
        .is_allowed()
    {
        Ok(())
    } else {
        Err(AppError::RateLimited)
    }
}

async fn begin_bounded(connection: &mut PgConnection) -> AppResult<Transaction<'_, Postgres>> {
    let mut tx = connection.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SET LOCAL lock_timeout = '2s'")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SET LOCAL statement_timeout = '10s'")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SET LOCAL idle_in_transaction_session_timeout = '10s'")
        .execute(&mut *tx)
        .await?;
    Ok(tx)
}

async fn database_time(tx: &mut Transaction<'_, Postgres>) -> AppResult<DateTime<Utc>> {
    Ok(sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&mut **tx)
        .await?)
}

async fn verify_totp(
    state: &AppState,
    tx: &mut Transaction<'_, Postgres>,
    user: &users::repository::UserRow,
    code: &str,
) -> AppResult<()> {
    let key = failure_key(user.id, MfaOperation::ChallengeAttempt);
    limit_attempt(state, &key)?;
    let (encrypted, _) = two_factor::repository::get_user_totp_status(&mut **tx, user.id)
        .await?
        .ok_or_else(confirmation_denied)?;
    let key_bytes = crypto::totp::parse_totp_key_hex(&state.config.totp_encryption_key)?;
    let secret = crypto::totp::decrypt_totp_secret(&key_bytes, &encrypted)?;
    let verifier =
        two_factor::service::build_totp(&secret, &state.config.totp_issuer, &user.email)?;
    let valid = verifier
        .check_current(code)
        .map_err(|_| AppError::Internal("TOTP verification failed".into()))?;
    if !valid {
        return Err(confirmation_denied());
    }
    state.rate_limiter.clear_key(&key);
    Ok(())
}

fn primary_from_scope(
    actor_id: Uuid,
    session_id: Uuid,
    target_id: Uuid,
    operation: SensitiveOperation,
    scope: &LockedScope,
    verified_at: DateTime<Utc>,
) -> VerifiedPrimary {
    VerifiedPrimary {
        actor_id,
        session_id,
        target_id,
        action: operation.action_tag(),
        parameters_digest: operation.parameters_digest(),
        target_state_digest: scope.target_state_digest,
        security_epoch: scope.actor_epoch,
        verified_at,
    }
}

fn evidence_is_fresh(
    primary_verified_at: DateTime<Utc>,
    totp_verified_at: DateTime<Utc>,
    now: DateTime<Utc>,
) -> bool {
    let oldest = now - Duration::seconds(CONFIRMATION_SECONDS);
    primary_verified_at <= totp_verified_at
        && totp_verified_at <= now
        && primary_verified_at > oldest
        && totp_verified_at > oldest
}

fn effective_expiration(primary: DateTime<Utc>, totp: DateTime<Utc>) -> DateTime<Utc> {
    primary.min(totp) + Duration::seconds(CONFIRMATION_SECONDS)
}

async fn issue_proof(
    tx: &mut Transaction<'_, Postgres>,
    operation: SensitiveOperation,
    primary: VerifiedPrimary,
    totp_verified_at: DateTime<Utc>,
    reference: Option<&OperationReference>,
) -> Result<IssuedActionProof, MutationError> {
    let scope = lock_scope_for_issuance(
        tx,
        primary.actor_id,
        primary.session_id,
        primary.target_id,
        operation,
    )
    .await?;
    let now = database_time(tx).await?;
    if reference.is_some_and(|reference| reference.expires_at <= now) {
        return Err(invalid_operation_reference());
    }
    if scope.actor_epoch != primary.security_epoch
        || scope.target_state_digest != primary.target_state_digest
        || operation.action_tag() != primary.action
        || operation.parameters_digest() != primary.parameters_digest
        || !evidence_is_fresh(primary.verified_at, totp_verified_at, now)
    {
        return Err(MutationError::ConfirmationFailed);
    }

    let id = match reference {
        Some(reference) => {
            ensure_reference_available(tx, reference.operation_id).await?;
            reference.operation_id
        }
        None => allocate_proof_id(tx).await?,
    };
    let secret = tokens::generate_refresh_token();
    let secret_hash = tokens::hash_refresh_token(&secret);
    let inserted = sqlx::query(
        "INSERT INTO public.administrative_action_proofs \
         (id, secret_hash, actor_user_id, actor_session_id, target_user_id, action, \
          parameters_digest, target_state_digest, administrative_security_epoch, \
          primary_verified_at, totp_verified_at, confirmed_at, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $11, \
                 $11 + INTERVAL '5 minutes')",
    )
    .bind(id)
    .bind(secret_hash)
    .bind(primary.actor_id)
    .bind(primary.session_id)
    .bind(primary.target_id)
    .bind(primary.action)
    .bind(primary.parameters_digest.as_slice())
    .bind(primary.target_state_digest.as_slice())
    .bind(primary.security_epoch)
    .bind(primary.verified_at)
    .bind(totp_verified_at)
    .execute(&mut **tx)
    .await;
    if reference.is_some()
        && inserted.as_ref().is_err_and(|error| {
            error.as_database_error().is_some_and(|error| {
                error.code().as_deref() == Some("23505")
                    && error.constraint() == Some("administrative_action_proofs_pkey")
            })
        })
    {
        return Err(MutationError::OperationConflict);
    }
    inserted.map_err(AppError::from)?;
    let final_scope = lock_scope_for_issuance(
        tx,
        primary.actor_id,
        primary.session_id,
        primary.target_id,
        operation,
    )
    .await?;
    let final_time = database_time(tx).await?;
    if reference.is_some_and(|reference| reference.expires_at <= final_time) {
        return Err(invalid_operation_reference());
    }
    if final_scope.actor_epoch != primary.security_epoch
        || final_scope.target_state_digest != primary.target_state_digest
        || !evidence_is_fresh(primary.verified_at, totp_verified_at, final_time)
    {
        return Err(MutationError::ConfirmationFailed);
    }
    Ok(IssuedActionProof {
        id,
        secret,
        expires_at: effective_expiration(primary.verified_at, totp_verified_at),
    })
}

async fn allocate_proof_id(tx: &mut Transaction<'_, Postgres>) -> AppResult<Uuid> {
    for _ in 0..3 {
        let id = Uuid::new_v4();
        let occupied: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM public.administrative_audit_events WHERE event_id = $1)",
        )
        .bind(id)
        .fetch_one(&mut **tx)
        .await?;
        if !occupied {
            return Ok(id);
        }
    }
    Err(AppError::Internal(
        "unable to allocate administrative proof identity".into(),
    ))
}

async fn ensure_reference_available(
    tx: &mut Transaction<'_, Postgres>,
    id: Uuid,
) -> Result<(), MutationError> {
    let occupied: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM public.administrative_action_proofs WHERE id = $1) \
             OR EXISTS (SELECT 1 FROM public.administrative_audit_events WHERE event_id = $1)",
    )
    .bind(id)
    .fetch_one(&mut **tx)
    .await
    .map_err(AppError::from)?;
    if occupied {
        return Err(MutationError::OperationConflict);
    }
    Ok(())
}

fn validate_intent(
    state: &AppState,
    operation: SensitiveOperation,
    expected: &ExpectedTarget,
) -> Result<(), MutationError> {
    if !operation.configured_available(state)
        || matches!(operation, SensitiveOperation::ChangeRole { previous_role, .. } if previous_role != expected.assigned_role)
    {
        return Err(AppError::Validation("invalid administrative operation".into()).into());
    }
    Ok(())
}

pub(crate) async fn prepare_operation_reference(
    state: &AppState,
    connection: &mut PgConnection,
    access_token: &str,
    target_id: Uuid,
    operation: SensitiveOperation,
    expected: &ExpectedTarget,
) -> Result<OperationReference, MutationError> {
    validate_intent(state, operation, expected)?;
    let claims = super::operation::authenticated_claims(state, access_token)?;
    let mut tx = begin_bounded(connection).await?;
    let scope = lock_scope_for_expected(
        &mut tx, claims.sub, claims.sid, target_id, operation, expected,
    )
    .await?;
    let expires_at = database_time(&mut tx).await? + Duration::seconds(OPERATION_REFERENCE_SECONDS);
    let operation_id = Uuid::new_v4();
    let intent = ReferenceIntent {
        actor_id: claims.sub,
        session_id: claims.sid,
        security_epoch: scope.actor_epoch,
        target_id,
        operation,
        expected,
    };
    let tag = intent.tag(state.jwt_access_secret.as_bytes(), operation_id, expires_at);
    tx.commit().await.map_err(AppError::from)?;
    Ok(OperationReference {
        operation_id,
        expires_at,
        tag,
    })
}

pub(crate) async fn confirm_local_for_role(
    state: &AppState,
    connection: &mut PgConnection,
    access_token: &str,
    target_id: Uuid,
    operation: SensitiveOperation,
    expected: &ExpectedTarget,
    password: &str,
    totp_code: &str,
    operation_reference: Option<&OperationReference>,
) -> Result<IssuedActionProof, MutationError> {
    validate_intent(state, operation, expected)?;
    let claims = super::operation::authenticated_claims(state, access_token)?;
    let actor_id = claims.sub;
    let session_id = claims.sid;
    let password_key = failure_key(actor_id, MfaOperation::Password);
    let mut tx = begin_bounded(connection).await?;
    let scope = lock_scope_for_expected(
        &mut tx, actor_id, session_id, target_id, operation, expected,
    )
    .await?;
    if let Some(reference) = operation_reference {
        let intent = ReferenceIntent {
            actor_id,
            session_id,
            security_epoch: scope.actor_epoch,
            target_id,
            operation,
            expected,
        };
        intent.validate(
            state.jwt_access_secret.as_bytes(),
            reference,
            database_time(&mut tx).await?,
        )?;
        ensure_reference_available(&mut tx, reference.operation_id).await?;
    }
    let user = users::repository::find_user_by_id(&mut *tx, actor_id)
        .await?
        .ok_or(MutationError::Forbidden)?;
    let password_hash = user
        .password_hash
        .as_deref()
        .ok_or(MutationError::Forbidden)?;
    limit_attempt(state, &password_key)?;
    if !crypto::verify_password(password, password_hash)
        .map_err(|_| AppError::Internal("password verification failed".into()))?
    {
        return Err(MutationError::ConfirmationFailed);
    }
    let primary = primary_from_scope(
        actor_id,
        session_id,
        target_id,
        operation,
        &scope,
        database_time(&mut tx).await?,
    );
    match verify_totp(state, &mut tx, &user, totp_code).await {
        Ok(()) => {}
        Err(AppError::Forbidden(_)) => return Err(MutationError::ConfirmationFailed),
        Err(error) => return Err(error.into()),
    }
    let factor_verified_at = database_time(&mut tx).await?;
    let proof = issue_proof(
        &mut tx,
        operation,
        primary,
        factor_verified_at,
        operation_reference,
    )
    .await?;
    tx.commit()
        .await
        .map_err(|_| MutationError::OutcomeUnknown)?;
    state.rate_limiter.clear_key(&password_key);
    Ok(proof)
}

/// Verify a local password and Atlas TOTP for exactly one intended operation
pub(crate) async fn confirm_local(
    state: &AppState,
    access_token: &str,
    target_id: Uuid,
    operation: SensitiveOperation,
    password: &str,
    totp_code: &str,
) -> AppResult<IssuedActionProof> {
    let context = authz::require_live_session(state, access_token).await?;
    let actor_id = context.user.id;
    let session_id = context.session.id;
    let password_key = failure_key(actor_id, MfaOperation::Password);
    let mut connection = state.db.acquire().await?;
    let mut tx = begin_bounded(&mut connection).await?;
    let scope = lock_scope(&mut tx, actor_id, session_id, target_id, operation).await?;
    let user = users::repository::find_user_by_id(&mut *tx, actor_id)
        .await?
        .ok_or_else(confirmation_denied)?;
    let password_hash = user
        .password_hash
        .as_deref()
        .ok_or_else(confirmation_denied)?;
    limit_attempt(state, &password_key)?;
    if !crypto::verify_password(password, password_hash)
        .map_err(|_| AppError::Internal("password verification failed".into()))?
    {
        return Err(confirmation_denied());
    }
    let primary = primary_from_scope(
        actor_id,
        session_id,
        target_id,
        operation,
        &scope,
        database_time(&mut tx).await?,
    );
    verify_totp(state, &mut tx, &user, totp_code).await?;
    let factor_verified_at = database_time(&mut tx).await?;
    let proof = issue_proof(&mut tx, operation, primary, factor_verified_at, None)
        .await
        .map_err(|error| match error {
            MutationError::App(error) => error,
            MutationError::AuthRequired
            | MutationError::SessionExpired
            | MutationError::SessionRevoked => {
                AppError::Authentication("administrative session unavailable".into())
            }
            _ => confirmation_denied(),
        })?;
    tx.commit().await?;
    state.rate_limiter.clear_key(&password_key);
    Ok(proof)
}

/// Google cannot establish the primary proof for an administrative action
pub(crate) async fn start_google(
    _state: &AppState,
    _access_token: &str,
    _target_id: Uuid,
    _operation: SensitiveOperation,
    _browser_proof: &str,
) -> AppResult<()> {
    Err(confirmation_denied())
}

/// Existing provider callbacks cannot issue administrative action proofs
pub(crate) async fn confirm_google(
    _state: &AppState,
    _access_token: &str,
    _transaction_id: Uuid,
    _browser_proof: &str,
    _raw_state: &str,
    _code: &str,
    _target_id: Uuid,
    _operation: SensitiveOperation,
    _totp_code: &str,
) -> AppResult<IssuedActionProof> {
    Err(confirmation_denied())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        common::{email::DynEmailSender, rate_limit::TestDigest},
        config::AppConfig,
    };
    use sqlx::postgres::PgPoolOptions;

    #[test]
    fn prepared_reference_authenticates_intent_and_expires_at_its_signed_deadline() {
        let expected = ExpectedTarget {
            assigned_role: super::super::policy::AssignedRole::User,
            status: "active".into(),
            email_verified: true,
            email: "synthetic@example.test".into(),
        };
        let intent = ReferenceIntent {
            actor_id: Uuid::new_v4(),
            session_id: Uuid::new_v4(),
            security_epoch: 6,
            target_id: Uuid::new_v4(),
            operation: SensitiveOperation::SuspendAccount,
            expected: &expected,
        };
        let expires_at = DateTime::from_timestamp(1_800_000_000, 123_456_000).unwrap();
        let operation_id = Uuid::new_v4();
        let key = b"synthetic reference test key";
        let reference = OperationReference {
            operation_id,
            expires_at,
            tag: intent.tag(key, operation_id, expires_at),
        };
        let before = expires_at - Duration::microseconds(1);
        assert!(intent.validate(key, &reference, before).is_ok());
        assert!(intent.validate(key, &reference, expires_at).is_err());
        assert!(intent.validate(b"rotated key", &reference, before).is_err());
        let changed_expected = ExpectedTarget {
            assigned_role: expected.assigned_role,
            status: expected.status.clone(),
            email_verified: false,
            email: expected.email.clone(),
        };
        for changed in [
            ReferenceIntent {
                actor_id: Uuid::new_v4(),
                ..intent
            },
            ReferenceIntent {
                session_id: Uuid::new_v4(),
                ..intent
            },
            ReferenceIntent {
                security_epoch: 7,
                ..intent
            },
            ReferenceIntent {
                target_id: Uuid::new_v4(),
                ..intent
            },
            ReferenceIntent {
                operation: SensitiveOperation::DisableAccount,
                ..intent
            },
            ReferenceIntent {
                expected: &changed_expected,
                ..intent
            },
        ] {
            assert!(changed.validate(key, &reference, before).is_err());
        }
    }

    #[test]
    fn evidence_expires_at_five_minutes_and_rejects_wrong_order_or_future_time() {
        let now = DateTime::from_timestamp(1_800_000_000, 0).unwrap();
        let four_minutes_ago = now - Duration::minutes(4);
        let five_minutes_ago = now - Duration::minutes(5);
        assert!(evidence_is_fresh(four_minutes_ago, now, now));
        assert!(!evidence_is_fresh(five_minutes_ago, now, now));
        assert!(!evidence_is_fresh(now, four_minutes_ago, now));
        assert!(!evidence_is_fresh(now, now + Duration::seconds(1), now));
        assert!(!evidence_is_fresh(five_minutes_ago, five_minutes_ago, now));
    }

    #[test]
    fn advertised_expiry_is_the_earliest_factor_deadline() {
        let primary = DateTime::from_timestamp(1_800_000_000, 0).unwrap();
        let totp = primary + Duration::seconds(37);
        let deadline = effective_expiration(primary, totp);
        assert_eq!(deadline, primary + Duration::minutes(5));
        assert!(evidence_is_fresh(
            primary,
            totp,
            deadline - Duration::milliseconds(1)
        ));
        assert!(!evidence_is_fresh(primary, totp, deadline));
        assert_eq!(effective_expiration(totp, primary), deadline);
    }

    #[test]
    fn confirmation_limits_are_actor_scoped_and_do_not_reset_personal_failures() {
        let limiter = VolatileRateLimiter::new(Box::new(TestDigest::new("administrative")));
        let actor = Uuid::new_v4();
        let other = Uuid::new_v4();
        for _ in 0..10 {
            assert!(limit_google_attempt(&limiter, actor).is_ok());
        }
        assert!(matches!(
            limit_google_attempt(&limiter, actor),
            Err(AppError::RateLimited)
        ));
        assert!(limit_google_attempt(&limiter, other).is_ok());

        let personal_key = RateLimitKey::Composite(Box::new([
            RateLimitKey::Flow(RateLimitFlow::Mfa),
            RateLimitKey::UserId(actor),
            RateLimitKey::MfaOperation(MfaOperation::Password),
        ]));
        let administrative_key = failure_key(actor, MfaOperation::Password);
        for _ in 0..5 {
            assert!(limiter
                .check_and_increment(
                    &personal_key,
                    &RateLimitPolicy::five_per_sixty(),
                    Instant::now()
                )
                .is_allowed());
        }
        limiter.clear_key(&administrative_key);
        assert!(!limiter
            .check_and_increment(
                &personal_key,
                &RateLimitPolicy::five_per_sixty(),
                Instant::now()
            )
            .is_allowed());
    }

    #[tokio::test]
    async fn google_cannot_start_or_complete_administrative_confirmation() {
        let config = AppConfig {
            google_oauth_enabled: true,
            ..AppConfig::default()
        };
        let database = PgPoolOptions::new()
            .connect_lazy("postgres://unused@127.0.0.1:1/unused")
            .expect("construct unconnected database pool");
        let state = AppState::new(
            config,
            database,
            None,
            reqwest::Client::new(),
            DynEmailSender::Disabled,
        );
        let target_id = Uuid::new_v4();
        let operation = SensitiveOperation::SuspendAccount;

        assert!(matches!(
            start_google(&state, "unused", target_id, operation, "unused").await,
            Err(AppError::Forbidden(_))
        ));
        assert!(matches!(
            confirm_google(
                &state,
                "unused",
                Uuid::new_v4(),
                "unused",
                "unused",
                "unused",
                target_id,
                operation,
                "unused",
            )
            .await,
            Err(AppError::Forbidden(_))
        ));
    }
}
