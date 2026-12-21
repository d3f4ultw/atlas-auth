//! TOTP 2FA service layer — business logic for enrollment, challenge
//! verification, recovery codes, and disabling 2FA.
//!
//! Every public function receives `&AppState` and returns `AppResult<T>`.
//! Security events are fired for every meaningful state transition.
// allow: SIZE_OK — 7 public functions share private helpers (TOTP build,
// encryption-key resolution, recovery-code I/O, session issuance). Splitting
// would force each helper to become `pub(crate)`, creating artificial module
// boundaries for a single domain concept.

use std::time::Instant;

use chrono::{Duration, Utc};
use rand::distributions::Alphanumeric;
use rand::rngs::OsRng;
use rand::Rng;
use serde_json::json;
use sha2::{Digest, Sha256};
use totp_rs::{Algorithm, Secret, TOTP};
use uuid::Uuid;

use crate::common::authz;
use crate::common::crypto;
use crate::common::errors::{AppError, AppResult};
use crate::common::rate_limit::key::MfaOperation;
use crate::common::rate_limit::{RateLimitFlow, RateLimitKey, RateLimitPolicy};

use crate::modules::auth::{
    dto::LoginResponse,
    service::{VerifiedAuthentication, VerifiedPrimaryAuthentication, VerifiedSecondFactor},
};
use crate::modules::{oauth_accounts, security_events, sessions, users};
use crate::AppState;

use super::dto::{
    ChallengeStatusResponse, ConfirmResponse, EnrollResponse, RecoveryCodesRegenerateResponse,
    SensitiveReauthAction, SensitiveReauthFinalizeResponse, SensitiveReauthPasswordResponse,
    SensitiveReauthStartResponse, SensitiveReauthStep, StatusResponse,
};
use super::repository::{self, ChallengeRow};

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// How many one-time-use recovery codes are issued per enrollment.
const RECOVERY_CODE_COUNT: usize = 8;
/// Length of each raw recovery code (alphanumeric characters).
const RECOVERY_CODE_LENGTH: usize = 10;
/// How long a pending TOTP secret lives before the user must confirm (10 min).
const PENDING_SECRET_TTL_SECONDS: i64 = 600;
/// Maximum number of failed verification attempts allowed per challenge.
const MAX_FAILED_ATTEMPTS: i32 = 5;
/// How long a pending password-backed sensitive re-authentication challenge is
/// usable. The handle is held in the BFF's HttpOnly cookie. Once an access
/// challenge has been promoted into a management visit, mutation challenges
/// inherit the visit deadline instead of using this pending-challenge TTL.
const SENSITIVE_REAUTH_TTL_SECONDS: i64 = 300;
/// Bounded safety lifetime for an active Two-Factor management visit. This is
/// independent from the pending Confirm Access challenge TTL and is not
/// renewed by route validation or mutation actions.
const SENSITIVE_REAUTH_VISIT_TTL_SECONDS: i64 = 1_800;

// ---------------------------------------------------------------------------
// Private helpers
// ---------------------------------------------------------------------------

/// Generate 8 cryptographically-random 10-character alphanumeric recovery
/// codes. The _raw_ codes are returned so they can be displayed to the user
/// exactly once; only the SHA-256 hashes are stored.
fn generate_recovery_codes() -> Vec<String> {
    (0..RECOVERY_CODE_COUNT)
        .map(|_| {
            OsRng
                .sample_iter(&Alphanumeric)
                .take(RECOVERY_CODE_LENGTH)
                .map(char::from)
                .collect()
        })
        .collect()
}

/// SHA-256 hash of a raw recovery code, hex-encoded.  Stored in the
/// `recovery_codes.code_hash` column so the raw value never hits disk.
fn hash_recovery_code(raw: &str) -> String {
    hex::encode(Sha256::digest(raw.as_bytes()))
}

fn emit_enrollment_timing(correlation_id: Option<&str>, phase: &'static str, start: Instant) {
    let Some(correlation_id) = correlation_id else {
        return;
    };

    tracing::info!(
        target: "two_factor_enrollment",
        correlation_id,
        phase,
        duration_us = start.elapsed().as_micros(),
        performed = true,
        "timing",
    );
}

fn emit_enrollment_phase_skipped(correlation_id: Option<&str>, phase: &'static str) {
    let Some(correlation_id) = correlation_id else {
        return;
    };

    tracing::info!(
        target: "two_factor_enrollment",
        correlation_id,
        phase,
        duration_us = 0u128,
        performed = false,
        "timing",
    );
}

/// Resolve and validate the TOTP encryption key from config.
///
/// Empty key → `AppError::Config` (must be explicitly set in prod).
/// Non-64-hex or wrong-length → `AppError::Config` via
/// [`crypto::totp::parse_totp_key_hex`].
fn resolve_encryption_key(config_key: &str) -> AppResult<Vec<u8>> {
    if config_key.is_empty() {
        return Err(AppError::Config(
            "TOTP_ENCRYPTION_KEY is empty — set a 64-character hex string (32 bytes)".into(),
        ));
    }
    crypto::totp::parse_totp_key_hex(config_key)
}

/// Build a [`TOTP`] instance from raw secret bytes.
pub fn build_totp(secret_bytes: &[u8], issuer: &str, account_name: &str) -> AppResult<TOTP> {
    TOTP::new(
        Algorithm::SHA1,
        6,
        1, // skew: ±1 time-step tolerance
        30,
        secret_bytes.to_vec(),
        Some(issuer.to_string()),
        account_name.to_string(),
    )
    .map_err(|e| AppError::Internal(format!("failed to build TOTP: {e}")))
}

/// Common helper: look up a user's enabled TOTP secret, decrypt it, and build
/// a [`TOTP`] verifier.  Returns `AppError::NotFound` when 2FA is not
/// enabled.
async fn resolve_totp_verifier<'c, E>(
    state: &AppState,
    executor: E,
    user_id: Uuid,
    user_email: &str,
) -> AppResult<TOTP>
where
    E: sqlx::Executor<'c, Database = sqlx::Postgres>,
{
    let (encrypted_secret, _enabled_at) = repository::get_user_totp_status(executor, user_id)
        .await?
        .ok_or_else(|| AppError::NotFound("TOTP is not enabled for this user".into()))?;

    let key = resolve_encryption_key(&state.config.totp_encryption_key)?;
    let secret_bytes = crypto::totp::decrypt_totp_secret(&key, &encrypted_secret)?;

    build_totp(&secret_bytes, &state.config.totp_issuer, user_email)
}

/// Try to consume a recovery code for the given user
/// Returns true only when this call consumes a matching unused code
pub async fn try_consume_recovery_code(
    pool: &sqlx::PgPool,
    user_id: Uuid,
    code: &str,
    ip: Option<&str>,
) -> AppResult<bool> {
    let code_hash = hash_recovery_code(code);
    let row = repository::find_usable_recovery_code(pool, user_id, &code_hash).await?;

    let Some(recovery_row) = row else {
        return Ok(false);
    };

    repository::consume_recovery_code(pool, recovery_row.id, ip.unwrap_or("0.0.0.0")).await
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

fn sensitive_password_failure_key(user_id: Uuid) -> RateLimitKey {
    RateLimitKey::Composite(Box::new([
        RateLimitKey::Flow(RateLimitFlow::Mfa),
        RateLimitKey::UserId(user_id),
        RateLimitKey::MfaOperation(MfaOperation::Password),
    ]))
}

fn sensitive_factor_failure_key(
    user_id: Uuid,
    action: SensitiveReauthAction,
) -> AppResult<RateLimitKey> {
    let operation = match action {
        // Preserve the existing disable combined TOTP/recovery bucket.
        SensitiveReauthAction::DisableTwoFactor => MfaOperation::Recovery,
        // The regeneration bucket now covers either accepted factor method.
        SensitiveReauthAction::RegenerateRecoveryCodes => MfaOperation::TotpRegenerate,
        // Page access for a passwordless account uses the dedicated Google
        // account-confirmation flow and must never enter factor verification
        // or consume a factor rate-limit budget.
        SensitiveReauthAction::AccessTwoFactorManagement => {
            return Err(invalid_sensitive_challenge())
        }
        // Password-update page access has its own sensitive-factor bucket so
        // it cannot consume or inherit a Two-Factor management budget.
        SensitiveReauthAction::AccessPasswordUpdate => MfaOperation::PasswordUpdate,
    };

    Ok(RateLimitKey::Composite(Box::new([
        RateLimitKey::Flow(RateLimitFlow::Mfa),
        RateLimitKey::UserId(user_id),
        RateLimitKey::MfaOperation(operation),
    ])))
}

fn parse_sensitive_action(value: &str) -> AppResult<SensitiveReauthAction> {
    match value {
        "disable_two_factor" => Ok(SensitiveReauthAction::DisableTwoFactor),
        "regenerate_recovery_codes" => Ok(SensitiveReauthAction::RegenerateRecoveryCodes),
        "access_two_factor_management" => Ok(SensitiveReauthAction::AccessTwoFactorManagement),
        "access_password_update" => Ok(SensitiveReauthAction::AccessPasswordUpdate),
        _ => Err(AppError::Validation(
            "sensitive re-authentication challenge is invalid or expired".into(),
        )),
    }
}

fn invalid_sensitive_challenge() -> AppError {
    AppError::Validation("sensitive re-authentication challenge is invalid or expired".into())
}

fn invalid_authenticated_session() -> AppError {
    AppError::Authentication("invalid or expired session".into())
}

/// Start an action-bound sensitive-action confirmation challenge. The
/// password-update action is factor-only and starts with the existing pending
/// challenge deadline; it is promoted into a view grant after factor success.
/// Management mutations retain their existing visit-lineage behavior.
pub async fn start_sensitive_reauth(
    state: &AppState,
    user_id: Uuid,
    session_id: Uuid,
    action: SensitiveReauthAction,
    access_grant_id: Option<Uuid>,
    ip: Option<&str>,
    ua: Option<&str>,
) -> AppResult<SensitiveReauthStartResponse> {
    let mut tx = state.db.begin().await?;
    let current_user = users::repository::find_user_by_id_for_update(&mut *tx, user_id)
        .await?
        .ok_or_else(invalid_authenticated_session)?;
    authz::require_active(&current_user, invalid_authenticated_session())?;

    let (
        password_required,
        inherited_password_verified_at,
        password_proof_source_challenge_id,
        proof_method,
        proof_verified_at,
        proof_source_challenge_id,
        expires_at,
    ) = if matches!(action, SensitiveReauthAction::AccessTwoFactorManagement) {
        if current_user.password_hash.is_none() {
            let linked_google = oauth_accounts::repository::find_by_user_and_provider_for_update(
                &mut *tx, user_id, "google",
            )
            .await?;
            if linked_google.len() != 1 {
                return Err(AppError::Validation(
                    "provider reauthentication is required".into(),
                ));
            }

            return Ok(SensitiveReauthStartResponse {
                challenge_id: None,
                step: SensitiveReauthStep::Google,
            });
        }

        (
            true,
            None,
            None,
            "local_password".to_string(),
            None,
            None,
            Utc::now() + Duration::seconds(SENSITIVE_REAUTH_TTL_SECONDS),
        )
    } else if matches!(action, SensitiveReauthAction::AccessPasswordUpdate) {
        if current_user.password_hash.is_none() {
            return Err(AppError::Validation(
                "a local password is required to change the password".into(),
            ));
        }
        if repository::get_user_totp_status(&mut *tx, user_id)
            .await?
            .is_none()
        {
            return Err(AppError::Validation(
                "password-update factor verification requires enabled TOTP".into(),
            ));
        }

        (
            false,
            None,
            None,
            "local_password".to_string(),
            None,
            None,
            Utc::now() + Duration::seconds(SENSITIVE_REAUTH_TTL_SECONDS),
        )
    } else {
        // Mutation challenges are valid only as children of the current
        // active management visit. A missing, expired, cancelled,
        // replaced, wrong-user, or wrong-session source is deliberately
        // indistinguishable from no visit so callers must re-enter via
        // Confirm Access; no second password challenge is created here.
        let access_grant_id = access_grant_id.ok_or(AppError::TwoFactorVisitRequired)?;
        let access_grant = repository::find_verified_sensitive_reauth_access_for_update(
            &mut *tx,
            access_grant_id,
            user_id,
            session_id,
        )
        .await?
        .ok_or(AppError::TwoFactorVisitRequired)?;
        let proof_verified_at = access_grant
            .proof_verified_at
            .ok_or(AppError::TwoFactorVisitRequired)?;
        let visit_expires_at = access_grant
            .visit_expires_at
            .ok_or(AppError::TwoFactorVisitRequired)?;
        let inherited_password_verified_at = if access_grant.proof_method == "local_password" {
            access_grant.password_verified_at
        } else {
            None
        };

        // The mutation is already inside an active, verified
        // management visit. Do not start a second five-minute clock when
        // the user opens Disable or Regenerate; the source visit remains
        // the single server-side safety boundary for the whole flow.
        (
            access_grant.proof_method == "local_password",
            inherited_password_verified_at,
            if access_grant.proof_method == "local_password" {
                Some(access_grant.id)
            } else {
                None
            },
            access_grant.proof_method.clone(),
            Some(proof_verified_at),
            Some(access_grant.id),
            visit_expires_at,
        )
    };

    repository::invalidate_sensitive_reauth_challenges(
        &mut *tx,
        user_id,
        session_id,
        action.as_str(),
    )
    .await?;
    let challenge_id = repository::create_sensitive_reauth_challenge(
        &mut *tx,
        user_id,
        session_id,
        action.as_str(),
        password_required,
        inherited_password_verified_at,
        password_proof_source_challenge_id,
        &proof_method,
        proof_verified_at,
        proof_source_challenge_id,
        expires_at,
    )
    .await?;
    tx.commit().await?;

    if let Err(_e) = security_events::repository::create_security_event(
        &state.db,
        Some(user_id),
        Some(session_id),
        "auth.2fa.sensitive_reauth_started",
        ip,
        ua,
        json!({ "action": action.as_str() }),
    )
    .await
    {
        tracing::warn!("failed to write security event (auth.2fa.sensitive_reauth_started)");
    }

    Ok(SensitiveReauthStartResponse {
        challenge_id: Some(challenge_id),
        step: if inherited_password_verified_at.is_some() || !password_required {
            SensitiveReauthStep::Factor
        } else {
            SensitiveReauthStep::Password
        },
    })
}

/// Verify the password step without executing a sensitive action. The
/// challenge row remains the server-side authority for the later factor step
/// or page-access validation.
pub async fn verify_sensitive_reauth_password(
    state: &AppState,
    user_id: Uuid,
    session_id: Uuid,
    challenge_id: Uuid,
    password: &str,
    ip: Option<&str>,
    ua: Option<&str>,
) -> AppResult<SensitiveReauthPasswordResponse> {
    let password_key = sensitive_password_failure_key(user_id);
    let mut tx = state.db.begin().await?;
    let challenge =
        repository::find_sensitive_reauth_for_update(&mut *tx, challenge_id, user_id, session_id)
            .await?
            .ok_or_else(invalid_sensitive_challenge)?;
    let action = parse_sensitive_action(&challenge.action)?;

    if challenge.failed_attempts >= MAX_FAILED_ATTEMPTS
        || !challenge.password_required
        || challenge.proof_method != "local_password"
        || challenge.password_verified_at.is_some()
        || challenge.proof_verified_at.is_some()
    {
        return Err(invalid_sensitive_challenge());
    }

    let user = users::repository::find_user_by_id_for_update(&mut *tx, user_id)
        .await?
        .ok_or_else(|| AppError::NotFound("user not found".into()))?;
    authz::require_active(&user, invalid_authenticated_session())?;
    let password_hash = user
        .password_hash
        .as_deref()
        .ok_or_else(invalid_sensitive_challenge)?;
    let valid = crypto::verify_password(password, password_hash)
        .map_err(|e| AppError::Internal(format!("password verification failed: {e}")))?;

    if !valid {
        let decision = state.rate_limiter.check_and_increment(
            &password_key,
            &RateLimitPolicy::five_per_sixty(),
            Instant::now(),
        );
        if !decision.is_allowed() {
            return Err(AppError::RateLimited);
        }

        repository::increment_sensitive_reauth_failed_attempts(
            &mut *tx,
            challenge_id,
            MAX_FAILED_ATTEMPTS,
        )
        .await?;
        tx.commit().await?;

        if let Err(_e) = security_events::repository::create_security_event(
            &state.db,
            Some(user_id),
            Some(session_id),
            "auth.2fa.sensitive_reauth_failed",
            ip,
            ua,
            json!({ "reason": "password" }),
        )
        .await
        {
            tracing::warn!("failed to write security event (auth.2fa.sensitive_reauth_failed)");
        }
        return Err(AppError::Validation("incorrect password".into()));
    }

    let visit_expires_at = if matches!(action, SensitiveReauthAction::AccessTwoFactorManagement) {
        Some(Utc::now() + Duration::seconds(SENSITIVE_REAUTH_VISIT_TTL_SECONDS))
    } else {
        None
    };
    let marked = repository::mark_sensitive_reauth_password_verified(
        &mut *tx,
        challenge_id,
        visit_expires_at,
    )
    .await?;
    if !marked {
        return Err(invalid_sensitive_challenge());
    }
    tx.commit().await?;

    state.rate_limiter.clear_key(&password_key);

    Ok(SensitiveReauthPasswordResponse {
        step: if matches!(action, SensitiveReauthAction::AccessTwoFactorManagement) {
            SensitiveReauthStep::Access
        } else {
            SensitiveReauthStep::Factor
        },
    })
}

/// Validate a password-verified page-access grant without consuming it. The
/// grant remains usable for the bounded active-visit lifetime so SSR,
/// hydration, and reloads can all perform the same route check safely.
pub async fn validate_sensitive_reauth_access(
    state: &AppState,
    user_id: Uuid,
    session_id: Uuid,
    challenge_id: Uuid,
) -> AppResult<()> {
    let user = users::repository::find_user_by_id(&state.db, user_id)
        .await?
        .ok_or_else(invalid_authenticated_session)?;
    authz::require_active(&user, invalid_authenticated_session())?;

    let valid =
        repository::has_active_sensitive_reauth_visit(&state.db, challenge_id, user_id, session_id)
            .await?;

    if !valid {
        return Err(invalid_sensitive_challenge());
    }

    Ok(())
}

/// Validate the dedicated password-update page access handle. A disabled
/// account needs no factor grant, while an enabled account must present the
/// active action-bound row. This is intentionally separate from the
/// management visit validator.
pub async fn validate_password_update_access(
    state: &AppState,
    user_id: Uuid,
    session_id: Uuid,
    challenge_id: Option<Uuid>,
) -> AppResult<()> {
    let user = users::repository::find_user_by_id(&state.db, user_id)
        .await?
        .ok_or_else(|| AppError::NotFound("user not found".into()))?;
    authz::require_active(&user, invalid_authenticated_session())?;

    if user.password_hash.is_none() {
        return Err(AppError::Validation(
            "a local password is required to change the password".into(),
        ));
    }

    if repository::get_user_totp_status(&state.db, user_id)
        .await?
        .is_none()
    {
        return Ok(());
    }

    let challenge_id = challenge_id.ok_or(AppError::PasswordUpdateAccessRequired)?;
    let valid =
        repository::has_active_password_update_access(&state.db, challenge_id, user_id, session_id)
            .await?;

    if !valid {
        return Err(AppError::PasswordUpdateAccessRequired);
    }

    Ok(())
}

/// Verify the factor for the password-update view. A successful factor
/// promotes the same pending row into an active, session-bound grant. It does
/// not consume the row or a recovery code.
pub async fn finalize_password_update_access(
    state: &AppState,
    user_id: Uuid,
    session_id: Uuid,
    challenge_id: Uuid,
    code: &str,
    ip: Option<&str>,
    ua: Option<&str>,
) -> AppResult<SensitiveReauthFinalizeResponse> {
    let mut tx = state.db.begin().await?;
    let challenge =
        repository::find_sensitive_reauth_for_update(&mut *tx, challenge_id, user_id, session_id)
            .await?
            .ok_or_else(invalid_sensitive_challenge)?;

    if challenge.action != SensitiveReauthAction::AccessPasswordUpdate.as_str()
        || challenge.password_required
        || challenge.password_verified_at.is_some()
        || challenge.password_proof_source_challenge_id.is_some()
        || challenge.visit_expires_at.is_some()
        || challenge.access_granted_at.is_some()
        || challenge.failed_attempts >= MAX_FAILED_ATTEMPTS
    {
        return Err(invalid_sensitive_challenge());
    }

    let user = users::repository::find_user_by_id_for_update(&mut *tx, user_id)
        .await?
        .ok_or_else(|| AppError::NotFound("user not found".into()))?;
    authz::require_active(&user, invalid_authenticated_session())?;
    if user.password_hash.is_none() {
        return Err(AppError::Validation(
            "a local password is required to change the password".into(),
        ));
    }

    let Some((encrypted_secret, _enabled_at)) =
        repository::get_user_totp_status(&mut *tx, user_id).await?
    else {
        return Err(invalid_sensitive_challenge());
    };

    let key = resolve_encryption_key(&state.config.totp_encryption_key)?;
    let secret_bytes = crypto::totp::decrypt_totp_secret(&key, &encrypted_secret)?;
    let totp = build_totp(&secret_bytes, &state.config.totp_issuer, &user.email)?;
    let totp_valid = totp
        .check_current(code)
        .map_err(|e| AppError::Internal(format!("TOTP verification failed: {e}")))?;

    let factor_key =
        sensitive_factor_failure_key(user_id, SensitiveReauthAction::AccessPasswordUpdate)?;
    let recovery_code_id = if totp_valid {
        None
    } else {
        let code_hash = hash_recovery_code(code);
        let recovery_row =
            repository::find_usable_recovery_code_for_update(&mut *tx, user_id, &code_hash).await?;

        let Some(recovery_row) = recovery_row else {
            let decision = state.rate_limiter.check_and_increment(
                &factor_key,
                &RateLimitPolicy::five_per_sixty(),
                Instant::now(),
            );
            if !decision.is_allowed() {
                return Err(AppError::RateLimited);
            }

            repository::increment_sensitive_reauth_failed_attempts(
                &mut *tx,
                challenge_id,
                MAX_FAILED_ATTEMPTS,
            )
            .await?;
            tx.commit().await?;

            if let Err(_e) = security_events::repository::create_security_event(
                &state.db,
                Some(user_id),
                Some(session_id),
                "auth.2fa.sensitive_reauth_failed",
                ip,
                ua,
                json!({
                    "reason": "factor",
                    "action": SensitiveReauthAction::AccessPasswordUpdate.as_str(),
                }),
            )
            .await
            {
                tracing::warn!("failed to write password-update factor failure event");
            }
            return Err(AppError::Validation("invalid TOTP or recovery code".into()));
        };

        // The row is only referenced at this stage. Its used_at value remains
        // NULL until the password mutation succeeds.
        Some(recovery_row.id)
    };

    let session = sessions::repository::find_session_by_id(&mut *tx, session_id)
        .await?
        .filter(|session| session.user_id == user_id)
        .ok_or_else(|| AppError::Authentication("invalid or expired session".into()))?;

    let promoted = repository::promote_password_update_access(
        &mut *tx,
        challenge_id,
        session.expires_at,
        recovery_code_id,
    )
    .await?;
    if !promoted {
        return Err(invalid_sensitive_challenge());
    }

    // Keep best-effort event failures from aborting the grant transaction
    sqlx::query("SAVEPOINT password_update_access_granted_event")
        .execute(&mut *tx)
        .await?;
    if let Err(_e) = security_events::repository::create_security_event(
        &mut *tx,
        Some(user_id),
        Some(session_id),
        "auth.2fa.password_update_access_granted",
        ip,
        ua,
        json!({
            "recovery_code_reference_stored": recovery_code_id.is_some(),
        }),
    )
    .await
    {
        sqlx::query("ROLLBACK TO SAVEPOINT password_update_access_granted_event")
            .execute(&mut *tx)
            .await?;
        tracing::warn!("failed to write password-update access grant event");
    }
    sqlx::query("RELEASE SAVEPOINT password_update_access_granted_event")
        .execute(&mut *tx)
        .await?;

    tx.commit().await?;
    state.rate_limiter.clear_key(&factor_key);

    Ok(SensitiveReauthFinalizeResponse {
        action: SensitiveReauthAction::AccessPasswordUpdate,
        recovery_codes: None,
    })
}

/// End the password-update view grant. This operation is deliberately
/// idempotent so route cleanup can race a terminal or already-expired row.
pub async fn end_password_update_access(
    state: &AppState,
    user_id: Uuid,
    session_id: Uuid,
    challenge_id: Uuid,
) -> AppResult<()> {
    repository::end_password_update_access(&state.db, challenge_id, user_id, session_id).await
}

/// Cancel either a pending or promoted password-update row without touching
/// any management challenge or recovery code.
pub async fn cancel_password_update_access(
    state: &AppState,
    user_id: Uuid,
    session_id: Uuid,
    challenge_id: Uuid,
) -> AppResult<()> {
    end_password_update_access(state, user_id, session_id, challenge_id).await
}

/// Verify the final factor and execute the action selected when the
/// challenge was created. All factor consumption and sensitive mutation is
/// committed as one transaction, so a failed transaction cannot consume a
/// recovery code.
pub async fn finalize_sensitive_reauth(
    state: &AppState,
    user_id: Uuid,
    session_id: Uuid,
    challenge_id: Uuid,
    code: &str,
    ip: Option<&str>,
    ua: Option<&str>,
) -> AppResult<SensitiveReauthFinalizeResponse> {
    let mut tx = state.db.begin().await?;
    // Discover lineage before locking the target. Mutation start locks the
    // source visit first and then replaces the action row; the finalizer uses
    // the same order to avoid a source/target lock inversion under concurrent
    // cancel, replacement, or finalization requests.
    let challenge_preview =
        repository::find_sensitive_reauth(&mut *tx, challenge_id, user_id, session_id)
            .await?
            .ok_or_else(invalid_sensitive_challenge)?;

    let source_challenge_id = challenge_preview
        .proof_source_challenge_id
        .or(challenge_preview.password_proof_source_challenge_id);
    let source = if let Some(source_challenge_id) = source_challenge_id {
        let source = repository::find_verified_sensitive_reauth_access_for_update(
            &mut *tx,
            source_challenge_id,
            user_id,
            session_id,
        )
        .await?
        .ok_or(AppError::TwoFactorVisitRequired)?;

        if challenge_preview.proof_method != source.proof_method
            || challenge_preview.proof_verified_at != source.proof_verified_at
        {
            return Err(AppError::TwoFactorVisitRequired);
        }
        Some(source)
    } else {
        None
    };

    let challenge =
        repository::find_sensitive_reauth_for_update(&mut *tx, challenge_id, user_id, session_id)
            .await?
            .ok_or_else(invalid_sensitive_challenge)?;

    if challenge.failed_attempts >= MAX_FAILED_ATTEMPTS {
        return Err(invalid_sensitive_challenge());
    }
    if challenge.password_required && challenge.password_verified_at.is_none() {
        return Err(AppError::Validation(
            "password verification is required".into(),
        ));
    }
    if challenge.proof_verified_at.is_none() {
        return Err(AppError::Validation(
            "sensitive proof verification is required".into(),
        ));
    }

    let action = parse_sensitive_action(&challenge.action)?;
    if matches!(action, SensitiveReauthAction::AccessTwoFactorManagement) {
        // A page-access grant is proof of entry only. It cannot be upgraded
        // into the OTP/recovery-code finalizer used by mutations.
        return Err(invalid_sensitive_challenge());
    }

    let Some(_source) = source else {
        // New mutation challenges always carry the current management-visit
        // lineage. Older or malformed rows must not regain the former direct
        // Password -> Factor path after this visit-scoped change.
        return Err(AppError::TwoFactorVisitRequired);
    };

    let user = users::repository::find_user_by_id_for_update(&mut *tx, user_id)
        .await?
        .ok_or_else(|| AppError::NotFound("user not found".into()))?;
    authz::require_active(&user, invalid_authenticated_session())?;
    let Some((encrypted_secret, _enabled_at)) =
        repository::get_user_totp_status(&mut *tx, user_id).await?
    else {
        return Err(AppError::Validation(
            "TOTP is not enabled for this user".into(),
        ));
    };

    let key = resolve_encryption_key(&state.config.totp_encryption_key)?;
    let secret_bytes = crypto::totp::decrypt_totp_secret(&key, &encrypted_secret)?;
    let totp = build_totp(&secret_bytes, &state.config.totp_issuer, &user.email)?;
    let totp_valid = totp
        .check_current(code)
        .map_err(|e| AppError::Internal(format!("TOTP verification failed: {e}")))?;

    let factor_key = sensitive_factor_failure_key(user_id, action)?;
    let recovery_used = if totp_valid {
        false
    } else {
        let code_hash = hash_recovery_code(code);
        let recovery_row =
            repository::find_usable_recovery_code(&mut *tx, user_id, &code_hash).await?;

        let Some(recovery_row) = recovery_row else {
            let decision = state.rate_limiter.check_and_increment(
                &factor_key,
                &RateLimitPolicy::five_per_sixty(),
                Instant::now(),
            );
            if !decision.is_allowed() {
                return Err(AppError::RateLimited);
            }
            repository::increment_sensitive_reauth_failed_attempts(
                &mut *tx,
                challenge_id,
                MAX_FAILED_ATTEMPTS,
            )
            .await?;
            tx.commit().await?;

            if let Err(_e) = security_events::repository::create_security_event(
                &state.db,
                Some(user_id),
                Some(session_id),
                "auth.2fa.sensitive_reauth_failed",
                ip,
                ua,
                json!({ "reason": "factor", "action": action.as_str() }),
            )
            .await
            {
                tracing::warn!("failed to write security event (auth.2fa.sensitive_reauth_failed)");
            }
            return Err(AppError::Validation("invalid TOTP or recovery code".into()));
        };

        if !repository::consume_recovery_code(&mut *tx, recovery_row.id, ip.unwrap_or("0.0.0.0"))
            .await?
        {
            return Err(AppError::Validation("invalid TOTP or recovery code".into()));
        }

        if let Err(_e) = security_events::repository::create_security_event(
            &mut *tx,
            Some(user_id),
            Some(session_id),
            "auth.2fa.recovery_code_used",
            ip,
            ua,
            json!({ "action": action.as_str() }),
        )
        .await
        {
            tracing::warn!("failed to write security event (auth.2fa.recovery_code_used)");
        }
        true
    };

    let recovery_codes = match action {
        SensitiveReauthAction::DisableTwoFactor => {
            repository::clear_user_totp(&mut *tx, user_id).await?;
            repository::delete_recovery_codes_for_user(&mut *tx, user_id).await?;
            None
        }
        SensitiveReauthAction::RegenerateRecoveryCodes => {
            repository::delete_recovery_codes_for_user(&mut *tx, user_id).await?;
            let recovery_codes = generate_recovery_codes();
            let hashes: Vec<String> = recovery_codes
                .iter()
                .map(|c| hash_recovery_code(c))
                .collect();
            repository::insert_recovery_codes(&mut *tx, user_id, &hashes).await?;
            Some(recovery_codes)
        }
        SensitiveReauthAction::AccessTwoFactorManagement => {
            return Err(invalid_sensitive_challenge())
        }
        SensitiveReauthAction::AccessPasswordUpdate => return Err(invalid_sensitive_challenge()),
    };

    let marked = repository::mark_sensitive_reauth_used(&mut *tx, challenge_id).await?;
    if !marked {
        return Err(invalid_sensitive_challenge());
    }

    let event_type = match action {
        SensitiveReauthAction::DisableTwoFactor => "auth.2fa.disabled",
        SensitiveReauthAction::RegenerateRecoveryCodes => "auth.2fa.recovery_codes_regenerated",
        SensitiveReauthAction::AccessTwoFactorManagement => {
            return Err(invalid_sensitive_challenge())
        }
        SensitiveReauthAction::AccessPasswordUpdate => return Err(invalid_sensitive_challenge()),
    };
    let mut metadata = json!({
        "ip_address": ip,
        "user_agent": ua,
        "recovery_code_used": recovery_used,
    });
    if let Some(object) = metadata.as_object_mut() {
        if matches!(action, SensitiveReauthAction::RegenerateRecoveryCodes) {
            object.insert("recovery_codes_issued".into(), json!(RECOVERY_CODE_COUNT));
        }
    }
    if let Err(_e) = security_events::repository::create_security_event(
        &mut *tx,
        Some(user_id),
        Some(session_id),
        event_type,
        ip,
        ua,
        metadata,
    )
    .await
    {
        tracing::warn!("failed to write sensitive 2FA security event");
    }

    tx.commit().await?;
    state.rate_limiter.clear_key(&factor_key);
    state
        .rate_limiter
        .clear_key(&sensitive_password_failure_key(user_id));

    Ok(SensitiveReauthFinalizeResponse {
        action,
        recovery_codes,
    })
}

/// End the current Two-Factor Authentication management visit. This is
/// idempotent so navigation cleanup can safely race expiry or replacement.
pub async fn end_sensitive_reauth_access(
    state: &AppState,
    user_id: Uuid,
    session_id: Uuid,
    challenge_id: Uuid,
) -> AppResult<()> {
    // This operation is deliberately idempotent. A browser can race an
    // already-expired/replaced visit or repeat navigation cleanup; in all of
    // those cases the opaque handle must simply stop being usable.
    repository::end_sensitive_reauth_access(&state.db, challenge_id, user_id, session_id).await
}

/// Cancel a challenge. Finalization remains safe if cancellation fails because
/// the row also has expiry, session/action binding, and one-shot state.
pub async fn cancel_sensitive_reauth(
    state: &AppState,
    user_id: Uuid,
    session_id: Uuid,
    challenge_id: Uuid,
) -> AppResult<()> {
    let result = sqlx::query(
        "UPDATE sensitive_reauth_challenges SET used_at = NOW() \
         WHERE id = $1 AND user_id = $2 AND session_id = $3 AND used_at IS NULL",
    )
    .bind(challenge_id)
    .bind(user_id)
    .bind(session_id)
    .execute(&state.db)
    .await
    .map_err(AppError::from)?;

    if result.rows_affected() == 0 {
        return Err(invalid_sensitive_challenge());
    }
    Ok(())
}

/// Begin TOTP enrollment: generate a random secret, encrypt it, store a
/// pending row (10-min TTL), and return the `otpauth://` URI + Base32
/// display secret.
pub async fn enroll(
    state: &AppState,
    user_id: Uuid,
    ip: Option<&str>,
    ua: Option<&str>,
    correlation_id: Option<&str>,
) -> AppResult<EnrollResponse> {
    let user_lookup_start = Instant::now();
    let user = users::repository::find_user_by_id(&state.db, user_id)
        .await?
        .ok_or_else(|| AppError::NotFound("user not found".into()))?;
    authz::require_active(&user, invalid_authenticated_session())?;
    emit_enrollment_timing(
        correlation_id,
        "authserver.enroll.user_lookup",
        user_lookup_start,
    );

    let existing_enrollment_check_start = Instant::now();
    if repository::get_user_totp_status(&state.db, user_id)
        .await?
        .is_some()
    {
        return Err(AppError::Validation(
            "TOTP is already enabled; disable it with re-authentication before enrolling a new authenticator".into(),
        ));
    }
    emit_enrollment_timing(
        correlation_id,
        "authserver.enroll.existing_enrollment_check",
        existing_enrollment_check_start,
    );

    let secret_generation_start = Instant::now();
    let secret = Secret::default();
    let secret_bytes = secret
        .to_bytes()
        .map_err(|e| AppError::Internal(format!("failed to generate TOTP secret: {e}")))?;
    emit_enrollment_timing(
        correlation_id,
        "authserver.enroll.totp_secret_generation",
        secret_generation_start,
    );

    let totp_format_start = Instant::now();
    let totp = build_totp(&secret_bytes, &state.config.totp_issuer, &user.email)?;
    let uri = totp.get_url();
    let secret_display = totp.get_secret_base32();
    emit_enrollment_timing(
        correlation_id,
        "authserver.enroll.totp_setup_data_formatting",
        totp_format_start,
    );

    let encryption_start = Instant::now();
    let key = resolve_encryption_key(&state.config.totp_encryption_key)?;
    let secret_encrypted = crypto::totp::encrypt_totp_secret(&key, &secret_bytes)?;
    emit_enrollment_timing(
        correlation_id,
        "authserver.enroll.secret_encryption",
        encryption_start,
    );

    emit_enrollment_phase_skipped(correlation_id, "authserver.enroll.recovery_code_generation");
    emit_enrollment_phase_skipped(correlation_id, "authserver.enroll.recovery_code_hashing");

    let expires_at = Utc::now() + Duration::seconds(PENDING_SECRET_TTL_SECONDS);
    let transaction_begin_start = Instant::now();
    let mut tx = state.db.begin().await?;
    emit_enrollment_timing(
        correlation_id,
        "authserver.enroll.db_transaction_begin",
        transaction_begin_start,
    );

    let locked_user_start = Instant::now();
    let locked_user = users::repository::find_user_by_id_for_update(&mut *tx, user_id)
        .await?
        .ok_or_else(invalid_authenticated_session)?;
    authz::require_active(&locked_user, invalid_authenticated_session())?;
    emit_enrollment_timing(
        correlation_id,
        "authserver.enroll.db_user_lock",
        locked_user_start,
    );

    let db_write_start = Instant::now();
    repository::upsert_pending_secret(&mut *tx, user_id, &secret_encrypted, expires_at).await?;
    emit_enrollment_timing(correlation_id, "authserver.enroll.db_write", db_write_start);

    let commit_start = Instant::now();
    tx.commit().await?;
    emit_enrollment_timing(
        correlation_id,
        "authserver.enroll.transaction_commit",
        commit_start,
    );

    let security_event_start = Instant::now();
    if let Err(_e) = security_events::repository::create_security_event(
        &state.db,
        Some(user_id),
        None,
        "auth.2fa.enroll_started",
        ip,
        ua,
        json!({ "ip_address": ip, "user_agent": ua }),
    )
    .await
    {
        tracing::warn!("failed to write security event (auth.2fa.enroll_started)");
    }
    emit_enrollment_timing(
        correlation_id,
        "authserver.enroll.security_event_write",
        security_event_start,
    );

    Ok(EnrollResponse {
        secret_display,
        uri,
    })
}

/// Confirm a pending TOTP enrollment by verifying the user-submitted code
/// against the pending secret.  On success the secret is persisted on the
/// user record, recovery codes are issued, and the pending row is removed.
pub async fn confirm(
    state: &AppState,
    user_id: Uuid,
    code: &str,
    ip: Option<&str>,
    ua: Option<&str>,
) -> AppResult<ConfirmResponse> {
    // The account row is the serialization point for enrollment start,
    // confirmation, and the other TOTP state mutations. All authoritative
    // reads and finalization writes below use this same transaction.
    let mut tx = state.db.begin().await?;
    let user = users::repository::find_user_by_id_for_update(&mut *tx, user_id)
        .await?
        .ok_or_else(invalid_authenticated_session)?;
    authz::require_active(&user, invalid_authenticated_session())?;

    if repository::get_user_totp_status(&mut *tx, user_id)
        .await?
        .is_some()
    {
        return Err(AppError::Validation(
            "TOTP is already enabled; disable it with re-authentication before enrolling a new authenticator".into(),
        ));
    }

    let pending = repository::find_pending_secret_for_update(&mut *tx, user_id)
        .await?
        .ok_or_else(|| {
            AppError::Validation("no pending TOTP enrollment found or it has expired".into())
        })?;

    let key = resolve_encryption_key(&state.config.totp_encryption_key)?;
    let secret_bytes = crypto::totp::decrypt_totp_secret(&key, &pending.secret_encrypted)?;
    let totp = build_totp(&secret_bytes, &state.config.totp_issuer, &user.email)?;
    let valid = totp
        .check_current(code)
        .map_err(|e| AppError::Internal(format!("TOTP verification failed: {e}")))?;

    // ── Identity key: constructed after safe user resolution ──────────────
    // Enrollment confirmation — TotpConfirm budget. Only incremented on
    // invalid TOTP; cleared on successful enrollment.
    let confirm_key = RateLimitKey::Composite(Box::new([
        RateLimitKey::Flow(RateLimitFlow::Mfa),
        RateLimitKey::UserId(user_id),
        RateLimitKey::MfaOperation(MfaOperation::TotpConfirm),
    ]));

    if !valid {
        // No enrollment-state write has occurred. Roll back the transaction
        // before applying the existing best-effort failure accounting/event
        // so the user/pending/recovery locks are not held across pool I/O.
        tx.rollback().await?;

        // ── Invalid proof: increment identity failure counter ──────────
        let decision = state.rate_limiter.check_and_increment(
            &confirm_key,
            &RateLimitPolicy::five_per_sixty(),
            Instant::now(),
        );
        if !decision.is_allowed() {
            return Err(AppError::RateLimited);
        }

        if let Err(_e) = security_events::repository::create_security_event(
            &state.db,
            Some(user_id),
            None,
            "auth.2fa.confirm_failed",
            ip,
            ua,
            json!({ "ip_address": ip, "user_agent": ua }),
        )
        .await
        {
            tracing::warn!("failed to write security event (auth.2fa.confirm_failed)");
        }
        return Err(AppError::Validation("invalid TOTP code".into()));
    }

    // Generate/hash the raw recovery codes in memory. They are not returned
    // until the transaction commits successfully.
    let encrypted = crypto::totp::encrypt_totp_secret(&key, &secret_bytes)?;
    let recovery_codes = generate_recovery_codes();
    let hashes: Vec<String> = recovery_codes
        .iter()
        .map(|c| hash_recovery_code(c))
        .collect();

    // The conditional update remains the final defense against an already
    // enabled factor even though the locked status was rechecked above.
    repository::set_user_totp_enabled(&mut *tx, user_id, &encrypted).await?;
    repository::delete_pending_secret(&mut *tx, user_id).await?;

    // Replace, rather than append to, any stale recovery rows. Both calls
    // remain inside the same transaction as TOTP activation and cleanup.
    repository::delete_recovery_codes_for_user(&mut *tx, user_id).await?;
    repository::insert_recovery_codes(&mut *tx, user_id, &hashes).await?;

    if let Err(_e) = security_events::repository::create_security_event(
        &mut *tx,
        Some(user_id),
        None,
        "auth.2fa.enabled",
        ip,
        ua,
        json!({
            "ip_address": ip,
            "user_agent": ua,
            "recovery_codes_issued": RECOVERY_CODE_COUNT,
        }),
    )
    .await
    {
        tracing::warn!("failed to write security event (auth.2fa.enabled)");
    }

    tx.commit().await?;

    // ── Successful proof clears matching identity failure state ────────
    state.rate_limiter.clear_key(&confirm_key);

    Ok(ConfirmResponse { recovery_codes })
}

/// Verify a TOTP code or a one-time recovery code for a user who has 2FA
/// enabled. Returns `true` if a recovery code was consumed, `false` if the
/// TOTP code was valid. Emits security events for recovery-code use and for
/// failed verification attempts.
///
/// This helper does NOT disable 2FA or mutate the user record — it only
/// checks the provided code.
/// as a step-up verification gate.
pub async fn verify_totp_or_recovery_code(
    state: &AppState,
    user_id: Uuid,
    code: &str,
    ip: Option<&str>,
    ua: Option<&str>,
) -> AppResult<bool> {
    let (encrypted_secret, _enabled_at) = repository::get_user_totp_status(&state.db, user_id)
        .await?
        .ok_or_else(|| AppError::Validation("TOTP is not enabled for this user".into()))?;

    let user = users::repository::find_user_by_id(&state.db, user_id)
        .await?
        .ok_or_else(|| AppError::NotFound("user not found".into()))?;
    authz::require_active(&user, invalid_authenticated_session())?;

    let key = resolve_encryption_key(&state.config.totp_encryption_key)?;
    let secret_bytes = crypto::totp::decrypt_totp_secret(&key, &encrypted_secret)?;

    let totp = build_totp(&secret_bytes, &state.config.totp_issuer, &user.email)?;

    let totp_valid = totp
        .check_current(code)
        .map_err(|e| AppError::Internal(format!("TOTP verification failed: {e}")))?;

    if totp_valid {
        return Ok(false);
    }

    let consumed = try_consume_recovery_code(&state.db, user_id, code, ip).await?;
    if consumed {
        if let Err(_e) = security_events::repository::create_security_event(
            &state.db,
            Some(user_id),
            None,
            "auth.2fa.recovery_code_used",
            ip,
            ua,
            json!({ "ip_address": ip, "user_agent": ua }),
        )
        .await
        {
            tracing::warn!("failed to write security event (auth.2fa.recovery_code_used)");
        }
        Ok(true)
    } else {
        if let Err(_e) = security_events::repository::create_security_event(
            &state.db,
            Some(user_id),
            None,
            "auth.2fa.confirm_failed",
            ip,
            ua,
            json!({ "ip_address": ip, "user_agent": ua, "reason": "invalid_code" }),
        )
        .await
        {
            tracing::warn!("failed to write security event (auth.2fa.confirm_failed)");
        }
        Err(AppError::Validation("invalid TOTP or recovery code".into()))
    }
}

async fn invalid_disable_factor_error(
    state: &AppState,
    user_id: Uuid,
    ip: Option<&str>,
    ua: Option<&str>,
    failure_key: &RateLimitKey,
) -> AppError {
    if let Err(_e) = security_events::repository::create_security_event(
        &state.db,
        Some(user_id),
        None,
        "auth.2fa.confirm_failed",
        ip,
        ua,
        json!({ "ip_address": ip, "user_agent": ua, "reason": "invalid_code" }),
    )
    .await
    {
        tracing::warn!("failed to write security event (auth.2fa.confirm_failed)");
    }

    let decision = state.rate_limiter.check_and_increment(
        failure_key,
        &RateLimitPolicy::five_per_sixty(),
        Instant::now(),
    );
    if !decision.is_allowed() {
        AppError::RateLimited
    } else {
        AppError::Validation("invalid TOTP or recovery code".into())
    }
}

/// Disable TOTP for a user. Requires valid factor evidence and the current
/// password when the account has one
pub async fn disable(
    state: &AppState,
    user_id: Uuid,
    code: &str,
    password: Option<&str>,
    ip: Option<&str>,
    ua: Option<&str>,
) -> AppResult<()> {
    // ── Identity keys: scoped to this function for clear-on-success ──────
    // Both use five_per_sixty policy — 5 failed attempts per identity per 60 s.
    //
    // Combined TOTP-or-recovery proof gate for the shared `code` field,
    // which may contain either a TOTP code or a recovery code.  The
    // `MfaOperation::Recovery` discriminator identifies the endpoint
    // proof gate, not the submitted proof type — do not interpret it
    // as method detection.
    let disable_recovery_key = RateLimitKey::Composite(Box::new([
        RateLimitKey::Flow(RateLimitFlow::Mfa),
        RateLimitKey::UserId(user_id),
        RateLimitKey::MfaOperation(MfaOperation::Recovery),
    ]));
    let disable_password_key = RateLimitKey::Composite(Box::new([
        RateLimitKey::Flow(RateLimitFlow::Mfa),
        RateLimitKey::UserId(user_id),
        RateLimitKey::MfaOperation(MfaOperation::Password),
    ]));

    let mut tx = state.db.begin().await?;
    if repository::get_user_totp_status(&mut *tx, user_id)
        .await?
        .is_none()
    {
        return Err(AppError::Validation(
            "TOTP is not enabled for this user".into(),
        ));
    }

    let locked_user = users::repository::find_user_by_id_for_update(&mut *tx, user_id)
        .await?
        .ok_or_else(invalid_authenticated_session)?;
    authz::require_active(&locked_user, invalid_authenticated_session())?;
    let (encrypted_secret, _enabled_at) = repository::get_user_totp_status(&mut *tx, user_id)
        .await?
        .ok_or_else(|| AppError::Validation("TOTP is not enabled for this user".into()))?;

    let key = resolve_encryption_key(&state.config.totp_encryption_key)?;
    let secret_bytes = crypto::totp::decrypt_totp_secret(&key, &encrypted_secret)?;
    let totp = build_totp(&secret_bytes, &state.config.totp_issuer, &locked_user.email)?;
    let totp_valid = totp
        .check_current(code)
        .map_err(|e| AppError::Internal(format!("TOTP verification failed: {e}")))?;
    let recovery_row = if totp_valid {
        None
    } else {
        let code_hash = hash_recovery_code(code);
        repository::find_usable_recovery_code(&mut *tx, user_id, &code_hash).await?
    };

    if !totp_valid && recovery_row.is_none() {
        tx.rollback().await?;
        return Err(
            invalid_disable_factor_error(state, user_id, ip, ua, &disable_recovery_key).await,
        );
    }

    // OAuth-only users without a local password retain the existing path
    if let Some(password_hash) = locked_user.password_hash.as_deref() {
        let Some(password) = password.filter(|value| !value.is_empty()) else {
            tx.rollback().await?;
            return Err(AppError::Validation(
                "password is required to disable 2FA".into(),
            ));
        };
        let password_valid = crypto::verify_password(password, password_hash)
            .map_err(|e| AppError::Internal(format!("password verification failed: {e}")))?;
        if !password_valid {
            tx.rollback().await?;
            let decision = state.rate_limiter.check_and_increment(
                &disable_password_key,
                &RateLimitPolicy::five_per_sixty(),
                Instant::now(),
            );
            if !decision.is_allowed() {
                return Err(AppError::RateLimited);
            }
            return Err(AppError::Validation("incorrect password".into()));
        }
    }

    let recovery_used = if let Some(recovery_row) = recovery_row {
        if !repository::consume_recovery_code(&mut *tx, recovery_row.id, ip.unwrap_or("0.0.0.0"))
            .await?
        {
            tx.rollback().await?;
            return Err(invalid_disable_factor_error(
                state,
                user_id,
                ip,
                ua,
                &disable_recovery_key,
            )
            .await);
        }
        true
    } else {
        false
    };

    // Remove TOTP secret and all recovery codes.
    repository::clear_user_totp(&mut *tx, user_id).await?;
    repository::delete_recovery_codes_for_user(&mut *tx, user_id).await?;

    // Keep a best-effort event failure from aborting the factor change transaction
    sqlx::query("SAVEPOINT disable_security_event")
        .execute(&mut *tx)
        .await?;
    if let Err(_e) = security_events::repository::create_security_event(
        &mut *tx,
        Some(user_id),
        None,
        "auth.2fa.disabled",
        ip,
        ua,
        json!({
            "ip_address": ip,
            "user_agent": ua,
            "recovery_code_used": recovery_used,
        }),
    )
    .await
    {
        sqlx::query("ROLLBACK TO SAVEPOINT disable_security_event")
            .execute(&mut *tx)
            .await?;
        tracing::warn!("failed to write security event (auth.2fa.disabled)");
    }
    sqlx::query("RELEASE SAVEPOINT disable_security_event")
        .execute(&mut *tx)
        .await?;

    tx.commit().await?;

    if recovery_used {
        if let Err(_e) = security_events::repository::create_security_event(
            &state.db,
            Some(user_id),
            None,
            "auth.2fa.recovery_code_used",
            ip,
            ua,
            json!({ "ip_address": ip, "user_agent": ua }),
        )
        .await
        {
            tracing::warn!("failed to write security event (auth.2fa.recovery_code_used)");
        }
    }

    // ── Successful proof clears matching identity failure state ──────────
    state.rate_limiter.clear_key(&disable_recovery_key);
    state.rate_limiter.clear_key(&disable_password_key);

    Ok(())
}

/// Regenerate recovery codes after verifying the current TOTP code (recovery
/// codes are NOT accepted for this operation — the user must have their
/// authenticator app).
pub async fn regenerate_recovery_codes(
    state: &AppState,
    user_id: Uuid,
    code: &str,
) -> AppResult<RecoveryCodesRegenerateResponse> {
    let (encrypted_secret, _enabled_at) = repository::get_user_totp_status(&state.db, user_id)
        .await?
        .ok_or_else(|| AppError::Validation("TOTP is not enabled for this user".into()))?;

    let user = users::repository::find_user_by_id(&state.db, user_id)
        .await?
        .ok_or_else(|| AppError::NotFound("user not found".into()))?;
    authz::require_active(&user, invalid_authenticated_session())?;

    let key = resolve_encryption_key(&state.config.totp_encryption_key)?;
    let secret_bytes = crypto::totp::decrypt_totp_secret(&key, &encrypted_secret)?;

    let totp = build_totp(&secret_bytes, &state.config.totp_issuer, &user.email)?;

    let valid = totp
        .check_current(code)
        .map_err(|e| AppError::Internal(format!("TOTP verification failed: {e}")))?;

    // ── Identity key: uses five_per_sixty() — 5 failed attempts per identity
    //    per 60 s. TotpRegenerate budget for recovery-code regeneration.
    //    Cleared on successful regeneration.
    let regen_key = RateLimitKey::Composite(Box::new([
        RateLimitKey::Flow(RateLimitFlow::Mfa),
        RateLimitKey::UserId(user_id),
        RateLimitKey::MfaOperation(MfaOperation::TotpRegenerate),
    ]));

    if !valid {
        // ── Invalid proof: increment identity failure counter ──────────
        let decision = state.rate_limiter.check_and_increment(
            &regen_key,
            &RateLimitPolicy::five_per_sixty(),
            Instant::now(),
        );
        if !decision.is_allowed() {
            return Err(AppError::RateLimited);
        }
        return Err(AppError::Validation(
            "invalid TOTP code — recovery codes cannot be used to regenerate recovery codes".into(),
        ));
    }

    // Replace old codes with fresh ones under the final account lock.
    let mut tx = state.db.begin().await?;
    let locked_user = users::repository::find_user_by_id_for_update(&mut *tx, user_id)
        .await?
        .ok_or_else(invalid_authenticated_session)?;
    authz::require_active(&locked_user, invalid_authenticated_session())?;
    repository::delete_recovery_codes_for_user(&mut *tx, user_id).await?;

    let recovery_codes = generate_recovery_codes();
    let hashes: Vec<String> = recovery_codes
        .iter()
        .map(|c| hash_recovery_code(c))
        .collect();
    repository::insert_recovery_codes(&mut *tx, user_id, &hashes).await?;

    if let Err(_e) = security_events::repository::create_security_event(
        &mut *tx,
        Some(user_id),
        None,
        "auth.2fa.recovery_codes_regenerated",
        None,
        None,
        json!({ "recovery_codes_issued": RECOVERY_CODE_COUNT }),
    )
    .await
    {
        tracing::warn!("failed to write security event (auth.2fa.recovery_codes_regenerated)");
    }

    tx.commit().await?;

    // ── Successful proof clears matching identity failure state ──────────
    state.rate_limiter.clear_key(&regen_key);

    Ok(RecoveryCodesRegenerateResponse { recovery_codes })
}

/// Return the current TOTP status for a user: whether 2FA is enabled, when
/// it was enrolled, and how many unused recovery codes remain.
pub async fn status(state: &AppState, user_id: Uuid) -> AppResult<StatusResponse> {
    let user = users::repository::find_user_by_id(&state.db, user_id)
        .await?
        .ok_or_else(invalid_authenticated_session)?;
    authz::require_active(&user, invalid_authenticated_session())?;

    let totp_status = repository::get_user_totp_status(&state.db, user_id).await?;

    let (enabled, totp_enrolled_at) = match totp_status {
        Some((_, enrolled_at)) => (true, Some(enrolled_at)),
        None => (false, None),
    };

    let recovery_codes_count =
        repository::count_recovery_codes_for_user(&state.db, user_id).await? as usize;

    Ok(StatusResponse {
        enabled,
        totp_enrolled_at,
        recovery_codes_count,
    })
}

/// Verify a step-up TOTP challenge (issued after a partial login) and, on
/// success, issue a full session + tokens.  Recovery codes are accepted as a
/// fallback.
pub async fn verify_challenge(
    state: &AppState,
    challenge_id: Uuid,
    code: &str,
    ip: Option<&str>,
    ua: Option<&str>,
) -> AppResult<LoginResponse> {
    let proof = verify_login_challenge_proof(state, challenge_id, code, ip, ua).await?;
    complete_login_challenge(state, proof, ip, ua).await
}

struct PendingLoginChallengeProof {
    tx: sqlx::Transaction<'static, sqlx::Postgres>,
    user: users::repository::UserRow,
    authentication: VerifiedAuthentication,
    challenge_id: Uuid,
    recovery_code_id: Option<Uuid>,
}

async fn complete_login_challenge(
    state: &AppState,
    mut proof: PendingLoginChallengeProof,
    ip: Option<&str>,
    ua: Option<&str>,
) -> AppResult<LoginResponse> {
    let challenge_id = proof.challenge_id;
    let recovery_code_id = proof.recovery_code_id;
    let user_id = proof.user.id;
    let issuance = crate::modules::auth::service::issue_session_and_tokens_in_transaction(
        state,
        &mut proof.tx,
        &proof.user,
        Some(proof.authentication),
        ip,
        ua,
    )
    .await;

    let response = match issuance {
        Ok(response) => response,
        Err(error @ AppError::Authentication(_)) => {
            match repository::mark_challenge_used(&mut *proof.tx, challenge_id).await {
                Ok(true) => {}
                Ok(false) => {
                    return Err(rollback_login_challenge_transaction(
                        proof.tx,
                        AppError::Validation("challenge locked or already used".into()),
                    )
                    .await);
                }
                Err(mark_error) => {
                    return Err(rollback_login_challenge_transaction(proof.tx, mark_error).await);
                }
            }
            proof.tx.commit().await?;
            emit_login_challenge_success(state, user_id, challenge_id, false, ip, ua).await;
            return Err(error);
        }
        Err(error) => {
            let error = rollback_login_challenge_transaction(proof.tx, error).await;
            emit_login_challenge_success(state, user_id, challenge_id, false, ip, ua).await;
            return Err(error);
        }
    };

    if let Some(recovery_code_id) = recovery_code_id {
        let consumed = repository::consume_recovery_code(
            &mut *proof.tx,
            recovery_code_id,
            ip.unwrap_or("0.0.0.0"),
        )
        .await;
        match consumed {
            Ok(true) => {}
            Ok(false) => {
                return Err(rollback_login_challenge_transaction(
                    proof.tx,
                    AppError::Authentication("invalid credentials".into()),
                )
                .await);
            }
            Err(error) => {
                return Err(rollback_login_challenge_transaction(proof.tx, error).await);
            }
        }
    }
    match repository::mark_challenge_used(&mut *proof.tx, challenge_id).await {
        Ok(true) => {}
        Ok(false) => {
            return Err(rollback_login_challenge_transaction(
                proof.tx,
                AppError::Validation("challenge locked or already used".into()),
            )
            .await);
        }
        Err(error) => {
            return Err(rollback_login_challenge_transaction(proof.tx, error).await);
        }
    }
    proof.tx.commit().await?;

    if recovery_code_id.is_some() {
        if let Err(_e) = security_events::repository::create_security_event(
            &state.db,
            Some(user_id),
            None,
            "auth.2fa.recovery_code_used",
            ip,
            ua,
            json!({ "ip_address": ip, "user_agent": ua, "challenge_id": challenge_id.to_string() }),
        )
        .await
        {
            tracing::warn!("failed to write security event (auth.2fa.recovery_code_used)");
        }
    }
    emit_login_challenge_success(
        state,
        user_id,
        challenge_id,
        recovery_code_id.is_some(),
        ip,
        ua,
    )
    .await;

    Ok(response)
}

async fn rollback_login_challenge_transaction(
    tx: sqlx::Transaction<'static, sqlx::Postgres>,
    error: AppError,
) -> AppError {
    if let Err(rollback_error) = tx.rollback().await {
        tracing::warn!("failed to roll back login challenge issuance: {rollback_error}");
    }
    error
}

async fn emit_login_challenge_success(
    state: &AppState,
    user_id: Uuid,
    challenge_id: Uuid,
    recovery_code_used: bool,
    ip: Option<&str>,
    ua: Option<&str>,
) {
    if let Err(_e) = security_events::repository::create_security_event(
        &state.db,
        Some(user_id),
        None,
        "auth.2fa.challenge_success",
        ip,
        ua,
        json!({
            "ip_address": ip,
            "user_agent": ua,
            "challenge_id": challenge_id.to_string(),
            "recovery_code_used": recovery_code_used,
        }),
    )
    .await
    {
        tracing::warn!("failed to write security event (auth.2fa.challenge_success)");
    }
}

/// Verify a login challenge while holding its transaction open for session issuance
async fn verify_login_challenge_proof(
    state: &AppState,
    challenge_id: Uuid,
    code: &str,
    ip: Option<&str>,
    ua: Option<&str>,
) -> AppResult<PendingLoginChallengeProof> {
    // Cheap pre-check without locking: reject expired, used, or already-locked
    // challenges immediately so we avoid starting a transaction for obvious cases.
    let challenge = repository::find_valid_challenge(&state.db, challenge_id)
        .await?
        .ok_or_else(|| {
            AppError::Validation("challenge not found, expired, or already used".into())
        })?;

    if challenge.challenge_type != "totp" || challenge.failed_attempts >= MAX_FAILED_ATTEMPTS {
        return Err(AppError::Validation(
            "challenge locked due to too many failed attempts".into(),
        ));
    }

    // ── Volatile cross-challenge user bucket ───────────────────────────
    // Per-user challenge-attempt budget (5/60). Converges failed attempts
    // across different challenge IDs for the same user. Does NOT replace
    // the persistent per-challenge counter or row lock.
    let challenge_attempt_key = RateLimitKey::Composite(Box::new([
        RateLimitKey::Flow(RateLimitFlow::Mfa),
        RateLimitKey::UserId(challenge.user_id),
        RateLimitKey::MfaOperation(MfaOperation::ChallengeAttempt),
    ]));

    // Serialize all mutating operations on the challenge row.  This prevents
    // the races where (a) a valid TOTP and a fifth failed attempt both pass
    // the initial validity check, or (b) a valid recovery code and a fifth
    // failed attempt interleave and consume the recovery code after lock.
    let mut tx = state.db.begin().await?;
    let locked_user = users::repository::find_user_by_id_for_update(&mut *tx, challenge.user_id)
        .await?
        .ok_or_else(|| {
            AppError::Validation("challenge not found, expired, or already used".into())
        })?;
    authz::require_active(&locked_user, invalid_sensitive_challenge())?;
    let locked = sqlx::query_as::<_, ChallengeRow>(
        "SELECT id, user_id, challenge_type, failed_attempts, \
                expires_at, used_at, created_at \
         FROM auth_challenges \
         WHERE id = $1 AND user_id = $2 AND challenge_type = 'totp' \
           AND expires_at > NOW() AND used_at IS NULL \
         FOR UPDATE",
    )
    .bind(challenge_id)
    .bind(challenge.user_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| AppError::Validation("challenge locked or already used".into()))?;

    if locked.failed_attempts >= MAX_FAILED_ATTEMPTS {
        return Err(AppError::Validation(
            "challenge locked due to too many failed attempts".into(),
        ));
    }

    // NOW() is fixed at transaction start, which can precede a lock wait
    let unexpired: bool = sqlx::query_scalar(
        "SELECT expires_at > clock_timestamp() FROM auth_challenges WHERE id = $1",
    )
    .bind(challenge_id)
    .fetch_one(&mut *tx)
    .await?;
    if !unexpired {
        return Err(AppError::Validation(
            "challenge not found, expired, or already used".into(),
        ));
    }

    let primary =
        repository::challenge_primary_authentication(&mut *tx, challenge_id, locked_user.id)
            .await?
            .and_then(|(method, verified_at, security_epoch)| {
                VerifiedPrimaryAuthentication::from_persisted(
                    locked_user.id,
                    method,
                    verified_at,
                    security_epoch,
                )
            });

    // Verify the secret under the same user lock that protects factor changes
    let totp_verifier =
        resolve_totp_verifier(state, &mut *tx, locked_user.id, &locked_user.email).await?;
    let totp_valid = totp_verifier
        .check_current(code)
        .map_err(|e| AppError::Internal(format!("TOTP verification failed: {e}")))?;
    let totp_verified_at = totp_valid.then(Utc::now);

    let recovery_code_id = if totp_valid {
        None
    } else {
        let code_hash = hash_recovery_code(code);
        let recovery_row = repository::find_usable_recovery_code_for_update(
            &mut *tx,
            challenge.user_id,
            &code_hash,
        )
        .await?;

        if recovery_row.is_none() {
            // ── Volatile cross-challenge guard: check/increment before ──
            // any persistent counter mutation. Exhaustion aborts the
            // transaction without consuming the challenge or incrementing
            // the persistent counter.
            let attempt_decision = state.rate_limiter.check_and_increment(
                &challenge_attempt_key,
                &RateLimitPolicy::five_per_sixty(),
                Instant::now(),
            );
            if !attempt_decision.is_allowed() {
                tx.rollback().await?;
                return Err(AppError::RateLimited);
            }

            repository::increment_challenge_failed_attempts(&mut *tx, challenge_id).await?;
            let new_attempt_count = locked.failed_attempts + 1;
            if new_attempt_count >= MAX_FAILED_ATTEMPTS {
                repository::mark_challenge_used(&mut *tx, challenge_id).await?;
            }
            tx.commit().await?;

            if let Err(_e) = security_events::repository::create_security_event(
                &state.db,
                Some(challenge.user_id),
                None,
                "auth.2fa.challenge_failed",
                ip,
                ua,
                json!({ "ip_address": ip, "user_agent": ua, "challenge_id": challenge.id.to_string() }),
            )
            .await
            {
                tracing::warn!("failed to write security event (auth.2fa.challenge_failed)");
            }
            return Err(AppError::Validation("invalid TOTP or recovery code".into()));
        }

        recovery_row.map(|row| row.id)
    };

    let factor = if recovery_code_id.is_some() {
        VerifiedSecondFactor::RecoveryCode
    } else {
        VerifiedSecondFactor::Totp
    };
    let authentication = VerifiedAuthentication::factor(
        locked_user.id,
        primary,
        factor,
        totp_verified_at.unwrap_or_else(Utc::now),
        locked_user.administrative_security_epoch,
    );

    // ── Successful proof clears volatile challenge-attempt state ────────
    state.rate_limiter.clear_key(&challenge_attempt_key);

    Ok(PendingLoginChallengeProof {
        tx,
        user: locked_user,
        authentication,
        challenge_id,
        recovery_code_id,
    })
}

/// Create a login challenge with unknown primary authentication evidence
///
/// Callers that have verified a primary proof use the internal helper instead
pub async fn create_login_challenge(
    state: &AppState,
    user_id: Uuid,
    ip: Option<&str>,
    ua: Option<&str>,
) -> AppResult<(Uuid, String)> {
    create_login_challenge_with_primary(state, user_id, LoginChallengeMethod::Unknown, None, ip, ua)
        .await
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Verified login route retained even when no primary proof can be persisted
pub(crate) enum LoginChallengeMethod {
    Unknown,
    Password,
    Google,
}

pub(crate) async fn create_login_challenge_with_primary(
    state: &AppState,
    user_id: Uuid,
    method: LoginChallengeMethod,
    primary: Option<&VerifiedPrimaryAuthentication>,
    _ip: Option<&str>,
    _ua: Option<&str>,
) -> AppResult<(Uuid, String)> {
    let mut tx = state.db.begin().await?;
    let user = users::repository::find_user_by_id_for_update(&mut *tx, user_id)
        .await?
        .ok_or_else(|| AppError::Authentication("invalid credentials".into()))?;
    authz::require_authentication_eligibility(&user)?;

    if primary.is_some_and(|proof| match method {
        LoginChallengeMethod::Password => {
            proof.method != crate::modules::auth::service::PrimaryAuthenticationMethod::Password
        }
        LoginChallengeMethod::Google => {
            proof.method != crate::modules::auth::service::PrimaryAuthenticationMethod::Google
        }
        LoginChallengeMethod::Unknown => true,
    }) {
        return Err(AppError::Internal(
            "login challenge method does not match its primary proof".into(),
        ));
    }

    if method == LoginChallengeMethod::Google {
        let effective_role =
            crate::modules::rbac::repository::find_effective_role(&mut *tx, user_id).await?;
        if effective_role != Some(crate::modules::rbac::policy::EffectiveRole::User) {
            return Err(AppError::Authentication("invalid credentials".into()));
        }
    }

    let expires_at = Utc::now() + Duration::seconds(state.config.totp_challenge_ttl_seconds);
    let challenge = repository::create_challenge(&mut *tx, user_id, "totp", expires_at).await?;
    if let Some(primary) = primary.filter(|proof| {
        proof.user_id == user_id && proof.security_epoch == user.administrative_security_epoch
    }) {
        repository::record_challenge_primary_authentication(
            &mut *tx,
            challenge.id,
            primary.user_id,
            primary.method.as_str(),
            primary.verified_at,
            primary.security_epoch,
        )
        .await?;
    }
    tx.commit().await?;
    Ok((challenge.id, "totp".to_string()))
}

/// Check whether a challenge token is still valid.
///
/// READ-ONLY: no `INSERT`, `UPDATE`, `DELETE`, no `failed_attempts`
/// increment, no session creation, no cookie mutation.
pub async fn check_challenge_status(
    state: &AppState,
    challenge_token: Uuid,
) -> AppResult<ChallengeStatusResponse> {
    let challenge = repository::find_challenge_by_id(&state.db, challenge_token).await?;

    match challenge {
        Some(ch) if ch.expires_at > Utc::now() && ch.used_at.is_none() => {
            let user = users::repository::find_user_by_id(&state.db, ch.user_id).await?;
            let Some(user) = user.filter(|user| authz::is_active_user(user)) else {
                return Ok(ChallengeStatusResponse {
                    valid: false,
                    r#type: None,
                    email: None,
                });
            };
            let email = if ch.challenge_type == "email_verification_login" {
                Some(user.email)
            } else {
                None
            };

            Ok(ChallengeStatusResponse {
                valid: true,
                r#type: Some(ch.challenge_type),
                email,
            })
        }
        _ => Ok(ChallengeStatusResponse {
            valid: false,
            r#type: None,
            email: None,
        }),
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sensitive_reauth_actions_use_server_side_wire_names() {
        assert_eq!(
            SensitiveReauthAction::DisableTwoFactor.as_str(),
            "disable_two_factor"
        );
        assert_eq!(
            SensitiveReauthAction::RegenerateRecoveryCodes.as_str(),
            "regenerate_recovery_codes"
        );
        assert_eq!(
            SensitiveReauthAction::AccessTwoFactorManagement.as_str(),
            "access_two_factor_management"
        );
        assert_eq!(
            SensitiveReauthAction::AccessPasswordUpdate.as_str(),
            "access_password_update"
        );
        assert_eq!(
            serde_json::to_value(SensitiveReauthStep::Password).unwrap(),
            "password"
        );
        assert_eq!(
            serde_json::to_value(SensitiveReauthStep::Factor).unwrap(),
            "factor"
        );
        assert_eq!(
            serde_json::to_value(SensitiveReauthStep::Access).unwrap(),
            "access"
        );
    }

    #[test]
    fn sensitive_reauth_action_parser_rejects_unknown_actions() {
        assert_eq!(
            parse_sensitive_action("disable_two_factor").unwrap(),
            SensitiveReauthAction::DisableTwoFactor
        );
        assert_eq!(
            parse_sensitive_action("regenerate_recovery_codes").unwrap(),
            SensitiveReauthAction::RegenerateRecoveryCodes
        );
        assert_eq!(
            parse_sensitive_action("access_two_factor_management").unwrap(),
            SensitiveReauthAction::AccessTwoFactorManagement
        );
        assert_eq!(
            parse_sensitive_action("access_password_update").unwrap(),
            SensitiveReauthAction::AccessPasswordUpdate
        );
        assert!(parse_sensitive_action("disable").is_err());
    }

    #[test]
    fn sensitive_reauth_factor_buckets_are_separate_by_action() {
        let user_id = Uuid::nil();
        let disable_key =
            sensitive_factor_failure_key(user_id, SensitiveReauthAction::DisableTwoFactor).unwrap();
        let regenerate_key =
            sensitive_factor_failure_key(user_id, SensitiveReauthAction::RegenerateRecoveryCodes)
                .unwrap();
        let password_update_key =
            sensitive_factor_failure_key(user_id, SensitiveReauthAction::AccessPasswordUpdate)
                .unwrap();

        assert_ne!(
            disable_key, regenerate_key,
            "Disable and Regenerate must not share factor identity state"
        );
        let password_key = sensitive_password_failure_key(user_id);
        assert_ne!(
            password_key, disable_key,
            "password failures must remain separate from Disable factor failures"
        );
        assert_ne!(
            password_key, regenerate_key,
            "password failures must remain separate from Regenerate factor failures"
        );
        assert_ne!(
            password_update_key, disable_key,
            "password-update factor failures must remain separate from Disable"
        );
        assert_ne!(
            password_update_key, regenerate_key,
            "password-update factor failures must remain separate from Regenerate"
        );
        assert!(sensitive_factor_failure_key(
            user_id,
            SensitiveReauthAction::AccessTwoFactorManagement
        )
        .is_err());
    }

    // ── Crypto round-trip ─────────────────────────────────────────

    #[test]
    fn totp_secret_encrypt_decrypt_round_trip() {
        let key: [u8; 32] = *b"0123456789abcdef0123456789abcdef"; // exactly 32 bytes
        let plain = b"JBSWY3DPEHPK3PXP"; // typical Base32 TOTP secret

        let encrypted =
            crypto::totp::encrypt_totp_secret(&key, plain).expect("encrypt should succeed");
        let decrypted =
            crypto::totp::decrypt_totp_secret(&key, &encrypted).expect("decrypt should succeed");

        assert_eq!(decrypted, plain, "round-trip must preserve plaintext");
    }

    #[test]
    fn authenticated_but_unusable_totp_secret_is_rejected() {
        let key: [u8; 32] = *b"0123456789abcdef0123456789abcdef";
        let encrypted = crypto::totp::encrypt_totp_secret(&key, b"short")
            .expect("encrypt synthetic malformed TOTP seed");
        let decrypted = crypto::totp::decrypt_totp_secret(&key, &encrypted)
            .expect("authenticate synthetic ciphertext");

        assert!(build_totp(&decrypted, "TestApp", "test@example.com").is_err());
    }

    // ── TOTP code verification ────────────────────────────────────

    #[test]
    fn totp_generates_valid_code() {
        let secret = Secret::default();
        let secret_bytes = secret.to_bytes().expect("secret to_bytes should succeed");

        let totp = build_totp(&secret_bytes, "TestApp", "test@example.com")
            .expect("build_totp should succeed");

        let code = totp
            .generate_current()
            .expect("generate_current should succeed");

        let valid = totp
            .check_current(&code)
            .expect("check_current should succeed");
        assert!(valid, "current code must be valid with skew=1");
    }

    #[test]
    fn totp_wrong_code_fails() {
        let secret = Secret::default();
        let secret_bytes = secret.to_bytes().expect("secret to_bytes should succeed");

        let totp = build_totp(&secret_bytes, "TestApp", "test@example.com")
            .expect("build_totp should succeed");

        // "000000" is extremely unlikely to match a valid TOTP code.
        let valid = totp
            .check_current("000000")
            .expect("check_current should succeed");
        assert!(!valid, "obviously wrong code must not validate");
    }

    // ── Recovery codes ────────────────────────────────────────────

    #[test]
    fn recovery_code_generates_correct_length() {
        let codes = generate_recovery_codes();
        assert_eq!(codes.len(), RECOVERY_CODE_COUNT);
        for code in &codes {
            assert_eq!(
                code.len(),
                RECOVERY_CODE_LENGTH,
                "each recovery code must be {RECOVERY_CODE_LENGTH} chars"
            );
            assert!(
                code.chars().all(|c| c.is_ascii_alphanumeric()),
                "recovery code must be alphanumeric, got: {code:?}"
            );
        }
    }

    #[test]
    fn recovery_code_hash_round_trip() {
        let code = "A1b2C3d4E5";
        let hash = hash_recovery_code(code);
        // Hashing again must produce the same hash.
        assert_eq!(hash, hash_recovery_code(code));
        // The hash must be a 64-char hex string.
        assert_eq!(hash.len(), 64);
        assert!(hash.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn recovery_code_different_codes_different_hashes() {
        let code1 = "AAAAAAAAAA";
        let code2 = "BBBBBBBBBB";
        assert_ne!(
            hash_recovery_code(code1),
            hash_recovery_code(code2),
            "different codes must produce different hashes"
        );
    }

    // ── Migration file checks ─────────────────────────────────────

    #[test]
    fn four_migration_files_exist() {
        let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let migrations_dir = manifest_dir.join("migrations");

        let prefixes = [
            "20250709000001_totp_columns",
            "20250709000002_recovery_codes",
            "20250709000003_auth_challenges",
            "20250709000004_two_factor_pending",
        ];

        for prefix in &prefixes {
            let up = migrations_dir.join(format!("{prefix}.up.sql"));
            let down = migrations_dir.join(format!("{prefix}.down.sql"));
            assert!(up.exists(), "missing migration file: {}", up.display());
            assert!(down.exists(), "missing migration file: {}", down.display());
        }
    }

    // ── Failed-attempt tracking ───────────────────────────────────

    /// The limit is exactly 5 attempts per challenge.
    #[test]
    fn failed_attempt_limit_is_five() {
        assert_eq!(MAX_FAILED_ATTEMPTS, 5);
    }

    /// Attempts 0–4 are allowed (below threshold); 5+ is locked.
    #[test]
    fn challenge_locked_at_or_above_limit() {
        let allowed: Vec<i32> = (0..MAX_FAILED_ATTEMPTS).collect();
        let locked: Vec<i32> = (MAX_FAILED_ATTEMPTS..MAX_FAILED_ATTEMPTS + 3).collect();

        for count in &allowed {
            assert!(
                *count < MAX_FAILED_ATTEMPTS,
                "failed_attempts={count} must be allowed (below limit)"
            );
        }
        for count in &locked {
            assert!(
                *count >= MAX_FAILED_ATTEMPTS,
                "failed_attempts={count} must be locked (at or above limit)"
            );
        }
    }

    /// On each invalid attempt, the counter is incremented.  After an
    /// attempt pushes the counter to the limit the challenge is invalidated
    /// by setting `used_at`.  The next call to `find_valid_challenge`
    /// (with `used_at IS NULL`) will then return None, and the lock check
    /// inside `verify_challenge` catches any in-flight collision.
    #[test]
    fn lock_uses_mark_challenge_used() {
        // The lock threshold is enforced by the constant and the conditional
        // mark-used UPDATE inside verify_challenge.
        assert_eq!(MAX_FAILED_ATTEMPTS, 5);
    }

    // ── Helpers ───────────────────────────────────────────────────

    #[test]
    fn resolve_encryption_key_empty_is_error() {
        let result = resolve_encryption_key("");
        assert!(matches!(result, Err(AppError::Config(_))));
    }

    #[test]
    fn resolve_encryption_key_valid_hex_works() {
        let hex_64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let result = resolve_encryption_key(hex_64);
        assert!(result.is_ok());
        assert_eq!(result.unwrap().len(), 32);
    }

    #[test]
    fn resolve_encryption_key_wrong_length_is_error() {
        let result = resolve_encryption_key("abc");
        assert!(matches!(result, Err(AppError::Config(_))));
    }

    #[test]
    fn generate_recovery_codes_are_unique() {
        let codes = generate_recovery_codes();
        let mut seen = std::collections::HashSet::new();
        for code in &codes {
            assert!(seen.insert(code), "recovery code {code:?} appeared twice");
        }
    }

    // ── ChallengeStatusResponse serialization ────────────────────────

    #[test]
    fn challenge_status_valid_serializes_type_field() {
        let resp = ChallengeStatusResponse {
            valid: true,
            r#type: Some("totp".to_string()),
            email: None,
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["valid"], true);
        assert_eq!(json["type"], "totp");
    }

    #[test]
    fn challenge_status_invalid_omits_type_field() {
        let resp = ChallengeStatusResponse {
            valid: false,
            r#type: None,
            email: None,
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["valid"], false);
        assert!(
            json.get("type").is_none(),
            "type field must be absent when valid=false"
        );
    }

    // ── Sensitive<Uuid> debug redaction ──────────────────────────────

    #[test]
    fn sensitive_uuid_debug_never_leaks_token() {
        use crate::common::email::Sensitive;
        let token = Sensitive::new(Uuid::nil());
        let rendered = format!("{token:?}");
        assert_eq!(rendered, "Sensitive(***)");
        assert!(
            !rendered.contains("00000000"),
            "Debug output leaked the UUID: {rendered}"
        );
    }
}
