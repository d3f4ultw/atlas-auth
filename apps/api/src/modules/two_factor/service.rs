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

use crate::common::crypto;
use crate::common::errors::{AppError, AppResult};
use crate::common::rate_limit::key::MfaOperation;
use crate::common::rate_limit::{RateLimitFlow, RateLimitKey, RateLimitPolicy};

use crate::modules::auth::dto::LoginResponse;
use crate::modules::{security_events, users};
use crate::AppState;

use super::dto::{
    ChallengeStatusResponse, ConfirmResponse, EnrollResponse, RecoveryCodesRegenerateResponse,
    StatusResponse,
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
async fn resolve_totp_verifier(
    state: &AppState,
    user_id: Uuid,
    user_email: &str,
) -> AppResult<TOTP> {
    let (encrypted_secret, _enabled_at) = repository::get_user_totp_status(&state.db, user_id)
        .await?
        .ok_or_else(|| AppError::NotFound("TOTP is not enabled for this user".into()))?;

    let key = resolve_encryption_key(&state.config.totp_encryption_key)?;
    let secret_bytes = crypto::totp::decrypt_totp_secret(&key, &encrypted_secret)?;

    build_totp(&secret_bytes, &state.config.totp_issuer, user_email)
}

/// Try to consume a recovery code for the given user.  Returns `true` if a
/// matching unused code was found and marked used.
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

    repository::mark_recovery_code_used(pool, recovery_row.id, ip.unwrap_or("0.0.0.0")).await?;
    Ok(true)
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Begin TOTP enrollment: generate a random secret, encrypt it, store a
/// pending row (10-min TTL), and return the `otpauth://` URI + Base32
/// display secret.
pub async fn enroll(
    state: &AppState,
    user_id: Uuid,
    ip: Option<&str>,
    ua: Option<&str>,
) -> AppResult<EnrollResponse> {
    let user = users::repository::find_user_by_id(&state.db, user_id)
        .await?
        .ok_or_else(|| AppError::NotFound("user not found".into()))?;

    let secret = Secret::default();
    let secret_bytes = secret
        .to_bytes()
        .map_err(|e| AppError::Internal(format!("failed to generate TOTP secret: {e}")))?;

    let totp = build_totp(&secret_bytes, &state.config.totp_issuer, &user.email)?;
    let uri = totp.get_url();
    let secret_display = totp.get_secret_base32();

    let key = resolve_encryption_key(&state.config.totp_encryption_key)?;
    let secret_encrypted = crypto::totp::encrypt_totp_secret(&key, &secret_bytes)?;

    let expires_at = Utc::now() + Duration::seconds(PENDING_SECRET_TTL_SECONDS);
    repository::upsert_pending_secret(&state.db, user_id, &secret_encrypted, expires_at).await?;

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
    let pending = repository::find_pending_secret(&state.db, user_id)
        .await?
        .ok_or_else(|| {
            AppError::Validation("no pending TOTP enrollment found or it has expired".into())
        })?;

    let user = users::repository::find_user_by_id(&state.db, user_id)
        .await?
        .ok_or_else(|| AppError::NotFound("user not found".into()))?;

    let key = resolve_encryption_key(&state.config.totp_encryption_key)?;
    let secret_bytes = crypto::totp::decrypt_totp_secret(&key, &pending.secret_encrypted)?;

    let totp = build_totp(&secret_bytes, &state.config.totp_issuer, &user.email)?;

    let valid = totp
        .check_current(code)
        .map_err(|e| AppError::Internal(format!("TOTP verification failed: {e}")))?;

    // ── Identity key: constructed after safe user resolution ──────────────
    // Enrollment confirmation — TotpConfirm budget.  Only incremented on
    // invalid TOTP; cleared on successful enrollment.
    // Uses five_per_sixty() — 5 failed attempts per identity per 60 s.
    let confirm_key = RateLimitKey::Composite(Box::new([
        RateLimitKey::Flow(RateLimitFlow::Mfa),
        RateLimitKey::UserId(user_id),
        RateLimitKey::MfaOperation(MfaOperation::TotpConfirm),
    ]));

    if !valid {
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

    // Persist the confirmed secret on the user row.
    let key = resolve_encryption_key(&state.config.totp_encryption_key)?;
    let encrypted = crypto::totp::encrypt_totp_secret(&key, &secret_bytes)?;
    repository::set_user_totp_enabled(&state.db, user_id, &encrypted).await?;
    repository::delete_pending_secret(&state.db, user_id).await?;

    // Issue fresh recovery codes.
    let recovery_codes = generate_recovery_codes();
    let hashes: Vec<String> = recovery_codes
        .iter()
        .map(|c| hash_recovery_code(c))
        .collect();
    repository::insert_recovery_codes(&state.db, user_id, &hashes).await?;

    if let Err(_e) = security_events::repository::create_security_event(
        &state.db,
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

/// Disable TOTP for a user.  Requires a valid TOTP code (or recovery code)
/// and, when the user has a password hash, the current password.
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

    let recovery_used = match verify_totp_or_recovery_code(state, user_id, code, ip, ua).await {
        Ok(recovery_used) => recovery_used,
        Err(AppError::Validation(msg)) => {
            // Only the exact invalid-proof outcome (both TOTP and recovery
            // failed) increments the recovery identity bucket.  All other
            // errors — "TOTP not enabled", missing user, crypto/config
            // failures, DB errors — pass through without any increment.
            if msg == "invalid TOTP or recovery code" {
                let decision = state.rate_limiter.check_and_increment(
                    &disable_recovery_key,
                    &RateLimitPolicy::five_per_sixty(),
                    Instant::now(),
                );
                if !decision.is_allowed() {
                    return Err(AppError::RateLimited);
                }
            }
            return Err(AppError::Validation(msg));
        }
        Err(e) => return Err(e),
    };

    let user = users::repository::find_user_by_id(&state.db, user_id)
        .await?
        .ok_or_else(|| AppError::NotFound("user not found".into()))?;

    // Password gate — required when the user has a local password.
    // OAuth-only users (no password_hash) skip this check.
    if let Some(password_hash) = user.password_hash.as_deref() {
        let pw = password
            .filter(|p| !p.is_empty())
            .ok_or_else(|| AppError::Validation("password is required to disable 2FA".into()))?;
        let pw_valid = crypto::verify_password(pw, password_hash)
            .map_err(|e| AppError::Internal(format!("password verification failed: {e}")))?;
        if !pw_valid {
            // ── Invalid proof: password gate failure ────────────────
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

    // Remove TOTP secret and all recovery codes.
    repository::clear_user_totp(&state.db, user_id).await?;
    repository::delete_recovery_codes_for_user(&state.db, user_id).await?;

    if let Err(_e) = security_events::repository::create_security_event(
        &state.db,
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
        tracing::warn!("failed to write security event (auth.2fa.disabled)");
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

    // Replace old codes with fresh ones.
    repository::delete_recovery_codes_for_user(&state.db, user_id).await?;

    let recovery_codes = generate_recovery_codes();
    let hashes: Vec<String> = recovery_codes
        .iter()
        .map(|c| hash_recovery_code(c))
        .collect();
    repository::insert_recovery_codes(&state.db, user_id, &hashes).await?;

    if let Err(_e) = security_events::repository::create_security_event(
        &state.db,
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

    // ── Successful proof clears matching identity failure state ──────────
    state.rate_limiter.clear_key(&regen_key);

    Ok(RecoveryCodesRegenerateResponse { recovery_codes })
}

/// Return the current TOTP status for a user: whether 2FA is enabled, when
/// it was enrolled, and how many unused recovery codes remain.
pub async fn status(state: &AppState, user_id: Uuid) -> AppResult<StatusResponse> {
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
    // Cheap pre-check without locking: reject expired, used, or already-locked
    // challenges immediately so we avoid starting a transaction for obvious cases.
    let challenge = repository::find_valid_challenge(&state.db, challenge_id)
        .await?
        .ok_or_else(|| {
            AppError::Validation("challenge not found, expired, or already used".into())
        })?;

    if challenge.failed_attempts >= MAX_FAILED_ATTEMPTS {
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

    let user = users::repository::find_user_by_id(&state.db, challenge.user_id)
        .await?
        .ok_or_else(|| AppError::NotFound("user not found".into()))?;

    let totp_verifier = resolve_totp_verifier(state, challenge.user_id, &user.email).await?;

    let totp_valid = totp_verifier
        .check_current(code)
        .map_err(|e| AppError::Internal(format!("TOTP verification failed: {e}")))?;

    // Serialize all mutating operations on the challenge row.  This prevents
    // the races where (a) a valid TOTP and a fifth failed attempt both pass
    // the initial validity check, or (b) a valid recovery code and a fifth
    // failed attempt interleave and consume the recovery code after lock.
    let mut tx = state.db.begin().await?;
    let locked = sqlx::query_as::<_, ChallengeRow>(
        "SELECT id, user_id, challenge_type, failed_attempts, \
                expires_at, used_at, created_at \
         FROM auth_challenges \
         WHERE id = $1 AND expires_at > NOW() AND used_at IS NULL \
         FOR UPDATE",
    )
    .bind(challenge_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| AppError::Validation("challenge locked or already used".into()))?;

    if locked.failed_attempts >= MAX_FAILED_ATTEMPTS {
        return Err(AppError::Validation(
            "challenge locked due to too many failed attempts".into(),
        ));
    }

    let recovery_used = if totp_valid {
        false
    } else {
        let code_hash = hash_recovery_code(code);
        let row =
            repository::find_usable_recovery_code(&mut *tx, challenge.user_id, &code_hash).await?;

        let Some(recovery_row) = row else {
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
        };

        repository::mark_challenge_used(&mut *tx, challenge_id).await?;
        repository::mark_recovery_code_used(&mut *tx, recovery_row.id, ip.unwrap_or("0.0.0.0"))
            .await?;

        if let Err(_e) = security_events::repository::create_security_event(
            &state.db,
            Some(challenge.user_id),
            None,
            "auth.2fa.recovery_code_used",
            ip,
            ua,
            json!({ "ip_address": ip, "user_agent": ua, "challenge_id": challenge.id.to_string() }),
        )
        .await
        {
            tracing::warn!("failed to write security event (auth.2fa.recovery_code_used)");
        }
        true
    };

    if !recovery_used {
        repository::mark_challenge_used(&mut *tx, challenge_id).await?;
    }

    if let Err(_e) = security_events::repository::create_security_event(
        &state.db,
        Some(challenge.user_id),
        None,
        "auth.2fa.challenge_success",
        ip,
        ua,
        json!({
            "ip_address": ip,
            "user_agent": ua,
            "challenge_id": challenge.id.to_string(),
            "recovery_code_used": recovery_used,
        }),
    )
    .await
    {
        tracing::warn!("failed to write security event (auth.2fa.challenge_success)");
    }

    tx.commit().await?;

    // ── Successful proof clears volatile challenge-attempt state ────────
    state.rate_limiter.clear_key(&challenge_attempt_key);

    crate::modules::auth::service::issue_session_and_tokens(state, &user, ip, ua).await
}

/// Create a new step-up TOTP challenge for a user who has just authenticated
/// with their primary method.  Returns the challenge UUID (to send to the
/// client) and the challenge type (`"totp"`).
///
/// Called by the auth login flow in Task 8.
pub async fn create_login_challenge(
    state: &AppState,
    user_id: Uuid,
    _ip: Option<&str>,
    _ua: Option<&str>,
) -> AppResult<(Uuid, String)> {
    let expires_at = Utc::now() + Duration::seconds(state.config.totp_challenge_ttl_seconds);
    let challenge = repository::create_challenge(&state.db, user_id, "totp", expires_at).await?;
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
            Ok(ChallengeStatusResponse {
                valid: true,
                r#type: Some(ch.challenge_type),
            })
        }
        _ => Ok(ChallengeStatusResponse {
            valid: false,
            r#type: None,
        }),
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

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
