use std::net::IpAddr;
use std::time::Instant;

use chrono::{DateTime, Utc};
use serde_json::json;
use uuid::Uuid;

use crate::common::authz;
use crate::common::email::template::{
    render_verification_email, resolve_app_name, EmailVerificationContext,
};
use crate::common::email::{DynEmailSender, OutgoingEmail};
use crate::common::errors::{AppError, AppResult};
use crate::common::identity;
use crate::common::rate_limit::{RateLimitFlow, RateLimitKey, RateLimitPolicy};
use crate::common::tokens;
use crate::modules::auth::{
    dto::{AuthUserResponse, LoginResponse},
    service::{VerifiedAuthentication, VerifiedPrimaryAuthentication},
};
use crate::modules::{security_events, users};
use crate::AppState;

use super::repository;

#[cfg(test)]
mod tests;

/// Input hygiene bound — a legitimate code is 8 chars, so anything
/// beyond this is rejected before hashing without hinting at the format.
const MAX_CODE_INPUT_LEN: usize = 64;

/// Maximum successful resends allowed per email-verification challenge
/// (2 resends → 3 codes total including the initial one).
const MAX_RESENDS_PER_CHALLENGE: i64 = 2;

fn max_resends_for_challenge_type(challenge_type: &str) -> Option<i64> {
    match challenge_type {
        "email_verification" => Some(MAX_RESENDS_PER_CHALLENGE),
        "email_verification_login" => Some(3),
        _ => None,
    }
}

/// Maximum retained verification-token rows per account in a rolling
/// 20-minute window.
const MAX_ACCOUNT_DELIVERIES_PER_WINDOW: i64 = 3;

const INVALID_CODE_MESSAGE: &str = "invalid or expired verification code";

fn is_ascii_hex_verification_code(code: &str) -> bool {
    code.len() == tokens::VERIFICATION_CODE_LEN
        && code.as_bytes().iter().all(|byte| {
            byte.is_ascii_digit() || (b'a'..=b'f').contains(byte) || (b'A'..=b'F').contains(byte)
        })
}

/// Matches a submitted code against a stored digest while preserving the
/// legacy case-sensitive behavior before the configured cutover. The exact
/// submitted value is always tried first. A second digest attempt is only
/// eligible for tokens issued at or after the cutover and for an 8-byte ASCII
/// hexadecimal submission whose lowercase form differs from what was sent.
fn verification_code_matches(
    submitted: &str,
    stored_hash: &str,
    token_created_at: DateTime<Utc>,
    cutover_at: Option<DateTime<Utc>>,
) -> bool {
    let exact_hash = tokens::sha256_hex(submitted);
    if tokens::constant_time_eq(&exact_hash, stored_hash) {
        return true;
    }

    let Some(cutover_at) = cutover_at else {
        return false;
    };
    if token_created_at < cutover_at || !is_ascii_hex_verification_code(submitted) {
        return false;
    }

    let lowercase = submitted.to_ascii_lowercase();
    if lowercase == submitted {
        return false;
    }

    let lowercase_hash = tokens::sha256_hex(&lowercase);
    tokens::constant_time_eq(&lowercase_hash, stored_hash)
}

fn invalid_code_error() -> AppError {
    AppError::Validation(INVALID_CODE_MESSAGE.into())
}

/// Sends (or resends) an email-verification code to the user.
///
/// Flow: pre-checks (403 Google-only, 400 already verified, 503 provider
/// disabled — all before any token exists) → lock the user row → account
/// rolling-window limit → 180s cooldown → insert token → commit → deliver →
/// on failure delete the new token (the previous one stays usable), on
/// success invalidate all older tokens and emit a security event.
pub async fn send_verification(
    state: &AppState,
    user_id: Uuid,
    ip_address: Option<&str>,
    user_agent: Option<&str>,
) -> AppResult<()> {
    // ── All-attempt IP evidence (5/60, flow-scoped) ────────────────────────
    // Mirrors the Governor's canonical-IP budget. Delivery is already
    // gated by the existing 20-min window / 180s cooldown / per-challenge
    // cap, so no identity bucket is needed. When ip_address is None
    // (test-only path) the Governor still handles IP rate limiting.
    if let Some(ip_addr) = ip_address.and_then(|ip| ip.parse::<IpAddr>().ok()) {
        let ip_key = RateLimitKey::Composite(Box::new([
            RateLimitKey::Flow(RateLimitFlow::EmailVerification),
            RateLimitKey::Ip(ip_addr),
        ]));
        let ip_policy = RateLimitPolicy::five_per_sixty();
        let ip_decision =
            state
                .rate_limiter
                .check_and_increment(&ip_key, &ip_policy, Instant::now());
        if !ip_decision.is_allowed() {
            return Err(AppError::RateLimited);
        }
    }

    let user = users::repository::find_user_by_id(&state.db, user_id)
        .await?
        .ok_or_else(|| AppError::Authentication("invalid or expired session".into()))?;

    authz::require_active(
        &user,
        AppError::Authentication("invalid or expired session".into()),
    )?;

    if user.password_hash.is_none() {
        return Err(AppError::Forbidden(
            "cannot verify email: no local password set".into(),
        ));
    }
    if user.email_verified_at.is_some() {
        return Err(AppError::Validation("email already verified".into()));
    }
    // The disabled provider must never create a token, store a hash, or
    // emit a security event.
    if matches!(state.email_sender, DynEmailSender::Disabled) {
        return Err(AppError::Unavailable(
            "Email delivery is not configured.".into(),
        ));
    }

    let raw_code = tokens::generate_verification_code();
    let code_hash = tokens::sha256_hex(&raw_code);

    let mut tx = state.db.begin().await?;
    // Serializes concurrent send/resend requests from the same user: the
    // second request blocks until the first commits, then sees the retained
    // account-window row and cooldown state.
    let locked_user = users::repository::find_user_by_id_for_update(&mut *tx, user_id)
        .await?
        .ok_or_else(|| AppError::Authentication("invalid or expired session".into()))?;
    authz::require_active(
        &locked_user,
        AppError::Authentication("invalid or expired session".into()),
    )?;
    if locked_user.password_hash.is_none() {
        return Err(AppError::Forbidden(
            "cannot verify email: no local password set".into(),
        ));
    }
    if locked_user.email_verified_at.is_some() {
        return Err(AppError::Validation("email already verified".into()));
    }

    let account_deliveries = repository::count_tokens_in_window(&mut *tx, user_id).await?;
    if account_deliveries >= MAX_ACCOUNT_DELIVERIES_PER_WINDOW {
        tx.commit().await?;
        return Err(AppError::AccountResendLimitReached);
    }

    if repository::resend_cooldown_active(&mut *tx, user_id).await? {
        tx.commit().await?;
        return Err(AppError::ResendCooldown);
    }

    let generation = repository::allocate_generation(&mut *tx, user_id).await?;
    let token_id =
        repository::insert_pending_delivery_token(&mut *tx, user_id, &code_hash, generation)
            .await?;
    tx.commit().await?;

    // The transaction is committed BEFORE delivery — no database
    // transaction is ever held open across email I/O.
    // Build the typed context, render the template, and construct
    // the provider-agnostic OutgoingEmail.  All template values are
    // owned Strings by this point — no borrows cross the send() await.
    let display_name = identity::display_name(
        locked_user.first_name.as_deref(),
        locked_user.last_name.as_deref(),
        locked_user.name.as_deref(),
    );
    let ctx = EmailVerificationContext {
        user_email: &locked_user.email,
        user_name: display_name.as_deref(),
        verification_code: &raw_code,
        // expires_in_minutes: 15 must stay in sync with the
        // `NOW() + INTERVAL '15 minutes'` in the repository insert
        expires_in_minutes: 15,
        application_name: resolve_app_name(&state.config),
    };
    let (subject, plain_body, html_body) = render_verification_email(&ctx);
    let outgoing = OutgoingEmail {
        to: locked_user.email.clone(),
        subject,
        plain_body,
        html_body,
        template_kind: "email_verification".to_string(),
        sensitive_code: raw_code.clone(),
    };
    if let Err(err) = state.email_sender.send(outgoing).await {
        tracing::error!(%err, %user_id, "email verification delivery failed");
        repository::delete_token(&state.db, token_id).await?;
        return Err(AppError::Unavailable(
            "Email delivery failed. Please try again later.".into(),
        ));
    }

    repository::finalize_token_delivery_for_generation(&state.db, user_id, token_id, generation)
        .await?;

    let metadata = json!({
        "ip_address": ip_address,
        "user_agent": user_agent,
    });
    if let Err(_e) = security_events::repository::create_security_event(
        &state.db,
        Some(user_id),
        None,
        "auth.email_verification.sent",
        ip_address,
        user_agent,
        metadata,
    )
    .await
    {
        tracing::warn!("failed to write security event (auth.email_verification.sent)");
    }

    Ok(())
}

/// Resend is the same operation as send — the cooldown, locking, and
/// token-rotation semantics are identical.
pub async fn resend_verification(
    state: &AppState,
    user_id: Uuid,
    ip_address: Option<&str>,
    user_agent: Option<&str>,
) -> AppResult<()> {
    send_verification(state, user_id, ip_address, user_agent).await
}

/// Verifies an emailed code.
///
/// Flow: lock the latest active token (`FOR UPDATE`) → reject when missing,
/// expired, or locked → compare the exact submitted digest and, when allowed
/// by the cutover, the lowercase hexadecimal digest in constant time → on
/// match, mark the user verified, consume the token, and insert the security
/// event in the same transaction;
/// on mismatch, atomically increment `failed_attempts` (locking the
/// token for 15 minutes after the 5th failure).
pub async fn verify_email(
    state: &AppState,
    user_id: Uuid,
    code: &str,
    ip_address: Option<&str>,
    user_agent: Option<&str>,
) -> AppResult<AuthUserResponse> {
    // ── All-attempt IP evidence (10/60, flow-scoped) ────────────────────────
    if let Some(ip_addr) = ip_address.and_then(|ip| ip.parse::<IpAddr>().ok()) {
        let ip_key = RateLimitKey::Composite(Box::new([
            RateLimitKey::Flow(RateLimitFlow::EmailVerification),
            RateLimitKey::Ip(ip_addr),
        ]));
        let ip_policy = RateLimitPolicy::ten_per_sixty();
        let ip_decision =
            state
                .rate_limiter
                .check_and_increment(&ip_key, &ip_policy, Instant::now());
        if !ip_decision.is_allowed() {
            return Err(AppError::RateLimited);
        }
    }

    // Malformed input stays IP-only — no identity keys constructed.
    if code.len() > MAX_CODE_INPUT_LEN {
        return Err(invalid_code_error());
    }

    let user = users::repository::find_user_by_id(&state.db, user_id)
        .await?
        .ok_or_else(|| AppError::Authentication("invalid or expired session".into()))?;

    authz::require_active(
        &user,
        AppError::Authentication("invalid or expired session".into()),
    )?;

    if user.email_verified_at.is_some() {
        return Err(AppError::Validation("email already verified".into()));
    }

    // ── Identity keys: constructed after safe user resolution ──────────────
    // Account dimension (cross-IP protection via opaque digest) and user
    // dimension (per-user). These are only incremented on incorrect-proof
    // and cleared on successful proof. Raw email never enters any key.
    let account_digest = state
        .rate_limiter
        .digest_provider()
        .digest_normalized_email(&user.email);
    let account_key = RateLimitKey::Composite(Box::new([
        RateLimitKey::Flow(RateLimitFlow::EmailVerification),
        RateLimitKey::AccountDigest(account_digest),
    ]));
    let user_key = RateLimitKey::Composite(Box::new([
        RateLimitKey::Flow(RateLimitFlow::EmailVerification),
        RateLimitKey::UserId(user_id),
    ]));
    let identity_policy = RateLimitPolicy::ten_per_sixty();

    let mut tx = state.db.begin().await?;

    let locked_user = users::repository::find_user_by_id_for_update(&mut *tx, user_id)
        .await?
        .ok_or_else(|| AppError::Authentication("invalid or expired session".into()))?;
    authz::require_active(
        &locked_user,
        AppError::Authentication("invalid or expired session".into()),
    )?;

    let token = select_verification_token(state, &mut tx, user_id, code).await?;
    let Some(token) = token else {
        tx.commit().await?;
        return Err(invalid_code_error());
    };

    if token
        .locked_until
        .is_some_and(|locked_until| locked_until > Utc::now())
    {
        tx.commit().await?;
        return Err(AppError::Validation(
            "too many failed attempts. Try again later.".into(),
        ));
    }

    if !verification_code_matches(
        code,
        &token.token_hash,
        token.created_at,
        state.config.email_verification_hex_cutover_at.clone(),
    ) {
        repository::increment_failed_attempts(&mut *tx, token.id).await?;
        tx.commit().await?;

        // ── Invalid proof: increment identity failure counters ──────────────
        // Only the incorrect-code branch incurs identity state. Expired,
        // consumed, missing, or locked tokens stay IP-only.
        let account_decision =
            state
                .rate_limiter
                .check_and_increment(&account_key, &identity_policy, Instant::now());
        if !account_decision.is_allowed() {
            return Err(AppError::RateLimited);
        }
        let user_decision =
            state
                .rate_limiter
                .check_and_increment(&user_key, &identity_policy, Instant::now());
        if !user_decision.is_allowed() {
            return Err(AppError::RateLimited);
        }

        return Err(invalid_code_error());
    }

    repository::mark_email_verified(&mut *tx, user_id).await?;
    repository::mark_token_used(&mut *tx, token.id).await?;
    let metadata = json!({
        "ip_address": ip_address,
        "user_agent": user_agent,
    });
    security_events::repository::create_security_event(
        &mut *tx,
        Some(user_id),
        None,
        "auth.email_verification.verified",
        ip_address,
        user_agent,
        metadata,
    )
    .await?;
    tx.commit().await?;

    // ── Successful proof clears matching identity failure state ────────────
    // IP capacity is never replenished — only the volatile identity keys
    // assigned to this user are cleared.
    state.rate_limiter.clear_key(&account_key);
    state.rate_limiter.clear_key(&user_key);

    let user = users::repository::find_user_by_id(&state.db, user_id)
        .await?
        .ok_or_else(|| AppError::Internal("user missing after email verification".into()))?;

    Ok(AuthUserResponse::from_user(&user))
}

pub async fn verify_challenge(
    state: &AppState,
    challenge_id: Uuid,
    code: &str,
    ip_address: Option<&str>,
    user_agent: Option<&str>,
) -> AppResult<LoginResponse> {
    verify_challenge_with_expected_token(state, challenge_id, code, ip_address, user_agent, None)
        .await
}

/// Verifies the exact token generation proven by a registration continuation.
/// A stale token fails rather than falling forward to a newer generation.
pub async fn verify_challenge_exact_generation(
    state: &AppState,
    challenge_id: Uuid,
    code: &str,
    token_id: Uuid,
    generation: i64,
    ip_address: Option<&str>,
    user_agent: Option<&str>,
) -> AppResult<LoginResponse> {
    verify_challenge_with_expected_token(
        state,
        challenge_id,
        code,
        ip_address,
        user_agent,
        Some((token_id, generation)),
    )
    .await
}

async fn verify_challenge_with_expected_token(
    state: &AppState,
    challenge_id: Uuid,
    code: &str,
    ip_address: Option<&str>,
    user_agent: Option<&str>,
    expected_token: Option<(Uuid, i64)>,
) -> AppResult<LoginResponse> {
    // ── All-attempt IP evidence (10/60, flow-scoped) ────────────────────────
    if let Some(ip_addr) = ip_address.and_then(|ip| ip.parse::<IpAddr>().ok()) {
        let ip_key = RateLimitKey::Composite(Box::new([
            RateLimitKey::Flow(RateLimitFlow::EmailVerification),
            RateLimitKey::Ip(ip_addr),
        ]));
        let ip_policy = RateLimitPolicy::ten_per_sixty();
        let ip_decision =
            state
                .rate_limiter
                .check_and_increment(&ip_key, &ip_policy, Instant::now());
        if !ip_decision.is_allowed() {
            return Err(AppError::RateLimited);
        }
    }

    // Malformed input stays IP-only — no identity keys constructed.
    if code.len() > MAX_CODE_INPUT_LEN {
        return Err(invalid_code_error());
    }

    let challenge =
        crate::modules::two_factor::repository::find_valid_challenge(&state.db, challenge_id)
            .await?
            .ok_or_else(|| {
                AppError::Validation("challenge not found, expired, or already used".into())
            })?;

    // Unknown or wrong-type challenges stay IP-only.
    if max_resends_for_challenge_type(&challenge.challenge_type).is_none() {
        return Err(AppError::Validation(
            "challenge not found, expired, or already used".into(),
        ));
    }

    let user = users::repository::find_user_by_id(&state.db, challenge.user_id)
        .await?
        .ok_or_else(|| AppError::NotFound("user not found".into()))?;

    authz::require_active(&user, invalid_code_error())?;

    if user.password_hash.is_none() {
        return Err(AppError::Forbidden(
            "cannot verify email: no local password set".into(),
        ));
    }
    if user.email_verified_at.is_some() {
        return Err(AppError::Validation("email already verified".into()));
    }

    // ── Identity keys: constructed after safe challenge+user resolution ────
    // Challenge dimension (per-challenge) and user dimension (per-account).
    // Only incremented on incorrect proof; cleared on success.
    let challenge_key = RateLimitKey::Composite(Box::new([
        RateLimitKey::Flow(RateLimitFlow::EmailVerification),
        RateLimitKey::ChallengeId(challenge_id),
    ]));
    let user_key = RateLimitKey::Composite(Box::new([
        RateLimitKey::Flow(RateLimitFlow::EmailVerification),
        RateLimitKey::UserId(challenge.user_id),
    ]));
    let identity_policy = RateLimitPolicy::ten_per_sixty();

    let mut tx = state.db.begin().await?;

    let locked_user = users::repository::find_user_by_id_for_update(&mut *tx, challenge.user_id)
        .await?
        .ok_or_else(|| {
            AppError::Validation("challenge not found, expired, or already used".into())
        })?;
    authz::require_active(&locked_user, invalid_code_error())?;

    let _locked_challenge =
        sqlx::query_as::<_, crate::modules::two_factor::repository::ChallengeRow>(
            "SELECT id, user_id, challenge_type, failed_attempts, \
                expires_at, used_at, created_at \
         FROM auth_challenges \
         WHERE id = $1 AND expires_at > NOW() AND used_at IS NULL \
         FOR UPDATE",
        )
        .bind(challenge_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| {
            AppError::Validation("challenge not found, expired, or already used".into())
        })?;

    let primary = crate::modules::two_factor::repository::challenge_primary_authentication(
        &mut *tx,
        challenge_id,
        locked_user.id,
    )
    .await?
    .and_then(|(method, verified_at, security_epoch)| {
        VerifiedPrimaryAuthentication::from_persisted(
            locked_user.id,
            method,
            verified_at,
            security_epoch,
        )
    });

    let token = match expected_token {
        Some((token_id, generation)) => {
            repository::find_active_for_update(&mut *tx, challenge.user_id, token_id, generation)
                .await?
        }
        None => select_verification_token(state, &mut tx, challenge.user_id, code).await?,
    };
    let Some(token) = token else {
        tx.commit().await?;
        return Err(invalid_code_error());
    };

    if token
        .locked_until
        .is_some_and(|locked_until| locked_until > Utc::now())
    {
        tx.commit().await?;
        return Err(AppError::Validation(
            "too many failed attempts. Try again later.".into(),
        ));
    }

    if !verification_code_matches(
        code,
        &token.token_hash,
        token.created_at,
        state.config.email_verification_hex_cutover_at.clone(),
    ) {
        repository::increment_failed_attempts(&mut *tx, token.id).await?;
        tx.commit().await?;

        // ── Invalid proof: increment identity failure counters ──────────────
        // Only the incorrect-code branch incurs identity state. Expired,
        // consumed, missing, locked challenges/tokens stay IP-only.
        let challenge_decision = state.rate_limiter.check_and_increment(
            &challenge_key,
            &identity_policy,
            Instant::now(),
        );
        if !challenge_decision.is_allowed() {
            return Err(AppError::RateLimited);
        }
        let user_decision =
            state
                .rate_limiter
                .check_and_increment(&user_key, &identity_policy, Instant::now());
        if !user_decision.is_allowed() {
            return Err(AppError::RateLimited);
        }

        let metadata = json!({
            "ip_address": ip_address,
            "user_agent": user_agent,
            "challenge_id": challenge_id.to_string(),
        });
        if let Err(_e) = security_events::repository::create_security_event(
            &state.db,
            Some(challenge.user_id),
            None,
            "auth.email_verification.failed",
            ip_address,
            user_agent,
            metadata,
        )
        .await
        {
            tracing::warn!("failed to write security event (auth.email_verification.failed)");
        }

        return Err(invalid_code_error());
    }

    repository::mark_email_verified(&mut *tx, challenge.user_id).await?;
    repository::mark_token_used(&mut *tx, token.id).await?;
    crate::modules::two_factor::repository::mark_challenge_used(&mut *tx, challenge_id).await?;

    let metadata = json!({
        "ip_address": ip_address,
        "user_agent": user_agent,
    });
    security_events::repository::create_security_event(
        &mut *tx,
        Some(challenge.user_id),
        None,
        "auth.email_verification.verified",
        ip_address,
        user_agent,
        metadata,
    )
    .await?;

    tx.commit().await?;

    // ── Successful proof clears matching identity failure state ────────────
    // IP capacity is never replenished — only the volatile identity keys
    // assigned to this challenge + user are cleared.
    state.rate_limiter.clear_key(&challenge_key);
    state.rate_limiter.clear_key(&user_key);

    let fresh_user = users::repository::find_user_by_id(&state.db, challenge.user_id)
        .await?
        .ok_or_else(|| AppError::Internal("user missing after email verification".into()))?;

    crate::modules::auth::service::issue_session_and_tokens(
        state,
        &fresh_user,
        primary.map(VerifiedAuthentication::primary),
        ip_address,
        user_agent,
    )
    .await
}

/// Resends a verification code using a valid challenge token instead
/// of a Bearer session. The challenge row is never consumed or modified
/// — this endpoint can be called multiple times against the same challenge.
///
/// Flow: resolve user from the challenge → pre-checks (403 Google-only,
/// 400 already verified, 503 provider disabled) → lock the user row → account
/// rolling-window limit → 180s cooldown → per-challenge resend limit → insert
/// token → commit → deliver → on failure delete the new token (previous stays
/// valid), on success invalidate older tokens and emit a security event.
pub async fn resend_via_challenge(
    state: &AppState,
    challenge_id: Uuid,
    ip_address: Option<&str>,
    user_agent: Option<&str>,
) -> AppResult<()> {
    // ── All-attempt IP evidence (5/60, flow-scoped) ────────────────────────
    // Mirrors the Governor's canonical-IP budget. Delivery is gated by the
    // existing durable controls, so no identity bucket is needed.
    if let Some(ip_addr) = ip_address.and_then(|ip| ip.parse::<IpAddr>().ok()) {
        let ip_key = RateLimitKey::Composite(Box::new([
            RateLimitKey::Flow(RateLimitFlow::EmailVerification),
            RateLimitKey::Ip(ip_addr),
        ]));
        let ip_policy = RateLimitPolicy::five_per_sixty();
        let ip_decision =
            state
                .rate_limiter
                .check_and_increment(&ip_key, &ip_policy, Instant::now());
        if !ip_decision.is_allowed() {
            return Err(AppError::RateLimited);
        }
    }

    let challenge =
        crate::modules::two_factor::repository::find_valid_challenge(&state.db, challenge_id)
            .await?
            .ok_or_else(|| {
                AppError::Validation("challenge not found, expired, or already used".into())
            })?;

    max_resends_for_challenge_type(&challenge.challenge_type).ok_or_else(|| {
        AppError::Validation("challenge not found, expired, or already used".into())
    })?;

    let user = users::repository::find_user_by_id(&state.db, challenge.user_id)
        .await?
        .ok_or_else(|| AppError::NotFound("user not found".into()))?;

    authz::require_active(&user, invalid_code_error())?;

    if user.password_hash.is_none() {
        return Err(AppError::Forbidden(
            "cannot verify email: no local password set".into(),
        ));
    }
    if user.email_verified_at.is_some() {
        return Err(AppError::Validation("email already verified".into()));
    }
    if matches!(state.email_sender, DynEmailSender::Disabled) {
        return Err(AppError::Unavailable(
            "Email delivery is not configured.".into(),
        ));
    }

    let raw_code = tokens::generate_verification_code();
    let code_hash = tokens::sha256_hex(&raw_code);

    let mut tx = state.db.begin().await?;
    let locked_user = users::repository::find_user_by_id_for_update(&mut *tx, challenge.user_id)
        .await?
        .ok_or_else(|| AppError::Authentication("invalid or expired session".into()))?;

    let locked_challenge = crate::modules::two_factor::repository::find_challenge_by_id_for_update(
        &mut *tx,
        challenge_id,
    )
    .await?
    .ok_or_else(|| AppError::Validation("challenge not found, expired, or already used".into()))?;

    let max_resends =
        max_resends_for_challenge_type(&locked_challenge.challenge_type).ok_or_else(|| {
            AppError::Validation("challenge not found, expired, or already used".into())
        })?;

    if locked_challenge.id != challenge_id
        || locked_challenge.user_id != challenge.user_id
        || locked_challenge.user_id != locked_user.id
        || locked_challenge.used_at.is_some()
        || locked_challenge.expires_at <= Utc::now()
    {
        return Err(AppError::Validation(
            "challenge not found, expired, or already used".into(),
        ));
    }

    let challenge_user_id = locked_challenge.user_id;

    authz::require_active(
        &locked_user,
        AppError::Authentication("invalid or expired session".into()),
    )?;

    if locked_user.password_hash.is_none() {
        return Err(AppError::Forbidden(
            "cannot verify email: no local password set".into(),
        ));
    }
    if locked_user.email_verified_at.is_some() {
        return Err(AppError::Validation("email already verified".into()));
    }

    let account_deliveries =
        repository::count_tokens_in_window(&mut *tx, challenge_user_id).await?;
    if account_deliveries >= MAX_ACCOUNT_DELIVERIES_PER_WINDOW {
        tx.commit().await?;
        return Err(AppError::AccountResendLimitReached);
    }

    if repository::resend_cooldown_active(&mut *tx, challenge_user_id).await? {
        tx.commit().await?;
        return Err(AppError::ResendCooldown);
    }

    let resends = repository::count_tokens_created_since(
        &mut *tx,
        challenge_user_id,
        locked_challenge.created_at,
    )
    .await?;
    if resends >= max_resends {
        tx.commit().await?;
        return Err(AppError::ResendLimitReached);
    }

    let generation = repository::allocate_generation(&mut *tx, challenge_user_id).await?;
    let token_id = repository::insert_pending_delivery_token(
        &mut *tx,
        challenge_user_id,
        &code_hash,
        generation,
    )
    .await?;
    tx.commit().await?;

    let display_name = identity::display_name(
        locked_user.first_name.as_deref(),
        locked_user.last_name.as_deref(),
        locked_user.name.as_deref(),
    );
    let ctx = EmailVerificationContext {
        user_email: &locked_user.email,
        user_name: display_name.as_deref(),
        verification_code: &raw_code,
        expires_in_minutes: 15,
        application_name: resolve_app_name(&state.config),
    };
    let (subject, plain_body, html_body) = render_verification_email(&ctx);
    let outgoing = OutgoingEmail {
        to: locked_user.email.clone(),
        subject,
        plain_body,
        html_body,
        template_kind: "email_verification".to_string(),
        sensitive_code: raw_code.clone(),
    };
    if let Err(err) = state.email_sender.send(outgoing).await {
        tracing::error!(%err, user_id = %challenge_user_id, "email verification delivery failed");
        repository::delete_token(&state.db, token_id).await?;
        return Err(AppError::Unavailable(
            "Email delivery failed. Please try again later.".into(),
        ));
    }

    repository::finalize_token_delivery_for_generation(
        &state.db,
        challenge_user_id,
        token_id,
        generation,
    )
    .await?;

    let metadata = json!({
        "ip_address": ip_address,
        "user_agent": user_agent,
    });
    if let Err(_e) = security_events::repository::create_security_event(
        &state.db,
        Some(challenge_user_id),
        None,
        "auth.email_verification.resent",
        ip_address,
        user_agent,
        metadata,
    )
    .await
    {
        tracing::warn!("failed to write security event (auth.email_verification.resent)");
    }

    Ok(())
}

/// Exact registration continuations keep their own lookup; ordinary verification
/// may use a prior code until administrative submission finalization commits
async fn select_verification_token(
    state: &AppState,
    connection: &mut sqlx::PgConnection,
    user_id: Uuid,
    code: &str,
) -> AppResult<Option<repository::EmailVerificationTokenRow>> {
    if repository::administrative_dispatch_code_locked(&mut *connection, user_id).await? {
        return Err(AppError::Validation(
            "too many failed attempts. Try again later.".into(),
        ));
    }
    let exact = tokens::sha256_hex(code);
    let lower = is_ascii_hex_verification_code(code)
        .then(|| tokens::sha256_hex(&code.to_ascii_lowercase()));
    if let Some(token) = repository::find_matching_during_administrative_dispatch(
        connection,
        user_id,
        &exact,
        lower.as_deref(),
        state.config.email_verification_hex_cutover_at,
    )
    .await?
    {
        return Ok(Some(token));
    }
    repository::find_latest_active_for_update(connection, user_id).await
}
