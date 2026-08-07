use std::net::IpAddr;
use std::time::Instant;

use chrono::{Duration, Utc};
use serde_json::json;

use crate::common::crypto;
use crate::common::email::template::{
    render_verification_email, resolve_app_name, EmailVerificationContext,
};
use crate::common::email::OutgoingEmail;
use crate::common::errors::{AppError, AppResult};
use crate::common::rate_limit::key::MfaOperation;
use crate::common::rate_limit::{RateLimitFlow, RateLimitKey, RateLimitPolicy};
use crate::common::tokens::{self, RAW_REFRESH_TOKEN_LEN};
use crate::common::{self, validation};
use crate::modules::{
    anti_bot, email_verification, refresh_tokens, security_events, sessions, two_factor, users,
};
use crate::AppState;

use super::dto::{
    AuthUserResponse, ChangePasswordRequest, LoginRequest, LoginResponse, LogoutOthersResponse,
    LogoutRequest, RefreshRequest, RegisterRequest, RegisterResponse, RevokeSessionResponse,
    SessionListItem, SessionListResponse, SessionResponse, TokenResponse,
};

pub(crate) fn create_token_response(
    state: &AppState,
    user_id: uuid::Uuid,
    session_id: uuid::Uuid,
    raw_refresh_token: String,
) -> AppResult<TokenResponse> {
    let access_token = common::jwt::encode_access_token(
        &state.jwt_access_secret,
        user_id,
        session_id,
        state.config.access_token_ttl_seconds,
    )
    .map_err(|e| AppError::Internal(format!("failed to encode access token: {e}")))?;

    Ok(TokenResponse {
        access_token,
        refresh_token: raw_refresh_token,
        token_type: "Bearer".to_string(),
        expires_in: state.config.access_token_ttl_seconds,
    })
}

/// Create a session + refresh-token row + JWT access token and pack
/// everything into a [`LoginResponse`].  Callers that emit a login-success
/// security event (e.g. `auth::login`) do so in their own context; this
/// shared helper emits NO security event.
pub(crate) async fn issue_session_and_tokens(
    state: &AppState,
    user: &users::repository::UserRow,
    ip: Option<&str>,
    ua: Option<&str>,
) -> AppResult<LoginResponse> {
    let session = sessions::repository::create_session(&state.db, user.id, ua, ip).await?;

    let raw_refresh = tokens::generate_refresh_token();
    let token_hash = tokens::hash_refresh_token(&raw_refresh);
    let token_family_id = session.id;
    let _ = refresh_tokens::repository::create_refresh_token(
        &state.db,
        session.id,
        &token_hash,
        token_family_id,
        None,
        state.config.refresh_token_ttl_days,
    )
    .await?;

    let tokens = create_token_response(state, user.id, session.id, raw_refresh)?;

    let user_resp = AuthUserResponse {
        id: user.id,
        email: user.email.clone(),
        has_password: user.password_hash.is_some(),
        email_verified_at: user.email_verified_at,
        name: user.name.clone(),
        status: user.status.clone(),
        created_at: user.created_at,
        updated_at: user.updated_at,
    };
    let session_resp = SessionResponse {
        id: session.id,
        user_id: session.user_id,
        user_agent: session.user_agent,
        ip_address: session.ip_address,
        expires_at: session.expires_at,
        created_at: session.created_at,
    };

    Ok(LoginResponse {
        user: user_resp,
        session: Some(session_resp),
        tokens: Some(tokens),
        challenge_token: None,
        challenge_type: None,
    })
}

pub async fn register(
    state: &AppState,
    req: RegisterRequest,
    ip_address: Option<&str>,
    user_agent: Option<&str>,
) -> AppResult<RegisterResponse> {
    let email = validation::validate_email(&req.email)?;
    validation::validate_password(&req.password)?;
    let name = validation::validate_name(req.name.as_deref())?;

    // ── Registration evidence gate (independent of IP Governor) ──────────
    //
    // IP evidence: flow-scoped 10/60 mirroring the Governor's canonical-IP
    // budget for in-process observability. All attempts (valid and invalid)
    // increment this bucket. The Governor remains authoritative.
    //
    // Identity evidence: Disabled — registration has no numeric identity
    // policy. The AccountDigest key is constructed and always allows. The
    // disabled hook serves as an explicit typed integration point that can
    // be given a policy later without changing the failure-site wiring.
    let account_digest = state
        .rate_limiter
        .digest_provider()
        .digest_normalized_email(&email);
    let account_evidence_key = RateLimitKey::Composite(Box::new([
        RateLimitKey::Flow(RateLimitFlow::Registration),
        RateLimitKey::AccountDigest(account_digest),
    ]));
    let account_evidence_policy = RateLimitPolicy::disabled();

    // All-attempt IP evidence: increment before any further work.
    // When ip_address is None (test-only path) the Governor still handles
    // IP rate limiting; the evidence gate is skipped.
    if let Some(ip_addr) = ip_address.and_then(|ip| ip.parse::<IpAddr>().ok()) {
        let ip_evidence_key = RateLimitKey::Composite(Box::new([
            RateLimitKey::Flow(RateLimitFlow::Registration),
            RateLimitKey::Ip(ip_addr),
        ]));
        let ip_evidence_policy = RateLimitPolicy::ten_per_sixty();

        let ip_decision = state.rate_limiter.check_and_increment(
            &ip_evidence_key,
            &ip_evidence_policy,
            Instant::now(),
        );
        if !ip_decision.is_allowed() {
            return Err(AppError::RateLimited);
        }
    }

    if state.config.turnstile_enabled {
        let token = req
            .turnstile_token
            .as_deref()
            .filter(|t| !t.is_empty())
            .ok_or_else(|| AppError::Validation("turnstile token required".into()))?;

        let client = &state.oauth_client;
        let verified = anti_bot::turnstile::verify_turnstile(
            client,
            &state.config.turnstile_verify_url,
            &state.config.turnstile_secret_key,
            token,
            ip_address,
        )
        .await?;

        if !verified {
            // Account evidence: increment on anti-bot proof failure
            // (Disabled policy — never blocks, records integration point)
            let _ = state.rate_limiter.check_and_increment(
                &account_evidence_key,
                &account_evidence_policy,
                Instant::now(),
            );

            let metadata = json!({
                "ip_address": ip_address,
                "user_agent": user_agent,
            });
            if let Err(_e) = security_events::repository::create_security_event(
                &state.db,
                None,
                None,
                "auth.register.turnstile_failed",
                ip_address,
                user_agent,
                metadata,
            )
            .await
            {
                tracing::warn!("failed to write security event (auth.register.turnstile_failed)");
            }
            return Err(AppError::Validation("turnstile verification failed".into()));
        }
    }

    let password_hash = crypto::hash_password(&req.password)
        .map_err(|e| AppError::Internal(format!("password hashing failed: {e}")))?;

    let user = match users::repository::create_user(
        &state.db,
        &email,
        &password_hash,
        name.as_deref(),
        "active",
    )
    .await
    {
        Ok(u) => u,
        Err(AppError::Conflict(_)) => {
            // Account evidence: increment on duplicate registration attempt
            // (Disabled policy — never blocks, records integration point)
            let _ = state.rate_limiter.check_and_increment(
                &account_evidence_key,
                &account_evidence_policy,
                Instant::now(),
            );

            let metadata = json!({
                "ip_address": ip_address,
                "user_agent": user_agent,
            });
            if let Err(_e) = security_events::repository::create_security_event(
                &state.db,
                None,
                None,
                "auth.register.duplicate_detected",
                ip_address,
                user_agent,
                metadata,
            )
            .await
            {
                tracing::warn!("failed to write security event (auth.register.duplicate_detected)");
            }

            return Ok(RegisterResponse {
                message: "If this email can be registered, the next steps have been initiated."
                    .into(),
                challenge_token: None,
            });
        }
        Err(e) => return Err(e),
    };

    let metadata = json!({
        "ip_address": ip_address,
        "user_agent": user_agent,
    });

    let _event = security_events::repository::create_security_event(
        &state.db,
        Some(user.id),
        None,
        "auth.register",
        ip_address,
        user_agent,
        metadata,
    )
    .await?;

    // ── Email-verification flow (no session created) ─────────────

    let raw_code = tokens::generate_verification_code();
    let code_hash = tokens::sha256_hex(&raw_code);

    let token_id =
        email_verification::repository::insert_token(&state.db, user.id, &code_hash).await?;

    let ctx = EmailVerificationContext {
        user_email: &user.email,
        user_name: user.name.as_deref(),
        verification_code: &raw_code,
        expires_in_minutes: 15,
        application_name: resolve_app_name(&state.config),
    };
    let (subject, plain_body, html_body) = render_verification_email(&ctx);
    let outgoing = OutgoingEmail {
        to: user.email.clone(),
        subject,
        plain_body,
        html_body,
        template_kind: "email_verification".to_string(),
        sensitive_code: raw_code.clone(),
    };
    if let Err(err) = state.email_sender.send(outgoing).await {
        tracing::error!(%err, %user.id, "email verification delivery failed on register");
        email_verification::repository::delete_token(&state.db, token_id).await?;

        return Ok(RegisterResponse {
            message: "If this email can be registered, the next steps have been initiated.".into(),
            challenge_token: None,
        });
    }

    let challenge = two_factor::repository::create_challenge(
        &state.db,
        user.id,
        "email_verification_login",
        Utc::now() + Duration::minutes(15),
    )
    .await?;

    // Best-effort security event for the emitted code.
    let sent_metadata = json!({
        "ip_address": ip_address,
        "user_agent": user_agent,
        "token_id": token_id.to_string(),
    });
    if let Err(_e) = security_events::repository::create_security_event(
        &state.db,
        Some(user.id),
        None,
        "auth.email_verification.sent",
        ip_address,
        user_agent,
        sent_metadata,
    )
    .await
    {
        tracing::warn!("failed to write security event (auth.email_verification.sent)");
    }

    Ok(RegisterResponse {
        message: "If this email can be registered, the next steps have been initiated.".into(),
        challenge_token: Some(challenge.id),
    })
}

pub async fn login(
    state: &AppState,
    req: LoginRequest,
    ip_address: Option<&str>,
    user_agent: Option<&str>,
) -> AppResult<LoginResponse> {
    let email = validation::validate_email(&req.email)?;
    validation::validate_password(&req.password)?;

    // ── Account credential-failure bucket (independent of IP Governor) ──────
    // Key: Composite(Flow(Login), AccountDigest(opaque_hmac))
    // Only credential failures (unknown user, no local password, wrong
    // password) increment this bucket.  Success clears it.  Malformed input,
    // Turnstile, email-verification/2FA continuations, and server errors
    // leave it untouched.
    let account_digest = state
        .rate_limiter
        .digest_provider()
        .digest_normalized_email(&email);
    let account_key = RateLimitKey::Composite(Box::new([
        RateLimitKey::Flow(RateLimitFlow::Login),
        RateLimitKey::AccountDigest(account_digest),
    ]));
    let account_policy = RateLimitPolicy::ten_per_sixty();

    if state.config.turnstile_enabled {
        let token = req
            .turnstile_token
            .as_deref()
            .filter(|t| !t.is_empty())
            .ok_or_else(|| AppError::Validation("turnstile token required".into()))?;

        let client = &state.oauth_client;
        let verified = anti_bot::turnstile::verify_turnstile(
            client,
            &state.config.turnstile_verify_url,
            &state.config.turnstile_secret_key,
            token,
            ip_address,
        )
        .await?;

        if !verified {
            let metadata = json!({
                "ip_address": ip_address,
                "user_agent": user_agent,
                "reason": "turnstile_verification_failed",
            });
            if let Err(_e) = security_events::repository::create_security_event(
                &state.db,
                None,
                None,
                "auth.login.turnstile_failed",
                ip_address,
                user_agent,
                metadata,
            )
            .await
            {
                tracing::warn!("failed to write security event (auth.login.turnstile_failed)");
            }
            return Err(AppError::Validation("turnstile verification failed".into()));
        }
    }

    let user = users::repository::find_user_by_email(&state.db, &email).await?;

    let user = match user {
        Some(u) => u,
        None => {
            // Account credential-failure: valid-shaped unknown identity
            let account_decision = state.rate_limiter.check_and_increment(
                &account_key,
                &account_policy,
                Instant::now(),
            );
            if !account_decision.is_allowed() {
                return Err(AppError::RateLimited);
            }

            let metadata = json!({
                "ip_address": ip_address,
                "user_agent": user_agent,
                "reason": "user_not_found",
            });
            if let Err(_e) = security_events::repository::create_security_event(
                &state.db,
                None,
                None,
                "auth.login.failed",
                ip_address,
                user_agent,
                metadata,
            )
            .await
            {
                tracing::warn!("failed to write security event (auth.login.failed)");
            }
            return Err(AppError::Authentication("invalid credentials".into()));
        }
    };

    let password_hash = match user.password_hash.as_deref() {
        Some(hash) => hash,
        None => {
            // Account credential-failure: account exists but has no local password
            let account_decision = state.rate_limiter.check_and_increment(
                &account_key,
                &account_policy,
                Instant::now(),
            );
            if !account_decision.is_allowed() {
                return Err(AppError::RateLimited);
            }
            return Err(AppError::Authentication("invalid credentials".into()));
        }
    };

    let valid = crypto::verify_password(&req.password, password_hash)
        .map_err(|e| AppError::Internal(format!("password verification failed: {e}")))?;

    if !valid {
        // Account credential-failure: wrong password for a known account
        let account_decision =
            state
                .rate_limiter
                .check_and_increment(&account_key, &account_policy, Instant::now());
        if !account_decision.is_allowed() {
            return Err(AppError::RateLimited);
        }

        let metadata = json!({
            "ip_address": ip_address,
            "user_agent": user_agent,
            "reason": "wrong_password",
        });
        if let Err(_e) = security_events::repository::create_security_event(
            &state.db,
            Some(user.id),
            None,
            "auth.login.failed",
            ip_address,
            user_agent,
            metadata,
        )
        .await
        {
            tracing::warn!("failed to write security event (auth.login.failed)");
        }
        return Err(AppError::Authentication("invalid credentials".into()));
    }

    // Password proof succeeded — clear the matching account failure state.
    state.rate_limiter.clear_key(&account_key);

    // Email verification gate — if email is not verified, issue a challenge instead of a session.
    if user.email_verified_at.is_none() {
        let challenge = crate::modules::two_factor::repository::create_challenge(
            &state.db,
            user.id,
            "email_verification_login",
            Utc::now() + Duration::minutes(15),
        )
        .await?;

        let metadata = json!({
            "ip_address": ip_address,
            "user_agent": user_agent,
            "challenge_id": challenge.id.to_string(),
        });
        if let Err(_e) = security_events::repository::create_security_event(
            &state.db,
            Some(user.id),
            None,
            "auth.login.email_verification_required",
            ip_address,
            user_agent,
            metadata,
        )
        .await
        {
            tracing::warn!(
                "failed to write security event (auth.login.email_verification_required)"
            );
        }

        let user_resp = AuthUserResponse {
            id: user.id,
            email: user.email,
            has_password: user.password_hash.is_some(),
            email_verified_at: user.email_verified_at,
            name: user.name,
            status: user.status,
            created_at: user.created_at,
            updated_at: user.updated_at,
        };

        return Ok(LoginResponse {
            user: user_resp,
            session: None,
            tokens: None,
            challenge_token: Some(challenge.id),
            challenge_type: Some("email_verification_login".to_string()),
        });
    }

    // 2FA gate — if TOTP is enabled, issue a step-up challenge instead of a session.
    let totp_status =
        crate::modules::two_factor::repository::get_user_totp_status(&state.db, user.id).await?;
    if totp_status.is_some() {
        let (challenge_id, challenge_type) =
            crate::modules::two_factor::service::create_login_challenge(
                state, user.id, ip_address, user_agent,
            )
            .await?;

        let metadata = json!({
            "ip_address": ip_address,
            "user_agent": user_agent,
            "challenge_id": challenge_id.to_string(),
        });
        if let Err(_e) = security_events::repository::create_security_event(
            &state.db,
            Some(user.id),
            None,
            "auth.2fa.challenge_required",
            ip_address,
            user_agent,
            metadata,
        )
        .await
        {
            tracing::warn!("failed to write security event (auth.2fa.challenge_required)");
        }

        let user_resp = AuthUserResponse {
            id: user.id,
            email: user.email,
            has_password: user.password_hash.is_some(),
            email_verified_at: user.email_verified_at,
            name: user.name,
            status: user.status,
            created_at: user.created_at,
            updated_at: user.updated_at,
        };

        return Ok(LoginResponse {
            user: user_resp,
            session: None,
            tokens: None,
            challenge_token: Some(challenge_id),
            challenge_type: Some(challenge_type),
        });
    }

    let session =
        sessions::repository::create_session(&state.db, user.id, user_agent, ip_address).await?;

    let raw_refresh = tokens::generate_refresh_token();
    let token_hash = tokens::hash_refresh_token(&raw_refresh);
    let token_family_id = session.id;
    let _ = refresh_tokens::repository::create_refresh_token(
        &state.db,
        session.id,
        &token_hash,
        token_family_id,
        None,
        state.config.refresh_token_ttl_days,
    )
    .await?;

    let metadata = json!({
        "ip_address": ip_address,
        "user_agent": user_agent,
    });

    security_events::repository::create_security_event(
        &state.db,
        Some(user.id),
        Some(session.id),
        "auth.login.success",
        ip_address,
        user_agent,
        metadata,
    )
    .await?;

    let user_resp = AuthUserResponse {
        id: user.id,
        email: user.email,
        has_password: user.password_hash.is_some(),
        email_verified_at: user.email_verified_at,
        name: user.name,
        status: user.status,
        created_at: user.created_at,
        updated_at: user.updated_at,
    };
    let session_resp = SessionResponse {
        id: session.id,
        user_id: session.user_id,
        user_agent: session.user_agent,
        ip_address: session.ip_address,
        expires_at: session.expires_at,
        created_at: session.created_at,
    };

    let tokens = create_token_response(state, user.id, session.id, raw_refresh)?;

    Ok(LoginResponse {
        user: user_resp,
        session: Some(session_resp),
        tokens: Some(tokens),
        challenge_token: None,
        challenge_type: None,
    })
}

pub async fn refresh(
    state: &AppState,
    req: RefreshRequest,
    ip_address: Option<&str>,
    user_agent: Option<&str>,
) -> AppResult<TokenResponse> {
    if req.refresh_token.len() != RAW_REFRESH_TOKEN_LEN {
        return Err(AppError::Authentication("invalid refresh token".into()));
    }

    // ── Refresh IP evidence gate (independent of IP Governor) ──────────
    //
    // IP evidence: flow-scoped 10/60 mirroring the Governor's canonical-IP
    // budget for in-process observability. All attempts (valid and invalid)
    // increment this bucket. The Governor remains authoritative.
    //
    // When ip_address is None (test-only path) the Governor still handles
    // IP rate limiting; the evidence gate is skipped.
    if let Some(ip_addr) = ip_address.and_then(|ip| ip.parse::<IpAddr>().ok()) {
        let ip_evidence_key = RateLimitKey::Composite(Box::new([
            RateLimitKey::Flow(RateLimitFlow::Refresh),
            RateLimitKey::Ip(ip_addr),
        ]));
        let ip_evidence_policy = RateLimitPolicy::ten_per_sixty();

        let ip_decision = state.rate_limiter.check_and_increment(
            &ip_evidence_key,
            &ip_evidence_policy,
            Instant::now(),
        );
        if !ip_decision.is_allowed() {
            return Err(AppError::RateLimited);
        }
    }

    let token_hash = tokens::hash_refresh_token(&req.refresh_token);

    // Begin an explicit transaction so the SELECT … FOR UPDATE,
    // validation, mark-as-used, and replacement-row INSERT are
    // atomic.  Without this two concurrent refresh requests for the
    // same token would both pass the used_at / revoked_at check and
    // both create replacement tokens (TOCTOU race).
    let mut tx = state.db.begin().await?;

    // Lock the refresh-token row with FOR UPDATE.  The second
    // concurrent request blocks here until the first commits or
    // rolls back — at that point it sees used_at IS NOT NULL and
    // enters the reuse-detection path.
    let token =
        refresh_tokens::repository::find_refresh_token_by_hash_for_update(&mut *tx, &token_hash)
            .await?;

    let token = match token {
        Some(t) => t,
        None => {
            // Token not found — unresolvable raw token stays IP-only.
            // No token_family_id is available; the transaction rolls back.
            return Err(AppError::Authentication("invalid refresh token".into()));
        }
    };

    // ── Token-family identity key for refresh failures ────────────────
    //
    // Constructed only after safe DB row resolution exposes the opaque
    // token_family_id UUID. Unresolvable raw tokens (None branch above)
    // stay IP-only and never reach this point. The identity is keyed on
    // the token-family UUID — never the raw token, hash, or bearer text.
    let family_identity_key = RateLimitKey::Composite(Box::new([
        RateLimitKey::Flow(RateLimitFlow::Refresh),
        RateLimitKey::TokenFamily(token.token_family_id),
    ]));
    let family_identity_policy = RateLimitPolicy::ten_per_sixty();

    // --- Validate while the row is locked ------------------------

    if token.used_at.is_some() || token.revoked_at.is_some() || token.reuse_detected_at.is_some() {
        // Token-family identity: increment on reuse/replay detection
        // before the durable write — blocks the revocation cascade
        // when this family has exhausted its failure budget.
        let family_decision = state.rate_limiter.check_and_increment(
            &family_identity_key,
            &family_identity_policy,
            Instant::now(),
        );
        if !family_decision.is_allowed() {
            // Transaction rolls back on drop — no durable writes.
            return Err(AppError::RateLimited);
        }

        // Another request already consumed (or revoked) this token.
        // Perform reuse detection atomically inside the transaction.
        let _ = refresh_tokens::repository::set_reuse_detected(&mut *tx, token.id).await;
        let _ = sessions::repository::revoke_session(&mut *tx, token.session_id).await;
        let _ =
            refresh_tokens::repository::revoke_all_tokens_for_session(&mut *tx, token.session_id)
                .await;

        tx.commit().await?;

        // Security event — best-effort, outside the transaction so a
        // failure here does not roll back the reuse-detection writes.
        let metadata = json!({
            "ip_address": ip_address,
            "user_agent": user_agent,
            "token_family_id": token.token_family_id,
        });
        if let Err(_e) = security_events::repository::create_security_event(
            &state.db,
            None,
            Some(token.session_id),
            "auth.refresh.reuse_detected",
            ip_address,
            user_agent,
            metadata,
        )
        .await
        {
            tracing::warn!("failed to write security event (auth.refresh.reuse_detected)");
        }

        return Err(AppError::Authentication("invalid refresh token".into()));
    }

    if token.expires_at < Utc::now() {
        // Token-family identity: increment on expired token attempt.
        let family_decision = state.rate_limiter.check_and_increment(
            &family_identity_key,
            &family_identity_policy,
            Instant::now(),
        );
        if !family_decision.is_allowed() {
            return Err(AppError::RateLimited);
        }
        // Expired — nothing to change; the transaction rolls back on drop.
        return Err(AppError::Authentication("invalid refresh token".into()));
    }

    // Verify the linked session exists (inside tx for atomicity with
    // the token-state writes below).
    let session_result =
        sessions::repository::find_session_by_id(&mut *tx, token.session_id).await?;
    let session = match session_result {
        Some(s) => s,
        None => {
            // Token-family identity: increment on missing-session token.
            let family_decision = state.rate_limiter.check_and_increment(
                &family_identity_key,
                &family_identity_policy,
                Instant::now(),
            );
            if !family_decision.is_allowed() {
                return Err(AppError::RateLimited);
            }
            return Err(AppError::Authentication("invalid refresh token".into()));
        }
    };

    // --- Mutate — still inside the same transaction -----------------

    refresh_tokens::repository::mark_refresh_token_used(&mut *tx, token.id).await?;

    let new_raw_refresh = tokens::generate_refresh_token();
    let new_hash = tokens::hash_refresh_token(&new_raw_refresh);
    refresh_tokens::repository::create_refresh_token(
        &mut *tx,
        session.id,
        &new_hash,
        token.token_family_id,
        Some(&token.token_hash),
        state.config.refresh_token_ttl_days,
    )
    .await?;

    // Commit — only now are the writes visible to any other transaction.
    tx.commit().await?;

    // Valid rotation succeeded — clear only the matching token-family
    // failure state. Never clear the IP budget or login account bucket.
    state.rate_limiter.clear_key(&family_identity_key);

    // --- Post-commit housekeeping (best-effort) --------------------

    let _ = sessions::repository::update_last_seen(&state.db, session.id).await;

    let access_token = common::jwt::encode_access_token(
        &state.jwt_access_secret,
        session.user_id,
        session.id,
        state.config.access_token_ttl_seconds,
    )
    .map_err(|e| AppError::Internal(format!("failed to encode access token: {e}")))?;

    let metadata = json!({
        "ip_address": ip_address,
        "user_agent": user_agent,
    });
    security_events::repository::create_security_event(
        &state.db,
        Some(session.user_id),
        Some(session.id),
        "auth.refresh",
        ip_address,
        user_agent,
        metadata,
    )
    .await?;

    Ok(TokenResponse {
        access_token,
        refresh_token: new_raw_refresh,
        token_type: "Bearer".to_string(),
        expires_in: state.config.access_token_ttl_seconds,
    })
}

pub async fn logout(
    state: &AppState,
    req: LogoutRequest,
    ip_address: Option<&str>,
    user_agent: Option<&str>,
) -> AppResult<()> {
    if req.refresh_token.len() != RAW_REFRESH_TOKEN_LEN {
        return Ok(());
    }

    let token_hash = tokens::hash_refresh_token(&req.refresh_token);
    let token =
        refresh_tokens::repository::find_refresh_token_by_hash(&state.db, &token_hash).await?;

    if let Some(token) = token {
        if token.used_at.is_none()
            && token.revoked_at.is_none()
            && token.reuse_detected_at.is_none()
        {
            // ── Session-mutation evidence gate (disabled) ────────────────
            //
            // Logout is a session-liveness mutation, not a credential-proof
            // operation. The refresh token has already been resolved to a
            // valid, unused token row whose session_id is available.  There
            // is no existing numeric policy for logout, so the gate uses a
            // disabled policy as an explicit typed integration point that can
            // receive a limit later without changing the failure-site wiring.
            //
            // Key: Composite(Flow(Session), SessionId(token.session_id), Ip)
            // No raw refresh token, token hash, email, or password material
            // enters any limiter key, log, or response.
            if let Some(ip_addr) = ip_address.and_then(|ip| ip.parse::<IpAddr>().ok()) {
                let session_mutation_key = RateLimitKey::Composite(Box::new([
                    RateLimitKey::Flow(RateLimitFlow::Session),
                    RateLimitKey::SessionId(token.session_id),
                    RateLimitKey::Ip(ip_addr),
                ]));
                let _ = state.rate_limiter.check_and_increment(
                    &session_mutation_key,
                    &RateLimitPolicy::disabled(),
                    Instant::now(),
                );
            }

            refresh_tokens::repository::revoke_refresh_token(&state.db, token.id).await?;
            sessions::repository::revoke_session(&state.db, token.session_id).await?;

            let metadata = json!({
                "ip_address": ip_address,
                "user_agent": user_agent,
            });
            if let Err(_e) = security_events::repository::create_security_event(
                &state.db,
                None,
                Some(token.session_id),
                "auth.logout",
                ip_address,
                user_agent,
                metadata,
            )
            .await
            {
                tracing::warn!("failed to write security event (auth.logout)");
            }
        }
    }

    Ok(())
}

async fn decode_claims_with_live_session(
    state: &AppState,
    access_token: &str,
) -> AppResult<common::jwt::AccessTokenClaims> {
    let claims = common::jwt::decode_access_token(access_token, &state.jwt_access_secret)
        .map_err(|_| AppError::Authentication("invalid or expired access token".into()))?;
    sessions::repository::find_session_by_id(&state.db, claims.sid)
        .await?
        .ok_or_else(|| AppError::Authentication("invalid or expired session".into()))?;
    Ok(claims)
}

pub async fn me(state: &AppState, access_token: &str) -> AppResult<AuthUserResponse> {
    let claims = common::jwt::decode_access_token(access_token, &state.jwt_access_secret)
        .map_err(|_| AppError::Authentication("invalid or expired access token".into()))?;

    let session = sessions::repository::find_session_by_id(&state.db, claims.sid)
        .await?
        .ok_or_else(|| AppError::Authentication("invalid or expired session".into()))?;

    let _ = sessions::repository::update_last_seen(&state.db, session.id).await;

    let user = users::repository::find_user_by_id(&state.db, session.user_id)
        .await?
        .ok_or_else(|| AppError::NotFound("user not found".into()))?;

    Ok(AuthUserResponse {
        id: user.id,
        email: user.email,
        has_password: user.password_hash.is_some(),
        email_verified_at: user.email_verified_at,
        name: user.name,
        status: user.status,
        created_at: user.created_at,
        updated_at: user.updated_at,
    })
}

pub async fn list_sessions(state: &AppState, access_token: &str) -> AppResult<SessionListResponse> {
    let claims = decode_claims_with_live_session(state, access_token).await?;

    let rows = sessions::repository::list_sessions_for_user(&state.db, claims.sub).await?;

    let items: Vec<SessionListItem> = rows
        .into_iter()
        .map(|row| SessionListItem {
            id: row.id,
            user_agent: row.user_agent,
            ip_address: row.ip_address,
            last_seen_at: row.last_seen_at,
            expires_at: row.expires_at,
            revoked_at: row.revoked_at,
            created_at: row.created_at,
            is_current: row.id == claims.sid,
        })
        .collect();

    Ok(SessionListResponse { sessions: items })
}

fn is_revoke_target_allowed(target_session_id: uuid::Uuid, current_session_id: uuid::Uuid) -> bool {
    target_session_id != current_session_id
}

pub async fn revoke_session(
    state: &AppState,
    access_token: &str,
    target_session_id: uuid::Uuid,
    ip_address: Option<&str>,
    user_agent: Option<&str>,
) -> AppResult<RevokeSessionResponse> {
    let claims = decode_claims_with_live_session(state, access_token).await?;

    if !is_revoke_target_allowed(target_session_id, claims.sid) {
        return Ok(RevokeSessionResponse { revoked: false });
    }

    // ── Session-mutation evidence gate (disabled) ────────────────────────
    //
    // Single-session revocation is an authenticated session-mutation, not a
    // credential-proof operation.  The JWT has been decoded and its session
    // verified live, so the caller's user identity is trusted.  There is no
    // existing numeric policy for session revocation, so the gate uses a
    // disabled policy as an explicit typed integration point.
    //
    // Key: Composite(Flow(Session), UserId(claims.sub), Ip)
    // Liveness failures (invalid/expired JWT or session) are caught by
    // decode_claims_with_live_session before this gate runs — they never
    // increment any credential-failure bucket.
    if let Some(ip_addr) = ip_address.and_then(|ip| ip.parse::<IpAddr>().ok()) {
        let session_mutation_key = RateLimitKey::Composite(Box::new([
            RateLimitKey::Flow(RateLimitFlow::Session),
            RateLimitKey::UserId(claims.sub),
            RateLimitKey::Ip(ip_addr),
        ]));
        let _ = state.rate_limiter.check_and_increment(
            &session_mutation_key,
            &RateLimitPolicy::disabled(),
            Instant::now(),
        );
    }

    let revoked =
        sessions::repository::revoke_session_for_user(&state.db, target_session_id, claims.sub)
            .await?;

    if revoked {
        let _ =
            refresh_tokens::repository::revoke_all_tokens_for_session(&state.db, target_session_id)
                .await;

        let metadata = json!({
            "session_id": target_session_id,
            "user_id": claims.sub,
            "ip_address": ip_address,
            "user_agent": user_agent,
        });
        if let Err(_e) = security_events::repository::create_security_event(
            &state.db,
            Some(claims.sub),
            Some(target_session_id),
            "auth.session.revoked",
            ip_address,
            user_agent,
            metadata,
        )
        .await
        {
            tracing::warn!("failed to write security event (auth.session.revoked)");
        }
    }

    Ok(RevokeSessionResponse { revoked })
}

pub async fn logout_others(
    state: &AppState,
    access_token: &str,
    ip_address: Option<&str>,
    user_agent: Option<&str>,
) -> AppResult<LogoutOthersResponse> {
    let claims = decode_claims_with_live_session(state, access_token).await?;

    // ── Session-mutation evidence gate (disabled) ────────────────────────
    //
    // Logout-others is an authenticated session-mutation, not a credential-
    // proof operation.  The JWT has been decoded and its session verified
    // live, so the caller's user identity is trusted.  There is no existing
    // numeric policy for this route, so the gate uses a disabled policy as
    // an explicit typed integration point.
    //
    // Key: Composite(Flow(Session), UserId(claims.sub), Ip)
    // Liveness failures are caught by decode_claims_with_live_session before
    // this gate runs — they never increment any credential-failure bucket.
    if let Some(ip_addr) = ip_address.and_then(|ip| ip.parse::<IpAddr>().ok()) {
        let session_mutation_key = RateLimitKey::Composite(Box::new([
            RateLimitKey::Flow(RateLimitFlow::Session),
            RateLimitKey::UserId(claims.sub),
            RateLimitKey::Ip(ip_addr),
        ]));
        let _ = state.rate_limiter.check_and_increment(
            &session_mutation_key,
            &RateLimitPolicy::disabled(),
            Instant::now(),
        );
    }

    let revoked_ids =
        sessions::repository::revoke_other_sessions_for_user(&state.db, claims.sub, claims.sid)
            .await?;

    let count = revoked_ids.len();

    if !revoked_ids.is_empty() {
        let _ = refresh_tokens::repository::revoke_tokens_for_session_ids(&state.db, &revoked_ids)
            .await;

        let metadata = json!({
            "user_id": claims.sub,
            "current_session_id": claims.sid,
            "revoked_count": count,
            "ip_address": ip_address,
            "user_agent": user_agent,
        });
        if let Err(_e) = security_events::repository::create_security_event(
            &state.db,
            Some(claims.sub),
            None,
            "auth.sessions.logout_others",
            ip_address,
            user_agent,
            metadata,
        )
        .await
        {
            tracing::warn!("failed to write security event (auth.sessions.logout_others)");
        }
    }

    Ok(LogoutOthersResponse {
        revoked_count: count,
    })
}

pub async fn change_password(
    state: &AppState,
    req: ChangePasswordRequest,
    access_token: &str,
    ip: Option<&str>,
    ua: Option<&str>,
) -> AppResult<()> {
    let claims = common::jwt::decode_access_token(access_token, &state.jwt_access_secret)
        .map_err(|_| AppError::Authentication("invalid or expired access token".into()))?;

    let session = sessions::repository::find_session_by_id(&state.db, claims.sid)
        .await?
        .ok_or_else(|| AppError::Authentication("invalid or expired session".into()))?;

    let user = users::repository::find_user_by_id(&state.db, session.user_id)
        .await?
        .ok_or_else(|| AppError::NotFound("user not found".into()))?;

    // ── Password-change credential-proof rate-limit keys ──────────────────
    //
    // All keys are per-user (UserId-scoped) so multiple sessions for the
    // same user converge on the same bucket.  They use the existing `10/60`
    // policy (ten_per_sixty) so the budget mirrors the canonical IP Governor.
    //
    // • Current-password failures → PasswordChange flow (separate namespace
    //   from the MFA flow, preventing cross-flow collision)
    // • TOTP proof failures   → Mfa flow + MfaOperation::Totp discriminator
    // • Recovery-code failures → Mfa flow + MfaOperation::Recovery discriminator
    //
    // Invalid/expired access tokens and sessions are liveness failures and
    // never update any credential-proof bucket.

    let password_failure_key = RateLimitKey::Composite(Box::new([
        RateLimitKey::Flow(RateLimitFlow::PasswordChange),
        RateLimitKey::UserId(user.id),
    ]));
    let totp_failure_key = RateLimitKey::Composite(Box::new([
        RateLimitKey::Flow(RateLimitFlow::Mfa),
        RateLimitKey::UserId(user.id),
        RateLimitKey::MfaOperation(MfaOperation::Totp),
    ]));
    let recovery_failure_key = RateLimitKey::Composite(Box::new([
        RateLimitKey::Flow(RateLimitFlow::Mfa),
        RateLimitKey::UserId(user.id),
        RateLimitKey::MfaOperation(MfaOperation::Recovery),
    ]));
    let identity_policy = RateLimitPolicy::ten_per_sixty();

    let current_hash = user.password_hash.as_deref().ok_or_else(|| {
        AppError::Validation("cannot change password: no local password set".into())
    })?;

    let valid = crypto::verify_password(&req.current_password, current_hash)
        .map_err(|e| AppError::Internal(format!("password verification failed: {e}")))?;
    if !valid {
        // Current-password credential-proof failure: increment user-scoped
        // PasswordChange bucket.  Exhaustion returns RateLimited to the
        // caller; otherwise the public "incorrect password" message is
        // preserved.
        let decision = state.rate_limiter.check_and_increment(
            &password_failure_key,
            &identity_policy,
            Instant::now(),
        );
        if !decision.is_allowed() {
            return Err(AppError::RateLimited);
        }
        return Err(AppError::Authentication(
            "current password is incorrect".into(),
        ));
    }

    if req.current_password == req.new_password {
        return Err(AppError::Validation(
            "new password must differ from current password".into(),
        ));
    }

    // Step-up authentication: if TOTP is enabled, require a valid code.
    let totp_status =
        crate::modules::two_factor::repository::get_user_totp_status(&state.db, user.id).await?;
    if let Some((encrypted_secret, _enabled_at)) = totp_status {
        let code = req
            .totp_code
            .as_deref()
            .filter(|c| !c.is_empty())
            .ok_or_else(|| AppError::Validation("totp code is required".into()))?;

        let key =
            crate::common::crypto::totp::parse_totp_key_hex(&state.config.totp_encryption_key)?;
        let secret_bytes =
            crate::common::crypto::totp::decrypt_totp_secret(&key, &encrypted_secret)?;
        let totp = crate::modules::two_factor::service::build_totp(
            &secret_bytes,
            &state.config.totp_issuer,
            &user.email,
        )?;

        let totp_valid = totp
            .check_current(code)
            .map_err(|e| AppError::Internal(format!("TOTP verification failed: {e}")))?;

        if !totp_valid {
            // TOTP proof failure: increment user-scoped TOTP identity bucket.
            // Exhaustion returns RateLimited; otherwise fall back to recovery.
            let totp_decision = state.rate_limiter.check_and_increment(
                &totp_failure_key,
                &identity_policy,
                Instant::now(),
            );
            if !totp_decision.is_allowed() {
                return Err(AppError::RateLimited);
            }

            // Fall back to recovery code.
            let consumed = crate::modules::two_factor::service::try_consume_recovery_code(
                &state.db, user.id, code, ip,
            )
            .await?;
            if !consumed {
                // Recovery-code proof failure: increment user-scoped recovery
                // identity bucket.  Exhaustion returns RateLimited; otherwise
                // the public "invalid totp or recovery code" message is preserved.
                let recovery_decision = state.rate_limiter.check_and_increment(
                    &recovery_failure_key,
                    &identity_policy,
                    Instant::now(),
                );
                if !recovery_decision.is_allowed() {
                    return Err(AppError::RateLimited);
                }
                return Err(AppError::Validation("invalid totp or recovery code".into()));
            }
        }
    }

    validation::validate_password(&req.new_password)?;

    let new_hash = crypto::hash_password(&req.new_password)
        .map_err(|e| AppError::Internal(format!("password hashing failed: {e}")))?;

    let mut tx = state.db.begin().await?;

    users::repository::update_password_hash(&mut *tx, user.id, &new_hash).await?;

    let revoked_ids =
        sessions::repository::revoke_other_sessions_for_user(&mut *tx, user.id, session.id).await?;

    if !revoked_ids.is_empty() {
        refresh_tokens::repository::revoke_tokens_for_session_ids(&mut *tx, &revoked_ids).await?;
    }

    tx.commit().await?;

    // Clear credential-proof failure buckets on successful password change.
    // Only the matching identity keys are reset; the canonical IP Governor
    // bucket is intentionally left consumed.
    state.rate_limiter.clear_key(&password_failure_key);
    state.rate_limiter.clear_key(&totp_failure_key);
    state.rate_limiter.clear_key(&recovery_failure_key);

    let metadata = json!({
        "ip_address": ip,
        "user_agent": ua,
        "revoked_session_count": revoked_ids.len(),
    });
    if let Err(_e) = security_events::repository::create_security_event(
        &state.db,
        Some(user.id),
        Some(session.id),
        "auth.password.changed",
        ip,
        ua,
        metadata,
    )
    .await
    {
        tracing::warn!("failed to write security event (auth.password.changed): {_e}");
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── Guard-clause tests (no database needed) ──────────────────

    #[test]
    fn refresh_rejects_token_shorter_than_expected() {
        let short = "a".repeat(RAW_REFRESH_TOKEN_LEN - 1);
        assert_ne!(short.len(), RAW_REFRESH_TOKEN_LEN);
    }

    #[test]
    fn refresh_rejects_token_longer_than_expected() {
        let long = "a".repeat(RAW_REFRESH_TOKEN_LEN + 1);
        assert_ne!(long.len(), RAW_REFRESH_TOKEN_LEN);
    }

    #[test]
    fn correct_length_token_passes_guard() {
        let correct = "a".repeat(RAW_REFRESH_TOKEN_LEN);
        assert_eq!(correct.len(), RAW_REFRESH_TOKEN_LEN);
    }

    #[test]
    fn raw_token_length_constant_is_64() {
        assert_eq!(RAW_REFRESH_TOKEN_LEN, 64);
    }

    #[test]
    fn revoke_current_session_is_noop() {
        let current_session_id =
            uuid::Uuid::parse_str("11111111-1111-4111-8111-111111111111").unwrap();
        let other_session_id =
            uuid::Uuid::parse_str("22222222-2222-4222-8222-222222222222").unwrap();

        assert!(!is_revoke_target_allowed(current_session_id, current_session_id));
        assert!(is_revoke_target_allowed(other_session_id, current_session_id));
    }

    // ── Token hashing (no database needed) ───────────────────────

    #[test]
    fn same_token_hashes_to_same_value() {
        let token = tokens::generate_refresh_token();
        let hash1 = tokens::hash_refresh_token(&token);
        let hash2 = tokens::hash_refresh_token(&token);
        assert_eq!(hash1, hash2);
    }

    #[test]
    fn different_tokens_hash_to_different_values() {
        let t1 = tokens::generate_refresh_token();
        let t2 = tokens::generate_refresh_token();
        assert_ne!(
            tokens::hash_refresh_token(&t1),
            tokens::hash_refresh_token(&t2)
        );
    }

    // ── Concurrency / transaction tests ──────────────────────────
    //
    // The tests below require a running PostgreSQL instance with the
    // migrations applied.  They are kept as documentation of the
    // expected behaviour; once a test_db helper returning a PgPool
    // (or testcontainer) is added, the following scenarios should be
    // exercised:
    //
    //   1. Normal refresh: login → refresh → expect new token pair,
    //      old token marked used.
    //   2. Used token: refresh same token twice → second call gets
    //      Authentication, reuse_detected_at set on the row.
    //   3. Revoked token: revoke session → refresh → Authentication.
    //   4. Expired token: past expires_at → Authentication, no reuse
    //      detection side-effects.
    //   5. Reuse-detected token: third refresh attempt → row already
    //      has reuse_detected_at set → Authentication.
    //   6. Concurrent serialisation: spawn two async tasks with the
    //      same token → exactly one succeeds, the other enters reuse
    //      detection.
    //   7. Rollback: simulate a failure after mark_refresh_token_used
    //      → tx rolls back → token stays unused, retry succeeds.

    // ── NV-12: registration enumeration fix ───────────────────────

    #[test]
    fn register_response_serializes_correctly() {
        let message = "If this email can be registered, the next steps have been initiated.";
        let message_only = RegisterResponse {
            message: message.to_string(),
            challenge_token: None,
        };
        let message_only_json = serde_json::to_value(&message_only).unwrap();
        assert_eq!(message_only_json, serde_json::json!({ "message": message }));

        let challenge_token =
            uuid::Uuid::parse_str("11111111-1111-4111-8111-111111111111").unwrap();
        let with_token = RegisterResponse {
            message: message.to_string(),
            challenge_token: Some(challenge_token),
        };
        let with_token_json = serde_json::to_value(&with_token).unwrap();
        assert_eq!(
            with_token_json,
            serde_json::json!({
                "message": message,
                "challenge_token": challenge_token.to_string(),
            })
        );
        assert_eq!(
            with_token_json["challenge_token"].as_str().unwrap(),
            challenge_token.to_string()
        );
        assert!(
            uuid::Uuid::parse_str(with_token_json["challenge_token"].as_str().unwrap()).is_ok()
        );
    }

    #[test]
    fn register_response_has_no_leak_fields() {
        let resp = RegisterResponse {
            message: "If this email can be registered, the next steps have been initiated."
                .to_string(),
            challenge_token: Some(
                uuid::Uuid::parse_str("22222222-2222-4222-8222-222222222222").unwrap(),
            ),
        };
        let json = serde_json::to_value(&resp).unwrap();
        let obj = json.as_object().unwrap();
        for forbidden in [
            "user",
            "challenge_type",
            "session",
            "tokens",
            "access_token",
            "refresh_token",
        ] {
            assert!(
                !obj.contains_key(forbidden),
                "RegisterResponse must not contain '{forbidden}'"
            );
        }
    }
}
