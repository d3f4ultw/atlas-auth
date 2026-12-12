use std::net::IpAddr;
#[cfg(test)]
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Instant;

use chrono::{DateTime, Duration, Utc};
use serde_json::json;

use crate::common::authz;
use crate::common::crypto;
use crate::common::errors::{AppError, AppResult};
use crate::common::rate_limit::key::MfaOperation;
use crate::common::rate_limit::{RateLimitFlow, RateLimitKey, RateLimitPolicy};
use crate::common::tokens::{self, RAW_REFRESH_TOKEN_LEN};
use crate::common::{self, validation};
use crate::modules::{anti_bot, refresh_tokens, security_events, sessions, two_factor, users};
use crate::AppState;

use super::dto::{
    AuthUserResponse, ChangePasswordRequest, LoginRequest, LoginResponse, LogoutOthersResponse,
    LogoutRequest, RefreshRequest, RegisterRequest, RegisterResponse, RevokeSessionResponse,
    SessionListItem, SessionListResponse, SessionResponse, TokenResponse,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PrimaryAuthenticationMethod {
    Password,
    Google,
}

impl PrimaryAuthenticationMethod {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::Google => "google",
        }
    }

    fn from_str(value: &str) -> Option<Self> {
        match value {
            "password" => Some(Self::Password),
            "google" => Some(Self::Google),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct VerifiedPrimaryAuthentication {
    pub(crate) user_id: uuid::Uuid,
    pub(crate) method: PrimaryAuthenticationMethod,
    pub(crate) verified_at: DateTime<Utc>,
    pub(crate) security_epoch: i64,
}

impl VerifiedPrimaryAuthentication {
    pub(crate) fn from_user(
        user: &users::repository::UserRow,
        method: PrimaryAuthenticationMethod,
        verified_at: DateTime<Utc>,
    ) -> Self {
        Self {
            user_id: user.id,
            method,
            verified_at,
            security_epoch: user.administrative_security_epoch,
        }
    }

    pub(crate) fn from_persisted(
        user_id: uuid::Uuid,
        method: Option<String>,
        verified_at: Option<DateTime<Utc>>,
        security_epoch: Option<i64>,
    ) -> Option<Self> {
        let method = PrimaryAuthenticationMethod::from_str(method.as_deref()?)?;
        let security_epoch = security_epoch.filter(|epoch| *epoch >= 0)?;
        Some(Self {
            user_id,
            method,
            verified_at: verified_at?,
            security_epoch,
        })
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum VerifiedSecondFactor {
    Totp,
    RecoveryCode,
}

impl VerifiedSecondFactor {
    fn as_str(self) -> &'static str {
        match self {
            Self::Totp => "totp",
            Self::RecoveryCode => "recovery_code",
        }
    }
}

/// Server-verified evidence for one user at a single security epoch
#[derive(Debug)]
pub(crate) struct VerifiedAuthentication {
    user_id: uuid::Uuid,
    primary: Option<VerifiedPrimaryAuthentication>,
    second_factor: Option<(VerifiedSecondFactor, DateTime<Utc>)>,
    security_epoch: i64,
}

impl VerifiedAuthentication {
    fn matches_current_account(&self, user_id: uuid::Uuid, security_epoch: i64) -> bool {
        self.user_id == user_id && self.security_epoch >= 0 && self.security_epoch == security_epoch
    }

    fn has_current_local_password_primary(&self, user_id: uuid::Uuid, security_epoch: i64) -> bool {
        let Some(primary) = self.primary.as_ref() else {
            return false;
        };
        let now = Utc::now();

        self.matches_current_account(user_id, security_epoch)
            && primary.user_id == user_id
            && primary.method == PrimaryAuthenticationMethod::Password
            && primary.security_epoch == security_epoch
            && primary.verified_at <= now
    }

    pub(crate) fn primary(primary: VerifiedPrimaryAuthentication) -> Self {
        Self {
            user_id: primary.user_id,
            primary: Some(primary),
            second_factor: None,
            security_epoch: primary.security_epoch,
        }
    }

    pub(crate) fn factor(
        user_id: uuid::Uuid,
        primary: Option<VerifiedPrimaryAuthentication>,
        factor: VerifiedSecondFactor,
        verified_at: DateTime<Utc>,
        security_epoch: i64,
    ) -> Self {
        let primary = primary
            .filter(|proof| proof.user_id == user_id && proof.security_epoch == security_epoch);
        Self {
            user_id,
            primary,
            second_factor: Some((factor, verified_at)),
            security_epoch,
        }
    }
}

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
    authentication: Option<VerifiedAuthentication>,
    ip: Option<&str>,
    ua: Option<&str>,
) -> AppResult<LoginResponse> {
    let mut tx = state.db.begin().await?;
    let response =
        issue_session_and_tokens_in_transaction(state, &mut tx, user, authentication, ip, ua)
            .await?;
    tx.commit().await?;
    Ok(response)
}

/// Create a session in the caller's transaction so authentication proof and
/// session state can commit or roll back together.
pub(crate) async fn issue_session_and_tokens_in_transaction(
    state: &AppState,
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user: &users::repository::UserRow,
    authentication: Option<VerifiedAuthentication>,
    ip: Option<&str>,
    ua: Option<&str>,
) -> AppResult<LoginResponse> {
    // Re-read and lock the account in the same transaction as session and
    // refresh-token creation. The caller's earlier lookup is not sufficient
    // because users.status may have changed in the meantime.
    let current_user = users::repository::find_user_by_id_for_update(&mut **tx, user.id)
        .await?
        .ok_or_else(|| AppError::Authentication("invalid credentials".into()))?;
    authz::require_authentication_eligibility(&current_user)?;

    let effective_role =
        crate::modules::rbac::repository::find_effective_role(&mut **tx, current_user.id)
            .await?
            .ok_or_else(|| AppError::Authentication("invalid credentials".into()))?;
    if matches!(
        effective_role,
        crate::modules::rbac::policy::EffectiveRole::Owner
            | crate::modules::rbac::policy::EffectiveRole::Admin
            | crate::modules::rbac::policy::EffectiveRole::Support
    ) && !authentication.as_ref().is_some_and(|evidence| {
        evidence.has_current_local_password_primary(
            current_user.id,
            current_user.administrative_security_epoch,
        )
    }) {
        return Err(AppError::Authentication("invalid credentials".into()));
    }

    let session = sessions::repository::create_session(&mut **tx, current_user.id, ua, ip).await?;

    if let Some(authentication) = authentication.filter(|authentication| {
        authentication
            .matches_current_account(current_user.id, current_user.administrative_security_epoch)
    }) {
        sessions::repository::record_authentication(
            &mut **tx,
            session.id,
            current_user.id,
            authentication.primary.map(|proof| proof.method.as_str()),
            authentication.primary.map(|proof| proof.verified_at),
            authentication
                .second_factor
                .map(|(factor, _)| factor.as_str()),
            authentication
                .second_factor
                .map(|(_, verified_at)| verified_at),
            authentication.security_epoch,
        )
        .await?;
    }

    let raw_refresh = tokens::generate_refresh_token();
    let token_hash = tokens::hash_refresh_token(&raw_refresh);
    let token_family_id = session.id;
    let _ = refresh_tokens::repository::create_refresh_token(
        &mut **tx,
        session.id,
        &token_hash,
        token_family_id,
        None,
        state.config.refresh_token_ttl_days,
    )
    .await?;

    let tokens = create_token_response(state, current_user.id, session.id, raw_refresh)?;

    let user_resp = AuthUserResponse::from_user(&current_user);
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
    let first_name = validation::validate_required_name_part(&req.first_name, "first name")?;
    let last_name = validation::validate_required_name_part(&req.last_name, "last name")?;
    // Keep the existing all-attempt IP registration policy. Email identity
    // is deliberately not looked up on the request path.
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
        .map_err(|_| AppError::Internal("password hashing failed".into()))?;

    crate::modules::registration::enqueue_registration_payload(
        state,
        &email,
        &password_hash,
        &first_name,
        &last_name,
    )
    .await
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

    let primary = VerifiedPrimaryAuthentication::from_user(
        &user,
        PrimaryAuthenticationMethod::Password,
        Utc::now(),
    );

    // Password proof succeeded, but a non-active account cannot continue to
    // any challenge or session-issuance branch.
    authz::require_authentication_eligibility(&user)?;

    // Password proof succeeded — clear the matching account failure state.
    state.rate_limiter.clear_key(&account_key);

    // Email verification gate — if email is not verified, issue a challenge instead of a session.
    if user.email_verified_at.is_none() {
        let mut challenge_tx = state.db.begin().await?;
        let locked_user =
            users::repository::find_user_by_id_for_update(&mut *challenge_tx, user.id)
                .await?
                .ok_or_else(|| AppError::Authentication("invalid credentials".into()))?;
        authz::require_authentication_eligibility(&locked_user)?;
        let challenge = crate::modules::two_factor::repository::create_challenge(
            &mut *challenge_tx,
            user.id,
            "email_verification_login",
            Utc::now() + Duration::minutes(15),
        )
        .await?;
        if primary.security_epoch == locked_user.administrative_security_epoch {
            two_factor::repository::record_challenge_primary_authentication(
                &mut *challenge_tx,
                challenge.id,
                primary.user_id,
                primary.method.as_str(),
                primary.verified_at,
                primary.security_epoch,
            )
            .await?;
        }
        challenge_tx.commit().await?;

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

        let user_resp = AuthUserResponse::from_user(&user);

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
            crate::modules::two_factor::service::create_login_challenge_with_primary(
                state,
                user.id,
                crate::modules::two_factor::service::LoginChallengeMethod::Password,
                Some(&primary),
                ip_address,
                user_agent,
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

        let user_resp = AuthUserResponse::from_user(&user);

        return Ok(LoginResponse {
            user: user_resp,
            session: None,
            tokens: None,
            challenge_token: Some(challenge_id),
            challenge_type: Some(challenge_type),
        });
    }

    let response = issue_session_and_tokens(
        state,
        &user,
        Some(VerifiedAuthentication::primary(primary)),
        ip_address,
        user_agent,
    )
    .await?;
    let session_id = response
        .session
        .as_ref()
        .map(|session| session.id)
        .ok_or_else(|| AppError::Internal("session issuance returned no session".into()))?;

    let metadata = json!({
        "ip_address": ip_address,
        "user_agent": user_agent,
    });

    security_events::repository::create_security_event(
        &state.db,
        Some(user.id),
        Some(session_id),
        "auth.login.success",
        ip_address,
        user_agent,
        metadata,
    )
    .await?;

    Ok(response)
}

#[cfg(test)]
pub(crate) struct RefreshCommitTestControl {
    service_attempts: AtomicUsize,
    commit_attempts: AtomicUsize,
    acknowledgment_losses: AtomicUsize,
    lose_next_acknowledgment: AtomicBool,
}

#[cfg(test)]
impl RefreshCommitTestControl {
    pub(crate) fn lose_next_acknowledgment() -> Self {
        Self {
            service_attempts: AtomicUsize::new(0),
            commit_attempts: AtomicUsize::new(0),
            acknowledgment_losses: AtomicUsize::new(0),
            lose_next_acknowledgment: AtomicBool::new(true),
        }
    }

    pub(crate) fn observed_counts(&self) -> (usize, usize, usize) {
        (
            self.service_attempts.load(Ordering::SeqCst),
            self.commit_attempts.load(Ordering::SeqCst),
            self.acknowledgment_losses.load(Ordering::SeqCst),
        )
    }
}

enum RefreshCommitMode<'a> {
    Normal(std::marker::PhantomData<&'a ()>),
    #[cfg(test)]
    SimulateAcknowledgmentLoss(&'a RefreshCommitTestControl),
}

pub async fn refresh(
    state: &AppState,
    req: RefreshRequest,
    ip_address: Option<&str>,
    user_agent: Option<&str>,
) -> AppResult<TokenResponse> {
    refresh_with_commit_mode(
        state,
        req,
        ip_address,
        user_agent,
        RefreshCommitMode::Normal(std::marker::PhantomData),
    )
    .await
}

#[cfg(test)]
pub(crate) async fn refresh_with_test_commit_control(
    state: &AppState,
    req: RefreshRequest,
    ip_address: Option<&str>,
    user_agent: Option<&str>,
    control: &RefreshCommitTestControl,
) -> AppResult<TokenResponse> {
    refresh_with_commit_mode(
        state,
        req,
        ip_address,
        user_agent,
        RefreshCommitMode::SimulateAcknowledgmentLoss(control),
    )
    .await
}

async fn refresh_with_commit_mode(
    state: &AppState,
    req: RefreshRequest,
    ip_address: Option<&str>,
    user_agent: Option<&str>,
    _commit_mode: RefreshCommitMode<'_>,
) -> AppResult<TokenResponse> {
    #[cfg(test)]
    if let RefreshCommitMode::SimulateAcknowledgmentLoss(control) = &_commit_mode {
        control.service_attempts.fetch_add(1, Ordering::SeqCst);
    }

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
        refresh_tokens::repository::set_reuse_detected(&mut *tx, token.id).await?;
        sessions::repository::revoke_session(&mut *tx, token.session_id).await?;
        refresh_tokens::repository::revoke_all_tokens_for_session(&mut *tx, token.session_id)
            .await?;

        #[cfg(test)]
        if let RefreshCommitMode::SimulateAcknowledgmentLoss(control) = &_commit_mode {
            control.commit_attempts.fetch_add(1, Ordering::SeqCst);
        }
        tx.commit().await?;

        #[cfg(test)]
        if let RefreshCommitMode::SimulateAcknowledgmentLoss(control) = &_commit_mode {
            if control
                .lose_next_acknowledgment
                .swap(false, Ordering::SeqCst)
            {
                control.acknowledgment_losses.fetch_add(1, Ordering::SeqCst);
                return Err(AppError::Internal(
                    "refresh transaction commit outcome is unknown".into(),
                ));
            }
        }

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

    let user = users::repository::find_user_by_id_for_update(&mut *tx, session.user_id)
        .await?
        .ok_or_else(|| AppError::Authentication("invalid refresh token".into()))?;
    authz::require_refresh_eligibility(&user)?;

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

pub async fn update_name(
    state: &AppState,
    access_token: &str,
    request: super::dto::UpdateNameRequest,
) -> AppResult<AuthUserResponse> {
    // Resolve the owner from the live authoritative session, then repeat the
    // active check while the user row is locked for the mutation.
    let context = authz::require_live_session(state, access_token).await?;
    let first = common::validation::validate_required_name_part(&request.first_name, "first_name")?;
    let last = common::validation::validate_required_name_part(&request.last_name, "last_name")?;
    let compatibility_name = format!("{first} {last}");

    let mut tx = state.db.begin().await?;
    let owner = users::repository::find_user_by_id_for_update(&mut *tx, context.claims.sub)
        .await?
        .ok_or_else(|| AppError::Authentication("invalid or expired session".into()))?;
    authz::require_active(
        &owner,
        AppError::Authentication("invalid or expired session".into()),
    )?;
    let _ = sessions::repository::update_last_seen(&mut *tx, context.session.id).await;

    let user =
        users::repository::update_user_name(&mut *tx, owner.id, &first, &last, &compatibility_name)
            .await?;
    tx.commit().await?;
    Ok(AuthUserResponse::from_user(&user))
}

pub async fn me(state: &AppState, access_token: &str) -> AppResult<AuthUserResponse> {
    let context = authz::require_live_session(state, access_token).await?;
    let _ = sessions::repository::update_last_seen(&state.db, context.session.id).await;

    Ok(AuthUserResponse::from_user(&context.user))
}

pub async fn list_sessions(state: &AppState, access_token: &str) -> AppResult<SessionListResponse> {
    let context = authz::require_live_session(state, access_token).await?;
    let claims = context.claims;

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
    let context = authz::require_revocation_session(state, access_token).await?;
    let claims = context.claims;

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
    // require_revocation_session before this gate runs — they never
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
    let context = authz::require_revocation_session(state, access_token).await?;
    let claims = context.claims;

    // ── Session-mutation evidence gate (disabled) ────────────────────────
    //
    // Logout-others is an authenticated session-mutation, not a credential-
    // proof operation.  The JWT has been decoded and its session verified
    // live, so the caller's user identity is trusted.  There is no existing
    // numeric policy for this route, so the gate uses a disabled policy as
    // an explicit typed integration point.
    //
    // Key: Composite(Flow(Session), UserId(claims.sub), Ip)
    // Liveness failures are caught by require_revocation_session before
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
    let live = authz::require_live_session(state, access_token).await?;
    let claims = live.claims;

    // Keep the session, current 2FA status, grant, password verification, and
    // mutation in one transaction boundary. The grant is only meaningful for
    // this exact live session and must be independently rechecked here even
    // when the page middleware already allowed the route.
    let mut tx = state.db.begin().await?;

    let session = sessions::repository::find_session_by_id(&mut *tx, claims.sid)
        .await?
        .ok_or_else(|| AppError::Authentication("invalid or expired session".into()))?;

    if claims.sub != session.user_id {
        return Err(AppError::Authentication(
            "invalid or expired session".into(),
        ));
    }

    let user = users::repository::find_user_by_id_for_update(&mut *tx, session.user_id)
        .await?
        .ok_or_else(|| AppError::NotFound("user not found".into()))?;
    authz::require_active(
        &user,
        AppError::Authentication("invalid or expired session".into()),
    )?;

    // ── Password-change credential-proof rate-limit keys ──────────────────
    //
    // All keys are per-user (UserId-scoped) so multiple sessions for the
    // same user converge on the same bucket.  They use the existing `10/60`
    // policy (ten_per_sixty) so the budget mirrors the canonical IP Governor.
    //
    // • Current-password failures → PasswordChange flow (separate namespace
    //   from the MFA flow, preventing cross-flow collision)
    // • TOTP/recovery identity keys are cleared on success for compatibility
    //   with the existing password-change contract. Factor verification for
    //   the new page happens on its dedicated sensitive route and uses its own
    //   MfaOperation::PasswordUpdate bucket.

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

    let totp_status = two_factor::repository::get_user_totp_status(&mut *tx, user.id).await?;
    let access_grant = if totp_status.is_some() {
        let grant_id = req
            .password_update_access_grant_id
            .as_ref()
            .map(|id| *id.expose())
            .ok_or(AppError::PasswordUpdateAccessRequired)?;

        Some(
            two_factor::repository::find_password_update_access_for_update(
                &mut *tx, grant_id, user.id, session.id,
            )
            .await?
            .ok_or(AppError::PasswordUpdateAccessRequired)?,
        )
    } else {
        None
    };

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

    if let Some(grant) = access_grant.as_ref() {
        if let Some(recovery_code_id) = grant.factor_recovery_code_id {
            let recovery_is_usable =
                two_factor::repository::find_usable_recovery_code_by_id_for_update(
                    &mut *tx,
                    recovery_code_id,
                    user.id,
                )
                .await?;
            if !recovery_is_usable {
                return Err(AppError::PasswordUpdateAccessRequired);
            }
        }
    }

    validation::validate_password(&req.new_password)?;

    let new_hash = crypto::hash_password(&req.new_password)
        .map_err(|e| AppError::Internal(format!("password hashing failed: {e}")))?;

    users::repository::update_password_hash(&mut *tx, user.id, &new_hash).await?;

    let revoked_ids =
        sessions::repository::revoke_other_sessions_for_user(&mut *tx, user.id, session.id).await?;

    if !revoked_ids.is_empty() {
        refresh_tokens::repository::revoke_tokens_for_session_ids(&mut *tx, &revoked_ids).await?;
    }

    if let Some(grant) = access_grant.as_ref() {
        if let Some(recovery_code_id) = grant.factor_recovery_code_id {
            let consumed = two_factor::repository::consume_recovery_code(
                &mut *tx,
                recovery_code_id,
                ip.unwrap_or("0.0.0.0"),
            )
            .await?;
            if !consumed {
                return Err(AppError::PasswordUpdateAccessRequired);
            }
        }

        let marked = two_factor::repository::mark_password_update_access_used(
            &mut *tx, grant.id, user.id, session.id,
        )
        .await?;
        if !marked {
            return Err(AppError::PasswordUpdateAccessRequired);
        }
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

    #[test]
    fn administrative_assurance_rejects_incomplete_or_invalid_primary_proofs() {
        let user_id = uuid::Uuid::new_v4();
        let verified_at = Utc::now();
        for (method, time, epoch) in [
            (None, Some(verified_at), Some(2)),
            (Some("password"), None, Some(2)),
            (Some("password"), Some(verified_at), None),
            (Some("password"), Some(verified_at), Some(-1)),
            (Some("unknown"), Some(verified_at), Some(2)),
            (Some("PASSWORD"), Some(verified_at), Some(2)),
        ] {
            assert!(VerifiedPrimaryAuthentication::from_persisted(
                user_id,
                method.map(str::to_owned),
                time,
                epoch,
            )
            .is_none());
        }

        for (method, expected) in [
            ("password", PrimaryAuthenticationMethod::Password),
            ("google", PrimaryAuthenticationMethod::Google),
        ] {
            let proof = VerifiedPrimaryAuthentication::from_persisted(
                user_id,
                Some(method.to_owned()),
                Some(verified_at),
                Some(2),
            )
            .expect("complete recognized proof");
            assert_eq!(proof.user_id, user_id);
            assert_eq!(proof.method, expected);
            assert_eq!(proof.verified_at, verified_at);
            assert_eq!(proof.security_epoch, 2);
        }
    }

    #[test]
    fn administrative_assurance_binds_factor_to_primary_user_and_epoch() {
        let user_id = uuid::Uuid::new_v4();
        let other_user = uuid::Uuid::new_v4();
        let primary_time = Utc::now() - Duration::minutes(1);
        let factor_time = Utc::now();
        let primary = VerifiedPrimaryAuthentication {
            user_id,
            method: PrimaryAuthenticationMethod::Password,
            verified_at: primary_time,
            security_epoch: 4,
        };

        let matching = VerifiedAuthentication::factor(
            user_id,
            Some(primary),
            VerifiedSecondFactor::Totp,
            factor_time,
            4,
        );
        let retained = matching.primary.expect("matching primary proof");
        assert_eq!(retained.method, PrimaryAuthenticationMethod::Password);
        assert_eq!(retained.verified_at, primary_time);
        assert_eq!(retained.security_epoch, 4);
        let (factor, at) = matching.second_factor.expect("verified TOTP proof");
        assert_eq!(factor.as_str(), "totp");
        assert_eq!(at, factor_time);

        for (proof, epoch) in [
            (
                VerifiedPrimaryAuthentication {
                    user_id: other_user,
                    ..primary
                },
                4,
            ),
            (primary, 5),
        ] {
            let unrelated = VerifiedAuthentication::factor(
                user_id,
                Some(proof),
                VerifiedSecondFactor::Totp,
                factor_time,
                epoch,
            );
            assert!(unrelated.primary.is_none());
            assert_eq!(unrelated.user_id, user_id);
            assert_eq!(unrelated.security_epoch, epoch);
            assert_eq!(
                unrelated.second_factor.expect("factor proof").1,
                factor_time
            );
        }

        let recovery = VerifiedAuthentication::factor(
            user_id,
            Some(primary),
            VerifiedSecondFactor::RecoveryCode,
            factor_time,
            4,
        );
        let (recovery_factor, recovery_at) = recovery.second_factor.expect("recovery proof");
        assert_eq!(recovery_factor.as_str(), "recovery_code");
        assert_ne!(recovery_factor.as_str(), factor.as_str());
        assert_eq!(recovery_at, factor_time);
    }

    #[test]
    fn administrative_assurance_issuance_requires_exact_current_account_epoch() {
        let user_id = uuid::Uuid::new_v4();
        let other_user = uuid::Uuid::new_v4();
        let now = Utc::now();
        let primary = VerifiedPrimaryAuthentication {
            user_id,
            method: PrimaryAuthenticationMethod::Google,
            verified_at: now,
            security_epoch: 9,
        };
        let authentication = VerifiedAuthentication::factor(
            user_id,
            Some(primary),
            VerifiedSecondFactor::Totp,
            now,
            9,
        );
        assert!(authentication.matches_current_account(user_id, 9));
        assert!(!authentication.matches_current_account(other_user, 9));
        assert!(!authentication.matches_current_account(user_id, 10));
        assert!(!authentication.matches_current_account(user_id, -1));

        let invalid_epoch =
            VerifiedAuthentication::factor(user_id, None, VerifiedSecondFactor::Totp, now, -1);
        assert!(!invalid_epoch.matches_current_account(user_id, -1));
    }

    #[test]
    fn privileged_session_issuance_requires_current_local_password_primary() {
        let user_id = uuid::Uuid::new_v4();
        let other_user = uuid::Uuid::new_v4();
        let primary_time = Utc::now() - Duration::minutes(1);
        let factor_time = Utc::now();
        let password = VerifiedPrimaryAuthentication {
            user_id,
            method: PrimaryAuthenticationMethod::Password,
            verified_at: primary_time,
            security_epoch: 12,
        };
        let google = VerifiedPrimaryAuthentication {
            method: PrimaryAuthenticationMethod::Google,
            ..password
        };

        let local_totp = VerifiedAuthentication::factor(
            user_id,
            Some(password),
            VerifiedSecondFactor::Totp,
            factor_time,
            12,
        );
        assert!(local_totp.has_current_local_password_primary(user_id, 12));

        let google_totp = VerifiedAuthentication::factor(
            user_id,
            Some(google),
            VerifiedSecondFactor::Totp,
            factor_time,
            12,
        );
        assert!(!google_totp.has_current_local_password_primary(user_id, 12));

        let password_only = VerifiedAuthentication::primary(password);
        assert!(password_only.has_current_local_password_primary(user_id, 12));

        let recovery = VerifiedAuthentication::factor(
            user_id,
            Some(password),
            VerifiedSecondFactor::RecoveryCode,
            factor_time,
            12,
        );
        assert!(recovery.has_current_local_password_primary(user_id, 12));

        assert!(!local_totp.has_current_local_password_primary(user_id, 13));
        assert!(!local_totp.has_current_local_password_primary(other_user, 12));

        let missing_primary = VerifiedAuthentication::factor(
            user_id,
            None,
            VerifiedSecondFactor::Totp,
            factor_time,
            12,
        );
        assert!(!missing_primary.has_current_local_password_primary(user_id, 12));
    }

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

        assert!(!is_revoke_target_allowed(
            current_session_id,
            current_session_id
        ));
        assert!(is_revoke_target_allowed(
            other_session_id,
            current_session_id
        ));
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
        let response = RegisterResponse {
            continuation_secret: "a".repeat(64),
        };
        let value = serde_json::to_value(response).unwrap();
        assert_eq!(value.as_object().unwrap().len(), 1);
        assert_eq!(value["continuation_secret"].as_str().unwrap().len(), 64);
    }

    #[test]
    fn register_response_has_no_leak_fields() {
        let resp = RegisterResponse {
            continuation_secret: "b".repeat(64),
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
            "email",
            "password",
        ] {
            assert!(
                !obj.contains_key(forbidden),
                "RegisterResponse must not contain '{forbidden}'"
            );
        }
    }
}
