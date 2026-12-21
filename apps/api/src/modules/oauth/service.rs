use axum::response::Redirect;
use chrono::{Duration, Utc};
use oauth2::{
    AuthorizationCode, PkceCodeChallenge, PkceCodeVerifier, TokenResponse as OAuth2TokenResponse,
};
use openidconnect::TokenResponse as OidcTokenResponse;
use rand::distributions::Alphanumeric;
use rand::rngs::OsRng;
use rand::Rng;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::future::Future;
use std::time::Instant;
use uuid::Uuid;

use crate::common::authz;
use crate::common::crypto::totp::{decrypt_totp_secret, encrypt_totp_secret, parse_totp_key_hex};
use crate::common::errors::{AppError, AppResult};
use crate::common::rate_limit::{RateLimitFlow, RateLimitKey, RateLimitPolicy};
use crate::modules::auth::{
    dto::AuthUserResponse,
    service::{PrimaryAuthenticationMethod, VerifiedAuthentication, VerifiedPrimaryAuthentication},
};
use crate::modules::{oauth_accounts, rbac, security_events, users};
use crate::AppState;

use super::dto::{GoogleUserInfo, OAuthCallbackResponse};
use super::oidc;

const OAUTH_STATE_LEN: usize = 32;
const OAUTH_BROWSER_PROOF_LEN: usize = 43;
const STATE_TTL_MINUTES: i64 = 10;

#[derive(Clone, Copy)]
struct GoogleOAuthEndpoints<'a> {
    userinfo_url: &'a str,
}

const OAUTH_PKCE_ERROR: &str = "OAuth PKCE verifier unavailable";

async fn require_ordinary_user_google_role<'e>(
    executor: impl sqlx::Executor<'e, Database = sqlx::Postgres>,
    user_id: Uuid,
) -> AppResult<()> {
    let role = rbac::repository::find_effective_role(executor, user_id)
        .await?
        .ok_or_else(|| AppError::Authentication("invalid credentials".into()))?;
    if google_login_role_allowed(role) {
        Ok(())
    } else {
        Err(AppError::Authentication("invalid credentials".into()))
    }
}

fn google_login_role_allowed(role: rbac::policy::EffectiveRole) -> bool {
    role == rbac::policy::EffectiveRole::User
}

/// Read only a lookup hint; the provider verifier remains the sole authority
fn untrusted_subject_hint(id_token: &str) -> Option<String> {
    #[derive(serde::Deserialize)]
    struct SubjectHint {
        sub: String,
    }

    if id_token.len() > 16_384 {
        return None;
    }
    let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::RS256);
    validation.insecure_disable_signature_validation();
    validation.required_spec_claims.clear();
    validation.validate_exp = false;
    validation.validate_aud = false;
    jsonwebtoken::decode::<SubjectHint>(
        id_token,
        &jsonwebtoken::DecodingKey::from_secret(&[]),
        &validation,
    )
    .ok()
    .map(|token| token.claims.sub)
    .filter(|subject| !subject.is_empty() && subject.len() <= 255)
}

fn emit_timing(correlation_id: Option<&str>, span: &'static str, start: Instant) {
    let dur = start.elapsed();
    tracing::info!(
        target: "oauth",
        correlation_id = correlation_id.unwrap_or("none"),
        span,
        duration_us = dur.as_micros(),
        "timing",
    );
}

pub(crate) fn generate_oauth_state() -> (String, String, String) {
    let raw_state: String = OsRng
        .sample_iter(&Alphanumeric)
        .take(OAUTH_STATE_LEN)
        .map(char::from)
        .collect();

    let nonce: String = OsRng
        .sample_iter(&Alphanumeric)
        .take(32)
        .map(char::from)
        .collect();

    let state_hash = hex::encode(Sha256::digest(raw_state.as_bytes()));

    (raw_state, state_hash, nonce)
}

pub(crate) fn validate_pkce_verifier(verifier: &str) -> bool {
    (43..=128).contains(&verifier.len())
        && verifier
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~'))
}

fn resolve_oauth_encryption_key(state: &AppState) -> AppResult<Vec<u8>> {
    parse_totp_key_hex(&state.config.totp_encryption_key)
        .map_err(|_| AppError::Internal(OAUTH_PKCE_ERROR.into()))
}

pub(crate) fn encrypt_pkce_verifier(
    state: &AppState,
    verifier: &PkceCodeVerifier,
) -> AppResult<String> {
    let key = resolve_oauth_encryption_key(state)?;
    encrypt_totp_secret(&key, verifier.secret().as_bytes())
        .map_err(|_| AppError::Internal(OAUTH_PKCE_ERROR.into()))
}

pub(crate) fn decrypt_pkce_verifier(
    state: &AppState,
    encrypted_verifier: &str,
) -> AppResult<PkceCodeVerifier> {
    if encrypted_verifier.is_empty() {
        return Err(AppError::Internal(OAUTH_PKCE_ERROR.into()));
    }

    let key = resolve_oauth_encryption_key(state)?;
    let verifier_bytes = decrypt_totp_secret(&key, encrypted_verifier)
        .map_err(|_| AppError::Internal(OAUTH_PKCE_ERROR.into()))?;
    let verifier = String::from_utf8(verifier_bytes)
        .map_err(|_| AppError::Internal(OAUTH_PKCE_ERROR.into()))?;

    if !validate_pkce_verifier(&verifier) {
        return Err(AppError::Internal(OAUTH_PKCE_ERROR.into()));
    }

    Ok(PkceCodeVerifier::new(verifier))
}

pub(crate) fn hash_oauth_browser_proof(browser_proof: &str) -> String {
    hex::encode(Sha256::digest(browser_proof.as_bytes()))
}

pub(crate) fn validate_oauth_browser_proof(browser_proof: &str) -> AppResult<()> {
    if browser_proof.len() == OAUTH_BROWSER_PROOF_LEN
        && browser_proof
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return Ok(());
    }

    Err(AppError::Validation("OAuth browser proof mismatch".into()))
}

pub async fn initiate_google_oauth(state: &AppState, browser_proof: &str) -> AppResult<Redirect> {
    if !state.config.google_oauth_enabled {
        return Err(AppError::Validation("Google OAuth is not enabled".into()));
    }

    validate_oauth_browser_proof(browser_proof)?;

    let (raw_state, state_hash, nonce) = generate_oauth_state();
    let (pkce_challenge, pkce_verifier) = PkceCodeChallenge::new_random_sha256();
    let pkce_verifier_encrypted = encrypt_pkce_verifier(state, &pkce_verifier)?;
    let browser_proof_hash = hash_oauth_browser_proof(browser_proof);

    super::repository::create_oauth_state(
        &state.db,
        &state_hash,
        &browser_proof_hash,
        &nonce,
        &pkce_verifier_encrypted,
        Utc::now() + Duration::minutes(STATE_TTL_MINUTES),
    )
    .await?;

    let provider = state
        .google_oidc
        .as_ref()
        .ok_or_else(|| AppError::Internal("trusted Google OIDC provider is unavailable".into()))?;
    let auth_url = provider
        .authorization_url(raw_state, nonce, pkce_challenge)
        .await?;

    if let Err(_e) = security_events::repository::create_security_event(
        &state.db,
        None,
        None,
        "auth.oauth.google.initiated",
        None,
        None,
        json!({}),
    )
    .await
    {
        tracing::warn!("failed to write security event (auth.oauth.google.initiated)");
    }

    Ok(Redirect::to(auth_url.as_str()))
}

pub async fn handle_google_callback(
    state: &AppState,
    code: String,
    raw_state: String,
    browser_proof: &str,
    correlation_id: Option<String>,
    ip_address: Option<&str>,
    user_agent: Option<&str>,
) -> AppResult<OAuthCallbackResponse> {
    let userinfo_url = state
        .google_oidc
        .as_ref()
        .map(|provider| provider.userinfo_url().to_owned())
        .unwrap_or_else(|| oidc::GOOGLE_USERINFO_URL.to_string());
    handle_google_callback_with_endpoints(
        state,
        code,
        raw_state,
        browser_proof,
        correlation_id,
        ip_address,
        user_agent,
        GoogleOAuthEndpoints {
            userinfo_url: &userinfo_url,
        },
    )
    .await
}

async fn handle_google_callback_with_endpoints(
    state: &AppState,
    code: String,
    raw_state: String,
    browser_proof: &str,
    correlation_id: Option<String>,
    ip_address: Option<&str>,
    user_agent: Option<&str>,
    endpoints: GoogleOAuthEndpoints<'_>,
) -> AppResult<OAuthCallbackResponse> {
    handle_google_callback_with_endpoints_inner(
        state,
        code,
        raw_state,
        browser_proof,
        correlation_id,
        ip_address,
        user_agent,
        endpoints,
        || async { Ok::<(), AppError>(()) },
    )
    .await
}

async fn handle_google_callback_with_endpoints_inner<F, Fut>(
    state: &AppState,
    code: String,
    raw_state: String,
    browser_proof: &str,
    correlation_id: Option<String>,
    ip_address: Option<&str>,
    user_agent: Option<&str>,
    endpoints: GoogleOAuthEndpoints<'_>,
    after_ordinary_role_check: F,
) -> AppResult<OAuthCallbackResponse>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = AppResult<()>>,
{
    if !state.config.google_oauth_enabled {
        return Err(AppError::Validation("Google OAuth is not enabled".into()));
    }

    let cid = correlation_id.as_deref();
    let _cb_start = Instant::now();

    if let Err(_e) = security_events::repository::create_security_event(
        &state.db,
        None,
        None,
        "auth.oauth.google.callback_received",
        ip_address,
        user_agent,
        json!({
            "ip_address": ip_address,
            "user_agent": user_agent,
        }),
    )
    .await
    {
        tracing::warn!("failed to write security event (auth.oauth.google.callback_received)");
    }

    let t_state = Instant::now();
    let stored_state =
        consume_google_oauth_state(state, &raw_state, browser_proof, ip_address, user_agent)
            .await?;
    emit_timing(cid, "oauth.callback.state_lookup", t_state);

    // ── OAuth state-linked identity bucket (independent of IP Governor) ─────────
    // Key: Composite(Flow(OAuth), ChallengeId(stored_state.id))
    // Only provider-exchange, userinfo, email-verification, and account-linking
    // failures after safe state resolution increment this bucket. Success clears
    // it. Malformed query, missing code, disabled provider, invalid/expired/
    // replayed state, DB errors, 2FA challenge errors, and session/token errors
    // leave it untouched.
    let oauth_state_key = RateLimitKey::Composite(Box::new([
        RateLimitKey::Flow(RateLimitFlow::OAuth),
        RateLimitKey::ChallengeId(stored_state.id),
    ]));
    let oauth_failure_policy = RateLimitPolicy::ten_per_sixty();

    let t_code = Instant::now();
    let provider = state
        .google_oidc
        .as_ref()
        .ok_or_else(|| AppError::Internal("trusted Google OIDC provider is unavailable".into()))?;
    let pkce_verifier = decrypt_pkce_verifier(state, &stored_state.pkce_verifier_encrypted)?;

    let token_response = provider
        .exchange_code(AuthorizationCode::new(code), pkce_verifier)
        .await
        .map_err(|error| {
            let _ = state.rate_limiter.check_and_increment(
                &oauth_state_key,
                &oauth_failure_policy,
                Instant::now(),
            );
            error
        })?;
    emit_timing(cid, "oauth.callback.code_exchange", t_code);

    let id_token = OidcTokenResponse::id_token(&token_response).ok_or_else(|| {
        let _ = state.rate_limiter.check_and_increment(
            &oauth_state_key,
            &oauth_failure_policy,
            Instant::now(),
        );
        AppError::Internal("Google token response did not include an ID token".into())
    })?;
    let access_token = OAuth2TokenResponse::access_token(&token_response);

    // The unverified subject is only a read-only hint for an epoch snapshot
    // It cannot establish identity until the normal OIDC verifier accepts it
    let linked_candidate: Option<(String, Uuid, i64)> =
        if let Some(hint) = untrusted_subject_hint(&id_token.to_string()) {
            let candidate: Option<(Uuid, i64)> = sqlx::query_as(
                "SELECT u.id, u.administrative_security_epoch FROM oauth_accounts oa \
                 JOIN users u ON u.id = oa.user_id \
                 WHERE oa.provider = 'google' AND oa.provider_account_id = $1",
            )
            .bind(&hint)
            .fetch_optional(&state.db)
            .await?;
            candidate.map(|(user_id, epoch)| (hint, user_id, epoch))
        } else {
            None
        };

    let id_token_subject = provider
        .verify_id_token(id_token, access_token, &stored_state.nonce)
        .await
        .map_err(|error| {
            tracing::warn!(
                target: "oauth",
                correlation_id = cid.unwrap_or("none"),
                validation = error.category(),
                "Google ID-token validation failed",
            );
            let _ = state.rate_limiter.check_and_increment(
                &oauth_state_key,
                &oauth_failure_policy,
                Instant::now(),
            );
            AppError::Internal("Google ID-token validation failed".into())
        })?;

    let access_token_secret = access_token.secret();

    let t_info = Instant::now();
    let userinfo_response = provider
        .http_client()
        .get(endpoints.userinfo_url)
        .bearer_auth(access_token_secret)
        .send()
        .await
        .map_err(|e| {
            let _ = state.rate_limiter.check_and_increment(
                &oauth_state_key,
                &oauth_failure_policy,
                Instant::now(),
            );
            AppError::Internal(format!("failed to fetch Google userinfo: {e}"))
        })?;

    let status = userinfo_response.status();
    if !status.is_success() {
        let _ = state.rate_limiter.check_and_increment(
            &oauth_state_key,
            &oauth_failure_policy,
            Instant::now(),
        );
        return Err(AppError::Internal(format!(
            "Google userinfo request failed with status {}",
            status
        )));
    }

    let userinfo: GoogleUserInfo = userinfo_response.json().await.map_err(|e| {
        let _ = state.rate_limiter.check_and_increment(
            &oauth_state_key,
            &oauth_failure_policy,
            Instant::now(),
        );
        AppError::Internal(format!("failed to parse Google userinfo response: {e}"))
    })?;
    emit_timing(cid, "oauth.callback.userinfo", t_info);

    if id_token_subject != userinfo.sub {
        let _ = state.rate_limiter.check_and_increment(
            &oauth_state_key,
            &oauth_failure_policy,
            Instant::now(),
        );
        return Err(AppError::Internal(
            "Google ID-token and UserInfo subjects do not match".into(),
        ));
    }

    if !userinfo.email_verified {
        if let Err(_e) = security_events::repository::create_security_event(
            &state.db,
            None,
            None,
            "auth.oauth.google.email_not_verified",
            ip_address,
            user_agent,
            json!({
                "ip_address": ip_address,
                "user_agent": user_agent,
            }),
        )
        .await
        {
            tracing::warn!("failed to write security event (auth.oauth.google.email_not_verified)");
        }

        let _ = state.rate_limiter.check_and_increment(
            &oauth_state_key,
            &oauth_failure_policy,
            Instant::now(),
        );

        return Err(AppError::Validation(
            "Google email is not verified — cannot link account".into(),
        ));
    }

    let primary_verified_at = Utc::now();
    let t_user = Instant::now();
    let (user, account_action) = link_or_create_user(&state.db, &userinfo, ip_address, user_agent)
        .await
        .inspect_err(|e| {
            // Provider link failure: account exists with a password (hybrid).
            // Only Conflict (hybrid-account) counts against this OAuth state;
            // DB errors and internal errors pass through without increment.
            if matches!(&e, AppError::Conflict(_)) {
                let _ = state.rate_limiter.check_and_increment(
                    &oauth_state_key,
                    &oauth_failure_policy,
                    Instant::now(),
                );
            }
        })?;
    // Check the persisted effective role before creating a provider-backed
    // challenge. Session issuance repeats this check while holding the user
    // row lock to close a concurrent role-change race.
    require_ordinary_user_google_role(&state.db, user.id).await?;
    // The account lookup/linking path also checks before any existing-account
    // update. Keep this final pre-challenge gate so a status change between
    // lookup and this point cannot create a challenge or session.
    authz::require_authentication_eligibility(&user)?;
    after_ordinary_role_check().await?;
    // Linking adds a credential after the provider proof and advances the epoch
    let primary = match account_action {
        "existing_linked" => linked_candidate
            .filter(|(hint, user_id, _)| hint == &id_token_subject && *user_id == user.id)
            .map(
                |(_, user_id, security_epoch)| VerifiedPrimaryAuthentication {
                    user_id,
                    method: PrimaryAuthenticationMethod::Google,
                    verified_at: primary_verified_at,
                    security_epoch,
                },
            ),
        "new_account" => Some(VerifiedPrimaryAuthentication::from_user(
            &user,
            PrimaryAuthenticationMethod::Google,
            primary_verified_at,
        )),
        _ => None,
    };
    tracing::info!(
        target: "oauth",
        correlation_id = cid.unwrap_or("none"),
        span = "oauth.callback.user_linking",
        duration_us = t_user.elapsed().as_micros(),
        account_action,
        "timing",
    );

    // ── 2FA gate — if TOTP is enabled, issue a step-up challenge instead of a session. ──
    let t_totp = Instant::now();
    let totp_status =
        crate::modules::two_factor::repository::get_user_totp_status(&state.db, user.id).await?;
    let totp_enabled = totp_status.is_some();
    tracing::info!(
        target: "oauth",
        correlation_id = cid.unwrap_or("none"),
        span = "oauth.callback.totp_check",
        duration_us = t_totp.elapsed().as_micros(),
        totp_enabled,
        "timing",
    );
    if totp_status.is_some() {
        let (challenge_id, challenge_type) =
            crate::modules::two_factor::service::create_login_challenge_with_primary(
                state,
                user.id,
                crate::modules::two_factor::service::LoginChallengeMethod::Google,
                primary.as_ref(),
                ip_address,
                user_agent,
            )
            .await?;

        let user_resp = AuthUserResponse::from_user(&user);

        emit_timing(cid, "oauth.callback.total", _cb_start);

        // OAuth success: clear only the matching state-linked identity failure bucket.
        state.rate_limiter.clear_key(&oauth_state_key);

        return Ok(OAuthCallbackResponse {
            user: user_resp,
            session: None,
            tokens: None,
            challenge_token: Some(challenge_id),
            challenge_type: Some(challenge_type),
        });
    }
    // ── end 2FA gate ──

    let t_session = Instant::now();
    let issued = crate::modules::auth::service::issue_session_and_tokens(
        state,
        &user,
        primary.map(VerifiedAuthentication::primary),
        ip_address,
        user_agent,
    )
    .await?;
    let session_id = issued
        .session
        .as_ref()
        .map(|session| session.id)
        .ok_or_else(|| AppError::Internal("session issuance returned no session".into()))?;
    emit_timing(cid, "oauth.callback.session_create", t_session);
    emit_timing(cid, "oauth.callback.tokens_create", t_session);

    let t_se = Instant::now();
    if let Err(_e) = security_events::repository::create_security_event(
        &state.db,
        Some(user.id),
        Some(session_id),
        "auth.oauth.google.success",
        ip_address,
        user_agent,
        json!({
            "ip_address": ip_address,
            "user_agent": user_agent,
        }),
    )
    .await
    {
        tracing::warn!("failed to write security event (auth.oauth.google.success)");
    }
    emit_timing(cid, "oauth.callback.security_event", t_se);

    tracing::info!(
        target: "oauth",
        correlation_id = cid.unwrap_or("none"),
        span = "oauth.callback.total",
        duration_us = _cb_start.elapsed().as_micros(),
        account_action,
        "timing",
    );

    // OAuth success: clear only the matching state-linked identity failure bucket.
    state.rate_limiter.clear_key(&oauth_state_key);

    Ok(OAuthCallbackResponse {
        user: issued.user,
        session: issued.session,
        tokens: issued.tokens,
        challenge_token: issued.challenge_token,
        challenge_type: issued.challenge_type,
    })
}

/// Atomically consumes the exact state/proof pair before any provider
/// exchange. Provider-error callbacks use the same operation so a completed
/// attempt cannot be replayed through a cancellation branch.
pub async fn consume_google_oauth_state(
    state: &AppState,
    raw_state: &str,
    browser_proof: &str,
    ip_address: Option<&str>,
    user_agent: Option<&str>,
) -> AppResult<super::repository::OAuthStateRow> {
    if validate_oauth_browser_proof(browser_proof).is_err() {
        return Err(AppError::Validation("OAuth state mismatch".into()));
    }

    let state_hash = hex::encode(Sha256::digest(raw_state.as_bytes()));
    let browser_proof_hash = hash_oauth_browser_proof(browser_proof);
    let stored_state =
        super::repository::consume_valid_oauth_state(&state.db, &state_hash, &browser_proof_hash)
            .await?;

    match stored_state {
        Some(stored_state) => Ok(stored_state),
        None => {
            if let Err(_e) = security_events::repository::create_security_event(
                &state.db,
                None,
                None,
                "auth.oauth.google.state_mismatch",
                ip_address,
                user_agent,
                json!({
                    "ip_address": ip_address,
                    "user_agent": user_agent,
                }),
            )
            .await
            {
                tracing::warn!("failed to write security event (auth.oauth.google.state_mismatch)");
            }

            Err(AppError::Validation("OAuth state mismatch".into()))
        }
    }
}

async fn link_or_create_user(
    pool: &sqlx::PgPool,
    userinfo: &GoogleUserInfo,
    ip_address: Option<&str>,
    user_agent: Option<&str>,
) -> AppResult<(users::repository::UserRow, &'static str)> {
    let provider_first_name = provider_name_part(userinfo.given_name.as_deref());
    let provider_last_name = provider_name_part(userinfo.family_name.as_deref());

    // Existing-account link and auto-verification mutations are kept behind
    // the same row lock as the status decision. A concurrent status change
    // therefore cannot turn a non-active account into an OAuth-linked one.
    let mut tx = pool.begin().await?;
    let existing_oauth = oauth_accounts::repository::find_by_provider_and_account_id(
        &mut *tx,
        "google",
        &userinfo.sub,
    )
    .await?;

    if let Some(oauth_account) = existing_oauth {
        let mut user =
            users::repository::find_user_by_id_for_update(&mut *tx, oauth_account.user_id)
                .await?
                .ok_or_else(|| {
                    AppError::Internal("oauth account references non-existent user".into())
                })?;
        authz::require_authentication_eligibility(&user)?;
        require_ordinary_user_google_role(&mut *tx, user.id).await?;
        if (user.first_name.is_none() && provider_first_name.is_some())
            || (user.last_name.is_none() && provider_last_name.is_some())
        {
            user = users::repository::fill_missing_user_name_parts(
                &mut *tx,
                user.id,
                provider_first_name.as_deref(),
                provider_last_name.as_deref(),
            )
            .await?;
        }
        if user.email_verified_at.is_none() {
            sqlx::query(
                "UPDATE users SET email_verified_at = NOW() \
                 WHERE id = $1 AND email_verified_at IS NULL",
            )
            .bind(user.id)
            .execute(&mut *tx)
            .await?;
            let user = users::repository::find_user_by_id(&mut *tx, oauth_account.user_id)
                .await?
                .ok_or_else(|| AppError::Internal("user vanished after UPDATE".into()))?;
            tx.commit().await?;
            return Ok((user, "existing_linked"));
        }
        tx.commit().await?;
        return Ok((user, "existing_linked"));
    }

    let existing_user = users::repository::find_user_by_email(&mut *tx, &userinfo.email).await?;

    if let Some(user) = existing_user {
        let mut user = users::repository::find_user_by_id_for_update(&mut *tx, user.id)
            .await?
            .ok_or_else(|| AppError::Internal("oauth account user disappeared".into()))?;
        authz::require_authentication_eligibility(&user)?;
        require_ordinary_user_google_role(&mut *tx, user.id).await?;
        // An account with this email already exists but has no OAuth link for this
        // Google sub. If the account has a local password, do NOT link OAuth — that
        // would create a hybrid account. The user must sign in with their password.
        if user.password_hash.is_some() {
            return Err(AppError::Conflict(
                "An account with this email already exists. Please sign in with your password."
                    .into(),
            ));
        }

        if (user.first_name.is_none() && provider_first_name.is_some())
            || (user.last_name.is_none() && provider_last_name.is_some())
        {
            user = users::repository::fill_missing_user_name_parts(
                &mut *tx,
                user.id,
                provider_first_name.as_deref(),
                provider_last_name.as_deref(),
            )
            .await?;
        }

        // Existing Google-only account without an oauth_accounts row (should not
        // happen in practice, but handle gracefully for data consistency).
        if user.email_verified_at.is_none() {
            sqlx::query(
                "UPDATE users SET email_verified_at = NOW() \
                 WHERE id = $1 AND email_verified_at IS NULL",
            )
            .bind(user.id)
            .execute(&mut *tx)
            .await?;
        }
        let _ = oauth_accounts::repository::create_oauth_account(
            &mut *tx,
            user.id,
            "google",
            &userinfo.sub,
            Some(&userinfo.email),
            Some(userinfo.email_verified),
        )
        .await?;

        // Adding a provider identity changes credential authority for this account
        sqlx::query(
            "UPDATE users SET administrative_security_epoch = administrative_security_epoch + 1 WHERE id = $1",
        )
        .bind(user.id)
        .execute(&mut *tx)
        .await?;

        let user = users::repository::find_user_by_id(&mut *tx, user.id)
            .await?
            .ok_or_else(|| AppError::Internal("user vanished after create_oauth_account".into()))?;
        tx.commit().await?;
        return Ok((user, "existing_unlinked"));
    }

    // New users are inserted active by create_oauth_user. The transaction is
    // only needed for existing-account mutations above; do not hold it across
    // the new-account insert and provider-link operation.
    drop(tx);

    let user = create_oauth_user(
        pool,
        &userinfo.email,
        userinfo.name.as_deref(),
        provider_first_name.as_deref(),
        provider_last_name.as_deref(),
    )
    .await?;

    oauth_accounts::repository::create_oauth_account(
        pool,
        user.id,
        "google",
        &userinfo.sub,
        Some(&userinfo.email),
        Some(userinfo.email_verified),
    )
    .await?;

    if let Err(_e) = security_events::repository::create_security_event(
        pool,
        Some(user.id),
        None,
        "auth.oauth.google.account_created",
        ip_address,
        user_agent,
        json!({
            "ip_address": ip_address,
            "user_agent": user_agent,
        }),
    )
    .await
    {
        tracing::warn!("failed to write security event (auth.oauth.google.account_created)");
    }

    Ok((user, "new_account"))
}

async fn create_oauth_user(
    pool: &sqlx::PgPool,
    email: &str,
    name: Option<&str>,
    first_name: Option<&str>,
    last_name: Option<&str>,
) -> AppResult<users::repository::UserRow> {
    sqlx::query_as::<_, users::repository::UserRow>(
        "INSERT INTO users (id, email, password_hash, name, first_name, last_name, status, email_verified_at, role) \
         VALUES ($1, $2, NULL, $3, $4, $5, 'active', NOW(), 'user') \
         RETURNING id, email, email_verified_at, password_hash, name, first_name, last_name, status, role, administrative_security_epoch, created_at, updated_at",
    )
    .bind(Uuid::new_v4())
    .bind(email)
    .bind(name)
    .bind(first_name)
    .bind(last_name)
    .fetch_one(pool)
    .await
    .map_err(|err| match &err {
        sqlx::Error::Database(db_err)
            if db_err
                .constraint()
                .is_some_and(|c| c.contains("email")) =>
        {
            AppError::Conflict("email already in use".into())
        }
        _ => AppError::from(err),
    })
}

fn provider_name_part(value: Option<&str>) -> Option<String> {
    let value = value?.trim();
    if value.is_empty()
        || value.chars().count() > crate::common::validation::NAME_PART_MAX_CODE_POINTS
    {
        return None;
    }
    Some(value.to_string())
}

#[cfg(test)]
#[path = "../../../tests/support/auth_closure.rs"]
mod auth_closure;

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::modules::auth::service::VerifiedSecondFactor;
    use axum::extract::State as AxumState;
    use axum::response::IntoResponse;
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use oauth2::CsrfToken;
    use openidconnect::core::{
        CoreIdToken, CoreIdTokenClaims, CoreJsonWebKeySet, CoreJwsSigningAlgorithm,
        CoreRsaPrivateSigningKey,
    };
    use openidconnect::{
        AccessToken, AccessTokenHash, Audience, EmptyAdditionalClaims, IssuerUrl, JsonWebKeyId,
        Nonce, PrivateSigningKey, StandardClaims, SubjectIdentifier,
    };
    use serde_json::json;
    use std::str::FromStr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;
    use tokio::sync::oneshot;
    use tokio::task::JoinHandle;

    struct CallbackRoleCheckGate {
        entered: Mutex<Option<oneshot::Sender<()>>>,
        entered_receiver: Mutex<Option<oneshot::Receiver<()>>>,
        release: Mutex<Option<oneshot::Sender<()>>>,
        release_receiver: Mutex<Option<oneshot::Receiver<()>>>,
    }

    impl CallbackRoleCheckGate {
        fn new() -> Self {
            let (entered, entered_receiver) = oneshot::channel();
            let (release, release_receiver) = oneshot::channel();
            Self {
                entered: Mutex::new(Some(entered)),
                entered_receiver: Mutex::new(Some(entered_receiver)),
                release: Mutex::new(Some(release)),
                release_receiver: Mutex::new(Some(release_receiver)),
            }
        }

        async fn wait_until_entered(&self) -> AppResult<()> {
            let receiver = self
                .entered_receiver
                .lock()
                .expect("callback role-check gate observer lock")
                .take()
                .ok_or_else(|| AppError::Internal("callback role-check gate was reused".into()))?;
            tokio::time::timeout(std::time::Duration::from_secs(8), receiver)
                .await
                .map_err(|_| AppError::Internal("callback role-check gate timed out".into()))?
                .map_err(|_| AppError::Internal("callback role-check gate was dropped".into()))
        }

        fn release(&self) -> AppResult<()> {
            let sender = self
                .release
                .lock()
                .expect("callback role-check gate release lock")
                .take()
                .ok_or_else(|| {
                    AppError::Internal("callback role-check gate was released".into())
                })?;
            sender
                .send(())
                .map_err(|_| AppError::Internal("callback no longer waits at role check".into()))
        }

        async fn wait_after_role_check(&self) -> AppResult<()> {
            let entered = self
                .entered
                .lock()
                .expect("callback role-check gate signal lock")
                .take()
                .ok_or_else(|| AppError::Internal("callback role-check gate was reused".into()))?;
            let release = self
                .release_receiver
                .lock()
                .expect("callback role-check gate waiter lock")
                .take()
                .ok_or_else(|| AppError::Internal("callback role-check gate was reused".into()))?;
            entered.send(()).map_err(|_| {
                AppError::Internal("callback role-check observer was dropped".into())
            })?;
            tokio::time::timeout(std::time::Duration::from_secs(8), release)
                .await
                .map_err(|_| AppError::Internal("callback role-check release timed out".into()))?
                .map_err(|_| AppError::Internal("callback role-check release was dropped".into()))
        }
    }

    const TEST_TOTP_KEY_HEX: &str =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const TEST_RSA_KEY_ID: &str = "oauth-test-key-1";
    const TEST_RSA_PRIVATE_KEY: &str = "-----BEGIN RSA PRIVATE KEY-----\n\
         MIIEowIBAAKCAQEAn4EPtAOCc9AlkeQHPzHStgAbgs7bTZLwUBZdR8/KuKPEHLd4\n\
         rHVTeT+O+XV2jRojdNhxJWTDvNd7nqQ0VEiZQHz/AJmSCpMaJMRBSFKrKb2wqVwG\n\
         U/NsYOYL+QtiWN2lbzcEe6XC0dApr5ydQLrHqkHHig3RBordaZ6Aj+oBHqFEHYpP\n\
         e7Tpe+OfVfHd1E6cS6M1FZcD1NNLYD5lFHpPI9bTwJlsde3uhGqC0ZCuEHg8lhzw\n\
         OHrtIQbS0FVbb9k3+tVTU4fg/3L/vniUFAKwuCLqKnS2BYwdq/mzSnbLY7h/qixo\n\
         R7jig3//kRhuaxwUkRz5iaiQkqgc5gHdrNP5zwIDAQABAoIBAG1lAvQfhBUSKPJK\n\
         Rn4dGbshj7zDSr2FjbQf4pIh/ZNtHk/jtavyO/HomZKV8V0NFExLNi7DUUvvLiW7\n\
         0PgNYq5MDEjJCtSd10xoHa4QpLvYEZXWO7DQPwCmRofkOutf+NqyDS0QnvFvp2d+\n\
         Lov6jn5C5yvUFgw6qWiLAPmzMFlkgxbtjFAWMJB0zBMy2BqjntOJ6KnqtYRMQUxw\n\
         TgXZDF4rhYVKtQVOpfg6hIlsaoPNrF7dofizJ099OOgDmCaEYqM++bUlEHxgrIVk\n\
         wZz+bg43dfJCocr9O5YX0iXaz3TOT5cpdtYbBX+C/5hwrqBWru4HbD3xz8cY1TnD\n\
         qQa0M8ECgYEA3Slxg/DwTXJcb6095RoXygQCAZ5RnAvZlno1yhHtnUex/fp7AZ/9\n\
         nRaO7HX/+SFfGQeutao2TDjDAWU4Vupk8rw9JR0AzZ0N2fvuIAmr/WCsmGpeNqQn\n\
         ev1T7IyEsnh8UMt+n5CafhkikzhEsrmndH6LxOrvRJlsPp6Zv8bUq0kCgYEAuKE2\n\
         dh+cTf6ERF4k4e/jy78GfPYUIaUyoSSJuBzp3Cubk3OCqs6grT8bR/cu0Dm1MZwW\n\
         mtdqDyI95HrUeq3MP15vMMON8lHTeZu2lmKvwqW7anV5UzhM1iZ7z4yMkuUwFWoB\n\
         vyY898EXvRD+hdqRxHlSqAZ192zB3pVFJ0s7pFcCgYAHw9W9eS8muPYv4ZhDu/fL\n\
         2vorDmD1JqFcHCxZTOnX1NWWAj5hXzmrU0hvWvFC0P4ixddHf5Nqd6+5E9G3k4E5\n\
         2IwZCnylu3bqCWNh8pT8T3Gf5FQsfPT5530T2BcsoPhUaeCnP499D+rb2mTnFYeg\n\
         mnTT1B/Ue8KGLFFfn16GKQKBgAiw5gxnbocpXPaO6/OKxFFZ+6c0OjxfN2PogWce\n\
         TU/k6ZzmShdaRKwDFXisxRJeNQ5Rx6qgS0jNFtbDhW8E8WFmQ5urCOqIOYk28EBi\n\
         At4JySm4v+5P7yYBh8B8YD2l9j57z/s8hJAxEbn/q8uHP2ddQqvQKgtsni+pHSk9\n\
         XGBfAoGBANz4qr10DdM8DHhPrAb2YItvPVz/VwkBd1Vqj8zCpyIEKe/07oKOvjWQ\n\
         SgkLDH9x2hBgY01SbP43CvPk0V72invu2TGkI/FXwXWJLLG7tDSgw4YyfhrYrHmg\n\
         1Vre3XB9HH8MYBVB6UIexaAq4xSeoemRKTBesZro7OKjKT8/GmiO\n\
         -----END RSA PRIVATE KEY-----";

    #[derive(Clone, Copy)]
    pub(crate) enum TestAtHash {
        Absent,
        Valid,
        Invalid,
    }

    async fn test_pool() -> sqlx::PgPool {
        assert_eq!(
            std::env::var("AUTH_CLOSURE_ISOLATED").as_deref(),
            Ok("1"),
            "isolated OAuth test mode is required"
        );
        assert_eq!(
            std::env::var("RBAC_TEST_ISOLATED").as_deref(),
            Ok("1"),
            "isolated OAuth test consent is required"
        );
        for key in [
            "PGHOST",
            "PGHOSTADDR",
            "PGPORT",
            "PGUSER",
            "PGPASSWORD",
            "PGDATABASE",
            "PGOPTIONS",
            "PGSERVICE",
            "PGSERVICEFILE",
            "PGPASSFILE",
            "PGSSLMODE",
            "PGSSLROOTCERT",
            "PGSSLCERT",
            "PGSSLKEY",
        ] {
            assert!(
                std::env::var_os(key).is_none(),
                "ambient PostgreSQL routing or credentials are not permitted"
            );
        }

        let expected_database = std::env::var("TEST_SETUP_DATABASE_NAME")
            .unwrap_or_else(|_| panic!("isolated OAuth database name is required"));
        assert!(
            expected_database.starts_with("aa_rbac_closure_")
                && expected_database.len() > "aa_rbac_closure_".len(),
            "OAuth tests require a task-owned aa_rbac_closure_ database"
        );
        let expected_runtime_role = std::env::var("AUTH_CLOSURE_RUNTIME_ROLE")
            .unwrap_or_else(|_| panic!("isolated OAuth runtime role is required"));
        let url = std::env::var("DATABASE_URL")
            .unwrap_or_else(|_| panic!("explicit isolated OAuth DATABASE_URL is required"));
        let parsed =
            reqwest::Url::parse(&url).unwrap_or_else(|_| panic!("invalid isolated OAuth URL"));
        assert!(
            matches!(parsed.scheme(), "postgres" | "postgresql"),
            "invalid isolated OAuth URL scheme"
        );
        let host = parsed.host_str().unwrap_or_default();
        assert!(
            matches!(host, "127.0.0.1" | "[::1]"),
            "isolated OAuth endpoint must be loopback"
        );
        let port = parsed
            .port()
            .filter(|port| *port != 0)
            .expect("isolated OAuth endpoint requires an explicit port");
        assert_eq!(
            parsed.path(),
            format!("/{expected_database}"),
            "isolated OAuth database mismatch"
        );
        assert_eq!(
            parsed.username(),
            expected_runtime_role.as_str(),
            "isolated OAuth runtime role mismatch"
        );
        assert!(
            parsed
                .password()
                .is_some_and(|password| !password.is_empty())
                && parsed.fragment().is_none(),
            "invalid isolated OAuth URL"
        );
        let mut seen_ssl = false;
        for (name, value) in parsed.query_pairs() {
            assert!(
                name == "sslmode" && value == "disable" && !seen_ssl,
                "unsupported isolated OAuth URL option"
            );
            seen_ssl = true;
        }
        let options: sqlx::postgres::PgConnectOptions = url
            .parse()
            .unwrap_or_else(|_| panic!("invalid isolated OAuth URL"));
        assert_eq!(options.get_database(), Some(expected_database.as_str()));
        assert_eq!(options.get_username(), expected_runtime_role.as_str());
        assert_eq!(options.get_port(), port);

        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(4)
            .acquire_timeout(std::time::Duration::from_secs(5))
            .connect_with(
                options.options([("statement_timeout", "5000"), ("lock_timeout", "2000")]),
            )
            .await
            .unwrap_or_else(|_| panic!("isolated OAuth database connection failed"));
        let (actual_database, session_user, current_user): (String, String, String) =
            sqlx::query_as("SELECT current_database(), session_user, current_user")
                .fetch_one(&pool)
                .await
                .expect("verify isolated OAuth database identity");
        assert_eq!(actual_database, expected_database);
        assert_eq!(session_user, expected_runtime_role);
        assert_eq!(current_user, expected_runtime_role);
        let restricted: bool = sqlx::query_scalar(
            r#"SELECT current_user = session_user
                 AND r.rolcanlogin
                 AND NOT (r.rolsuper OR r.rolcreaterole OR r.rolcreatedb
                          OR r.rolreplication OR r.rolbypassrls)
                 AND NOT has_database_privilege(current_user, current_database(), 'CREATE,TEMPORARY')
                 AND NOT has_schema_privilege(current_user, 'public', 'CREATE')
                 AND NOT EXISTS (
                     SELECT FROM pg_catalog.pg_roles other
                     WHERE other.oid <> r.oid
                       AND (pg_catalog.pg_has_role(r.oid, other.oid, 'MEMBER')
                            OR pg_catalog.pg_has_role(r.oid, other.oid, 'SET'))
                 )
                 AND NOT EXISTS (
                     SELECT FROM pg_catalog.pg_database d
                     WHERE d.datname = current_database() AND d.datdba = r.oid
                 )
                 AND NOT EXISTS (
                     SELECT FROM pg_catalog.pg_namespace n
                     WHERE n.nspname = 'public' AND n.nspowner = r.oid
                 )
                 AND NOT EXISTS (
                     SELECT FROM pg_catalog.pg_class c
                     JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                     WHERE n.nspname = 'public' AND c.relowner = r.oid
                 )
                 AND NOT EXISTS (
                     SELECT FROM pg_catalog.pg_proc p
                     JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
                     WHERE n.nspname = 'public' AND p.proowner = r.oid
                 )
                 AND NOT has_table_privilege(current_user, 'public.owner_assignment',
                                             'INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES,MAINTAIN')
                 AND NOT has_any_column_privilege(current_user, 'public.owner_assignment',
                                                  'INSERT,UPDATE,REFERENCES')
                 AND NOT has_table_privilege(current_user, 'public.administrative_audit_events',
                                             'UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES,MAINTAIN')
                 AND NOT has_any_column_privilege(current_user, 'public.administrative_audit_events',
                                                  'UPDATE,REFERENCES')
                 AND NOT has_function_privilege(current_user, 'public.provision_owner(uuid,uuid)', 'EXECUTE')
                 AND NOT has_function_privilege(current_user, 'public.owner_provisioning_status(uuid)', 'EXECUTE')
                 AND NOT has_function_privilege(current_user, 'public.owner_password_hash_is_usable(text)', 'EXECUTE')
               FROM pg_catalog.pg_roles r
               WHERE r.rolname = current_user"#,
        )
        .fetch_one(&pool)
        .await
        .expect("verify isolated OAuth runtime privileges");
        assert!(restricted, "isolated OAuth runtime role is not restricted");
        let migrated = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (
               SELECT 1
               FROM information_schema.columns
               WHERE table_schema = 'public'
                 AND table_name = 'oauth_states'
                 AND column_name = 'pkce_verifier_encrypted'
             )",
        )
        .fetch_one(&pool)
        .await
        .expect("verify isolated OAuth PKCE migration");
        assert!(
            migrated,
            "isolated OAuth database is missing the PKCE migration"
        );
        pool
    }

    fn encrypted_test_verifier(value: &[u8]) -> String {
        let key = parse_totp_key_hex(TEST_TOTP_KEY_HEX).expect("parse test OAuth key");
        encrypt_totp_secret(&key, value).expect("encrypt test OAuth value")
    }

    async fn insert_test_oauth_state(
        pool: &sqlx::PgPool,
        raw_state: &str,
        browser_proof: &str,
        encrypted_verifier: &str,
    ) -> Uuid {
        sqlx::query_scalar::<_, Uuid>(
            "INSERT INTO oauth_states
                 (state_hash, browser_proof_hash, nonce, pkce_verifier_encrypted, expires_at)
             VALUES ($1, $2, $3, $4, $5)
             RETURNING id",
        )
        .bind(hex::encode(Sha256::digest(raw_state.as_bytes())))
        .bind(hash_oauth_browser_proof(browser_proof))
        .bind("test-oauth-nonce")
        .bind(encrypted_verifier)
        .bind(Utc::now() + Duration::minutes(10))
        .fetch_one(pool)
        .await
        .expect("insert test OAuth state")
    }

    async fn authentication_artifact_counts(pool: &sqlx::PgPool, user_id: Uuid) -> (i64, i64, i64) {
        sqlx::query_as(
            "SELECT (SELECT count(*) FROM public.auth_challenges WHERE user_id = $1), \
                    (SELECT count(*) FROM public.sessions WHERE user_id = $1), \
                    (SELECT count(*) FROM public.refresh_tokens r \
                     JOIN public.sessions s ON s.id = r.session_id WHERE s.user_id = $1)",
        )
        .bind(user_id)
        .fetch_one(pool)
        .await
        .expect("count OAuth authentication artifacts")
    }

    fn oauth_test_config() -> crate::config::AppConfig {
        crate::config::AppConfig {
            google_oauth_enabled: true,
            google_client_id: "oauth-test-client".into(),
            google_client_secret: "oauth-test-secret".into(),
            google_oauth_redirect_url: "http://localhost:3101/api/bff/auth/oauth/google/callback"
                .into(),
            totp_encryption_key: TEST_TOTP_KEY_HEX.into(),
            ..crate::config::AppConfig::default()
        }
    }

    const GOOGLE_ROLE_RACE_PASSWORD: &str = "Isolated-Google-Role-Password-42";

    struct LocalTestAccount {
        id: Uuid,
        email: String,
        totp_secret: Vec<u8>,
    }

    struct AuthenticatedLocalSession {
        id: Uuid,
        access_token: String,
        created_at: chrono::DateTime<Utc>,
        security_epoch: i64,
    }

    async fn insert_local_test_account(pool: &sqlx::PgPool) -> LocalTestAccount {
        let id = Uuid::new_v4();
        let email = format!("google-role-{id}@example.test");
        let password_hash = crate::common::crypto::hash_password(GOOGLE_ROLE_RACE_PASSWORD)
            .expect("hash the synthetic local password");
        let totp_secret = totp_rs::Secret::default()
            .to_bytes()
            .expect("generate the synthetic TOTP secret");

        sqlx::query(
            "INSERT INTO public.users \
             (id, email, role, status, email_verified_at, password_hash) \
             VALUES ($1, $2, 'user', 'active', clock_timestamp(), $3)",
        )
        .bind(id)
        .bind(&email)
        .bind(password_hash)
        .execute(pool)
        .await
        .expect("insert the synthetic local account");

        crate::modules::two_factor::repository::set_user_totp_enabled(
            pool,
            id,
            &encrypted_test_verifier(&totp_secret),
        )
        .await
        .expect("enroll the synthetic account's TOTP factor");

        LocalTestAccount {
            id,
            email,
            totp_secret,
        }
    }

    fn current_totp_code(state: &AppState, account: &LocalTestAccount) -> String {
        crate::modules::two_factor::service::build_totp(
            &account.totp_secret,
            &state.config.totp_issuer,
            &account.email,
        )
        .expect("build the synthetic TOTP verifier")
        .generate_current()
        .expect("generate the synthetic TOTP code")
    }

    async fn authenticate_local_test_account(
        state: &AppState,
        account: &LocalTestAccount,
    ) -> AuthenticatedLocalSession {
        let partial = crate::modules::auth::service::login(
            state,
            crate::modules::auth::dto::LoginRequest {
                email: account.email.clone(),
                password: GOOGLE_ROLE_RACE_PASSWORD.into(),
                turnstile_token: None,
            },
            None,
            None,
        )
        .await
        .expect("verify the synthetic local password through AuthServer");
        let challenge_id = partial
            .challenge_token
            .expect("local password verification must create the TOTP challenge");
        assert_eq!(partial.challenge_type.as_deref(), Some("totp"));

        let authenticated = crate::modules::two_factor::service::verify_challenge(
            state,
            challenge_id,
            &current_totp_code(state, account),
            None,
            None,
        )
        .await
        .expect("verify the synthetic TOTP through AuthServer");
        let session = authenticated
            .session
            .expect("local password and TOTP create a persisted session");
        let access_token = authenticated
            .tokens
            .expect("local password and TOTP return credentials")
            .access_token;
        let persisted: (
            Uuid,
            chrono::DateTime<Utc>,
            String,
            chrono::DateTime<Utc>,
            String,
            chrono::DateTime<Utc>,
            i64,
            i64,
        ) = sqlx::query_as(
            "SELECT s.id, s.created_at, s.primary_authentication_method::text, \
                    s.primary_authentication_verified_at, s.second_factor_type::text, \
                    s.second_factor_verified_at, s.administrative_security_epoch, \
                    u.administrative_security_epoch \
             FROM public.sessions s JOIN public.users u ON u.id = s.user_id \
             WHERE s.id = $1 AND s.user_id = $2",
        )
        .bind(session.id)
        .bind(account.id)
        .fetch_one(&state.db)
        .await
        .expect("read the persisted local assurance evidence");

        assert_eq!(persisted.0, session.id);
        assert_eq!(persisted.2, "password");
        assert_eq!(persisted.4, "totp");
        assert!(persisted.3 <= persisted.5);
        assert!(persisted.5 <= Utc::now());
        assert_eq!(persisted.6, persisted.7);

        AuthenticatedLocalSession {
            id: session.id,
            access_token,
            created_at: persisted.1,
            security_epoch: persisted.6,
        }
    }

    async fn isolated_named_runtime_pool(
        database_url: &str,
        expected_database: &str,
        application_name: &str,
    ) -> sqlx::PgPool {
        let options = sqlx::postgres::PgConnectOptions::from_str(&database_url)
            .unwrap_or_else(|_| panic!("the isolated runtime database URL is invalid"));
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(std::time::Duration::from_secs(5))
            .connect_with(options.options([
                ("application_name", application_name),
                ("statement_timeout", "10s"),
                ("lock_timeout", "3s"),
            ]))
            .await
            .unwrap_or_else(|_| panic!("the named isolated runtime connection is unavailable"));
        let identity: (String, String, String, String) = sqlx::query_as(
            "SELECT current_database(), session_user, current_user, \
                    current_setting('application_name')",
        )
        .fetch_one(&pool)
        .await
        .expect("identify the named isolated runtime connection");
        assert_eq!(identity.0, expected_database);
        assert_eq!(
            identity.1,
            std::env::var("AUTH_CLOSURE_RUNTIME_ROLE")
                .expect("the isolated runtime role is required")
        );
        assert_eq!(identity.1, identity.2);
        assert_eq!(identity.3, application_name);
        pool
    }

    const PRIVILEGED_ROLE_DATABASE_NAME_ENV: &str = "OAUTH_PRIVILEGED_ROLE_TEST_DATABASE_NAME";
    const PRIVILEGED_ROLE_SETUP_URL_ENV: &str = "OAUTH_PRIVILEGED_ROLE_TEST_SETUP_DATABASE_URL";
    const PRIVILEGED_ROLE_RUNTIME_URL_ENV: &str = "OAUTH_PRIVILEGED_ROLE_TEST_RUNTIME_DATABASE_URL";
    const PRIVILEGED_ROLE_DATABASE_PREFIX: &str = "aa_rbac_closure_oauth_privileged_role_test_";
    const OWNER_CALLBACK_DATABASE_NAME_ENV: &str = "OAUTH_OWNER_CALLBACK_RACE_DATABASE_NAME";
    const OWNER_CALLBACK_SETUP_URL_ENV: &str = "OAUTH_OWNER_CALLBACK_RACE_SETUP_DATABASE_URL";
    const OWNER_CALLBACK_RUNTIME_URL_ENV: &str = "OAUTH_OWNER_CALLBACK_RACE_RUNTIME_DATABASE_URL";
    const OWNER_CALLBACK_DATABASE_PREFIX: &str = "aa_rbac_closure_oauth_owner_callback_race_";

    #[test]
    fn oauth_owner_cases_require_disjoint_task_database_prefixes() {
        assert!(PRIVILEGED_ROLE_DATABASE_PREFIX.starts_with("aa_rbac_closure_"));
        assert!(OWNER_CALLBACK_DATABASE_PREFIX.starts_with("aa_rbac_closure_"));
        assert!(!PRIVILEGED_ROLE_DATABASE_PREFIX.starts_with(OWNER_CALLBACK_DATABASE_PREFIX));
        assert!(!OWNER_CALLBACK_DATABASE_PREFIX.starts_with(PRIVILEGED_ROLE_DATABASE_PREFIX));
    }

    async fn isolated_oauth_owner_test_pools(
        database_name_key: &str,
        database_name_prefix: &str,
        setup_url_key: &str,
        runtime_url_key: &str,
    ) -> (String, auth_closure::TestPools) {
        let database_name = std::env::var(database_name_key)
            .unwrap_or_else(|_| panic!("the case-specific isolated database name is required"));
        let pools = auth_closure::pools_for_case(
            database_name_key,
            database_name_prefix,
            setup_url_key,
            runtime_url_key,
        )
        .await;
        (database_name, pools)
    }

    async fn runtime_backend_pid(pool: &sqlx::PgPool) -> i32 {
        sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(pool)
            .await
            .expect("identify the isolated runtime backend")
    }

    async fn wait_for_direct_blocker(
        pool: &sqlx::PgPool,
        waiting_pid: i32,
        expected_blocker_pid: i32,
    ) -> Vec<i32> {
        tokio::time::timeout(std::time::Duration::from_secs(8), async {
            loop {
                let blockers: Vec<i32> =
                    sqlx::query_scalar("SELECT pg_catalog.pg_blocking_pids($1)")
                        .bind(waiting_pid)
                        .fetch_one(pool)
                        .await
                        .expect("inspect the isolated PostgreSQL blocker chain");
                if blockers.contains(&expected_blocker_pid) {
                    return blockers;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the isolated PostgreSQL blocker edge was not observed")
    }

    async fn assign_synthetic_owner(pool: &sqlx::PgPool, user_id: Uuid) {
        let mut transaction = pool
            .begin()
            .await
            .expect("begin the Owner fixture transaction");
        let event_id: Uuid = sqlx::query_scalar(
            "INSERT INTO public.administrative_audit_events \
             (actor_kind, target_user_id, action, outcome, reason, before_role, after_role, correlation_id) \
             VALUES ('private_provisioner', $1, 'owner_provisioned', 'success', \
                     'owner_provisioning', 'user', 'owner', $2) RETURNING event_id",
        )
        .bind(user_id)
        .bind(Uuid::new_v4())
        .fetch_one(&mut *transaction)
        .await
        .expect("record the synthetic Owner fixture audit");
        sqlx::query(
            "INSERT INTO public.owner_assignment (user_id, audit_event_id) VALUES ($1, $2)",
        )
        .bind(user_id)
        .bind(event_id)
        .execute(&mut *transaction)
        .await
        .expect("assign the synthetic Owner fixture");
        transaction
            .commit()
            .await
            .expect("commit the synthetic Owner fixture");
    }

    async fn controlled_google_callback(
        state: &AppState,
        userinfo_url: &str,
        verifier: &str,
        gate: Option<&CallbackRoleCheckGate>,
    ) -> (AppResult<OAuthCallbackResponse>, Uuid) {
        let raw_state = format!("google-role-race-state-{}", Uuid::new_v4());
        let browser_proof = "q".repeat(OAUTH_BROWSER_PROOF_LEN);
        let state_id = insert_test_oauth_state(
            &state.db,
            &raw_state,
            &browser_proof,
            &encrypted_test_verifier(verifier.as_bytes()),
        )
        .await;

        let result = match gate {
            Some(gate) => {
                handle_google_callback_with_endpoints_inner(
                    state,
                    "provider-code".into(),
                    raw_state,
                    &browser_proof,
                    None,
                    None,
                    None,
                    GoogleOAuthEndpoints { userinfo_url },
                    || gate.wait_after_role_check(),
                )
                .await
            }
            None => {
                handle_google_callback_with_endpoints(
                    state,
                    "provider-code".into(),
                    raw_state,
                    &browser_proof,
                    None,
                    None,
                    None,
                    GoogleOAuthEndpoints { userinfo_url },
                )
                .await
            }
        };

        (result, state_id)
    }

    pub(crate) fn test_signing_key(key_id: &str) -> CoreRsaPrivateSigningKey {
        CoreRsaPrivateSigningKey::from_pem(
            TEST_RSA_PRIVATE_KEY,
            Some(JsonWebKeyId::new(key_id.into())),
        )
        .expect("parse OAuth test signing key")
    }

    pub(crate) fn signed_test_id_token(
        signing_key: &CoreRsaPrivateSigningKey,
        subject: &str,
        issuer: &str,
        audiences: Vec<&str>,
        nonce: Option<&str>,
        authorized_party: Option<&str>,
        issue_time: chrono::DateTime<Utc>,
        expiration: chrono::DateTime<Utc>,
        at_hash: TestAtHash,
    ) -> String {
        let access_token = AccessToken::new("test-access-token".into());
        let claims = CoreIdTokenClaims::new(
            IssuerUrl::new(issuer.into()).expect("valid test issuer"),
            audiences
                .into_iter()
                .map(|audience| Audience::new(audience.into()))
                .collect(),
            expiration,
            issue_time,
            StandardClaims::new(SubjectIdentifier::new(subject.into())),
            EmptyAdditionalClaims {},
        )
        .set_nonce(nonce.map(|value| Nonce::new(value.into())))
        .set_authorized_party(
            authorized_party.map(|value| openidconnect::ClientId::new(value.into())),
        );
        let claims = match at_hash {
            TestAtHash::Invalid => {
                claims.set_access_token_hash(Some(AccessTokenHash::new("invalid-at-hash".into())))
            }
            _ => claims,
        };
        let access_token_for_id_token = match at_hash {
            TestAtHash::Valid => Some(&access_token),
            TestAtHash::Absent | TestAtHash::Invalid => None,
        };
        CoreIdToken::new(
            claims,
            signing_key,
            CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256,
            access_token_for_id_token,
            None,
        )
        .expect("sign OAuth test ID token")
        .to_string()
    }

    #[derive(Clone)]
    struct ProviderRecorder {
        expected_verifier: String,
        token_verifiers: Arc<Mutex<Vec<String>>>,
        userinfo_requests: Arc<AtomicUsize>,
        jwks_requests: Arc<AtomicUsize>,
        user_sub: String,
        user_email: String,
        id_token: String,
        include_id_token: bool,
        jwks: Arc<Mutex<CoreJsonWebKeySet>>,
        jwks_gate: Arc<Mutex<Option<ProviderGate>>>,
    }

    struct ProviderGate {
        reached: oneshot::Sender<()>,
        resume: oneshot::Receiver<()>,
    }

    fn form_field(body: &str, name: &str) -> Option<String> {
        body.split('&').find_map(|field| {
            let (key, value) = field.split_once('=')?;
            (key == name).then(|| value.to_string())
        })
    }

    async fn provider_token(
        AxumState(provider): AxumState<ProviderRecorder>,
        body: String,
    ) -> impl IntoResponse {
        let verifier = form_field(&body, "code_verifier").unwrap_or_default();
        provider
            .token_verifiers
            .lock()
            .expect("token recorder lock")
            .push(verifier.clone());

        if verifier != provider.expected_verifier {
            return (
                axum::http::StatusCode::BAD_REQUEST,
                Json(json!({ "error": "invalid_grant" })),
            )
                .into_response();
        }

        let mut response = json!({
            "access_token": "test-access-token",
            "token_type": "Bearer",
            "expires_in": 3600,
            "scope": "openid email profile"
        });
        if provider.include_id_token {
            response["id_token"] = json!(provider.id_token);
        }
        (axum::http::StatusCode::OK, Json(response)).into_response()
    }

    async fn provider_userinfo(
        AxumState(provider): AxumState<ProviderRecorder>,
    ) -> impl IntoResponse {
        provider.userinfo_requests.fetch_add(1, Ordering::SeqCst);
        Json(json!({
            "sub": provider.user_sub,
            "email": provider.user_email,
            "email_verified": true,
            "name": "OAuth Test User"
        }))
    }

    async fn provider_jwks(AxumState(provider): AxumState<ProviderRecorder>) -> impl IntoResponse {
        provider.jwks_requests.fetch_add(1, Ordering::SeqCst);
        let gate = provider.jwks_gate.lock().expect("JWKS gate lock").take();
        if let Some(gate) = gate {
            let _ = gate.reached.send(());
            let _ = gate.resume.await;
        }
        Json(provider.jwks.lock().expect("JWKS recorder lock").clone())
    }

    async fn spawn_provider(
        expected_verifier: String,
    ) -> (ProviderRecorder, String, JoinHandle<()>) {
        let suffix = Uuid::new_v4();
        spawn_provider_with_identity(
            expected_verifier,
            format!("oauth-test-sub-{suffix}"),
            format!("oauth-test-{suffix}@example.com"),
        )
        .await
    }

    async fn spawn_provider_with_identity(
        expected_verifier: String,
        user_sub: String,
        user_email: String,
    ) -> (ProviderRecorder, String, JoinHandle<()>) {
        spawn_provider_with_options(
            expected_verifier,
            user_sub.clone(),
            user_sub,
            user_email,
            true,
        )
        .await
    }

    async fn spawn_provider_with_options(
        expected_verifier: String,
        id_token_subject: String,
        user_sub: String,
        user_email: String,
        include_id_token: bool,
    ) -> (ProviderRecorder, String, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind local OAuth provider");
        let base_url = format!(
            "http://{}",
            listener.local_addr().expect("read local provider address")
        );
        let signing_key = test_signing_key(TEST_RSA_KEY_ID);
        let id_token = signed_test_id_token(
            &signing_key,
            &id_token_subject,
            oidc::GOOGLE_ISSUER,
            vec!["oauth-test-client"],
            Some("test-oauth-nonce"),
            None,
            Utc::now(),
            Utc::now() + Duration::hours(1),
            TestAtHash::Valid,
        );
        let jwks = Arc::new(Mutex::new(CoreJsonWebKeySet::new(vec![
            signing_key.as_verification_key()
        ])));

        let provider = ProviderRecorder {
            expected_verifier,
            token_verifiers: Arc::new(Mutex::new(Vec::new())),
            userinfo_requests: Arc::new(AtomicUsize::new(0)),
            jwks_requests: Arc::new(AtomicUsize::new(0)),
            user_sub,
            user_email,
            id_token,
            include_id_token,
            jwks,
            jwks_gate: Arc::new(Mutex::new(None)),
        };
        let router = Router::new()
            .route("/token", post(provider_token))
            .route("/userinfo", get(provider_userinfo))
            .route("/jwks", get(provider_jwks))
            .with_state(provider.clone());
        let task = tokio::spawn(async move {
            axum::serve(listener, router)
                .await
                .expect("serve local OAuth provider");
        });
        (provider, base_url, task)
    }

    fn local_oidc_provider(
        provider: &ProviderRecorder,
        base_url: &str,
    ) -> Arc<crate::modules::oauth::GoogleOidcProvider> {
        Arc::new(
            crate::modules::oauth::GoogleOidcProvider::new_for_testing(
                "oauth-test-client".into(),
                "oauth-test-secret".into(),
                "http://localhost:3101/api/bff/auth/oauth/google/callback".into(),
                oidc::GOOGLE_ISSUER.into(),
                format!("{base_url}/authorize"),
                format!("{base_url}/token"),
                format!("{base_url}/jwks"),
                provider.jwks.lock().expect("JWKS recorder lock").clone(),
            )
            .expect("create local OIDC provider"),
        )
    }

    fn direct_oidc_provider(
        signing_key: &CoreRsaPrivateSigningKey,
    ) -> crate::modules::oauth::GoogleOidcProvider {
        crate::modules::oauth::GoogleOidcProvider::new_for_testing(
            "oauth-test-client".into(),
            "oauth-test-secret".into(),
            "http://localhost:3101/api/bff/auth/oauth/google/callback".into(),
            oidc::GOOGLE_ISSUER.into(),
            oidc::GOOGLE_AUTH_URL.into(),
            oidc::GOOGLE_TOKEN_URL.into(),
            oidc::GOOGLE_JWKS_URL.into(),
            CoreJsonWebKeySet::new(vec![signing_key.as_verification_key()]),
        )
        .expect("create direct OIDC provider")
    }

    async fn verify_direct_token(
        token: String,
        signing_key: &CoreRsaPrivateSigningKey,
        expected_nonce: &str,
    ) -> Result<String, oidc::OidcValidationError> {
        let provider = direct_oidc_provider(signing_key);
        let id_token = token
            .parse::<CoreIdToken>()
            .expect("parse signed test ID token");
        provider
            .verify_id_token(
                &id_token,
                &AccessToken::new("test-access-token".into()),
                expected_nonce,
            )
            .await
    }

    #[test]
    fn generate_oauth_state_is_32_chars() {
        let (raw_state, _, _) = generate_oauth_state();
        assert_eq!(raw_state.len(), 32);
    }

    #[test]
    fn generate_oauth_state_is_alphanumeric() {
        let (raw_state, _, _) = generate_oauth_state();
        assert!(
            raw_state.chars().all(|c| c.is_ascii_alphanumeric()),
            "state must be alphanumeric: {raw_state:?}"
        );
    }

    #[test]
    fn oauth_state_hash_round_trip() {
        let (raw_state, state_hash, _nonce) = generate_oauth_state();
        let expected_hash = hex::encode(Sha256::digest(raw_state.as_bytes()));
        assert_eq!(state_hash, expected_hash);
    }

    #[test]
    fn pkce_verifier_validation_enforces_rfc7636_shape_without_panicking() {
        assert!(validate_pkce_verifier(&"A".repeat(43)));
        assert!(validate_pkce_verifier(&"A".repeat(128)));
        assert!(validate_pkce_verifier(&format!("{}.-_~", "A".repeat(39))));

        for invalid in [
            String::new(),
            "A".repeat(42),
            "A".repeat(129),
            format!("{} ", "A".repeat(42)),
            format!("{}=", "A".repeat(42)),
            format!("{}é", "A".repeat(42)),
        ] {
            assert!(
                !validate_pkce_verifier(&invalid),
                "unexpectedly accepted verifier: {invalid:?}"
            );
        }
    }

    #[test]
    fn pkce_authorization_url_contains_s256_challenge_without_verifier() {
        let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
        let expected_challenge = challenge.as_str().to_string();
        let raw_verifier = verifier.secret().to_string();
        let client =
            oauth2::basic::BasicClient::new(oauth2::ClientId::new("oauth-test-client".into()))
                .set_auth_uri(
                    oauth2::AuthUrl::new(oidc::GOOGLE_AUTH_URL.into())
                        .expect("valid test auth URL"),
                )
                .set_token_uri(
                    oauth2::TokenUrl::new(oidc::GOOGLE_TOKEN_URL.into())
                        .expect("valid test token URL"),
                )
                .set_redirect_uri(
                    oauth2::RedirectUrl::new(
                        "http://localhost:3101/api/bff/auth/oauth/google/callback".into(),
                    )
                    .expect("valid test redirect URL"),
                );

        let (url, _) = client
            .authorize_url(|| CsrfToken::new("test-state".into()))
            .set_pkce_challenge(challenge)
            .url();
        let url = reqwest::Url::parse(url.as_str()).expect("parse authorization URL");
        let query: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();

        assert_eq!(
            query.get("code_challenge_method").map(String::as_str),
            Some("S256")
        );
        assert_eq!(
            query.get("code_challenge").map(String::as_str),
            Some(expected_challenge.as_str())
        );
        assert!(!query.contains_key("code_verifier"));
        assert!(!url.as_str().contains(&raw_verifier));
    }

    #[test]
    fn encrypted_pkce_verifier_reconstructs_the_same_s256_challenge() {
        let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
        let encrypted = encrypted_test_verifier(verifier.secret().as_bytes());
        assert_ne!(encrypted, verifier.secret().as_str());

        let key = parse_totp_key_hex(TEST_TOTP_KEY_HEX).expect("parse test OAuth key");
        let decrypted = decrypt_totp_secret(&key, &encrypted).expect("decrypt test OAuth verifier");
        let reconstructed =
            PkceCodeVerifier::new(String::from_utf8(decrypted).expect("test verifier is UTF-8"));
        assert_eq!(
            PkceCodeChallenge::from_code_verifier_sha256(&reconstructed),
            challenge
        );
    }

    #[tokio::test]
    async fn valid_signed_id_token_verifies_with_the_expected_nonce_and_at_hash() {
        let signing_key = test_signing_key(TEST_RSA_KEY_ID);
        let subject = "oauth-valid-subject";
        let result = verify_direct_token(
            signed_test_id_token(
                &signing_key,
                subject,
                oidc::GOOGLE_ISSUER,
                vec!["oauth-test-client"],
                Some("test-oauth-nonce"),
                None,
                Utc::now(),
                Utc::now() + Duration::hours(1),
                TestAtHash::Valid,
            ),
            &signing_key,
            "test-oauth-nonce",
        )
        .await
        .expect("valid signed ID token should verify");

        assert_eq!(result, subject);
    }

    #[tokio::test]
    async fn sensitive_id_token_without_auth_time_uses_normal_oidc_validation() {
        let signing_key = test_signing_key(TEST_RSA_KEY_ID);
        let result = verify_direct_token(
            signed_test_id_token(
                &signing_key,
                "subject",
                oidc::GOOGLE_ISSUER,
                vec!["oauth-test-client"],
                Some("test-oauth-nonce"),
                None,
                Utc::now(),
                Utc::now() + Duration::hours(1),
                TestAtHash::Absent,
            ),
            &signing_key,
            "test-oauth-nonce",
        )
        .await
        .expect("account-confirmation ID token without auth_time should verify");

        assert_eq!(result, "subject");
    }

    #[tokio::test]
    async fn malformed_and_unsupported_id_tokens_are_rejected_by_the_typed_verifier() {
        assert!("not-a-jwt".parse::<CoreIdToken>().is_err());

        let signing_key = test_signing_key(TEST_RSA_KEY_ID);
        let signed = signed_test_id_token(
            &signing_key,
            "subject",
            oidc::GOOGLE_ISSUER,
            vec!["oauth-test-client"],
            Some("test-oauth-nonce"),
            None,
            Utc::now(),
            Utc::now() + Duration::hours(1),
            TestAtHash::Absent,
        );
        let mut segments = signed.split('.');
        let _original_header = segments.next().expect("signed token header");
        let payload = segments.next().expect("signed token payload");
        let signature = segments.next().expect("signed token signature");
        let unsupported_algorithm =
            format!("eyJhbGciOiJub25lIiwia2lkIjoib2F1dGgtdGVzdC1rZXktMSJ9.{payload}.{signature}");
        assert!(
            verify_direct_token(unsupported_algorithm, &signing_key, "test-oauth-nonce")
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn issuer_audience_expiration_iat_nonce_azp_and_at_hash_fail_closed() {
        let signing_key = test_signing_key(TEST_RSA_KEY_ID);
        let now = Utc::now();
        let cases = [
            (
                "wrong issuer",
                signed_test_id_token(
                    &signing_key,
                    "subject",
                    "https://accounts.example.invalid",
                    vec!["oauth-test-client"],
                    Some("test-oauth-nonce"),
                    None,
                    now,
                    now + Duration::hours(1),
                    TestAtHash::Absent,
                ),
            ),
            (
                "wrong audience",
                signed_test_id_token(
                    &signing_key,
                    "subject",
                    oidc::GOOGLE_ISSUER,
                    vec!["wrong-client"],
                    Some("test-oauth-nonce"),
                    None,
                    now,
                    now + Duration::hours(1),
                    TestAtHash::Absent,
                ),
            ),
            (
                "expired",
                signed_test_id_token(
                    &signing_key,
                    "subject",
                    oidc::GOOGLE_ISSUER,
                    vec!["oauth-test-client"],
                    Some("test-oauth-nonce"),
                    None,
                    now - Duration::hours(2),
                    now - Duration::hours(1),
                    TestAtHash::Absent,
                ),
            ),
            (
                "future iat",
                signed_test_id_token(
                    &signing_key,
                    "subject",
                    oidc::GOOGLE_ISSUER,
                    vec!["oauth-test-client"],
                    Some("test-oauth-nonce"),
                    None,
                    now + Duration::seconds(oidc::IAT_CLOCK_SKEW_SECONDS + 10),
                    now + Duration::hours(1),
                    TestAtHash::Absent,
                ),
            ),
            (
                "stale iat",
                signed_test_id_token(
                    &signing_key,
                    "subject",
                    oidc::GOOGLE_ISSUER,
                    vec!["oauth-test-client"],
                    Some("test-oauth-nonce"),
                    None,
                    now - Duration::minutes(STATE_TTL_MINUTES + 1),
                    now + Duration::hours(1),
                    TestAtHash::Absent,
                ),
            ),
            (
                "missing nonce",
                signed_test_id_token(
                    &signing_key,
                    "subject",
                    oidc::GOOGLE_ISSUER,
                    vec!["oauth-test-client"],
                    None,
                    None,
                    now,
                    now + Duration::hours(1),
                    TestAtHash::Absent,
                ),
            ),
            (
                "wrong nonce",
                signed_test_id_token(
                    &signing_key,
                    "subject",
                    oidc::GOOGLE_ISSUER,
                    vec!["oauth-test-client"],
                    Some("wrong-oauth-nonce"),
                    None,
                    now,
                    now + Duration::hours(1),
                    TestAtHash::Absent,
                ),
            ),
            (
                "invalid azp",
                signed_test_id_token(
                    &signing_key,
                    "subject",
                    oidc::GOOGLE_ISSUER,
                    vec!["oauth-test-client"],
                    Some("test-oauth-nonce"),
                    Some("wrong-client"),
                    now,
                    now + Duration::hours(1),
                    TestAtHash::Absent,
                ),
            ),
            (
                "invalid at_hash",
                signed_test_id_token(
                    &signing_key,
                    "subject",
                    oidc::GOOGLE_ISSUER,
                    vec!["oauth-test-client"],
                    Some("test-oauth-nonce"),
                    None,
                    now,
                    now + Duration::hours(1),
                    TestAtHash::Invalid,
                ),
            ),
        ];

        for (label, token) in cases {
            let result = verify_direct_token(token, &signing_key, "test-oauth-nonce").await;
            assert!(
                result.is_err(),
                "{label} ID token must be rejected: {result:?}"
            );
        }

        let multiple_audiences = signed_test_id_token(
            &signing_key,
            "subject",
            oidc::GOOGLE_ISSUER,
            vec!["oauth-test-client", "other-client"],
            Some("test-oauth-nonce"),
            None,
            now,
            now + Duration::hours(1),
            TestAtHash::Absent,
        );
        assert!(
            verify_direct_token(multiple_audiences, &signing_key, "test-oauth-nonce")
                .await
                .is_err(),
            "multiple audiences without azp must be rejected"
        );
    }

    #[tokio::test]
    async fn invalid_signature_and_subject_shapes_fail_closed() {
        let signing_key = test_signing_key(TEST_RSA_KEY_ID);
        let now = Utc::now();
        let valid = signed_test_id_token(
            &signing_key,
            "subject",
            oidc::GOOGLE_ISSUER,
            vec!["oauth-test-client"],
            Some("test-oauth-nonce"),
            None,
            now,
            now + Duration::hours(1),
            TestAtHash::Absent,
        );
        let (signed_part, signature) = valid
            .rsplit_once('.')
            .expect("signed token has a signature segment");
        let mut tampered_signature = signature.to_owned();
        let first = tampered_signature
            .chars()
            .next()
            .expect("signed token signature is non-empty");
        let replacement = if first == 'A' { 'B' } else { 'A' };
        tampered_signature.replace_range(0..1, &replacement.to_string());
        let tampered = format!("{signed_part}.{tampered_signature}");
        assert!(
            verify_direct_token(tampered, &signing_key, "test-oauth-nonce")
                .await
                .is_err(),
            "tampered signature must be rejected"
        );

        for subject in [String::new(), "ümlaut".into(), "a".repeat(256)] {
            let token = signed_test_id_token(
                &signing_key,
                &subject,
                oidc::GOOGLE_ISSUER,
                vec!["oauth-test-client"],
                Some("test-oauth-nonce"),
                None,
                now,
                now + Duration::hours(1),
                TestAtHash::Absent,
            );
            assert!(
                verify_direct_token(token, &signing_key, "test-oauth-nonce")
                    .await
                    .is_err(),
                "invalid subject shape must be rejected: {subject:?}"
            );
        }
    }

    #[tokio::test]
    async fn unknown_kid_refreshes_once_and_accepts_a_rotated_key() {
        let (provider, base_url, server) = spawn_provider_with_identity(
            "unused-verifier".into(),
            "rotated-subject".into(),
            "rotated@example.com".into(),
        )
        .await;
        let rotated_key = test_signing_key("oauth-test-key-2");
        let oidc_provider = local_oidc_provider(&provider, &base_url);
        *provider.jwks.lock().expect("rotate provider JWKS") =
            CoreJsonWebKeySet::new(vec![rotated_key.as_verification_key()]);
        let token = signed_test_id_token(
            &rotated_key,
            "rotated-subject",
            oidc::GOOGLE_ISSUER,
            vec!["oauth-test-client"],
            Some("test-oauth-nonce"),
            None,
            Utc::now(),
            Utc::now() + Duration::hours(1),
            TestAtHash::Absent,
        );
        let id_token = token
            .parse::<CoreIdToken>()
            .expect("parse rotated ID token");
        let subject = oidc_provider
            .verify_id_token(
                &id_token,
                &AccessToken::new("test-access-token".into()),
                "test-oauth-nonce",
            )
            .await
            .expect("rotated key should verify after one refresh");

        assert_eq!(subject, "rotated-subject");
        assert_eq!(provider.jwks_requests.load(Ordering::SeqCst), 1);
        server.abort();
    }

    #[tokio::test]
    async fn repeated_unknown_kid_does_not_fetch_jwks_unboundedly() {
        let (provider, base_url, server) = spawn_provider_with_identity(
            "unused-verifier".into(),
            "unknown-subject".into(),
            "unknown@example.com".into(),
        )
        .await;
        let unknown_key = test_signing_key("oauth-unknown-key");
        let oidc_provider = local_oidc_provider(&provider, &base_url);
        let token = signed_test_id_token(
            &unknown_key,
            "unknown-subject",
            oidc::GOOGLE_ISSUER,
            vec!["oauth-test-client"],
            Some("test-oauth-nonce"),
            None,
            Utc::now(),
            Utc::now() + Duration::hours(1),
            TestAtHash::Absent,
        );
        let id_token = token
            .parse::<CoreIdToken>()
            .expect("parse unknown-key token");
        let access_token = AccessToken::new("test-access-token".into());

        assert!(oidc_provider
            .verify_id_token(&id_token, &access_token, "test-oauth-nonce")
            .await
            .is_err());
        assert!(oidc_provider
            .verify_id_token(&id_token, &access_token, "test-oauth-nonce")
            .await
            .is_err());
        assert_eq!(provider.jwks_requests.load(Ordering::SeqCst), 1);
        server.abort();
    }

    #[tokio::test]
    async fn unknown_kid_with_failed_refresh_fails_closed() {
        let (provider, base_url, server) = spawn_provider_with_identity(
            "unused-verifier".into(),
            "failed-refresh-subject".into(),
            "failed-refresh@example.com".into(),
        )
        .await;
        let unknown_key = test_signing_key("oauth-failed-refresh-key");
        let oidc_provider = local_oidc_provider(&provider, &base_url);
        server.abort();
        let _ = server.await;

        let token = signed_test_id_token(
            &unknown_key,
            "failed-refresh-subject",
            oidc::GOOGLE_ISSUER,
            vec!["oauth-test-client"],
            Some("test-oauth-nonce"),
            None,
            Utc::now(),
            Utc::now() + Duration::hours(1),
            TestAtHash::Absent,
        );
        let id_token = token
            .parse::<CoreIdToken>()
            .expect("parse failed-refresh token");
        let result = oidc_provider
            .verify_id_token(
                &id_token,
                &AccessToken::new("test-access-token".into()),
                "test-oauth-nonce",
            )
            .await;

        assert!(result.is_err());
        assert_eq!(provider.jwks_requests.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    #[ignore = "requires explicitly authorized isolated PostgreSQL identities and database"]
    async fn callback_sends_the_consumed_states_verifier_to_the_provider() {
        let pool = test_pool().await;

        let raw_state = format!("provider-state-{}", Uuid::new_v4());
        let browser_proof = "b".repeat(OAUTH_BROWSER_PROOF_LEN);
        let verifier = "A".repeat(43);
        let state_id = insert_test_oauth_state(
            &pool,
            &raw_state,
            &browser_proof,
            &encrypted_test_verifier(verifier.as_bytes()),
        )
        .await;
        let (provider, base_url, server) = spawn_provider(verifier.clone()).await;
        let userinfo_url = format!("{base_url}/userinfo");
        let state = crate::AppState::new_with_google_oidc(
            oauth_test_config(),
            pool.clone(),
            None,
            reqwest::Client::new(),
            crate::common::email::DynEmailSender::Disabled,
            Some(local_oidc_provider(&provider, &base_url)),
        );

        let result = handle_google_callback_with_endpoints(
            &state,
            "provider-code".into(),
            raw_state,
            &browser_proof,
            None,
            None,
            None,
            GoogleOAuthEndpoints {
                userinfo_url: &userinfo_url,
            },
        )
        .await
        .expect("matching PKCE verifier should complete OAuth");

        assert!(result.session.is_some());
        assert!(result.tokens.is_some());
        assert!(result.challenge_token.is_none() && result.challenge_type.is_none());
        let new_user_id = result.user.id;
        let session_id = result.session.as_ref().expect("first-time User session").id;
        let (assigned_role, has_local_password, email_verified): (String, bool, bool) =
            sqlx::query_as(
                "SELECT role, password_hash IS NOT NULL, email_verified_at IS NOT NULL \
                 FROM public.users WHERE id = $1",
            )
            .bind(new_user_id)
            .fetch_one(&pool)
            .await
            .expect("read first-time Google account state");
        assert_eq!(assigned_role, "user");
        assert!(!has_local_password && email_verified);
        let session_evidence: (
            Option<String>,
            Option<chrono::DateTime<Utc>>,
            Option<String>,
            Option<chrono::DateTime<Utc>>,
            Option<i64>,
            i64,
        ) = sqlx::query_as(
            "SELECT s.primary_authentication_method, s.primary_authentication_verified_at, \
                    s.second_factor_type, s.second_factor_verified_at, \
                    s.administrative_security_epoch, u.administrative_security_epoch \
             FROM public.sessions s JOIN public.users u ON u.id = s.user_id \
             WHERE s.id = $1 AND s.user_id = $2",
        )
        .bind(session_id)
        .bind(new_user_id)
        .fetch_one(&pool)
        .await
        .expect("read first-time Google session assurance");
        assert_eq!(session_evidence.0.as_deref(), Some("google"));
        assert!(session_evidence.1.is_some());
        assert_eq!(
            (session_evidence.2, session_evidence.3),
            (None, None),
            "first-time User Google login must not invent TOTP assurance"
        );
        assert_eq!(session_evidence.4, Some(session_evidence.5));
        assert_eq!(
            provider
                .token_verifiers
                .lock()
                .expect("read token recorder")
                .as_slice(),
            &[verifier]
        );
        assert_eq!(provider.userinfo_requests.load(Ordering::SeqCst), 1);
        assert_eq!(provider.jwks_requests.load(Ordering::SeqCst), 0);

        sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(result.user.id)
            .execute(&pool)
            .await
            .expect("cleanup provider OAuth user");
        sqlx::query("DELETE FROM oauth_states WHERE id = $1")
            .bind(state_id)
            .execute(&pool)
            .await
            .expect("cleanup provider OAuth state");
        server.abort();
    }

    #[tokio::test]
    #[ignore = "requires explicitly authorized isolated PostgreSQL identities and database"]
    async fn missing_id_token_fails_before_userinfo() {
        let pool = test_pool().await;

        let raw_state = format!("missing-id-token-state-{}", Uuid::new_v4());
        let browser_proof = "m".repeat(OAUTH_BROWSER_PROOF_LEN);
        let verifier = "M".repeat(43);
        let state_id = insert_test_oauth_state(
            &pool,
            &raw_state,
            &browser_proof,
            &encrypted_test_verifier(verifier.as_bytes()),
        )
        .await;
        let (provider, base_url, server) = spawn_provider_with_options(
            verifier,
            "missing-id-token-subject".into(),
            "missing-id-token-subject".into(),
            "missing-id-token@example.com".into(),
            false,
        )
        .await;
        let userinfo_url = format!("{base_url}/userinfo");
        let state = crate::AppState::new_with_google_oidc(
            oauth_test_config(),
            pool.clone(),
            None,
            reqwest::Client::new(),
            crate::common::email::DynEmailSender::Disabled,
            Some(local_oidc_provider(&provider, &base_url)),
        );

        let result = handle_google_callback_with_endpoints(
            &state,
            "provider-code".into(),
            raw_state,
            &browser_proof,
            None,
            None,
            None,
            GoogleOAuthEndpoints {
                userinfo_url: &userinfo_url,
            },
        )
        .await;

        assert!(matches!(result, Err(AppError::Internal(_))));
        assert_eq!(provider.userinfo_requests.load(Ordering::SeqCst), 0);
        let used_at: Option<chrono::DateTime<Utc>> =
            sqlx::query_scalar("SELECT used_at FROM oauth_states WHERE id = $1")
                .bind(state_id)
                .fetch_one(&pool)
                .await
                .expect("read consumed missing-ID-token state");
        assert!(used_at.is_some());

        sqlx::query("DELETE FROM oauth_states WHERE id = $1")
            .bind(state_id)
            .execute(&pool)
            .await
            .expect("cleanup missing-ID-token OAuth state");
        server.abort();
    }

    #[tokio::test]
    #[ignore = "requires explicitly authorized isolated PostgreSQL identities and database"]
    async fn id_token_and_userinfo_subject_mismatch_stops_before_account_mutation() {
        let pool = test_pool().await;

        let raw_state = format!("subject-mismatch-state-{}", Uuid::new_v4());
        let browser_proof = "n".repeat(OAUTH_BROWSER_PROOF_LEN);
        let verifier = "N".repeat(43);
        let user_email = format!("subject-mismatch-{}@example.com", Uuid::new_v4());
        let state_id = insert_test_oauth_state(
            &pool,
            &raw_state,
            &browser_proof,
            &encrypted_test_verifier(verifier.as_bytes()),
        )
        .await;
        let (provider, base_url, server) = spawn_provider_with_options(
            verifier,
            "id-token-subject".into(),
            "userinfo-subject".into(),
            user_email.clone(),
            true,
        )
        .await;
        let userinfo_url = format!("{base_url}/userinfo");
        let state = crate::AppState::new_with_google_oidc(
            oauth_test_config(),
            pool.clone(),
            None,
            reqwest::Client::new(),
            crate::common::email::DynEmailSender::Disabled,
            Some(local_oidc_provider(&provider, &base_url)),
        );

        let result = handle_google_callback_with_endpoints(
            &state,
            "provider-code".into(),
            raw_state,
            &browser_proof,
            None,
            None,
            None,
            GoogleOAuthEndpoints {
                userinfo_url: &userinfo_url,
            },
        )
        .await;

        assert!(matches!(result, Err(AppError::Internal(_))));
        assert_eq!(provider.userinfo_requests.load(Ordering::SeqCst), 1);
        let user_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE email = $1")
            .bind(&user_email)
            .fetch_one(&pool)
            .await
            .expect("count mismatched subject user");
        assert_eq!(user_count, 0);

        sqlx::query("DELETE FROM oauth_states WHERE id = $1")
            .bind(state_id)
            .execute(&pool)
            .await
            .expect("cleanup subject-mismatch OAuth state");
        server.abort();
    }

    #[tokio::test]
    #[ignore = "requires explicitly authorized isolated PostgreSQL identities and database"]
    async fn wrong_pkce_verifier_stops_before_userinfo_and_session_issuance() {
        let pool = test_pool().await;

        let raw_state = format!("wrong-verifier-state-{}", Uuid::new_v4());
        let browser_proof = "c".repeat(OAUTH_BROWSER_PROOF_LEN);
        let expected_verifier = "A".repeat(43);
        let stored_verifier = "B".repeat(43);
        let state_id = insert_test_oauth_state(
            &pool,
            &raw_state,
            &browser_proof,
            &encrypted_test_verifier(stored_verifier.as_bytes()),
        )
        .await;
        let (provider, base_url, server) = spawn_provider(expected_verifier).await;
        let userinfo_url = format!("{base_url}/userinfo");
        let state = crate::AppState::new_with_google_oidc(
            oauth_test_config(),
            pool.clone(),
            None,
            reqwest::Client::new(),
            crate::common::email::DynEmailSender::Disabled,
            Some(local_oidc_provider(&provider, &base_url)),
        );
        let sessions_before: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sessions")
            .fetch_one(&pool)
            .await
            .expect("count sessions before wrong verifier");

        let result = handle_google_callback_with_endpoints(
            &state,
            "provider-code".into(),
            raw_state,
            &browser_proof,
            None,
            None,
            None,
            GoogleOAuthEndpoints {
                userinfo_url: &userinfo_url,
            },
        )
        .await;

        assert!(result.is_err());
        assert_eq!(
            provider
                .token_verifiers
                .lock()
                .expect("read token recorder")
                .as_slice(),
            &[stored_verifier]
        );
        assert_eq!(provider.userinfo_requests.load(Ordering::SeqCst), 0);
        let sessions_after: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sessions")
            .fetch_one(&pool)
            .await
            .expect("count sessions after wrong verifier");
        assert_eq!(sessions_after, sessions_before);

        let used_at: Option<chrono::DateTime<Utc>> =
            sqlx::query_scalar("SELECT used_at FROM oauth_states WHERE id = $1")
                .bind(state_id)
                .fetch_one(&pool)
                .await
                .expect("read consumed wrong-verifier state");
        assert!(used_at.is_some());
        sqlx::query("DELETE FROM oauth_states WHERE id = $1")
            .bind(state_id)
            .execute(&pool)
            .await
            .expect("cleanup wrong-verifier OAuth state");
        server.abort();
    }

    #[tokio::test]
    #[ignore = "requires explicitly authorized isolated PostgreSQL identities and database"]
    async fn successful_pkce_callback_preserves_the_existing_totp_challenge_path() {
        let pool = test_pool().await;

        let user_sub = format!("oauth-2fa-sub-{}", Uuid::new_v4());
        let user_email = format!("oauth-2fa-{}@example.com", Uuid::new_v4());
        let userinfo = GoogleUserInfo {
            sub: user_sub.clone(),
            email: user_email.clone(),
            email_verified: true,
            name: Some("OAuth 2FA Test User".into()),
            given_name: None,
            family_name: None,
        };
        let (user, _) = link_or_create_user(&pool, &userinfo, None, None)
            .await
            .expect("create OAuth 2FA fixture");
        sqlx::query(
            "UPDATE users
             SET totp_secret_encrypted = 'test-encrypted-secret', totp_enabled_at = NOW()
             WHERE id = $1",
        )
        .bind(user.id)
        .execute(&pool)
        .await
        .expect("enable OAuth 2FA fixture");

        let raw_state = format!("2fa-state-{}", Uuid::new_v4());
        let browser_proof = "d".repeat(OAUTH_BROWSER_PROOF_LEN);
        let verifier = "D".repeat(43);
        let state_id = insert_test_oauth_state(
            &pool,
            &raw_state,
            &browser_proof,
            &encrypted_test_verifier(verifier.as_bytes()),
        )
        .await;
        let (provider, base_url, server) =
            spawn_provider_with_identity(verifier.clone(), user_sub, user_email).await;
        let userinfo_url = format!("{base_url}/userinfo");
        let state = crate::AppState::new_with_google_oidc(
            oauth_test_config(),
            pool.clone(),
            None,
            reqwest::Client::new(),
            crate::common::email::DynEmailSender::Disabled,
            Some(local_oidc_provider(&provider, &base_url)),
        );

        let result = handle_google_callback_with_endpoints(
            &state,
            "provider-code".into(),
            raw_state,
            &browser_proof,
            None,
            None,
            None,
            GoogleOAuthEndpoints {
                userinfo_url: &userinfo_url,
            },
        )
        .await
        .expect("valid PKCE callback should reach the 2FA gate");

        assert!(result.session.is_none());
        assert!(result.tokens.is_none());
        assert!(result.challenge_token.is_some());
        assert_eq!(result.challenge_type.as_deref(), Some("totp"));
        assert_eq!(provider.userinfo_requests.load(Ordering::SeqCst), 1);
        let sessions: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sessions WHERE user_id = $1")
            .bind(user.id)
            .fetch_one(&pool)
            .await
            .expect("count OAuth 2FA sessions");
        assert_eq!(sessions, 0);

        sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user.id)
            .execute(&pool)
            .await
            .expect("cleanup OAuth 2FA user");
        sqlx::query("DELETE FROM oauth_states WHERE id = $1")
            .bind(state_id)
            .execute(&pool)
            .await
            .expect("cleanup OAuth 2FA state");
        server.abort();
    }

    #[tokio::test]
    #[ignore = "requires explicitly authorized isolated PostgreSQL identities and database"]
    async fn google_authentication_denies_privileged_roles_and_preserves_user_login() {
        assert_eq!(
            std::env::var("AUTH_CLOSURE_ISOLATED").as_deref(),
            Ok("1"),
            "this test requires the isolated RBAC database"
        );
        let (_, pools) = isolated_oauth_owner_test_pools(
            PRIVILEGED_ROLE_DATABASE_NAME_ENV,
            PRIVILEGED_ROLE_DATABASE_PREFIX,
            PRIVILEGED_ROLE_SETUP_URL_ENV,
            PRIVILEGED_ROLE_RUNTIME_URL_ENV,
        )
        .await;
        let subject = format!("oauth-assurance-sub-{}", Uuid::new_v4());
        let email = format!("oauth-assurance-{}@example.test", Uuid::new_v4());
        let info = GoogleUserInfo {
            sub: subject.clone(),
            email: email.clone(),
            email_verified: true,
            name: Some("Synthetic OAuth User".into()),
            given_name: None,
            family_name: None,
        };
        let (user, _) = link_or_create_user(&pools.runtime, &info, None, None)
            .await
            .expect("create linked synthetic OAuth account");
        sqlx::query("UPDATE users SET role = 'admin' WHERE id = $1")
            .bind(user.id)
            .execute(&pools.setup)
            .await
            .expect("assign isolated administrative fixture role");
        assert_eq!(
            rbac::repository::find_effective_role(&pools.setup, user.id)
                .await
                .expect("read the effective administrative fixture role"),
            Some(rbac::policy::EffectiveRole::Admin)
        );

        let original_secret = b"synthetic-google-original-secret";
        let replacement_secret = b"synthetic-google-replaced-secret";
        let mut factor_tx = pools.runtime.begin().await.expect("begin factor setup");
        users::repository::find_user_by_id_for_update(&mut *factor_tx, user.id)
            .await
            .expect("lock synthetic OAuth account")
            .expect("synthetic OAuth account exists");
        crate::modules::two_factor::repository::set_user_totp_enabled(
            &mut *factor_tx,
            user.id,
            &encrypted_test_verifier(original_secret),
        )
        .await
        .expect("enable initial synthetic factor");
        factor_tx.commit().await.expect("commit factor setup");

        let verifier = "Q".repeat(43);
        let browser_proof = "q".repeat(OAUTH_BROWSER_PROOF_LEN);
        let (provider, base_url, server) =
            spawn_provider_with_identity(verifier.clone(), subject, email.clone()).await;
        let userinfo_url = format!("{base_url}/userinfo");
        let state = crate::AppState::new_with_google_oidc(
            oauth_test_config(),
            pools.runtime.clone(),
            None,
            reqwest::Client::new(),
            crate::common::email::DynEmailSender::Disabled,
            Some(local_oidc_provider(&provider, &base_url)),
        );
        let google_primary = VerifiedPrimaryAuthentication::from_user(
            &user,
            PrimaryAuthenticationMethod::Google,
            Utc::now(),
        );
        let google_session = crate::modules::auth::service::issue_session_and_tokens(
            &state,
            &user,
            Some(VerifiedAuthentication::factor(
                user.id,
                Some(google_primary),
                VerifiedSecondFactor::Totp,
                Utc::now(),
                user.administrative_security_epoch,
            )),
            None,
            None,
        )
        .await;
        assert!(matches!(google_session, Err(AppError::Authentication(_))));

        let denied_state = format!("google-privileged-{}", Uuid::new_v4());
        let denied_state_id = insert_test_oauth_state(
            &pools.runtime,
            &denied_state,
            &browser_proof,
            &encrypted_test_verifier(verifier.as_bytes()),
        )
        .await;
        let artifacts_before = authentication_artifact_counts(&pools.setup, user.id).await;
        let denied = handle_google_callback_with_endpoints(
            &state,
            "provider-code".into(),
            denied_state,
            &browser_proof,
            None,
            None,
            None,
            GoogleOAuthEndpoints {
                userinfo_url: &userinfo_url,
            },
        )
        .await;
        let artifacts_after = authentication_artifact_counts(&pools.setup, user.id).await;
        assert!(matches!(denied, Err(AppError::Authentication(_))));
        assert_eq!(
            artifacts_after, artifacts_before,
            "Admin Google callback must not create a challenge, session, or refresh token"
        );

        sqlx::query("UPDATE users SET role = 'support' WHERE id = $1")
            .bind(user.id)
            .execute(&pools.setup)
            .await
            .expect("assign isolated Support fixture role");
        assert_eq!(
            rbac::repository::find_effective_role(&pools.setup, user.id)
                .await
                .expect("read the effective Support fixture role"),
            Some(rbac::policy::EffectiveRole::Support)
        );
        let support_state = format!("google-support-{}", Uuid::new_v4());
        let support_state_id = insert_test_oauth_state(
            &pools.runtime,
            &support_state,
            &browser_proof,
            &encrypted_test_verifier(verifier.as_bytes()),
        )
        .await;
        let support_artifacts_before = authentication_artifact_counts(&pools.setup, user.id).await;
        let support_denied = handle_google_callback_with_endpoints(
            &state,
            "provider-code".into(),
            support_state,
            &browser_proof,
            None,
            None,
            None,
            GoogleOAuthEndpoints {
                userinfo_url: &userinfo_url,
            },
        )
        .await;
        let support_artifacts_after = authentication_artifact_counts(&pools.setup, user.id).await;
        assert!(matches!(support_denied, Err(AppError::Authentication(_))));
        assert_eq!(
            support_artifacts_after, support_artifacts_before,
            "Support Google callback must not create a challenge, session, or refresh token"
        );

        sqlx::query("UPDATE users SET role = 'user' WHERE id = $1")
            .bind(user.id)
            .execute(&pools.setup)
            .await
            .expect("restore the synthetic account to ordinary User role");
        let user_state = format!("google-user-{}", Uuid::new_v4());
        let first_state_id = insert_test_oauth_state(
            &pools.runtime,
            &user_state,
            &browser_proof,
            &encrypted_test_verifier(verifier.as_bytes()),
        )
        .await;
        let callback = handle_google_callback_with_endpoints(
            &state,
            "provider-code".into(),
            user_state,
            &browser_proof,
            None,
            None,
            None,
            GoogleOAuthEndpoints {
                userinfo_url: &userinfo_url,
            },
        )
        .await
        .expect("ordinary User Google login remains available");
        let challenge_id = callback.challenge_token.expect("Google requires TOTP");
        let primary: (String, chrono::DateTime<Utc>, i64) = sqlx::query_as(
            "SELECT primary_authentication_method, primary_authentication_verified_at, \
                    administrative_security_epoch FROM auth_challenges WHERE id = $1",
        )
        .bind(challenge_id)
        .fetch_one(&pools.setup)
        .await
        .expect("read stored Google challenge proof");
        assert_eq!(primary.0, "google");
        let code = crate::modules::two_factor::service::build_totp(
            original_secret,
            &state.config.totp_issuer,
            &email,
        )
        .expect("build synthetic Google TOTP")
        .generate_current()
        .expect("generate synthetic Google TOTP");
        let login = crate::modules::two_factor::service::verify_challenge(
            &state,
            challenge_id,
            &code,
            None,
            None,
        )
        .await
        .expect("complete Google and TOTP authentication");
        let session_id = login.session.as_ref().expect("session issued").id;
        let tokens = login.tokens.as_ref().expect("tokens issued");
        let saved: (String, chrono::DateTime<Utc>, String, chrono::DateTime<Utc>, i64) =
            sqlx::query_as(
                "SELECT primary_authentication_method, primary_authentication_verified_at, \
                        second_factor_type, second_factor_verified_at, administrative_security_epoch \
                 FROM sessions WHERE id = $1 AND user_id = $2",
            )
            .bind(session_id)
            .bind(user.id)
            .fetch_one(&pools.setup)
            .await
            .expect("read committed Google session proof");
        assert_eq!(
            (&saved.0, saved.1, saved.4),
            (&primary.0, primary.1, primary.2)
        );
        assert_eq!(saved.2, "totp");
        assert!(saved.3 >= saved.1);
        assert!(!crate::modules::rbac::service::evaluate_global_policy(
            &state,
            &tokens.access_token,
            crate::modules::rbac::policy::Permission::ListUsers,
        )
        .await
        .expect("ordinary Google session has no privileged capability"));

        require_ordinary_user_google_role(&pools.runtime, user.id)
            .await
            .expect("pre-challenge role check accepts the ordinary User");
        let current_user = users::repository::find_user_by_id(&pools.runtime, user.id)
            .await
            .expect("read current OAuth user")
            .expect("OAuth user exists");
        let stale_google_primary = VerifiedPrimaryAuthentication::from_user(
            &current_user,
            PrimaryAuthenticationMethod::Google,
            Utc::now(),
        );
        sqlx::query("UPDATE users SET role = 'admin' WHERE id = $1")
            .bind(user.id)
            .execute(&pools.setup)
            .await
            .expect("promote user after the earlier Google role check");
        let challenges_before_stale_check: i64 =
            sqlx::query_scalar("SELECT count(*) FROM auth_challenges WHERE user_id = $1")
                .bind(user.id)
                .fetch_one(&pools.setup)
                .await
                .expect("count challenges before transactional role recheck");
        let stale_google_challenge =
            crate::modules::two_factor::service::create_login_challenge_with_primary(
                &state,
                user.id,
                crate::modules::two_factor::service::LoginChallengeMethod::Google,
                Some(&stale_google_primary),
                None,
                None,
            )
            .await;
        assert!(matches!(
            stale_google_challenge,
            Err(AppError::Authentication(_))
        ));
        let stale_google_challenge_without_primary =
            crate::modules::two_factor::service::create_login_challenge_with_primary(
                &state,
                user.id,
                crate::modules::two_factor::service::LoginChallengeMethod::Google,
                None,
                None,
                None,
            )
            .await;
        assert!(matches!(
            stale_google_challenge_without_primary,
            Err(AppError::Authentication(_))
        ));
        let challenges_after_stale_check: i64 =
            sqlx::query_scalar("SELECT count(*) FROM auth_challenges WHERE user_id = $1")
                .bind(user.id)
                .fetch_one(&pools.setup)
                .await
                .expect("count challenges after transactional role recheck");
        assert_eq!(
            challenges_after_stale_check, challenges_before_stale_check,
            "the stale Google proof must not leave a challenge for a privileged account"
        );
        sqlx::query("UPDATE users SET role = 'user' WHERE id = $1")
            .bind(user.id)
            .execute(&pools.setup)
            .await
            .expect("restore ordinary User role for remaining OAuth checks");

        let prepared_totp =
            crate::modules::two_factor::repository::get_user_totp_status(&pools.setup, user.id)
                .await
                .expect("read the synthetic callback factor");
        assert!(
            prepared_totp.is_some(),
            "the callback fixture must retain TOTP"
        );
        sqlx::query("UPDATE users SET email_verified_at = NULL WHERE id = $1")
            .bind(user.id)
            .execute(&pools.setup)
            .await
            .expect("prepare the linked account email-verification transition");
        let role_race_trigger_suffix = Uuid::new_v4().simple().to_string();
        let role_race_trigger_name = format!("oauth_race_{role_race_trigger_suffix}");
        let role_race_function_name = format!("oauth_race_fn_{role_race_trigger_suffix}");
        let role_race_function_sql = format!(
            r#"CREATE FUNCTION public.{role_race_function_name}() RETURNS trigger
               LANGUAGE plpgsql SECURITY DEFINER
               SET search_path = pg_catalog, pg_temp
               AS $function$
               BEGIN
                   UPDATE public.users SET role = 'admin'
                   WHERE id = NEW.id AND id = '{user_id}'::uuid;
                   RETURN NEW;
               END;
               $function$"#,
            user_id = user.id,
        );
        sqlx::query(&role_race_function_sql)
            .execute(&pools.setup)
            .await
            .expect("create the isolated role-race trigger function");
        let role_race_trigger_sql = format!(
            r#"CREATE TRIGGER {role_race_trigger_name}
               AFTER UPDATE OF email_verified_at ON public.users
               FOR EACH ROW
               WHEN (
                   OLD.id = '{user_id}'::uuid
                   AND OLD.email_verified_at IS NULL
                   AND NEW.email_verified_at IS NOT NULL
               )
               EXECUTE FUNCTION public.{role_race_function_name}()"#,
            user_id = user.id,
        );
        sqlx::query(&role_race_trigger_sql)
            .execute(&pools.setup)
            .await
            .expect("create the fixture-scoped email-verification role trigger");

        let role_race_state = format!("google-role-race-{}", Uuid::new_v4());
        let role_race_state_id = insert_test_oauth_state(
            &pools.runtime,
            &role_race_state,
            &browser_proof,
            &encrypted_test_verifier(verifier.as_bytes()),
        )
        .await;
        let role_race_challenges_before: i64 =
            sqlx::query_scalar("SELECT count(*) FROM auth_challenges WHERE user_id = $1")
                .bind(user.id)
                .fetch_one(&pools.setup)
                .await
                .expect("count challenges before the full callback race");
        let role_race_sessions_before: i64 =
            sqlx::query_scalar("SELECT count(*) FROM sessions WHERE user_id = $1")
                .bind(user.id)
                .fetch_one(&pools.setup)
                .await
                .expect("count sessions before the full callback race");
        let role_race_refresh_tokens_before: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM refresh_tokens rt \
             JOIN sessions s ON s.id = rt.session_id WHERE s.user_id = $1",
        )
        .bind(user.id)
        .fetch_one(&pools.setup)
        .await
        .expect("count refresh credentials before the full callback race");

        let role_race_callback = handle_google_callback_with_endpoints(
            &state,
            "provider-code".into(),
            role_race_state,
            &browser_proof,
            None,
            None,
            None,
            GoogleOAuthEndpoints {
                userinfo_url: &userinfo_url,
            },
        )
        .await;
        let (role_race_role_after, role_race_email_verified_after): (String, bool) =
            sqlx::query_as("SELECT role, email_verified_at IS NOT NULL FROM users WHERE id = $1")
                .bind(user.id)
                .fetch_one(&pools.setup)
                .await
                .expect("read role and verification state after the callback race");
        let role_race_challenges_after: i64 =
            sqlx::query_scalar("SELECT count(*) FROM auth_challenges WHERE user_id = $1")
                .bind(user.id)
                .fetch_one(&pools.setup)
                .await
                .expect("count challenges after the full callback race");
        let role_race_sessions_after: i64 =
            sqlx::query_scalar("SELECT count(*) FROM sessions WHERE user_id = $1")
                .bind(user.id)
                .fetch_one(&pools.setup)
                .await
                .expect("count sessions after the full callback race");
        let role_race_refresh_tokens_after: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM refresh_tokens rt \
             JOIN sessions s ON s.id = rt.session_id WHERE s.user_id = $1",
        )
        .bind(user.id)
        .fetch_one(&pools.setup)
        .await
        .expect("count refresh credentials after the full callback race");

        sqlx::query(&format!(
            "DROP TRIGGER IF EXISTS {role_race_trigger_name} ON public.users"
        ))
        .execute(&pools.setup)
        .await
        .expect("remove the fixture-scoped email-verification trigger");
        sqlx::query(&format!(
            "DROP FUNCTION IF EXISTS public.{role_race_function_name}()"
        ))
        .execute(&pools.setup)
        .await
        .expect("remove the isolated role-race trigger function");
        sqlx::query("UPDATE users SET role = 'user' WHERE id = $1")
            .bind(user.id)
            .execute(&pools.setup)
            .await
            .expect("restore the synthetic ordinary User after the callback race");

        assert!(
            matches!(role_race_callback, Err(AppError::Authentication(_))),
            "the callback must deny the role change at its final current-role gate"
        );
        assert_eq!(role_race_role_after, "admin");
        assert!(role_race_email_verified_after);
        assert_eq!(role_race_challenges_after, role_race_challenges_before);
        assert_eq!(role_race_sessions_after, role_race_sessions_before);
        assert_eq!(
            role_race_refresh_tokens_after,
            role_race_refresh_tokens_before
        );

        let race_state = format!("google-race-{}", Uuid::new_v4());
        let race_state_id = insert_test_oauth_state(
            &pools.runtime,
            &race_state,
            &browser_proof,
            &encrypted_test_verifier(verifier.as_bytes()),
        )
        .await;
        let (reached_tx, reached_rx) = oneshot::channel();
        let (resume_tx, resume_rx) = oneshot::channel();
        *provider.jwks_gate.lock().expect("configure JWKS gate") = Some(ProviderGate {
            reached: reached_tx,
            resume: resume_rx,
        });
        let old_key = test_signing_key("oauth-assurance-old-key");
        let race_provider = Arc::new(
            crate::modules::oauth::GoogleOidcProvider::new_for_testing(
                "oauth-test-client".into(),
                "oauth-test-secret".into(),
                "http://localhost:3101/api/bff/auth/oauth/google/callback".into(),
                oidc::GOOGLE_ISSUER.into(),
                format!("{base_url}/authorize"),
                format!("{base_url}/token"),
                format!("{base_url}/jwks"),
                CoreJsonWebKeySet::new(vec![old_key.as_verification_key()]),
            )
            .expect("create provider with a stale verification key"),
        );
        let race_state_app = crate::AppState::new_with_google_oidc(
            oauth_test_config(),
            pools.runtime.clone(),
            None,
            reqwest::Client::new(),
            crate::common::email::DynEmailSender::Disabled,
            Some(race_provider),
        );
        let race_browser_proof = browser_proof.clone();
        let race_userinfo_url = userinfo_url.clone();
        let callback_task = tokio::spawn(async move {
            handle_google_callback_with_endpoints(
                &race_state_app,
                "provider-code".into(),
                race_state,
                &race_browser_proof,
                None,
                None,
                None,
                GoogleOAuthEndpoints {
                    userinfo_url: &race_userinfo_url,
                },
            )
            .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(5), reached_rx)
            .await
            .expect("Google proof did not reach the controlled boundary")
            .expect("local provider stopped unexpectedly");

        let mut change = pools
            .runtime
            .begin()
            .await
            .expect("begin factor replacement");
        users::repository::find_user_by_id_for_update(&mut *change, user.id)
            .await
            .expect("lock factor replacement account")
            .expect("account exists");
        crate::modules::two_factor::repository::clear_user_totp(&mut *change, user.id)
            .await
            .expect("disable old factor");
        crate::modules::two_factor::repository::set_user_totp_enabled(
            &mut *change,
            user.id,
            &encrypted_test_verifier(replacement_secret),
        )
        .await
        .expect("enable replacement factor");
        change.commit().await.expect("commit factor replacement");
        resume_tx.send(()).expect("resume local provider");
        let raced = tokio::time::timeout(std::time::Duration::from_secs(5), callback_task)
            .await
            .expect("controlled Google callback timed out")
            .expect("callback task failed")
            .expect("ordinary OAuth continuation remains available");
        let raced_challenge = raced.challenge_token.expect("replacement factor required");
        let saved_primary: (Option<String>, Option<chrono::DateTime<Utc>>, Option<i64>) =
            sqlx::query_as(
                "SELECT primary_authentication_method, primary_authentication_verified_at, \
                        administrative_security_epoch FROM auth_challenges WHERE id = $1",
            )
            .bind(raced_challenge)
            .fetch_one(&pools.setup)
            .await
            .expect("read raced challenge proof");
        assert_eq!(saved_primary, (None, None, None));
        let replacement_code = crate::modules::two_factor::service::build_totp(
            replacement_secret,
            &state.config.totp_issuer,
            &email,
        )
        .expect("build replacement synthetic TOTP")
        .generate_current()
        .expect("generate replacement synthetic TOTP");
        let raced_login = crate::modules::two_factor::service::verify_challenge(
            &state,
            raced_challenge,
            &replacement_code,
            None,
            None,
        )
        .await
        .expect("ordinary login accepts the current factor");
        let raced_id = raced_login
            .session
            .as_ref()
            .expect("raced session issued")
            .id;
        let raced_tokens = raced_login.tokens.as_ref().expect("raced tokens issued");
        let raced_saved: (Option<String>, Option<String>, Option<i64>, i64) = sqlx::query_as(
            "SELECT s.primary_authentication_method, s.second_factor_type, \
                    s.administrative_security_epoch, u.administrative_security_epoch \
             FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id = $1",
        )
        .bind(raced_id)
        .fetch_one(&pools.setup)
        .await
        .expect("read committed raced session state");
        assert_eq!(raced_saved.0, None);
        assert_eq!(raced_saved.1.as_deref(), Some("totp"));
        assert_eq!(raced_saved.2, Some(raced_saved.3));
        assert!(raced_saved.3 > primary.2);
        assert!(!crate::modules::rbac::service::evaluate_global_policy(
            &state,
            &raced_tokens.access_token,
            crate::modules::rbac::policy::Permission::ListUsers,
        )
        .await
        .expect("evaluate stale Google session"));
        crate::modules::auth::service::me(&state, &raced_tokens.access_token)
            .await
            .expect("raced session retains ordinary personal access");

        let mut disable_tx = pools
            .runtime
            .begin()
            .await
            .expect("begin factor disablement");
        users::repository::find_user_by_id_for_update(&mut *disable_tx, user.id)
            .await
            .expect("lock Google-only account")
            .expect("Google-only account exists");
        crate::modules::two_factor::repository::clear_user_totp(&mut *disable_tx, user.id)
            .await
            .expect("disable synthetic factor before Google-only login");
        disable_tx
            .commit()
            .await
            .expect("commit factor disablement");
        let google_only_state = format!("google-only-{}", Uuid::new_v4());
        let google_only_state_id = insert_test_oauth_state(
            &pools.runtime,
            &google_only_state,
            &browser_proof,
            &encrypted_test_verifier(verifier.as_bytes()),
        )
        .await;
        let google_only = handle_google_callback_with_endpoints(
            &state,
            "provider-code".into(),
            google_only_state,
            &browser_proof,
            None,
            None,
            None,
            GoogleOAuthEndpoints {
                userinfo_url: &userinfo_url,
            },
        )
        .await
        .expect("complete local-provider Google-only login");
        let google_only_session = google_only
            .session
            .as_ref()
            .expect("Google-only session")
            .id;
        let google_only_evidence: (
            Option<String>,
            Option<chrono::DateTime<Utc>>,
            Option<String>,
            Option<chrono::DateTime<Utc>>,
            Option<i64>,
            i64,
        ) = sqlx::query_as(
            "SELECT s.primary_authentication_method, s.primary_authentication_verified_at, \
                    s.second_factor_type, s.second_factor_verified_at, \
                    s.administrative_security_epoch, u.administrative_security_epoch \
             FROM public.sessions s JOIN public.users u ON u.id = s.user_id \
             WHERE s.id = $1 AND s.user_id = $2",
        )
        .bind(google_only_session)
        .bind(user.id)
        .fetch_one(&pools.setup)
        .await
        .expect("read committed Google-only session evidence");
        assert_eq!(google_only_evidence.0.as_deref(), Some("google"));
        assert!(google_only_evidence.1.is_some());
        assert_eq!(
            (google_only_evidence.2, google_only_evidence.3),
            (None, None)
        );
        assert_eq!(google_only_evidence.4, Some(google_only_evidence.5));
        let google_only_token = &google_only
            .tokens
            .as_ref()
            .expect("Google-only tokens")
            .access_token;
        assert!(!crate::modules::rbac::service::evaluate_global_policy(
            &state,
            google_only_token,
            crate::modules::rbac::policy::Permission::AccessAdministrativePanel,
        )
        .await
        .expect("evaluate Google-only session"));
        let google_only_user = crate::modules::auth::service::me(&state, google_only_token)
            .await
            .expect("Google-only session retains ordinary personal access");
        assert_eq!(google_only_user.id, user.id);

        let mut owner_factor_tx = pools
            .runtime
            .begin()
            .await
            .expect("begin Owner factor setup");
        users::repository::find_user_by_id_for_update(&mut *owner_factor_tx, user.id)
            .await
            .expect("lock synthetic Owner callback account")
            .expect("synthetic Owner callback account exists");
        crate::modules::two_factor::repository::set_user_totp_enabled(
            &mut *owner_factor_tx,
            user.id,
            &encrypted_test_verifier(replacement_secret),
        )
        .await
        .expect("enable a factor so an allowed callback would create a challenge");
        owner_factor_tx
            .commit()
            .await
            .expect("commit Owner factor setup");

        let existing_owner_count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM public.owner_assignment")
                .fetch_one(&pools.setup)
                .await
                .expect("check the isolated Owner singleton before its fixture");
        assert_eq!(
            existing_owner_count, 0,
            "Owner callback coverage requires a fresh disposable isolated database"
        );
        let base_role: String = sqlx::query_scalar("SELECT role FROM public.users WHERE id = $1")
            .bind(user.id)
            .fetch_one(&pools.setup)
            .await
            .expect("read the Owner fixture base role");
        assert_eq!(base_role, "user");
        let mut owner_tx = pools
            .setup
            .begin()
            .await
            .expect("begin Owner assignment fixture");
        let owner_event_id: Uuid = sqlx::query_scalar(
            "INSERT INTO public.administrative_audit_events \
             (actor_kind, target_user_id, action, outcome, reason, before_role, after_role, correlation_id) \
             VALUES ('private_provisioner', $1, 'owner_provisioned', 'success', \
                     'owner_provisioning', 'user', 'owner', $2) RETURNING event_id",
        )
        .bind(user.id)
        .bind(Uuid::new_v4())
        .fetch_one(&mut *owner_tx)
        .await
        .expect("insert isolated Owner assignment audit fixture");
        sqlx::query(
            "INSERT INTO public.owner_assignment (user_id, audit_event_id) VALUES ($1, $2)",
        )
        .bind(user.id)
        .bind(owner_event_id)
        .execute(&mut *owner_tx)
        .await
        .expect("assign the effective Owner role through its protected table");
        owner_tx
            .commit()
            .await
            .expect("commit Owner assignment fixture");
        assert_eq!(
            rbac::repository::find_effective_role(&pools.setup, user.id)
                .await
                .expect("read the effective Owner fixture role"),
            Some(rbac::policy::EffectiveRole::Owner)
        );

        let owner_state = format!("google-owner-{}", Uuid::new_v4());
        let owner_state_id = insert_test_oauth_state(
            &pools.runtime,
            &owner_state,
            &browser_proof,
            &encrypted_test_verifier(verifier.as_bytes()),
        )
        .await;
        let owner_artifacts_before = authentication_artifact_counts(&pools.setup, user.id).await;
        let owner_denied = handle_google_callback_with_endpoints(
            &state,
            "provider-code".into(),
            owner_state,
            &browser_proof,
            None,
            None,
            None,
            GoogleOAuthEndpoints {
                userinfo_url: &userinfo_url,
            },
        )
        .await;
        let owner_artifacts_after = authentication_artifact_counts(&pools.setup, user.id).await;
        assert!(matches!(owner_denied, Err(AppError::Authentication(_))));
        assert_eq!(
            owner_artifacts_after, owner_artifacts_before,
            "Owner Google callback must not create a challenge, session, or refresh token"
        );

        // The protected singleton Owner fixture requires this isolated database to be discarded
        sqlx::query("DELETE FROM oauth_states WHERE id = ANY($1)")
            .bind(
                &[
                    denied_state_id,
                    support_state_id,
                    first_state_id,
                    role_race_state_id,
                    race_state_id,
                    google_only_state_id,
                    owner_state_id,
                ][..],
            )
            .execute(&pools.setup)
            .await
            .expect("remove synthetic OAuth states");
        server.abort();
    }

    #[tokio::test]
    #[ignore = "requires explicitly authorized isolated PostgreSQL identities and database"]
    async fn google_challenge_creation_rejects_a_stale_privileged_role() {
        assert_eq!(
            std::env::var("AUTH_CLOSURE_ISOLATED").as_deref(),
            Ok("1"),
            "this test requires the isolated RBAC database"
        );
        let pools = auth_closure::try_pools(8)
            .await
            .expect("isolated setup and runtime databases are required");
        let subject = format!("oauth-role-race-sub-{}", Uuid::new_v4());
        let email = format!("oauth-role-race-{}@example.test", Uuid::new_v4());
        let info = GoogleUserInfo {
            sub: subject,
            email,
            email_verified: true,
            name: Some("Synthetic OAuth Race User".into()),
            given_name: None,
            family_name: None,
        };
        let (user, action) = link_or_create_user(&pools.runtime, &info, None, None)
            .await
            .expect("create the synthetic ordinary OAuth account");
        assert_eq!(action, "new_account");
        require_ordinary_user_google_role(&pools.runtime, user.id)
            .await
            .expect("observe the account as an ordinary User before promotion");

        let state = crate::AppState::new(
            oauth_test_config(),
            pools.runtime.clone(),
            None,
            reqwest::Client::new(),
            crate::common::email::DynEmailSender::Disabled,
        );
        let mut factor_tx = pools.runtime.begin().await.expect("begin factor setup");
        users::repository::find_user_by_id_for_update(&mut *factor_tx, user.id)
            .await
            .expect("lock the synthetic OAuth account")
            .expect("the synthetic OAuth account exists");
        crate::modules::two_factor::repository::set_user_totp_enabled(
            &mut *factor_tx,
            user.id,
            &encrypted_test_verifier(b"synthetic-google-role-race-secret"),
        )
        .await
        .expect("enable the synthetic account's TOTP factor");
        factor_tx.commit().await.expect("commit factor setup");

        let current_user = users::repository::find_user_by_id(&pools.runtime, user.id)
            .await
            .expect("read the current synthetic account")
            .expect("the synthetic account exists");
        let stale_google_primary = VerifiedPrimaryAuthentication::from_user(
            &current_user,
            PrimaryAuthenticationMethod::Google,
            Utc::now(),
        );
        sqlx::query("UPDATE users SET role = 'admin' WHERE id = $1")
            .bind(user.id)
            .execute(&pools.setup)
            .await
            .expect("promote the isolated fixture after its User-role observation");

        let before: (i64, i64, i64) = sqlx::query_as(
            "SELECT \
                (SELECT count(*) FROM public.auth_challenges WHERE user_id = $1), \
                (SELECT count(*) FROM public.sessions WHERE user_id = $1), \
                (SELECT count(*) FROM public.refresh_tokens rt \
                 JOIN public.sessions s ON s.id = rt.session_id WHERE s.user_id = $1)",
        )
        .bind(user.id)
        .fetch_one(&pools.setup)
        .await
        .expect("read challenge and credential counts before stale helper invocation");
        let outcome = crate::modules::two_factor::service::create_login_challenge_with_primary(
            &state,
            user.id,
            crate::modules::two_factor::service::LoginChallengeMethod::Google,
            Some(&stale_google_primary),
            None,
            None,
        )
        .await;
        let role_after: String = sqlx::query_scalar("SELECT role FROM public.users WHERE id = $1")
            .bind(user.id)
            .fetch_one(&pools.setup)
            .await
            .expect("read the promoted fixture role");
        let after: (i64, i64, i64) = sqlx::query_as(
            "SELECT \
                (SELECT count(*) FROM public.auth_challenges WHERE user_id = $1), \
                (SELECT count(*) FROM public.sessions WHERE user_id = $1), \
                (SELECT count(*) FROM public.refresh_tokens rt \
                 JOIN public.sessions s ON s.id = rt.session_id WHERE s.user_id = $1)",
        )
        .bind(user.id)
        .fetch_one(&pools.setup)
        .await
        .expect("read challenge and credential counts after stale helper invocation");
        sqlx::query("DELETE FROM public.users WHERE id = $1")
            .bind(user.id)
            .execute(&pools.setup)
            .await
            .expect("remove the synthetic OAuth account");

        assert_eq!(role_after, "admin");
        assert!(matches!(outcome, Err(AppError::Authentication(_))));
        assert_eq!(after, before);
    }

    #[tokio::test]
    #[ignore = "requires explicitly authorized isolated PostgreSQL identities and database"]
    async fn google_callback_rechecks_role_after_guarded_promotion_commits() {
        assert_eq!(
            std::env::var("AUTH_CLOSURE_ISOLATED").as_deref(),
            Ok("1"),
            "this test requires the isolated RBAC database"
        );
        assert_eq!(
            std::env::var("RBAC_TEST_ISOLATED").as_deref(),
            Ok("1"),
            "this test requires explicit isolated test consent"
        );
        let (database_name, pools) = isolated_oauth_owner_test_pools(
            OWNER_CALLBACK_DATABASE_NAME_ENV,
            OWNER_CALLBACK_DATABASE_PREFIX,
            OWNER_CALLBACK_SETUP_URL_ENV,
            OWNER_CALLBACK_RUNTIME_URL_ENV,
        )
        .await;

        tokio::time::timeout(std::time::Duration::from_secs(90), async {
            let owner_count: i64 =
                sqlx::query_scalar("SELECT count(*) FROM public.owner_assignment")
                    .fetch_one(&pools.setup)
                    .await
                    .expect("verify the isolated database has no pre-existing Owner");
            assert_eq!(owner_count, 0, "the test needs a fresh Owner singleton");

            let runtime_database_url = std::env::var(OWNER_CALLBACK_RUNTIME_URL_ENV)
                .expect("the case-specific isolated runtime URL is required");
            let callback_pool = isolated_named_runtime_pool(
                &runtime_database_url,
                &database_name,
                "aa_google_role_callback",
            )
            .await;
            let promotion_pool = isolated_named_runtime_pool(
                &runtime_database_url,
                &database_name,
                "aa_google_role_promotion",
            )
            .await;
            let callback_backend_pid = runtime_backend_pid(&callback_pool).await;
            let promotion_backend_pid = runtime_backend_pid(&promotion_pool).await;
            assert_ne!(callback_backend_pid, promotion_backend_pid);
            pools.runtime.close().await;

            let mut config = oauth_test_config();
            config.turnstile_enabled = false;
            config.jwt_access_secret = "isolated-google-role-promotion-jwt-secret".into();
            let verifier = "G".repeat(43);
            let subject = format!("oauth-role-race-sub-{}", Uuid::new_v4());
            let owner_account = insert_local_test_account(&callback_pool).await;
            assign_synthetic_owner(&pools.setup, owner_account.id).await;
            let owner_session = authenticate_local_test_account(
                &AppState::new(
                    config.clone(),
                    callback_pool.clone(),
                    None,
                    reqwest::Client::new(),
                    crate::common::email::DynEmailSender::Disabled,
                ),
                &owner_account,
            )
            .await;

            let candidate = insert_local_test_account(&callback_pool).await;
            let origin_session = authenticate_local_test_account(
                &AppState::new(
                    config.clone(),
                    callback_pool.clone(),
                    None,
                    reqwest::Client::new(),
                    crate::common::email::DynEmailSender::Disabled,
                ),
                &candidate,
            )
            .await;
            let origin_security_epoch = origin_session.security_epoch;

            let (provider, base_url, server) = spawn_provider_with_identity(
                verifier.clone(),
                subject.clone(),
                candidate.email.clone(),
            )
            .await;
            let userinfo_url = format!("{base_url}/userinfo");
            let state = crate::AppState::new_with_google_oidc(
                config.clone(),
                callback_pool.clone(),
                None,
                reqwest::Client::new(),
                crate::common::email::DynEmailSender::Disabled,
                Some(local_oidc_provider(&provider, &base_url)),
            );
            let promotion_state = crate::AppState::new(
                config,
                promotion_pool.clone(),
                None,
                reqwest::Client::new(),
                crate::common::email::DynEmailSender::Disabled,
            );

            let linked_account = oauth_accounts::repository::create_oauth_account(
                &state.db,
                candidate.id,
                "google",
                &subject,
                Some(&candidate.email),
                Some(true),
            )
            .await
            .expect("link the controlled Google identity after local-origin evidence");
            assert!(origin_session.created_at < linked_account.created_at);
            let linked_security_epoch: i64 = sqlx::query_scalar(
                "UPDATE public.users \
                 SET administrative_security_epoch = administrative_security_epoch + 1 \
                 WHERE id = $1 \
                 RETURNING administrative_security_epoch",
            )
            .bind(candidate.id)
            .fetch_one(&state.db)
            .await
            .expect("advance the candidate epoch for the new provider credential");
            assert_eq!(linked_security_epoch, origin_security_epoch + 1);

            let current_local_session = authenticate_local_test_account(&state, &candidate).await;
            assert_eq!(current_local_session.security_epoch, linked_security_epoch);
            let candidate_authority = rbac::repository::find_live_actor_authority(
                &pools.setup,
                candidate.id,
                current_local_session.id,
            )
            .await
            .expect("read the linked candidate's live D-010 authority")
            .expect("the linked candidate remains an eligible account");
            assert_eq!(candidate_authority.role, rbac::policy::EffectiveRole::User);
            assert_eq!(candidate_authority.status, "active");
            assert!(candidate_authority.email_verified);
            assert!(candidate_authority.has_local_password);
            assert!(candidate_authority.has_current_local_totp_proof);
            assert!(candidate_authority.local_origin_proven);

            let owner_session_row: Uuid =
                sqlx::query_scalar("SELECT id FROM public.sessions WHERE id = $1 AND user_id = $2")
                    .bind(owner_session.id)
                    .bind(owner_account.id)
                    .fetch_one(&pools.setup)
                    .await
                    .expect("confirm the Owner's current local session is persisted");
            assert_eq!(owner_session_row, owner_session.id);
            assert_eq!(
                rbac::repository::find_effective_role(&pools.setup, owner_account.id)
                    .await
                    .expect("read the isolated Owner authority"),
                Some(rbac::policy::EffectiveRole::Owner)
            );

            let operation = rbac::operation::SensitiveOperation::ChangeRole {
                previous_role: rbac::policy::AssignedRole::User,
                new_role: rbac::policy::AssignedRole::Admin,
            };
            let proof = rbac::confirmation::confirm_local(
                &state,
                &owner_session.access_token,
                candidate.id,
                operation,
                GOOGLE_ROLE_RACE_PASSWORD,
                &current_totp_code(&state, &owner_account),
            )
            .await
            .expect("issue the Owner's current password-and-TOTP role-change proof");

            let (ordinary_result, ordinary_state_id) =
                controlled_google_callback(&state, &userinfo_url, &verifier, None).await;
            let ordinary = ordinary_result
                .expect("an eligible ordinary User's Google callback creates a challenge");
            assert!(ordinary.session.is_none());
            assert!(ordinary.tokens.is_none());
            assert_eq!(ordinary.challenge_type.as_deref(), Some("totp"));
            let first_challenge = ordinary
                .challenge_token
                .expect("ordinary Google authentication must issue a TOTP challenge");
            let ordinary_state_consumed: bool = sqlx::query_scalar(
                "SELECT used_at IS NOT NULL FROM public.oauth_states WHERE id = $1",
            )
            .bind(ordinary_state_id)
            .fetch_one(&pools.setup)
            .await
            .expect("inspect consumed ordinary OAuth state");
            assert!(ordinary_state_consumed);
            let first_challenge_result = crate::modules::two_factor::service::verify_challenge(
                &state,
                first_challenge,
                &current_totp_code(&state, &candidate),
                None,
                None,
            )
            .await
            .expect("complete an ordinary User's Google TOTP challenge");
            let google_session = first_challenge_result
                .session
                .expect("ordinary Google authentication must persist a session");
            let google_access_token = first_challenge_result
                .tokens
                .expect("ordinary Google authentication must issue credentials")
                .access_token;
            let google_evidence: (String, String, i64, i64, bool) = sqlx::query_as(
                "SELECT s.primary_authentication_method::text, s.second_factor_type::text, \
                        s.administrative_security_epoch, u.administrative_security_epoch, \
                        s.revoked_at IS NULL AND s.expires_at > clock_timestamp() \
                 FROM public.sessions s JOIN public.users u ON u.id = s.user_id \
                 WHERE s.id = $1 AND s.user_id = $2",
            )
            .bind(google_session.id)
            .bind(candidate.id)
            .fetch_one(&pools.setup)
            .await
            .expect("inspect the persisted Google/TOTP session assurance");
            assert_eq!(google_evidence.0, "google");
            assert_eq!(google_evidence.1, "totp");
            assert_eq!(google_evidence.2, google_evidence.3);
            assert!(google_evidence.4);

            let (pending_result, _pending_state_id) =
                controlled_google_callback(&state, &userinfo_url, &verifier, None).await;
            let pending = pending_result
                .expect("the still ordinary User can receive a second Google challenge");
            let pending_challenge = pending
                .challenge_token
                .expect("the pre-promotion challenge must be persisted");
            assert_eq!(pending.challenge_type.as_deref(), Some("totp"));
            let pending_before: (String, bool) = sqlx::query_as(
                "SELECT challenge_type, used_at IS NULL \
                 FROM public.auth_challenges WHERE id = $1 AND user_id = $2",
            )
            .bind(pending_challenge)
            .bind(candidate.id)
            .fetch_one(&pools.setup)
            .await
            .expect("inspect the challenge created before role promotion");
            assert_eq!(pending_before, ("totp".into(), true));

            let artifacts_before_race =
                authentication_artifact_counts(&pools.setup, candidate.id).await;
            let role_before_race: String =
                sqlx::query_scalar("SELECT role FROM public.users WHERE id = $1")
                    .bind(candidate.id)
                    .fetch_one(&pools.setup)
                    .await
                    .expect(
                        "confirm the callback target is still an ordinary User before the race",
                    );
            assert_eq!(role_before_race, "user");

            let mut audit_gate = pools
                .setup
                .begin()
                .await
                .expect("begin the isolated required-audit lock gate");
            sqlx::query("SET LOCAL statement_timeout = '10s'")
                .execute(&mut *audit_gate)
                .await
                .expect("bound the isolated audit lock gate statement time");
            sqlx::query("SET LOCAL lock_timeout = '3s'")
                .execute(&mut *audit_gate)
                .await
                .expect("bound the isolated audit lock gate lock wait");
            sqlx::query("SET LOCAL idle_in_transaction_session_timeout = '10s'")
                .execute(&mut *audit_gate)
                .await
                .expect("bound the isolated audit lock gate idle time");
            sqlx::query("LOCK TABLE public.administrative_audit_events IN EXCLUSIVE MODE")
                .execute(&mut *audit_gate)
                .await
                .expect("hold only the required role-change audit table lock");
            let audit_gate_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
                .fetch_one(&mut *audit_gate)
                .await
                .expect("identify the isolated audit lock gate backend");
            assert_ne!(audit_gate_pid, callback_backend_pid);
            assert_ne!(audit_gate_pid, promotion_backend_pid);

            let callback_gate = Arc::new(CallbackRoleCheckGate::new());
            let callback_state = state.clone();
            let callback_userinfo_url = userinfo_url.clone();
            let callback_verifier = verifier.clone();
            let callback_gate_for_task = callback_gate.clone();
            let mut callback_task = tokio::spawn(async move {
                controlled_google_callback(
                    &callback_state,
                    &callback_userinfo_url,
                    &callback_verifier,
                    Some(&callback_gate_for_task),
                )
                .await
            });
            callback_gate
                .wait_until_entered()
                .await
                .expect("the actual Google callback passes its pre-challenge User-role check");

            let promotion_state_for_task = promotion_state.clone();
            let owner_token = owner_session.access_token.clone();
            let proof_id = proof.id();
            let proof_secret = proof.secret().to_owned();
            let correlation_id = Uuid::new_v4();
            let mut promotion_task = tokio::spawn(async move {
                rbac::transaction::execute_synthetic_with_bearer(
                    &promotion_state_for_task,
                    &owner_token,
                    candidate.id,
                    operation,
                    proof_id,
                    &proof_secret,
                    correlation_id,
                    false,
                )
                .await
            });
            let promotion_blockers = tokio::select! {
                _result = &mut promotion_task => {
                    panic!("guarded promotion completed before its required audit lock")
                },
                blockers = wait_for_direct_blocker(
                    &pools.setup,
                    promotion_backend_pid,
                    audit_gate_pid,
                ) => blockers,
            };
            assert!(
                promotion_blockers.contains(&audit_gate_pid),
                "guarded promotion must wait on the held required-audit table lock"
            );
            let uncommitted_role: String =
                sqlx::query_scalar("SELECT role FROM public.users WHERE id = $1")
                    .bind(candidate.id)
                    .fetch_one(&pools.setup)
                    .await
                    .expect("read the target role from a separate committed snapshot");
            assert_eq!(
                uncommitted_role, "user",
                "the role update remains uncommitted while its required audit waits"
            );

            callback_gate
                .release()
                .expect("release the callback after its ordinary-role observation");
            let callback_blockers = tokio::select! {
                _result = &mut callback_task => {
                    panic!("Google callback completed without waiting for the promotion row lock")
                },
                blockers = wait_for_direct_blocker(
                    &pools.setup,
                    callback_backend_pid,
                    promotion_backend_pid,
                ) => blockers,
            };
            assert!(
                callback_blockers.contains(&promotion_backend_pid),
                "callback must block directly behind the guarded promotion transaction"
            );

            audit_gate
                .commit()
                .await
                .expect("release the required-audit lock and allow the role transaction to commit");
            let promotion_event =
                tokio::time::timeout(std::time::Duration::from_secs(15), &mut promotion_task)
                    .await
                    .expect("guarded promotion exceeded its bounded completion time")
                    .expect("join the guarded promotion task")
                    .expect("the Owner's guarded User-to-Admin promotion must commit");
            let (callback_result, race_state_id) =
                tokio::time::timeout(std::time::Duration::from_secs(15), &mut callback_task)
                    .await
                    .expect("Google callback exceeded its bounded completion time")
                    .expect("join the actual Google callback task");
            assert!(matches!(callback_result, Err(AppError::Authentication(_))));

            let race_state_consumed: bool = sqlx::query_scalar(
                "SELECT used_at IS NOT NULL FROM public.oauth_states WHERE id = $1",
            )
            .bind(race_state_id)
            .fetch_one(&pools.setup)
            .await
            .expect("inspect OAuth state consumed by the denied callback");
            assert!(race_state_consumed);
            let committed_role: String =
                sqlx::query_scalar("SELECT role FROM public.users WHERE id = $1")
                    .bind(candidate.id)
                    .fetch_one(&pools.setup)
                    .await
                    .expect("inspect the committed role after the guarded promotion");
            assert_eq!(committed_role, "admin");
            assert_eq!(
                rbac::repository::find_effective_role(&pools.setup, candidate.id)
                    .await
                    .expect("resolve the committed effective role"),
                Some(rbac::policy::EffectiveRole::Admin)
            );
            let proof_consumed: bool = sqlx::query_scalar(
                "SELECT consumed_at IS NOT NULL \
                 FROM public.administrative_action_proofs WHERE id = $1",
            )
            .bind(proof.id())
            .fetch_one(&pools.setup)
            .await
            .expect("inspect the consumed one-use Owner action proof");
            assert!(proof_consumed);
            let promotion_audits: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM public.administrative_audit_events \
                 WHERE event_id = $1 AND actor_user_id = $2 AND actor_session_id = $3 \
                   AND target_user_id = $4 AND action = 'role_changed' AND outcome = 'success' \
                   AND before_role = 'user' AND after_role = 'admin' \
                   AND actor_effective_role = 'owner' AND correlation_id = $5",
            )
            .bind(promotion_event)
            .bind(owner_account.id)
            .bind(owner_session.id)
            .bind(candidate.id)
            .bind(correlation_id)
            .fetch_one(&pools.setup)
            .await
            .expect("inspect the committed guarded role-change audit");
            assert_eq!(promotion_audits, 1);
            assert_eq!(
                authentication_artifact_counts(&pools.setup, candidate.id).await,
                artifacts_before_race,
                "denied racing callback must add no challenge, session, or refresh token"
            );

            let google_session_live: (bool, String, String, i64) = sqlx::query_as(
                "SELECT s.revoked_at IS NULL AND s.expires_at > clock_timestamp(), \
                        s.primary_authentication_method::text, s.second_factor_type::text, \
                        s.administrative_security_epoch \
                 FROM public.sessions s WHERE s.id = $1 AND s.user_id = $2",
            )
            .bind(google_session.id)
            .bind(candidate.id)
            .fetch_one(&pools.setup)
            .await
            .expect("inspect the pre-promotion Google session after promotion");
            assert!(google_session_live.0);
            assert_eq!(google_session_live.1, "google");
            assert_eq!(google_session_live.2, "totp");
            assert_eq!(google_session_live.3, google_evidence.3);
            let admin_authority_from_google_session = rbac::service::evaluate_global_policy(
                &state,
                &google_access_token,
                rbac::policy::Permission::AccessAdministrativePanel,
            )
            .await
            .expect("evaluate the persisted Google session against current Admin policy");
            assert!(!admin_authority_from_google_session);

            let pending_after_race: (String, bool) = sqlx::query_as(
                "SELECT challenge_type, used_at IS NULL \
                 FROM public.auth_challenges WHERE id = $1 AND user_id = $2",
            )
            .bind(pending_challenge)
            .bind(candidate.id)
            .fetch_one(&pools.setup)
            .await
            .expect("confirm the previously issued challenge remains available after promotion");
            assert_eq!(pending_after_race, ("totp".into(), true));
            let counts_before_completion =
                authentication_artifact_counts(&pools.setup, candidate.id).await;
            let late_challenge_result = crate::modules::two_factor::service::verify_challenge(
                &state,
                pending_challenge,
                &current_totp_code(&state, &candidate),
                None,
                None,
            )
            .await;
            assert!(matches!(
                late_challenge_result,
                Err(AppError::Authentication(_))
            ));
            let pending_after_completion: (String, bool) = sqlx::query_as(
                "SELECT challenge_type, used_at IS NOT NULL \
                 FROM public.auth_challenges WHERE id = $1 AND user_id = $2",
            )
            .bind(pending_challenge)
            .bind(candidate.id)
            .fetch_one(&pools.setup)
            .await
            .expect("inspect the challenge consumed after correct TOTP verification");
            assert_eq!(pending_after_completion, ("totp".into(), true));
            assert_eq!(
                authentication_artifact_counts(&pools.setup, candidate.id).await,
                counts_before_completion,
                "late challenge verification must issue no session or refresh token"
            );

            assert_eq!(provider.userinfo_requests.load(Ordering::SeqCst), 3);
            server.abort();
            callback_pool.close().await;
            promotion_pool.close().await;
        })
        .await
        .expect("Google callback and guarded promotion scenario exceeded its 90-second limit");

        pools.setup.close().await;
    }

    #[test]
    fn subject_hint_is_bounded_and_does_not_verify_the_token() {
        let signing_key = test_signing_key(TEST_RSA_KEY_ID);
        let now = Utc::now();
        let token = signed_test_id_token(
            &signing_key,
            "synthetic-subject",
            oidc::GOOGLE_ISSUER,
            vec!["oauth-test-client"],
            Some("test-oauth-nonce"),
            None,
            now,
            now + Duration::hours(1),
            TestAtHash::Absent,
        );
        assert_eq!(
            untrusted_subject_hint(&token).as_deref(),
            Some("synthetic-subject")
        );
        assert!(untrusted_subject_hint("not-a-token").is_none());
        assert!(untrusted_subject_hint(&"a".repeat(16_385)).is_none());
    }

    #[test]
    fn google_authentication_is_limited_to_the_effective_user_role() {
        use crate::modules::rbac::policy::EffectiveRole;

        assert!(google_login_role_allowed(EffectiveRole::User));
        assert!(!google_login_role_allowed(EffectiveRole::Support));
        assert!(!google_login_role_allowed(EffectiveRole::Admin));
        assert!(!google_login_role_allowed(EffectiveRole::Owner));
    }

    #[test]
    fn oauth_browser_proof_hash_round_trip() {
        let proof = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO-_";
        assert_eq!(proof.len(), OAUTH_BROWSER_PROOF_LEN);
        assert_eq!(
            hash_oauth_browser_proof(proof),
            hex::encode(Sha256::digest(proof.as_bytes()))
        );
        assert!(validate_oauth_browser_proof(proof).is_ok());
    }

    #[test]
    fn oauth_browser_proof_validation_rejects_untrusted_shapes() {
        assert!(validate_oauth_browser_proof("").is_err());
        assert!(validate_oauth_browser_proof("short").is_err());
        let whitespace = " ".repeat(OAUTH_BROWSER_PROOF_LEN);
        assert!(validate_oauth_browser_proof(&whitespace).is_err());
    }

    #[test]
    fn different_states_produce_different_hashes() {
        let (raw1, hash1, _) = generate_oauth_state();
        let (raw2, hash2, _) = generate_oauth_state();
        assert_ne!(raw1, raw2);
        assert_ne!(hash1, hash2);
    }

    #[test]
    fn provider_name_part_trims_and_rejects_invalid_values() {
        assert_eq!(
            provider_name_part(Some("  Given  ")).as_deref(),
            Some("Given")
        );
        assert!(provider_name_part(None).is_none());
        assert!(provider_name_part(Some("   ")).is_none());
        assert!(provider_name_part(Some(&"a".repeat(101))).is_none());
    }

    #[tokio::test]
    #[ignore = "requires explicitly authorized isolated PostgreSQL identities and database"]
    async fn oauth_account_resolution_allows_active_and_rejects_non_active() {
        use crate::modules::rbac::policy::AssignedRole;

        let pool = test_pool().await;

        let active_info = GoogleUserInfo {
            sub: format!("oauth-active-{}", Uuid::new_v4()),
            email: format!("oauth-active-{}@example.com", Uuid::new_v4()),
            email_verified: true,
            name: Some("Active OAuth User".into()),
            given_name: Some("Active".into()),
            family_name: Some("OAuth".into()),
        };
        let (active_user, action) = link_or_create_user(&pool, &active_info, None, None)
            .await
            .expect("active OAuth account should resolve");
        assert_eq!(action, "new_account");
        assert_eq!(active_user.status, "active");
        assert_eq!(active_user.role, AssignedRole::User);
        assert_eq!(active_user.first_name.as_deref(), Some("Active"));
        assert_eq!(active_user.last_name.as_deref(), Some("OAuth"));
        let persisted_password_hash: Option<String> =
            sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1")
                .bind(active_user.id)
                .fetch_one(&pool)
                .await
                .expect("read persisted Google-only account password");
        assert!(
            persisted_password_hash.is_none(),
            "Google-only account must remain passwordless"
        );
        let active_account_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM oauth_accounts WHERE user_id = $1")
                .bind(active_user.id)
                .fetch_one(&pool)
                .await
                .expect("count active OAuth link");
        assert_eq!(active_account_count, 1);

        let legacy_user_id = Uuid::new_v4();
        let legacy_email = format!("oauth-legacy-{}@example.com", Uuid::new_v4());
        let legacy_sub = format!("oauth-legacy-{}", Uuid::new_v4());
        sqlx::query(
            "INSERT INTO users (id, email, password_hash, name, status, email_verified_at, role) \
             VALUES ($1, $2, NULL, 'Legacy OAuth User', 'active', NOW(), 'user')",
        )
        .bind(legacy_user_id)
        .bind(&legacy_email)
        .execute(&pool)
        .await
        .expect("insert legacy OAuth user");
        crate::modules::oauth_accounts::repository::create_oauth_account(
            &pool,
            legacy_user_id,
            "google",
            &legacy_sub,
            Some(&legacy_email),
            Some(true),
        )
        .await
        .expect("create legacy OAuth link");

        let legacy_info = GoogleUserInfo {
            sub: legacy_sub.clone(),
            email: legacy_email.clone(),
            email_verified: true,
            name: Some("Legacy OAuth User".into()),
            given_name: Some("Recovered".into()),
            family_name: Some("Provider".into()),
        };
        let (recovered_user, action) = link_or_create_user(&pool, &legacy_info, None, None)
            .await
            .expect("legacy OAuth account should resolve");
        assert_eq!(action, "existing_linked");
        assert_eq!(recovered_user.role, AssignedRole::User);
        assert_eq!(recovered_user.first_name.as_deref(), Some("Recovered"));
        assert_eq!(recovered_user.last_name.as_deref(), Some("Provider"));

        let changed_provider_info = GoogleUserInfo {
            given_name: Some("Changed".into()),
            family_name: Some("Provider".into()),
            ..legacy_info
        };
        let (unchanged_user, _) = link_or_create_user(&pool, &changed_provider_info, None, None)
            .await
            .expect("existing OAuth account should remain linked");
        assert_eq!(unchanged_user.first_name.as_deref(), Some("Recovered"));
        assert_eq!(unchanged_user.last_name.as_deref(), Some("Provider"));
        assert_eq!(unchanged_user.role, AssignedRole::User);

        // The active OAuth account uses the same final issuer as password and
        // challenge completion paths. This verifies the status-gated OAuth
        // resolution can reach a real session/token pair.
        let state = crate::AppState::new(
            crate::config::AppConfig::default(),
            pool.clone(),
            None,
            reqwest::Client::new(),
            crate::common::email::DynEmailSender::Disabled,
        );
        let issued = crate::modules::auth::service::issue_session_and_tokens(
            &state,
            &active_user,
            None,
            None,
            None,
        )
        .await
        .expect("active OAuth account should receive a session");
        assert!(issued.session.is_some());
        assert!(issued.tokens.is_some());

        // A linked non-active account must fail before callback-side
        // auto-verification, linking, challenge creation, or issuance.
        let linked_non_active_id = Uuid::new_v4();
        let linked_non_active_email =
            format!("oauth-linked-disabled-{}@example.com", Uuid::new_v4());
        let linked_non_active_sub = format!("oauth-linked-disabled-{}", Uuid::new_v4());
        sqlx::query(
            "INSERT INTO users (id, email, password_hash, status) \
             VALUES ($1, $2, NULL, 'disabled')",
        )
        .bind(linked_non_active_id)
        .bind(&linked_non_active_email)
        .execute(&pool)
        .await
        .expect("insert linked non-active OAuth user");
        crate::modules::oauth_accounts::repository::create_oauth_account(
            &pool,
            linked_non_active_id,
            "google",
            &linked_non_active_sub,
            Some(&linked_non_active_email),
            Some(true),
        )
        .await
        .expect("create linked non-active OAuth account");
        let linked_non_active_info = GoogleUserInfo {
            sub: linked_non_active_sub,
            email: linked_non_active_email,
            email_verified: true,
            name: Some("Linked Disabled OAuth User".into()),
            given_name: None,
            family_name: None,
        };
        let linked_result = link_or_create_user(&pool, &linked_non_active_info, None, None).await;
        assert!(matches!(linked_result, Err(AppError::Authentication(_))));
        let linked_user_email_verified: Option<chrono::DateTime<chrono::Utc>> =
            sqlx::query_scalar("SELECT email_verified_at FROM users WHERE id = $1")
                .bind(linked_non_active_id)
                .fetch_one(&pool)
                .await
                .expect("read linked non-active OAuth user");
        assert!(
            linked_user_email_verified.is_none(),
            "rejected OAuth callback must not auto-verify the account"
        );

        let non_active_id = Uuid::new_v4();
        let non_active_email = format!("oauth-disabled-{}@example.com", Uuid::new_v4());
        sqlx::query(
            "INSERT INTO users (id, email, password_hash, status) \
             VALUES ($1, $2, NULL, 'disabled')",
        )
        .bind(non_active_id)
        .bind(&non_active_email)
        .execute(&pool)
        .await
        .expect("insert non-active OAuth user");
        let non_active_info = GoogleUserInfo {
            sub: format!("oauth-disabled-{}", Uuid::new_v4()),
            email: non_active_email,
            email_verified: true,
            name: Some("Disabled OAuth User".into()),
            given_name: None,
            family_name: None,
        };

        let result = link_or_create_user(&pool, &non_active_info, None, None).await;
        assert!(matches!(result, Err(AppError::Authentication(_))));
        let link_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM oauth_accounts WHERE user_id = $1")
                .bind(non_active_id)
                .fetch_one(&pool)
                .await
                .expect("count rejected OAuth links");
        assert_eq!(link_count, 0, "non-active callback must not link OAuth");

        for user_id in [
            active_user.id,
            legacy_user_id,
            linked_non_active_id,
            non_active_id,
        ] {
            sqlx::query("DELETE FROM users WHERE id = $1")
                .bind(user_id)
                .execute(&pool)
                .await
                .expect("cleanup OAuth status fixture");
        }
    }

    #[tokio::test]
    #[ignore = "requires explicitly authorized isolated PostgreSQL identities and database"]
    async fn linking_an_existing_google_only_account_advances_its_security_epoch() {
        let pool = test_pool().await;
        let user_id = Uuid::new_v4();
        let email = format!("oauth-link-{}@example.test", Uuid::new_v4());
        let subject = format!("oauth-link-sub-{}", Uuid::new_v4());
        sqlx::query(
            "INSERT INTO public.users \
             (id, email, password_hash, status, email_verified_at, role) \
             VALUES ($1, $2, NULL, 'active', NOW(), 'user')",
        )
        .bind(user_id)
        .bind(&email)
        .execute(&pool)
        .await
        .expect("create isolated existing Google-only account");

        let epoch_before: i64 = sqlx::query_scalar(
            "SELECT administrative_security_epoch FROM public.users WHERE id = $1",
        )
        .bind(user_id)
        .fetch_one(&pool)
        .await
        .expect("read isolated account epoch before identity link");
        let userinfo = GoogleUserInfo {
            sub: subject.clone(),
            email: email.clone(),
            email_verified: true,
            name: Some("Synthetic Linked User".into()),
            given_name: None,
            family_name: None,
        };

        let (linked_user, disposition) = link_or_create_user(&pool, &userinfo, None, None)
            .await
            .expect("link provider identity to existing Google-only account");
        assert_eq!(disposition, "existing_unlinked");
        assert_eq!(linked_user.id, user_id);
        assert!(linked_user.administrative_security_epoch > epoch_before);

        let persisted: (i64, bool, String, bool, i64, i64, i64) = sqlx::query_as(
            "SELECT u.administrative_security_epoch, u.password_hash IS NULL, u.status, \
             u.email_verified_at IS NOT NULL, \
             (SELECT count(*) FROM public.oauth_accounts a \
              WHERE a.user_id = u.id AND a.provider = 'google' \
                AND a.provider_account_id = $2), \
             (SELECT count(*) FROM public.sessions s WHERE s.user_id = u.id), \
             (SELECT count(*) FROM public.refresh_tokens r \
              JOIN public.sessions s ON s.id = r.session_id WHERE s.user_id = u.id) \
             FROM public.users u WHERE u.id = $1",
        )
        .bind(user_id)
        .bind(&subject)
        .fetch_one(&pool)
        .await
        .expect("read committed provider link and account state");
        assert!(persisted.0 > epoch_before);
        assert!(persisted.1);
        assert_eq!(persisted.2, "active");
        assert!(persisted.3);
        assert_eq!((persisted.4, persisted.5, persisted.6), (1, 0, 0));
        pool.close().await;
    }
}
