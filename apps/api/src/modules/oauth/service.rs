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
use std::time::Instant;
use uuid::Uuid;

use crate::common::authz;
use crate::common::crypto::totp::{decrypt_totp_secret, encrypt_totp_secret, parse_totp_key_hex};
use crate::common::errors::{AppError, AppResult};
use crate::common::rate_limit::{RateLimitFlow, RateLimitKey, RateLimitPolicy};
use crate::modules::auth::dto::AuthUserResponse;
use crate::modules::{oauth_accounts, security_events, users};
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
    // The account lookup/linking path also checks before any existing-account
    // update. Keep this final pre-challenge gate so a status change between
    // lookup and this point cannot create a challenge or session.
    authz::require_authentication_eligibility(&user)?;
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
            crate::modules::two_factor::service::create_login_challenge(
                state, user.id, ip_address, user_agent,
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
        state, &user, ip_address, user_agent,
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
        "INSERT INTO users (id, email, password_hash, name, first_name, last_name, status, email_verified_at) \
         VALUES ($1, $2, NULL, $3, $4, $5, 'active', NOW()) \
         RETURNING id, email, email_verified_at, password_hash, name, first_name, last_name, status, created_at, updated_at",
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
mod tests {
    use super::*;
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
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;
    use tokio::task::JoinHandle;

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
    enum TestAtHash {
        Absent,
        Valid,
        Invalid,
    }

    async fn test_pool() -> Option<sqlx::PgPool> {
        dotenvy::dotenv().ok();
        let url = std::env::var("DATABASE_URL").ok()?;
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(4)
            .acquire_timeout(std::time::Duration::from_secs(3))
            .connect(&url)
            .await
            .ok()?;
        sqlx::query("SELECT 1").execute(&pool).await.ok()?;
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
        .ok()?;
        if !migrated {
            eprintln!("skipping OAuth test: PKCE migration is not applied");
            return None;
        }
        Some(pool)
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

    fn test_signing_key(key_id: &str) -> CoreRsaPrivateSigningKey {
        CoreRsaPrivateSigningKey::from_pem(
            TEST_RSA_PRIVATE_KEY,
            Some(JsonWebKeyId::new(key_id.into())),
        )
        .expect("parse OAuth test signing key")
    }

    fn signed_test_id_token(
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
    async fn callback_sends_the_consumed_states_verifier_to_the_provider() {
        let Some(pool) = test_pool().await else {
            eprintln!("skipping OAuth provider test: DATABASE_URL is unset or unavailable");
            return;
        };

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
    async fn missing_id_token_fails_before_userinfo() {
        let Some(pool) = test_pool().await else {
            eprintln!("skipping OAuth provider test: DATABASE_URL is unset or unavailable");
            return;
        };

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
    async fn id_token_and_userinfo_subject_mismatch_stops_before_account_mutation() {
        let Some(pool) = test_pool().await else {
            eprintln!("skipping OAuth provider test: DATABASE_URL is unset or unavailable");
            return;
        };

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
    async fn wrong_pkce_verifier_stops_before_userinfo_and_session_issuance() {
        let Some(pool) = test_pool().await else {
            eprintln!("skipping OAuth provider test: DATABASE_URL is unset or unavailable");
            return;
        };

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
    async fn successful_pkce_callback_preserves_the_existing_totp_challenge_path() {
        let Some(pool) = test_pool().await else {
            eprintln!("skipping OAuth 2FA provider test: DATABASE_URL is unset or unavailable");
            return;
        };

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
    async fn oauth_account_resolution_allows_active_and_rejects_non_active() {
        let Some(pool) = test_pool().await else {
            eprintln!("skipping OAuth status test: DATABASE_URL is unset or unavailable");
            return;
        };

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
        assert_eq!(active_user.first_name.as_deref(), Some("Active"));
        assert_eq!(active_user.last_name.as_deref(), Some("OAuth"));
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
            "INSERT INTO users (id, email, password_hash, name, status, email_verified_at) \
             VALUES ($1, $2, NULL, 'Legacy OAuth User', 'active', NOW())",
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
}
