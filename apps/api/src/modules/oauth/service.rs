use axum::response::Redirect;
use chrono::{Duration, Utc};
use oauth2::{AuthorizationCode, CsrfToken, Scope, TokenResponse};
use rand::distributions::Alphanumeric;
use rand::rngs::OsRng;
use rand::Rng;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::time::Instant;
use uuid::Uuid;

use crate::common::errors::{AppError, AppResult};
use crate::common::rate_limit::{RateLimitFlow, RateLimitKey, RateLimitPolicy};
use crate::common::{self, tokens};
use crate::modules::auth::dto::{AuthUserResponse, SessionResponse};
use crate::modules::{oauth_accounts, refresh_tokens, security_events, sessions, users};
use crate::AppState;

use super::dto::{GoogleUserInfo, OAuthCallbackResponse};

const OAUTH_STATE_LEN: usize = 32;
const STATE_TTL_MINUTES: i64 = 10;
const GOOGLE_AUTH_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
const GOOGLE_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
const GOOGLE_USERINFO_URL: &str = "https://www.googleapis.com/oauth2/v2/userinfo";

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

fn generate_oauth_state() -> (String, String, String) {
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

macro_rules! build_google_client {
    ($state:expr) => {{
        oauth2::basic::BasicClient::new(oauth2::ClientId::new(
            $state.config.google_client_id.clone(),
        ))
        .set_client_secret(oauth2::ClientSecret::new(
            $state.config.google_client_secret.clone(),
        ))
        .set_auth_uri(
            oauth2::AuthUrl::new(GOOGLE_AUTH_URL.to_string())
                .map_err(|e| AppError::Internal(format!("invalid Google auth URL: {e}")))?,
        )
        .set_token_uri(
            oauth2::TokenUrl::new(GOOGLE_TOKEN_URL.to_string())
                .map_err(|e| AppError::Internal(format!("invalid Google token URL: {e}")))?,
        )
        .set_redirect_uri(
            oauth2::RedirectUrl::new($state.config.google_oauth_redirect_url.clone())
                .map_err(|e| AppError::Internal(format!("invalid redirect URL: {e}")))?,
        )
    }};
}

pub async fn initiate_google_oauth(state: &AppState) -> AppResult<Redirect> {
    if !state.config.google_oauth_enabled {
        return Err(AppError::Validation("Google OAuth is not enabled".into()));
    }

    let client = build_google_client!(state);

    let (raw_state, state_hash, nonce) = generate_oauth_state();

    super::repository::create_oauth_state(
        &state.db,
        &state_hash,
        &nonce,
        Utc::now() + Duration::minutes(STATE_TTL_MINUTES),
    )
    .await?;

    let (auth_url, _csrf) = client
        .authorize_url(move || CsrfToken::new(raw_state))
        .add_scope(Scope::new("openid".to_string()))
        .add_scope(Scope::new("email".to_string()))
        .add_scope(Scope::new("profile".to_string()))
        .url();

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
    correlation_id: Option<String>,
    ip_address: Option<&str>,
    user_agent: Option<&str>,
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
    let state_hash = hex::encode(Sha256::digest(raw_state.as_bytes()));

    let stored_state = super::repository::find_valid_oauth_state(&state.db, &state_hash).await?;

    let stored_state = match stored_state {
        Some(s) => s,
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

            return Err(AppError::Validation("OAuth state mismatch".into()));
        }
    };

    super::repository::mark_oauth_state_used(&state.db, stored_state.id).await?;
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
    let client = build_google_client!(state);

    let token_response = client
        .exchange_code(AuthorizationCode::new(code))
        .request_async(&state.oauth_client)
        .await
        .map_err(|e| {
            let _ = state.rate_limiter.check_and_increment(
                &oauth_state_key,
                &oauth_failure_policy,
                Instant::now(),
            );
            AppError::Internal(format!("failed to exchange authorization code: {e}"))
        })?;
    emit_timing(cid, "oauth.callback.code_exchange", t_code);

    let access_token = token_response.access_token().secret();

    let t_info = Instant::now();
    let userinfo_response = state
        .oauth_client
        .get(GOOGLE_USERINFO_URL)
        .bearer_auth(access_token)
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
    let session =
        sessions::repository::create_session(&state.db, user.id, user_agent, ip_address).await?;
    emit_timing(cid, "oauth.callback.session_create", t_session);

    let t_tokens = Instant::now();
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

    let access_token_jwt = common::jwt::encode_access_token(
        &state.jwt_access_secret,
        user.id,
        session.id,
        state.config.access_token_ttl_seconds,
    )
    .map_err(|e| AppError::Internal(format!("failed to encode access token: {e}")))?;
    emit_timing(cid, "oauth.callback.tokens_create", t_tokens);

    let t_se = Instant::now();
    if let Err(_e) = security_events::repository::create_security_event(
        &state.db,
        Some(user.id),
        Some(session.id),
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
    let tokens = crate::modules::auth::dto::TokenResponse {
        access_token: access_token_jwt,
        refresh_token: raw_refresh,
        token_type: "Bearer".to_string(),
        expires_in: state.config.access_token_ttl_seconds,
    };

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
        user: user_resp,
        session: Some(session_resp),
        tokens: Some(tokens),
        challenge_token: None,
        challenge_type: None,
    })
}

async fn link_or_create_user(
    pool: &sqlx::PgPool,
    userinfo: &GoogleUserInfo,
    ip_address: Option<&str>,
    user_agent: Option<&str>,
) -> AppResult<(users::repository::UserRow, &'static str)> {
    let existing_oauth =
        oauth_accounts::repository::find_by_provider_and_account_id(pool, "google", &userinfo.sub)
            .await?;

    if let Some(oauth_account) = existing_oauth {
        let user = users::repository::find_user_by_id(pool, oauth_account.user_id)
            .await?
            .ok_or_else(|| {
                AppError::Internal("oauth account references non-existent user".into())
            })?;
        if user.email_verified_at.is_none() {
            sqlx::query(
                "UPDATE users SET email_verified_at = NOW() \
                 WHERE id = $1 AND email_verified_at IS NULL",
            )
            .bind(user.id)
            .execute(pool)
            .await?;
            return users::repository::find_user_by_id(pool, oauth_account.user_id)
                .await?
                .ok_or_else(|| AppError::Internal("user vanished after UPDATE".into()))
                .map(|u| (u, "existing_linked"));
        }
        return Ok((user, "existing_linked"));
    }

    let existing_user = users::repository::find_user_by_email(pool, &userinfo.email).await?;

    if let Some(user) = existing_user {
        // An account with this email already exists but has no OAuth link for this
        // Google sub. If the account has a local password, do NOT link OAuth — that
        // would create a hybrid account. The user must sign in with their password.
        if user.password_hash.is_some() {
            return Err(AppError::Conflict(
                "An account with this email already exists. Please sign in with your password."
                    .into(),
            ));
        }

        // Existing Google-only account without an oauth_accounts row (should not
        // happen in practice, but handle gracefully for data consistency).
        if user.email_verified_at.is_none() {
            sqlx::query(
                "UPDATE users SET email_verified_at = NOW() \
                 WHERE id = $1 AND email_verified_at IS NULL",
            )
            .bind(user.id)
            .execute(pool)
            .await?;
        }
        let _ = oauth_accounts::repository::create_oauth_account(
            pool,
            user.id,
            "google",
            &userinfo.sub,
            Some(&userinfo.email),
            Some(userinfo.email_verified),
        )
        .await?;

        return users::repository::find_user_by_id(pool, user.id)
            .await?
            .ok_or_else(|| AppError::Internal("user vanished after create_oauth_account".into()))
            .map(|u| (u, "existing_unlinked"));
    }

    let user = create_oauth_user(pool, &userinfo.email, userinfo.name.as_deref()).await?;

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
) -> AppResult<users::repository::UserRow> {
    sqlx::query_as::<_, users::repository::UserRow>(
        "INSERT INTO users (id, email, password_hash, name, status, email_verified_at) \
         VALUES ($1, $2, NULL, $3, 'active', NOW()) \
         RETURNING id, email, email_verified_at, password_hash, name, status, created_at, updated_at",
    )
    .bind(Uuid::new_v4())
    .bind(email)
    .bind(name)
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

#[cfg(test)]
mod tests {
    use super::*;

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
    fn different_states_produce_different_hashes() {
        let (raw1, hash1, _) = generate_oauth_state();
        let (raw2, hash2, _) = generate_oauth_state();
        assert_ne!(raw1, raw2);
        assert_ne!(hash1, hash2);
    }
}
