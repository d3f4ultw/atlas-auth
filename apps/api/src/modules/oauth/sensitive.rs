//! Session-bound Google OIDC account confirmation for sensitive Confirm Access.
//!
//! This module is intentionally separate from ordinary Google login. It only
//! confirms the identity already linked to the current live AuthServer session;
//! it never links accounts, creates users, or issues login tokens.

use chrono::{Duration, Utc};
use oauth2::{AuthorizationCode, TokenResponse as OAuth2TokenResponse};
use openidconnect::TokenResponse as OidcTokenResponse;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::time::Instant;
use uuid::Uuid;

use crate::common::authz;
use crate::common::errors::{AppError, AppResult};
use crate::modules::{oauth_accounts, security_events, sessions, two_factor, users};
use crate::AppState;

use super::dto::{
    SensitiveGoogleReauthCallbackRequest, SensitiveGoogleReauthCallbackResponse,
    SensitiveGoogleReauthStartResponse,
};
use super::{repository, service};

pub(crate) const GOOGLE_REAUTH_REQUIRED: &str = "provider reauthentication is required";
pub(crate) const GOOGLE_REAUTH_FAILED: &str = "provider reauthentication failed";
pub(crate) const GOOGLE_IDENTITY_MISMATCH: &str = "provider identity mismatch";
pub(crate) const SENSITIVE_TRANSACTION_EXPIRED: &str =
    "sensitive reauthentication transaction expired";
pub(crate) const SENSITIVE_ACCESS_DENIED: &str = "sensitive access denied";

pub(crate) const SENSITIVE_OIDC_TTL_SECONDS: i64 = 300;
const SENSITIVE_REAUTH_VISIT_TTL_SECONDS: i64 = 1_800;

fn provider_reauth_required() -> AppError {
    AppError::Validation(GOOGLE_REAUTH_REQUIRED.into())
}

fn provider_reauth_failed() -> AppError {
    AppError::Validation(GOOGLE_REAUTH_FAILED.into())
}

fn provider_identity_mismatch() -> AppError {
    AppError::Validation(GOOGLE_IDENTITY_MISMATCH.into())
}

fn sensitive_transaction_expired() -> AppError {
    AppError::Validation(SENSITIVE_TRANSACTION_EXPIRED.into())
}

fn sensitive_access_denied() -> AppError {
    AppError::Forbidden(SENSITIVE_ACCESS_DENIED.into())
}

fn hash_state(raw_state: &str) -> String {
    hex::encode(Sha256::digest(raw_state.as_bytes()))
}

pub(crate) fn diagnostic_event(correlation_id: Option<&str>, event_name: &'static str) {
    let _ = (correlation_id, event_name);
}

pub(crate) fn diagnostic_timing(correlation_id: Option<&str>, phase: &'static str, start: Instant) {
    let _ = (correlation_id, phase, start);
}

fn diagnostic_failure(correlation_id: Option<&str>, failure_stage: &'static str) {
    let _ = (correlation_id, failure_stage);
}

fn oidc_failure_stage(category: &str) -> &'static str {
    match category {
        "claims_nonce" => "nonce_validation_failed",
        "claims_issuer" => "issuer_validation_failed",
        "claims_audience" => "audience_validation_failed",
        "claims_azp" => "azp_validation_failed",
        "claims_at_hash" => "at_hash_validation_failed",
        _ => "id_token_validation_failed",
    }
}

pub(crate) async fn start(
    state: &AppState,
    user_id: Uuid,
    session_id: Uuid,
    browser_proof: &str,
    ip_address: Option<&str>,
    user_agent: Option<&str>,
    correlation_id: Option<&str>,
) -> AppResult<SensitiveGoogleReauthStartResponse> {
    diagnostic_event(
        correlation_id,
        "google_sensitive_account_confirmation.start",
    );
    if !state.config.google_oauth_enabled {
        diagnostic_failure(correlation_id, "provider_error");
        return Err(provider_reauth_failed());
    }
    if service::validate_oauth_browser_proof(browser_proof).is_err() {
        diagnostic_failure(correlation_id, "browser_proof_mismatch");
        return Err(provider_reauth_failed());
    }

    let provider = state.google_oidc.as_ref().ok_or_else(|| {
        diagnostic_failure(correlation_id, "provider_error");
        provider_reauth_failed()
    })?;
    let linked_google = {
        let mut tx = state.db.begin().await?;
        let user = users::repository::find_user_by_id_for_update(&mut *tx, user_id)
            .await?
            .ok_or_else(|| {
                diagnostic_failure(correlation_id, "user_mismatch");
                AppError::Authentication("invalid or expired session".into())
            })?;
        authz::require_active(
            &user,
            AppError::Authentication("invalid or expired session".into()),
        )?;
        if user.password_hash.is_some() {
            diagnostic_failure(correlation_id, "sensitive_access_denied");
            return Err(sensitive_access_denied());
        }

        let accounts = oauth_accounts::repository::find_by_user_and_provider_for_update(
            &mut *tx, user_id, "google",
        )
        .await?;
        if accounts.len() != 1 {
            diagnostic_failure(correlation_id, "provider_error");
            return Err(provider_reauth_required());
        }
        let account = accounts
            .into_iter()
            .next()
            .expect("one linked Google account");
        tx.commit().await?;
        account
    };

    let (raw_state, state_hash, nonce) = service::generate_oauth_state();
    let (pkce_challenge, pkce_verifier) = oauth2::PkceCodeChallenge::new_random_sha256();
    let pkce_verifier_encrypted = service::encrypt_pkce_verifier(state, &pkce_verifier)?;
    let browser_proof_hash = service::hash_oauth_browser_proof(browser_proof);
    let created_at = Utc::now();
    let expires_at = created_at + Duration::seconds(SENSITIVE_OIDC_TTL_SECONDS);

    let authorization_url = provider
        .sensitive_authorization_url_with_correlation(
            raw_state,
            nonce.clone(),
            pkce_challenge,
            correlation_id,
        )
        .await
        .map_err(|_| {
            diagnostic_failure(correlation_id, "provider_error");
            provider_reauth_failed()
        })?;

    let transaction = repository::create_sensitive_oidc_reauth_transaction(
        &state.db,
        user_id,
        session_id,
        linked_google.id,
        &state_hash,
        &browser_proof_hash,
        &nonce,
        &pkce_verifier_encrypted,
        created_at,
        expires_at,
    )
    .await
    .map_err(|error| {
        diagnostic_failure(correlation_id, "provider_error");
        error
    })?;

    diagnostic_event(
        correlation_id,
        "google_sensitive_account_confirmation.transaction_created",
    );

    if let Err(_error) = security_events::repository::create_security_event(
        &state.db,
        Some(user_id),
        Some(session_id),
        "auth.2fa.google_reauth_started",
        ip_address,
        user_agent,
        json!({ "action": "access_two_factor_management" }),
    )
    .await
    {
        tracing::warn!("failed to write security event (auth.2fa.google_reauth_started)");
    }

    Ok(SensitiveGoogleReauthStartResponse {
        transaction_id: transaction.id,
        authorization_url: authorization_url.to_string(),
    })
}

pub(crate) async fn callback(
    state: &AppState,
    user_id: Uuid,
    session_id: Uuid,
    browser_proof: &str,
    request: SensitiveGoogleReauthCallbackRequest,
    ip_address: Option<&str>,
    user_agent: Option<&str>,
    correlation_id: Option<&str>,
) -> AppResult<SensitiveGoogleReauthCallbackResponse> {
    let callback_start = Instant::now();
    diagnostic_event(
        correlation_id,
        "google_sensitive_account_confirmation.callback_received",
    );
    if service::validate_oauth_browser_proof(browser_proof).is_err() {
        diagnostic_failure(correlation_id, "browser_proof_mismatch");
        return Err(sensitive_transaction_expired());
    }
    let raw_state = request.state.as_deref().unwrap_or_default();
    if raw_state.is_empty() {
        diagnostic_failure(correlation_id, "state_mismatch");
        return Err(sensitive_transaction_expired());
    }

    // Consume before any provider exchange and commit that consumption. A
    // provider failure therefore cannot be retried with the same transaction.
    let transaction = {
        let transaction_consume_start = Instant::now();
        let mut tx = state.db.begin().await?;
        let transaction_id = *request.transaction_id.expose();
        let state_hash = hash_state(raw_state);
        let browser_proof_hash = service::hash_oauth_browser_proof(browser_proof);
        let transaction = repository::consume_sensitive_oidc_reauth_transaction(
            &mut *tx,
            transaction_id,
            user_id,
            session_id,
            &state_hash,
            &browser_proof_hash,
        )
        .await?;
        let Some(transaction) = transaction else {
            let diagnostic_row =
                repository::find_sensitive_oidc_reauth_transaction_by_id(&mut *tx, transaction_id)
                    .await
                    .ok()
                    .flatten();
            let failure_stage = match diagnostic_row.as_ref() {
                None => "missing_transaction",
                Some(row) if row.used_at.is_some() => "transaction_replayed",
                Some(row) if row.expires_at <= Utc::now() => "transaction_expired",
                Some(row) if row.user_id != user_id => "user_mismatch",
                Some(row) if row.session_id != session_id => "session_mismatch",
                Some(row) if row.state_hash != state_hash => "state_mismatch",
                Some(row) if row.browser_proof_hash != browser_proof_hash => {
                    "browser_proof_mismatch"
                }
                Some(_) => "sensitive_access_denied",
            };
            diagnostic_failure(correlation_id, failure_stage);
            return Err(sensitive_transaction_expired());
        };
        tx.commit().await?;
        diagnostic_event(
            correlation_id,
            "google_sensitive_account_confirmation.transaction_valid",
        );
        diagnostic_timing(
            correlation_id,
            "sensitive_transaction_consume_ms",
            transaction_consume_start,
        );
        transaction
    };

    if request.error.is_some() || request.code.is_none() {
        diagnostic_failure(correlation_id, "provider_error");
        return Err(provider_reauth_failed());
    }
    let code = request.code.expect("checked above");

    let provider = state.google_oidc.as_ref().ok_or_else(|| {
        diagnostic_failure(correlation_id, "provider_error");
        provider_reauth_failed()
    })?;
    let pkce_decrypt_start = Instant::now();
    let pkce_verifier = service::decrypt_pkce_verifier(state, &transaction.pkce_verifier_encrypted)
        .map_err(|_| {
            diagnostic_failure(correlation_id, "code_exchange_failed");
            provider_reauth_failed()
        })?;
    diagnostic_timing(correlation_id, "pkce_decrypt_ms", pkce_decrypt_start);
    let token_response = provider
        .sensitive_exchange_code(AuthorizationCode::new(code), pkce_verifier, correlation_id)
        .await
        .map_err(|_| {
            diagnostic_failure(correlation_id, "code_exchange_failed");
            provider_reauth_failed()
        })?;
    diagnostic_event(
        correlation_id,
        "google_sensitive_account_confirmation.code_exchange_ok",
    );
    let id_token = OidcTokenResponse::id_token(&token_response).ok_or_else(|| {
        diagnostic_failure(correlation_id, "id_token_validation_failed");
        provider_reauth_failed()
    })?;
    let access_token = OAuth2TokenResponse::access_token(&token_response);
    let verified_subject = provider
        .verify_id_token_for_sensitive(id_token, access_token, &transaction.nonce, correlation_id)
        .await
        .map_err(|error| {
            diagnostic_failure(correlation_id, oidc_failure_stage(error.category()));
            provider_reauth_failed()
        })?;
    diagnostic_event(
        correlation_id,
        "google_sensitive_account_confirmation.id_token_valid",
    );

    let final_transaction_start = Instant::now();
    let mut tx = state.db.begin().await?;
    let session = sessions::repository::find_session_by_id(&mut *tx, session_id)
        .await?
        .ok_or_else(|| {
            diagnostic_failure(correlation_id, "session_mismatch");
            AppError::Authentication("invalid or expired session".into())
        })?;
    if session.user_id != user_id {
        diagnostic_failure(correlation_id, "user_mismatch");
        return Err(provider_identity_mismatch());
    }
    let user = users::repository::find_user_by_id_for_update(&mut *tx, user_id)
        .await?
        .ok_or_else(|| {
            diagnostic_failure(correlation_id, "user_mismatch");
            AppError::Authentication("invalid or expired session".into())
        })?;
    authz::require_active(
        &user,
        AppError::Authentication("invalid or expired session".into()),
    )?;
    if user.password_hash.is_some() {
        diagnostic_failure(correlation_id, "sensitive_access_denied");
        return Err(sensitive_access_denied());
    }

    let linked_account =
        oauth_accounts::repository::find_by_id_for_update(&mut *tx, transaction.oauth_account_id)
            .await?
            .ok_or_else(|| {
                diagnostic_failure(correlation_id, "subject_mismatch");
                provider_identity_mismatch()
            })?;
    if linked_account.user_id != user_id
        || linked_account.provider != "google"
        || linked_account.provider_account_id != verified_subject
    {
        diagnostic_failure(correlation_id, "subject_mismatch");
        return Err(provider_identity_mismatch());
    }
    diagnostic_event(
        correlation_id,
        "google_sensitive_account_confirmation.subject_match",
    );

    let visit_expires_at = Utc::now() + Duration::seconds(SENSITIVE_REAUTH_VISIT_TTL_SECONDS);
    let proof_verified_at = Utc::now();
    let access_grant_id = two_factor::repository::create_google_oidc_access_grant(
        &mut *tx,
        user_id,
        session_id,
        proof_verified_at,
        visit_expires_at,
    )
    .await
    .map_err(|error| {
        diagnostic_failure(correlation_id, "grant_creation_failed");
        error
    })?;
    tx.commit().await.map_err(|error| {
        diagnostic_failure(correlation_id, "grant_creation_failed");
        error
    })?;
    diagnostic_timing(
        correlation_id,
        "final_identity_and_grant_transaction_ms",
        final_transaction_start,
    );
    diagnostic_event(
        correlation_id,
        "google_sensitive_account_confirmation.grant_created",
    );

    let security_event_start = Instant::now();
    if let Err(_error) = security_events::repository::create_security_event(
        &state.db,
        Some(user_id),
        Some(session_id),
        "auth.2fa.google_reauth_succeeded",
        ip_address,
        user_agent,
        json!({ "action": "access_two_factor_management" }),
    )
    .await
    {
        tracing::warn!("failed to write security event (auth.2fa.google_reauth_succeeded)");
    }
    diagnostic_timing(
        correlation_id,
        "security_event_insert_ms",
        security_event_start,
    );
    diagnostic_timing(correlation_id, "sensitive_callback_body_ms", callback_start);

    Ok(SensitiveGoogleReauthCallbackResponse { access_grant_id })
}
