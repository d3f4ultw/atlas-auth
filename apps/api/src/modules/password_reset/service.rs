use chrono::Utc;
use rand::distributions::Distribution;
use rand::rngs::OsRng;
use serde_json::json;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::common::crypto;
use crate::common::email::template::{
    render_password_reset_email, resolve_app_name, PasswordResetContext,
};
use crate::common::email::OutgoingEmail;
use crate::common::errors::{AppError, AppResult};
use crate::common::validation;
use crate::modules::{refresh_tokens, security_events, sessions, users};
use crate::AppState;

use super::dto::{
    PasswordResetConfirmRequest, PasswordResetMessageResponse, PasswordResetRequestRequest,
    PasswordResetVerifyRequest, PasswordResetVerifyResponse,
};
use super::repository;

const RESET_CODE_LEN: usize = 8;

fn generate_reset_code() -> String {
    let mut rng = OsRng;
    rand::distributions::Uniform::new(0u8, 10)
        .sample_iter(&mut rng)
        .take(RESET_CODE_LEN)
        .map(|d| (b'0' + d) as char)
        .collect()
}

fn hash_reset_code(code: &str) -> String {
    let hash = Sha256::digest(code.as_bytes());
    hex::encode(hash)
}

async fn cleanup_failed_reset_delivery(state: &AppState, user_id: Uuid, token_id: Uuid) {
    let cleanup_result = async {
        let mut tx = state.db.begin().await?;
        repository::cleanup_failed_delivery(&mut *tx, token_id).await?;
        tx.commit().await?;
        Ok::<(), AppError>(())
    }
    .await;

    if let Err(err) = cleanup_result {
        tracing::error!(
            %err,
            user_id = %user_id,
            token_id = %token_id,
            "failed to clean up password reset delivery reservation and token"
        );
    }

    if let Some(ref redis_client) = state.redis {
        let mut conn = redis_client.clone();
        if let Err(err) = repository::delete_reset_token_redis(&mut conn, user_id).await {
            tracing::error!(
                %err,
                user_id = %user_id,
                token_id = %token_id,
                "failed to delete Redis password reset token after delivery failure"
            );
        }
    }
}

pub async fn request_password_reset(
    state: &AppState,
    req: PasswordResetRequestRequest,
    ip_address: Option<&str>,
    user_agent: Option<&str>,
) -> AppResult<PasswordResetMessageResponse> {
    let email = validation::validate_email(&req.email)?;

    let generic_message =
        "If an account with that email exists, a reset code has been sent.".to_string();

    let user = match users::repository::find_user_by_email(&state.db, &email).await {
        Ok(Some(u)) => u,
        _ => {
            return Ok(PasswordResetMessageResponse {
                message: generic_message,
            });
        }
    };

    // Google-only accounts have no password_hash — do not generate a reset
    // token. Return generic success to prevent account-type enumeration.
    if user.password_hash.is_none() {
        return Ok(PasswordResetMessageResponse {
            message: generic_message,
        });
    }

    let mut tx = state.db.begin().await?;
    let user = match users::repository::find_user_by_id_for_update(&mut *tx, user.id).await? {
        Some(user) => user,
        None => {
            tx.commit().await?;
            return Ok(PasswordResetMessageResponse {
                message: generic_message,
            });
        }
    };

    if user.password_hash.is_none() {
        tx.commit().await?;
        return Ok(PasswordResetMessageResponse {
            message: generic_message,
        });
    }

    let mut cycle = repository::get_or_create_cycle(&mut *tx, user.id).await?;
    if cycle
        .locked_until
        .is_some_and(|locked_until| locked_until > Utc::now())
    {
        tracing::info!("password reset delivery limit reached");
        tx.commit().await?;
        return Ok(PasswordResetMessageResponse {
            message: generic_message,
        });
    }

    if cycle.locked_until.is_some() {
        repository::reset_expired_cycle(&mut *tx, user.id).await?;
        cycle = repository::get_or_create_cycle(&mut *tx, user.id).await?;
    }

    if repository::latest_reset_token_within_cooldown(&mut *tx, user.id).await? {
        tracing::info!(
            user_id = %user.id,
            "password reset cooldown active"
        );
        tx.commit().await?;
        return Ok(PasswordResetMessageResponse {
            message: generic_message,
        });
    }

    repository::delete_expired_reservations(&mut *tx, user.id).await?;
    let pending_count = repository::count_active_reservations(&mut *tx, user.id).await?;
    if i64::from(cycle.confirmed_delivery_count) + pending_count >= 3 {
        tracing::info!("password reset delivery limit reached");
        tx.commit().await?;
        return Ok(PasswordResetMessageResponse {
            message: generic_message,
        });
    }

    let raw_code = generate_reset_code();
    let code_hash = hash_reset_code(&raw_code);
    let ttl_minutes = state.config.password_reset_token_ttl_minutes;
    let token =
        repository::create_reset_token_pg(&mut *tx, user.id, &code_hash, ttl_minutes).await?;
    repository::insert_reservation(&mut *tx, token.id, user.id).await?;
    tx.commit().await?;

    if let Some(ref redis_client) = state.redis {
        let mut conn = redis_client.clone();
        if let Err(err) =
            repository::store_reset_token_redis(&mut conn, user.id, &code_hash, ttl_minutes).await
        {
            tracing::error!(%err, user_id = %user.id, "failed to store password reset token");
            cleanup_failed_reset_delivery(state, user.id, token.id).await;
            return Ok(PasswordResetMessageResponse {
                message: generic_message,
            });
        }
    }

    let ctx = PasswordResetContext {
        user_email: &user.email,
        user_name: user.name.as_deref(),
        reset_code: &raw_code,
        expires_in_minutes: ttl_minutes,
        application_name: resolve_app_name(&state.config),
    };
    let (subject, plain_body, html_body) = render_password_reset_email(&ctx);
    let outgoing = OutgoingEmail {
        to: user.email.clone(),
        subject,
        plain_body,
        html_body,
        template_kind: "password_reset".to_string(),
        sensitive_code: raw_code.clone(),
    };
    let delivery_succeeded = match state.email_sender.send(outgoing).await {
        Ok(()) => true,
        Err(err) => {
            tracing::error!(%err, user_id = %user.id, "password reset email delivery failed");
            cleanup_failed_reset_delivery(state, user.id, token.id).await;
            false
        }
    };

    if delivery_succeeded {
        let confirmation_result: AppResult<()> = async {
            let mut tx = state.db.begin().await?;
            match users::repository::find_user_by_id_for_update(&mut *tx, user.id).await? {
                Some(_) => {}
                None => {
                    return Err(AppError::Internal(
                        "password reset user disappeared before delivery confirmation".into(),
                    ));
                }
            }
            repository::update_cycle_after_confirm(&mut *tx, user.id, token.id).await?;
            tx.commit().await?;
            Ok(())
        }
        .await;

        match confirmation_result {
            Ok(()) => {
                if let Err(err) =
                    repository::invalidate_other_reset_tokens_pg(&state.db, user.id, token.id).await
                {
                    tracing::error!(
                        %err,
                        user_id = %user.id,
                        token_id = %token.id,
                        "failed to invalidate older password reset tokens"
                    );
                }
            }
            Err(err) => {
                tracing::error!(
                    %err,
                    user_id = %user.id,
                    token_id = %token.id,
                    "failed to confirm password reset delivery"
                );
            }
        }
    }

    let metadata = json!({
        "ip_address": ip_address,
        "user_agent": user_agent,
    });
    if let Err(_e) = security_events::repository::create_security_event(
        &state.db,
        Some(user.id),
        None,
        "auth.password_reset.request",
        ip_address,
        user_agent,
        metadata,
    )
    .await
    {
        tracing::warn!("failed to write security event (auth.password_reset.request)");
    }

    Ok(PasswordResetMessageResponse {
        message: generic_message,
    })
}

pub async fn verify_password_reset(
    state: &AppState,
    req: PasswordResetVerifyRequest,
    ip_address: Option<&str>,
    user_agent: Option<&str>,
) -> AppResult<PasswordResetVerifyResponse> {
    let email = validation::validate_email(&req.email)?;

    if req.code.len() != RESET_CODE_LEN || !req.code.chars().all(|c| c.is_ascii_digit()) {
        return Ok(PasswordResetVerifyResponse { valid: false });
    }

    let user = match users::repository::find_user_by_email(&state.db, &email).await {
        Ok(Some(u)) => u,
        _ => {
            return Ok(PasswordResetVerifyResponse { valid: false });
        }
    };

    let code_hash = hash_reset_code(&req.code);

    let valid = if let Some(ref redis_client) = state.redis {
        let mut conn = redis_client.clone();
        repository::find_valid_token_redis(&mut conn, user.id, &code_hash).await?
    } else {
        repository::find_valid_token_pg(&state.db, user.id, &code_hash)
            .await?
            .is_some()
    };

    if valid {
        let metadata = json!({
            "ip_address": ip_address,
            "user_agent": user_agent,
        });
        if let Err(_e) = security_events::repository::create_security_event(
            &state.db,
            Some(user.id),
            None,
            "auth.password_reset.verify_success",
            ip_address,
            user_agent,
            metadata,
        )
        .await
        {
            tracing::warn!("failed to write security event (auth.password_reset.verify_success)");
        }
    } else {
        let metadata = json!({
            "ip_address": ip_address,
            "user_agent": user_agent,
        });
        if let Err(_e) = security_events::repository::create_security_event(
            &state.db,
            Some(user.id),
            None,
            "auth.password_reset.verify_failed",
            ip_address,
            user_agent,
            metadata,
        )
        .await
        {
            tracing::warn!("failed to write security event (auth.password_reset.verify_failed)");
        }
    }

    Ok(PasswordResetVerifyResponse { valid })
}

pub async fn confirm_password_reset(
    state: &AppState,
    req: PasswordResetConfirmRequest,
    ip_address: Option<&str>,
    user_agent: Option<&str>,
) -> AppResult<PasswordResetMessageResponse> {
    let email = validation::validate_email(&req.email)?;
    validation::validate_password(&req.new_password)?;

    if req.code.len() != RESET_CODE_LEN || !req.code.chars().all(|c| c.is_ascii_digit()) {
        let validation_msg = "invalid or expired reset code".to_string();
        return Err(AppError::Validation(validation_msg));
    }

    let user = users::repository::find_user_by_email(&state.db, &email)
        .await?
        .ok_or_else(|| AppError::Validation("invalid or expired reset code".into()))?;

    // Google-only accounts have no password_hash — reject the reset
    // with the same generic error used for invalid/expired codes.
    if user.password_hash.is_none() {
        return Err(AppError::Validation("invalid or expired reset code".into()));
    }

    let code_hash = hash_reset_code(&req.code);

    let valid = if let Some(ref redis_client) = state.redis {
        let mut conn = redis_client.clone();
        let valid = repository::find_valid_token_redis(&mut conn, user.id, &code_hash).await?;
        if valid {
            let _ = repository::delete_reset_token_redis(&mut conn, user.id).await;
        }
        valid
    } else {
        let token = repository::find_valid_token_pg(&state.db, user.id, &code_hash).await?;
        if let Some(ref token) = token {
            repository::mark_token_used_pg(&state.db, token.id).await?;
            repository::mark_all_tokens_for_user_used_pg(&state.db, user.id).await?;
            true
        } else {
            false
        }
    };

    if !valid {
        return Err(AppError::Validation("invalid or expired reset code".into()));
    }

    let new_password_hash = crypto::hash_password(&req.new_password)
        .map_err(|e| AppError::Internal(format!("password hashing failed: {e}")))?;

    let mut tx = state.db.begin().await?;

    users::repository::update_password_hash(&mut *tx, user.id, &new_password_hash).await?;

    let _ = sessions::repository::revoke_all_sessions_for_user(&mut *tx, user.id).await;
    let _ = refresh_tokens::repository::revoke_all_tokens_for_user(&mut *tx, user.id).await;

    repository::reset_cycle_on_completion(&mut *tx, user.id).await?;
    repository::delete_all_reservations_for_user(&mut *tx, user.id).await?;

    tx.commit().await?;

    let metadata = json!({
        "ip_address": ip_address,
        "user_agent": user_agent,
    });
    if let Err(_e) = security_events::repository::create_security_event(
        &state.db,
        Some(user.id),
        None,
        "auth.password_reset.completed",
        ip_address,
        user_agent,
        metadata,
    )
    .await
    {
        tracing::warn!("failed to write security event (auth.password_reset.completed)");
    }

    Ok(PasswordResetMessageResponse {
        message: "Password has been reset successfully.".to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reset_code_is_8_digits() {
        let code = generate_reset_code();
        assert_eq!(code.len(), RESET_CODE_LEN);
        assert!(code.chars().all(|c| c.is_ascii_digit()));
    }

    #[test]
    fn reset_codes_are_unique() {
        let mut codes = std::collections::HashSet::new();
        for _ in 0..20 {
            codes.insert(generate_reset_code());
        }
        assert!(codes.len() > 1, "should generate different codes");
    }

    #[test]
    fn hash_and_verify_round_trip() {
        let code = generate_reset_code();
        let hash = hash_reset_code(&code);
        assert_eq!(hash_reset_code(&code), hash);
    }

    #[test]
    fn different_codes_produce_different_hashes() {
        let hash1 = hash_reset_code("12345678");
        let hash2 = hash_reset_code("87654321");
        assert_ne!(hash1, hash2);
    }
}
