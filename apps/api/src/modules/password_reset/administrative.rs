//! Transaction-local administrative access to the shared recovery lifecycle

use super::{
    repository,
    service::{generate_reset_code, hash_reset_code},
};
use crate::{
    common::{
        email::{
            template::{render_password_reset_email, resolve_app_name, PasswordResetContext},
            OutgoingEmail,
        },
        errors::{AppError, AppResult},
        identity,
    },
    modules::users,
    AppState,
};
use sqlx::PgConnection;
use uuid::Uuid;

pub(crate) struct PreparedEmail {
    pub token_id: Uuid,
    pub email: OutgoingEmail,
}

/// Caller holds the authoritative user lock through durable intent acceptance
pub(crate) async fn prepare(
    state: &AppState,
    connection: &mut PgConnection,
    user_id: Uuid,
) -> AppResult<PreparedEmail> {
    let user = users::repository::find_user_by_id(&mut *connection, user_id)
        .await?
        .ok_or_else(|| AppError::Validation("ineligible mail target".into()))?;
    if user.status != "active" || user.password_hash.is_none() {
        return Err(AppError::Validation("ineligible mail target".into()));
    }
    let mut cycle = repository::get_or_create_cycle(&mut *connection, user_id).await?;
    if cycle.locked_until.is_some_and(|at| at > chrono::Utc::now()) {
        return Err(AppError::AccountResendLimitReached);
    }
    if cycle.locked_until.is_some() {
        repository::reset_expired_cycle(&mut *connection, user_id).await?;
        cycle = repository::get_or_create_cycle(&mut *connection, user_id).await?;
    }
    if repository::latest_reset_token_within_cooldown(&mut *connection, user_id).await? {
        return Err(AppError::ResendCooldown);
    }
    repository::delete_expired_reservations(&mut *connection, user_id).await?;
    let reserved = repository::count_active_reservations(&mut *connection, user_id).await?;
    if i64::from(cycle.confirmed_delivery_count) + reserved >= 3 {
        return Err(AppError::AccountResendLimitReached);
    }
    let code = generate_reset_code();
    let ttl = state.config.password_reset_token_ttl_minutes;
    let token =
        repository::create_reset_token_pg(&mut *connection, user_id, &hash_reset_code(&code), ttl)
            .await?;
    repository::insert_reservation(&mut *connection, token.id, user_id).await?;
    let display = identity::display_name(
        user.first_name.as_deref(),
        user.last_name.as_deref(),
        user.name.as_deref(),
    );
    let (subject, plain_body, html_body) = render_password_reset_email(&PasswordResetContext {
        user_email: &user.email,
        user_name: display.as_deref(),
        reset_code: &code,
        expires_in_minutes: ttl,
        application_name: resolve_app_name(&state.config),
    });
    Ok(PreparedEmail {
        token_id: token.id,
        email: OutgoingEmail {
            to: user.email,
            subject,
            plain_body,
            html_body,
            template_kind: "password_reset".into(),
            sensitive_code: code,
        },
    })
}

pub(crate) async fn validate(
    connection: &mut PgConnection,
    user_id: Uuid,
    token_id: Uuid,
    expected_hash: &str,
) -> AppResult<bool> {
    repository::get_or_create_cycle(&mut *connection, user_id).await?;
    let token = sqlx::query_as::<_, (String,bool)>("SELECT t.token_hash, t.used_at IS NULL AND t.expires_at>clock_timestamp() AND EXISTS(SELECT 1 FROM users u WHERE u.id=t.user_id AND u.status='active' AND u.password_hash IS NOT NULL) AND EXISTS(SELECT 1 FROM password_reset_delivery_reservations r WHERE r.token_id=t.id) FROM password_reset_tokens t WHERE t.id=$1 AND t.user_id=$2 FOR UPDATE OF t")
        .bind(token_id).bind(user_id).fetch_optional(&mut *connection).await?;
    Ok(token.is_some_and(|(hash, valid)| {
        valid && crate::common::tokens::constant_time_eq(&hash, expected_hash)
    }))
}

/// Submission accounting is conditional on the reservation and therefore idempotent
pub(crate) async fn finalize(
    connection: &mut PgConnection,
    user_id: Uuid,
    token_id: Uuid,
) -> AppResult<()> {
    repository::get_or_create_cycle(&mut *connection, user_id).await?;
    let token = sqlx::query_as::<_,(chrono::DateTime<chrono::Utc>,bool)>("SELECT created_at, used_at IS NULL AND expires_at>clock_timestamp() FROM password_reset_tokens WHERE id=$1 AND user_id=$2 FOR UPDATE").bind(token_id).bind(user_id).fetch_optional(&mut *connection).await?;
    if let Some((created, valid)) = token {
        repository::update_cycle_after_confirm(&mut *connection, user_id, token_id).await?;
        if valid {
            sqlx::query("UPDATE password_reset_tokens SET used_at=clock_timestamp() WHERE user_id=$1 AND id<>$2 AND created_at<$3 AND used_at IS NULL").bind(user_id).bind(token_id).bind(created).execute(&mut *connection).await?;
        }
    }
    Ok(())
}

pub(crate) async fn cleanup(
    connection: &mut PgConnection,
    user_id: Uuid,
    token_id: Uuid,
) -> AppResult<()> {
    let owned: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM password_reset_tokens WHERE id=$1 AND user_id=$2)",
    )
    .bind(token_id)
    .bind(user_id)
    .fetch_one(&mut *connection)
    .await?;
    if owned {
        repository::cleanup_failed_delivery(&mut *connection, token_id).await?;
    }
    Ok(())
}
