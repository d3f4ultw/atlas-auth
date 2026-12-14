//! Transaction-local administrative access to the shared verification lifecycle

use super::repository;
use crate::{
    common::{
        email::{
            template::{render_verification_email, resolve_app_name, EmailVerificationContext},
            OutgoingEmail,
        },
        errors::{AppError, AppResult},
        identity, tokens,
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

pub(crate) async fn prepare(
    state: &AppState,
    connection: &mut PgConnection,
    user_id: Uuid,
) -> AppResult<PreparedEmail> {
    let user = users::repository::find_user_by_id(&mut *connection, user_id)
        .await?
        .ok_or_else(|| AppError::Validation("ineligible mail target".into()))?;
    if user.status != "active" || user.password_hash.is_none() || user.email_verified_at.is_some() {
        return Err(AppError::Validation("ineligible mail target".into()));
    }
    if repository::count_tokens_in_window(&mut *connection, user_id).await? >= 3 {
        return Err(AppError::AccountResendLimitReached);
    }
    if repository::resend_cooldown_active(&mut *connection, user_id).await? {
        return Err(AppError::ResendCooldown);
    }
    let generation = repository::allocate_generation(&mut *connection, user_id).await?;
    let code = tokens::generate_verification_code();
    let token_id = repository::insert_token(
        &mut *connection,
        user_id,
        &tokens::sha256_hex(&code),
        generation,
    )
    .await?;
    let display = identity::display_name(
        user.first_name.as_deref(),
        user.last_name.as_deref(),
        user.name.as_deref(),
    );
    let (subject, plain_body, html_body) = render_verification_email(&EmailVerificationContext {
        user_email: &user.email,
        user_name: display.as_deref(),
        verification_code: &code,
        expires_in_minutes: 15,
        application_name: resolve_app_name(&state.config),
    });
    Ok(PreparedEmail {
        token_id,
        email: OutgoingEmail {
            to: user.email,
            subject,
            plain_body,
            html_body,
            template_kind: "email_verification".into(),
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
    let token = sqlx::query_as::<_, (String,bool)>("SELECT t.token_hash, t.used_at IS NULL AND t.expires_at>clock_timestamp() AND (t.locked_until IS NULL OR t.locked_until<=clock_timestamp()) AND EXISTS(SELECT 1 FROM users u WHERE u.id=t.user_id AND t.generation=u.email_verification_generation AND u.status='active' AND u.password_hash IS NOT NULL AND u.email_verified_at IS NULL) FROM email_verification_tokens t WHERE t.id=$1 AND t.user_id=$2 FOR UPDATE OF t")
        .bind(token_id).bind(user_id).fetch_optional(&mut *connection).await?;
    Ok(token.is_some_and(|(hash, valid)| {
        valid && crate::common::tokens::constant_time_eq(&hash, expected_hash)
    }))
}

pub(crate) async fn finalize(
    connection: &mut PgConnection,
    user_id: Uuid,
    token_id: Uuid,
) -> AppResult<()> {
    let generation=sqlx::query_scalar::<_,i64>("SELECT t.generation FROM email_verification_tokens t JOIN users u ON u.id=t.user_id WHERE t.id=$1 AND t.user_id=$2 AND t.used_at IS NULL AND t.expires_at>clock_timestamp() AND u.email_verified_at IS NULL FOR UPDATE OF t").bind(token_id).bind(user_id).fetch_optional(&mut *connection).await?;
    if let Some(generation) = generation {
        let newer:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM email_verification_tokens WHERE user_id=$1 AND generation>$2 AND used_at IS NULL AND expires_at>clock_timestamp())").bind(user_id).bind(generation).fetch_one(&mut *connection).await?;
        if newer {
            sqlx::query("UPDATE email_verification_tokens SET used_at=clock_timestamp() WHERE id=$1 AND used_at IS NULL").bind(token_id).execute(&mut *connection).await?;
        } else {
            sqlx::query("UPDATE email_verification_tokens SET used_at=clock_timestamp() WHERE user_id=$1 AND generation<$2 AND used_at IS NULL").bind(user_id).bind(generation).execute(&mut *connection).await?;
        }
    }
    Ok(())
}
pub(crate) async fn cleanup(
    connection: &mut PgConnection,
    user_id: Uuid,
    token_id: Uuid,
) -> AppResult<()> {
    sqlx::query("DELETE FROM email_verification_tokens WHERE id=$1 AND user_id=$2")
        .bind(token_id)
        .bind(user_id)
        .execute(&mut *connection)
        .await?;
    Ok(())
}
