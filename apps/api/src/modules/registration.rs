//! Durable registration intake and its PostgreSQL-backed workers.
//! Public handlers never resolve whether an email exists or contact SMTP.

use std::time::{Duration as StdDuration, Instant as StdInstant};

use axum::{extract::State, routing::post, Json, Router};
use chrono::{Duration, Utc};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use uuid::Uuid;

use crate::{
    common::{
        crypto::outbox as outbox_crypto,
        email::{
            template::{render_verification_email, resolve_app_name, EmailVerificationContext},
            DynEmailSender, OutgoingEmail,
        },
        errors::{AppError, AppResult},
        identity, tokens,
    },
    modules::{
        auth::dto::{LoginResponse, RegisterResponse},
        email_verification,
        openapi::dto::ErrorResponse,
        two_factor,
    },
    AppState,
};

const LEASE_SECONDS: i64 = 600;
const MAX_ATTEMPTS: i32 = 8;
// One leased row per short claim transaction is a deliberately bounded batch;
// repeated polling drains larger backlogs without locking unclaimed rows.
const BATCH_LIMIT: i64 = 1;

#[derive(Debug, Deserialize)]
pub struct ContinuationRequest {
    pub continuation_secret: String,
}

#[derive(Debug, Deserialize)]
pub struct ContinuationVerifyRequest {
    pub continuation_secret: String,
    pub code: String,
}

#[derive(Debug, Serialize)]
pub struct ContinuationStatus {
    pub valid: bool,
}

#[derive(Debug, Serialize)]
pub struct GenericAccepted {
    pub status: &'static str,
}

#[derive(Serialize, Deserialize)]
struct EncryptedEmailPayload {
    to: String,
    subject: String,
    plain_body: String,
    html_body: String,
    template_kind: String,
    sensitive_code: String,
}

#[derive(FromRow)]
struct RegistrationClaim {
    id: Uuid,
    kind: String,
    continuation_hash: Option<String>,
    parent_continuation_hash: Option<String>,
    email: Option<String>,
    password_hash: Option<String>,
    first_name: Option<String>,
    last_name: Option<String>,
}

#[derive(FromRow)]
struct OutboxClaim {
    id: Uuid,
    key_version: i16,
    payload_nonce: Vec<u8>,
    payload_ciphertext: Vec<u8>,
    message_id: String,
}

/// Persists the validated registration payload without querying users.
pub async fn enqueue_registration_payload(
    state: &AppState,
    email: &str,
    password_hash: &str,
    first_name: &str,
    last_name: &str,
) -> AppResult<RegisterResponse> {
    let mut raw = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    let secret = hex::encode(raw);
    let secret_hash = tokens::sha256_hex(&secret);
    let dummy_proof_hash = tokens::sha256_hex(&format!("{secret}:neutral-proof"));
    sqlx::query(
        "INSERT INTO registration_work (kind, continuation_hash, proof_hash, email, password_hash, first_name, last_name) \
         VALUES ('register', $1, $2, $3, $4, $5, $6)",
    )
    .bind(secret_hash)
    .bind(dummy_proof_hash)
    .bind(email)
    .bind(password_hash)
    .bind(first_name)
    .bind(last_name)
    .execute(&state.db)
    .await?;

    Ok(RegisterResponse {
        continuation_secret: secret,
    })
}

pub async fn status(state: &AppState, secret: &str) -> AppResult<ContinuationStatus> {
    let valid = valid_secret_format(secret)
        && sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT 1 FROM registration_work \
             WHERE kind = 'register' AND continuation_hash = $1 \
               AND expires_at > NOW())",
        )
        .bind(tokens::sha256_hex(secret))
        .fetch_one(&state.db)
        .await?;
    Ok(ContinuationStatus { valid })
}

pub async fn enqueue_resend(state: &AppState, secret: &str) -> AppResult<GenericAccepted> {
    let continuation_hash = tokens::sha256_hex(secret);
    let proof_hash = tokens::sha256_hex(&format!("{continuation_hash}:resend-proof"));
    sqlx::query(
        "INSERT INTO registration_work (kind, work_state, parent_continuation_hash, proof_hash) \
         VALUES ('resend', 'pending', $1, $2)",
    )
    .bind(continuation_hash)
    .bind(proof_hash)
    .execute(&state.db)
    .await?;
    Ok(GenericAccepted { status: "accepted" })
}

pub async fn verify(
    state: &AppState,
    secret: &str,
    code: &str,
    ip: Option<&str>,
    user_agent: Option<&str>,
) -> AppResult<LoginResponse> {
    if !valid_secret_format(secret) || code.len() > 64 {
        let _ = tokens::constant_time_eq(
            &tokens::sha256_hex(code),
            &tokens::sha256_hex("unusable-neutral-registration-proof"),
        );
        return Err(generic_invalid());
    }
    let mut tx = state.db.begin().await?;
    let row = sqlx::query_as::<_, (Uuid, String, String, Option<Uuid>, Option<Uuid>, bool, bool, Option<chrono::DateTime<Utc>>, Option<i64>, bool)>(
        "SELECT rw.id, rw.continuation_state, rw.proof_hash, rw.challenge_id, rw.token_id, \
          COALESCE(c.used_at IS NULL AND c.expires_at > NOW(), FALSE), \
          COALESCE(t.used_at IS NULL AND t.expires_at > NOW() AND (t.locked_until IS NULL OR t.locked_until <= NOW()), FALSE), \
          t.created_at, t.generation, COALESCE(rw.proof_locked_until > NOW(), FALSE) \
         FROM registration_work rw \
         LEFT JOIN auth_challenges c ON c.id = rw.challenge_id \
         LEFT JOIN email_verification_tokens t ON t.id = rw.token_id \
         WHERE rw.kind = 'register' AND rw.continuation_hash = $1 AND rw.expires_at > NOW() \
         FOR UPDATE OF rw",
    )
    .bind(tokens::sha256_hex(secret))
    .fetch_optional(&mut *tx)
    .await?;

    let Some((
        work_id,
        state_name,
        proof_hash,
        challenge_id,
        token_id,
        challenge_valid,
        token_active,
        token_created_at,
        token_generation,
        proof_locked,
    )) = row
    else {
        tx.rollback().await?;
        let _ = tokens::sha256_hex(code);
        return Err(generic_invalid());
    };
    let exact_hash = tokens::sha256_hex(code);
    let mut proof_matches = tokens::constant_time_eq(&exact_hash, &proof_hash);
    let lowercase_hash = (code.len() == tokens::VERIFICATION_CODE_LEN
        && code.bytes().all(|b| b.is_ascii_hexdigit()))
    .then(|| tokens::sha256_hex(&code.to_ascii_lowercase()));
    let lowercase_matches = lowercase_hash
        .as_ref()
        .is_some_and(|hash| tokens::constant_time_eq(hash, &proof_hash));
    let lowercase_allowed = token_created_at.as_ref().is_some_and(|created| {
        state
            .config
            .email_verification_hex_cutover_at
            .as_ref()
            .is_some_and(|cutover| created >= cutover)
    });
    if lowercase_allowed && lowercase_matches {
        proof_matches = true;
    }
    let can_verify = state_name == "real"
        && challenge_id.is_some()
        && token_id.is_some()
        && token_generation.is_some()
        && challenge_valid
        && token_active
        && !proof_locked
        && proof_matches;

    if can_verify {
        tx.commit().await?;
        return email_verification::service::verify_challenge_exact_generation(
            state,
            challenge_id.expect("checked above"),
            code,
            token_id.expect("checked above"),
            token_generation.expect("checked above"),
            ip,
            user_agent,
        )
        .await;
    }

    sqlx::query(
        "UPDATE registration_work SET proof_attempts = proof_attempts + 1, \
         proof_locked_until = CASE WHEN proof_attempts + 1 >= 5 THEN NOW() + INTERVAL '15 minutes' ELSE proof_locked_until END \
         WHERE id = $1",
    ).bind(work_id).execute(&mut *tx).await?;
    tx.commit().await?;
    Err(generic_invalid())
}

fn valid_secret_format(secret: &str) -> bool {
    secret.len() == 64 && secret.bytes().all(|b| b.is_ascii_hexdigit())
}

fn generic_invalid() -> AppError {
    AppError::Validation("invalid or expired verification code".into())
}

pub(crate) fn continuation_status_router() -> Router<AppState> {
    Router::new().route(
        "/auth/registration-continuation/status",
        post(status_handler),
    )
}

pub(crate) fn continuation_verify_router() -> Router<AppState> {
    Router::new().route(
        "/auth/registration-continuation/verify",
        post(verify_handler),
    )
}

pub(crate) fn continuation_resend_router() -> Router<AppState> {
    Router::new().route(
        "/auth/registration-continuation/resend",
        post(resend_handler),
    )
}

#[utoipa::path(
    post,
    path = "/auth/registration-continuation/status",
    tag = "auth",
    summary = "Check registration continuation status",
    description = "Checks whether the opaque registration continuation is still valid. Unknown, malformed, and expired secrets return valid=false.",
    request_body(
        content = crate::modules::openapi::dto::RegistrationContinuationRequest,
        description = "Registration continuation secret"
    ),
    responses(
        (status = 200, description = "Continuation status", body = crate::modules::openapi::dto::RegistrationContinuationStatusApiResponse),
        (status = 400, description = "Malformed JSON body", body = String, content_type = "text/plain"),
        (status = 413, description = "Request body exceeds the JSON extractor limit", body = String, content_type = "text/plain"),
        (status = 415, description = "Missing or unsupported application/json Content-Type", body = String, content_type = "text/plain"),
        (status = 422, description = "Valid JSON could not be deserialized", body = String, content_type = "text/plain"),
        (status = 429, description = "Too many requests", body = crate::modules::openapi::dto::ErrorResponse),
        (status = 500, description = "Internal server error", body = crate::modules::openapi::dto::ErrorResponse)
    )
)]
async fn status_handler(
    State(state): State<AppState>,
    Json(request): Json<ContinuationRequest>,
) -> AppResult<Json<crate::common::response::ApiResponse<ContinuationStatus>>> {
    Ok(Json(crate::common::response::ApiResponse::ok(
        status(&state, &request.continuation_secret).await?,
    )))
}

#[utoipa::path(
    post,
    path = "/auth/registration-continuation/verify",
    tag = "auth",
    summary = "Verify a registration continuation",
    description = "Verifies the email code associated with the registration continuation. On success, returns the standard login response with a session and tokens.",
    request_body(
        content = crate::modules::openapi::dto::RegistrationContinuationVerifyRequest,
        description = "Registration continuation secret and email verification code"
    ),
    responses(
        (status = 200, description = "Email verification accepted; standard login response returned", body = crate::modules::openapi::dto::LoginApiResponse),
        (status = 400, description = "Malformed JSON body (text/plain) or invalid, expired, or already used verification code (application/json)", content((ErrorResponse = "application/json"), (String = "text/plain"))),
        (status = 401, description = "Email verification succeeded, but no session was issued. This can happen when a privileged account lacks current local-password proof. Log in separately; do not resend the verification code.", body = crate::modules::openapi::dto::ErrorResponse),
        (status = 403, description = "The account is not eligible for this verification flow", body = crate::modules::openapi::dto::ErrorResponse),
        (status = 404, description = "User not found", body = crate::modules::openapi::dto::ErrorResponse),
        (status = 413, description = "Request body exceeds the JSON extractor limit", body = String, content_type = "text/plain"),
        (status = 415, description = "Missing or unsupported application/json Content-Type", body = String, content_type = "text/plain"),
        (status = 422, description = "Valid JSON could not be deserialized", body = String, content_type = "text/plain"),
        (status = 429, description = "Too many requests", body = crate::modules::openapi::dto::ErrorResponse),
        (status = 500, description = "Internal server error", body = crate::modules::openapi::dto::ErrorResponse)
    )
)]
async fn verify_handler(
    State(state): State<AppState>,
    axum::extract::Extension(ip): axum::extract::Extension<
        crate::common::middleware::CanonicalClientIp,
    >,
    headers: axum::http::HeaderMap,
    Json(request): Json<ContinuationVerifyRequest>,
) -> AppResult<Json<crate::common::response::ApiResponse<LoginResponse>>> {
    let user_agent = headers.get("user-agent").and_then(|v| v.to_str().ok());
    let login = verify(
        &state,
        &request.continuation_secret,
        &request.code,
        Some(&ip.to_string()),
        user_agent,
    )
    .await?;
    Ok(Json(crate::common::response::ApiResponse::ok(login)))
}

#[utoipa::path(
    post,
    path = "/auth/registration-continuation/resend",
    tag = "auth",
    summary = "Request registration verification email resend",
    description = "Queues a generic resend request. The accepted response does not disclose whether the continuation secret identifies a pending registration.",
    request_body(
        content = crate::modules::openapi::dto::RegistrationContinuationRequest,
        description = "Registration continuation secret"
    ),
    responses(
        (status = 200, description = "Resend request accepted", body = crate::modules::openapi::dto::RegistrationContinuationAcceptedApiResponse),
        (status = 400, description = "Malformed JSON body", body = String, content_type = "text/plain"),
        (status = 413, description = "Request body exceeds the JSON extractor limit", body = String, content_type = "text/plain"),
        (status = 415, description = "Missing or unsupported application/json Content-Type", body = String, content_type = "text/plain"),
        (status = 422, description = "Valid JSON could not be deserialized", body = String, content_type = "text/plain"),
        (status = 429, description = "Too many requests", body = crate::modules::openapi::dto::ErrorResponse),
        (status = 500, description = "Internal server error", body = crate::modules::openapi::dto::ErrorResponse)
    )
)]
async fn resend_handler(
    State(state): State<AppState>,
    Json(request): Json<ContinuationRequest>,
) -> AppResult<Json<crate::common::response::ApiResponse<GenericAccepted>>> {
    Ok(Json(crate::common::response::ApiResponse::ok(
        enqueue_resend(&state, &request.continuation_secret).await?,
    )))
}

#[cfg(test)]
mod continuation_json_http_tests {
    use std::net::SocketAddr;

    use axum::{
        body::{to_bytes, Body},
        extract::ConnectInfo,
        http::{header::CONTENT_TYPE, HeaderValue, Request, StatusCode},
        response::Response,
        Router,
    };
    use sqlx::postgres::PgPoolOptions;
    use tower::ServiceExt;

    use crate::{common::email::DynEmailSender, config::AppConfig, AppState};

    const STATUS_PATH: &str = "/auth/registration-continuation/status";
    const VERIFY_PATH: &str = "/auth/registration-continuation/verify";
    const RESEND_PATH: &str = "/auth/registration-continuation/resend";
    const CONTINUATION_PATHS: [&str; 3] = [STATUS_PATH, VERIFY_PATH, RESEND_PATH];

    fn test_app() -> Router {
        let pool = PgPoolOptions::new()
            .min_connections(0)
            .connect_lazy("postgres://test:test@127.0.0.1/registration_rejection_tests")
            .expect("valid lazy test database URL");
        let state = AppState::new(
            AppConfig::default(),
            pool,
            None,
            reqwest::Client::new(),
            DynEmailSender::Disabled,
        );

        crate::build_app(state)
    }

    fn request(
        path: &str,
        body: impl Into<Body>,
        content_type: Option<&'static str>,
    ) -> Request<Body> {
        let mut request = Request::post(path)
            .body(body.into())
            .expect("valid continuation request");
        if let Some(content_type) = content_type {
            request
                .headers_mut()
                .insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
        }
        request
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 41_001))));
        request
    }

    async fn assert_plain_text_rejection(response: Response, status: StatusCode) {
        assert_eq!(response.status(), status);
        let media_type = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next());
        assert_eq!(media_type, Some("text/plain"));

        let body = to_bytes(response.into_body(), 2 * 1024 * 1024)
            .await
            .expect("extractor rejection body is readable");
        assert!(!body.is_empty());
    }

    #[tokio::test]
    async fn continuation_json_extractor_rejections_match_documented_http_responses() {
        let app = test_app();

        for path in CONTINUATION_PATHS {
            for (body, content_type, status) in [
                (
                    Body::from("{}"),
                    Some("application/json"),
                    StatusCode::UNPROCESSABLE_ENTITY,
                ),
                (
                    Body::from("{"),
                    Some("application/json"),
                    StatusCode::BAD_REQUEST,
                ),
                (Body::from("{}"), None, StatusCode::UNSUPPORTED_MEDIA_TYPE),
                (
                    Body::from(vec![b' '; 1024 * 1024 + 1]),
                    Some("application/json"),
                    StatusCode::PAYLOAD_TOO_LARGE,
                ),
            ] {
                let response = app
                    .clone()
                    .oneshot(request(path, body, content_type))
                    .await
                    .expect("continuation request completes");
                assert_plain_text_rejection(response, status).await;
            }
        }

        let business_error = app
            .oneshot(request(
                VERIFY_PATH,
                Body::from(r#"{"continuation_secret":"short","code":"123456"}"#),
                Some("application/json"),
            ))
            .await
            .expect("verification request completes");
        assert_eq!(business_error.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            business_error
                .headers()
                .get(CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.split(';').next()),
            Some("application/json")
        );
        let body = to_bytes(business_error.into_body(), 1024)
            .await
            .expect("business error body is readable");
        let body: serde_json::Value =
            serde_json::from_slice(&body).expect("business error is JSON");
        assert_eq!(body["error"]["code"], "validation");
    }
}

/// Both workers use short committed leases, then perform work without holding
/// queue row locks. Every API replica may run this loop safely.
pub async fn worker_loop(state: AppState) {
    let mut last_retention_sweep = StdInstant::now();
    loop {
        let mut progressed = false;
        match claim_registration(&state).await {
            Ok(Some(claim)) => {
                progressed = true;
                let id = claim.id;
                if let Err(_) = process_registration_claim(&state, claim).await {
                    // Details may contain user data from database/provider errors; keep logs categorical.
                    tracing::warn!(
                        category = "registration_work_failed",
                        "registration worker item failed"
                    );
                    if set_work_failure(&state, id, "registration_processing_failed")
                        .await
                        .is_err()
                    {
                        tracing::warn!(
                            category = "registration_retry_state_failed",
                            "registration retry state update failed"
                        );
                    }
                }
            }
            Ok(None) => {}
            Err(_) => tracing::warn!(
                category = "registration_claim_failed",
                "registration worker claim failed"
            ),
        }
        match claim_outbox(&state).await {
            Ok(Some(claim)) => {
                progressed = true;
                let id = claim.id;
                if let Err(_) = deliver_claim(&state, claim).await {
                    tracing::warn!(
                        category = "email_outbox_processing_failed",
                        "email outbox item failed"
                    );
                    if set_outbox_failure(&state, id, MAX_ATTEMPTS, "outbox_processing_failed")
                        .await
                        .is_err()
                    {
                        tracing::warn!(
                            category = "email_outbox_retry_state_failed",
                            "email outbox retry state update failed"
                        );
                    }
                }
            }
            Ok(None) => {}
            Err(_) => tracing::warn!(
                category = "email_outbox_claim_failed",
                "email outbox claim failed"
            ),
        }
        if last_retention_sweep.elapsed() >= StdDuration::from_secs(3600) {
            if sqlx::query(
                "UPDATE email_outbox SET payload_nonce = ''::bytea, payload_ciphertext = ''::bytea \
                 WHERE state IN ('sent', 'dead') AND created_at < NOW() - INTERVAL '30 days' \
                   AND (octet_length(payload_ciphertext) > 0 OR octet_length(payload_nonce) > 0)",
            ).execute(&state.db).await.is_err() {
                tracing::warn!(category = "email_outbox_retention_failed", "outbox retention sweep failed");
            }
            if sqlx::query("DELETE FROM registration_work WHERE expires_at <= NOW()")
                .execute(&state.db)
                .await
                .is_err()
            {
                tracing::warn!(
                    category = "registration_retention_failed",
                    "registration retention sweep failed"
                );
            }
            last_retention_sweep = StdInstant::now();
        }
        if !progressed {
            tokio::time::sleep(StdDuration::from_millis(500)).await;
        }
    }
}

async fn claim_registration(state: &AppState) -> AppResult<Option<RegistrationClaim>> {
    let mut tx = state.db.begin().await?;
    sqlx::query(
        "UPDATE registration_work SET work_state = 'dead', continuation_state = 'expired', \
         email = NULL, password_hash = NULL, first_name = NULL, last_name = NULL, \
         lease_expires_at = NULL, completed_at = NOW(), last_error_category = 'continuation_expired' \
         WHERE kind = 'register' AND expires_at <= NOW() AND work_state IN ('pending', 'retry', 'processing')",
    ).execute(&mut *tx).await?;
    sqlx::query(
        "UPDATE registration_work SET work_state = 'dead', lease_expires_at = NULL, completed_at = NOW(), \
         last_error_category = 'continuation_expired' WHERE kind = 'resend' AND expires_at <= NOW() \
         AND work_state IN ('pending', 'retry', 'processing')",
    ).execute(&mut *tx).await?;
    sqlx::query(
        "UPDATE registration_work SET work_state = 'dead', continuation_state = CASE WHEN kind = 'register' THEN 'expired' ELSE continuation_state END, \
         email = NULL, password_hash = NULL, first_name = NULL, last_name = NULL, \
         last_error_category = COALESCE(last_error_category, 'attempt_limit_exceeded'), \
         lease_expires_at = NULL, completed_at = NOW() \
         WHERE attempts >= $1 AND work_state = 'processing' AND lease_expires_at < NOW()",
    ).bind(MAX_ATTEMPTS).execute(&mut *tx).await?;
    let candidate = sqlx::query_scalar::<_, Uuid>(
        "SELECT id FROM registration_work \
         WHERE attempts < $1 AND expires_at > NOW() \
           AND ((work_state IN ('pending', 'retry') AND available_at <= NOW()) \
             OR (work_state = 'processing' AND lease_expires_at < NOW())) \
         ORDER BY created_at LIMIT $2 FOR UPDATE SKIP LOCKED",
    )
    .bind(MAX_ATTEMPTS)
    .bind(BATCH_LIMIT)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(id) = candidate else {
        tx.commit().await?;
        return Ok(None);
    };
    let claim = sqlx::query_as::<_, RegistrationClaim>(
        "UPDATE registration_work SET work_state = 'processing', attempts = attempts + 1, \
             lease_expires_at = NOW() + ($2 * INTERVAL '1 second') \
         WHERE id = $1 RETURNING id, kind, continuation_hash, parent_continuation_hash, \
             email, password_hash, first_name, last_name",
    )
    .bind(id)
    .bind(LEASE_SECONDS)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Some(claim))
}

async fn process_registration_claim(state: &AppState, claim: RegistrationClaim) -> AppResult<()> {
    if claim.kind == "resend" {
        return process_resend(state, claim).await;
    }
    let continuation_hash = claim
        .continuation_hash
        .ok_or_else(|| AppError::Internal("registration continuation missing".into()))?;
    let (email, password_hash, first_name, last_name) = match (
        claim.email,
        claim.password_hash,
        claim.first_name,
        claim.last_name,
    ) {
        (Some(e), Some(p), Some(f), Some(l)) => (e, p, f, l),
        _ => return mark_work_dead(state, claim.id, "missing_registration_payload").await,
    };
    let mut tx = state.db.begin().await?;
    let active = sqlx::query_scalar::<_, String>(
        "SELECT work_state FROM registration_work WHERE id = $1 AND lease_expires_at > NOW() FOR UPDATE",
    ).bind(claim.id).fetch_optional(&mut *tx).await?;
    if active.as_deref() != Some("processing") {
        tx.rollback().await?;
        return Ok(());
    }

    let name = format!("{first_name} {last_name}");
    let user_id = sqlx::query_scalar::<_, Uuid>(
        "INSERT INTO users (id, email, password_hash, first_name, last_name, name, status, role) \
         VALUES ($1, $2, $3, $4, $5, $6, 'active', 'user') \
         ON CONFLICT (email) DO NOTHING RETURNING id",
    )
    .bind(Uuid::new_v4())
    .bind(&email)
    .bind(&password_hash)
    .bind(&first_name)
    .bind(&last_name)
    .bind(&name)
    .fetch_optional(&mut *tx)
    .await?;

    let Some(user_id) = user_id else {
        sqlx::query(
            "UPDATE registration_work SET continuation_state = 'neutral', work_state = 'done', \
                 email = NULL, password_hash = NULL, first_name = NULL, last_name = NULL, \
                 user_id = NULL, challenge_id = NULL, token_id = NULL, completed_at = NOW(), \
                 lease_expires_at = NULL, last_error_category = NULL WHERE id = $1",
        )
        .bind(claim.id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        return Ok(());
    };

    let code = tokens::generate_verification_code();
    let code_hash = tokens::sha256_hex(&code);
    let generation = email_verification::repository::allocate_generation(&mut *tx, user_id).await?;
    let token_id = insert_pending_token(&mut tx, user_id, &code_hash, generation).await?;
    let challenge = two_factor::repository::create_challenge(
        &mut *tx,
        user_id,
        "email_verification_login",
        Utc::now() + Duration::hours(24),
    )
    .await?;
    let display_name = identity::display_name(Some(&first_name), Some(&last_name), Some(&name));
    let context = EmailVerificationContext {
        user_email: &email,
        user_name: display_name.as_deref(),
        verification_code: &code,
        expires_in_minutes: 15,
        application_name: resolve_app_name(&state.config),
    };
    let (subject, plain_body, html_body) = render_verification_email(&context);
    let outbox_id = Uuid::new_v4();
    let message_id = stable_message_id(&state.config.email_from, outbox_id);
    let outgoing = OutgoingEmail {
        to: email.clone(),
        subject,
        plain_body,
        html_body,
        template_kind: "email_verification".into(),
        sensitive_code: code,
    };
    insert_outbox(
        &state,
        &mut tx,
        outbox_id,
        user_id,
        token_id,
        challenge.id,
        &outgoing,
        &message_id,
    )
    .await?;
    sqlx::query(
        "UPDATE registration_work SET continuation_state = 'real', work_state = 'done', \
             email = NULL, password_hash = NULL, first_name = NULL, last_name = NULL, \
             user_id = $2, challenge_id = $3, token_id = $4, completed_at = NOW(), \
             lease_expires_at = NULL, last_error_category = NULL WHERE id = $1",
    )
    .bind(claim.id)
    .bind(user_id)
    .bind(challenge.id)
    .bind(token_id)
    .execute(&mut *tx)
    .await?;
    sqlx::query("UPDATE registration_work SET proof_hash = $2, proof_attempts = 0, proof_locked_until = NULL WHERE id = $1")
        .bind(claim.id).bind(code_hash).execute(&mut *tx).await?;
    tx.commit().await?;
    let _ = continuation_hash;
    Ok(())
}

async fn process_resend(state: &AppState, claim: RegistrationClaim) -> AppResult<()> {
    let parent = claim
        .parent_continuation_hash
        .ok_or_else(|| AppError::Internal("resend continuation missing".into()))?;
    let mut tx = state.db.begin().await?;
    let root = sqlx::query_as::<_, (String, Option<Uuid>, Option<Uuid>, Option<Uuid>)>(
        "SELECT continuation_state, user_id, challenge_id, token_id FROM registration_work \
         WHERE kind = 'register' AND continuation_hash = $1 AND expires_at > NOW() FOR UPDATE",
    )
    .bind(&parent)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((state_name, Some(user_id), old_challenge_id, _)) = root else {
        finish_resend(&mut tx, claim.id).await?;
        tx.commit().await?;
        return Ok(());
    };
    if state_name != "real" || matches!(state.email_sender, DynEmailSender::Disabled) {
        finish_resend(&mut tx, claim.id).await?;
        tx.commit().await?;
        return Ok(());
    }
    let user =
        crate::modules::users::repository::find_user_by_id_for_update(&mut *tx, user_id).await?;
    let Some(user) = user else {
        finish_resend(&mut tx, claim.id).await?;
        tx.commit().await?;
        return Ok(());
    };
    if user.email_verified_at.is_some() || user.password_hash.is_none() {
        finish_resend(&mut tx, claim.id).await?;
        tx.commit().await?;
        return Ok(());
    }
    let count = email_verification::repository::count_tokens_in_window(&mut *tx, user_id).await?;
    let cooling = email_verification::repository::resend_cooldown_active(&mut *tx, user_id).await?;
    if count >= 3 || cooling {
        finish_resend(&mut tx, claim.id).await?;
        tx.commit().await?;
        return Ok(());
    }
    let code = tokens::generate_verification_code();
    let generation = email_verification::repository::allocate_generation(&mut *tx, user_id).await?;
    let token_id =
        insert_pending_token(&mut tx, user_id, &tokens::sha256_hex(&code), generation).await?;
    let challenge_id = if let Some(challenge_id) = old_challenge_id {
        sqlx::query("UPDATE auth_challenges SET expires_at = NOW() + INTERVAL '24 hours', failed_attempts = 0 \
                     WHERE id = $1 AND used_at IS NULL")
            .bind(challenge_id).execute(&mut *tx).await?;
        let active = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM auth_challenges WHERE id = $1 AND used_at IS NULL)",
        )
        .bind(challenge_id)
        .fetch_one(&mut *tx)
        .await?;
        if active {
            challenge_id
        } else {
            two_factor::repository::create_challenge(
                &mut *tx,
                user_id,
                "email_verification_login",
                Utc::now() + Duration::hours(24),
            )
            .await?
            .id
        }
    } else {
        two_factor::repository::create_challenge(
            &mut *tx,
            user_id,
            "email_verification_login",
            Utc::now() + Duration::hours(24),
        )
        .await?
        .id
    };
    let display_name = identity::display_name(
        user.first_name.as_deref(),
        user.last_name.as_deref(),
        user.name.as_deref(),
    );
    let context = EmailVerificationContext {
        user_email: &user.email,
        user_name: display_name.as_deref(),
        verification_code: &code,
        expires_in_minutes: 15,
        application_name: resolve_app_name(&state.config),
    };
    let (subject, plain_body, html_body) = render_verification_email(&context);
    let outbox_id = Uuid::new_v4();
    let message_id = stable_message_id(&state.config.email_from, outbox_id);
    let outgoing = OutgoingEmail {
        to: user.email.clone(),
        subject,
        plain_body,
        html_body,
        template_kind: "email_verification".into(),
        sensitive_code: code,
    };
    insert_outbox(
        state,
        &mut tx,
        outbox_id,
        user_id,
        token_id,
        challenge_id,
        &outgoing,
        &message_id,
    )
    .await?;
    finish_resend(&mut tx, claim.id).await?;
    tx.commit().await?;
    Ok(())
}

async fn finish_resend(tx: &mut sqlx::Transaction<'_, sqlx::Postgres>, id: Uuid) -> AppResult<()> {
    sqlx::query("UPDATE registration_work SET work_state = 'done', completed_at = NOW(), lease_expires_at = NULL WHERE id = $1")
        .bind(id).execute(&mut **tx).await?;
    Ok(())
}

async fn insert_outbox(
    state: &AppState,
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    id: Uuid,
    user_id: Uuid,
    token_id: Uuid,
    challenge_id: Uuid,
    email: &OutgoingEmail,
    message_id: &str,
) -> AppResult<()> {
    let payload = EncryptedEmailPayload {
        to: email.to.clone(),
        subject: email.subject.clone(),
        plain_body: email.plain_body.clone(),
        html_body: email.html_body.clone(),
        template_kind: email.template_kind.clone(),
        sensitive_code: email.sensitive_code.clone(),
    };
    let serialized = serde_json::to_vec(&payload)
        .map_err(|_| AppError::Internal("outbox payload serialization failed".into()))?;
    let key = outbox_crypto::parse_key(state.config.email_outbox_encryption_key.expose())?;
    let (nonce, ciphertext) = outbox_crypto::encrypt(&key, &serialized, id.as_bytes())?;
    sqlx::query(
        "INSERT INTO email_outbox (id, dedupe_key, user_id, token_id, challenge_id, key_version, payload_nonce, payload_ciphertext, message_id) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) ON CONFLICT (dedupe_key) DO NOTHING",
    ).bind(id).bind(format!("verification-token:{token_id}")).bind(user_id).bind(token_id).bind(challenge_id)
        .bind(outbox_crypto::KEY_VERSION).bind(nonce.as_slice()).bind(ciphertext)
        .bind(message_id)
        .execute(&mut **tx).await?;
    Ok(())
}

async fn insert_pending_token(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user_id: Uuid,
    token_hash: &str,
    generation: i64,
) -> AppResult<Uuid> {
    sqlx::query_scalar::<_, Uuid>(
        "INSERT INTO email_verification_tokens \
             (user_id, token_hash, generation, expires_at, used_at) \
         VALUES ($1, $2, $3, NOW() + INTERVAL '24 hours', NOW()) RETURNING id",
    )
    .bind(user_id)
    .bind(token_hash)
    .bind(generation)
    .fetch_one(&mut **tx)
    .await
    .map_err(AppError::from)
}

fn stable_message_id(from: &str, id: Uuid) -> String {
    let domain = from
        .rsplit_once('@')
        .map(|(_, domain)| domain)
        .filter(|d| !d.is_empty())
        .unwrap_or("localhost");
    format!("<atlas-registration-{id}@{domain}>")
}

async fn claim_outbox(state: &AppState) -> AppResult<Option<OutboxClaim>> {
    let mut tx = state.db.begin().await?;
    sqlx::query(
        "UPDATE email_outbox o SET state = 'dead', last_error_category = 'verification_no_longer_required', lease_expires_at = NULL \
         FROM users u WHERE o.user_id = u.id AND u.email_verified_at IS NOT NULL \
           AND o.state IN ('pending', 'retry', 'processing')",
    )
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "UPDATE email_outbox o SET state = 'dead', last_error_category = 'verification_delivery_grace_expired', lease_expires_at = NULL \
         FROM email_verification_tokens t, auth_challenges c \
         WHERE o.token_id = t.id AND o.challenge_id = c.id AND o.state IN ('pending', 'retry', 'processing') \
           AND (t.expires_at <= NOW() OR c.expires_at <= NOW() OR c.used_at IS NOT NULL)",
    ).execute(&mut *tx).await?;
    sqlx::query(
        "UPDATE email_outbox SET state = 'dead', last_error_category = COALESCE(last_error_category, 'attempt_limit_exceeded'), \
         lease_expires_at = NULL WHERE attempts >= $1 AND state = 'processing' AND lease_expires_at < NOW()",
    ).bind(MAX_ATTEMPTS).execute(&mut *tx).await?;
    let id = sqlx::query_scalar::<_, Uuid>(
         "SELECT id FROM email_outbox WHERE attempts < $1 AND \
         EXISTS (SELECT 1 FROM users u JOIN email_verification_tokens t ON t.user_id = u.id \
                 JOIN auth_challenges c ON c.id = email_outbox.challenge_id \
                 WHERE u.id = email_outbox.user_id AND u.email_verified_at IS NULL \
                   AND t.id = email_outbox.token_id AND t.expires_at > NOW() \
                   AND c.expires_at > NOW() AND c.used_at IS NULL) AND \
         ((state IN ('pending', 'retry') AND available_at <= NOW()) OR (state = 'processing' AND lease_expires_at < NOW())) \
         ORDER BY created_at LIMIT $2 FOR UPDATE SKIP LOCKED",
    ).bind(MAX_ATTEMPTS).bind(BATCH_LIMIT).fetch_optional(&mut *tx).await?;
    let Some(id) = id else {
        tx.commit().await?;
        return Ok(None);
    };
    let claim = sqlx::query_as::<_, OutboxClaim>(
        "UPDATE email_outbox SET state = 'processing', attempts = attempts + 1, \
         lease_expires_at = NOW() + ($2 * INTERVAL '1 second') WHERE id = $1 \
         RETURNING id, key_version, payload_nonce, payload_ciphertext, message_id",
    )
    .bind(id)
    .bind(LEASE_SECONDS)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Some(claim))
}

async fn deliver_claim(state: &AppState, claim: OutboxClaim) -> AppResult<()> {
    if claim.key_version != outbox_crypto::KEY_VERSION {
        return set_outbox_failure(state, claim.id, 8, "unsupported_key_version").await;
    }
    let key = outbox_crypto::parse_key(state.config.email_outbox_encryption_key.expose())?;
    let plaintext = outbox_crypto::decrypt(
        &key,
        &claim.payload_nonce,
        &claim.payload_ciphertext,
        claim.id.as_bytes(),
    )?;
    let payload: EncryptedEmailPayload = serde_json::from_slice(&plaintext)
        .map_err(|_| AppError::Internal("outbox payload decoding failed".into()))?;
    let email = OutgoingEmail {
        to: payload.to,
        subject: payload.subject,
        plain_body: payload.plain_body,
        html_body: payload.html_body,
        template_kind: payload.template_kind,
        sensitive_code: payload.sensitive_code,
    };
    match state
        .email_sender
        .send_with_message_id(email, &claim.message_id)
        .await
    {
        Ok(()) => {
            let mut tx = state.db.begin().await?;
            let user_id = sqlx::query_scalar::<_, Uuid>(
                "SELECT user_id FROM email_outbox WHERE id = $1 AND state = 'processing'",
            )
            .bind(claim.id)
            .fetch_optional(&mut *tx)
            .await?;
            if let Some(user_id) = user_id {
                // Lock the user before re-reading verification state and the
                // outbox token. This is the same serialization point used by
                // resend allocation and code verification.
                let user_unverified = sqlx::query_scalar::<_, bool>(
                    "SELECT email_verified_at IS NULL
                     FROM users
                     WHERE id = $1
                     FOR UPDATE",
                )
                .bind(user_id)
                .fetch_one(&mut *tx)
                .await?;
                let row = sqlx::query_as::<_, (Uuid, Uuid, Uuid, i64)>(
                    "SELECT o.user_id, o.token_id, o.challenge_id, t.generation
                     FROM email_outbox o
                     JOIN email_verification_tokens t ON t.id = o.token_id
                     WHERE o.id = $1 AND o.state = 'processing'
                     FOR UPDATE OF o, t",
                )
                .bind(claim.id)
                .fetch_optional(&mut *tx)
                .await?;
                if let Some((user_id, token_id, challenge_id, generation)) = row {
                    if user_unverified {
                        let newer_active = sqlx::query_scalar::<_, bool>(
                            "SELECT EXISTS(
                             SELECT 1
                             FROM email_verification_tokens
                             WHERE user_id = $1
                               AND generation > $2
                               AND used_at IS NULL
                               AND expires_at > NOW()
                         )",
                        )
                        .bind(user_id)
                        .bind(generation)
                        .fetch_one(&mut *tx)
                        .await?;
                        if !newer_active {
                            sqlx::query(
                                "UPDATE email_verification_tokens
                             SET used_at = NOW()
                             WHERE user_id = $1
                               AND generation < $2
                               AND used_at IS NULL",
                            )
                            .bind(user_id)
                            .bind(generation)
                            .execute(&mut *tx)
                            .await?;
                            sqlx::query(
                                "UPDATE email_verification_tokens
                             SET used_at = NULL, expires_at = NOW() + INTERVAL '15 minutes'
                             WHERE id = $1 AND used_at IS NOT NULL",
                            )
                            .bind(token_id)
                            .execute(&mut *tx)
                            .await?;
                            sqlx::query(
                                "UPDATE auth_challenges
                             SET expires_at = NOW() + INTERVAL '15 minutes'
                             WHERE id = $1 AND used_at IS NULL",
                            )
                            .bind(challenge_id)
                            .execute(&mut *tx)
                            .await?;
                            sqlx::query(
                                "UPDATE registration_work
                             SET token_id = $2, challenge_id = $3,
                                 proof_hash = (SELECT token_hash FROM email_verification_tokens WHERE id = $2),
                                 proof_attempts = 0, proof_locked_until = NULL
                             WHERE user_id = $1
                               AND kind = 'register'
                               AND continuation_state = 'real'",
                            )
                            .bind(user_id)
                            .bind(token_id)
                            .bind(challenge_id)
                            .execute(&mut *tx)
                            .await?;
                        }
                    }
                    sqlx::query("UPDATE email_outbox SET state = 'sent', sent_at = NOW(), lease_expires_at = NULL, last_error_category = NULL WHERE id = $1")
                        .bind(claim.id).execute(&mut *tx).await?;
                }
            }
            tx.commit().await?;
            Ok(())
        }
        Err(error) => {
            let (max_attempts, category) = smtp_failure_policy(error);
            set_outbox_failure(state, claim.id, max_attempts, category).await
        }
    }
}

fn smtp_failure_policy(error: crate::common::email::EmailError) -> (i32, &'static str) {
    use crate::common::email::EmailError;

    match error {
        EmailError::PermanentDelivery => (0, "smtp_permanent"),
        EmailError::TemporaryDelivery => (MAX_ATTEMPTS, "smtp_temporary"),
        EmailError::Timeout => (MAX_ATTEMPTS, "smtp_timeout"),
        EmailError::Unavailable(_) => (MAX_ATTEMPTS, "smtp_unavailable"),
        EmailError::Delivery(_) => (MAX_ATTEMPTS, "smtp_transport_error"),
    }
}

async fn set_outbox_failure(
    state: &AppState,
    id: Uuid,
    max_attempts: i32,
    category: &str,
) -> AppResult<()> {
    sqlx::query(
        "UPDATE email_outbox SET state = CASE WHEN attempts >= $2 THEN 'dead' ELSE 'retry' END, \
         available_at = NOW() + LEAST(3600, (30 * power(2, LEAST(attempts - 1, 7)) + floor(random() * 15))::int) * INTERVAL '1 second', \
         lease_expires_at = NULL, last_error_category = $3 WHERE id = $1 AND state = 'processing'",
    ).bind(id).bind(max_attempts).bind(category).execute(&state.db).await?;
    Ok(())
}

async fn set_work_failure(state: &AppState, id: Uuid, category: &str) -> AppResult<()> {
    sqlx::query(
        "UPDATE registration_work SET \
         work_state = CASE WHEN attempts >= $2 THEN 'dead' ELSE 'retry' END, \
         continuation_state = CASE WHEN kind = 'register' AND attempts >= $2 THEN 'expired' ELSE continuation_state END, \
         email = CASE WHEN attempts >= $2 THEN NULL ELSE email END, \
         password_hash = CASE WHEN attempts >= $2 THEN NULL ELSE password_hash END, \
         first_name = CASE WHEN attempts >= $2 THEN NULL ELSE first_name END, \
         last_name = CASE WHEN attempts >= $2 THEN NULL ELSE last_name END, \
         available_at = NOW() + LEAST(3600, (5 * power(2, LEAST(attempts - 1, 9)) + floor(random() * 5))::int) * INTERVAL '1 second', \
         lease_expires_at = NULL, last_error_category = $3 \
         WHERE id = $1 AND work_state = 'processing'",
    ).bind(id).bind(MAX_ATTEMPTS).bind(category).execute(&state.db).await?;
    Ok(())
}

async fn mark_work_dead(state: &AppState, id: Uuid, category: &str) -> AppResult<()> {
    sqlx::query("UPDATE registration_work SET work_state = 'dead', continuation_state = 'expired', \
                 email = NULL, password_hash = NULL, first_name = NULL, last_name = NULL, \
                 last_error_category = $2, lease_expires_at = NULL, completed_at = NOW() WHERE id = $1")
        .bind(id).bind(category).execute(&state.db).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn continuation_secret_format_is_fixed_and_bounded() {
        assert!(valid_secret_format(&"a".repeat(64)));
        assert!(!valid_secret_format("a"));
        assert!(!valid_secret_format(&"g".repeat(64)));
    }

    #[test]
    fn stable_message_id_is_repeatable_and_uses_sender_domain() {
        let id = Uuid::new_v4();
        assert_eq!(
            stable_message_id("no-reply@example.org", id),
            stable_message_id("no-reply@example.org", id)
        );
        assert!(stable_message_id("no-reply@example.org", id).ends_with("@example.org>"));
    }

    #[test]
    fn permanent_smtp_failure_is_terminal_and_transient_failures_retry() {
        use crate::common::email::EmailError;

        assert_eq!(
            smtp_failure_policy(EmailError::PermanentDelivery),
            (0, "smtp_permanent")
        );
        assert_eq!(
            smtp_failure_policy(EmailError::TemporaryDelivery),
            (MAX_ATTEMPTS, "smtp_temporary")
        );
        assert_eq!(
            smtp_failure_policy(EmailError::Timeout),
            (MAX_ATTEMPTS, "smtp_timeout")
        );
    }

    #[test]
    fn registration_intake_does_not_query_users_or_call_email_sender() {
        let source = include_str!("auth/service.rs");
        let register = source.split("pub async fn register(").nth(1).unwrap();
        let register_body = register.split("pub async fn login(").next().unwrap();
        assert!(register_body.contains("enqueue_registration_payload"));
        assert!(!register_body.contains("users::repository"));
        assert!(!register_body.contains("email_sender"));
        assert!(!register_body.contains(".send("));
    }
}

#[cfg(test)]
mod database_tests;
