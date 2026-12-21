//! Integration tests for the email-verification feature (Phases 1–5).
//!
//! Every test drives the real router built by [`api::build_app`] through
//! `tower::ServiceExt::oneshot`, backed by the real PostgreSQL database
//! pointed at by `DATABASE_URL` (loaded from `.env` via `dotenvy`).
//!
//! **Graceful skip**: when the database is unreachable (e.g. CI without
//! a Postgres service) each test prints a message and returns early,
//! counting as a pass rather than a hard failure.
//!
//! Determinism: each test creates its own user (unique `Uuid` email),
//! its own session + JWT, and a unique peer IP (so the per-IP Governor
//! limits never bleed across tests), and deletes the user at the end
//! (CASCADE removes sessions and tokens).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{
    atomic::{AtomicU32, Ordering},
    Arc,
};
use std::time::Duration;

#[path = "support/auth_closure.rs"]
mod auth_closure;

use api::common::email::DynEmailSender;
use api::common::jwt::encode_access_token;
use api::common::tokens::sha256_hex;
use api::config::{AppConfig, SmtpTlsMode};
use api::modules::email_verification::repository;
use api::{build_app, AppState};
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use axum::Router;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde_json::{json, Value};
use sqlx::PgPool;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
};
use tower::ServiceExt;
use uuid::Uuid;

const SEND_URI: &str = "/auth/email-verification/send";
const RESEND_URI: &str = "/auth/email-verification/resend";
const VERIFY_URI: &str = "/auth/email-verification/verify";
const CHALLENGE_RESEND_URI: &str = "/auth/email-verification/challenge/resend";

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

/// Unique peer IP per test so Governor's per-IP buckets never interfere.
static NEXT_IP_OCTET: AtomicU32 = AtomicU32::new(1);

fn next_addr() -> SocketAddr {
    let n = NEXT_IP_OCTET.fetch_add(1, Ordering::SeqCst);
    SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, n as u8)),
        40000 + n as u16,
    )
}

fn database_url() -> Option<String> {
    dotenvy::dotenv().ok();
    std::env::var("DATABASE_URL").ok()
}

/// Requires validated PostgreSQL 19 identities in explicit isolated mode
/// Optional execution returns None when its database is unavailable
async fn try_pool() -> Option<PgPool> {
    if std::env::var("AUTH_CLOSURE_ISOLATED").as_deref() == Ok("1") {
        let pools = auth_closure::try_pools(5)
            .await
            .expect("isolated setup and restricted runtime identities are required");
        let version: i32 =
            sqlx::query_scalar("SELECT current_setting('server_version_num')::integer")
                .fetch_one(&pools.runtime)
                .await
                .expect("inspect isolated PostgreSQL version");
        assert!((190000..200000).contains(&version));
        pools.setup.close().await;
        return Some(pools.runtime);
    }
    if let Some(pools) = auth_closure::try_pools(5).await {
        pools.setup.close().await;
        return Some(pools.runtime);
    }

    let url = database_url()?;
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(5)
        .acquire_timeout(Duration::from_secs(3))
        .connect(&url)
        .await
        .ok()?;
    sqlx::query("SELECT 1").execute(&pool).await.ok()?;
    Some(pool)
}

macro_rules! require_pool {
    () => {
        match try_pool().await {
            Some(pool) => pool,
            None => {
                eprintln!("skipping test: DATABASE_URL is unset or the database is unreachable");
                return;
            }
        }
    };
}

/// A freshly inserted user + live session + signed access JWT.
struct TestUser {
    user_id: Uuid,
    jwt: String,
}

async fn create_user(pool: &PgPool, config: &AppConfig) -> TestUser {
    let email = format!("test-{}@example.com", Uuid::new_v4());
    // Any non-null password_hash passes the "no local password" pre-check.
    let user_id: Uuid = sqlx::query_scalar(
        "INSERT INTO users (email, password_hash, status) \
         VALUES ($1, $2, 'active') RETURNING id",
    )
    .bind(&email)
    .bind("argon2-placeholder")
    .fetch_one(pool)
    .await
    .expect("insert test user");
    let session_id: Uuid = sqlx::query_scalar(
        "INSERT INTO sessions (user_id, expires_at) \
         VALUES ($1, NOW() + INTERVAL '1 day') RETURNING id",
    )
    .bind(user_id)
    .fetch_one(pool)
    .await
    .expect("insert test session");
    let jwt = encode_access_token(&config.jwt_access_secret, user_id, session_id, 900)
        .expect("sign access token");
    TestUser { user_id, jwt }
}

/// Removes everything the test created (sessions/tokens cascade, audit
/// rows are deleted first because they SET NULL on user delete).
async fn cleanup_user(pool: &PgPool, user_id: Uuid) {
    let cleanup_pool = if let Some(pools) = auth_closure::try_pools(5).await {
        pools.runtime.close().await;
        pools.setup
    } else {
        pool.clone()
    };
    sqlx::query("DELETE FROM security_events WHERE user_id = $1")
        .bind(user_id)
        .execute(&cleanup_pool)
        .await
        .expect("cleanup security events");
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(user_id)
        .execute(&cleanup_pool)
        .await
        .expect("cleanup user");
}

fn test_app(pool: &PgPool, config: AppConfig, sender: DynEmailSender) -> Router {
    build_app(AppState::new(
        config,
        pool.clone(),
        None,
        reqwest::Client::new(),
        sender,
    ))
}

/// POSTs to `uri` with a Bearer token, an injected `ConnectInfo`, and an
/// optional JSON body; returns the status and parsed JSON body.
async fn post(
    app: Router,
    uri: &str,
    jwt: &str,
    addr: SocketAddr,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method("POST")
        .uri(uri)
        .header("authorization", format!("Bearer {jwt}"));
    let body = match body {
        Some(value) => {
            builder = builder.header("content-type", "application/json");
            Body::from(serde_json::to_vec(&value).expect("serialize body"))
        }
        None => Body::empty(),
    };
    let mut request = builder.body(body).expect("build request");
    request.extensions_mut().insert(ConnectInfo(addr));
    let response = app.oneshot(request).await.expect("router oneshot");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("read response body");
    let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, value)
}

async fn receive_smtp_submissions(listener: Arc<TcpListener>) -> usize {
    let mut accepted_data_count = 0;
    loop {
        match tokio::time::timeout(Duration::from_millis(250), listener.accept()).await {
            Ok(Ok((stream, _))) => {
                accepted_data_count += receive_smtp_submission(stream).await;
            }
            Ok(Err(error)) => panic!("accept loopback SMTP connection: {error}"),
            Err(_) => return accepted_data_count,
        }
    }
}

async fn receive_smtp_submission(stream: TcpStream) -> usize {
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    write_half
        .write_all(b"220 localhost ESMTP ready\r\n")
        .await
        .expect("write SMTP greeting");
    let mut accepted_data_count = 0;

    loop {
        let mut line = String::new();
        let bytes_read = reader
            .read_line(&mut line)
            .await
            .expect("read SMTP command");
        if bytes_read == 0 {
            break;
        }
        let command = line.split_ascii_whitespace().next().unwrap_or_default();
        match command.to_ascii_uppercase().as_str() {
            "EHLO" | "HELO" => write_half
                .write_all(b"250 localhost\r\n")
                .await
                .expect("acknowledge SMTP hello"),
            "MAIL" => write_half
                .write_all(b"250 2.1.0 sender accepted\r\n")
                .await
                .expect("acknowledge SMTP sender"),
            "RCPT" => write_half
                .write_all(b"250 2.1.5 recipient accepted\r\n")
                .await
                .expect("acknowledge SMTP recipient"),
            "DATA" => {
                write_half
                    .write_all(b"354 end with dot line\r\n")
                    .await
                    .expect("request SMTP message data");
                loop {
                    line.clear();
                    let bytes_read = reader
                        .read_line(&mut line)
                        .await
                        .expect("read SMTP message data");
                    if bytes_read == 0 {
                        return accepted_data_count;
                    }
                    if line == ".\r\n" || line == ".\n" {
                        write_half
                            .write_all(b"250 2.0.0 accepted\r\n")
                            .await
                            .expect("acknowledge SMTP message data");
                        accepted_data_count += 1;
                        break;
                    }
                }
            }
            "RSET" | "NOOP" => write_half
                .write_all(b"250 2.0.0 ok\r\n")
                .await
                .expect("acknowledge SMTP command"),
            "QUIT" => {
                write_half
                    .write_all(b"221 2.0.0 closing connection\r\n")
                    .await
                    .expect("acknowledge SMTP quit");
                break;
            }
            _ => write_half
                .write_all(b"500 5.5.1 unsupported command\r\n")
                .await
                .expect("reject unsupported SMTP command"),
        }
    }

    accepted_data_count
}

/// Inserts a token row whose hash matches a known raw `code`.
async fn insert_known_token(pool: &PgPool, user_id: Uuid, code: &str) {
    sqlx::query(
        "INSERT INTO email_verification_tokens (user_id, token_hash, expires_at) \
         VALUES ($1, $2, NOW() + INTERVAL '15 minutes')",
    )
    .bind(user_id)
    .bind(sha256_hex(code))
    .execute(pool)
    .await
    .expect("insert known token");
}

async fn insert_dispatch_unknown_verification_intent(
    setup: &PgPool,
    user_id: Uuid,
    token_id: Uuid,
) {
    let operation_id = Uuid::new_v4();
    let claim_id = Uuid::new_v4();
    let session_id: Uuid = sqlx::query_scalar("SELECT id FROM sessions WHERE user_id = $1 LIMIT 1")
        .bind(user_id)
        .fetch_one(setup)
        .await
        .expect("select fixture session for audit event");
    let mut transaction = setup.begin().await.expect("begin intent fixture");
    sqlx::query(
        "INSERT INTO administrative_audit_events \
         (event_id, actor_kind, actor_user_id, actor_session_id, actor_effective_role, \
          target_user_id, action, outcome, reason, correlation_id, request_id) \
         VALUES ($1, 'user', $2, $3, 'user', $2, 'email_verification_requested', \
                 'success', 'verification_dispatch', $1, $1)",
    )
    .bind(operation_id)
    .bind(user_id)
    .bind(session_id)
    .execute(&mut *transaction)
    .await
    .expect("insert synthetic verification audit event");
    sqlx::query(
        "INSERT INTO administrative_email_intents \
         (operation_id, target_user_id, kind, verification_token_id, key_version, \
          nonce, ciphertext, message_id) \
         VALUES ($1, $2, 'email_verification', $3, 1, \
                 decode(repeat('00', 12), 'hex'), decode(repeat('00', 16), 'hex'), $4)",
    )
    .bind(operation_id)
    .bind(user_id)
    .bind(token_id)
    .bind(format!("<email-verification-{operation_id}@atlas.test>"))
    .execute(&mut *transaction)
    .await
    .expect("insert synthetic pending verification intent");
    sqlx::query(
        "UPDATE administrative_email_intents SET state = 'dispatching', claim_id = $2 \
         WHERE operation_id = $1",
    )
    .bind(operation_id)
    .bind(claim_id)
    .execute(&mut *transaction)
    .await
    .expect("claim synthetic verification intent");
    sqlx::query(
        "UPDATE administrative_email_intents \
         SET state = 'dispatch_unknown', last_error_category = 'smtp_ack_unknown' \
         WHERE operation_id = $1",
    )
    .bind(operation_id)
    .execute(&mut *transaction)
    .await
    .expect("mark synthetic verification intent dispatch unknown");
    transaction
        .commit()
        .await
        .expect("commit synthetic verification intent");
}

fn log_sender_config() -> AppConfig {
    AppConfig {
        email_provider: "log".to_string(),
        email_from: "no-reply@example.com".to_string(),
        ..AppConfig::default()
    }
}

// ---------------------------------------------------------------------------
// 1. Disabled provider → 503, no token row created
// ---------------------------------------------------------------------------

#[tokio::test]
async fn send_with_disabled_provider_returns_503_and_creates_no_token() {
    let pool = require_pool!();
    let config = AppConfig::default();
    let user = create_user(&pool, &config).await;
    let app = test_app(&pool, config, DynEmailSender::Disabled);

    let (status, body) = post(app, SEND_URI, &user.jwt, next_addr(), None).await;

    let token_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM email_verification_tokens WHERE user_id = $1")
            .bind(user.user_id)
            .fetch_one(&pool)
            .await
            .expect("count tokens");

    cleanup_user(&pool, user.user_id).await;

    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["error"]["code"], "unavailable");
    assert_eq!(token_count, 0, "disabled provider must not create tokens");
}

// ---------------------------------------------------------------------------
// 2. Log provider → 200, token row created (unused, ~15-minute expiry)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn send_with_log_provider_creates_token() {
    let pool = require_pool!();
    let config = log_sender_config();
    let sender = DynEmailSender::from_config(&config).expect("log sender");
    let user = create_user(&pool, &config).await;
    let app = test_app(&pool, config, sender);

    let (status, body) = post(app, SEND_URI, &user.jwt, next_addr(), None).await;

    let row: Option<(Option<DateTime<Utc>>, DateTime<Utc>, i32)> = sqlx::query_as(
        "SELECT used_at, expires_at, failed_attempts \
         FROM email_verification_tokens WHERE user_id = $1",
    )
    .bind(user.user_id)
    .fetch_optional(&pool)
    .await
    .expect("fetch token row");

    cleanup_user(&pool, user.user_id).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], "ok");
    let (used_at, expires_at, failed_attempts) = row.expect("token row must exist");
    assert!(used_at.is_none(), "token must start unused");
    let now = Utc::now();
    assert!(
        expires_at > now + ChronoDuration::minutes(13)
            && expires_at < now + ChronoDuration::minutes(16),
        "expiry must be ~15 minutes out (got {expires_at})"
    );
    assert_eq!(failed_attempts, 0);
}

// ---------------------------------------------------------------------------
// 3. Verify success → user verified, token used, security event recorded
// ---------------------------------------------------------------------------

#[tokio::test]
async fn verify_with_valid_code_marks_email_verified() {
    let pool = require_pool!();
    let config = AppConfig::default();
    let user = create_user(&pool, &config).await;
    let app = test_app(&pool, config, DynEmailSender::Disabled);
    let code = "AB12CD34";
    insert_known_token(&pool, user.user_id, code).await;

    let (status, body) = post(
        app,
        VERIFY_URI,
        &user.jwt,
        next_addr(),
        Some(json!({ "code": code })),
    )
    .await;

    let email_verified: bool =
        sqlx::query_scalar("SELECT email_verified_at IS NOT NULL FROM users WHERE id = $1")
            .bind(user.user_id)
            .fetch_one(&pool)
            .await
            .expect("user verified flag");
    let token_used: bool = sqlx::query_scalar(
        "SELECT used_at IS NOT NULL FROM email_verification_tokens WHERE user_id = $1",
    )
    .bind(user.user_id)
    .fetch_one(&pool)
    .await
    .expect("token used flag");
    let event_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM security_events \
         WHERE user_id = $1 AND event_type = 'auth.email_verification.verified'",
    )
    .bind(user.user_id)
    .fetch_one(&pool)
    .await
    .expect("count security events");

    let body_string = body.to_string();
    cleanup_user(&pool, user.user_id).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], "ok");
    assert!(email_verified, "users.email_verified_at must be set");
    assert!(token_used, "token used_at must be set");
    assert_eq!(event_count, 1, "verified security event must exist");
    assert!(
        !body_string.contains(code),
        "response must never echo the raw code"
    );
}

// ---------------------------------------------------------------------------
// 3a. Post-cutover hex codes accept case variants on the authenticated path
// ---------------------------------------------------------------------------

#[tokio::test]
async fn verify_post_cutover_hex_code_accepts_uppercase_submission() {
    let pool = require_pool!();
    let cutover_at = Utc::now() - ChronoDuration::minutes(1);
    let mut config = AppConfig::default();
    config.email_verification_hex_cutover_at = Some(cutover_at);
    let user = create_user(&pool, &config).await;
    let app = test_app(&pool, config, DynEmailSender::Disabled);
    insert_known_token(&pool, user.user_id, "ab12cd34").await;

    let (status, body) = post(
        app,
        VERIFY_URI,
        &user.jwt,
        next_addr(),
        Some(json!({ "code": "AB12CD34" })),
    )
    .await;

    let email_verified: bool =
        sqlx::query_scalar("SELECT email_verified_at IS NOT NULL FROM users WHERE id = $1")
            .bind(user.user_id)
            .fetch_one(&pool)
            .await
            .expect("verified flag");

    cleanup_user(&pool, user.user_id).await;

    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert!(email_verified, "post-cutover uppercase hex must verify");
}

// ---------------------------------------------------------------------------
// 3b. Pre-cutover hex-looking legacy codes remain case-sensitive
// ---------------------------------------------------------------------------

#[tokio::test]
async fn verify_pre_cutover_hex_code_rejects_case_variant() {
    let pool = require_pool!();
    let cutover_at = Utc::now() + ChronoDuration::minutes(1);
    let mut config = AppConfig::default();
    config.email_verification_hex_cutover_at = Some(cutover_at);
    let user = create_user(&pool, &config).await;
    insert_known_token(&pool, user.user_id, "ab12cd34").await;
    let app = test_app(&pool, config, DynEmailSender::Disabled);

    let (status, body) = post(
        app,
        VERIFY_URI,
        &user.jwt,
        next_addr(),
        Some(json!({ "code": "AB12CD34" })),
    )
    .await;

    let failed_attempts: i32 = sqlx::query_scalar(
        "SELECT failed_attempts FROM email_verification_tokens WHERE user_id = $1",
    )
    .bind(user.user_id)
    .fetch_one(&pool)
    .await
    .expect("failed attempts");

    cleanup_user(&pool, user.user_id).await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "body: {body}");
    assert_eq!(failed_attempts, 1, "case variant must be one failed proof");
}

// ---------------------------------------------------------------------------
// 4. Invalid code → 400 validation, failed_attempts incremented
// ---------------------------------------------------------------------------

#[tokio::test]
async fn verify_with_invalid_code_returns_400_and_increments_failed_attempts() {
    let pool = require_pool!();
    let config = AppConfig::default();
    let user = create_user(&pool, &config).await;
    let app = test_app(&pool, config, DynEmailSender::Disabled);
    insert_known_token(&pool, user.user_id, "AB12CD34").await;

    let (status, body) = post(
        app,
        VERIFY_URI,
        &user.jwt,
        next_addr(),
        Some(json!({ "code": "ZZ99YY88" })),
    )
    .await;

    let failed_attempts: i32 = sqlx::query_scalar(
        "SELECT failed_attempts FROM email_verification_tokens WHERE user_id = $1",
    )
    .bind(user.user_id)
    .fetch_one(&pool)
    .await
    .expect("fetch failed_attempts");

    cleanup_user(&pool, user.user_id).await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"]["code"], "validation");
    assert_eq!(
        body["error"]["message"], "validation error: invalid or expired verification code",
        "error message must not hint at which part failed"
    );
    assert_eq!(failed_attempts, 1);
}

#[tokio::test]
#[ignore = "requires its isolated PostgreSQL database with the S04 email-intent migration"]
async fn dispatch_unknown_verification_attempts_persist_for_authenticated_and_challenge_flows() {
    let pools = auth_closure::try_pools(8)
        .await
        .expect("explicit isolated PostgreSQL identities are required");
    let version: i32 = sqlx::query_scalar("SELECT current_setting('server_version_num')::integer")
        .fetch_one(&pools.runtime)
        .await
        .expect("inspect isolated PostgreSQL version");
    assert!((190000..200000).contains(&version));

    let config = AppConfig::default();
    let user = create_user(&pools.runtime, &config).await;
    sqlx::query("UPDATE users SET email_verification_generation = 1 WHERE id = $1")
        .bind(user.user_id)
        .execute(&pools.setup)
        .await
        .expect("set fixture generation");
    let token_id: Uuid = sqlx::query_scalar(
        "INSERT INTO email_verification_tokens \
         (user_id, token_hash, generation, expires_at) \
         VALUES ($1, $2, 1, clock_timestamp() + INTERVAL '15 minutes') RETURNING id",
    )
    .bind(user.user_id)
    .bind(sha256_hex("AB12CD34"))
    .fetch_one(&pools.setup)
    .await
    .expect("insert the only eligible verification token");
    insert_dispatch_unknown_verification_intent(&pools.setup, user.user_id, token_id).await;

    let challenge_id: Uuid = sqlx::query_scalar(
        "INSERT INTO auth_challenges (user_id, challenge_type, expires_at) \
         VALUES ($1, 'email_verification', clock_timestamp() + INTERVAL '15 minutes') \
         RETURNING id",
    )
    .bind(user.user_id)
    .fetch_one(&pools.setup)
    .await
    .expect("insert email verification challenge");
    let app = test_app(&pools.runtime, config, DynEmailSender::Disabled);

    let (authenticated_status, authenticated_body) = post(
        app.clone(),
        VERIFY_URI,
        &user.jwt,
        next_addr(),
        Some(json!({ "code": "ZZ99YY88" })),
    )
    .await;
    let failed_after_authenticated: i32 =
        sqlx::query_scalar("SELECT failed_attempts FROM email_verification_tokens WHERE id = $1")
            .bind(token_id)
            .fetch_one(&pools.runtime)
            .await
            .expect("read authenticated failure count");

    let (challenge_status, challenge_body) = post(
        app,
        "/auth/email-verification/challenge/verify",
        &user.jwt,
        next_addr(),
        Some(json!({ "challenge_token": challenge_id, "code": "ZZ99YY88" })),
    )
    .await;
    let (failed_attempts, used_at, locked_until): (
        i32,
        Option<DateTime<Utc>>,
        Option<DateTime<Utc>>,
    ) = sqlx::query_as(
        "SELECT failed_attempts, used_at, locked_until \
         FROM email_verification_tokens WHERE id = $1",
    )
    .bind(token_id)
    .fetch_one(&pools.runtime)
    .await
    .expect("read combined failure state");
    let (challenge_used, challenge_failed_attempts): (bool, i32) = sqlx::query_as(
        "SELECT used_at IS NOT NULL, failed_attempts FROM auth_challenges WHERE id = $1",
    )
    .bind(challenge_id)
    .fetch_one(&pools.runtime)
    .await
    .expect("read challenge state");
    let email_verified: bool =
        sqlx::query_scalar("SELECT email_verified_at IS NOT NULL FROM users WHERE id = $1")
            .bind(user.user_id)
            .fetch_one(&pools.runtime)
            .await
            .expect("read verification state");

    cleanup_user(&pools.runtime, user.user_id).await;
    pools.setup.close().await;
    pools.runtime.close().await;

    assert_eq!(
        authenticated_status,
        StatusCode::BAD_REQUEST,
        "{authenticated_body}"
    );
    assert_eq!(failed_after_authenticated, 1);
    assert_eq!(
        challenge_status,
        StatusCode::BAD_REQUEST,
        "{challenge_body}"
    );
    assert_eq!(
        failed_attempts, 2,
        "both flows must count against the durable token"
    );
    assert!(
        used_at.is_none(),
        "incorrect proofs must not consume the token"
    );
    assert!(
        locked_until.is_none(),
        "two failures must not lock the token"
    );
    assert!(
        !challenge_used,
        "an incorrect proof must preserve the challenge"
    );
    assert_eq!(
        challenge_failed_attempts, 0,
        "token attempts own email-code lockout"
    );
    assert!(
        !email_verified,
        "incorrect proofs must not verify the account"
    );
}

#[tokio::test]
#[ignore = "requires its isolated PostgreSQL database with the S04 email-intent migration"]
async fn accepted_delivery_finalization_retries_database_only_for_the_exact_generation() {
    let pools = auth_closure::try_pools(8)
        .await
        .expect("explicit isolated PostgreSQL identities are required");
    let version: i32 = sqlx::query_scalar("SELECT current_setting('server_version_num')::integer")
        .fetch_one(&pools.runtime)
        .await
        .expect("inspect isolated PostgreSQL version");
    assert!((190000..200000).contains(&version));

    let config = AppConfig::default();
    let user = create_user(&pools.runtime, &config).await;
    sqlx::query("UPDATE users SET email_verification_generation = 1 WHERE id = $1")
        .bind(user.user_id)
        .execute(&pools.setup)
        .await
        .expect("set fixture generation");
    let older_token_id: Uuid = sqlx::query_scalar(
        "INSERT INTO email_verification_tokens \
         (user_id, token_hash, generation, expires_at) \
         VALUES ($1, $2, 0, clock_timestamp() + INTERVAL '15 minutes') RETURNING id",
    )
    .bind(user.user_id)
    .bind(sha256_hex("OLD00001"))
    .fetch_one(&pools.setup)
    .await
    .expect("insert older token");
    let token_id: Uuid = sqlx::query_scalar(
        "WITH token_time AS (SELECT clock_timestamp() AS created_at) \
         INSERT INTO email_verification_tokens \
         (user_id, token_hash, generation, expires_at, created_at, used_at) \
         SELECT $1, $2, 1, token_time.created_at + INTERVAL '15 minutes', \
                token_time.created_at, token_time.created_at \
         FROM token_time RETURNING id",
    )
    .bind(user.user_id)
    .bind(sha256_hex("AB12CD34"))
    .fetch_one(&pools.setup)
    .await
    .expect("insert reserved token for accepted delivery");

    let suffix = Uuid::new_v4().simple().to_string();
    let sequence_name = format!("s04_verification_finalize_{suffix}");
    let function_name = format!("s04_verification_finalize_{suffix}");
    let trigger_name = format!("s04_verification_finalize_{suffix}");
    sqlx::query(&format!("CREATE SEQUENCE public.{sequence_name}"))
        .execute(&pools.setup)
        .await
        .expect("create one-shot transient-failure sequence");
    sqlx::query(&format!(
        "CREATE FUNCTION public.{function_name}() RETURNS trigger \
         LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$ \
         BEGIN \
             IF NEW.id = '{token_id}'::uuid THEN \
                 IF nextval('public.{sequence_name}'::regclass) = 1 THEN \
                     RAISE EXCEPTION 'synthetic transient finalization failure' \
                         USING ERRCODE = '40001'; \
                 END IF; \
             END IF; \
             RETURN NEW; \
         END $$"
    ))
    .execute(&pools.setup)
    .await
    .expect("create one-shot transient-failure trigger function");
    sqlx::query(&format!(
        "CREATE TRIGGER {trigger_name} BEFORE UPDATE OF used_at \
         ON public.email_verification_tokens FOR EACH ROW \
         EXECUTE FUNCTION public.{function_name}()"
    ))
    .execute(&pools.setup)
    .await
    .expect("install one-shot transient-failure trigger");

    repository::finalize_token_delivery_for_generation(&pools.runtime, user.user_id, token_id, 2)
        .await
        .expect("stale generation confirmation must be an idempotent no-op");
    let still_reserved: bool = sqlx::query_scalar(
        "SELECT used_at = created_at FROM email_verification_tokens WHERE id = $1",
    )
    .bind(token_id)
    .fetch_one(&pools.runtime)
    .await
    .expect("read reservation after stale generation confirmation");
    assert!(
        still_reserved,
        "a different generation must remain reserved"
    );

    repository::finalize_token_delivery_for_generation(&pools.runtime, user.user_id, token_id, 1)
        .await
        .expect("retry the database finalization after transient SQLSTATE 40001");

    let (token_used, token_generation): (Option<DateTime<Utc>>, i64) =
        sqlx::query_as("SELECT used_at, generation FROM email_verification_tokens WHERE id = $1")
            .bind(token_id)
            .fetch_one(&pools.runtime)
            .await
            .expect("read finalized token");
    let older_used: bool = sqlx::query_scalar(
        "SELECT used_at IS NOT NULL FROM email_verification_tokens WHERE id = $1",
    )
    .bind(older_token_id)
    .fetch_one(&pools.runtime)
    .await
    .expect("read older token retirement state");
    let attempts: i64 =
        sqlx::query_scalar(&format!("SELECT last_value FROM public.{sequence_name}"))
            .fetch_one(&pools.setup)
            .await
            .expect("read transient failure attempts");

    sqlx::query("UPDATE users SET email_verification_generation = 2 WHERE id = $1")
        .bind(user.user_id)
        .execute(&pools.setup)
        .await
        .expect("advance fixture generation for expired reservation");
    let expired_token_id: Uuid = sqlx::query_scalar(
        "WITH token_time AS (SELECT clock_timestamp() - INTERVAL '15 minutes' AS created_at) \
         INSERT INTO email_verification_tokens \
         (user_id, token_hash, generation, expires_at, created_at, used_at) \
         SELECT $1, $2, 2, token_time.created_at + INTERVAL '14 minutes', \
                token_time.created_at, token_time.created_at \
         FROM token_time RETURNING id",
    )
    .bind(user.user_id)
    .bind(sha256_hex("EXPIRED2"))
    .fetch_one(&pools.setup)
    .await
    .expect("insert expired delivery reservation");
    repository::finalize_token_delivery_for_generation(
        &pools.runtime,
        user.user_id,
        expired_token_id,
        2,
    )
    .await
    .expect("expired reservation finalization must be an idempotent no-op");
    let (expired_still_reserved, remains_expired): (bool, bool) = sqlx::query_as(
        "SELECT used_at = created_at, expires_at <= clock_timestamp() \
         FROM email_verification_tokens WHERE id = $1",
    )
    .bind(expired_token_id)
    .fetch_one(&pools.runtime)
    .await
    .expect("read expired reservation after finalization");
    let accepted_generation_remains_active: bool =
        sqlx::query_scalar("SELECT used_at IS NULL FROM email_verification_tokens WHERE id = $1")
            .bind(token_id)
            .fetch_one(&pools.runtime)
            .await
            .expect("read prior accepted generation after expired no-op");

    sqlx::query(&format!(
        "DROP TRIGGER {trigger_name} ON public.email_verification_tokens"
    ))
    .execute(&pools.setup)
    .await
    .expect("remove one-shot trigger");
    sqlx::query(&format!("DROP FUNCTION public.{function_name}()"))
        .execute(&pools.setup)
        .await
        .expect("remove one-shot trigger function");
    sqlx::query(&format!("DROP SEQUENCE public.{sequence_name}"))
        .execute(&pools.setup)
        .await
        .expect("remove one-shot failure sequence");
    cleanup_user(&pools.runtime, user.user_id).await;
    pools.setup.close().await;
    pools.runtime.close().await;

    assert_eq!(token_generation, 1);
    assert!(
        token_used.is_none(),
        "accepted generation must become usable"
    );
    assert!(older_used, "accepted generation must retire older tokens");
    assert_eq!(attempts, 2, "one transient DB failure must cause one retry");
    assert!(expired_still_reserved && remains_expired);
    assert!(
        accepted_generation_remains_active,
        "an expired later reservation must not retire the prior active token"
    );
}

#[tokio::test]
#[ignore = "requires its fresh, isolated PostgreSQL database with the S04 migration"]
async fn confirmed_smtp_delivery_retries_finalization_without_resubmitting_authenticated_or_challenge_email(
) {
    let pools = auth_closure::try_pools(8)
        .await
        .expect("explicit isolated PostgreSQL identities are required");
    let version: i32 = sqlx::query_scalar("SELECT current_setting('server_version_num')::integer")
        .fetch_one(&pools.runtime)
        .await
        .expect("inspect isolated PostgreSQL version");
    assert!((190000..200000).contains(&version));

    let listener = Arc::new(
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind private loopback SMTP receiver"),
    );
    let smtp_port = listener
        .local_addr()
        .expect("read loopback SMTP address")
        .port();
    let config = AppConfig {
        email_provider: "smtp".into(),
        email_from: "no-reply@atlas.test".into(),
        smtp_host: "127.0.0.1".into(),
        smtp_port,
        smtp_tls_mode: SmtpTlsMode::None,
        ..AppConfig::default()
    };
    let sender = DynEmailSender::from_config(&config).expect("build loopback SMTP sender");
    let authenticated_user = create_user(&pools.runtime, &config).await;
    let challenge_user = create_user(&pools.runtime, &config).await;
    let challenge_id: Uuid = sqlx::query_scalar(
        "INSERT INTO auth_challenges (user_id, challenge_type, expires_at) \
         VALUES ($1, 'email_verification', clock_timestamp() + INTERVAL '15 minutes') \
         RETURNING id",
    )
    .bind(challenge_user.user_id)
    .fetch_one(&pools.setup)
    .await
    .expect("insert email verification challenge");
    let (fault_function, fault_trigger, fault_sequences) = install_finalization_fault_for_users(
        &pools.setup,
        [authenticated_user.user_id, challenge_user.user_id],
    )
    .await;
    let app = test_app(&pools.runtime, config, sender);

    let authenticated_receiver = tokio::spawn(receive_smtp_submissions(Arc::clone(&listener)));
    let (authenticated_status, authenticated_body) = post(
        app.clone(),
        SEND_URI,
        &authenticated_user.jwt,
        next_addr(),
        None,
    )
    .await;
    let authenticated_data_count = authenticated_receiver
        .await
        .expect("authenticated SMTP receiver task");
    let authenticated_state =
        verification_token_state(&pools.runtime, authenticated_user.user_id).await;

    let challenge_receiver = tokio::spawn(receive_smtp_submissions(Arc::clone(&listener)));
    let (challenge_status, challenge_body) = post(
        app,
        CHALLENGE_RESEND_URI,
        &challenge_user.jwt,
        next_addr(),
        Some(json!({ "challenge_token": challenge_id })),
    )
    .await;
    let challenge_data_count = challenge_receiver
        .await
        .expect("challenge SMTP receiver task");
    let challenge_state = verification_token_state(&pools.runtime, challenge_user.user_id).await;
    let challenge_used: bool =
        sqlx::query_scalar("SELECT used_at IS NOT NULL FROM auth_challenges WHERE id = $1")
            .bind(challenge_id)
            .fetch_one(&pools.runtime)
            .await
            .expect("read challenge lifecycle state");
    let retry_counts: (i64, i64) = sqlx::query_as(&format!(
        "SELECT (SELECT last_value FROM public.{}), \
                (SELECT last_value FROM public.{})",
        fault_sequences[0], fault_sequences[1]
    ))
    .fetch_one(&pools.setup)
    .await
    .expect("read independent finalization retry markers");

    sqlx::query(&format!(
        "DROP TRIGGER {fault_trigger} ON public.email_verification_tokens"
    ))
    .execute(&pools.setup)
    .await
    .expect("remove finalization fault trigger");
    sqlx::query(&format!("DROP FUNCTION public.{fault_function}()"))
        .execute(&pools.setup)
        .await
        .expect("remove finalization fault function");
    for sequence in &fault_sequences {
        sqlx::query(&format!("DROP SEQUENCE public.{sequence}"))
            .execute(&pools.setup)
            .await
            .expect("remove finalization fault sequence");
    }
    cleanup_user(&pools.runtime, authenticated_user.user_id).await;
    cleanup_user(&pools.runtime, challenge_user.user_id).await;
    pools.setup.close().await;
    pools.runtime.close().await;

    assert_eq!(authenticated_status, StatusCode::OK, "{authenticated_body}");
    assert_eq!(authenticated_body["status"], "ok");
    assert_eq!(
        authenticated_data_count, 1,
        "authenticated send must accept one DATA"
    );
    assert_eq!(
        authenticated_state.0, 1,
        "one authenticated token is expected"
    );
    assert_eq!(
        authenticated_state.1, 1,
        "authenticated token generation is exact"
    );
    assert!(
        authenticated_state.2.is_none(),
        "accepted token must be active"
    );
    assert!(
        authenticated_state.3 > Utc::now(),
        "accepted token must be unexpired"
    );
    assert_eq!(challenge_status, StatusCode::OK, "{challenge_body}");
    assert_eq!(challenge_body["status"], "ok");
    assert_eq!(
        challenge_data_count, 1,
        "challenge resend must accept one DATA"
    );
    assert_eq!(challenge_state.0, 1, "one challenge token is expected");
    assert_eq!(challenge_state.1, 1, "challenge token generation is exact");
    assert!(challenge_state.2.is_none(), "accepted token must be active");
    assert!(
        challenge_state.3 > Utc::now(),
        "accepted token must be unexpired"
    );
    assert!(!challenge_used, "resend must preserve the challenge");
    assert_eq!(
        retry_counts,
        (2, 2),
        "both accepted sends need one DB-only retry"
    );
}

#[tokio::test]
#[ignore = "requires its fresh, isolated PostgreSQL database with the S04 migration"]
async fn authenticated_send_rechecks_email_eligibility_after_waiting_for_user_lock() {
    let pools = auth_closure::try_pools(8)
        .await
        .expect("explicit isolated PostgreSQL identities are required");
    let version: i32 = sqlx::query_scalar("SELECT current_setting('server_version_num')::integer")
        .fetch_one(&pools.runtime)
        .await
        .expect("inspect isolated PostgreSQL version");
    assert!((190000..200000).contains(&version));

    let listener = Arc::new(
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind private loopback SMTP receiver"),
    );
    let smtp_port = listener
        .local_addr()
        .expect("read loopback SMTP address")
        .port();
    let config = AppConfig {
        email_provider: "smtp".into(),
        email_from: "no-reply@atlas.test".into(),
        smtp_host: "127.0.0.1".into(),
        smtp_port,
        smtp_tls_mode: SmtpTlsMode::None,
        ..AppConfig::default()
    };
    let sender = DynEmailSender::from_config(&config).expect("build loopback SMTP sender");
    let user = create_user(&pools.runtime, &config).await;
    let app = test_app(&pools.runtime, config, sender);

    let mut lock_tx = pools
        .setup
        .begin()
        .await
        .expect("begin user-lock transaction");
    let lock_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *lock_tx)
        .await
        .expect("read user-lock backend PID");
    sqlx::query("SELECT id FROM public.users WHERE id = $1 FOR UPDATE")
        .bind(user.user_id)
        .fetch_one(&mut *lock_tx)
        .await
        .expect("lock eligible user row");

    let jwt = user.jwt.clone();
    let request = tokio::spawn(async move { post(app, SEND_URI, &jwt, next_addr(), None).await });
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let blocked: bool = sqlx::query_scalar(
                "SELECT EXISTS (\
                    SELECT 1 FROM pg_stat_activity AS activity \
                    WHERE activity.datname = current_database() \
                      AND activity.usename = 'atlas_auth_dev' \
                      AND $1 = ANY(pg_blocking_pids(activity.pid))\
                )",
            )
            .bind(lock_pid)
            .fetch_one(&pools.setup)
            .await
            .expect("observe authenticated request waiting for user row lock");
            if blocked {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("authenticated request must reach the locked-user recheck");

    sqlx::query("UPDATE public.users SET email_verified_at = clock_timestamp() WHERE id = $1")
        .bind(user.user_id)
        .execute(&mut *lock_tx)
        .await
        .expect("make user ineligible while authenticated request waits");
    lock_tx
        .commit()
        .await
        .expect("commit verified user state and release row lock");

    let (status, body) = request.await.expect("authenticated send request task");
    let smtp_data_count = receive_smtp_submissions(Arc::clone(&listener)).await;
    let token_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM public.email_verification_tokens WHERE user_id = $1",
    )
    .bind(user.user_id)
    .fetch_one(&pools.setup)
    .await
    .expect("count tokens after locked eligibility denial");

    cleanup_user(&pools.runtime, user.user_id).await;
    pools.setup.close().await;
    pools.runtime.close().await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"]["code"], "validation");
    assert_eq!(token_count, 0, "ineligible send must not reserve a token");
    assert_eq!(
        smtp_data_count, 0,
        "ineligible send must not submit SMTP DATA"
    );
}

async fn install_finalization_fault_for_users(
    setup: &PgPool,
    user_ids: [Uuid; 2],
) -> (String, String, [String; 2]) {
    let suffix = Uuid::new_v4().simple().to_string();
    let function_name = format!("s04_email_finalize_fault_{suffix}");
    let trigger_name = format!("s04_email_finalize_fault_{suffix}");
    let sequences = [
        format!("s04_email_finalize_fault_{suffix}_first"),
        format!("s04_email_finalize_fault_{suffix}_second"),
    ];
    for sequence in &sequences {
        sqlx::query(&format!("CREATE SEQUENCE public.{sequence}"))
            .execute(setup)
            .await
            .expect("create per-user finalization fault sequence");
    }
    sqlx::query(&format!(
        "CREATE FUNCTION public.{function_name}() RETURNS trigger \
         LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$ \
         BEGIN \
             IF NEW.user_id = '{first_user}'::uuid \
                 AND OLD.used_at = OLD.created_at AND NEW.used_at IS NULL THEN \
                 IF nextval('public.{first_sequence}'::regclass) = 1 THEN \
                     RAISE EXCEPTION 'synthetic transient finalization failure' \
                         USING ERRCODE = '40001'; \
                 END IF; \
             ELSIF NEW.user_id = '{second_user}'::uuid \
                 AND OLD.used_at = OLD.created_at AND NEW.used_at IS NULL THEN \
                 IF nextval('public.{second_sequence}'::regclass) = 1 THEN \
                     RAISE EXCEPTION 'synthetic transient finalization failure' \
                         USING ERRCODE = '40001'; \
                 END IF; \
             END IF; \
             RETURN NEW; \
         END $$",
        first_user = user_ids[0],
        first_sequence = sequences[0],
        second_user = user_ids[1],
        second_sequence = sequences[1],
    ))
    .execute(setup)
    .await
    .expect("create per-user finalization fault function");
    sqlx::query(&format!(
        "CREATE TRIGGER {trigger_name} BEFORE UPDATE OF used_at \
         ON public.email_verification_tokens FOR EACH ROW \
         EXECUTE FUNCTION public.{function_name}()"
    ))
    .execute(setup)
    .await
    .expect("install per-user finalization fault trigger");
    (function_name, trigger_name, sequences)
}

async fn verification_token_state(
    pool: &PgPool,
    user_id: Uuid,
) -> (i64, i64, Option<DateTime<Utc>>, DateTime<Utc>) {
    let (token_count, generation, used_at, expires_at): (
        i64,
        i64,
        Option<DateTime<Utc>>,
        DateTime<Utc>,
    ) = sqlx::query_as(
        "SELECT COUNT(*) OVER (), generation, used_at, expires_at \
         FROM email_verification_tokens WHERE user_id = $1",
    )
    .bind(user_id)
    .fetch_one(pool)
    .await
    .expect("read verification token lifecycle");
    (token_count, generation, used_at, expires_at)
}

// ---------------------------------------------------------------------------
// 5. Lockout: 5 wrong attempts lock the token; the 6th (even correct) fails
// ---------------------------------------------------------------------------

#[tokio::test]
async fn verify_locks_token_after_five_failed_attempts() {
    let pool = require_pool!();
    let config = AppConfig::default();
    let user = create_user(&pool, &config).await;
    let app = test_app(&pool, config, DynEmailSender::Disabled);
    let code = "AB12CD34";
    insert_known_token(&pool, user.user_id, code).await;
    let addr = next_addr();

    let mut wrong_statuses = Vec::new();
    for _ in 0..5 {
        let (status, _body) = post(
            app.clone(),
            VERIFY_URI,
            &user.jwt,
            addr,
            Some(json!({ "code": "ZZ99YY88" })),
        )
        .await;
        wrong_statuses.push(status);
    }

    let (failed_attempts, locked_until): (i32, Option<DateTime<Utc>>) = sqlx::query_as(
        "SELECT failed_attempts, locked_until FROM email_verification_tokens WHERE user_id = $1",
    )
    .bind(user.user_id)
    .fetch_one(&pool)
    .await
    .expect("fetch lockout state");

    // 6th attempt uses the CORRECT code but must still be rejected.
    let (status, body) = post(
        app,
        VERIFY_URI,
        &user.jwt,
        addr,
        Some(json!({ "code": code })),
    )
    .await;

    cleanup_user(&pool, user.user_id).await;

    assert!(
        wrong_statuses.iter().all(|s| *s == StatusCode::BAD_REQUEST),
        "every wrong-code attempt must return 400 (got {wrong_statuses:?})"
    );
    assert_eq!(failed_attempts, 5);
    let locked_until = locked_until.expect("token must be locked after 5 failures");
    assert!(
        locked_until > Utc::now(),
        "locked_until must be in the future (got {locked_until})"
    );
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"]["code"], "validation");
    assert_eq!(
        body["error"]["message"],
        "validation error: too many failed attempts. Try again later."
    );
}

// ---------------------------------------------------------------------------
// 6. Cooldown: immediate resend → 429 resend_cooldown
// ---------------------------------------------------------------------------

#[tokio::test]
async fn resend_within_cooldown_returns_429() {
    let pool = require_pool!();
    let config = log_sender_config();
    let sender = DynEmailSender::from_config(&config).expect("log sender");
    let user = create_user(&pool, &config).await;
    let app = test_app(&pool, config, sender);
    let addr = next_addr();

    let (first_status, _first_body) = post(app.clone(), SEND_URI, &user.jwt, addr, None).await;
    let (second_status, second_body) = post(app, RESEND_URI, &user.jwt, addr, None).await;

    let token_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM email_verification_tokens WHERE user_id = $1")
            .bind(user.user_id)
            .fetch_one(&pool)
            .await
            .expect("count tokens");

    cleanup_user(&pool, user.user_id).await;

    assert_eq!(first_status, StatusCode::OK);
    assert_eq!(second_status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(second_body["error"]["code"], "resend_cooldown");
    assert_eq!(
        token_count, 1,
        "cooldown rejection must not create a new token"
    );
}

#[tokio::test]
async fn recent_token_count_includes_all_retained_rows_inside_rolling_window() {
    // Given: retained rows in different states on both sides of the window.
    let pool = require_pool!();
    let config = AppConfig::default();
    let user = create_user(&pool, &config).await;
    sqlx::query(
        "INSERT INTO email_verification_tokens \
             (user_id, token_hash, expires_at, used_at, created_at) \
         VALUES \
             ($1, $2, NOW() - INTERVAL '1 minute', NOW() - INTERVAL '2 minutes', \
              NOW() - INTERVAL '19 minutes'), \
             ($1, $3, NOW() + INTERVAL '5 minutes', NULL, NOW() - INTERVAL '10 minutes'), \
             ($1, $4, NOW() + INTERVAL '10 minutes', NOW() - INTERVAL '1 minute', \
              NOW() - INTERVAL '4 minutes'), \
             ($1, $5, NOW() + INTERVAL '10 minutes', NULL, NOW() - INTERVAL '21 minutes')",
    )
    .bind(user.user_id)
    .bind(sha256_hex("WINDOW01"))
    .bind(sha256_hex("WINDOW02"))
    .bind(sha256_hex("WINDOW03"))
    .bind(sha256_hex("OUTSIDE1"))
    .execute(&pool)
    .await
    .expect("insert rolling-window token fixtures");

    // When: the repository counts retained rows in the rolling account window.
    let count = repository::count_tokens_in_window(&pool, user.user_id)
        .await
        .expect("count rolling-window tokens");

    // Then: used and expired rows count, while the older row does not.
    cleanup_user(&pool, user.user_id).await;
    assert_eq!(count, 3);
}

#[tokio::test]
async fn resend_account_limit_precedes_cooldown_and_preserves_latest_code() {
    // Given: three retained rows in the account window, including a recent usable code.
    let pool = require_pool!();
    let config = log_sender_config();
    let sender = DynEmailSender::from_config(&config).expect("log sender");
    let user = create_user(&pool, &config).await;
    sqlx::query(
        "INSERT INTO email_verification_tokens \
             (user_id, token_hash, expires_at, used_at, created_at) \
         VALUES \
             ($1, $2, NOW() + INTERVAL '5 minutes', NOW() - INTERVAL '9 minutes', \
              NOW() - INTERVAL '10 minutes'), \
             ($1, $3, NOW() + INTERVAL '10 minutes', NOW() - INTERVAL '3 minutes', \
              NOW() - INTERVAL '4 minutes'), \
             ($1, $4, NOW() + INTERVAL '14 minutes', NULL, NOW() - INTERVAL '1 minute')",
    )
    .bind(user.user_id)
    .bind(sha256_hex("ACCOUNT1"))
    .bind(sha256_hex("ACCOUNT2"))
    .bind(sha256_hex("LATEST01"))
    .execute(&pool)
    .await
    .expect("insert account-limit token fixtures");
    let app = test_app(&pool, config, sender);

    // When: the authenticated resend path evaluates the account and cooldown policies.
    let (status, body) = post(app, RESEND_URI, &user.jwt, next_addr(), None).await;

    // Then: the account limit wins, the envelope is unchanged, and no token is invalidated.
    let token_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM email_verification_tokens WHERE user_id = $1")
            .bind(user.user_id)
            .fetch_one(&pool)
            .await
            .expect("count tokens after account-limit rejection");
    let latest_usable: bool = sqlx::query_scalar(
        "SELECT used_at IS NULL FROM email_verification_tokens \
         WHERE user_id = $1 ORDER BY created_at DESC LIMIT 1",
    )
    .bind(user.user_id)
    .fetch_one(&pool)
    .await
    .expect("read latest token after account-limit rejection");
    cleanup_user(&pool, user.user_id).await;

    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        body,
        json!({
            "error": {
                "code": "account_resend_limit_reached",
                "message": "account resend limit reached. Please try again later."
            }
        })
    );
    assert_eq!(token_count, 3, "rejection must not insert a token");
    assert!(
        latest_usable,
        "rejection must preserve the latest usable code"
    );
}

#[tokio::test]
async fn resend_allows_third_account_delivery_when_two_are_inside_window() {
    // Given: two retained deliveries inside 20 minutes but outside the cooldown.
    let pool = require_pool!();
    let config = log_sender_config();
    let sender = DynEmailSender::from_config(&config).expect("log sender");
    let user = create_user(&pool, &config).await;
    sqlx::query(
        "INSERT INTO email_verification_tokens \
             (user_id, token_hash, expires_at, used_at, created_at) \
         VALUES \
             ($1, $2, NOW() + INTERVAL '5 minutes', NOW() - INTERVAL '9 minutes', \
              NOW() - INTERVAL '10 minutes'), \
             ($1, $3, NOW() + INTERVAL '10 minutes', NULL, NOW() - INTERVAL '4 minutes')",
    )
    .bind(user.user_id)
    .bind(sha256_hex("DELIVERY1"))
    .bind(sha256_hex("DELIVERY2"))
    .execute(&pool)
    .await
    .expect("insert two account-window deliveries");
    let before = repository::count_tokens_in_window(&pool, user.user_id)
        .await
        .expect("count deliveries before third send");
    let app = test_app(&pool, config, sender);

    // When: the authenticated resend path requests delivery number three.
    let (status, body) = post(app, RESEND_URI, &user.jwt, next_addr(), None).await;

    // Then: delivery three succeeds and fills, but does not exceed, capacity.
    let after = repository::count_tokens_in_window(&pool, user.user_id)
        .await
        .expect("count deliveries after third send");
    cleanup_user(&pool, user.user_id).await;

    assert_eq!(before, 2);
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(body["status"], "ok");
    assert_eq!(after, 3);
}

#[tokio::test]
async fn resend_excludes_oldest_delivery_outside_rolling_window() {
    // Given: three retained deliveries, with the oldest beyond 20 minutes.
    let pool = require_pool!();
    let config = log_sender_config();
    let sender = DynEmailSender::from_config(&config).expect("log sender");
    let user = create_user(&pool, &config).await;
    sqlx::query(
        "INSERT INTO email_verification_tokens \
             (user_id, token_hash, expires_at, used_at, created_at) \
         VALUES \
             ($1, $2, NOW() - INTERVAL '6 minutes', NOW() - INTERVAL '20 minutes', \
              NOW() - INTERVAL '21 minutes'), \
             ($1, $3, NOW() + INTERVAL '5 minutes', NOW() - INTERVAL '9 minutes', \
              NOW() - INTERVAL '10 minutes'), \
             ($1, $4, NOW() + INTERVAL '10 minutes', NULL, NOW() - INTERVAL '4 minutes')",
    )
    .bind(user.user_id)
    .bind(sha256_hex("OUTSIDE1"))
    .bind(sha256_hex("WINDOW01"))
    .bind(sha256_hex("WINDOW02"))
    .execute(&pool)
    .await
    .expect("insert rolling-window capacity fixtures");
    let before = repository::count_tokens_in_window(&pool, user.user_id)
        .await
        .expect("count deliveries before rolling-window send");
    let app = test_app(&pool, config, sender);

    // When: another delivery is requested after the oldest row leaves the window.
    let (status, body) = post(app, RESEND_URI, &user.jwt, next_addr(), None).await;

    // Then: the old row does not consume capacity and the request succeeds.
    let after = repository::count_tokens_in_window(&pool, user.user_id)
        .await
        .expect("count deliveries after rolling-window send");
    cleanup_user(&pool, user.user_id).await;

    assert_eq!(before, 2);
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(body["status"], "ok");
    assert_eq!(after, 3);
}

#[tokio::test]
async fn resend_restores_capacity_after_failed_provisional_token_cleanup() {
    // Given: two prior deliveries and one provisional in-flight token fill capacity.
    let pool = require_pool!();
    let config = log_sender_config();
    let sender = DynEmailSender::from_config(&config).expect("log sender");
    let user = create_user(&pool, &config).await;
    sqlx::query(
        "INSERT INTO email_verification_tokens \
             (user_id, token_hash, expires_at, used_at, created_at) \
         VALUES \
             ($1, $2, NOW() + INTERVAL '5 minutes', NOW() - INTERVAL '9 minutes', \
              NOW() - INTERVAL '10 minutes'), \
             ($1, $3, NOW() + INTERVAL '10 minutes', NULL, NOW() - INTERVAL '4 minutes')",
    )
    .bind(user.user_id)
    .bind(sha256_hex("DELIVERY1"))
    .bind(sha256_hex("DELIVERY2"))
    .execute(&pool)
    .await
    .expect("insert prior delivery fixtures");
    let provisional_id = repository::insert_token(&pool, user.user_id, &sha256_hex("INFLIGHT"), 3)
        .await
        .expect("insert provisional in-flight token");
    let app = test_app(&pool, config, sender);

    // When: a resend observes the provisional row, then failed-delivery cleanup removes it.
    let (blocked_status, blocked_body) =
        post(app.clone(), RESEND_URI, &user.jwt, next_addr(), None).await;
    repository::delete_token(&pool, provisional_id)
        .await
        .expect("delete failed provisional token");
    let (restored_status, restored_body) =
        post(app, RESEND_URI, &user.jwt, next_addr(), None).await;

    // Then: the temporary 429 uses the standard envelope and cleanup restores capacity.
    let final_count = repository::count_tokens_in_window(&pool, user.user_id)
        .await
        .expect("count deliveries after restored send");
    cleanup_user(&pool, user.user_id).await;

    assert_eq!(blocked_status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        blocked_body,
        json!({
            "error": {
                "code": "account_resend_limit_reached",
                "message": "account resend limit reached. Please try again later."
            }
        })
    );
    assert_eq!(restored_status, StatusCode::OK, "body: {restored_body}");
    assert_eq!(restored_body["status"], "ok");
    assert_eq!(final_count, 3);
}

// ---------------------------------------------------------------------------
// 7. Delivery failure → 503 and the freshly inserted token is deleted
// ---------------------------------------------------------------------------

#[tokio::test]
async fn send_with_smtp_delivery_failure_returns_503_and_deletes_token() {
    let pool = require_pool!();
    let config = AppConfig {
        email_provider: "smtp".to_string(),
        email_from: "no-reply@example.com".to_string(),
        // Port 1 refuses connections immediately — fast, deterministic failure.
        smtp_host: "127.0.0.1".to_string(),
        smtp_port: 1,
        smtp_tls_mode: SmtpTlsMode::Starttls,
        ..AppConfig::default()
    };
    let sender = DynEmailSender::from_config(&config).expect("smtp sender");
    let user = create_user(&pool, &config).await;
    let app = test_app(&pool, config, sender);

    let (status, body) = post(app, SEND_URI, &user.jwt, next_addr(), None).await;

    let token_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM email_verification_tokens WHERE user_id = $1")
            .bind(user.user_id)
            .fetch_one(&pool)
            .await
            .expect("count tokens");

    cleanup_user(&pool, user.user_id).await;

    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["error"]["code"], "unavailable");
    assert_eq!(
        token_count, 0,
        "the token rolled back after delivery failure must be gone"
    );
}

// ---------------------------------------------------------------------------
// 8a. Concurrency: two verifies with the same code → exactly one wins
// ---------------------------------------------------------------------------

#[tokio::test]
async fn concurrent_verify_with_same_code_yields_single_success() {
    let pool = require_pool!();
    let config = AppConfig::default();
    let user = create_user(&pool, &config).await;
    let app = test_app(&pool, config, DynEmailSender::Disabled);
    let code = "AB12CD34";
    insert_known_token(&pool, user.user_id, code).await;
    let addr = next_addr();

    let (first, second) = tokio::join!(
        post(
            app.clone(),
            VERIFY_URI,
            &user.jwt,
            addr,
            Some(json!({ "code": code }))
        ),
        post(
            app,
            VERIFY_URI,
            &user.jwt,
            addr,
            Some(json!({ "code": code }))
        ),
    );

    cleanup_user(&pool, user.user_id).await;

    let mut statuses = [first.0, second.0];
    statuses.sort();
    assert_eq!(
        statuses,
        [StatusCode::OK, StatusCode::BAD_REQUEST],
        "exactly one concurrent verify may succeed (got {statuses:?})"
    );
}

// ---------------------------------------------------------------------------
// 8b. Concurrency: two concurrent sends → one 200, one 429 cooldown
// ---------------------------------------------------------------------------

#[tokio::test]
async fn concurrent_send_yields_single_success() {
    let pool = require_pool!();
    let config = log_sender_config();
    let sender = DynEmailSender::from_config(&config).expect("log sender");
    let user = create_user(&pool, &config).await;
    let app = test_app(&pool, config, sender);
    let addr = next_addr();

    let (first, second) = tokio::join!(
        post(app.clone(), SEND_URI, &user.jwt, addr, None),
        post(app, SEND_URI, &user.jwt, addr, None),
    );

    cleanup_user(&pool, user.user_id).await;

    let mut statuses = [first.0, second.0];
    statuses.sort();
    assert_eq!(
        statuses,
        [StatusCode::OK, StatusCode::TOO_MANY_REQUESTS],
        "exactly one concurrent send may pass the cooldown (got {statuses:?})"
    );
}
