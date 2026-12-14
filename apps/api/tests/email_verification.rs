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
use std::sync::atomic::{AtomicU32, Ordering};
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
use tower::ServiceExt;
use uuid::Uuid;

const SEND_URI: &str = "/auth/email-verification/send";
const RESEND_URI: &str = "/auth/email-verification/resend";
const VERIFY_URI: &str = "/auth/email-verification/verify";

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
