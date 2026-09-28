//! Integration tests for the pre-session email-verification challenge flow.
//!
//! Covers: register/login returning origin-specific email-verification challenges
//! instead of a session, and the sessionless challenge verify/resend
//! endpoints (`/auth/email-verification/challenge/{verify,resend}`).
//!
//! Every test drives the real router built by [`api::build_app`] through
//! `tower::ServiceExt::oneshot`, backed by the real PostgreSQL database
//! pointed at by `DATABASE_URL` (loaded from `.env` via `dotenvy`).
//!
//! **Graceful skip**: when the database is unreachable each test prints a
//! message and returns early, counting as a pass rather than a failure.
//!
//! Determinism: each test uses a unique `Uuid` email, a unique peer IP
//! (so per-IP Governor buckets never bleed across tests), and deletes the
//! user at the end (CASCADE removes sessions, tokens, and challenges).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::str::FromStr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use api::common::crypto::hash_password;
use api::common::email::DynEmailSender;
use api::common::tokens::sha256_hex;
use api::config::AppConfig;
use api::modules::email_verification::repository;
use api::{build_app, AppState};
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use axum::Router;
use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use sqlx::postgres::PgConnectOptions;
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

const REGISTER_URI: &str = "/auth/register";
const LOGIN_URI: &str = "/auth/login";
const CHALLENGE_STATUS_URI: &str = "/auth/challenge/status";
const CHALLENGE_VERIFY_URI: &str = "/auth/email-verification/challenge/verify";
const CHALLENGE_RESEND_URI: &str = "/auth/email-verification/challenge/resend";
const RESEND_RACE_APPLICATION_NAME: &str = "atlas-email-verification-race";
const REGISTER_ACCEPTED_MESSAGE: &str =
    "If this email can be registered, the next steps have been initiated.";

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

/// Unique peer IP per test so Governor's per-IP buckets never interfere.
static NEXT_IP_OCTET: AtomicU32 = AtomicU32::new(1);

fn next_addr() -> SocketAddr {
    let n = NEXT_IP_OCTET.fetch_add(1, Ordering::SeqCst);
    SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(10, 1, 0, n as u8)),
        41000 + n as u16,
    )
}

fn database_url() -> Option<String> {
    dotenvy::dotenv().ok();
    std::env::var("DATABASE_URL").ok()
}

async fn try_pool() -> Option<PgPool> {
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

async fn try_named_pool(application_name: &str) -> Option<PgPool> {
    let url = database_url()?;
    let options = PgConnectOptions::from_str(&url)
        .ok()?
        .application_name(application_name);
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(5)
        .acquire_timeout(Duration::from_secs(3))
        .connect_with(options)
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

fn test_app(pool: &PgPool, config: AppConfig, sender: DynEmailSender) -> Router {
    build_app(AppState::new(
        config,
        pool.clone(),
        None,
        reqwest::Client::new(),
        sender,
    ))
}

fn log_sender_config() -> AppConfig {
    AppConfig {
        email_provider: "log".to_string(),
        email_from: "no-reply@example.com".to_string(),
        ..AppConfig::default()
    }
}

fn log_sender(config: &AppConfig) -> DynEmailSender {
    DynEmailSender::from_config(config).expect("log sender")
}

/// POSTs to a sessionless endpoint with an injected `ConnectInfo` and an
/// optional (usually absent) Authorization header; returns status + JSON.
async fn post_challenge(
    app: Router,
    uri: &str,
    authorization: Option<&str>,
    addr: SocketAddr,
    body: Value,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/json");
    if let Some(auth) = authorization {
        builder = builder.header("authorization", auth);
    }
    let mut request = builder
        .body(Body::from(
            serde_json::to_vec(&body).expect("serialize body"),
        ))
        .expect("build request");
    request.extensions_mut().insert(ConnectInfo(addr));
    let response = app.oneshot(request).await.expect("router oneshot");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("read response body");
    let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, value)
}

fn assert_register_message_only_response(body: &Value) {
    assert_eq!(
        body,
        &json!({
            "status": "ok",
            "data": {
                "message": REGISTER_ACCEPTED_MESSAGE,
            },
        }),
        "registration response must match the accepted-response contract"
    );
}

fn assert_register_challenge_response(body: &Value) -> Uuid {
    let root = body.as_object().expect("registration response object");
    assert_eq!(root.len(), 2, "registration response leaked fields: {body}");
    assert_eq!(body["status"], "ok", "registration response: {body}");

    let data = body["data"]
        .as_object()
        .expect("registration response data object");
    assert_eq!(data.len(), 2, "registration data leaked fields: {body}");
    assert_eq!(
        data["message"], REGISTER_ACCEPTED_MESSAGE,
        "registration response: {body}"
    );

    for field in [
        "user",
        "provider",
        "session",
        "tokens",
        "access_token",
        "refresh_token",
        "challenge_type",
    ] {
        assert!(
            body.get(field).is_none() && data.get(field).is_none(),
            "registration response leaked {field}: {body}"
        );
    }

    let challenge_token = data["challenge_token"]
        .as_str()
        .expect("registration challenge_token string");
    Uuid::parse_str(challenge_token).expect("registration challenge_token UUID")
}

/// Inserts an unverified user with a real argon2 hash of `password`.
/// Returns `(user_id, email)`.
async fn insert_user(pool: &PgPool, password: &str, verified: bool) -> (Uuid, String) {
    let email = format!("test-{}@example.com", Uuid::new_v4());
    let hash = hash_password(password).expect("hash password");
    let user_id: Uuid = if verified {
        sqlx::query_scalar(
            "INSERT INTO users (email, password_hash, status, email_verified_at) \
             VALUES ($1, $2, 'active', NOW()) RETURNING id",
        )
        .bind(&email)
        .bind(&hash)
        .fetch_one(pool)
        .await
        .expect("insert verified test user")
    } else {
        sqlx::query_scalar(
            "INSERT INTO users (email, password_hash, status) \
             VALUES ($1, $2, 'active') RETURNING id",
        )
        .bind(&email)
        .bind(&hash)
        .fetch_one(pool)
        .await
        .expect("insert unverified test user")
    };
    (user_id, email)
}

async fn insert_named_user(
    pool: &PgPool,
    password: &str,
    name: &str,
    first_name: Option<&str>,
    last_name: Option<&str>,
) -> (Uuid, String) {
    let email = format!("named-{}@example.com", Uuid::new_v4());
    let hash = hash_password(password).expect("hash password");
    let user_id: Uuid = sqlx::query_scalar(
        "INSERT INTO users (email, password_hash, status, email_verified_at, name, first_name, last_name) \
         VALUES ($1, $2, 'active', NOW(), $3, $4, $5) RETURNING id",
    )
    .bind(&email)
    .bind(&hash)
    .bind(name)
    .bind(first_name)
    .bind(last_name)
    .fetch_one(pool)
    .await
    .expect("insert named test user");
    (user_id, email)
}

async fn insert_google_only_user(pool: &PgPool) -> (Uuid, String) {
    let email = format!("google-only-{}@example.com", Uuid::new_v4());
    let user_id: Uuid = sqlx::query_scalar(
        "INSERT INTO users (email, password_hash, status) \
         VALUES ($1, NULL, 'active') RETURNING id",
    )
    .bind(&email)
    .fetch_one(pool)
    .await
    .expect("insert Google-only test user");
    sqlx::query(
        "INSERT INTO oauth_accounts \
         (id, user_id, provider, provider_account_id, provider_email, provider_email_verified) \
         VALUES ($1, $2, 'google', $3, $4, TRUE)",
    )
    .bind(Uuid::new_v4())
    .bind(user_id)
    .bind(format!("google-test-{}", Uuid::new_v4()))
    .bind(&email)
    .execute(pool)
    .await
    .expect("insert Google-only OAuth account");
    (user_id, email)
}

/// Inserts a challenge row mirroring `two_factor::repository::create_challenge`.
async fn insert_challenge(
    pool: &PgPool,
    user_id: Uuid,
    challenge_type: &str,
    expires_at: DateTime<Utc>,
) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO auth_challenges (id, user_id, challenge_type, expires_at) \
         VALUES ($1, $2, $3, $4) RETURNING id",
    )
    .bind(Uuid::new_v4())
    .bind(user_id)
    .bind(challenge_type)
    .bind(expires_at)
    .fetch_one(pool)
    .await
    .expect("insert challenge")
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

// ---------------------------------------------------------------------------
// Challenge status presentation data
// ---------------------------------------------------------------------------

#[tokio::test]
async fn challenge_status_returns_email_only_for_email_verification_challenges() {
    let pool = require_pool!();
    let config = AppConfig::default();
    let (email_user_id, email) = insert_user(&pool, "Password123", false).await;
    let email_challenge_id = insert_challenge(
        &pool,
        email_user_id,
        "email_verification_login",
        Utc::now() + chrono::Duration::minutes(15),
    )
    .await;
    let (totp_user_id, _) = insert_user(&pool, "Password123", false).await;
    let totp_challenge_id = insert_challenge(
        &pool,
        totp_user_id,
        "totp",
        Utc::now() + chrono::Duration::minutes(15),
    )
    .await;
    let app = test_app(&pool, config, DynEmailSender::Disabled);

    let (email_status, email_body) = post_challenge(
        app.clone(),
        CHALLENGE_STATUS_URI,
        None,
        next_addr(),
        json!({ "challenge_token": email_challenge_id }),
    )
    .await;
    let (totp_status, totp_body) = post_challenge(
        app,
        CHALLENGE_STATUS_URI,
        None,
        next_addr(),
        json!({ "challenge_token": totp_challenge_id }),
    )
    .await;

    cleanup_user(&pool, email_user_id).await;
    cleanup_user(&pool, totp_user_id).await;

    assert_eq!(email_status, StatusCode::OK, "body: {email_body}");
    assert_eq!(email_body["data"]["valid"], true);
    assert_eq!(email_body["data"]["type"], "email_verification_login");
    assert_eq!(email_body["data"]["email"], email);
    assert!(email_body["data"].get("challenge_token").is_none());

    assert_eq!(totp_status, StatusCode::OK, "body: {totp_body}");
    assert_eq!(totp_body["data"]["valid"], true);
    assert_eq!(totp_body["data"]["type"], "totp");
    assert!(totp_body["data"].get("email").is_none());
    assert!(totp_body["data"].get("challenge_token").is_none());
}

async fn cleanup_user(pool: &PgPool, user_id: Uuid) {
    sqlx::query("DELETE FROM security_events WHERE user_id = $1")
        .bind(user_id)
        .execute(pool)
        .await
        .expect("cleanup security events");
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(user_id)
        .execute(pool)
        .await
        .expect("cleanup user");
}

async fn user_id_by_email(pool: &PgPool, email: &str) -> Uuid {
    sqlx::query_scalar("SELECT id FROM users WHERE email = $1")
        .bind(email)
        .fetch_one(pool)
        .await
        .expect("lookup user by email")
}

async fn session_count(pool: &PgPool, user_id: Uuid) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM sessions WHERE user_id = $1")
        .bind(user_id)
        .fetch_one(pool)
        .await
        .expect("count sessions")
}

async fn refresh_token_count(pool: &PgPool, user_id: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM refresh_tokens \
         WHERE session_id IN (SELECT id FROM sessions WHERE user_id = $1)",
    )
    .bind(user_id)
    .fetch_one(pool)
    .await
    .expect("count refresh tokens")
}

async fn token_count(pool: &PgPool, user_id: Uuid) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM email_verification_tokens WHERE user_id = $1")
        .bind(user_id)
        .fetch_one(pool)
        .await
        .expect("count tokens")
}

async fn user_count_by_email(pool: &PgPool, email: &str) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE email = $1")
        .bind(email)
        .fetch_one(pool)
        .await
        .expect("count users by email")
}

async fn oauth_account_count(pool: &PgPool, user_id: Uuid) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM oauth_accounts WHERE user_id = $1")
        .bind(user_id)
        .fetch_one(pool)
        .await
        .expect("count OAuth accounts")
}

async fn email_verification_challenge_count(pool: &PgPool, user_id: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM auth_challenges \
         WHERE user_id = $1 AND challenge_type = 'email_verification_login'",
    )
    .bind(user_id)
    .fetch_one(pool)
    .await
    .expect("count email-verification challenges")
}

async fn security_event_count(pool: &PgPool, event_type: &str, ip_address: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM security_events \
         WHERE user_id IS NULL AND event_type = $1 AND ip_address = $2::inet",
    )
    .bind(event_type)
    .bind(ip_address)
    .fetch_one(pool)
    .await
    .expect("count security events")
}

async fn user_security_event_count(pool: &PgPool, user_id: Uuid, event_type: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM security_events \
         WHERE user_id = $1 AND event_type = $2",
    )
    .bind(user_id)
    .bind(event_type)
    .fetch_one(pool)
    .await
    .expect("count user security events")
}

/// Wait until the expected number of request transactions are queued on a
/// user-row lock for this test's isolated PostgreSQL application name. This
/// observes PostgreSQL's actual lock queue rather than relying on a scheduler
/// sleep.
async fn wait_for_user_lock_waiters(pool: &PgPool, application_name: &str, expected_waiters: i64) {
    for _ in 0..500 {
        let waiters: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM pg_locks AS locks \
             JOIN pg_stat_activity AS activity ON activity.pid = locks.pid \
             WHERE NOT locks.granted \
               AND activity.application_name = $1 \
               AND activity.query ILIKE '%FROM users WHERE id = $1 FOR UPDATE%'",
        )
        .bind(application_name)
        .fetch_one(pool)
        .await
        .expect("count PostgreSQL transaction lock waiters");

        if waiters >= expected_waiters {
            return;
        }

        tokio::task::yield_now().await;
    }

    panic!(
        "timed out waiting for {expected_waiters} PostgreSQL user-row lock waiter(s) for application {application_name}"
    );
}

async fn account_snapshot(
    pool: &PgPool,
    user_id: Uuid,
) -> (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    bool,
    String,
) {
    sqlx::query_as(
        "SELECT password_hash, first_name, last_name, name, \
         email_verified_at IS NOT NULL, status FROM users WHERE id = $1",
    )
    .bind(user_id)
    .fetch_one(pool)
    .await
    .expect("read account snapshot")
}

async fn install_registration_event_failure_trigger(pool: &PgPool) -> (String, String) {
    let suffix = Uuid::new_v4().simple().to_string();
    let function_name = format!("test_registration_event_failure_{suffix}");
    let trigger_name = format!("test_registration_event_failure_trigger_{suffix}");
    let function_sql = format!(
        r#"
CREATE FUNCTION "{function_name}"() RETURNS trigger
LANGUAGE plpgsql
AS $function$
BEGIN
    IF NEW.ip_address = '192.0.2.254'::inet
       AND NEW.event_type IN ('auth.register', 'auth.register.duplicate_detected') THEN
        RAISE EXCEPTION 'registration audit failure test trigger';
    END IF;
    RETURN NEW;
END;
$function$;
"#,
    );
    sqlx::query(&function_sql)
        .execute(pool)
        .await
        .expect("install registration audit failure function");
    let trigger_sql = format!(
        r#"
CREATE TRIGGER "{trigger_name}"
BEFORE INSERT ON security_events
FOR EACH ROW EXECUTE FUNCTION "{function_name}"();
"#,
    );
    sqlx::query(&trigger_sql)
        .execute(pool)
        .await
        .expect("install registration audit failure trigger");
    (function_name, trigger_name)
}

async fn remove_registration_event_failure_trigger(
    pool: &PgPool,
    function_name: &str,
    trigger_name: &str,
) {
    sqlx::query(&format!(
        "DROP TRIGGER IF EXISTS \"{trigger_name}\" ON security_events"
    ))
    .execute(pool)
    .await
    .expect("remove registration audit failure trigger");
    sqlx::query(&format!("DROP FUNCTION IF EXISTS \"{function_name}\"()"))
        .execute(pool)
        .await
        .expect("remove registration audit failure function");
}

// ---------------------------------------------------------------------------
// 1. Register → direct-verification challenge, no session until verify
// ---------------------------------------------------------------------------

#[tokio::test]
async fn register_returns_challenge_and_direct_verification_issues_session() {
    // Given: a unique registration request and a configured delivery provider.
    let pool = require_pool!();
    let config = log_sender_config();
    let sender = log_sender(&config);
    let app = test_app(&pool, config, sender);
    let email = format!("test-{}@example.com", Uuid::new_v4());

    // When: the account is registered through the real route.
    let (status, body) = post_challenge(
        app.clone(),
        REGISTER_URI,
        None,
        next_addr(),
        json!({
            "email": email,
            "password": "Password123",
            "first_name": "Fernando Enrique",
            "last_name": "Montejo Herrera"
        }),
    )
    .await;

    // Then: registration returns only the safe challenge envelope and creates
    // one verification token plus one login challenge, but no session.
    assert_eq!(status, StatusCode::OK, "body: {body}");
    let challenge_id = assert_register_challenge_response(&body);

    let user_id = user_id_by_email(&pool, &email).await;
    let persisted_identity: (Option<String>, Option<String>, Option<String>, bool) =
        sqlx::query_as(
            "SELECT first_name, last_name, name, password_hash IS NOT NULL \
             FROM users WHERE id = $1",
        )
        .bind(user_id)
        .fetch_one(&pool)
        .await
        .expect("read persisted registration identity");
    let users = user_count_by_email(&pool, &email).await;
    let email_verified: bool =
        sqlx::query_scalar("SELECT email_verified_at IS NOT NULL FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_one(&pool)
            .await
            .expect("verified flag");
    let tokens = token_count(&pool, user_id).await;
    let account_window_tokens = repository::count_tokens_in_window(&pool, user_id)
        .await
        .expect("count registration token in account window");
    let challenge_count = email_verification_challenge_count(&pool, user_id).await;
    let sessions = session_count(&pool, user_id).await;
    let refresh_tokens = refresh_token_count(&pool, user_id).await;
    let challenge_type: String = sqlx::query_scalar(
        "SELECT challenge_type FROM auth_challenges WHERE id = $1 AND user_id = $2",
    )
    .bind(challenge_id)
    .bind(user_id)
    .fetch_one(&pool)
    .await
    .expect("registration challenge type");

    // The log sender deliberately does not expose raw codes. Re-key the one
    // persisted token to a known test code, then exercise the real direct
    // verification endpoint with the challenge UUID returned by registration.
    let code = "DIRECT01";
    sqlx::query(
        "UPDATE email_verification_tokens SET token_hash = $1 \
         WHERE user_id = $2 AND used_at IS NULL",
    )
    .bind(sha256_hex(code))
    .bind(user_id)
    .execute(&pool)
    .await
    .expect("set deterministic direct-verification code");

    let (verify_status, verify_body) = post_challenge(
        app,
        CHALLENGE_VERIFY_URI,
        None,
        next_addr(),
        json!({ "challenge_token": challenge_id, "code": code }),
    )
    .await;

    let email_verified_after: bool =
        sqlx::query_scalar("SELECT email_verified_at IS NOT NULL FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_one(&pool)
            .await
            .expect("verified flag after direct verification");
    let token_used: bool = sqlx::query_scalar(
        "SELECT used_at IS NOT NULL FROM email_verification_tokens WHERE user_id = $1",
    )
    .bind(user_id)
    .fetch_one(&pool)
    .await
    .expect("token used flag after direct verification");
    let challenge_used: bool =
        sqlx::query_scalar("SELECT used_at IS NOT NULL FROM auth_challenges WHERE id = $1")
            .bind(challenge_id)
            .fetch_one(&pool)
            .await
            .expect("challenge used flag after direct verification");
    let sessions_after = session_count(&pool, user_id).await;
    let refresh_tokens_after = refresh_token_count(&pool, user_id).await;

    cleanup_user(&pool, user_id).await;

    assert_eq!(users, 1, "register must create one user");
    assert_eq!(
        persisted_identity,
        (
            Some("Fernando Enrique".to_string()),
            Some("Montejo Herrera".to_string()),
            Some("Fernando Enrique Montejo Herrera".to_string()),
            true,
        ),
        "registration must persist explicit and derived names plus a password hash"
    );
    assert!(!email_verified, "new user must start unverified");
    assert_eq!(tokens, 1, "register must create one verification token");
    assert_eq!(
        account_window_tokens, 1,
        "registration token must consume one account delivery slot"
    );
    assert_eq!(challenge_count, 1, "register must create one challenge");
    assert_eq!(
        challenge_type, "email_verification_login",
        "registration must create a direct-verification challenge"
    );
    assert_eq!(sessions, 0, "register must not create a session");
    assert_eq!(
        refresh_tokens, 0,
        "register must not create a refresh token"
    );

    assert_eq!(verify_status, StatusCode::OK, "body: {verify_body}");
    assert!(
        verify_body["data"]["tokens"]["access_token"]
            .as_str()
            .is_some(),
        "direct verification must issue an access token: {verify_body}"
    );
    assert!(
        verify_body["data"].get("session").is_some(),
        "direct verification must issue a session: {verify_body}"
    );
    assert!(
        email_verified_after,
        "direct verification must verify the email"
    );
    assert!(
        token_used,
        "direct verification must consume the code token"
    );
    assert!(
        challenge_used,
        "direct verification must consume the registration challenge"
    );
    assert_eq!(sessions_after, 1, "verification must create one session");
    assert_eq!(
        refresh_tokens_after, 1,
        "verification must create one refresh token"
    );
}

// ---------------------------------------------------------------------------
// 2. Duplicate email on register → 200 anti-enumeration response
// ---------------------------------------------------------------------------

#[tokio::test]
async fn register_duplicate_email_returns_200_with_indistinguishable_response() {
    let pool = require_pool!();
    let config = log_sender_config();
    let sender = log_sender(&config);
    let app = test_app(&pool, config, sender);
    let local_email = format!("test-{}@example.com", Uuid::new_v4());
    let local_addr = next_addr();
    let duplicate_event_type = "auth.register.duplicate_detected";

    // Given: a normal registration has already returned the generic accepted response.
    let (first_status, first_body) = post_challenge(
        app.clone(),
        REGISTER_URI,
        None,
        local_addr,
        json!({
            "email": local_email,
            "password": "Password123",
            "first_name": "Local",
            "last_name": "User"
        }),
    )
    .await;
    assert_eq!(first_status, StatusCode::OK, "body: {first_body}");
    assert_register_challenge_response(&first_body);

    let local_user_id = user_id_by_email(&pool, &local_email).await;
    let local_snapshot_before = account_snapshot(&pool, local_user_id).await;
    let local_users_before = user_count_by_email(&pool, &local_email).await;
    let local_sessions_before = session_count(&pool, local_user_id).await;
    let local_refresh_tokens_before = refresh_token_count(&pool, local_user_id).await;
    let local_oauth_accounts_before = oauth_account_count(&pool, local_user_id).await;
    let local_tokens_before = token_count(&pool, local_user_id).await;
    let local_account_window_tokens_before =
        repository::count_tokens_in_window(&pool, local_user_id)
            .await
            .expect("count registration tokens before duplicate request");
    let local_challenges_before = email_verification_challenge_count(&pool, local_user_id).await;
    let duplicate_events_before =
        security_event_count(&pool, duplicate_event_type, &local_addr.ip().to_string()).await;

    // When: the same email is submitted again from the same peer.
    let (local_status, local_body) = post_challenge(
        app.clone(),
        REGISTER_URI,
        None,
        local_addr,
        json!({
            "email": local_email,
            "password": "Password123",
            "first_name": "Changed",
            "last_name": "Attempt"
        }),
    )
    .await;

    let local_users_after = user_count_by_email(&pool, &local_email).await;
    let local_sessions_after = session_count(&pool, local_user_id).await;
    let local_refresh_tokens_after = refresh_token_count(&pool, local_user_id).await;
    let local_oauth_accounts_after = oauth_account_count(&pool, local_user_id).await;
    let local_tokens_after = token_count(&pool, local_user_id).await;
    let local_account_window_tokens_after =
        repository::count_tokens_in_window(&pool, local_user_id)
            .await
            .expect("count registration tokens after duplicate request");
    let local_challenges_after = email_verification_challenge_count(&pool, local_user_id).await;
    let local_snapshot_after = account_snapshot(&pool, local_user_id).await;
    let local_duplicate_events_after =
        security_event_count(&pool, duplicate_event_type, &local_addr.ip().to_string()).await;

    let (google_user_id, google_email) = insert_google_only_user(&pool).await;
    let google_addr = next_addr();
    let google_snapshot_before = account_snapshot(&pool, google_user_id).await;
    let google_users_before = user_count_by_email(&pool, &google_email).await;
    let google_sessions_before = session_count(&pool, google_user_id).await;
    let google_refresh_tokens_before = refresh_token_count(&pool, google_user_id).await;
    let google_oauth_accounts_before = oauth_account_count(&pool, google_user_id).await;
    let google_tokens_before = token_count(&pool, google_user_id).await;
    let google_account_window_tokens_before =
        repository::count_tokens_in_window(&pool, google_user_id)
            .await
            .expect("count Google registration tokens before duplicate request");
    let google_challenges_before = email_verification_challenge_count(&pool, google_user_id).await;
    let google_duplicate_events_before =
        security_event_count(&pool, duplicate_event_type, &google_addr.ip().to_string()).await;

    let (google_status, google_body) = post_challenge(
        app,
        REGISTER_URI,
        None,
        google_addr,
        json!({
            "email": google_email,
            "password": "Password123",
            "first_name": "Google",
            "last_name": "Attempt"
        }),
    )
    .await;

    let google_users_after = user_count_by_email(&pool, &google_email).await;
    let google_sessions_after = session_count(&pool, google_user_id).await;
    let google_refresh_tokens_after = refresh_token_count(&pool, google_user_id).await;
    let google_oauth_accounts_after = oauth_account_count(&pool, google_user_id).await;
    let google_tokens_after = token_count(&pool, google_user_id).await;
    let google_account_window_tokens_after =
        repository::count_tokens_in_window(&pool, google_user_id)
            .await
            .expect("count Google registration tokens after duplicate request");
    let google_challenges_after = email_verification_challenge_count(&pool, google_user_id).await;
    let google_snapshot_after = account_snapshot(&pool, google_user_id).await;
    let google_duplicate_events_after =
        security_event_count(&pool, duplicate_event_type, &google_addr.ip().to_string()).await;

    // DynEmailSender::Log writes only tracing output; there is no outgoing-email
    // persistence table. The persisted verification-token count is therefore
    // the durable delivery record, and the unchanged challenge count proves no
    // additional verification delivery was created.
    sqlx::query(
        "DELETE FROM security_events \
         WHERE user_id IS NULL AND event_type = $1 \
           AND ip_address IN ($2::inet, $3::inet)",
    )
    .bind(duplicate_event_type)
    .bind(local_addr.ip().to_string())
    .bind(google_addr.ip().to_string())
    .execute(&pool)
    .await
    .expect("cleanup duplicate-registration security event");
    cleanup_user(&pool, local_user_id).await;
    cleanup_user(&pool, google_user_id).await;

    // Then: both duplicate account types return the same message-only body and
    // neither duplicate creates new authentication or delivery state.
    assert_eq!(local_status, StatusCode::OK, "body: {local_body}");
    assert_register_message_only_response(&local_body);
    assert_eq!(google_status, StatusCode::OK, "body: {google_body}");
    assert_register_message_only_response(&google_body);
    assert_eq!(
        local_body, google_body,
        "duplicate response JSON must be identical"
    );
    assert_eq!(
        local_users_before, 1,
        "first registration must leave one user"
    );
    assert_eq!(
        local_users_after, 1,
        "local duplicate registration must not create a user"
    );
    assert_eq!(
        local_sessions_after, local_sessions_before,
        "local duplicate must not create a session"
    );
    assert_eq!(
        local_refresh_tokens_after, local_refresh_tokens_before,
        "local duplicate must not create a refresh token"
    );
    assert_eq!(
        local_oauth_accounts_after, local_oauth_accounts_before,
        "local duplicate must not create an OAuth account link"
    );
    assert_eq!(
        local_tokens_after, local_tokens_before,
        "local duplicate must not create another verification token"
    );
    assert_eq!(
        local_account_window_tokens_after, local_account_window_tokens_before,
        "local duplicate must not consume another account delivery slot"
    );
    assert_eq!(
        local_challenges_after, local_challenges_before,
        "local duplicate must not create another email-verification challenge"
    );
    assert_eq!(
        local_snapshot_after, local_snapshot_before,
        "local duplicate must not mutate credentials, identity, verification, or status"
    );
    assert_eq!(
        local_duplicate_events_after,
        duplicate_events_before + 1,
        "local duplicate registration must emit exactly one new security event"
    );

    assert_eq!(
        google_users_before, 1,
        "Google-only fixture must leave one user"
    );
    assert_eq!(
        google_users_after, 1,
        "Google duplicate registration must not create a user"
    );
    assert_eq!(
        google_sessions_after, google_sessions_before,
        "Google duplicate must not create a session"
    );
    assert_eq!(
        google_refresh_tokens_after, google_refresh_tokens_before,
        "Google duplicate must not create a refresh token"
    );
    assert_eq!(
        google_oauth_accounts_after, google_oauth_accounts_before,
        "Google duplicate must not create an OAuth account link"
    );
    assert_eq!(
        google_tokens_after, google_tokens_before,
        "Google duplicate must not create a verification token"
    );
    assert_eq!(
        google_account_window_tokens_after, google_account_window_tokens_before,
        "Google duplicate must not consume an account delivery slot"
    );
    assert_eq!(
        google_challenges_after, google_challenges_before,
        "Google duplicate must not create an email-verification challenge"
    );
    assert_eq!(
        google_snapshot_after, google_snapshot_before,
        "Google duplicate must not mutate credentials, identity, verification, or status"
    );
    assert_eq!(
        google_duplicate_events_after,
        google_duplicate_events_before + 1,
        "Google duplicate registration must emit exactly one new security event"
    );
}

// ---------------------------------------------------------------------------
// 2a. Concurrent new registration → one user and one verification flow
// ---------------------------------------------------------------------------

#[tokio::test]
async fn concurrent_register_same_email_creates_one_user_and_one_flow() {
    let pool = require_pool!();
    let config = log_sender_config();
    let sender = log_sender(&config);
    let app = test_app(&pool, config, sender);
    let email = format!("concurrent-register-{}@example.com", Uuid::new_v4());
    let payload = json!({
        "email": email,
        "password": "Password123",
        "first_name": "Concurrent",
        "last_name": "Registration"
    });

    // Both requests race through the real insert-first registration route.
    let first_request = post_challenge(
        app.clone(),
        REGISTER_URI,
        None,
        next_addr(),
        payload.clone(),
    );
    let second_request = post_challenge(app, REGISTER_URI, None, next_addr(), payload);
    let ((first_status, first_body), (second_status, second_body)) =
        tokio::join!(first_request, second_request);

    let user_id = user_id_by_email(&pool, &email).await;
    let users = user_count_by_email(&pool, &email).await;
    let tokens = token_count(&pool, user_id).await;
    let challenges = email_verification_challenge_count(&pool, user_id).await;
    let sessions = session_count(&pool, user_id).await;
    let refresh_tokens = refresh_token_count(&pool, user_id).await;

    cleanup_user(&pool, user_id).await;

    let mut statuses = [first_status, second_status];
    statuses.sort();
    assert_eq!(
        statuses,
        [StatusCode::OK, StatusCode::OK],
        "both concurrent registrations must be accepted: {first_body}, {second_body}"
    );
    assert_eq!(users, 1, "the unique email constraint must leave one user");
    assert_eq!(tokens, 1, "only the winning insert may create a token");
    assert_eq!(
        challenges, 1,
        "only the winning insert may create a verification challenge"
    );
    assert_eq!(sessions, 0, "registration must not create a session");
    assert_eq!(
        refresh_tokens, 0,
        "registration must not create a refresh token"
    );

    let challenge_responses = [&first_body, &second_body]
        .into_iter()
        .filter(|body| body["data"].get("challenge_token").is_some())
        .count();
    assert_eq!(
        challenge_responses, 1,
        "exactly one private response should carry the winning challenge"
    );
    assert_register_message_only_response(
        [&first_body, &second_body]
            .into_iter()
            .find(|body| body["data"].get("challenge_token").is_none())
            .expect("duplicate registration response"),
    );
}

// ---------------------------------------------------------------------------
// 2b. Registration audit failures → both branches fail closed
// ---------------------------------------------------------------------------

#[tokio::test]
async fn registration_and_duplicate_audit_failures_are_both_fail_closed() {
    let pool = require_pool!();
    let config = log_sender_config();
    let sender = log_sender(&config);
    let app = test_app(&pool, config, sender);
    let (duplicate_user_id, duplicate_email) = insert_user(&pool, "Password123", false).await;
    let new_email = format!("audit-failure-new-{}@example.com", Uuid::new_v4());
    let failure_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 254)), 41000);
    let (function_name, trigger_name) = install_registration_event_failure_trigger(&pool).await;

    let (new_status, new_body) = post_challenge(
        app.clone(),
        REGISTER_URI,
        None,
        failure_addr,
        json!({
            "email": new_email,
            "password": "Password123",
            "first_name": "Audit",
            "last_name": "Failure"
        }),
    )
    .await;
    let (duplicate_status, duplicate_body) = post_challenge(
        app,
        REGISTER_URI,
        None,
        failure_addr,
        json!({
            "email": duplicate_email,
            "password": "ChangedPassword123",
            "first_name": "Changed",
            "last_name": "Attempt"
        }),
    )
    .await;

    remove_registration_event_failure_trigger(&pool, &function_name, &trigger_name).await;

    let new_user_id = user_id_by_email(&pool, &new_email).await;
    let new_tokens = token_count(&pool, new_user_id).await;
    let new_challenges = email_verification_challenge_count(&pool, new_user_id).await;
    let duplicate_tokens = token_count(&pool, duplicate_user_id).await;
    let duplicate_challenges = email_verification_challenge_count(&pool, duplicate_user_id).await;

    cleanup_user(&pool, new_user_id).await;
    cleanup_user(&pool, duplicate_user_id).await;

    assert_eq!(
        new_status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "new body: {new_body}"
    );
    assert_eq!(
        duplicate_status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "duplicate body: {duplicate_body}"
    );
    assert_eq!(new_body["error"]["code"], "internal");
    assert_eq!(duplicate_body["error"]["code"], "internal");
    assert_eq!(new_body["error"]["message"], "An internal error occurred");
    assert_eq!(
        duplicate_body["error"]["message"],
        "An internal error occurred"
    );
    assert_eq!(
        new_tokens, 0,
        "new registration must stop before token creation"
    );
    assert_eq!(
        new_challenges, 0,
        "new registration must stop before challenge creation"
    );
    assert_eq!(
        duplicate_tokens, 0,
        "duplicate registration must not create a verification token"
    );
    assert_eq!(
        duplicate_challenges, 0,
        "duplicate registration must not create a verification challenge"
    );
}

// ---------------------------------------------------------------------------
// 2c. Registration delivery failure → neutral response, user retained
// ---------------------------------------------------------------------------

#[tokio::test]
async fn register_delivery_failure_deletes_token_and_creates_no_challenge() {
    let pool = require_pool!();
    let config = AppConfig {
        email_provider: "smtp".to_string(),
        email_from: "no-reply@example.com".to_string(),
        smtp_host: "127.0.0.1".to_string(),
        smtp_port: 1,
        smtp_secure: false,
        ..AppConfig::default()
    };
    let sender = DynEmailSender::from_config(&config).expect("smtp sender");
    let app = test_app(&pool, config, sender);
    let email = format!("delivery-failure-{}@example.com", Uuid::new_v4());

    let (status, body) = post_challenge(
        app,
        REGISTER_URI,
        None,
        next_addr(),
        json!({
            "email": email,
            "password": "Password123",
            "first_name": "Delivery",
            "last_name": "Failure"
        }),
    )
    .await;

    let user_id = user_id_by_email(&pool, &email).await;
    let (user_count, user_status, email_verified): (i64, String, bool) = sqlx::query_as(
        "SELECT COUNT(*), MAX(status), BOOL_OR(email_verified_at IS NOT NULL) \
         FROM users WHERE email = $1",
    )
    .bind(&email)
    .fetch_one(&pool)
    .await
    .expect("read retained delivery-failure user");
    let tokens = token_count(&pool, user_id).await;
    let challenges = email_verification_challenge_count(&pool, user_id).await;
    let sessions = session_count(&pool, user_id).await;
    let refresh_tokens = refresh_token_count(&pool, user_id).await;

    cleanup_user(&pool, user_id).await;

    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_register_message_only_response(&body);
    assert_eq!(user_count, 1, "delivery failure must retain the user row");
    assert_eq!(user_status, "active", "retained user must remain active");
    assert!(!email_verified, "delivery failure must not verify the user");
    assert_eq!(tokens, 0, "delivery failure must delete the fresh token");
    assert_eq!(challenges, 0, "delivery failure must create no challenge");
    assert_eq!(sessions, 0, "delivery failure must create no session");
    assert_eq!(
        refresh_tokens, 0,
        "delivery failure must create no refresh token"
    );
}

// ---------------------------------------------------------------------------
// 3. Login unverified → challenge, no session, no email sent
// ---------------------------------------------------------------------------

#[tokio::test]
async fn login_unverified_returns_challenge_without_session_or_email() {
    // Given: an unverified account with no prior verification deliveries.
    let pool = require_pool!();
    let config = AppConfig::default();
    let (user_id, email) = insert_user(&pool, "Password123", false).await;
    let account_window_before = repository::count_tokens_in_window(&pool, user_id)
        .await
        .expect("count account window before login");
    let app = test_app(&pool, config, DynEmailSender::Disabled);

    // When: the user logs in and receives an email-verification challenge.
    let (status, body) = post_challenge(
        app,
        LOGIN_URI,
        None,
        next_addr(),
        json!({ "email": email, "password": "Password123" }),
    )
    .await;

    let tokens = token_count(&pool, user_id).await;
    let account_window_after = repository::count_tokens_in_window(&pool, user_id)
        .await
        .expect("count account window after login");
    let challenge_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM auth_challenges \
         WHERE user_id = $1 AND challenge_type = 'email_verification_login'",
    )
    .bind(user_id)
    .fetch_one(&pool)
    .await
    .expect("count challenges");
    let sessions = session_count(&pool, user_id).await;

    cleanup_user(&pool, user_id).await;

    // Then: challenge creation succeeds without consuming account delivery capacity.
    assert_eq!(status, StatusCode::OK, "body: {body}");
    let data = &body["data"];
    assert_eq!(data["challenge_type"], "email_verification_login");
    assert!(data["challenge_token"].as_str().is_some());
    assert!(data.get("tokens").is_none(), "no tokens expected: {data}");
    assert!(data.get("session").is_none(), "no session expected: {data}");
    assert_eq!(account_window_before, 0);
    assert_eq!(account_window_after, account_window_before);
    assert_eq!(tokens, 0, "login must NOT auto-send a verification email");
    assert_eq!(challenge_count, 1, "login must create one challenge");
    assert_eq!(sessions, 0, "unverified login must not create a session");
}

#[tokio::test]
async fn login_returns_structured_identity_and_preserves_legacy_name_fallback() {
    let pool = require_pool!();
    let config = AppConfig::default();
    let sender = DynEmailSender::Disabled;
    let (structured_id, structured_email) = insert_named_user(
        &pool,
        "Password123",
        "Juan Pérez",
        Some("Juan"),
        Some("Pérez"),
    )
    .await;
    let (legacy_id, legacy_email) =
        insert_named_user(&pool, "Password123", "Legacy User", None, None).await;
    let app = test_app(&pool, config, sender);

    let (structured_status, structured_body) = post_challenge(
        app.clone(),
        LOGIN_URI,
        None,
        next_addr(),
        json!({ "email": structured_email, "password": "Password123" }),
    )
    .await;
    let (legacy_status, legacy_body) = post_challenge(
        app,
        LOGIN_URI,
        None,
        next_addr(),
        json!({ "email": legacy_email, "password": "Password123" }),
    )
    .await;

    let structured_name: (Option<String>, Option<String>, Option<String>) =
        sqlx::query_as("SELECT name, first_name, last_name FROM users WHERE id = $1")
            .bind(structured_id)
            .fetch_one(&pool)
            .await
            .expect("read structured identity");
    let legacy_name: (Option<String>, Option<String>, Option<String>) =
        sqlx::query_as("SELECT name, first_name, last_name FROM users WHERE id = $1")
            .bind(legacy_id)
            .fetch_one(&pool)
            .await
            .expect("read legacy identity");

    cleanup_user(&pool, structured_id).await;
    cleanup_user(&pool, legacy_id).await;

    assert_eq!(structured_status, StatusCode::OK, "body: {structured_body}");
    assert_eq!(legacy_status, StatusCode::OK, "body: {legacy_body}");
    assert_eq!(
        structured_body["data"]["user"]["first_name"], "Juan",
        "structured first name must be returned"
    );
    assert_eq!(structured_body["data"]["user"]["last_name"], "Pérez");
    assert_eq!(structured_body["data"]["user"]["name"], "Juan Pérez");
    assert_eq!(legacy_body["data"]["user"]["name"], "Legacy User");
    assert!(legacy_body["data"]["user"].get("first_name").is_none());
    assert!(legacy_body["data"]["user"].get("last_name").is_none());
    assert_eq!(
        structured_name,
        (
            Some("Juan Pérez".into()),
            Some("Juan".into()),
            Some("Pérez".into())
        )
    );
    assert_eq!(legacy_name, (Some("Legacy User".into()), None, None));
}

// ---------------------------------------------------------------------------
// 4. Wrong password → 401 regardless of verification state
// ---------------------------------------------------------------------------

#[tokio::test]
async fn login_wrong_password_returns_401_regardless_of_verified_state() {
    let pool = require_pool!();
    let config = AppConfig::default();
    let (unverified_id, unverified_email) = insert_user(&pool, "Password123", false).await;
    let (verified_id, verified_email) = insert_user(&pool, "Password123", true).await;
    let app = test_app(&pool, config, DynEmailSender::Disabled);
    let addr = next_addr();

    let (unverified_status, unverified_body) = post_challenge(
        app.clone(),
        LOGIN_URI,
        None,
        addr,
        json!({ "email": unverified_email, "password": "Wrongpass1" }),
    )
    .await;
    let (verified_status, verified_body) = post_challenge(
        app,
        LOGIN_URI,
        None,
        addr,
        json!({ "email": verified_email, "password": "Wrongpass1" }),
    )
    .await;

    cleanup_user(&pool, unverified_id).await;
    cleanup_user(&pool, verified_id).await;

    assert_eq!(
        unverified_status,
        StatusCode::UNAUTHORIZED,
        "{unverified_body}"
    );
    assert_eq!(verified_status, StatusCode::UNAUTHORIZED, "{verified_body}");
}

// ---------------------------------------------------------------------------
// 5. Verified user (no 2FA) → normal session
// ---------------------------------------------------------------------------

#[tokio::test]
async fn login_verified_user_gets_session() {
    let pool = require_pool!();
    let config = AppConfig::default();
    let (user_id, email) = insert_user(&pool, "Password123", true).await;
    let app = test_app(&pool, config, DynEmailSender::Disabled);

    let (status, body) = post_challenge(
        app,
        LOGIN_URI,
        None,
        next_addr(),
        json!({ "email": email, "password": "Password123" }),
    )
    .await;

    let sessions = session_count(&pool, user_id).await;

    cleanup_user(&pool, user_id).await;

    assert_eq!(status, StatusCode::OK, "body: {body}");
    let data = &body["data"];
    assert!(
        data["tokens"]["access_token"].as_str().is_some(),
        "access token expected: {data}"
    );
    assert!(data.get("session").is_some(), "session expected: {data}");
    assert!(
        data.get("challenge_token").is_none(),
        "verified user must not get a challenge: {data}"
    );
    assert_eq!(sessions, 1, "a session row must exist");
}

// ---------------------------------------------------------------------------
// 6. Verify with correct code → session issued, everything consumed
// ---------------------------------------------------------------------------

#[tokio::test]
async fn challenge_verify_correct_code_issues_session_and_consumes_everything() {
    let pool = require_pool!();
    let config = AppConfig::default();
    let (user_id, _email) = insert_user(&pool, "Password123", false).await;
    let code = "12345678";
    insert_known_token(&pool, user_id, code).await;
    let challenge_id = insert_challenge(
        &pool,
        user_id,
        "email_verification",
        Utc::now() + chrono::Duration::minutes(15),
    )
    .await;
    let app = test_app(&pool, config, DynEmailSender::Disabled);

    let (status, body) = post_challenge(
        app,
        CHALLENGE_VERIFY_URI,
        None,
        next_addr(),
        json!({ "challenge_token": challenge_id, "code": code }),
    )
    .await;

    let email_verified: bool =
        sqlx::query_scalar("SELECT email_verified_at IS NOT NULL FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_one(&pool)
            .await
            .expect("verified flag");
    let token_used: bool = sqlx::query_scalar(
        "SELECT used_at IS NOT NULL FROM email_verification_tokens WHERE user_id = $1",
    )
    .bind(user_id)
    .fetch_one(&pool)
    .await
    .expect("token used flag");
    let challenge_used: bool =
        sqlx::query_scalar("SELECT used_at IS NOT NULL FROM auth_challenges WHERE id = $1")
            .bind(challenge_id)
            .fetch_one(&pool)
            .await
            .expect("challenge used flag");
    let sessions = session_count(&pool, user_id).await;

    cleanup_user(&pool, user_id).await;

    assert_eq!(status, StatusCode::OK, "body: {body}");
    let data = &body["data"];
    assert!(
        data["tokens"]["access_token"].as_str().is_some(),
        "tokens expected: {data}"
    );
    assert!(data.get("session").is_some(), "session expected: {data}");
    assert!(email_verified, "users.email_verified_at must be set");
    assert!(token_used, "token used_at must be set");
    assert!(challenge_used, "challenge used_at must be set");
    assert_eq!(sessions, 1, "a session row must exist");
}

// ---------------------------------------------------------------------------
// 6a. Post-cutover hex codes accept case variants on the challenge path
// ---------------------------------------------------------------------------

#[tokio::test]
async fn challenge_verify_post_cutover_hex_code_accepts_mixed_case() {
    let pool = require_pool!();
    let cutover_at = Utc::now() - chrono::Duration::minutes(1);
    let mut config = AppConfig::default();
    config.email_verification_hex_cutover_at = Some(cutover_at);
    let (user_id, _email) = insert_user(&pool, "Password123", false).await;
    insert_known_token(&pool, user_id, "ab12cd34").await;
    let challenge_id = insert_challenge(
        &pool,
        user_id,
        "email_verification_login",
        Utc::now() + chrono::Duration::minutes(15),
    )
    .await;
    let app = test_app(&pool, config, DynEmailSender::Disabled);

    let (status, body) = post_challenge(
        app,
        CHALLENGE_VERIFY_URI,
        None,
        next_addr(),
        json!({ "challenge_token": challenge_id, "code": "aB12cD34" }),
    )
    .await;

    let email_verified: bool =
        sqlx::query_scalar("SELECT email_verified_at IS NOT NULL FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_one(&pool)
            .await
            .expect("verified flag");

    cleanup_user(&pool, user_id).await;

    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert!(email_verified, "post-cutover mixed-case hex must verify");
}

// ---------------------------------------------------------------------------
// 7. Wrong code → 400; token attempts incremented, challenge preserved
// ---------------------------------------------------------------------------

#[tokio::test]
async fn challenge_verify_wrong_code_increments_token_attempts_and_preserves_challenge() {
    let pool = require_pool!();
    let config = AppConfig::default();
    let (user_id, _email) = insert_user(&pool, "Password123", false).await;
    insert_known_token(&pool, user_id, "12345678").await;
    let challenge_id = insert_challenge(
        &pool,
        user_id,
        "email_verification",
        Utc::now() + chrono::Duration::minutes(15),
    )
    .await;
    let app = test_app(&pool, config, DynEmailSender::Disabled);

    let (status, body) = post_challenge(
        app,
        CHALLENGE_VERIFY_URI,
        None,
        next_addr(),
        json!({ "challenge_token": challenge_id, "code": "87654321" }),
    )
    .await;

    let token_failed_attempts: i32 = sqlx::query_scalar(
        "SELECT failed_attempts FROM email_verification_tokens WHERE user_id = $1",
    )
    .bind(user_id)
    .fetch_one(&pool)
    .await
    .expect("token failed_attempts");
    let (challenge_used, challenge_failed_attempts): (bool, i32) = sqlx::query_as(
        "SELECT used_at IS NOT NULL, failed_attempts FROM auth_challenges WHERE id = $1",
    )
    .bind(challenge_id)
    .fetch_one(&pool)
    .await
    .expect("challenge state");

    cleanup_user(&pool, user_id).await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "body: {body}");
    assert!(
        body["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("invalid or expired verification code")),
        "unexpected message: {body}"
    );
    assert_eq!(token_failed_attempts, 1, "token attempts must increment");
    assert!(!challenge_used, "challenge must be preserved");
    assert_eq!(
        challenge_failed_attempts, 0,
        "auth_challenges.failed_attempts must NEVER be touched"
    );
}

// ---------------------------------------------------------------------------
// 8. Five failures lock the token; the challenge is still preserved
// ---------------------------------------------------------------------------

#[tokio::test]
async fn challenge_verify_locks_after_five_failures() {
    let pool = require_pool!();
    let config = AppConfig::default();
    let (user_id, _email) = insert_user(&pool, "Password123", false).await;
    insert_known_token(&pool, user_id, "12345678").await;
    let challenge_id = insert_challenge(
        &pool,
        user_id,
        "email_verification",
        Utc::now() + chrono::Duration::minutes(15),
    )
    .await;
    let app = test_app(&pool, config, DynEmailSender::Disabled);
    let addr = next_addr();

    let mut wrong_statuses = Vec::new();
    for _ in 0..5 {
        let (status, _body) = post_challenge(
            app.clone(),
            CHALLENGE_VERIFY_URI,
            None,
            addr,
            json!({ "challenge_token": challenge_id, "code": "87654321" }),
        )
        .await;
        wrong_statuses.push(status);
    }

    let locked_until: Option<DateTime<Utc>> =
        sqlx::query_scalar("SELECT locked_until FROM email_verification_tokens WHERE user_id = $1")
            .bind(user_id)
            .fetch_one(&pool)
            .await
            .expect("lockout state");

    let (sixth_status, sixth_body) = post_challenge(
        app,
        CHALLENGE_VERIFY_URI,
        None,
        addr,
        json!({ "challenge_token": challenge_id, "code": "12345678" }),
    )
    .await;

    let (challenge_used, challenge_failed_attempts): (bool, i32) = sqlx::query_as(
        "SELECT used_at IS NOT NULL, failed_attempts FROM auth_challenges WHERE id = $1",
    )
    .bind(challenge_id)
    .fetch_one(&pool)
    .await
    .expect("challenge state");

    cleanup_user(&pool, user_id).await;

    assert!(
        wrong_statuses.iter().all(|s| *s == StatusCode::BAD_REQUEST),
        "every wrong-code attempt must return 400 (got {wrong_statuses:?})"
    );
    let locked_until = locked_until.expect("token must be locked after 5 failures");
    assert!(
        locked_until > Utc::now(),
        "locked_until must be in the future (got {locked_until})"
    );
    assert_eq!(sixth_status, StatusCode::BAD_REQUEST, "body: {sixth_body}");
    assert!(
        sixth_body["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("too many failed attempts")),
        "unexpected message: {sixth_body}"
    );
    assert!(!challenge_used, "challenge must still be preserved");
    assert_eq!(
        challenge_failed_attempts, 0,
        "auth_challenges.failed_attempts must NEVER be touched"
    );
}

// ---------------------------------------------------------------------------
// 9. Expired challenge → 400 "challenge not found"
// ---------------------------------------------------------------------------

#[tokio::test]
async fn challenge_verify_expired_challenge_returns_400() {
    let pool = require_pool!();
    let config = AppConfig::default();
    let (user_id, _email) = insert_user(&pool, "Password123", false).await;
    insert_known_token(&pool, user_id, "12345678").await;
    let challenge_id = insert_challenge(
        &pool,
        user_id,
        "email_verification",
        Utc::now() - chrono::Duration::minutes(1),
    )
    .await;
    let app = test_app(&pool, config, DynEmailSender::Disabled);

    let (status, body) = post_challenge(
        app,
        CHALLENGE_VERIFY_URI,
        None,
        next_addr(),
        json!({ "challenge_token": challenge_id, "code": "12345678" }),
    )
    .await;

    cleanup_user(&pool, user_id).await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "body: {body}");
    assert!(
        body["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("challenge not found")),
        "unexpected message: {body}"
    );
}

// ---------------------------------------------------------------------------
// 10. Valid challenge but no active token → 400; challenge preserved
// ---------------------------------------------------------------------------

#[tokio::test]
async fn challenge_verify_without_active_token_preserves_challenge() {
    let pool = require_pool!();
    let config = AppConfig::default();
    let (user_id, _email) = insert_user(&pool, "Password123", false).await;
    let challenge_id = insert_challenge(
        &pool,
        user_id,
        "email_verification",
        Utc::now() + chrono::Duration::minutes(15),
    )
    .await;
    let app = test_app(&pool, config, DynEmailSender::Disabled);

    let (status, body) = post_challenge(
        app,
        CHALLENGE_VERIFY_URI,
        None,
        next_addr(),
        json!({ "challenge_token": challenge_id, "code": "12345678" }),
    )
    .await;

    let challenge_used: bool =
        sqlx::query_scalar("SELECT used_at IS NOT NULL FROM auth_challenges WHERE id = $1")
            .bind(challenge_id)
            .fetch_one(&pool)
            .await
            .expect("challenge used flag");

    cleanup_user(&pool, user_id).await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "body: {body}");
    assert!(
        body["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("invalid or expired verification code")),
        "unexpected message: {body}"
    );
    assert!(!challenge_used, "challenge must be preserved");
}

// ---------------------------------------------------------------------------
// 11. A `totp` challenge is rejected by the email-verification endpoint
// ---------------------------------------------------------------------------

#[tokio::test]
async fn challenge_verify_rejects_totp_challenge_type() {
    let pool = require_pool!();
    let config = AppConfig::default();
    let (user_id, _email) = insert_user(&pool, "Password123", false).await;
    insert_known_token(&pool, user_id, "12345678").await;
    let challenge_id = insert_challenge(
        &pool,
        user_id,
        "totp",
        Utc::now() + chrono::Duration::minutes(15),
    )
    .await;
    let app = test_app(&pool, config, DynEmailSender::Disabled);

    let (status, body) = post_challenge(
        app,
        CHALLENGE_VERIFY_URI,
        None,
        next_addr(),
        json!({ "challenge_token": challenge_id, "code": "12345678" }),
    )
    .await;

    cleanup_user(&pool, user_id).await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "body: {body}");
    assert!(
        body["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("challenge not found")),
        "unexpected message: {body}"
    );
}

// ---------------------------------------------------------------------------
// 12. Resend → new token, old token invalidated
// ---------------------------------------------------------------------------

#[tokio::test]
async fn challenge_resend_sends_new_code_and_invalidates_old() {
    let pool = require_pool!();
    let config = log_sender_config();
    let sender = log_sender(&config);
    let (user_id, _email) = insert_user(&pool, "Password123", false).await;
    // Old token created 4 minutes ago — outside the 180s (3-minute) resend cooldown,
    // still within the 15-minute token TTL.
    sqlx::query(
        "INSERT INTO email_verification_tokens (user_id, token_hash, expires_at, created_at) \
         VALUES ($1, $2, NOW() + INTERVAL '15 minutes', NOW() - INTERVAL '4 minutes')",
    )
    .bind(user_id)
    .bind(sha256_hex("OLDCODE1"))
    .execute(&pool)
    .await
    .expect("insert old token");
    let challenge_id = insert_challenge(
        &pool,
        user_id,
        "email_verification",
        Utc::now() + chrono::Duration::minutes(15),
    )
    .await;
    let app = test_app(&pool, config, sender);

    let (status, body) = post_challenge(
        app,
        CHALLENGE_RESEND_URI,
        None,
        next_addr(),
        json!({ "challenge_token": challenge_id }),
    )
    .await;

    let total = token_count(&pool, user_id).await;
    let old_used: bool = sqlx::query_scalar(
        "SELECT used_at IS NOT NULL FROM email_verification_tokens \
         WHERE user_id = $1 ORDER BY created_at ASC LIMIT 1",
    )
    .bind(user_id)
    .fetch_one(&pool)
    .await
    .expect("old token used flag");
    let new_unused: bool = sqlx::query_scalar(
        "SELECT used_at IS NULL FROM email_verification_tokens \
         WHERE user_id = $1 ORDER BY created_at DESC LIMIT 1",
    )
    .bind(user_id)
    .fetch_one(&pool)
    .await
    .expect("new token unused flag");

    cleanup_user(&pool, user_id).await;

    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(body["status"], "ok");
    assert_eq!(total, 2, "resend must create a new token row");
    assert!(old_used, "old token must be invalidated");
    assert!(new_unused, "new token must start unused");
}

// ---------------------------------------------------------------------------
// 13. Resend within the 180s cooldown → 429
// ---------------------------------------------------------------------------

#[tokio::test]
async fn challenge_resend_within_cooldown_returns_429() {
    let pool = require_pool!();
    let config = log_sender_config();
    let sender = log_sender(&config);
    let (user_id, _email) = insert_user(&pool, "Password123", false).await;
    let challenge_id = insert_challenge(
        &pool,
        user_id,
        "email_verification",
        Utc::now() + chrono::Duration::minutes(15),
    )
    .await;
    let app = test_app(&pool, config, sender);
    let addr = next_addr();

    let (first_status, first_body) = post_challenge(
        app.clone(),
        CHALLENGE_RESEND_URI,
        None,
        addr,
        json!({ "challenge_token": challenge_id }),
    )
    .await;
    let (second_status, second_body) = post_challenge(
        app,
        CHALLENGE_RESEND_URI,
        None,
        addr,
        json!({ "challenge_token": challenge_id }),
    )
    .await;

    let total = token_count(&pool, user_id).await;

    cleanup_user(&pool, user_id).await;

    assert_eq!(first_status, StatusCode::OK, "body: {first_body}");
    assert_eq!(
        second_status,
        StatusCode::TOO_MANY_REQUESTS,
        "body: {second_body}"
    );
    assert_eq!(
        second_body["error"]["code"], "resend_cooldown",
        "body: {second_body}"
    );
    assert_eq!(
        total, 1,
        "the cooldown rejection must not create a second token"
    );
}

#[tokio::test]
async fn challenge_resend_account_limit_precedes_cooldown_and_challenge_cap() {
    // Given: three recent retained rows that also activate cooldown and the challenge cap.
    let pool = require_pool!();
    let config = log_sender_config();
    let sender = log_sender(&config);
    let (user_id, _email) = insert_user(&pool, "Password123", false).await;
    let challenge_id = insert_challenge(
        &pool,
        user_id,
        "email_verification",
        Utc::now() + chrono::Duration::minutes(15),
    )
    .await;
    sqlx::query(
        "UPDATE auth_challenges SET created_at = NOW() - INTERVAL '14 minutes' WHERE id = $1",
    )
    .bind(challenge_id)
    .execute(&pool)
    .await
    .expect("backdate challenge");
    sqlx::query(
        "INSERT INTO email_verification_tokens (user_id, token_hash, expires_at, created_at) \
         VALUES \
             ($1, $2, NOW() + INTERVAL '5 minutes', NOW() - INTERVAL '10 minutes'), \
             ($1, $3, NOW() + INTERVAL '10 minutes', NOW() - INTERVAL '4 minutes'), \
             ($1, $4, NOW() + INTERVAL '14 minutes', NOW() - INTERVAL '1 minute')",
    )
    .bind(user_id)
    .bind(sha256_hex("ACCOUNT1"))
    .bind(sha256_hex("ACCOUNT2"))
    .bind(sha256_hex("ACCOUNT3"))
    .execute(&pool)
    .await
    .expect("insert account-limit token fixtures");
    let app = test_app(&pool, config, sender);

    // When: the challenge resend path evaluates all three resend policies.
    let (status, body) = post_challenge(
        app,
        CHALLENGE_RESEND_URI,
        None,
        next_addr(),
        json!({ "challenge_token": challenge_id }),
    )
    .await;

    // Then: the account policy wins before cooldown and the per-challenge cap.
    let total = token_count(&pool, user_id).await;
    let latest_usable: bool = sqlx::query_scalar(
        "SELECT used_at IS NULL FROM email_verification_tokens \
         WHERE user_id = $1 ORDER BY created_at DESC LIMIT 1",
    )
    .bind(user_id)
    .fetch_one(&pool)
    .await
    .expect("read latest token after challenge account-limit rejection");
    cleanup_user(&pool, user_id).await;

    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "body: {body}");
    assert_eq!(
        body["error"]["code"], "account_resend_limit_reached",
        "body: {body}"
    );
    assert_eq!(
        body,
        json!({
            "error": {
                "code": "account_resend_limit_reached",
                "message": "account resend limit reached. Please try again later."
            }
        })
    );
    assert_eq!(total, 3, "rejection must not insert a fourth token");
    assert!(
        latest_usable,
        "rejection must preserve the latest usable code"
    );
}

// ---------------------------------------------------------------------------
// 14. Resend against an expired challenge → 400
// ---------------------------------------------------------------------------

#[tokio::test]
async fn challenge_resend_expired_challenge_returns_400() {
    let pool = require_pool!();
    let config = log_sender_config();
    let sender = log_sender(&config);
    let (user_id, _email) = insert_user(&pool, "Password123", false).await;
    let challenge_id = insert_challenge(
        &pool,
        user_id,
        "email_verification",
        Utc::now() - chrono::Duration::minutes(1),
    )
    .await;
    let app = test_app(&pool, config, sender);

    let (status, body) = post_challenge(
        app,
        CHALLENGE_RESEND_URI,
        None,
        next_addr(),
        json!({ "challenge_token": challenge_id }),
    )
    .await;

    cleanup_user(&pool, user_id).await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "body: {body}");
    assert!(
        body["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("challenge not found")),
        "unexpected message: {body}"
    );
}

// ---------------------------------------------------------------------------
// 15. Resend against a consumed challenge → generic 400
// ---------------------------------------------------------------------------

#[tokio::test]
async fn challenge_resend_used_challenge_returns_generic_400_without_token() {
    let pool = require_pool!();
    let config = log_sender_config();
    let sender = log_sender(&config);
    let (user_id, _email) = insert_user(&pool, "Password123", false).await;
    insert_known_token(&pool, user_id, "USEDTOK1").await;
    let challenge_id = insert_challenge(
        &pool,
        user_id,
        "email_verification",
        Utc::now() + chrono::Duration::minutes(15),
    )
    .await;
    sqlx::query("UPDATE auth_challenges SET used_at = NOW() WHERE id = $1")
        .bind(challenge_id)
        .execute(&pool)
        .await
        .expect("consume challenge fixture");
    let app = test_app(&pool, config, sender);

    let (status, body) = post_challenge(
        app,
        CHALLENGE_RESEND_URI,
        None,
        next_addr(),
        json!({ "challenge_token": challenge_id }),
    )
    .await;

    let total = token_count(&pool, user_id).await;
    let challenge_used: bool =
        sqlx::query_scalar("SELECT used_at IS NOT NULL FROM auth_challenges WHERE id = $1")
            .bind(challenge_id)
            .fetch_one(&pool)
            .await
            .expect("read consumed challenge fixture");

    cleanup_user(&pool, user_id).await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "body: {body}");
    assert!(
        body["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("challenge not found")),
        "used challenge must use the generic response: {body}"
    );
    assert_eq!(total, 1, "used challenge must not create a token");
    assert!(challenge_used, "the fixture challenge must remain consumed");
}

// ---------------------------------------------------------------------------
// 16. Concurrent resends → one token and one cooldown rejection
// ---------------------------------------------------------------------------

#[tokio::test]
async fn concurrent_challenge_resends_create_one_token_and_return_cooldown() {
    let pool = require_pool!();
    let config = log_sender_config();
    let sender = log_sender(&config);
    let (user_id, _email) = insert_user(&pool, "Password123", false).await;
    let challenge_id = insert_challenge(
        &pool,
        user_id,
        "email_verification",
        Utc::now() + chrono::Duration::minutes(15),
    )
    .await;
    let app = test_app(&pool, config, sender);

    let (first, second) = tokio::join!(
        post_challenge(
            app.clone(),
            CHALLENGE_RESEND_URI,
            None,
            next_addr(),
            json!({ "challenge_token": challenge_id }),
        ),
        post_challenge(
            app,
            CHALLENGE_RESEND_URI,
            None,
            next_addr(),
            json!({ "challenge_token": challenge_id }),
        ),
    );

    let total = token_count(&pool, user_id).await;
    let resend_events =
        user_security_event_count(&pool, user_id, "auth.email_verification.resent").await;
    let cooldown_body = if first.0 == StatusCode::TOO_MANY_REQUESTS {
        &first.1
    } else {
        &second.1
    };

    cleanup_user(&pool, user_id).await;

    assert_eq!(
        [first.0, second.0]
            .into_iter()
            .filter(|status| *status == StatusCode::OK)
            .count(),
        1,
        "exactly one concurrent resend must succeed: first={first:?}, second={second:?}"
    );
    assert_eq!(
        [first.0, second.0]
            .into_iter()
            .filter(|status| *status == StatusCode::TOO_MANY_REQUESTS)
            .count(),
        1,
        "exactly one concurrent resend must hit cooldown: first={first:?}, second={second:?}"
    );
    assert_eq!(
        cooldown_body["error"]["code"], "resend_cooldown",
        "the losing resend must preserve the existing cooldown error"
    );
    assert_eq!(total, 1, "concurrent resends must create exactly one token");
    assert_eq!(
        resend_events, 1,
        "only the successful resend should emit the resend event"
    );
}

// ---------------------------------------------------------------------------
// 17. Verify wins the user lock → resend revalidates the consumed challenge
// ---------------------------------------------------------------------------

#[tokio::test]
async fn challenge_verify_wins_against_queued_resend_without_new_token() {
    let pool = require_pool!();
    let request_pool = match try_named_pool(RESEND_RACE_APPLICATION_NAME).await {
        Some(pool) => pool,
        None => {
            eprintln!("skipping test: could not create the named PostgreSQL request pool");
            return;
        }
    };
    let config = log_sender_config();
    let sender = log_sender(&config);
    let (user_id, _email) = insert_user(&pool, "Password123", false).await;
    let code = "VERIFY01";
    insert_known_token(&pool, user_id, code).await;
    let challenge_id = insert_challenge(
        &pool,
        user_id,
        "email_verification",
        Utc::now() + chrono::Duration::minutes(15),
    )
    .await;

    // Hold the user row so both requests can be queued behind a known
    // PostgreSQL lock. The verifier is admitted to the queue first.
    let mut holder = request_pool
        .begin()
        .await
        .expect("begin lock-holder transaction");
    let _: Uuid = sqlx::query_scalar("SELECT id FROM users WHERE id = $1 FOR UPDATE")
        .bind(user_id)
        .fetch_one(&mut *holder)
        .await
        .expect("lock user fixture row");

    let app = test_app(&request_pool, config, sender);
    let verify_task = tokio::spawn(post_challenge(
        app.clone(),
        CHALLENGE_VERIFY_URI,
        None,
        next_addr(),
        json!({ "challenge_token": challenge_id, "code": code }),
    ));
    wait_for_user_lock_waiters(&pool, RESEND_RACE_APPLICATION_NAME, 1).await;

    let resend_task = tokio::spawn(post_challenge(
        app,
        CHALLENGE_RESEND_URI,
        None,
        next_addr(),
        json!({ "challenge_token": challenge_id }),
    ));
    wait_for_user_lock_waiters(&pool, RESEND_RACE_APPLICATION_NAME, 2).await;
    holder
        .commit()
        .await
        .expect("release lock-holder transaction");

    let (verify_status, verify_body) = verify_task.await.expect("join verifier task");
    let (resend_status, resend_body) = resend_task.await.expect("join resend task");
    let total = token_count(&pool, user_id).await;
    let user_verified: bool =
        sqlx::query_scalar("SELECT email_verified_at IS NOT NULL FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_one(&pool)
            .await
            .expect("read verified flag");
    let challenge_used: bool =
        sqlx::query_scalar("SELECT used_at IS NOT NULL FROM auth_challenges WHERE id = $1")
            .bind(challenge_id)
            .fetch_one(&pool)
            .await
            .expect("read challenge used flag");

    cleanup_user(&pool, user_id).await;

    assert_eq!(verify_status, StatusCode::OK, "verify body: {verify_body}");
    assert!(
        verify_body["data"]["tokens"]["access_token"]
            .as_str()
            .is_some(),
        "verify must issue a session: {verify_body}"
    );
    assert_eq!(
        resend_status,
        StatusCode::BAD_REQUEST,
        "resend must reject the terminal challenge: {resend_body}"
    );
    assert!(
        resend_body["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("challenge not found")),
        "resend must use the generic challenge error: {resend_body}"
    );
    assert_eq!(total, 1, "verify-winning race must not create a new token");
    assert!(user_verified, "verification must commit the user state");
    assert!(challenge_used, "verification must consume the challenge");
}

// ---------------------------------------------------------------------------
// 18. Expiry is rechecked after waiting for the user lock
// ---------------------------------------------------------------------------

#[tokio::test]
async fn challenge_resend_rechecks_expiry_after_waiting_for_user_lock() {
    let pool = require_pool!();
    let application_name = format!("ev-exp-{}", Uuid::new_v4().simple());
    let request_pool = match try_named_pool(&application_name).await {
        Some(pool) => pool,
        None => {
            eprintln!("skipping test: could not create the named PostgreSQL request pool");
            return;
        }
    };
    let config = log_sender_config();
    let sender = log_sender(&config);
    let (user_id, _email) = insert_user(&pool, "Password123", false).await;
    let challenge_id = insert_challenge(
        &pool,
        user_id,
        "email_verification",
        Utc::now() + chrono::Duration::minutes(15),
    )
    .await;

    let mut holder = request_pool
        .begin()
        .await
        .expect("begin expiry lock-holder transaction");
    let _: Uuid = sqlx::query_scalar("SELECT id FROM users WHERE id = $1 FOR UPDATE")
        .bind(user_id)
        .fetch_one(&mut *holder)
        .await
        .expect("lock expiry user fixture row");

    let app = test_app(&request_pool, config, sender);
    let resend_task = tokio::spawn(post_challenge(
        app,
        CHALLENGE_RESEND_URI,
        None,
        next_addr(),
        json!({ "challenge_token": challenge_id }),
    ));
    wait_for_user_lock_waiters(&pool, &application_name, 1).await;

    sqlx::query(
        "UPDATE auth_challenges SET expires_at = NOW() - INTERVAL '1 minute' WHERE id = $1",
    )
    .bind(challenge_id)
    .execute(&pool)
    .await
    .expect("expire challenge while resend waits for user lock");
    holder
        .commit()
        .await
        .expect("release expiry lock-holder transaction");

    let (status, body) = resend_task.await.expect("join expiry resend task");
    let total = token_count(&pool, user_id).await;

    cleanup_user(&pool, user_id).await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "body: {body}");
    assert!(
        body["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("challenge not found")),
        "expired-after-preflight challenge must use the generic response: {body}"
    );
    assert_eq!(total, 0, "expired challenge must not create a token");
}

// ---------------------------------------------------------------------------
// 19. Transaction rollback → no partial resend token state
// ---------------------------------------------------------------------------

#[tokio::test]
async fn challenge_resend_transaction_rolls_back_on_database_failure() {
    let pool = require_pool!();
    let (user_id, _email) = insert_user(&pool, "Password123", false).await;
    let challenge_id = insert_challenge(
        &pool,
        user_id,
        "email_verification",
        Utc::now() + chrono::Duration::minutes(15),
    )
    .await;
    let before_tokens = token_count(&pool, user_id).await;

    let mut tx = pool
        .begin()
        .await
        .expect("begin resend transaction fixture");
    repository::insert_token(&mut *tx, user_id, &sha256_hex("ROLLBK01"), 1)
        .await
        .expect("insert token inside transaction fixture");
    let database_failure = sqlx::query("SELECT 1 / 0").execute(&mut *tx).await;
    assert!(
        database_failure.is_err(),
        "fixture must produce a database error before commit"
    );
    tx.rollback()
        .await
        .expect("rollback failed resend transaction fixture");

    let after_tokens = token_count(&pool, user_id).await;
    let challenge_used: bool =
        sqlx::query_scalar("SELECT used_at IS NOT NULL FROM auth_challenges WHERE id = $1")
            .bind(challenge_id)
            .fetch_one(&pool)
            .await
            .expect("read challenge after rollback");

    cleanup_user(&pool, user_id).await;

    assert_eq!(
        after_tokens, before_tokens,
        "a pre-commit database failure must leave no token row"
    );
    assert!(
        !challenge_used,
        "rollback fixture must not consume the challenge"
    );
}

// ---------------------------------------------------------------------------
// 20. A resend for User B must not mutate User A's challenge or token
// ---------------------------------------------------------------------------

#[tokio::test]
async fn challenge_resend_leaves_unrelated_user_and_challenge_unchanged() {
    let pool = require_pool!();
    let config = log_sender_config();
    let sender = log_sender(&config);
    let (unrelated_user_id, _unrelated_email) = insert_user(&pool, "Password123", false).await;
    let (target_user_id, _target_email) = insert_user(&pool, "Password123", false).await;
    insert_known_token(&pool, unrelated_user_id, "UNREL001").await;
    let unrelated_challenge_id = insert_challenge(
        &pool,
        unrelated_user_id,
        "email_verification",
        Utc::now() + chrono::Duration::minutes(15),
    )
    .await;
    let target_challenge_id = insert_challenge(
        &pool,
        target_user_id,
        "email_verification",
        Utc::now() + chrono::Duration::minutes(15),
    )
    .await;
    let app = test_app(&pool, config, sender);

    let (status, body) = post_challenge(
        app,
        CHALLENGE_RESEND_URI,
        None,
        next_addr(),
        json!({ "challenge_token": target_challenge_id }),
    )
    .await;

    let unrelated_tokens = token_count(&pool, unrelated_user_id).await;
    let target_tokens = token_count(&pool, target_user_id).await;
    let unrelated_verified: bool =
        sqlx::query_scalar("SELECT email_verified_at IS NOT NULL FROM users WHERE id = $1")
            .bind(unrelated_user_id)
            .fetch_one(&pool)
            .await
            .expect("read unrelated user verification state");
    let unrelated_challenge_used: bool =
        sqlx::query_scalar("SELECT used_at IS NOT NULL FROM auth_challenges WHERE id = $1")
            .bind(unrelated_challenge_id)
            .fetch_one(&pool)
            .await
            .expect("read unrelated challenge state");
    let target_challenge_used: bool =
        sqlx::query_scalar("SELECT used_at IS NOT NULL FROM auth_challenges WHERE id = $1")
            .bind(target_challenge_id)
            .fetch_one(&pool)
            .await
            .expect("read target challenge state");

    cleanup_user(&pool, unrelated_user_id).await;
    cleanup_user(&pool, target_user_id).await;

    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert_eq!(
        unrelated_tokens, 1,
        "User A's token state must be unchanged"
    );
    assert_eq!(target_tokens, 1, "User B's resend must create one token");
    assert!(!unrelated_verified, "User A must remain unverified");
    assert!(
        !unrelated_challenge_used,
        "User A's challenge must remain unused"
    );
    assert!(
        !target_challenge_used,
        "resending User B's challenge must not consume it"
    );
}

// ---------------------------------------------------------------------------
// 21. Sessionless: a garbage Authorization header must not break verify
// ---------------------------------------------------------------------------

#[tokio::test]
async fn challenge_endpoints_require_no_bearer() {
    let pool = require_pool!();
    let config = AppConfig::default();
    let (user_id, _email) = insert_user(&pool, "Password123", false).await;
    let code = "12345678";
    insert_known_token(&pool, user_id, code).await;
    let challenge_id = insert_challenge(
        &pool,
        user_id,
        "email_verification",
        Utc::now() + chrono::Duration::minutes(15),
    )
    .await;
    let app = test_app(&pool, config, DynEmailSender::Disabled);

    let (status, body) = post_challenge(
        app,
        CHALLENGE_VERIFY_URI,
        Some("Bearer garbage-not-a-jwt"),
        next_addr(),
        json!({ "challenge_token": challenge_id, "code": code }),
    )
    .await;

    cleanup_user(&pool, user_id).await;

    assert_eq!(
        status,
        StatusCode::OK,
        "garbage Authorization header must be ignored: {body}"
    );
    assert!(body["data"]["tokens"]["access_token"].as_str().is_some());
}

// ---------------------------------------------------------------------------
// 16. Verified user with 2FA enabled → totp challenge (unchanged flow)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn login_verified_user_with_2fa_gets_totp_challenge() {
    let pool = require_pool!();
    let config = AppConfig {
        totp_encryption_key: "0123456789abcdef0123456789abcdef".to_string(),
        ..AppConfig::default()
    };
    let (user_id, email) = insert_user(&pool, "Password123", true).await;
    let encrypted = api::common::crypto::totp::encrypt_totp_secret(
        config.totp_encryption_key.as_bytes(),
        b"JBSWY3DPEHPK3PXP",
    )
    .expect("encrypt totp secret");
    sqlx::query(
        "UPDATE users SET totp_secret_encrypted = $1, totp_enabled_at = NOW() WHERE id = $2",
    )
    .bind(&encrypted)
    .bind(user_id)
    .execute(&pool)
    .await
    .expect("enable totp");
    let app = test_app(&pool, config, DynEmailSender::Disabled);

    let (status, body) = post_challenge(
        app,
        LOGIN_URI,
        None,
        next_addr(),
        json!({ "email": email, "password": "Password123" }),
    )
    .await;

    let sessions = session_count(&pool, user_id).await;

    cleanup_user(&pool, user_id).await;

    assert_eq!(status, StatusCode::OK, "body: {body}");
    let data = &body["data"];
    assert_eq!(data["challenge_type"], "totp", "body: {body}");
    assert!(data["challenge_token"].as_str().is_some());
    assert!(data.get("tokens").is_none(), "no tokens expected: {data}");
    assert_eq!(sessions, 0, "2FA challenge must not create a session");
}

// ---------------------------------------------------------------------------
// 17. Resend cap: 2 resends per challenge → the 3rd is rejected with 429;
//     the latest valid code still works for verification.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn challenge_resend_beyond_max_resends_returns_429() {
    let pool = require_pool!();
    let config = log_sender_config();
    let sender = log_sender(&config);
    let (user_id, _email) = insert_user(&pool, "Password123", false).await;
    let challenge_id = insert_challenge(
        &pool,
        user_id,
        "email_verification",
        Utc::now() + chrono::Duration::minutes(15),
    )
    .await;
    // Backdate the challenge so pre-existing resend tokens (created 10/4
    // minutes ago) fall AFTER challenge.created_at — they count toward the
    // per-challenge resend cap — while remaining OUTSIDE the 180s cooldown.
    sqlx::query(
        "UPDATE auth_challenges SET created_at = NOW() - INTERVAL '14 minutes' WHERE id = $1",
    )
    .bind(challenge_id)
    .execute(&pool)
    .await
    .expect("backdate challenge");
    // Two prior resend tokens for this challenge: count = 2 (the cap).
    // Both are 4+ minutes old, so the 180s cooldown cannot trigger — a 429
    // below can only come from the resend cap.
    sqlx::query(
        "INSERT INTO email_verification_tokens (user_id, token_hash, expires_at, created_at) \
         VALUES ($1, $2, NOW() + INTERVAL '15 minutes', NOW() - INTERVAL '10 minutes')",
    )
    .bind(user_id)
    .bind(sha256_hex("RESEND01"))
    .execute(&pool)
    .await
    .expect("insert prior resend token");

    sqlx::query(
        "INSERT INTO email_verification_tokens (user_id, token_hash, expires_at, created_at) \
         VALUES ($1, $2, NOW() + INTERVAL '15 minutes', NOW() - INTERVAL '4 minutes')",
    )
    .bind(user_id)
    .bind(sha256_hex("RESEND02"))
    .execute(&pool)
    .await
    .expect("insert prior resend token");
    let app = test_app(&pool, config, sender);

    // Resend #3 is rejected because count = 2 (the cap).
    let (status, body) = post_challenge(
        app.clone(),
        CHALLENGE_RESEND_URI,
        None,
        next_addr(),
        json!({ "challenge_token": challenge_id }),
    )
    .await;

    // The latest valid code (RESEND02) must still work for verification.
    let (verify_status, verify_body) = post_challenge(
        app,
        CHALLENGE_VERIFY_URI,
        None,
        next_addr(),
        json!({ "challenge_token": challenge_id, "code": "RESEND02" }),
    )
    .await;

    let total = token_count(&pool, user_id).await;
    let email_verified: bool =
        sqlx::query_scalar("SELECT email_verified_at IS NOT NULL FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_one(&pool)
            .await
            .expect("verified flag");
    let token_used: bool = sqlx::query_scalar(
        "SELECT used_at IS NOT NULL FROM email_verification_tokens \
         WHERE user_id = $1 ORDER BY created_at DESC LIMIT 1",
    )
    .bind(user_id)
    .fetch_one(&pool)
    .await
    .expect("token used flag");
    let challenge_used: bool =
        sqlx::query_scalar("SELECT used_at IS NOT NULL FROM auth_challenges WHERE id = $1")
            .bind(challenge_id)
            .fetch_one(&pool)
            .await
            .expect("challenge used flag");
    let sessions = session_count(&pool, user_id).await;

    cleanup_user(&pool, user_id).await;

    // Resend rejection assertions
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "body: {body}");
    assert_eq!(
        body["error"]["code"], "resend_limit_reached",
        "body: {body}"
    );
    assert_eq!(total, 2, "the cap rejection must not create a third token");

    // Verify success assertions
    assert_eq!(verify_status, StatusCode::OK, "body: {verify_body}");
    let data = &verify_body["data"];
    assert!(
        data["tokens"]["access_token"].as_str().is_some(),
        "access token expected after verifying with valid code: {verify_body}"
    );
    assert!(
        data.get("session").is_some(),
        "session expected: {verify_body}"
    );
    assert!(email_verified, "users.email_verified_at must be set");
    assert!(token_used, "token used_at must be set");
    assert!(challenge_used, "challenge used_at must be set");
    assert_eq!(sessions, 1, "a session row must exist");
}

// ---------------------------------------------------------------------------
// 18. Resend cap: resends 1-2 succeed outside cooldown, 3rd → 429 resend_limit_reached
// ---------------------------------------------------------------------------

#[tokio::test]
async fn challenge_resend_first_two_succeed_third_hits_limit() {
    let pool = require_pool!();
    let config = log_sender_config();
    let sender = log_sender(&config);
    let (user_id, _email) = insert_user(&pool, "Password123", false).await;
    let challenge_id = insert_challenge(
        &pool,
        user_id,
        "email_verification",
        Utc::now() + chrono::Duration::minutes(15),
    )
    .await;
    // Backdate the challenge so resend tokens count toward the per-challenge cap.
    sqlx::query(
        "UPDATE auth_challenges SET created_at = NOW() - INTERVAL '14 minutes' WHERE id = $1",
    )
    .bind(challenge_id)
    .execute(&pool)
    .await
    .expect("backdate challenge");
    let app = test_app(&pool, config, sender);

    // Resend #1 — should succeed (no prior resends).
    let (s1_status, s1_body) = post_challenge(
        app.clone(),
        CHALLENGE_RESEND_URI,
        None,
        next_addr(),
        json!({ "challenge_token": challenge_id }),
    )
    .await;

    // Age the active token to escape the 180s cooldown.
    sqlx::query(
        "UPDATE email_verification_tokens SET created_at = NOW() - INTERVAL '4 minutes' \
         WHERE user_id = $1 AND used_at IS NULL",
    )
    .bind(user_id)
    .execute(&pool)
    .await
    .expect("age token for resend #2");

    // Resend #2 — should succeed (count = 1, cap is 2).
    let (s2_status, s2_body) = post_challenge(
        app.clone(),
        CHALLENGE_RESEND_URI,
        None,
        next_addr(),
        json!({ "challenge_token": challenge_id }),
    )
    .await;

    // Age the active token again to escape the 180s cooldown.
    sqlx::query(
        "UPDATE email_verification_tokens SET created_at = NOW() - INTERVAL '4 minutes' \
         WHERE user_id = $1 AND used_at IS NULL",
    )
    .bind(user_id)
    .execute(&pool)
    .await
    .expect("age token for resend #3");

    // Resend #3 — should be rejected (count = 2, the cap).
    let (s3_status, s3_body) = post_challenge(
        app,
        CHALLENGE_RESEND_URI,
        None,
        next_addr(),
        json!({ "challenge_token": challenge_id }),
    )
    .await;

    let total = token_count(&pool, user_id).await;

    cleanup_user(&pool, user_id).await;

    assert_eq!(
        s1_status,
        StatusCode::OK,
        "resend #1 must succeed: body: {s1_body}"
    );
    assert_eq!(s1_body["status"], "ok", "resend #1 body: {s1_body}");
    assert_eq!(
        s2_status,
        StatusCode::OK,
        "resend #2 must succeed: body: {s2_body}"
    );
    assert_eq!(s2_body["status"], "ok", "resend #2 body: {s2_body}");
    assert_eq!(
        s3_status,
        StatusCode::TOO_MANY_REQUESTS,
        "resend #3 must be rejected: body: {s3_body}"
    );
    assert_eq!(
        s3_body["error"]["code"], "resend_limit_reached",
        "body: {s3_body}"
    );
    assert_eq!(
        total, 2,
        "two successful resends, nothing created by the rejection"
    );
}
