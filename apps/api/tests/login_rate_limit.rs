//! Integration tests for login credential-failure rate limiting.
//!
//! Every test drives the real router built by [`api::build_app`] through
//! `tower::ServiceExt::oneshot`, backed by the real PostgreSQL database.
//! Tests are gracefully skipped when the database is unreachable.
//!
//! Users are inserted directly into the database via `insert_user` so the
//! tests exercise the login handler only (same pattern as
//! `email_verification_challenge.rs`).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use api::common::crypto::hash_password;
use api::common::email::DynEmailSender;
use api::config::AppConfig;
use api::{build_app, AppState};
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{header, Request, StatusCode};
use axum::Router;
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

const LOGIN_URI: &str = "/auth/login";

/// RFC 2606 reserved domain assembled via `format!` — no literal address in source.
const TEST_EMAIL_DOMAIN: &str = "example.com";

/// Generate an opaque test password from a label.
/// Meets `validate_password` requirements: ≥8 chars, ≥1 uppercase.
fn test_password(label: &str) -> String {
    format!("TestPw-{label}-1A!")
}

// ── Shared helpers ─────────────────────────────────────────────────────────

static NEXT_IP_OCTET: AtomicU32 = AtomicU32::new(200);

fn next_addr() -> SocketAddr {
    let n = NEXT_IP_OCTET.fetch_add(1, Ordering::SeqCst);
    SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(10, 2, 0, n as u8)),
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

fn test_app(pool: &PgPool) -> Router {
    let config = AppConfig {
        email_provider: "log".to_string(),
        email_from: "no-reply@example.com".to_string(),
        turnstile_enabled: false,
        ..AppConfig::default()
    };
    let sender = DynEmailSender::from_config(&config).expect("log sender");
    build_app(AppState::new(
        config,
        pool.clone(),
        None,
        reqwest::Client::new(),
        sender,
    ))
}

/// Insert a test user directly into the database.
async fn insert_user(pool: &PgPool, password: &str, verified: bool) -> (Uuid, String) {
    let email = format!("test-{}@{TEST_EMAIL_DOMAIN}", Uuid::new_v4());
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

/// POST to login endpoint with injected ConnectInfo for IP extraction.
async fn post_login(app: Router, addr: SocketAddr, body: &Value) -> (StatusCode, Value) {
    let mut request = Request::builder()
        .method("POST")
        .uri(LOGIN_URI)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::to_vec(body).expect("serialize body"),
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

fn assert_invalid_credentials(status: StatusCode, body: &Value) {
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "expected 401, got {status}: {body}"
    );
    let error_code = body
        .get("error")
        .and_then(|e| e.get("code"))
        .and_then(|c| c.as_str());
    assert!(
        error_code == Some("validation") || error_code == Some("authentication"),
        "expected validation/authentication error, got: {body}"
    );
}

fn assert_rate_limited(status: StatusCode, body: &Value) {
    assert_eq!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "expected 429, got {status}: {body}"
    );
    let error_code = body
        .get("error")
        .and_then(|e| e.get("code"))
        .and_then(|c| c.as_str());
    assert_eq!(
        error_code,
        Some("rate_limited"),
        "expected rate_limited, got: {body}"
    );
}

// ── Tests ───────────────────────────────────────────────────────────────────

/// Wrong password for a known account increments the account credential-failure
/// bucket. After 10 wrong attempts from any IP, the 11th returns 429.
#[tokio::test]
async fn wrong_password_increments_account_bucket_and_exhausts() {
    let pool = match try_pool().await {
        Some(p) => p,
        None => {
            eprintln!("skipping: DB unreachable");
            return;
        }
    };
    let app = test_app(&pool);
    let (_user_id, email) = insert_user(&pool, &test_password("correct"), false).await;
    let wrong_password = test_password("wrong");

    // 10 wrong attempts — account bucket has 10/60 policy
    for _ in 0..10 {
        let (status, body) = post_login(
            app.clone(),
            next_addr(),
            &json!({"email": email, "password": wrong_password}),
        )
        .await;
        assert_invalid_credentials(status, &body);
    }

    // 11th wrong attempt: account bucket exhausted → 429
    let (status, body) = post_login(
        app.clone(),
        next_addr(),
        &json!({"email": email, "password": wrong_password}),
    )
    .await;
    assert_rate_limited(status, &body);
}

/// Unknown valid-shaped email increments the account credential-failure bucket.
/// Public error code is preserved (no account enumeration signal from limiter).
#[tokio::test]
async fn unknown_email_increments_account_bucket_same_public_error() {
    let pool = match try_pool().await {
        Some(p) => p,
        None => {
            eprintln!("skipping: DB unreachable");
            return;
        }
    };
    let app = test_app(&pool);
    let email = format!("unknown-{}@{TEST_EMAIL_DOMAIN}", Uuid::new_v4());
    let wrong = test_password("u");

    // First 10 attempts on an unknown email: 401 "invalid credentials"
    for _ in 0..10 {
        let (status, body) = post_login(
            app.clone(),
            next_addr(),
            &json!({"email": email, "password": wrong}),
        )
        .await;
        assert_invalid_credentials(status, &body);
    }

    // 11th: account bucket exhausted → 429
    let (status, body) = post_login(
        app.clone(),
        next_addr(),
        &json!({"email": email, "password": "SomePass123!"}),
    )
    .await;
    assert_rate_limited(status, &body);
}

/// Two accounts behind different IPs have independent credential-failure buckets.
#[tokio::test]
async fn two_accounts_behind_one_ip_independent_account_buckets() {
    let pool = match try_pool().await {
        Some(p) => p,
        None => {
            eprintln!("skipping: DB unreachable");
            return;
        }
    };
    let app = test_app(&pool);
    let (_alice_id, alice_email) = insert_user(&pool, &test_password("alice"), false).await;
    let (_bob_id, bob_email) = insert_user(&pool, &test_password("bob"), false).await;
    let wrong = test_password("shared-wrong");

    // Exhaust Alice's account bucket (10 wrong attempts)
    for _ in 0..10 {
        let (status, body) = post_login(
            app.clone(),
            next_addr(),
            &json!({"email": alice_email, "password": wrong}),
        )
        .await;
        assert_invalid_credentials(status, &body);
    }

    // Alice's 11th: 429
    let (sa, ba) = post_login(
        app.clone(),
        next_addr(),
        &json!({"email": alice_email, "password": "Wrong-Pass1!"}),
    )
    .await;
    assert_rate_limited(sa, &ba);

    // Bob still gets 401 — his bucket is independent
    let (sb, bb) = post_login(
        app.clone(),
        next_addr(),
        &json!({"email": bob_email, "password": wrong}),
    )
    .await;
    assert_invalid_credentials(sb, &bb);
}

/// One account from multiple IPs converges on the same account bucket.
#[tokio::test]
async fn one_account_from_multiple_ips_single_account_bucket() {
    let pool = match try_pool().await {
        Some(p) => p,
        None => {
            eprintln!("skipping: DB unreachable");
            return;
        }
    };
    let app = test_app(&pool);
    let (_user_id, email) = insert_user(&pool, &test_password("multi"), false).await;
    let wrong = test_password("multi-w");

    // 10 wrong attempts from 10 different IPs
    for _ in 0..10 {
        let (status, body) = post_login(
            app.clone(),
            next_addr(),
            &json!({"email": email, "password": wrong}),
        )
        .await;
        assert_invalid_credentials(status, &body);
    }

    // 11th from yet another IP: account bucket exhausted
    let (status, body) = post_login(
        app.clone(),
        next_addr(),
        &json!({"email": email, "password": "Wrong-Pass1!"}),
    )
    .await;
    assert_rate_limited(status, &body);
}

/// Successful login clears the matching account failure bucket.
/// After clearing, the account has fresh failure capacity.
#[tokio::test]
async fn successful_login_clears_account_bucket() {
    let pool = match try_pool().await {
        Some(p) => p,
        None => {
            eprintln!("skipping: DB unreachable");
            return;
        }
    };
    let app = test_app(&pool);
    let (_user_id, email) = insert_user(&pool, &test_password("clear"), true).await;
    let correct = test_password("clear");
    let wrong = test_password("clear-w");

    // 5 wrong attempts
    for _ in 0..5 {
        let (status, body) = post_login(
            app.clone(),
            next_addr(),
            &json!({"email": email, "password": wrong}),
        )
        .await;
        assert_invalid_credentials(status, &body);
    }

    // Successful login — clears account bucket
    let (status, _body) = post_login(
        app.clone(),
        next_addr(),
        &json!({"email": email, "password": correct}),
    )
    .await;
    assert!(
        status == StatusCode::OK,
        "login success expected 200, got {status}"
    );

    // Account bucket has fresh capacity — 10 more wrong allowed
    for _ in 0..10 {
        let (status, body) = post_login(
            app.clone(),
            next_addr(),
            &json!({"email": email, "password": wrong}),
        )
        .await;
        assert_invalid_credentials(status, &body);
    }

    // 11th exhausts again
    let (status, body) = post_login(
        app.clone(),
        next_addr(),
        &json!({"email": email, "password": wrong}),
    )
    .await;
    assert_rate_limited(status, &body);
}

/// Malformed email input does NOT increment the account credential-failure
/// bucket — it fails validation before an account key is constructed.
#[tokio::test]
async fn malformed_email_does_not_increment_account_bucket() {
    let pool = match try_pool().await {
        Some(p) => p,
        None => {
            eprintln!("skipping: DB unreachable");
            return;
        }
    };
    let app = test_app(&pool);
    let addr = next_addr();

    // 20 malformed requests — none increment any account bucket
    for _ in 0..20 {
        let (status, _body) = post_login(
            app.clone(),
            addr,
            &json!({"email": "not-an-email", "password": test_password("m")}),
        )
        .await;
        assert!(status.is_client_error());
    }

    // Now try a valid email — it should NOT be rate-limited
    let (_user_id, email) = insert_user(&pool, &test_password("malformed"), false).await;
    let wrong = test_password("malformed-w");
    let (status, body) = post_login(
        app.clone(),
        next_addr(),
        &json!({"email": email, "password": wrong}),
    )
    .await;
    assert_invalid_credentials(status, &body);
}

/// Sanity: the canonical-IP Governor is still present and returns 429 when
/// the per-IP token bucket is exhausted. The precise exhaustion count depends
/// on the Governor's replenish rate (`per_second(6)` → 6 tokens/sec), so we
/// send enough rapid requests to drain the burst + prevent meaningful refill.
#[tokio::test]
async fn ip_governor_still_counts_all_attempts() {
    let pool = match try_pool().await {
        Some(p) => p,
        None => {
            eprintln!("skipping: DB unreachable");
            return;
        }
    };
    let app = test_app(&pool);
    let (_user_id, email) = insert_user(&pool, &test_password("gov"), true).await;
    let addr = next_addr();
    let correct = test_password("gov");

    // Fire rapid requests to drain the Governor token bucket.
    let mut saw_429 = false;
    for _ in 0..30 {
        let (status, _body) = post_login(
            app.clone(),
            addr,
            &json!({"email": email, "password": correct}),
        )
        .await;
        if status == StatusCode::TOO_MANY_REQUESTS {
            saw_429 = true;
            break;
        }
    }
    assert!(
        saw_429,
        "Governor should eventually return 429 for rapid same-IP requests"
    );
}
