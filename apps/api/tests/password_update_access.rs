//! Focused integration coverage for the action-bound password-update access
//! grant. The test exercises the AuthServer router directly; the BFF remains
//! responsible for keeping the opaque challenge handle in an HttpOnly cookie.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use api::common::crypto::{self, hash_password};
use api::common::email::DynEmailSender;
use api::common::jwt::encode_access_token;
use api::config::AppConfig;
use api::modules::two_factor::service::build_totp;
use api::{build_app, AppState};
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use axum::Router;
use chrono::{DateTime, Utc};
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use totp_rs::Secret;
use tower::ServiceExt;
use uuid::Uuid;

const TEST_TOTP_KEY_HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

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

fn test_config() -> AppConfig {
    AppConfig {
        email_provider: "log".to_string(),
        email_from: "no-reply@example.com".to_string(),
        turnstile_enabled: false,
        totp_encryption_key: TEST_TOTP_KEY_HEX.to_string(),
        ..AppConfig::default()
    }
}

struct TestUser {
    user_id: Uuid,
    session_id: Uuid,
    email: String,
    jwt: String,
}

async fn create_user(pool: &PgPool, config: &AppConfig, password: &str) -> TestUser {
    let email = format!("password-update-access-{}@example.com", Uuid::new_v4());
    let password_hash = hash_password(password).expect("hash test password");
    let user_id: Uuid = sqlx::query_scalar(
        "INSERT INTO users (email, password_hash, status) \
         VALUES ($1, $2, 'active') RETURNING id",
    )
    .bind(&email)
    .bind(password_hash)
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

    TestUser {
        user_id,
        session_id,
        email,
        jwt,
    }
}

async fn enable_test_totp(pool: &PgPool, user_id: Uuid) -> Vec<u8> {
    let key = hex::decode(TEST_TOTP_KEY_HEX).expect("test encryption key");
    let secret = Secret::default();
    let secret_bytes = secret.to_bytes().expect("test secret bytes");
    let encrypted =
        crypto::totp::encrypt_totp_secret(&key, &secret_bytes).expect("encrypt test secret");
    sqlx::query(
        "UPDATE users SET totp_secret_encrypted = $1, totp_enabled_at = NOW() \
         WHERE id = $2",
    )
    .bind(encrypted)
    .bind(user_id)
    .execute(pool)
    .await
    .expect("enable test TOTP");
    secret_bytes
}

fn hash_test_recovery_code(code: &str) -> String {
    hex::encode(Sha256::digest(code.as_bytes()))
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
        .expect("cleanup test user");
}

fn test_app(pool: &PgPool, config: AppConfig) -> Router {
    let sender = DynEmailSender::from_config(&config).expect("log sender");
    build_app(AppState::new(
        config,
        pool.clone(),
        None,
        reqwest::Client::new(),
        sender,
    ))
}

async fn post(app: &Router, uri: &str, jwt: &str, body: Value) -> (StatusCode, Value) {
    let mut request = Request::builder()
        .method("POST")
        .uri(uri)
        .header("authorization", format!("Bearer {jwt}"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::to_vec(&body).expect("serialize request body"),
        ))
        .expect("build request");
    request.extensions_mut().insert(ConnectInfo(test_addr()));

    let response = app.clone().oneshot(request).await.expect("router response");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("read response body");
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, body)
}

fn test_addr() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 78, 0, 2)), 47003)
}

async fn start_password_update_access(app: &Router, user: &TestUser) -> Uuid {
    let (status, body) = post(
        app,
        "/auth/2fa/sensitive/password-update/start",
        &user.jwt,
        serde_json::json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "unexpected start response: {body}");
    assert_eq!(body["data"]["step"], "factor");
    Uuid::parse_str(
        body["data"]["challenge_id"]
            .as_str()
            .expect("password-update challenge handle"),
    )
    .expect("password-update challenge UUID")
}

#[tokio::test]
async fn disabled_account_is_allowed_without_a_password_update_grant() {
    let Some(pool) = try_pool().await else {
        eprintln!("skipping test: DATABASE_URL is unset or the database is unreachable");
        return;
    };
    let config = test_config();
    let user = create_user(&pool, &config, "DisabledAccount123").await;
    let app = test_app(&pool, config);

    let (status, body) = post(
        &app,
        "/auth/2fa/sensitive/password-update/access",
        &user.jwt,
        serde_json::json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "disabled access was denied: {body}");
    assert_eq!(body["status"], "ok");

    let (status, body) = post(
        &app,
        "/auth/2fa/sensitive/password-update/start",
        &user.jwt,
        serde_json::json!({}),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "disabled account unexpectedly started a factor challenge: {body}"
    );

    let challenge_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::BIGINT FROM sensitive_reauth_challenges \
         WHERE user_id = $1 AND action = 'access_password_update'",
    )
    .bind(user.user_id)
    .fetch_one(&pool)
    .await
    .expect("count password-update challenges");
    assert_eq!(challenge_count, 0);

    cleanup_user(&pool, user.user_id).await;
}

#[tokio::test]
async fn totp_grant_is_action_bound_and_consumed_by_password_mutation() {
    let Some(pool) = try_pool().await else {
        eprintln!("skipping test: DATABASE_URL is unset or the database is unreachable");
        return;
    };
    let config = test_config();
    let user = create_user(&pool, &config, "TotpAccount123").await;
    let secret_bytes = enable_test_totp(&pool, user.user_id).await;
    let app = test_app(&pool, config.clone());

    let (status, body) = post(
        &app,
        "/auth/2fa/sensitive/password-update/access",
        &user.jwt,
        serde_json::json!({}),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "grantless access bypass: {body}"
    );
    assert_eq!(body["error"]["code"], "password_update_access_required");

    let challenge_id = start_password_update_access(&app, &user).await;

    // The management finalizer is a separate action boundary and cannot
    // promote or consume a password-update challenge.
    let (status, body) = post(
        &app,
        "/auth/2fa/sensitive/finalize",
        &user.jwt,
        serde_json::json!({
            "challenge_id": challenge_id,
            "code": "000000",
        }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "wrong finalizer accepted: {body}"
    );
    assert_eq!(body["error"]["code"], "two_factor_visit_required");

    let totp =
        build_totp(&secret_bytes, &config.totp_issuer, &user.email).expect("build test TOTP");
    let code = totp.generate_current().expect("generate current TOTP code");
    let (status, body) = post(
        &app,
        "/auth/2fa/sensitive/password-update/finalize",
        &user.jwt,
        serde_json::json!({
            "challenge_id": challenge_id,
            "code": code,
        }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "unexpected TOTP finalize response: {body}"
    );
    assert_eq!(body["data"]["action"], "access_password_update");

    let (access_granted_at, used_at, factor_recovery_code_id, grant_expires_at): (
        Option<DateTime<Utc>>,
        Option<DateTime<Utc>>,
        Option<Uuid>,
        DateTime<Utc>,
    ) = sqlx::query_as(
        "SELECT access_granted_at, used_at, factor_recovery_code_id, expires_at \
         FROM sensitive_reauth_challenges WHERE id = $1",
    )
    .bind(challenge_id)
    .fetch_one(&pool)
    .await
    .expect("read promoted password-update grant");
    let session_expires_at: DateTime<Utc> =
        sqlx::query_scalar("SELECT expires_at FROM sessions WHERE id = $1")
            .bind(user.session_id)
            .fetch_one(&pool)
            .await
            .expect("read session expiry");
    assert!(access_granted_at.is_some());
    assert!(used_at.is_none());
    assert!(factor_recovery_code_id.is_none());
    assert_eq!(grant_expires_at, session_expires_at);

    let (status, body) = post(
        &app,
        "/auth/change-password",
        &user.jwt,
        serde_json::json!({
            "current_password": "TotpAccount123",
            "new_password": "ChangedPassword123",
            "totp_code": code,
        }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "raw TOTP bypassed the grant: {body}"
    );
    assert_eq!(body["error"]["code"], "password_update_access_required");

    let (status, body) = post(
        &app,
        "/auth/change-password",
        &user.jwt,
        serde_json::json!({
            "current_password": "WrongCurrent123",
            "new_password": "ChangedPassword123",
            "password_update_access_grant_id": challenge_id,
        }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "wrong current response: {body}"
    );

    let used_after_wrong_current: Option<DateTime<Utc>> =
        sqlx::query_scalar("SELECT used_at FROM sensitive_reauth_challenges WHERE id = $1")
            .bind(challenge_id)
            .fetch_one(&pool)
            .await
            .expect("read grant after wrong current password");
    assert!(used_after_wrong_current.is_none());

    let (status, body) = post(
        &app,
        "/auth/change-password",
        &user.jwt,
        serde_json::json!({
            "current_password": "TotpAccount123",
            "new_password": "ChangedPassword123",
            "password_update_access_grant_id": challenge_id,
        }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "valid password change failed: {body}"
    );

    let (used_at,): (Option<DateTime<Utc>>,) =
        sqlx::query_as("SELECT used_at FROM sensitive_reauth_challenges WHERE id = $1")
            .bind(challenge_id)
            .fetch_one(&pool)
            .await
            .expect("read consumed TOTP grant");
    assert!(used_at.is_some());

    let (status, body) = post(
        &app,
        "/auth/2fa/sensitive/password-update/access",
        &user.jwt,
        serde_json::json!({ "challenge_id": challenge_id }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "used grant remained valid: {body}"
    );
    assert_eq!(body["error"]["code"], "password_update_access_required");

    cleanup_user(&pool, user.user_id).await;
}

#[tokio::test]
async fn password_update_grant_is_session_bound_and_route_exit_revokes_it() {
    let Some(pool) = try_pool().await else {
        eprintln!("skipping test: DATABASE_URL is unset or the database is unreachable");
        return;
    };
    let config = test_config();
    let user = create_user(&pool, &config, "SessionBound123").await;
    let _secret_bytes = enable_test_totp(&pool, user.user_id).await;
    let other_session_id: Uuid = sqlx::query_scalar(
        "INSERT INTO sessions (user_id, expires_at) \
         VALUES ($1, NOW() + INTERVAL '1 day') RETURNING id",
    )
    .bind(user.user_id)
    .fetch_one(&pool)
    .await
    .expect("insert second test session");
    let other_jwt = encode_access_token(
        &config.jwt_access_secret,
        user.user_id,
        other_session_id,
        900,
    )
    .expect("sign second access token");
    let app = test_app(&pool, config);
    let challenge_id = start_password_update_access(&app, &user).await;

    let totp = build_totp(&_secret_bytes, &test_config().totp_issuer, &user.email)
        .expect("build test TOTP");
    let code = totp.generate_current().expect("generate current TOTP code");
    let (status, body) = post(
        &app,
        "/auth/2fa/sensitive/password-update/finalize",
        &user.jwt,
        serde_json::json!({
            "challenge_id": challenge_id,
            "code": code,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "unexpected factor response: {body}");

    let (status, body) = post(
        &app,
        "/auth/2fa/sensitive/password-update/access",
        &other_jwt,
        serde_json::json!({ "challenge_id": challenge_id }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "grant crossed into another live session: {body}"
    );
    assert_eq!(body["error"]["code"], "password_update_access_required");

    let (status, body) = post(
        &app,
        "/auth/2fa/sensitive/password-update/access/end",
        &user.jwt,
        serde_json::json!({ "challenge_id": challenge_id }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "route exit did not revoke grant: {body}"
    );

    let (status, body) = post(
        &app,
        "/auth/2fa/sensitive/password-update/access",
        &user.jwt,
        serde_json::json!({ "challenge_id": challenge_id }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "revoked grant remained valid: {body}"
    );
    assert_eq!(body["error"]["code"], "password_update_access_required");

    cleanup_user(&pool, user.user_id).await;
}

#[tokio::test]
async fn recovery_reference_is_not_consumed_until_password_change_succeeds() {
    let Some(pool) = try_pool().await else {
        eprintln!("skipping test: DATABASE_URL is unset or the database is unreachable");
        return;
    };
    let config = test_config();
    let user = create_user(&pool, &config, "RecoveryAccount123").await;
    let _secret_bytes = enable_test_totp(&pool, user.user_id).await;
    let recovery_code = "RECOV12345";
    let recovery_id = Uuid::new_v4();
    sqlx::query("INSERT INTO recovery_codes (id, user_id, code_hash) VALUES ($1, $2, $3)")
        .bind(recovery_id)
        .bind(user.user_id)
        .bind(hash_test_recovery_code(recovery_code))
        .execute(&pool)
        .await
        .expect("insert test recovery code");
    let app = test_app(&pool, config);
    let challenge_id = start_password_update_access(&app, &user).await;

    let (status, body) = post(
        &app,
        "/auth/2fa/sensitive/password-update/finalize",
        &user.jwt,
        serde_json::json!({
            "challenge_id": challenge_id,
            "code": recovery_code,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "recovery finalize failed: {body}");
    assert_eq!(body["data"]["action"], "access_password_update");

    let (stored_recovery_id, recovery_used_at): (Option<Uuid>, Option<DateTime<Utc>>) =
        sqlx::query_as(
            "SELECT factor_recovery_code_id, r.used_at \
             FROM sensitive_reauth_challenges c \
             LEFT JOIN recovery_codes r ON r.id = c.factor_recovery_code_id \
             WHERE c.id = $1",
        )
        .bind(challenge_id)
        .fetch_one(&pool)
        .await
        .expect("read recovery reference");
    assert_eq!(stored_recovery_id, Some(recovery_id));
    assert!(recovery_used_at.is_none());

    let (status, body) = post(
        &app,
        "/auth/change-password",
        &user.jwt,
        serde_json::json!({
            "current_password": "WrongCurrent123",
            "new_password": "ChangedRecovery123",
            "password_update_access_grant_id": challenge_id,
        }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "wrong current response: {body}"
    );

    let recovery_used_after_failure: Option<DateTime<Utc>> =
        sqlx::query_scalar("SELECT used_at FROM recovery_codes WHERE id = $1")
            .bind(recovery_id)
            .fetch_one(&pool)
            .await
            .expect("read recovery after failed mutation");
    assert!(recovery_used_after_failure.is_none());

    let (status, body) = post(
        &app,
        "/auth/change-password",
        &user.jwt,
        serde_json::json!({
            "current_password": "RecoveryAccount123",
            "new_password": "ChangedRecovery123",
            "password_update_access_grant_id": challenge_id,
        }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "recovery-backed password change failed: {body}"
    );

    let (grant_used_at, recovery_used_at): (Option<DateTime<Utc>>, Option<DateTime<Utc>>) =
        sqlx::query_as(
            "SELECT c.used_at, r.used_at \
             FROM sensitive_reauth_challenges c \
             JOIN recovery_codes r ON r.id = c.factor_recovery_code_id \
             WHERE c.id = $1",
        )
        .bind(challenge_id)
        .fetch_one(&pool)
        .await
        .expect("read consumed recovery grant");
    assert!(grant_used_at.is_some());
    assert!(recovery_used_at.is_some());

    cleanup_user(&pool, user.user_id).await;
}
