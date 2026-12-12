//! Focused integration coverage for the password-backed Two-Factor route
//! access grant. The grant is checked by the real Axum router and database;
//! no browser-readable challenge state is involved in the API contract.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

#[path = "support/auth_closure.rs"]
mod auth_closure;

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

async fn try_test_pools() -> Option<auth_closure::TestPools> {
    dotenvy::dotenv().ok();
    if let Some(pools) = auth_closure::try_pools(5).await {
        return Some(pools);
    }

    let url = database_url()?;
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(5)
        .acquire_timeout(Duration::from_secs(3))
        .connect(&url)
        .await
        .ok()?;
    sqlx::query("SELECT 1").execute(&pool).await.ok()?;
    Some(auth_closure::TestPools {
        setup: pool.clone(),
        runtime: pool,
    })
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
    jwt: String,
}

async fn create_user(pool: &PgPool, config: &AppConfig, password: Option<&str>) -> TestUser {
    let email = format!("two-factor-confirm-access-{}@example.com", Uuid::new_v4());
    let password_hash = password.map(|value| hash_password(value).expect("hash test password"));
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

    TestUser { user_id, jwt }
}

async fn create_session(pool: &PgPool, config: &AppConfig, user_id: Uuid) -> (Uuid, String) {
    let session_id: Uuid = sqlx::query_scalar(
        "INSERT INTO sessions (user_id, expires_at) \
         VALUES ($1, NOW() + INTERVAL '1 day') RETURNING id",
    )
    .bind(user_id)
    .fetch_one(pool)
    .await
    .expect("insert second test session");
    let jwt = encode_access_token(&config.jwt_access_secret, user_id, session_id, 900)
        .expect("sign second access token");
    (session_id, jwt)
}

async fn link_google_account(pool: &PgPool, user_id: Uuid, subject: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO oauth_accounts
             (user_id, provider, provider_account_id, provider_email, provider_email_verified)
         VALUES ($1, 'google', $2, $3, TRUE)
         RETURNING id",
    )
    .bind(user_id)
    .bind(subject)
    .bind(format!("{subject}@example.test"))
    .fetch_one(pool)
    .await
    .expect("link Google test identity")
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

async fn obtain_access_grant(app: &Router, user: &TestUser, password: &str) -> Uuid {
    let (status, body) = post(
        app,
        "/auth/2fa/sensitive/start",
        &user.jwt,
        serde_json::json!({ "action": "access_two_factor_management" }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "unexpected access start response: {body}"
    );
    assert_eq!(body["data"]["step"], "password");
    let challenge_id = Uuid::parse_str(
        body["data"]["challenge_id"]
            .as_str()
            .expect("access challenge handle"),
    )
    .expect("access challenge UUID");

    let (status, body) = post(
        app,
        "/auth/2fa/sensitive/password",
        &user.jwt,
        serde_json::json!({
            "challenge_id": challenge_id,
            "password": password,
        }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "unexpected access password response: {body}"
    );
    assert_eq!(body["data"]["step"], "access");
    challenge_id
}

fn test_addr() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 78, 0, 1)), 47002)
}

#[tokio::test]
async fn verified_page_grant_is_non_consuming_and_bound_to_user_and_session() {
    let Some(pools) = try_test_pools().await else {
        eprintln!("skipping test: DATABASE_URL is unset or the database is unreachable");
        return;
    };
    let pool = pools.setup;
    let runtime_pool = pools.runtime;
    let config = test_config();
    let user = create_user(&pool, &config, Some("ConfirmAccess123")).await;
    let other_user = create_user(&pool, &config, Some("OtherAccess123")).await;
    let (_second_session_id, second_session_jwt) =
        create_session(&pool, &config, user.user_id).await;
    let app = test_app(&runtime_pool, config);

    let (status, body) = post(
        &app,
        "/auth/2fa/sensitive/start",
        &user.jwt,
        serde_json::json!({ "action": "access_two_factor_management" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "unexpected start response: {body}");
    assert_eq!(body["data"]["step"], "password");
    let challenge_id = body["data"]["challenge_id"]
        .as_str()
        .expect("AuthServer returns the challenge handle to its BFF boundary")
        .to_string();

    let (status, body) = post(
        &app,
        "/auth/2fa/sensitive/password",
        &user.jwt,
        serde_json::json!({
            "challenge_id": challenge_id,
            "password": "ConfirmAccess123",
        }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "unexpected password response: {body}"
    );
    assert_eq!(body["data"]["step"], "access");

    for _ in 0..2 {
        let (status, body) = post(
            &app,
            "/auth/2fa/sensitive/access",
            &user.jwt,
            serde_json::json!({ "challenge_id": challenge_id }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "unexpected access response: {body}");
        assert_eq!(body["status"], "ok");
        assert!(
            body.get("data").is_none(),
            "access probe must be empty: {body}"
        );
    }

    let (status, body) = post(
        &app,
        "/auth/2fa/sensitive/start",
        &user.jwt,
        serde_json::json!({
            "action": "disable_two_factor",
            "access_grant_id": challenge_id,
        }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "unexpected inherited disable start: {body}"
    );
    assert_eq!(body["data"]["step"], "factor");
    let disable_challenge_id = Uuid::parse_str(
        body["data"]["challenge_id"]
            .as_str()
            .expect("inherited disable challenge handle"),
    )
    .expect("inherited disable challenge UUID");

    let (target_action, target_verified_at, target_source_id, target_expires_at): (
        String,
        Option<DateTime<Utc>>,
        Option<Uuid>,
        DateTime<Utc>,
    ) = sqlx::query_as(
        "SELECT action, password_verified_at, password_proof_source_challenge_id, expires_at
         FROM sensitive_reauth_challenges WHERE id = $1",
    )
    .bind(disable_challenge_id)
    .fetch_one(&runtime_pool)
    .await
    .expect("load inherited disable challenge");
    let source_visit_expires_at: DateTime<Utc> = sqlx::query_scalar(
        "SELECT visit_expires_at
         FROM sensitive_reauth_challenges WHERE id = $1",
    )
    .bind(Uuid::parse_str(&challenge_id).expect("source challenge UUID"))
    .fetch_one(&runtime_pool)
    .await
    .expect("load source expiry");
    assert_eq!(target_action, "disable_two_factor");
    assert!(
        target_verified_at.is_some(),
        "inherited challenge is not password-verified"
    );
    assert_eq!(
        target_source_id,
        Some(Uuid::parse_str(&challenge_id).expect("source challenge UUID"))
    );
    assert_eq!(
        target_expires_at, source_visit_expires_at,
        "inherited challenge must use the active visit deadline instead of a second five-minute TTL"
    );

    let (status, body) = post(
        &app,
        "/auth/2fa/sensitive/password",
        &user.jwt,
        serde_json::json!({
            "challenge_id": disable_challenge_id,
            "password": "ConfirmAccess123",
        }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "inherited challenge accepted password step: {body}"
    );

    let (status, body) = post(
        &app,
        "/auth/2fa/sensitive/start",
        &user.jwt,
        serde_json::json!({
            "action": "regenerate_recovery_codes",
            "access_grant_id": challenge_id,
        }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "unexpected inherited regenerate start: {body}"
    );
    assert_eq!(body["data"]["step"], "factor");
    let regenerate_challenge_id = Uuid::parse_str(
        body["data"]["challenge_id"]
            .as_str()
            .expect("inherited regenerate challenge handle"),
    )
    .expect("inherited regenerate challenge UUID");

    let (status, body) = post(
        &app,
        "/auth/2fa/sensitive/cancel",
        &user.jwt,
        serde_json::json!({ "challenge_id": regenerate_challenge_id }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "unexpected mutation cancel response: {body}"
    );

    let (status, body) = post(
        &app,
        "/auth/2fa/sensitive/access",
        &user.jwt,
        serde_json::json!({ "challenge_id": challenge_id }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "mutation cancel consumed page grant: {body}"
    );

    let (status, body) = post(
        &app,
        "/auth/2fa/sensitive/start",
        &user.jwt,
        serde_json::json!({
            "action": "disable_two_factor",
            "access_grant_id": regenerate_challenge_id,
        }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "wrong-action source was accepted: {body}"
    );
    assert_eq!(body["error"]["code"], "two_factor_visit_required");

    let (status, body) = post(
        &app,
        "/auth/2fa/sensitive/start",
        &user.jwt,
        serde_json::json!({
            "action": "regenerate_recovery_codes",
            "access_grant_id": challenge_id,
        }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "unexpected replacement-test start: {body}"
    );
    assert_eq!(body["data"]["step"], "factor");
    let derived_challenge_id = Uuid::parse_str(
        body["data"]["challenge_id"]
            .as_str()
            .expect("derived challenge handle"),
    )
    .expect("derived challenge UUID");

    let (status, body) = post(
        &app,
        "/auth/2fa/sensitive/start",
        &user.jwt,
        serde_json::json!({ "action": "access_two_factor_management" }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "unexpected replacement access start: {body}"
    );
    assert_eq!(body["data"]["step"], "password");
    let replacement_access_id = body["data"]["challenge_id"]
        .as_str()
        .expect("replacement access challenge handle")
        .to_string();

    let (status, body) = post(
        &app,
        "/auth/2fa/sensitive/password",
        &user.jwt,
        serde_json::json!({
            "challenge_id": replacement_access_id,
            "password": "ConfirmAccess123",
        }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "unexpected replacement access password response: {body}"
    );

    let (status, body) = post(
        &app,
        "/auth/2fa/sensitive/finalize",
        &user.jwt,
        serde_json::json!({
            "challenge_id": derived_challenge_id,
            "code": "000000",
        }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "replaced source retained derived mutation: {body}"
    );
    assert_eq!(body["error"]["code"], "two_factor_visit_required");

    let (status, body) = post(
        &app,
        "/auth/2fa/sensitive/access",
        &second_session_jwt,
        serde_json::json!({ "challenge_id": challenge_id }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "wrong-session access bypass: {body}"
    );

    let (status, body) = post(
        &app,
        "/auth/2fa/sensitive/access",
        &other_user.jwt,
        serde_json::json!({ "challenge_id": challenge_id }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "wrong-user access bypass: {body}"
    );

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
        StatusCode::BAD_REQUEST,
        "access grant entered finalizer: {body}"
    );
    assert!(
        body["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("invalid or expired")),
        "unexpected finalizer error: {body}"
    );

    let (status, body) = post(
        &app,
        "/auth/2fa/sensitive/access/end",
        &user.jwt,
        serde_json::json!({ "challenge_id": replacement_access_id }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "unexpected visit end response: {body}"
    );

    let (status, body) = post(
        &app,
        "/auth/2fa/sensitive/access",
        &user.jwt,
        serde_json::json!({ "challenge_id": replacement_access_id }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "ended visit remained valid: {body}"
    );

    let (status, body) = post(
        &app,
        "/auth/2fa/sensitive/start",
        &user.jwt,
        serde_json::json!({ "action": "access_two_factor_management" }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "unexpected expiry-test start response: {body}"
    );
    let expired_challenge_id = Uuid::parse_str(
        body["data"]["challenge_id"]
            .as_str()
            .expect("expiry-test challenge handle"),
    )
    .expect("expiry-test challenge UUID");

    let (status, body) = post(
        &app,
        "/auth/2fa/sensitive/password",
        &user.jwt,
        serde_json::json!({
            "challenge_id": expired_challenge_id,
            "password": "ConfirmAccess123",
        }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "unexpected expiry-test password response: {body}"
    );

    sqlx::query(
        "UPDATE sensitive_reauth_challenges
         SET expires_at = NOW() - INTERVAL '1 second'
         WHERE id = $1",
    )
    .bind(expired_challenge_id)
    .execute(&runtime_pool)
    .await
    .expect("expire access challenge");

    let (status, body) = post(
        &app,
        "/auth/2fa/sensitive/start",
        &user.jwt,
        serde_json::json!({
            "action": "disable_two_factor",
            "access_grant_id": expired_challenge_id,
        }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "old pending deadline incorrectly ended active visit: {body}"
    );
    assert_eq!(body["data"]["step"], "factor");

    let active_visit_mutation_id = Uuid::parse_str(
        body["data"]["challenge_id"]
            .as_str()
            .expect("active-visit mutation challenge handle"),
    )
    .expect("active-visit mutation challenge UUID");
    let (status, body) = post(
        &app,
        "/auth/2fa/sensitive/cancel",
        &user.jwt,
        serde_json::json!({ "challenge_id": active_visit_mutation_id }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "unexpected active-visit mutation cancel: {body}"
    );

    sqlx::query(
        "UPDATE sensitive_reauth_challenges
         SET visit_expires_at = NOW() - INTERVAL '1 second'
         WHERE id = $1",
    )
    .bind(expired_challenge_id)
    .execute(&runtime_pool)
    .await
    .expect("expire active management visit");

    let (status, body) = post(
        &app,
        "/auth/2fa/sensitive/start",
        &user.jwt,
        serde_json::json!({
            "action": "disable_two_factor",
            "access_grant_id": expired_challenge_id,
        }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "expired visit was accepted: {body}"
    );
    assert_eq!(body["error"]["code"], "two_factor_visit_required");

    let (status, body) = post(
        &app,
        "/auth/2fa/sensitive/access",
        &user.jwt,
        serde_json::json!({ "challenge_id": expired_challenge_id }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "expired grant remained valid: {body}"
    );

    cleanup_user(&pool, user.user_id).await;
    cleanup_user(&pool, other_user.user_id).await;
}

#[tokio::test]
async fn active_visit_allows_disable_factor_and_survives_the_mutation() {
    let Some(pools) = try_test_pools().await else {
        eprintln!("skipping test: DATABASE_URL is unset or the database is unreachable");
        return;
    };
    let pool = pools.setup;
    let runtime_pool = pools.runtime;
    let config = test_config();
    let user = create_user(&pool, &config, Some("VisitDisable123")).await;
    let secret_bytes = enable_test_totp(&pool, user.user_id).await;
    let app = test_app(&runtime_pool, config.clone());
    let access_grant_id = obtain_access_grant(&app, &user, "VisitDisable123").await;

    let (status, body) = post(
        &app,
        "/auth/2fa/sensitive/start",
        &user.jwt,
        serde_json::json!({
            "action": "disable_two_factor",
            "access_grant_id": access_grant_id,
        }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "unexpected disable start response: {body}"
    );
    assert_eq!(body["data"]["step"], "factor");
    let mutation_id = Uuid::parse_str(
        body["data"]["challenge_id"]
            .as_str()
            .expect("disable challenge handle"),
    )
    .expect("disable challenge UUID");

    let totp = build_totp(
        &secret_bytes,
        &config.totp_issuer,
        "two-factor-confirm-access@example.com",
    )
    .expect("build test TOTP");
    let code = totp.generate_current().expect("generate current TOTP code");
    let (status, body) = post(
        &app,
        "/auth/2fa/sensitive/finalize",
        &user.jwt,
        serde_json::json!({
            "challenge_id": mutation_id,
            "code": code,
        }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "unexpected disable finalize response: {body}"
    );
    assert_eq!(body["data"]["action"], "disable_two_factor");

    let (enabled, source_used): (bool, bool) = sqlx::query_as(
        "SELECT u.totp_enabled_at IS NOT NULL, c.used_at IS NOT NULL \
         FROM users u \
         JOIN sensitive_reauth_challenges c ON c.id = $2 \
         WHERE u.id = $1",
    )
    .bind(user.user_id)
    .bind(access_grant_id)
    .fetch_one(&runtime_pool)
    .await
    .expect("read disable and visit state");
    assert!(!enabled, "valid inherited TOTP must disable 2FA");
    assert!(
        !source_used,
        "a successful mutation must not consume the visit"
    );

    let (status, body) = post(
        &app,
        "/auth/2fa/sensitive/access",
        &user.jwt,
        serde_json::json!({ "challenge_id": access_grant_id }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "mutation consumed the active visit: {body}"
    );

    cleanup_user(&pool, user.user_id).await;
}

#[tokio::test]
async fn active_visit_allows_regeneration_with_a_recovery_code() {
    let Some(pools) = try_test_pools().await else {
        eprintln!("skipping test: DATABASE_URL is unset or the database is unreachable");
        return;
    };
    let pool = pools.setup;
    let runtime_pool = pools.runtime;
    let config = test_config();
    let user = create_user(&pool, &config, Some("VisitRegenerate123")).await;
    let _secret_bytes = enable_test_totp(&pool, user.user_id).await;
    let recovery_code = "RECOV12345";
    sqlx::query("INSERT INTO recovery_codes (id, user_id, code_hash) VALUES ($1, $2, $3)")
        .bind(Uuid::new_v4())
        .bind(user.user_id)
        .bind(hash_test_recovery_code(recovery_code))
        .execute(&pool)
        .await
        .expect("insert test recovery code");

    let app = test_app(&runtime_pool, config);
    let access_grant_id = obtain_access_grant(&app, &user, "VisitRegenerate123").await;
    let (status, body) = post(
        &app,
        "/auth/2fa/sensitive/start",
        &user.jwt,
        serde_json::json!({
            "action": "regenerate_recovery_codes",
            "access_grant_id": access_grant_id,
        }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "unexpected regenerate start response: {body}"
    );
    assert_eq!(body["data"]["step"], "factor");
    let mutation_id = Uuid::parse_str(
        body["data"]["challenge_id"]
            .as_str()
            .expect("regenerate challenge handle"),
    )
    .expect("regenerate challenge UUID");

    let (status, body) = post(
        &app,
        "/auth/2fa/sensitive/finalize",
        &user.jwt,
        serde_json::json!({
            "challenge_id": mutation_id,
            "code": recovery_code,
        }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "unexpected regenerate finalize response: {body}"
    );
    assert_eq!(body["data"]["action"], "regenerate_recovery_codes");
    assert_eq!(
        body["data"]["recovery_codes"].as_array().map(Vec::len),
        Some(8)
    );

    let old_recovery_code_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::BIGINT FROM recovery_codes \
         WHERE user_id = $1 AND code_hash = $2",
    )
    .bind(user.user_id)
    .bind(hash_test_recovery_code(recovery_code))
    .fetch_one(&pool)
    .await
    .expect("read replaced recovery code");
    assert_eq!(
        old_recovery_code_count, 0,
        "regeneration must consume and replace the accepted code"
    );

    let (status, body) = post(
        &app,
        "/auth/2fa/sensitive/access",
        &user.jwt,
        serde_json::json!({ "challenge_id": access_grant_id }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "regeneration consumed the active visit: {body}"
    );

    cleanup_user(&pool, user.user_id).await;
}

#[tokio::test]
async fn passwordless_account_without_linked_google_identity_is_rejected() {
    let Some(pools) = try_test_pools().await else {
        eprintln!("skipping test: DATABASE_URL is unset or the database is unreachable");
        return;
    };
    let pool = pools.setup;
    let runtime_pool = pools.runtime;
    let config = test_config();
    let user = create_user(&pool, &config, None).await;
    let app = test_app(&runtime_pool, config);

    let (status, body) = post(
        &app,
        "/auth/2fa/sensitive/start",
        &user.jwt,
        serde_json::json!({ "action": "access_two_factor_management" }),
    )
    .await;

    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "passwordless bypass: {body}"
    );
    assert_eq!(body["error"]["code"], "validation");
    assert!(
        body["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("provider reauthentication is required")),
        "unexpected passwordless message: {body}"
    );

    let challenge_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::BIGINT FROM sensitive_reauth_challenges \
         WHERE user_id = $1 AND action = 'access_two_factor_management'",
    )
    .bind(user.user_id)
    .fetch_one(&runtime_pool)
    .await
    .expect("count passwordless access challenges");
    assert_eq!(
        challenge_count, 0,
        "passwordless start must not create a bypass row"
    );

    cleanup_user(&pool, user.user_id).await;
}

#[tokio::test]
async fn passwordless_google_linked_account_selects_provider_reauthentication() {
    let Some(pools) = try_test_pools().await else {
        eprintln!("skipping test: DATABASE_URL is unset or the database is unreachable");
        return;
    };
    let pool = pools.setup;
    let runtime_pool = pools.runtime;
    let config = test_config();
    let user = create_user(&pool, &config, None).await;
    let linked_account_id = link_google_account(&pool, user.user_id, "linked-google-subject").await;
    let app = test_app(&runtime_pool, config);

    let (status, body) = post(
        &app,
        "/auth/2fa/sensitive/start",
        &user.jwt,
        serde_json::json!({ "action": "access_two_factor_management" }),
    )
    .await;

    assert_eq!(
        status,
        StatusCode::OK,
        "unexpected provider presentation: {body}"
    );
    assert_eq!(body["data"]["step"], "google");
    assert!(body["data"].get("challenge_id").is_none());

    let challenge_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::BIGINT FROM sensitive_reauth_challenges
         WHERE user_id = $1 AND action = 'access_two_factor_management'",
    )
    .bind(user.user_id)
    .fetch_one(&runtime_pool)
    .await
    .expect("count provider presentation challenges");
    assert_eq!(challenge_count, 0);

    let linked_owner: Uuid = sqlx::query_scalar("SELECT user_id FROM oauth_accounts WHERE id = $1")
        .bind(linked_account_id)
        .fetch_one(&pool)
        .await
        .expect("read linked identity owner");
    assert_eq!(linked_owner, user.user_id);

    cleanup_user(&pool, user.user_id).await;
}

#[tokio::test]
async fn mutation_start_without_active_visit_does_not_create_password_fallback() {
    let Some(pools) = try_test_pools().await else {
        eprintln!("skipping test: DATABASE_URL is unset or the database is unreachable");
        return;
    };
    let pool = pools.setup;
    let runtime_pool = pools.runtime;
    let config = test_config();
    let user = create_user(&pool, &config, Some("VisitRequired123")).await;
    let app = test_app(&runtime_pool, config);

    for action in ["disable_two_factor", "regenerate_recovery_codes"] {
        let (status, body) = post(
            &app,
            "/auth/2fa/sensitive/start",
            &user.jwt,
            serde_json::json!({ "action": action }),
        )
        .await;

        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "password fallback created: {body}"
        );
        assert_eq!(body["error"]["code"], "two_factor_visit_required");
    }

    let challenge_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::BIGINT FROM sensitive_reauth_challenges
         WHERE user_id = $1 AND action IN ('disable_two_factor', 'regenerate_recovery_codes')",
    )
    .bind(user.user_id)
    .fetch_one(&runtime_pool)
    .await
    .expect("count mutation challenges");
    assert_eq!(
        challenge_count, 0,
        "missing visit must not create a fallback challenge"
    );

    cleanup_user(&pool, user.user_id).await;
}
