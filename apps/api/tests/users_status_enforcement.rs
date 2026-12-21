//! Focused integration coverage for the centralized users.status policy.
//!
//! These tests use the real AuthServer router and PostgreSQL rows. They skip
//! when DATABASE_URL is not configured or the development database is not
//! reachable, matching the repository's other focused auth tests.

#[path = "support/auth_closure.rs"]
mod auth_closure;

use auth_closure::{try_pools, TestPools};

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU16, Ordering};

use api::common::crypto::{hash_password, verify_password};
use api::common::email::DynEmailSender;
use api::common::jwt::encode_access_token;
use api::common::tokens::{hash_refresh_token, sha256_hex};
use api::config::AppConfig;
use api::modules::{refresh_tokens, sessions, two_factor};
use api::{build_app, AppState};
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{header, Request, StatusCode};
use axum::Router;
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

static NEXT_PORT: AtomicU16 = AtomicU16::new(45000);

fn next_addr() -> SocketAddr {
    SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(10, 4, 0, 1)),
        NEXT_PORT.fetch_add(1, Ordering::Relaxed),
    )
}

fn test_config() -> AppConfig {
    AppConfig {
        email_provider: "log".into(),
        email_from: "no-reply@example.com".into(),
        google_oauth_enabled: false,
        turnstile_enabled: false,
        ..AppConfig::default()
    }
}

fn test_app(pool: &PgPool, config: AppConfig) -> Router {
    let sender = DynEmailSender::from_config(&config).expect("log email sender");
    build_app(AppState::new(
        config,
        pool.clone(),
        None,
        reqwest::Client::new(),
        sender,
    ))
}

async fn call(
    app: Router,
    method: &str,
    uri: &str,
    access_token: Option<&str>,
    body: Value,
) -> (StatusCode, Value) {
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(access_token) = access_token {
        request = request.header(header::AUTHORIZATION, format!("Bearer {access_token}"));
    }
    let body = if body.is_null() {
        Body::empty()
    } else {
        Body::from(body.to_string())
    };
    let mut request = request.body(body).expect("build request");
    request.extensions_mut().insert(ConnectInfo(next_addr()));

    let response = app.oneshot(request).await.expect("run request");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("read response body");
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, body)
}

async fn insert_user(pool: &PgPool, status: &str, email_verified: bool) -> (Uuid, String, String) {
    let user_id = Uuid::new_v4();
    let email = format!("users-status-{user_id}@example.com");
    let password = format!("StatusTest-{user_id}-Aa1!");
    let password_hash = hash_password(&password).expect("hash test password");
    sqlx::query(
        "INSERT INTO users (id, email, password_hash, status, email_verified_at) \
         VALUES ($1, $2, $3, $4, CASE WHEN $5 THEN NOW() ELSE NULL END)",
    )
    .bind(user_id)
    .bind(&email)
    .bind(password_hash)
    .bind(status)
    .bind(email_verified)
    .execute(pool)
    .await
    .expect("insert status fixture");
    (user_id, email, password)
}

async fn cleanup_user(pool: &PgPool, user_id: Uuid) {
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(user_id)
        .execute(pool)
        .await
        .expect("cleanup status fixture");
}

async fn account_counts(pool: &PgPool, user_id: Uuid) -> (i64, i64, i64, i64) {
    let sessions: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sessions WHERE user_id = $1")
        .bind(user_id)
        .fetch_one(pool)
        .await
        .expect("count sessions");
    let refresh_tokens: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM refresh_tokens r \
         JOIN sessions s ON s.id = r.session_id WHERE s.user_id = $1",
    )
    .bind(user_id)
    .fetch_one(pool)
    .await
    .expect("count refresh tokens");
    let challenges: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM auth_challenges WHERE user_id = $1")
            .bind(user_id)
            .fetch_one(pool)
            .await
            .expect("count login challenges");
    let reset_tokens: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM password_reset_tokens WHERE user_id = $1")
            .bind(user_id)
            .fetch_one(pool)
            .await
            .expect("count reset tokens");
    (sessions, refresh_tokens, challenges, reset_tokens)
}

struct LoginArtifacts {
    access_token: String,
    refresh_token: String,
    session_id: Uuid,
}

async fn login(
    app: &Router,
    email: &str,
    password: &str,
) -> (StatusCode, Value, Option<LoginArtifacts>) {
    let (status, body) = call(
        app.clone(),
        "POST",
        "/auth/login",
        None,
        json!({"email": email, "password": password}),
    )
    .await;
    let artifacts = if status == StatusCode::OK {
        let data = &body["data"];
        Some(LoginArtifacts {
            access_token: data["tokens"]["access_token"]
                .as_str()
                .expect("access token")
                .to_string(),
            refresh_token: data["tokens"]["refresh_token"]
                .as_str()
                .expect("refresh token")
                .to_string(),
            session_id: Uuid::parse_str(data["session"]["id"].as_str().expect("session id"))
                .expect("session UUID"),
        })
    } else {
        None
    };
    (status, body, artifacts)
}

#[tokio::test]
async fn exact_active_status_allows_login_and_every_other_value_fails_closed() {
    let Some(TestPools {
        setup: pool,
        runtime: runtime_pool,
    }) = try_pools(8).await
    else {
        eprintln!("skipping users.status test: DATABASE_URL is unset or unavailable");
        return;
    };

    for status_value in [
        "active",
        "pending_verification",
        "disabled",
        "locked",
        "unknown",
    ] {
        let (user_id, email, password) = insert_user(&pool, status_value, true).await;
        let app = test_app(&runtime_pool, test_config());
        let (status, body, artifacts) = login(&app, &email, &password).await;
        let counts = account_counts(&pool, user_id).await;

        if status_value == "active" {
            assert_eq!(status, StatusCode::OK, "active login body");
            assert!(artifacts.is_some());
            assert_eq!(counts.0, 1, "active login must create one session");
            assert_eq!(counts.1, 1, "active login must create one refresh token");
        } else {
            assert_eq!(status, StatusCode::UNAUTHORIZED, "status={status_value}");
            assert!(body["error"]["message"]
                .as_str()
                .is_some_and(|message| message.contains("invalid credentials")));
            assert!(artifacts.is_none());
            assert_eq!(
                counts,
                (0, 0, 0, 0),
                "status={status_value} created auth state"
            );
        }

        cleanup_user(&pool, user_id).await;
    }
}

#[tokio::test]
async fn status_transition_denies_live_access_refresh_and_sensitive_paths() {
    let Some(TestPools {
        setup: pool,
        runtime: runtime_pool,
    }) = try_pools(8).await
    else {
        eprintln!("skipping users.status test: DATABASE_URL is unset or unavailable");
        return;
    };
    let config = test_config();
    let (user_id, email, password) = insert_user(&pool, "active", true).await;
    let app = test_app(&runtime_pool, config);
    let (status, _body, artifacts) = login(&app, &email, &password).await;
    assert_eq!(status, StatusCode::OK, "login body");
    let artifacts = artifacts.expect("active login artifacts");
    let other_session = sessions::repository::create_session(&runtime_pool, user_id, None, None)
        .await
        .expect("create second session");
    let before = account_counts(&pool, user_id).await;

    let (status, _) = call(
        app.clone(),
        "GET",
        "/auth/me",
        Some(&artifacts.access_token),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Create a real pending sensitive re-authentication challenge while the
    // account is active. After deactivation, neither its password step nor
    // its finalizer may use the previously issued challenge handle.
    let (status, body) = call(
        app.clone(),
        "POST",
        "/auth/2fa/sensitive/start",
        Some(&artifacts.access_token),
        json!({"action":"access_two_factor_management"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "sensitive start body");
    let sensitive_challenge = body["data"]["challenge_id"]
        .as_str()
        .expect("sensitive challenge id")
        .to_string();

    sqlx::query("UPDATE users SET status = 'disabled' WHERE id = $1")
        .bind(user_id)
        .execute(&pool)
        .await
        .expect("deactivate fixture");

    for (method, uri, body) in [
        ("GET", "/auth/me", Value::Null),
        (
            "PATCH",
            "/auth/me",
            json!({"first_name":"Blocked","last_name":"User"}),
        ),
        ("GET", "/auth/sessions", Value::Null),
        ("GET", "/auth/security-events", Value::Null),
        ("GET", "/auth/2fa/status", Value::Null),
        (
            "POST",
            "/auth/2fa/sensitive/start",
            json!({"action":"access_two_factor_management"}),
        ),
        (
            "POST",
            "/auth/2fa/sensitive/password-update/access",
            json!({"challenge_id":null}),
        ),
        (
            "POST",
            "/auth/change-password",
            json!({"current_password":password,"new_password":"NewStatusTest-Aa1!"}),
        ),
        (
            "POST",
            "/auth/2fa/sensitive/password",
            json!({"challenge_id":sensitive_challenge.clone(),"password":password}),
        ),
        (
            "POST",
            "/auth/2fa/sensitive/finalize",
            json!({"challenge_id":sensitive_challenge,"code":"000000"}),
        ),
    ] {
        let (status, body) = call(
            app.clone(),
            method,
            uri,
            Some(&artifacts.access_token),
            body,
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {uri}");
        assert!(!body.to_string().contains("disabled"));
    }

    let sensitive_challenge_id =
        Uuid::parse_str(&sensitive_challenge).expect("sensitive challenge UUID");
    let sensitive_used_at: Option<chrono::DateTime<chrono::Utc>> =
        sqlx::query_scalar("SELECT used_at FROM sensitive_reauth_challenges WHERE id = $1")
            .bind(sensitive_challenge_id)
            .fetch_one(&runtime_pool)
            .await
            .expect("read pending sensitive challenge state");
    assert!(
        sensitive_used_at.is_none(),
        "status loss must not consume the pending sensitive challenge"
    );

    let (status, body) = call(
        app.clone(),
        "POST",
        "/auth/refresh",
        None,
        json!({"refresh_token":artifacts.refresh_token}),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "refresh body");
    assert!(body["error"]["message"]
        .as_str()
        .is_some_and(|message| message.contains("invalid refresh token")));
    let unused: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM refresh_tokens r \
         JOIN sessions s ON s.id = r.session_id \
         WHERE s.user_id = $1 AND r.used_at IS NULL AND r.revoked_at IS NULL",
    )
    .bind(user_id)
    .fetch_one(&pool)
    .await
    .expect("count unrotated refresh token");
    assert_eq!(unused, before.1);

    // Revocation is the explicit status-independent cleanup exception.
    let (status, body) = call(
        app.clone(),
        "DELETE",
        &format!("/auth/sessions/{}", other_session.id),
        Some(&artifacts.access_token),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "revoke body");
    assert!(body["data"]["revoked"] == true, "unexpected response field");

    // Reactivation resumes an unexpired, unrevoked session in the live-only
    // model, so verify it before exercising logout cleanup in a later test.
    sqlx::query("UPDATE users SET status = 'active' WHERE id = $1")
        .bind(user_id)
        .execute(&pool)
        .await
        .expect("reactivate fixture");
    let (status, _body) = call(
        app,
        "GET",
        "/auth/me",
        Some(&artifacts.access_token),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "reactivated /me body");
    let (status, _body) = call(
        test_app(&runtime_pool, test_config()),
        "POST",
        "/auth/refresh",
        None,
        json!({"refresh_token":artifacts.refresh_token}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "reactivated refresh body");

    cleanup_user(&pool, user_id).await;
}

#[tokio::test]
async fn non_active_recovery_proofs_do_not_issue_or_mutate_credentials() {
    let Some(TestPools {
        setup: pool,
        runtime: runtime_pool,
    }) = try_pools(8).await
    else {
        eprintln!("skipping users.status test: DATABASE_URL is unset or unavailable");
        return;
    };
    let (user_id, email, password) = insert_user(&pool, "locked", false).await;
    let challenge = two_factor::repository::create_challenge(
        &runtime_pool,
        user_id,
        "email_verification_login",
        chrono::Utc::now() + chrono::Duration::minutes(15),
    )
    .await
    .expect("create verification challenge");
    api::modules::email_verification::repository::insert_token(
        &runtime_pool,
        user_id,
        &sha256_hex("12345678"),
        1,
    )
    .await
    .expect("create verification token");
    let reset_id: Uuid = sqlx::query_scalar(
        "INSERT INTO password_reset_tokens (user_id, token_hash, expires_at) \
         VALUES ($1, $2, NOW() + INTERVAL '15 minutes') RETURNING id",
    )
    .bind(user_id)
    .bind(sha256_hex("12345678"))
    .fetch_one(&pool)
    .await
    .expect("create reset token");
    let app = test_app(&runtime_pool, test_config());
    let before = account_counts(&pool, user_id).await;

    // Duplicate registration remains the existing neutral response and must
    // not disclose, reactivate, or create auth state for a non-active row.
    let (status, body) = call(
        app.clone(),
        "POST",
        "/auth/register",
        None,
        json!({
            "email": email,
            "password": "StatusDuplicate-Aa1!",
            "first_name": "Duplicate",
            "last_name": "Attempt"
        }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "duplicate registration intake failed"
    );
    let root = body.as_object().expect("registration response object");
    assert_eq!(
        root.len(),
        2,
        "registration response must contain only its envelope"
    );
    assert!(body["status"] == "ok", "unexpected response field");
    let data = body["data"]
        .as_object()
        .expect("registration response data object");
    assert_eq!(
        data.len(),
        1,
        "registration must return only a continuation"
    );
    let continuation_secret = data["continuation_secret"]
        .as_str()
        .expect("registration continuation must be a string");
    assert_eq!(continuation_secret.len(), 64);
    assert!(continuation_secret
        .bytes()
        .all(|byte| byte.is_ascii_hexdigit()));
    assert!(body["data"].get("challenge_token").is_none());
    assert_eq!(account_counts(&pool, user_id).await, before);
    let stored_status: String = sqlx::query_scalar("SELECT status FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_one(&pool)
        .await
        .expect("read duplicate-registration status");
    assert_eq!(stored_status, "locked");

    let (status, body) = call(
        app.clone(),
        "POST",
        "/auth/challenge/status",
        None,
        json!({"challenge_token":challenge.id}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "challenge status body");
    assert!(body["data"]["valid"] == false, "unexpected response field");
    assert!(body["data"].get("email").is_none());

    for (uri, body) in [
        (
            "/auth/email-verification/challenge/resend",
            json!({"challenge_token":challenge.id}),
        ),
        (
            "/auth/email-verification/challenge/verify",
            json!({"challenge_token":challenge.id,"code":"12345678"}),
        ),
    ] {
        let (status, response_body) = call(app.clone(), "POST", uri, None, body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}");
        assert!(!response_body.to_string().contains("locked"));
    }

    let (status, _body) = call(
        app.clone(),
        "POST",
        "/auth/password-reset/request",
        None,
        json!({"email":email}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "reset request body");
    assert_eq!(account_counts(&pool, user_id).await.3, before.3);

    let (status, body) = call(
        app.clone(),
        "POST",
        "/auth/password-reset/verify",
        None,
        json!({"email":email,"code":"12345678"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "reset verify body");
    assert!(body["data"]["valid"] == false, "unexpected response field");

    let (status, _body) = call(
        app,
        "POST",
        "/auth/password-reset/confirm",
        None,
        json!({"email":email,"code":"12345678","new_password":"ChangedStatus-Aa1!"}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "reset confirm body");

    let used_at: Option<chrono::DateTime<chrono::Utc>> =
        sqlx::query_scalar("SELECT used_at FROM password_reset_tokens WHERE id = $1")
            .bind(reset_id)
            .fetch_one(&pool)
            .await
            .expect("read reset token state");
    assert!(
        used_at.is_none(),
        "non-active reset must not consume a token"
    );
    let stored_hash: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_one(&pool)
        .await
        .expect("read password hash");
    assert!(verify_password(&password, &stored_hash).expect("verify unchanged password"));
    let after = account_counts(&pool, user_id).await;
    assert_eq!(after.0, 0, "recovery paths must not issue a session");
    assert_eq!(
        after.2, before.2,
        "verification must not consume the challenge"
    );
    cleanup_user(&pool, user_id).await;
}

#[tokio::test]
async fn user_status_change_does_not_affect_another_user() {
    let Some(TestPools {
        setup: pool,
        runtime: runtime_pool,
    }) = try_pools(8).await
    else {
        eprintln!("skipping users.status test: DATABASE_URL is unset or unavailable");
        return;
    };
    let (user_a, email_a, password_a) = insert_user(&pool, "active", true).await;
    let (user_b, email_b, password_b) = insert_user(&pool, "active", true).await;
    let app = test_app(&runtime_pool, test_config());
    let (status, _, a) = login(&app, &email_a, &password_a).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, b) = login(&app, &email_b, &password_b).await;
    assert_eq!(status, StatusCode::OK);
    let b = b.expect("user B login artifacts");

    sqlx::query("UPDATE users SET status = 'disabled' WHERE id = $1")
        .bind(user_a)
        .execute(&pool)
        .await
        .expect("deactivate user A");

    let a = a.expect("user A login artifacts");
    let (status, _body) = call(
        app.clone(),
        "GET",
        "/auth/me",
        Some(&a.access_token),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "user A /me body");

    let (status, _body) = call(
        app.clone(),
        "GET",
        "/auth/me",
        Some(&b.access_token),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "user B /me body");
    let (status, _body, _) = login(&app, &email_b, &password_b).await;
    assert_eq!(status, StatusCode::OK, "user B relogin body");

    let (status, _body) = call(
        app,
        "POST",
        "/auth/refresh",
        None,
        json!({"refresh_token":b.refresh_token}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "user B refresh body");

    cleanup_user(&pool, user_a).await;
    cleanup_user(&pool, user_b).await;
}

#[tokio::test]
async fn non_active_logout_and_session_revocation_remain_cleanup_only() {
    let Some(TestPools {
        setup: pool,
        runtime: runtime_pool,
    }) = try_pools(8).await
    else {
        eprintln!("skipping users.status test: DATABASE_URL is unset or unavailable");
        return;
    };
    let config = test_config();
    let jwt_secret = config.jwt_access_secret.clone();
    let (user_id, email, password) = insert_user(&pool, "active", true).await;
    let app = test_app(&runtime_pool, config);
    let (status, _body, artifacts) = login(&app, &email, &password).await;
    assert_eq!(status, StatusCode::OK, "login body");
    let artifacts = artifacts.expect("login artifacts");
    let revoke_target = sessions::repository::create_session(&runtime_pool, user_id, None, None)
        .await
        .expect("create revocation target");
    let raw_cleanup_refresh = api::common::tokens::generate_refresh_token();
    let cleanup_refresh = refresh_tokens::repository::create_refresh_token(
        &runtime_pool,
        revoke_target.id,
        &hash_refresh_token(&raw_cleanup_refresh),
        revoke_target.id,
        None,
        30,
    )
    .await
    .expect("create cleanup refresh token");
    let cleanup_access = encode_access_token(&jwt_secret, user_id, artifacts.session_id, 900)
        .expect("encode cleanup access token");

    sqlx::query("UPDATE users SET status = 'locked' WHERE id = $1")
        .bind(user_id)
        .execute(&pool)
        .await
        .expect("deactivate cleanup fixture");

    let (status, body) = call(
        app.clone(),
        "DELETE",
        &format!("/auth/sessions/{}", revoke_target.id),
        Some(&cleanup_access),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "revocation body");
    assert!(body["data"]["revoked"] == true, "unexpected response field");

    let (status, _body) = call(
        app,
        "POST",
        "/auth/logout",
        None,
        json!({"refresh_token":raw_cleanup_refresh}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "logout body");
    let revoked: Option<chrono::DateTime<chrono::Utc>> =
        sqlx::query_scalar("SELECT revoked_at FROM refresh_tokens WHERE id = $1")
            .bind(cleanup_refresh.id)
            .fetch_one(&pool)
            .await
            .expect("read logout token");
    assert!(revoked.is_some());

    cleanup_user(&pool, user_id).await;
}
