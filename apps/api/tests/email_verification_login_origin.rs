use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

#[path = "support/auth_closure.rs"]
mod auth_closure;

use api::common::crypto::hash_password;
use api::common::email::DynEmailSender;
use api::common::tokens::sha256_hex;
use api::config::AppConfig;
use api::{build_app, AppState};
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use axum::Router;
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

const LOGIN_URI: &str = "/auth/login";
const CHALLENGE_VERIFY_URI: &str = "/auth/email-verification/challenge/verify";
const CHALLENGE_RESEND_URI: &str = "/auth/email-verification/challenge/resend";

static NEXT_IP_OCTET: AtomicU32 = AtomicU32::new(1);

struct TestContext {
    pool: PgPool,
    app: Router,
    user_id: Uuid,
    email: String,
    addr: SocketAddr,
}

async fn try_test_pools() -> Option<auth_closure::TestPools> {
    if let Some(pools) = auth_closure::try_pools(5).await {
        return Some(pools);
    }

    dotenvy::dotenv().ok();
    let database_url = std::env::var("DATABASE_URL").ok()?;
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(5)
        .acquire_timeout(Duration::from_secs(3))
        .connect(&database_url)
        .await
        .ok()?;
    sqlx::query("SELECT 1").execute(&pool).await.ok()?;
    Some(auth_closure::TestPools {
        setup: pool.clone(),
        runtime: pool,
    })
}

impl TestContext {
    async fn setup() -> Option<Self> {
        let pools = try_test_pools().await?;
        let setup_pool = pools.setup;
        let runtime_pool = pools.runtime;

        let config = AppConfig {
            email_provider: "log".to_string(),
            email_from: "no-reply@example.com".to_string(),
            ..AppConfig::default()
        };
        let sender = DynEmailSender::from_config(&config).expect("log sender");
        let email = format!("test-{}@example.com", Uuid::new_v4());
        let password_hash = hash_password("Password123").expect("hash password");
        let user_id = sqlx::query_scalar(
            "INSERT INTO users (email, password_hash, status) \
             VALUES ($1, $2, 'active') RETURNING id",
        )
        .bind(&email)
        .bind(password_hash)
        .fetch_one(&setup_pool)
        .await
        .expect("insert unverified user");
        let app = build_app(AppState::new(
            config,
            runtime_pool,
            None,
            reqwest::Client::new(),
            sender,
        ));
        let octet = u8::try_from(NEXT_IP_OCTET.fetch_add(1, Ordering::SeqCst))
            .expect("test IP octet must fit in u8");
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 2, 0, octet)), 42000);

        Some(Self {
            pool: setup_pool,
            app,
            user_id,
            email,
            addr,
        })
    }

    async fn post(&self, uri: &str, body: Value) -> (StatusCode, Value) {
        let mut request = Request::builder()
            .method("POST")
            .uri(uri)
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&body).expect("serialize request body"),
            ))
            .expect("build request");
        request.extensions_mut().insert(ConnectInfo(self.addr));
        let response = self
            .app
            .clone()
            .oneshot(request)
            .await
            .expect("router response");
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .expect("read response body");
        let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, body)
    }

    async fn login_challenge(&self) -> (StatusCode, Value) {
        self.post(
            LOGIN_URI,
            json!({ "email": self.email, "password": "Password123" }),
        )
        .await
    }

    async fn cleanup(self) {
        sqlx::query("DELETE FROM security_events WHERE user_id = $1")
            .bind(self.user_id)
            .execute(&self.pool)
            .await
            .expect("cleanup security events");
        sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(self.user_id)
            .execute(&self.pool)
            .await
            .expect("cleanup user");
    }
}

fn challenge_id(body: &Value) -> Uuid {
    Uuid::parse_str(
        body["data"]["challenge_token"]
            .as_str()
            .expect("challenge token string"),
    )
    .expect("challenge token uuid")
}

#[tokio::test]
async fn login_origin_challenge_reaches_verification_gate() {
    // Given: login produced its origin-specific challenge and a matching active code.
    let Some(context) = TestContext::setup().await else {
        eprintln!("skipping test: DATABASE_URL is unset or the database is unreachable");
        return;
    };
    let (login_status, login_body) = context.login_challenge().await;
    assert_eq!(login_status, StatusCode::OK, "body: {login_body}");
    assert_eq!(
        login_body["data"]["challenge_type"],
        "email_verification_login"
    );
    let challenge_id = challenge_id(&login_body);
    sqlx::query(
        "INSERT INTO email_verification_tokens (user_id, token_hash, expires_at) \
         VALUES ($1, $2, NOW() + INTERVAL '15 minutes')",
    )
    .bind(context.user_id)
    .bind(sha256_hex("LOGIN001"))
    .execute(&context.pool)
    .await
    .expect("insert login verification token");

    // When: the login-origin challenge is verified with the matching code.
    let (status, body) = context
        .post(
            CHALLENGE_VERIFY_URI,
            json!({ "challenge_token": challenge_id, "code": "LOGIN001" }),
        )
        .await;

    // Then: the shared verification gate accepts the login origin.
    assert_eq!(status, StatusCode::OK, "body: {body}");
    assert!(body["data"]["tokens"]["access_token"].is_string());
    context.cleanup().await;
}

#[tokio::test]
async fn login_origin_allows_three_sends_then_account_limit_wins() {
    // Given: a login-origin challenge with no automatic delivery.
    let Some(context) = TestContext::setup().await else {
        eprintln!("skipping test: DATABASE_URL is unset or the database is unreachable");
        return;
    };
    let (login_status, login_body) = context.login_challenge().await;
    assert_eq!(login_status, StatusCode::OK, "body: {login_body}");
    let challenge_id = challenge_id(&login_body);
    sqlx::query(
        "UPDATE auth_challenges SET created_at = NOW() - INTERVAL '14 minutes' WHERE id = $1",
    )
    .bind(challenge_id)
    .execute(&context.pool)
    .await
    .expect("backdate login challenge");

    // When: three sends occur beyond cooldown but inside the account window, then a fourth is attempted.
    let mut successful_responses = Vec::new();
    for _ in 0..3 {
        successful_responses.push(
            context
                .post(
                    CHALLENGE_RESEND_URI,
                    json!({ "challenge_token": challenge_id }),
                )
                .await,
        );
        sqlx::query(
            "UPDATE email_verification_tokens SET created_at = NOW() - INTERVAL '4 minutes' \
             WHERE user_id = $1 AND used_at IS NULL",
        )
        .bind(context.user_id)
        .execute(&context.pool)
        .await
        .expect("age active token beyond cooldown");
    }
    let (boundary_status, boundary_body) = context
        .post(
            CHALLENGE_RESEND_URI,
            json!({ "challenge_token": challenge_id }),
        )
        .await;

    // Then: all three deliveries succeed and the preserved account limit rejects the boundary.
    assert!(successful_responses
        .iter()
        .all(|(status, body)| *status == StatusCode::OK && body["status"] == "ok"));
    assert_eq!(boundary_status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        boundary_body["error"]["code"],
        "account_resend_limit_reached"
    );
    let token_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM email_verification_tokens WHERE user_id = $1")
            .bind(context.user_id)
            .fetch_one(&context.pool)
            .await
            .expect("count retained deliveries");
    assert_eq!(token_count, 3);
    context.cleanup().await;
}

#[tokio::test]
async fn challenge_resend_rejects_unrelated_type() {
    // Given: an unrelated live challenge for an unverified local account.
    let Some(context) = TestContext::setup().await else {
        eprintln!("skipping test: DATABASE_URL is unset or the database is unreachable");
        return;
    };
    let challenge_id: Uuid = sqlx::query_scalar(
        "INSERT INTO auth_challenges (id, user_id, challenge_type, expires_at) \
         VALUES ($1, $2, 'totp', NOW() + INTERVAL '15 minutes') RETURNING id",
    )
    .bind(Uuid::new_v4())
    .bind(context.user_id)
    .fetch_one(&context.pool)
    .await
    .expect("insert unrelated challenge");

    // When: the unrelated challenge reaches the resend endpoint.
    let (status, body) = context
        .post(
            CHALLENGE_RESEND_URI,
            json!({ "challenge_token": challenge_id }),
        )
        .await;

    // Then: the strict shared gate preserves the existing validation error.
    assert_eq!(status, StatusCode::BAD_REQUEST, "body: {body}");
    assert_eq!(body["error"]["code"], "validation");
    assert!(body["error"]["message"]
        .as_str()
        .is_some_and(|message| message.contains("challenge not found")));
    context.cleanup().await;
}
