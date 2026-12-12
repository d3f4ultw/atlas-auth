//! Regression coverage for the sensitive boundary around changing a TOTP
//! authenticator. Enrollment is intentionally allowed only when TOTP is not
//! active; changing an active authenticator must go through the sensitive
//! re-authentication flow first.

#[path = "support/auth_closure.rs"]
mod auth_closure;

use auth_closure::{try_pools, TestPools};

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use api::common::crypto;
use api::common::email::DynEmailSender;
use api::common::jwt::encode_access_token;
use api::config::AppConfig;
use api::modules::two_factor::service::build_totp;
use api::{build_app, AppState};
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use axum::Router;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use tokio::sync::Barrier;
use totp_rs::Secret;
use tower::ServiceExt;
use uuid::Uuid;

const TEST_TOTP_KEY_HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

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
    jwt: String,
}

async fn create_user(pool: &PgPool, config: &AppConfig, active_secret: Option<&str>) -> TestUser {
    let email = format!("two-factor-security-{}@example.com", Uuid::new_v4());
    let user_id: Uuid = sqlx::query_scalar(
        "INSERT INTO users (email, password_hash, status) \
         VALUES ($1, $2, 'active') RETURNING id",
    )
    .bind(&email)
    .bind("argon2-placeholder")
    .fetch_one(pool)
    .await
    .expect("insert test user");

    if let Some(secret) = active_secret {
        sqlx::query(
            "UPDATE users SET totp_secret_encrypted = $1, totp_enabled_at = NOW() \
             WHERE id = $2",
        )
        .bind(secret)
        .bind(user_id)
        .execute(pool)
        .await
        .expect("enable test TOTP");
    }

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
        jwt,
    }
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
            Body::from(serde_json::to_vec(&value).expect("serialize request body"))
        }
        None => Body::empty(),
    };
    let mut request = builder.body(body).expect("build request");
    request.extensions_mut().insert(ConnectInfo(addr));
    let response = app.oneshot(request).await.expect("router response");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("read response body");
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, body)
}

struct PendingEnrollment {
    secret_bytes: Vec<u8>,
    code: String,
}

#[derive(Debug, PartialEq)]
struct EnrollmentSnapshot {
    totp_secret_encrypted: Option<String>,
    totp_enabled_at: Option<DateTime<Utc>>,
    administrative_security_epoch: i64,
    pending: Option<(String, DateTime<Utc>)>,
    recovery_hashes: Vec<String>,
}

async fn insert_pending_enrollment(
    pool: &PgPool,
    user_id: Uuid,
    config: &AppConfig,
    expires_at: DateTime<Utc>,
) -> PendingEnrollment {
    let key = hex::decode(TEST_TOTP_KEY_HEX).expect("test encryption key");
    let secret = Secret::default();
    let secret_bytes = secret.to_bytes().expect("pending secret bytes");
    let encrypted_secret =
        crypto::totp::encrypt_totp_secret(&key, &secret_bytes).expect("encrypt pending secret");
    let totp = build_totp(
        &secret_bytes,
        &config.totp_issuer,
        "two-factor-security@example.com",
    )
    .expect("build pending TOTP");
    let code = totp.generate_current().expect("generate pending TOTP code");

    sqlx::query(
        "INSERT INTO two_factor_pending (user_id, secret_encrypted, expires_at) \
         VALUES ($1, $2, $3)",
    )
    .bind(user_id)
    .bind(&encrypted_secret)
    .bind(expires_at)
    .execute(pool)
    .await
    .expect("insert pending enrollment");

    PendingEnrollment { secret_bytes, code }
}

fn hash_recovery_code(code: &str) -> String {
    hex::encode(Sha256::digest(code.as_bytes()))
}

async fn insert_recovery_codes(pool: &PgPool, user_id: Uuid, codes: &[&str]) {
    let hashes: Vec<String> = codes.iter().map(|code| hash_recovery_code(code)).collect();
    sqlx::query(
        "INSERT INTO recovery_codes (id, user_id, code_hash) \
         SELECT gen_random_uuid(), $1, h FROM UNNEST($2::text[]) AS h",
    )
    .bind(user_id)
    .bind(&hashes)
    .execute(pool)
    .await
    .expect("insert recovery-code fixture");
}

async fn enrollment_snapshot(pool: &PgPool, user_id: Uuid) -> EnrollmentSnapshot {
    let (totp_secret_encrypted, totp_enabled_at, administrative_security_epoch): (
        Option<String>,
        Option<DateTime<Utc>>,
        i64,
    ) = sqlx::query_as(
        "SELECT totp_secret_encrypted, totp_enabled_at, administrative_security_epoch \
         FROM users WHERE id = $1",
    )
    .bind(user_id)
    .fetch_one(pool)
    .await
    .expect("read TOTP state and administrative security epoch");

    let pending = sqlx::query_as::<_, (String, DateTime<Utc>)>(
        "SELECT secret_encrypted, expires_at FROM two_factor_pending WHERE user_id = $1",
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await
    .expect("read pending enrollment state");

    let recovery_hashes: Vec<String> = sqlx::query_scalar(
        "SELECT code_hash FROM recovery_codes WHERE user_id = $1 ORDER BY code_hash",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await
    .expect("read recovery-code state");

    EnrollmentSnapshot {
        totp_secret_encrypted,
        totp_enabled_at,
        administrative_security_epoch,
        pending,
        recovery_hashes,
    }
}

fn assert_sanitized_internal_error(body: &Value) {
    assert!(
        body["error"]["code"] == "internal",
        "unexpected response field"
    );
    assert!(
        body["error"]["message"] == "An internal error occurred",
        "unexpected response field"
    );
}

struct FailureTrigger {
    table: &'static str,
    trigger_name: String,
    function_name: String,
    sequence_name: String,
}

fn require_isolated_fault_scope() {
    assert!(
        std::env::var("AUTH_CLOSURE_ISOLATED").as_deref() == Ok("1")
            && std::env::var("RBAC_TEST_ISOLATED").as_deref() == Ok("1"),
        "test-only fault injection requires isolated closure mode"
    );
}

async fn create_failure_function(pool: &PgPool, suffix: &str) -> (String, String) {
    require_isolated_fault_scope();
    let function_name = format!("totp_atomicity_fail_{suffix}");
    let sequence_name = format!("totp_atomicity_marker_{suffix}");
    let mut tx = pool.begin().await.expect("begin test fault setup");
    let create_sequence = format!("CREATE SEQUENCE public.\"{sequence_name}\"");
    sqlx::query(&create_sequence)
        .execute(&mut *tx)
        .await
        .expect("create test fault marker");
    let revoke_sequence = format!("REVOKE ALL ON SEQUENCE public.\"{sequence_name}\" FROM PUBLIC");
    sqlx::query(&revoke_sequence)
        .execute(&mut *tx)
        .await
        .expect("restrict test fault marker");
    let sql = format!(
        r#"CREATE FUNCTION public."{function_name}"() RETURNS trigger
           LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $body$
           BEGIN
               PERFORM pg_catalog.nextval('public."{sequence_name}"'::pg_catalog.regclass);
               RAISE EXCEPTION 'test-only TOTP enrollment failure';
           END;
           $body$;"#
    );
    sqlx::query(&sql)
        .execute(&mut *tx)
        .await
        .expect("create test-only failure function");
    let revoke_function =
        format!("REVOKE ALL ON FUNCTION public.\"{function_name}\"() FROM PUBLIC");
    sqlx::query(&revoke_function)
        .execute(&mut *tx)
        .await
        .expect("restrict test-only failure function");
    tx.commit().await.expect("commit test fault setup");
    (function_name, sequence_name)
}

async fn pending_delete_failure_trigger(pool: &PgPool, user_id: Uuid) -> FailureTrigger {
    require_isolated_fault_scope();
    let suffix = Uuid::new_v4().simple().to_string();
    let (function_name, sequence_name) = create_failure_function(pool, &suffix).await;
    let trigger_name = format!("totp_atomicity_pending_{suffix}");
    let sql = format!(
        r#"CREATE TRIGGER "{trigger_name}"
           BEFORE DELETE ON two_factor_pending
           FOR EACH ROW
           WHEN (OLD.user_id = '{user_id}'::uuid)
           EXECUTE FUNCTION "{function_name}"();"#
    );
    sqlx::query(&sql)
        .execute(pool)
        .await
        .expect("create pending-delete failure trigger");

    FailureTrigger {
        table: "two_factor_pending",
        trigger_name,
        function_name,
        sequence_name,
    }
}

async fn recovery_insert_failure_trigger(pool: &PgPool, user_id: Uuid) -> FailureTrigger {
    require_isolated_fault_scope();
    let suffix = Uuid::new_v4().simple().to_string();
    let (function_name, sequence_name) = create_failure_function(pool, &suffix).await;
    let trigger_name = format!("totp_atomicity_recovery_{suffix}");
    let sql = format!(
        r#"CREATE TRIGGER "{trigger_name}"
           BEFORE INSERT ON recovery_codes
           FOR EACH ROW
           WHEN (NEW.user_id = '{user_id}'::uuid)
           EXECUTE FUNCTION "{function_name}"();"#
    );
    sqlx::query(&sql)
        .execute(pool)
        .await
        .expect("create recovery-insert failure trigger");

    FailureTrigger {
        table: "recovery_codes",
        trigger_name,
        function_name,
        sequence_name,
    }
}

async fn staged_enable_failure_trigger(pool: &PgPool, user_id: Uuid) -> FailureTrigger {
    require_isolated_fault_scope();
    let suffix = Uuid::new_v4().simple().to_string();
    let (function_name, sequence_name) = create_failure_function(pool, &suffix).await;
    let trigger_name = format!("totp_atomicity_commit_{suffix}");
    let sql = format!(
        r#"CREATE CONSTRAINT TRIGGER "{trigger_name}"
           AFTER UPDATE ON users
           DEFERRABLE INITIALLY DEFERRED
           FOR EACH ROW
           WHEN (OLD.id = '{user_id}'::uuid
                 AND OLD.totp_enabled_at IS NULL
                 AND NEW.totp_enabled_at IS NOT NULL)
           EXECUTE FUNCTION "{function_name}"();"#
    );
    sqlx::query(&sql)
        .execute(pool)
        .await
        .expect("create staged-enable failure trigger");

    FailureTrigger {
        table: "users",
        trigger_name,
        function_name,
        sequence_name,
    }
}

async fn assert_marker_private(runtime: &PgPool, trigger: &FailureTrigger) {
    require_isolated_fault_scope();
    let function = format!("public.\"{}\"()", trigger.function_name);
    let sequence = format!("public.\"{}\"", trigger.sequence_name);
    let access: (bool, bool) = sqlx::query_as(
        "SELECT has_function_privilege(current_user,$1::regprocedure,'EXECUTE'), \
                has_sequence_privilege(current_user,$2::regclass,'USAGE,SELECT,UPDATE')",
    )
    .bind(function)
    .bind(sequence)
    .fetch_one(runtime)
    .await
    .expect("verify test marker privilege boundary");
    assert!(
        !access.0 && !access.1,
        "runtime can access the fault marker directly"
    );
}

async fn assert_fault_fired(pool: &PgPool, trigger: &FailureTrigger) {
    let sql = format!(
        "SELECT last_value, is_called FROM public.\"{}\"",
        trigger.sequence_name
    );
    let marker: (i64, bool) = sqlx::query_as(&sql)
        .fetch_one(pool)
        .await
        .expect("read test fault marker");
    assert_eq!(
        marker,
        (1, true),
        "expected the designated fault trigger exactly once"
    );
}

async fn drop_failure_trigger(pool: &PgPool, trigger: FailureTrigger) {
    let drop_trigger = format!(
        "DROP TRIGGER IF EXISTS \"{}\" ON {}",
        trigger.trigger_name, trigger.table
    );
    sqlx::query(&drop_trigger)
        .execute(pool)
        .await
        .expect("drop test-only failure trigger");

    let drop_function = format!("DROP FUNCTION IF EXISTS \"{}\"()", trigger.function_name);
    sqlx::query(&drop_function)
        .execute(pool)
        .await
        .expect("drop test-only failure function");
    let drop_sequence = format!("DROP SEQUENCE public.\"{}\"", trigger.sequence_name);
    sqlx::query(&drop_sequence)
        .execute(pool)
        .await
        .expect("drop test fault marker");
}

fn test_addr() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 77, 0, 1)), 47001)
}

fn test_addr_with_last_octet(last_octet: u8) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 77, 1, last_octet)), 47001)
}

const DISABLE_TEST_PASSWORD: &str = "synthetic-disable-test-password";
const DISABLE_TEST_RECOVERY_CODE: &str = "RECOVERY01";

#[derive(Debug, PartialEq)]
struct DisableSnapshot {
    factor: EnrollmentSnapshot,
    recovery_usage: Vec<(Uuid, Option<DateTime<Utc>>)>,
}

async fn create_disable_fixture(pool: &PgPool, config: &AppConfig) -> (TestUser, String, Vec<u8>) {
    let user = create_user(pool, config, None).await;
    let email: String = sqlx::query_scalar("SELECT email FROM users WHERE id = $1")
        .bind(user.user_id)
        .fetch_one(pool)
        .await
        .expect("read synthetic disable-test email");
    let password_hash =
        crypto::hash_password(DISABLE_TEST_PASSWORD).expect("hash synthetic local password");
    let key = hex::decode(TEST_TOTP_KEY_HEX).expect("test encryption key");
    let secret_bytes = Secret::default()
        .to_bytes()
        .expect("generate synthetic active TOTP secret");
    let encrypted_secret = crypto::totp::encrypt_totp_secret(&key, &secret_bytes)
        .expect("encrypt synthetic active TOTP secret");

    sqlx::query(
        "UPDATE users SET password_hash = $1, totp_secret_encrypted = $2, \
         totp_enabled_at = NOW() WHERE id = $3",
    )
    .bind(password_hash)
    .bind(encrypted_secret)
    .bind(user.user_id)
    .execute(pool)
    .await
    .expect("configure active TOTP and local password");
    insert_recovery_codes(pool, user.user_id, &[DISABLE_TEST_RECOVERY_CODE]).await;

    (user, email, secret_bytes)
}

fn test_app_state(pool: &PgPool, config: AppConfig) -> AppState {
    let sender = DynEmailSender::from_config(&config).expect("log sender");
    AppState::new(config, pool.clone(), None, reqwest::Client::new(), sender)
}

fn assert_sensitive_step(status: StatusCode, body: &Value, expected_step: &str) {
    assert_eq!(status, StatusCode::OK, "sensitive re-auth request failed");
    assert_eq!(body["status"], "ok", "unexpected success envelope");
    assert_eq!(body["data"]["step"], expected_step, "unexpected flow step");
}

fn sensitive_challenge_id(body: &Value) -> Uuid {
    body["data"]["challenge_id"]
        .as_str()
        .expect("sensitive challenge id")
        .parse()
        .expect("valid sensitive challenge id")
}

async fn start_management_access_challenge(app: &Router, user: &TestUser) -> Uuid {
    let (status, body) = post(
        app.clone(),
        "/auth/2fa/sensitive/start",
        &user.jwt,
        test_addr(),
        Some(serde_json::json!({
            "action": "access_two_factor_management",
        })),
    )
    .await;
    assert_sensitive_step(status, &body, "password");
    sensitive_challenge_id(&body)
}

async fn open_management_visit(app: &Router, user: &TestUser) -> Uuid {
    let challenge_id = start_management_access_challenge(app, user).await;
    let (status, body) = post(
        app.clone(),
        "/auth/2fa/sensitive/password",
        &user.jwt,
        test_addr_with_last_octet(40),
        Some(serde_json::json!({
            "challenge_id": challenge_id,
            "password": DISABLE_TEST_PASSWORD,
        })),
    )
    .await;
    assert_sensitive_step(status, &body, "access");
    challenge_id
}

async fn start_disable_challenge(app: &Router, user: &TestUser, access_grant_id: Uuid) -> Uuid {
    let (status, body) = post(
        app.clone(),
        "/auth/2fa/sensitive/start",
        &user.jwt,
        test_addr(),
        Some(serde_json::json!({
            "action": "disable_two_factor",
            "access_grant_id": access_grant_id,
        })),
    )
    .await;
    assert_sensitive_step(status, &body, "factor");
    sensitive_challenge_id(&body)
}

async fn disable_snapshot(pool: &PgPool, user_id: Uuid) -> DisableSnapshot {
    let factor = enrollment_snapshot(pool, user_id).await;
    let recovery_usage: Vec<(Uuid, Option<DateTime<Utc>>)> =
        sqlx::query_as("SELECT id, used_at FROM recovery_codes WHERE user_id = $1 ORDER BY id")
            .bind(user_id)
            .fetch_all(pool)
            .await
            .expect("read recovery-code usage state");

    DisableSnapshot {
        factor,
        recovery_usage,
    }
}

#[tokio::test]
async fn enabled_totp_cannot_start_a_replacement_enrollment() {
    let Some(TestPools {
        setup: pool,
        runtime: runtime_pool,
    }) = try_pools(5).await
    else {
        eprintln!("skipping test: DATABASE_URL is unset or the database is unreachable");
        return;
    };
    let config = test_config();
    let user = create_user(&pool, &config, Some("existing-encrypted-secret")).await;
    let app = test_app(&runtime_pool, config);

    let (status, body) = post(app, "/auth/2fa/enroll", &user.jwt, test_addr(), None).await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "unexpected response");
    assert!(
        body["error"]["code"] == "validation",
        "unexpected response field"
    );

    let pending_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*)::BIGINT FROM two_factor_pending WHERE user_id = $1")
            .bind(user.user_id)
            .fetch_one(&pool)
            .await
            .expect("count pending enrollments");
    assert_eq!(
        pending_count, 0,
        "active TOTP must not gain a pending replacement"
    );

    cleanup_user(&pool, user.user_id).await;
}

#[tokio::test]
async fn enabled_totp_cannot_confirm_a_stale_pending_replacement() {
    let Some(TestPools {
        setup: pool,
        runtime: runtime_pool,
    }) = try_pools(5).await
    else {
        eprintln!("skipping test: DATABASE_URL is unset or the database is unreachable");
        return;
    };
    let config = test_config();
    let key = hex::decode(TEST_TOTP_KEY_HEX).expect("test encryption key");
    let active_secret = Secret::default();
    let active_bytes = active_secret.to_bytes().expect("active secret bytes");
    let pending_secret = Secret::default();
    let pending_bytes = pending_secret.to_bytes().expect("pending secret bytes");
    let active_encrypted =
        crypto::totp::encrypt_totp_secret(&key, &active_bytes).expect("encrypt active secret");
    let pending_encrypted =
        crypto::totp::encrypt_totp_secret(&key, &pending_bytes).expect("encrypt pending secret");
    let user = create_user(&pool, &config, Some(&active_encrypted)).await;

    sqlx::query(
        "INSERT INTO two_factor_pending (user_id, secret_encrypted, expires_at) \
         VALUES ($1, $2, NOW() + INTERVAL '10 minutes')",
    )
    .bind(user.user_id)
    .bind(&pending_encrypted)
    .execute(&pool)
    .await
    .expect("insert stale pending enrollment");

    let totp = build_totp(
        &pending_bytes,
        &config.totp_issuer,
        "two-factor-security@example.com",
    )
    .expect("build pending TOTP");
    let code = totp.generate_current().expect("generate pending TOTP code");
    let app = test_app(&runtime_pool, config);

    let (status, body) = post(
        app,
        "/auth/2fa/confirm",
        &user.jwt,
        test_addr(),
        Some(serde_json::json!({ "code": code })),
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "unexpected response");
    assert!(
        body["error"]["code"] == "validation",
        "unexpected response field"
    );

    let persisted_secret: String =
        sqlx::query_scalar("SELECT totp_secret_encrypted FROM users WHERE id = $1")
            .bind(user.user_id)
            .fetch_one(&pool)
            .await
            .expect("read active TOTP secret");
    assert!(
        persisted_secret == active_encrypted,
        "stored TOTP secret changed unexpectedly"
    );

    cleanup_user(&pool, user.user_id).await;
}

#[tokio::test]
async fn finalize_cannot_skip_password_for_a_password_backed_challenge() {
    let Some(TestPools {
        setup: pool,
        runtime: runtime_pool,
    }) = try_pools(5).await
    else {
        eprintln!("skipping test: DATABASE_URL is unset or the database is unreachable");
        return;
    };
    let config = test_config();
    let key = hex::decode(TEST_TOTP_KEY_HEX).expect("test encryption key");
    let secret = Secret::default();
    let secret_bytes = secret.to_bytes().expect("secret bytes");
    let encrypted =
        crypto::totp::encrypt_totp_secret(&key, &secret_bytes).expect("encrypt TOTP secret");
    let user = create_user(&pool, &config, Some(&encrypted)).await;
    let challenge_id: Uuid = sqlx::query_scalar(
        "INSERT INTO sensitive_reauth_challenges \
         (user_id, session_id, action, password_required, expires_at) \
         VALUES ($1, $2, 'disable_two_factor', TRUE, NOW() + INTERVAL '5 minutes') \
         RETURNING id",
    )
    .bind(user.user_id)
    .bind(user.session_id)
    .fetch_one(&runtime_pool)
    .await
    .expect("insert password-backed challenge");

    let totp = build_totp(
        &secret_bytes,
        &config.totp_issuer,
        "two-factor-security@example.com",
    )
    .expect("build TOTP");
    let code = totp.generate_current().expect("generate valid TOTP code");
    let app = test_app(&runtime_pool, config);

    let (status, body) = post(
        app,
        "/auth/2fa/sensitive/finalize",
        &user.jwt,
        test_addr(),
        Some(serde_json::json!({
            "challenge_id": challenge_id,
            "code": code,
        })),
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "unexpected response");
    assert!(
        body["error"]["code"] == "validation",
        "unexpected response field"
    );
    assert!(
        body["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("password verification is required")),
        "unexpected step-order error"
    );

    let (failed_attempts, used): (i32, bool) = sqlx::query_as(
        "SELECT failed_attempts, used_at IS NOT NULL \
         FROM sensitive_reauth_challenges WHERE id = $1",
    )
    .bind(challenge_id)
    .fetch_one(&runtime_pool)
    .await
    .expect("read challenge state");
    let enabled: bool =
        sqlx::query_scalar("SELECT totp_enabled_at IS NOT NULL FROM users WHERE id = $1")
            .bind(user.user_id)
            .fetch_one(&pool)
            .await
            .expect("read TOTP state");
    assert!(enabled, "a skipped password attempt must not disable TOTP");
    assert_eq!(
        failed_attempts, 0,
        "step-order rejection is not a factor failure"
    );
    assert!(!used, "step-order rejection must not consume the challenge");

    cleanup_user(&pool, user.user_id).await;
}

#[tokio::test]
async fn valid_enrollment_creates_coherent_state_and_matching_recovery_hashes() {
    let Some(TestPools {
        setup: pool,
        runtime: runtime_pool,
    }) = try_pools(5).await
    else {
        eprintln!("skipping test: DATABASE_URL is unset or the database is unreachable");
        return;
    };
    let config = test_config();
    let user = create_user(&pool, &config, None).await;
    insert_recovery_codes(&pool, user.user_id, &["OLDRECOV01", "OLDRECOV02"]).await;
    let pending = insert_pending_enrollment(
        &pool,
        user.user_id,
        &config,
        Utc::now() + ChronoDuration::minutes(10),
    )
    .await;
    let app = test_app(&runtime_pool, config);

    let (status, body) = post(
        app,
        "/auth/2fa/confirm",
        &user.jwt,
        test_addr(),
        Some(serde_json::json!({ "code": pending.code })),
    )
    .await;

    assert_eq!(status, StatusCode::OK, "unexpected response");
    let returned_codes: Vec<String> = body["data"]["recovery_codes"]
        .as_array()
        .expect("recovery codes response")
        .iter()
        .map(|code| code.as_str().expect("raw recovery code").to_string())
        .collect();
    assert_eq!(returned_codes.len(), 8);

    let snapshot = enrollment_snapshot(&pool, user.user_id).await;
    assert!(snapshot.totp_enabled_at.is_some());
    assert!(snapshot.pending.is_none());
    assert_eq!(snapshot.recovery_hashes.len(), 8);
    assert!(snapshot
        .recovery_hashes
        .iter()
        .all(|hash| hash.len() == 64 && hash.chars().all(|c| c.is_ascii_hexdigit())));

    let persisted_secret = snapshot
        .totp_secret_encrypted
        .as_deref()
        .expect("persisted TOTP secret");
    let key = hex::decode(TEST_TOTP_KEY_HEX).expect("test encryption key");
    let decrypted = crypto::totp::decrypt_totp_secret(&key, persisted_secret)
        .expect("decrypt persisted TOTP secret");
    assert!(
        decrypted == pending.secret_bytes,
        "stored TOTP secret does not match enrollment"
    );

    let mut expected_hashes: Vec<String> = returned_codes
        .iter()
        .map(|code| hash_recovery_code(code))
        .collect();
    expected_hashes.sort();
    assert!(
        snapshot.recovery_hashes == expected_hashes,
        "stored recovery hashes do not match"
    );

    cleanup_user(&pool, user.user_id).await;
}

#[tokio::test]
async fn wrong_otp_leaves_pending_enrollment_and_recovery_state_intact() {
    let Some(TestPools {
        setup: pool,
        runtime: runtime_pool,
    }) = try_pools(5).await
    else {
        eprintln!("skipping test: DATABASE_URL is unset or the database is unreachable");
        return;
    };
    let config = test_config();
    let user = create_user(&pool, &config, None).await;
    insert_recovery_codes(&pool, user.user_id, &["OLDRECOV01", "OLDRECOV02"]).await;
    let pending = insert_pending_enrollment(
        &pool,
        user.user_id,
        &config,
        Utc::now() + ChronoDuration::minutes(10),
    )
    .await;
    let before = enrollment_snapshot(&pool, user.user_id).await;
    let mut wrong_code = pending.code.clone();
    let last = wrong_code.pop().expect("TOTP code digit");
    wrong_code.push(if last == '0' { '1' } else { '0' });
    let app = test_app(&runtime_pool, config);

    let (status, body) = post(
        app,
        "/auth/2fa/confirm",
        &user.jwt,
        test_addr(),
        Some(serde_json::json!({ "code": wrong_code })),
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "unexpected response");
    assert!(
        body["error"]["code"] == "validation",
        "unexpected response field"
    );
    assert!(
        body["error"]["message"] == "validation error: invalid TOTP code",
        "unexpected response field"
    );
    assert!(
        enrollment_snapshot(&pool, user.user_id).await == before,
        "enrollment state changed unexpectedly"
    );

    // The existing failure audit event is intentionally best-effort and is
    // not part of the enrollment-state snapshot above.
    cleanup_user(&pool, user.user_id).await;
}

#[tokio::test]
async fn missing_and_expired_pending_enrollment_fail_without_mutation() {
    let Some(TestPools {
        setup: pool,
        runtime: runtime_pool,
    }) = try_pools(5).await
    else {
        eprintln!("skipping test: DATABASE_URL is unset or the database is unreachable");
        return;
    };
    let config = test_config();
    let user = create_user(&pool, &config, None).await;
    let before_missing = enrollment_snapshot(&pool, user.user_id).await;
    let app = test_app(&runtime_pool, config.clone());

    let (missing_status, missing_body) = post(
        app.clone(),
        "/auth/2fa/confirm",
        &user.jwt,
        test_addr(),
        Some(serde_json::json!({ "code": "000000" })),
    )
    .await;
    assert_eq!(missing_status, StatusCode::BAD_REQUEST);
    assert!(
        missing_body["error"]["code"] == "validation",
        "unexpected response field"
    );
    assert!(
        enrollment_snapshot(&pool, user.user_id).await == before_missing,
        "enrollment state changed unexpectedly"
    );

    let expired = insert_pending_enrollment(
        &pool,
        user.user_id,
        &config,
        Utc::now() - ChronoDuration::seconds(1),
    )
    .await;
    let before_expired = enrollment_snapshot(&pool, user.user_id).await;
    let (expired_status, expired_body) = post(
        app,
        "/auth/2fa/confirm",
        &user.jwt,
        test_addr(),
        Some(serde_json::json!({ "code": expired.code })),
    )
    .await;
    assert_eq!(expired_status, StatusCode::BAD_REQUEST);
    assert!(
        expired_body["error"]["code"] == "validation",
        "unexpected response field"
    );
    assert!(
        enrollment_snapshot(&pool, user.user_id).await == before_expired,
        "enrollment state changed unexpectedly"
    );

    cleanup_user(&pool, user.user_id).await;
}

#[tokio::test]
async fn already_enabled_account_keeps_existing_recovery_state() {
    let Some(TestPools {
        setup: pool,
        runtime: runtime_pool,
    }) = try_pools(5).await
    else {
        eprintln!("skipping test: DATABASE_URL is unset or the database is unreachable");
        return;
    };
    let config = test_config();
    let user = create_user(&pool, &config, Some("existing-encrypted-secret")).await;
    insert_recovery_codes(&pool, user.user_id, &["OLDRECOV01", "OLDRECOV02"]).await;
    let pending = insert_pending_enrollment(
        &pool,
        user.user_id,
        &config,
        Utc::now() + ChronoDuration::minutes(10),
    )
    .await;
    let before = enrollment_snapshot(&pool, user.user_id).await;
    let app = test_app(&runtime_pool, config);

    let (status, body) = post(
        app,
        "/auth/2fa/confirm",
        &user.jwt,
        test_addr(),
        Some(serde_json::json!({ "code": pending.code })),
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "unexpected response");
    assert!(
        body["error"]["code"] == "validation",
        "unexpected response field"
    );
    assert!(body["error"]["message"]
        .as_str()
        .is_some_and(|message| message.contains("already enabled")));
    assert!(
        enrollment_snapshot(&pool, user.user_id).await == before,
        "enrollment state changed unexpectedly"
    );

    cleanup_user(&pool, user.user_id).await;
}

#[tokio::test]
async fn non_active_account_cannot_finalize_pending_enrollment() {
    let Some(TestPools {
        setup: pool,
        runtime: runtime_pool,
    }) = try_pools(5).await
    else {
        eprintln!("skipping test: DATABASE_URL is unset or the database is unreachable");
        return;
    };
    let config = test_config();
    let user = create_user(&pool, &config, None).await;
    let pending = insert_pending_enrollment(
        &pool,
        user.user_id,
        &config,
        Utc::now() + ChronoDuration::minutes(10),
    )
    .await;
    sqlx::query("UPDATE users SET status = 'disabled' WHERE id = $1")
        .bind(user.user_id)
        .execute(&pool)
        .await
        .expect("disable fixture user");
    let before = enrollment_snapshot(&pool, user.user_id).await;
    let app = test_app(&runtime_pool, config);

    let (status, body) = post(
        app,
        "/auth/2fa/confirm",
        &user.jwt,
        test_addr(),
        Some(serde_json::json!({ "code": pending.code })),
    )
    .await;

    assert_eq!(status, StatusCode::UNAUTHORIZED, "unexpected response");
    assert!(
        body["error"]["code"] == "validation",
        "unexpected response field"
    );
    assert!(
        enrollment_snapshot(&pool, user.user_id).await == before,
        "enrollment state changed unexpectedly"
    );

    cleanup_user(&pool, user.user_id).await;
}

#[tokio::test]
async fn concurrent_confirmations_have_one_success_and_one_validation_failure() {
    let Some(TestPools {
        setup: pool,
        runtime: runtime_pool,
    }) = try_pools(5).await
    else {
        eprintln!("skipping test: DATABASE_URL is unset or the database is unreachable");
        return;
    };
    let config = test_config();
    let user = create_user(&pool, &config, None).await;
    let pending = insert_pending_enrollment(
        &pool,
        user.user_id,
        &config,
        Utc::now() + ChronoDuration::minutes(10),
    )
    .await;
    let app = test_app(&runtime_pool, config);

    // Hold the same user row that confirm locks. Both requests are released
    // from a barrier while this transaction still owns the row lock, so the
    // first request must complete its transaction before the second can
    // authorize its final state.
    let mut gate = pool.begin().await.expect("begin user-row lock gate");
    sqlx::query("SELECT id FROM users WHERE id = $1 FOR UPDATE")
        .bind(user.user_id)
        .fetch_one(&mut *gate)
        .await
        .expect("lock fixture user for concurrency gate");

    let barrier = Arc::new(Barrier::new(3));
    let barrier_a = Arc::clone(&barrier);
    let barrier_b = Arc::clone(&barrier);
    let app_a = app.clone();
    let app_b = app;
    let jwt_a = user.jwt.clone();
    let jwt_b = user.jwt.clone();
    let code_a = pending.code.clone();
    let code_b = pending.code.clone();

    let request_a = tokio::spawn(async move {
        barrier_a.wait().await;
        post(
            app_a,
            "/auth/2fa/confirm",
            &jwt_a,
            test_addr(),
            Some(serde_json::json!({ "code": code_a })),
        )
        .await
    });
    let request_b = tokio::spawn(async move {
        barrier_b.wait().await;
        post(
            app_b,
            "/auth/2fa/confirm",
            &jwt_b,
            test_addr(),
            Some(serde_json::json!({ "code": code_b })),
        )
        .await
    });

    barrier.wait().await;
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    gate.commit().await.expect("release user-row lock gate");

    let (status_a, _body_a) = request_a.await.expect("join confirmation A");
    let (status_b, _body_b) = request_b.await.expect("join confirmation B");
    let statuses = [status_a, status_b];
    assert_eq!(
        statuses
            .iter()
            .filter(|status| **status == StatusCode::OK)
            .count(),
        1,
        "responses: concurrent responses"
    );
    assert_eq!(
        statuses
            .iter()
            .filter(|status| **status == StatusCode::BAD_REQUEST)
            .count(),
        1,
        "responses: concurrent responses"
    );

    let snapshot = enrollment_snapshot(&pool, user.user_id).await;
    assert!(snapshot.totp_enabled_at.is_some());
    assert!(snapshot.pending.is_none());
    assert_eq!(snapshot.recovery_hashes.len(), 8);
    cleanup_user(&pool, user.user_id).await;
}

#[tokio::test]
async fn late_failure_after_staged_totp_enable_rolls_back_everything() {
    require_isolated_fault_scope();
    let Some(TestPools {
        setup: pool,
        runtime: runtime_pool,
    }) = try_pools(5).await
    else {
        eprintln!("skipping test: DATABASE_URL is unset or the database is unreachable");
        return;
    };
    let config = test_config();
    let user = create_user(&pool, &config, None).await;
    insert_recovery_codes(&pool, user.user_id, &["OLDRECOV01", "OLDRECOV02"]).await;
    let pending = insert_pending_enrollment(
        &pool,
        user.user_id,
        &config,
        Utc::now() + ChronoDuration::minutes(10),
    )
    .await;
    let before = enrollment_snapshot(&pool, user.user_id).await;
    assert_eq!(before.administrative_security_epoch, 0);
    let trigger = staged_enable_failure_trigger(&pool, user.user_id).await;
    assert_marker_private(&runtime_pool, &trigger).await;
    let app = test_app(&runtime_pool, config);

    let (status, body) = post(
        app,
        "/auth/2fa/confirm",
        &user.jwt,
        test_addr(),
        Some(serde_json::json!({ "code": pending.code })),
    )
    .await;
    assert_fault_fired(&pool, &trigger).await;
    drop_failure_trigger(&pool, trigger).await;

    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "response");
    assert_sanitized_internal_error(&body);
    assert!(
        enrollment_snapshot(&pool, user.user_id).await == before,
        "enrollment state changed unexpectedly"
    );
    cleanup_user(&pool, user.user_id).await;
}

#[tokio::test]
async fn pending_delete_failure_rolls_back_staged_totp_enable() {
    require_isolated_fault_scope();
    let Some(TestPools {
        setup: pool,
        runtime: runtime_pool,
    }) = try_pools(5).await
    else {
        eprintln!("skipping test: DATABASE_URL is unset or the database is unreachable");
        return;
    };
    let config = test_config();
    let user = create_user(&pool, &config, None).await;
    insert_recovery_codes(&pool, user.user_id, &["OLDRECOV01", "OLDRECOV02"]).await;
    let pending = insert_pending_enrollment(
        &pool,
        user.user_id,
        &config,
        Utc::now() + ChronoDuration::minutes(10),
    )
    .await;
    let before = enrollment_snapshot(&pool, user.user_id).await;
    let trigger = pending_delete_failure_trigger(&pool, user.user_id).await;
    assert_marker_private(&runtime_pool, &trigger).await;
    let app = test_app(&runtime_pool, config);

    let (status, body) = post(
        app,
        "/auth/2fa/confirm",
        &user.jwt,
        test_addr(),
        Some(serde_json::json!({ "code": pending.code })),
    )
    .await;
    assert_fault_fired(&pool, &trigger).await;
    drop_failure_trigger(&pool, trigger).await;

    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "response");
    assert_sanitized_internal_error(&body);
    assert!(
        enrollment_snapshot(&pool, user.user_id).await == before,
        "enrollment state changed unexpectedly"
    );
    cleanup_user(&pool, user.user_id).await;
}

#[tokio::test]
async fn recovery_insert_failure_rolls_back_totp_and_pending_cleanup() {
    require_isolated_fault_scope();
    let Some(TestPools {
        setup: pool,
        runtime: runtime_pool,
    }) = try_pools(5).await
    else {
        eprintln!("skipping test: DATABASE_URL is unset or the database is unreachable");
        return;
    };
    let config = test_config();
    let user = create_user(&pool, &config, None).await;
    insert_recovery_codes(&pool, user.user_id, &["OLDRECOV01", "OLDRECOV02"]).await;
    let pending = insert_pending_enrollment(
        &pool,
        user.user_id,
        &config,
        Utc::now() + ChronoDuration::minutes(10),
    )
    .await;
    let before = enrollment_snapshot(&pool, user.user_id).await;
    let trigger = recovery_insert_failure_trigger(&pool, user.user_id).await;
    assert_marker_private(&runtime_pool, &trigger).await;
    let app = test_app(&runtime_pool, config);

    let (status, body) = post(
        app,
        "/auth/2fa/confirm",
        &user.jwt,
        test_addr(),
        Some(serde_json::json!({ "code": pending.code })),
    )
    .await;
    assert_fault_fired(&pool, &trigger).await;
    drop_failure_trigger(&pool, trigger).await;

    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "response");
    assert_sanitized_internal_error(&body);
    assert!(
        enrollment_snapshot(&pool, user.user_id).await == before,
        "enrollment state changed unexpectedly"
    );
    cleanup_user(&pool, user.user_id).await;
}

#[tokio::test]
async fn enrollment_for_user_a_leaves_user_b_unchanged() {
    let Some(TestPools {
        setup: pool,
        runtime: runtime_pool,
    }) = try_pools(5).await
    else {
        eprintln!("skipping test: DATABASE_URL is unset or the database is unreachable");
        return;
    };
    let config = test_config();
    let user_a = create_user(&pool, &config, None).await;
    let user_b = create_user(&pool, &config, None).await;
    let pending_a = insert_pending_enrollment(
        &pool,
        user_a.user_id,
        &config,
        Utc::now() + ChronoDuration::minutes(10),
    )
    .await;
    insert_pending_enrollment(
        &pool,
        user_b.user_id,
        &config,
        Utc::now() + ChronoDuration::minutes(10),
    )
    .await;
    insert_recovery_codes(&pool, user_b.user_id, &["OLDRECOV01"]).await;
    let user_b_before = enrollment_snapshot(&pool, user_b.user_id).await;
    let app = test_app(&runtime_pool, config);

    let (status, _body) = post(
        app,
        "/auth/2fa/confirm",
        &user_a.jwt,
        test_addr(),
        Some(serde_json::json!({ "code": pending_a.code })),
    )
    .await;

    assert_eq!(status, StatusCode::OK, "unexpected response");
    assert!(
        enrollment_snapshot(&pool, user_b.user_id).await == user_b_before,
        "enrollment state changed unexpectedly"
    );
    let user_a_after = enrollment_snapshot(&pool, user_a.user_id).await;
    assert!(user_a_after.totp_enabled_at.is_some());
    assert!(user_a_after.pending.is_none());
    assert_eq!(user_a_after.recovery_hashes.len(), 8);

    cleanup_user(&pool, user_a.user_id).await;
    cleanup_user(&pool, user_b.user_id).await;
}

#[tokio::test]
async fn disable_invalid_factor_proof_allows_five_failures_then_rate_limits() {
    let Some(TestPools {
        setup: pool,
        runtime: runtime_pool,
    }) = try_pools(5).await
    else {
        eprintln!("skipping test: DATABASE_URL is unset or the database is unreachable");
        return;
    };
    let config = test_config();
    let (user, email, secret_bytes) = create_disable_fixture(&pool, &config).await;
    let totp = build_totp(&secret_bytes, &config.totp_issuer, &email).expect("build active TOTP");
    let app = build_app(test_app_state(&runtime_pool, config));
    let access_grant_id = open_management_visit(&app, &user).await;
    let before = disable_snapshot(&pool, user.user_id).await;
    let mut challenge_ids = Vec::new();

    for attempt in 1_u8..=5 {
        let challenge_id = start_disable_challenge(&app, &user, access_grant_id).await;
        assert!(
            !challenge_ids.contains(&challenge_id),
            "disable challenge was not fresh"
        );
        challenge_ids.push(challenge_id);
        let mut invalid_code = totp.generate_current().expect("generate active TOTP code");
        let last_digit = invalid_code.pop().expect("TOTP code digit");
        invalid_code.push(if last_digit == '0' { '1' } else { '0' });
        let (status, body) = post(
            app.clone(),
            "/auth/2fa/sensitive/finalize",
            &user.jwt,
            test_addr_with_last_octet(100 + attempt),
            Some(serde_json::json!({
                "challenge_id": challenge_id,
                "code": invalid_code,
            })),
        )
        .await;
        assert!(
            status == StatusCode::BAD_REQUEST && body["error"]["code"] == "validation",
            "invalid-factor attempt {attempt} should be rejected as validation"
        );
    }

    let sixth_challenge_id = start_disable_challenge(&app, &user, access_grant_id).await;
    assert!(
        !challenge_ids.contains(&sixth_challenge_id),
        "sixth disable challenge was not fresh"
    );
    let mut invalid_code = totp.generate_current().expect("generate active TOTP code");
    let last_digit = invalid_code.pop().expect("TOTP code digit");
    invalid_code.push(if last_digit == '0' { '1' } else { '0' });
    let (sixth_status, sixth_body) = post(
        app,
        "/auth/2fa/sensitive/finalize",
        &user.jwt,
        test_addr_with_last_octet(106),
        Some(serde_json::json!({
            "challenge_id": sixth_challenge_id,
            "code": invalid_code,
        })),
    )
    .await;
    assert_eq!(
        sixth_status,
        StatusCode::TOO_MANY_REQUESTS,
        "sixth invalid-factor attempt should be rate limited"
    );
    assert_eq!(sixth_body["error"]["code"], "rate_limited");
    assert!(
        disable_snapshot(&pool, user.user_id).await == before,
        "factor or recovery state changed after invalid-factor attempts"
    );

    cleanup_user(&pool, user.user_id).await;
}

#[tokio::test]
async fn disable_incorrect_local_password_allows_five_failures_then_rate_limits() {
    let Some(TestPools {
        setup: pool,
        runtime: runtime_pool,
    }) = try_pools(5).await
    else {
        eprintln!("skipping test: DATABASE_URL is unset or the database is unreachable");
        return;
    };
    let config = test_config();
    let (user, _email, _secret_bytes) = create_disable_fixture(&pool, &config).await;
    let app = build_app(test_app_state(&runtime_pool, config));
    let before = disable_snapshot(&pool, user.user_id).await;
    let mut challenge_ids = Vec::new();

    for attempt in 1_u8..=5 {
        let challenge_id = start_management_access_challenge(&app, &user).await;
        assert!(
            !challenge_ids.contains(&challenge_id),
            "management access challenge was not fresh"
        );
        challenge_ids.push(challenge_id);
        let (status, body) = post(
            app.clone(),
            "/auth/2fa/sensitive/password",
            &user.jwt,
            test_addr_with_last_octet(100 + attempt),
            Some(serde_json::json!({
                "challenge_id": challenge_id,
                "password": "synthetic-wrong-local-password",
            })),
        )
        .await;
        assert!(
            status == StatusCode::BAD_REQUEST && body["error"]["code"] == "validation",
            "incorrect-password attempt {attempt} should be rejected as validation"
        );
    }

    let sixth_challenge_id = start_management_access_challenge(&app, &user).await;
    assert!(
        !challenge_ids.contains(&sixth_challenge_id),
        "sixth management access challenge was not fresh"
    );
    let (sixth_status, sixth_body) = post(
        app,
        "/auth/2fa/sensitive/password",
        &user.jwt,
        test_addr_with_last_octet(106),
        Some(serde_json::json!({
            "challenge_id": sixth_challenge_id,
            "password": "synthetic-wrong-local-password",
        })),
    )
    .await;
    assert_eq!(
        sixth_status,
        StatusCode::TOO_MANY_REQUESTS,
        "sixth incorrect-password attempt should be rate limited"
    );
    assert_eq!(sixth_body["error"]["code"], "rate_limited");
    assert!(
        disable_snapshot(&pool, user.user_id).await == before,
        "factor or recovery state changed after incorrect-password attempts"
    );

    cleanup_user(&pool, user.user_id).await;
}
