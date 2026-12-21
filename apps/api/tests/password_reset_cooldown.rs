//! Integration coverage for password-reset cooldown and rolling-window policy.
//!
//! These tests use the real Axum router and PostgreSQL
//! Explicit isolated execution requires validated PostgreSQL 19 identities
//! Optional execution returns early when DATABASE_URL is unavailable
//! Time-sensitive fixtures use SQL intervals rather than waiting for cooldowns
// allow: SIZE_OK — this user-mandated single integration target owns the complete
// real-router/PostgreSQL cooldown QA matrix; splitting it would violate the
// explicit two-file deliverable constraint.

#[path = "support/auth_closure.rs"]
mod auth_closure;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use api::common::email::DynEmailSender;
use api::common::tokens::sha256_hex;
use api::config::{AppConfig, SmtpTlsMode};
use api::modules::password_reset::repository;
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

const REQUEST_URI: &str = "/auth/password-reset/request";
const GENERIC_MESSAGE: &str = "If an account with that email exists, a reset code has been sent.";

static NEXT_IP_OCTET: AtomicU32 = AtomicU32::new(1);

fn next_addr() -> SocketAddr {
    let n = NEXT_IP_OCTET.fetch_add(1, Ordering::SeqCst);
    SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(10, 2, 0, n as u8)),
        42000 + n as u16,
    )
}

fn database_url() -> Option<String> {
    dotenvy::dotenv().ok();
    std::env::var("DATABASE_URL").ok()
}

async fn try_pool() -> Option<PgPool> {
    if std::env::var("AUTH_CLOSURE_ISOLATED").as_deref() == Ok("1") {
        let pools = validated_isolated_pools().await;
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

async fn validated_isolated_pools() -> auth_closure::TestPools {
    assert_eq!(std::env::var("AUTH_CLOSURE_ISOLATED").as_deref(), Ok("1"));
    assert_eq!(std::env::var("RBAC_TEST_ISOLATED").as_deref(), Ok("1"));
    let pools = auth_closure::try_pools(5)
        .await
        .expect("isolated setup and restricted runtime identities are required");
    let version: i32 = sqlx::query_scalar("SELECT current_setting('server_version_num')::integer")
        .fetch_one(&pools.runtime)
        .await
        .expect("inspect isolated PostgreSQL version");
    assert!((190000..200000).contains(&version));
    let owner_safe: bool = sqlx::query_scalar(
        "SELECT NOT (rolcanlogin OR rolsuper OR rolcreatedb OR rolcreaterole \
         OR rolreplication OR rolbypassrls) FROM pg_catalog.pg_roles WHERE rolname=current_user",
    )
    .fetch_one(&pools.setup)
    .await
    .expect("inspect isolated owner role");
    assert!(
        owner_safe,
        "fault setup requires a restricted NOLOGIN owner"
    );
    pools
}

async fn setup_pool(runtime: &PgPool) -> PgPool {
    let pools = validated_isolated_pools().await;
    let identity_sql = "SELECT current_database()::text, session_user::text, current_user::text, \
                        inet_server_addr()::text, inet_server_port()";
    let actual: (String, String, String, String, i32) = sqlx::query_as(identity_sql)
        .fetch_one(runtime)
        .await
        .expect("read existing runtime database identity");
    let expected: (String, String, String, String, i32) = sqlx::query_as(identity_sql)
        .fetch_one(&pools.runtime)
        .await
        .expect("read verified runtime database identity");
    assert_eq!(
        actual, expected,
        "fault target differs from verified isolated runtime"
    );
    pools.runtime.close().await;
    pools.setup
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

struct TestUser {
    id: Uuid,
    email: String,
}

struct TokenSeed<'a> {
    code: &'a str,
    age: &'a str,
}

struct TestTrigger {
    table: &'static str,
    trigger_name: String,
    function_name: String,
    marker_name: Option<String>,
}

async fn create_local_user(pool: &PgPool) -> TestUser {
    let email = format!("password-reset-{}@example.com", Uuid::new_v4());
    let id = sqlx::query_scalar(
        "INSERT INTO users (email, password_hash, status) \
         VALUES ($1, $2, 'active') RETURNING id",
    )
    .bind(&email)
    .bind("argon2-password-reset-test")
    .fetch_one(pool)
    .await
    .expect("insert local-password test user");
    TestUser { id, email }
}

async fn create_google_only_user(pool: &PgPool) -> TestUser {
    let email = format!("password-reset-google-{}@example.com", Uuid::new_v4());
    let id = sqlx::query_scalar(
        "INSERT INTO users (email, password_hash, status) \
         VALUES ($1, NULL, 'active') RETURNING id",
    )
    .bind(&email)
    .fetch_one(pool)
    .await
    .expect("insert Google-only test user");
    TestUser { id, email }
}

async fn cleanup_user(pool: &PgPool, user_id: Uuid) {
    let isolated_setup_pool = if std::env::var("AUTH_CLOSURE_ISOLATED").as_deref() == Ok("1") {
        Some(setup_pool(pool).await)
    } else {
        None
    };
    let cleanup_pool = isolated_setup_pool.as_ref().unwrap_or(pool);
    sqlx::query("DELETE FROM security_events WHERE user_id = $1")
        .bind(user_id)
        .execute(cleanup_pool)
        .await
        .expect("cleanup password-reset security events");
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(user_id)
        .execute(cleanup_pool)
        .await
        .expect("cleanup password-reset test user");
    if let Some(setup) = isolated_setup_pool {
        setup.close().await;
    }
}

fn log_config() -> AppConfig {
    AppConfig {
        email_provider: "log".to_string(),
        email_from: "no-reply@example.com".to_string(),
        ..AppConfig::default()
    }
}

fn smtp_failure_config() -> AppConfig {
    AppConfig {
        email_provider: "smtp".to_string(),
        email_from: "no-reply@example.com".to_string(),
        smtp_host: "127.0.0.1".to_string(),
        smtp_port: 1,
        smtp_tls_mode: SmtpTlsMode::Starttls,
        ..AppConfig::default()
    }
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

async fn post_reset(app: Router, email: &str, addr: SocketAddr) -> (StatusCode, Value) {
    let mut request = Request::builder()
        .method("POST")
        .uri(REQUEST_URI)
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::to_vec(&json!({ "email": email })).expect("serialize reset request"),
        ))
        .expect("build reset request");
    request.extensions_mut().insert(ConnectInfo(addr));
    let response = app
        .oneshot(request)
        .await
        .expect("password-reset router oneshot");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("read reset response");
    (
        status,
        serde_json::from_slice(&bytes).expect("parse reset response"),
    )
}

fn assert_generic_response(status: StatusCode, body: Value) {
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        json!({ "status": "ok", "data": { "message": GENERIC_MESSAGE } })
    );
}

async fn token_count(pool: &PgPool, user_id: Uuid) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM password_reset_tokens WHERE user_id = $1")
        .bind(user_id)
        .fetch_one(pool)
        .await
        .expect("count password-reset tokens")
}

async fn request_event_count(pool: &PgPool, user_id: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM security_events \
         WHERE user_id = $1 AND event_type = 'auth.password_reset.request'",
    )
    .bind(user_id)
    .fetch_one(pool)
    .await
    .expect("count password-reset request events")
}

async fn request_event_count_by_ip(pool: &PgPool, ip: IpAddr) -> i64 {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM security_events \
         WHERE ip_address = $1::inet AND event_type = 'auth.password_reset.request'",
    )
    .bind(ip.to_string())
    .fetch_one(pool)
    .await
    .expect("count password-reset request events by IP")
}

async fn cycle_count(pool: &PgPool, user_id: Uuid) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM password_reset_cycles WHERE user_id = $1")
        .bind(user_id)
        .fetch_one(pool)
        .await
        .expect("count password-reset cycles")
}

async fn session_count(pool: &PgPool, user_id: Uuid) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM sessions WHERE user_id = $1")
        .bind(user_id)
        .fetch_one(pool)
        .await
        .expect("count sessions")
}

async fn email_verification_token_count(pool: &PgPool, user_id: Uuid) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM email_verification_tokens WHERE user_id = $1")
        .bind(user_id)
        .fetch_one(pool)
        .await
        .expect("count email-verification tokens")
}

async fn auth_challenge_count(pool: &PgPool, user_id: Uuid) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM auth_challenges WHERE user_id = $1")
        .bind(user_id)
        .fetch_one(pool)
        .await
        .expect("count auth challenges")
}

async fn insert_token_returning_id(pool: &PgPool, user_id: Uuid, seed: TokenSeed<'_>) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO password_reset_tokens \
         (user_id, token_hash, expires_at, created_at) \
         VALUES ($1, $2, NOW() + INTERVAL '30 minutes', NOW() - $3::interval) \
         RETURNING id",
    )
    .bind(user_id)
    .bind(sha256_hex(seed.code))
    .bind(seed.age)
    .fetch_one(pool)
    .await
    .expect("insert password-reset token fixture")
}

async fn insert_token(pool: &PgPool, user_id: Uuid, seed: TokenSeed<'_>) {
    let _ = insert_token_returning_id(pool, user_id, seed).await;
}

async fn insert_expired_token(pool: &PgPool, user_id: Uuid, code: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO password_reset_tokens \
         (user_id, token_hash, expires_at, created_at) \
         VALUES ($1, $2, NOW() - INTERVAL '1 minute', NOW() - INTERVAL '2 minutes') \
         RETURNING id",
    )
    .bind(user_id)
    .bind(sha256_hex(code))
    .fetch_one(pool)
    .await
    .expect("insert expired password-reset token fixture")
}

async fn token_used_at(pool: &PgPool, token_id: Uuid) -> Option<DateTime<Utc>> {
    sqlx::query_scalar("SELECT used_at FROM password_reset_tokens WHERE id = $1")
        .bind(token_id)
        .fetch_one(pool)
        .await
        .expect("read password-reset token used_at")
}

async fn password_hash(pool: &PgPool, user_id: Uuid) -> String {
    sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_one(pool)
        .await
        .expect("read password hash")
}

async fn insert_session_with_refresh(pool: &PgPool, user_id: Uuid) -> (Uuid, Uuid) {
    let session_id = sqlx::query_scalar(
        "INSERT INTO sessions (user_id, expires_at) \
         VALUES ($1, NOW() + INTERVAL '1 day') \
         RETURNING id",
    )
    .bind(user_id)
    .fetch_one(pool)
    .await
    .expect("insert session fixture");
    let refresh_token_id = sqlx::query_scalar(
        "INSERT INTO refresh_tokens \
         (session_id, token_hash, token_family_id, expires_at) \
         VALUES ($1, $2, $3, NOW() + INTERVAL '1 day') \
         RETURNING id",
    )
    .bind(session_id)
    .bind(format!("password-reset-refresh-{}", Uuid::new_v4()))
    .bind(Uuid::new_v4())
    .fetch_one(pool)
    .await
    .expect("insert refresh-token fixture");
    (session_id, refresh_token_id)
}

async fn session_revoked_at(pool: &PgPool, session_id: Uuid) -> Option<DateTime<Utc>> {
    sqlx::query_scalar("SELECT revoked_at FROM sessions WHERE id = $1")
        .bind(session_id)
        .fetch_one(pool)
        .await
        .expect("read session revoked_at")
}

async fn refresh_token_revoked_at(pool: &PgPool, token_id: Uuid) -> Option<DateTime<Utc>> {
    sqlx::query_scalar("SELECT revoked_at FROM refresh_tokens WHERE id = $1")
        .bind(token_id)
        .fetch_one(pool)
        .await
        .expect("read refresh-token revoked_at")
}

async fn install_test_trigger(
    pool: &PgPool,
    table: &'static str,
    column: &'static str,
    when: String,
    function_body: &str,
) -> TestTrigger {
    let setup = setup_pool(pool).await;
    let mut transaction = setup.begin().await.expect("begin isolated fault setup");
    let suffix = Uuid::new_v4().simple().to_string();
    let trigger_name = format!("password_reset_test_trigger_{suffix}");
    let function_name = format!("password_reset_test_function_{suffix}");
    let function_sql = format!(
        "CREATE FUNCTION public.{function_name}() RETURNS trigger \
         LANGUAGE plpgsql AS $password_reset_test$ \
         {function_body} \
         $password_reset_test$",
    );
    sqlx::query(&function_sql)
        .execute(&mut *transaction)
        .await
        .expect("create password-reset test trigger function");
    let trigger_sql = format!(
        "CREATE TRIGGER {trigger_name} \
         BEFORE UPDATE OF {column} ON {table} \
         FOR EACH ROW WHEN ({when}) \
         EXECUTE FUNCTION public.{function_name}()",
    );
    sqlx::query(&trigger_sql)
        .execute(&mut *transaction)
        .await
        .expect("create password-reset test trigger");
    transaction
        .commit()
        .await
        .expect("commit isolated fault setup");
    setup.close().await;
    TestTrigger {
        table,
        trigger_name,
        function_name,
        marker_name: None,
    }
}

async fn remove_test_trigger(pool: &PgPool, trigger: TestTrigger) {
    let setup = setup_pool(pool).await;
    let drop_trigger = format!(
        "DROP TRIGGER IF EXISTS {} ON {}",
        trigger.trigger_name, trigger.table
    );
    let drop_function = format!("DROP FUNCTION IF EXISTS public.{}()", trigger.function_name);

    for attempt in 0..20 {
        let mut connection = setup
            .acquire()
            .await
            .expect("acquire connection to drop password-reset test trigger");
        sqlx::query("SET lock_timeout = '100ms'")
            .execute(&mut *connection)
            .await
            .expect("set test trigger drop lock timeout");
        let drop_result = sqlx::query(&drop_trigger).execute(&mut *connection).await;
        let _ = sqlx::query("SET lock_timeout = '0'")
            .execute(&mut *connection)
            .await;
        match drop_result {
            Ok(_) => {
                sqlx::query(&drop_function)
                    .execute(&mut *connection)
                    .await
                    .expect("drop password-reset test trigger function");
                if let Some(marker_name) = &trigger.marker_name {
                    let drop_marker = format!("DROP SEQUENCE public.{marker_name}");
                    sqlx::query(&drop_marker)
                        .execute(&mut *connection)
                        .await
                        .expect("drop password-reset test fault marker");
                }
                drop(connection);
                setup.close().await;
                return;
            }
            Err(err) if attempt < 19 => {
                drop(connection);
                tokio::time::sleep(Duration::from_millis(50)).await;
                eprintln!("retrying test trigger cleanup after database lock: {err}");
            }
            Err(err) => panic!("drop password-reset test trigger: {err}"),
        }
    }
}

async fn install_token_failure_trigger(pool: &PgPool, token_id: Uuid) -> TestTrigger {
    install_test_trigger(
        pool,
        "password_reset_tokens",
        "used_at",
        format!("OLD.id = '{token_id}'::uuid AND NEW.used_at IS NOT NULL"),
        "BEGIN RAISE EXCEPTION 'password-reset token consume test failure'; RETURN NEW; END;",
    )
    .await
}

async fn install_password_update_failure_trigger(pool: &PgPool, user_id: Uuid) -> TestTrigger {
    install_test_trigger(
        pool,
        "users",
        "password_hash",
        format!(
            "OLD.id = '{user_id}'::uuid AND NEW.password_hash IS DISTINCT FROM OLD.password_hash"
        ),
        "BEGIN RAISE EXCEPTION 'password-reset password update test failure'; RETURN NEW; END;",
    )
    .await
}

async fn install_session_revocation_failure_trigger(pool: &PgPool, user_id: Uuid) -> TestTrigger {
    let marker_name = format!("password_reset_fault_marker_{}", Uuid::new_v4().simple());
    let setup = setup_pool(pool).await;
    sqlx::query(&format!("CREATE SEQUENCE public.{marker_name}"))
        .execute(&setup)
        .await
        .expect("create isolated reset fault marker");
    sqlx::query(&format!(
        "REVOKE ALL ON SEQUENCE public.{marker_name} FROM PUBLIC"
    ))
    .execute(&setup)
    .await
    .expect("restrict isolated reset fault marker");
    setup.close().await;
    let body = format!(
        "BEGIN PERFORM pg_catalog.nextval('public.{marker_name}'::pg_catalog.regclass); \
         RAISE EXCEPTION 'password-reset session revocation test failure'; RETURN NEW; END;"
    );
    let mut trigger = install_test_trigger(
        pool,
        "sessions",
        "revoked_at",
        format!(
            "OLD.user_id = '{user_id}'::uuid AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at"
        ),
        &body,
    )
    .await;
    let setup = setup_pool(pool).await;
    sqlx::query(&format!(
        "ALTER FUNCTION public.{}() SECURITY DEFINER",
        trigger.function_name
    ))
    .execute(&setup)
    .await
    .expect("authorize only the isolated fault trigger to use its marker");
    sqlx::query(&format!(
        "ALTER FUNCTION public.{}() SET search_path = pg_catalog, pg_temp",
        trigger.function_name
    ))
    .execute(&setup)
    .await
    .expect("restrict isolated fault function search path");
    sqlx::query(&format!(
        "REVOKE ALL ON FUNCTION public.{}() FROM PUBLIC",
        trigger.function_name
    ))
    .execute(&setup)
    .await
    .expect("restrict isolated fault function");
    setup.close().await;
    let private: (bool, bool) = sqlx::query_as(
        "SELECT has_function_privilege(current_user,$1::regprocedure,'EXECUTE'), \
         has_sequence_privilege(current_user,$2::regclass,'USAGE,SELECT,UPDATE')",
    )
    .bind(format!("public.{}()", trigger.function_name))
    .bind(format!("public.{marker_name}"))
    .fetch_one(pool)
    .await
    .expect("check isolated fault marker privileges");
    assert_eq!(private, (false, false));
    trigger.marker_name = Some(marker_name);
    trigger
}

async fn assert_reset_fault_fired(pool: &PgPool, trigger: &TestTrigger) {
    let marker = trigger.marker_name.as_deref().expect("reset fault marker");
    let setup = setup_pool(pool).await;
    let values: (i64, bool) = sqlx::query_as(&format!(
        "SELECT last_value, is_called FROM public.{marker}"
    ))
    .fetch_one(&setup)
    .await
    .expect("read isolated reset fault marker");
    setup.close().await;
    assert_eq!(
        values,
        (1, true),
        "expected the designated reset fault exactly once"
    );
}

async fn install_refresh_revocation_failure_trigger(
    pool: &PgPool,
    refresh_token_id: Uuid,
) -> TestTrigger {
    install_test_trigger(
        pool,
        "refresh_tokens",
        "revoked_at",
        format!(
            "OLD.id = '{refresh_token_id}'::uuid AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at"
        ),
        "BEGIN RAISE EXCEPTION 'password-reset refresh revocation test failure'; RETURN NEW; END;",
    )
    .await
}

async fn wait_for_concurrent_reset_lock_waiters(pool: &PgPool) -> bool {
    for _ in 0..200 {
        let waiting_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM pg_stat_activity \
             WHERE wait_event_type = 'Lock' \
               AND (query ILIKE 'UPDATE password_reset_tokens SET used_at%' \
                    OR query ILIKE 'SELECT id, email, email_verified_at, password_hash%')",
        )
        .fetch_one(pool)
        .await
        .expect("inspect password-reset lock waiters");
        if waiting_count >= 2 {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    false
}

async fn seed_cycle(pool: &PgPool, user_id: Uuid, confirmed_delivery_count: i32) {
    sqlx::query(
        "INSERT INTO password_reset_cycles (user_id, confirmed_delivery_count) \
         VALUES ($1, $2)",
    )
    .bind(user_id)
    .bind(confirmed_delivery_count)
    .execute(pool)
    .await
    .expect("seed password_reset_cycles");
}

async fn read_cycle(pool: &PgPool, user_id: Uuid) -> (i32, Option<DateTime<Utc>>) {
    sqlx::query_as(
        "SELECT confirmed_delivery_count, locked_until \
         FROM password_reset_cycles WHERE user_id = $1",
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await
    .expect("read password_reset_cycles")
    .unwrap_or((0, None))
}

async fn reservation_count(pool: &PgPool, user_id: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM password_reset_delivery_reservations WHERE user_id = $1",
    )
    .bind(user_id)
    .fetch_one(pool)
    .await
    .expect("count delivery reservations")
}

#[tokio::test]
async fn first_delivery_returns_generic_200_and_retains_one_unused_row() {
    // Given: a fresh local-password user and a real log sender.
    let pool = require_pool!();
    let user = create_local_user(&pool).await;
    let config = log_config();
    let sender = DynEmailSender::from_config(&config).expect("log sender");

    // When: the public password-reset request is submitted, with recency bounds
    // captured around the operation. created_at is PostgreSQL NOW() at transaction
    // start, so it must fall inside this window; the previous assertion sampled
    // Utc::now() long after the insert and was load-dependent.
    let before_request = Utc::now();
    let result = post_reset(test_app(&pool, config, sender), &user.email, next_addr()).await;
    let after_request = Utc::now();
    let row: (DateTime<Utc>, Option<DateTime<Utc>>) =
        sqlx::query_as("SELECT created_at, used_at FROM password_reset_tokens WHERE user_id = $1")
            .bind(user.id)
            .fetch_one(&pool)
            .await
            .expect("fetch first password-reset row");
    let count = token_count(&pool, user.id).await;
    let (cycle_count, locked_until) = read_cycle(&pool, user.id).await;
    let reservations = reservation_count(&pool, user.id).await;
    cleanup_user(&pool, user.id).await;

    // Then: the exact generic envelope accompanies one fresh unused row.
    assert_generic_response(result.0, result.1);
    assert_eq!(count, 1);
    // created_at was written by PostgreSQL during the request window. PostgreSQL stores
    // this timestamp with sub-second precision; the 1s tolerance exists only to absorb
    // possible clock skew between the application process and the PostgreSQL server,
    // plus minimal scheduling delay around the request boundaries. It is NOT a widened
    // recency window — a stale leftover row (minutes/hours old) still fails the lower bound.
    let created_at = row.0;
    assert!(
        created_at >= before_request - ChronoDuration::seconds(1),
        "created_at {created_at} predates the request window ({before_request})"
    );
    assert!(
        created_at <= after_request + ChronoDuration::seconds(1),
        "created_at {created_at} is later than the request window ({after_request})"
    );
    assert!(row.1.is_none());
    // Cycle authority confirms one delivered send, no lock, no pending reservation.
    assert_eq!(cycle_count, 1);
    assert!(locked_until.is_none());
    assert_eq!(reservations, 0);
}

#[tokio::test]
async fn immediate_second_request_is_generic_without_row_or_security_event() {
    // Given: a delivered reset and its single request security event.
    let pool = require_pool!();
    let user = create_local_user(&pool).await;
    let config = log_config();
    let sender = DynEmailSender::from_config(&config).expect("log sender");
    let app = test_app(&pool, config, sender);
    let addr = next_addr();
    let first = post_reset(app.clone(), &user.email, addr).await;
    let events_after_first = request_event_count(&pool, user.id).await;

    // When: the same user requests immediately again.
    let second = post_reset(app, &user.email, addr).await;
    let count = token_count(&pool, user.id).await;
    let events_after_second = request_event_count(&pool, user.id).await;
    cleanup_user(&pool, user.id).await;

    // Then: cooldown silently returns the same response without downstream work.
    assert_generic_response(first.0, first.1);
    assert_generic_response(second.0, second.1);
    assert_eq!(count, 1);
    assert_eq!(events_after_first, 1);
    assert_eq!(events_after_second, events_after_first);
}

#[tokio::test]
async fn request_after_180_seconds_succeeds_without_sleeping() {
    // Given: one retained token whose created_at is 181 seconds old.
    let pool = require_pool!();
    let user = create_local_user(&pool).await;
    insert_token(
        &pool,
        user.id,
        TokenSeed {
            code: "COOLDOWN181",
            age: "181 seconds",
        },
    )
    .await;
    let config = log_config();
    let sender = DynEmailSender::from_config(&config).expect("log sender");

    // When: a new request is made against the backdated fixture.
    let result = post_reset(test_app(&pool, config, sender), &user.email, next_addr()).await;
    let count = token_count(&pool, user.id).await;
    cleanup_user(&pool, user.id).await;

    // Then: the cooldown has elapsed deterministically and the retained count is two.
    assert_generic_response(result.0, result.1);
    assert_eq!(count, 2);
}

#[tokio::test]
async fn smtp_failure_deletes_inserted_row_and_log_retry_succeeds() {
    // Given: a real SmtpSender pointed at an unreachable local port.
    let pool = require_pool!();
    let user = create_local_user(&pool).await;
    let failure_config = smtp_failure_config();
    let failure_sender = DynEmailSender::from_config(&failure_config).expect("smtp sender");

    // When: SMTP fails after PostgreSQL insertion, then the request is retried with log delivery.
    let failed = post_reset(
        test_app(&pool, failure_config, failure_sender),
        &user.email,
        next_addr(),
    )
    .await;
    let after_failure_count = token_count(&pool, user.id).await;
    let after_failure_reservations = reservation_count(&pool, user.id).await;
    let (cycle_after_failure, _) = read_cycle(&pool, user.id).await;
    let retry_config = log_config();
    let retry_sender = DynEmailSender::from_config(&retry_config).expect("log sender");
    let retry = post_reset(
        test_app(&pool, retry_config, retry_sender),
        &user.email,
        next_addr(),
    )
    .await;
    let after_retry_count = token_count(&pool, user.id).await;
    let (cycle_after_retry, lock_after_retry) = read_cycle(&pool, user.id).await;
    let after_retry_reservations = reservation_count(&pool, user.id).await;
    cleanup_user(&pool, user.id).await;

    // Then: both caller responses are generic; failure atomically cleans up token and reservation
    // without bumping the cycle; the log retry confirms count=1 with no reservation.
    assert_generic_response(failed.0, failed.1);
    assert_eq!(after_failure_count, 0);
    assert_eq!(after_failure_reservations, 0);
    assert_eq!(cycle_after_failure, 0);
    assert_generic_response(retry.0, retry.1);
    assert_eq!(after_retry_count, 1);
    assert_eq!(cycle_after_retry, 1);
    assert!(lock_after_retry.is_none());
    assert_eq!(after_retry_reservations, 0);
}

#[tokio::test]
async fn three_deliveries_are_allowed_but_fourth_is_silent_and_blocked() {
    // Given: two prior token rows outside cooldown and an authoritative cycle at count 2.
    let pool = require_pool!();
    let user = create_local_user(&pool).await;
    insert_token(
        &pool,
        user.id,
        TokenSeed {
            code: "WINDOW05",
            age: "5 minutes",
        },
    )
    .await;
    insert_token(
        &pool,
        user.id,
        TokenSeed {
            code: "WINDOW10",
            age: "10 minutes",
        },
    )
    .await;
    seed_cycle(&pool, user.id, 2).await;
    let config = log_config();
    let sender = DynEmailSender::from_config(&config).expect("log sender");
    let app = test_app(&pool, config, sender);
    let addr = next_addr();

    // When: the third and fourth requests are issued through the same real router.
    let third = post_reset(app.clone(), &user.email, addr).await;
    let count_after_third = token_count(&pool, user.id).await;
    let (cycle_after_third, lock_after_third) = read_cycle(&pool, user.id).await;
    let events_after_third = request_event_count(&pool, user.id).await;
    let fourth = post_reset(app, &user.email, addr).await;
    let count_after_fourth = token_count(&pool, user.id).await;
    let (cycle_after_fourth, lock_after_fourth) = read_cycle(&pool, user.id).await;
    let events_after_fourth = request_event_count(&pool, user.id).await;
    cleanup_user(&pool, user.id).await;

    // Then: the third delivery confirms, reaches the three-send limit, and locks;
    // the fourth delivery is blocked by the lock gate without adding a token.
    assert_generic_response(third.0, third.1);
    assert_eq!(count_after_third, 3);
    assert_eq!(cycle_after_third, 3);
    let lock_seconds = lock_after_third
        .expect("locked_until should be set after third delivery")
        .signed_duration_since(Utc::now())
        .num_seconds();
    assert!(
        (1150..=1250).contains(&lock_seconds),
        "locked_until should be ~20 minutes ahead, got {lock_seconds}s"
    );
    assert_generic_response(fourth.0, fourth.1);
    assert_eq!(count_after_fourth, 3);
    assert_eq!(cycle_after_fourth, 3);
    assert_eq!(lock_after_fourth, lock_after_third);
    assert_eq!(events_after_third, 1);
    assert_eq!(events_after_fourth, events_after_third);
}

#[tokio::test]
async fn fresh_restart_flow_cannot_bypass_full_rolling_window() {
    // Given: three retained rows inside the 20-minute window.
    let pool = require_pool!();
    let user = create_local_user(&pool).await;
    for seed in [
        TokenSeed {
            code: "RESTART05",
            age: "5 minutes",
        },
        TokenSeed {
            code: "RESTART10",
            age: "10 minutes",
        },
        TokenSeed {
            code: "RESTART15",
            age: "15 minutes",
        },
    ] {
        insert_token(&pool, user.id, seed).await;
    }
    // Seed the authoritative cycle count at the three-send limit.
    sqlx::query(
        "INSERT INTO password_reset_cycles (user_id, confirmed_delivery_count) \
         VALUES ($1, 3)",
    )
    .bind(user.id)
    .execute(&pool)
    .await
    .expect("seed password_reset_cycles at limit");
    let config = log_config();
    let sender = DynEmailSender::from_config(&config).expect("log sender");

    // When: a fresh app/router flow submits another request.
    let result = post_reset(test_app(&pool, config, sender), &user.email, next_addr()).await;
    let count = token_count(&pool, user.id).await;
    let reservations = reservation_count(&pool, user.id).await;
    cleanup_user(&pool, user.id).await;

    // Then: account history still blocks a fourth delivery with the generic response.
    assert_generic_response(result.0, result.1);
    assert_eq!(count, 3);
    assert_eq!(reservations, 0);
}

#[tokio::test]
async fn unknown_and_google_only_accounts_return_generic_without_reset_rows() {
    // Given: a unique unknown email and a Google-only user with NULL password_hash.
    let pool = require_pool!();
    let unknown_email = format!("password-reset-unknown-{}@example.com", Uuid::new_v4());
    let google_user = create_google_only_user(&pool).await;
    let config = log_config();
    let sender = DynEmailSender::from_config(&config).expect("log sender");
    let google_tokens_before = token_count(&pool, google_user.id).await;
    let google_cycles_before = cycle_count(&pool, google_user.id).await;
    let google_reservations_before = reservation_count(&pool, google_user.id).await;
    let google_sessions_before = session_count(&pool, google_user.id).await;
    let google_verification_tokens_before =
        email_verification_token_count(&pool, google_user.id).await;
    let google_challenges_before = auth_challenge_count(&pool, google_user.id).await;
    let google_events_before = request_event_count(&pool, google_user.id).await;
    let unknown_addr = next_addr();

    // When: both public requests are sent through the router.
    let unknown = post_reset(
        test_app(&pool, config.clone(), sender.clone()),
        &unknown_email,
        unknown_addr,
    )
    .await;
    let unknown_user_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE email = $1")
        .bind(&unknown_email)
        .fetch_one(&pool)
        .await
        .expect("count unknown_email in users table");
    let unknown_events = request_event_count_by_ip(&pool, unknown_addr.ip()).await;
    let google = post_reset(
        test_app(&pool, config, sender),
        &google_user.email,
        next_addr(),
    )
    .await;
    let google_tokens_after = token_count(&pool, google_user.id).await;
    let google_cycles_after = cycle_count(&pool, google_user.id).await;
    let google_reservations_after = reservation_count(&pool, google_user.id).await;
    let google_sessions_after = session_count(&pool, google_user.id).await;
    let google_verification_tokens_after =
        email_verification_token_count(&pool, google_user.id).await;
    let google_challenges_after = auth_challenge_count(&pool, google_user.id).await;
    let google_events_after = request_event_count(&pool, google_user.id).await;
    cleanup_user(&pool, google_user.id).await;

    // Then: enumeration-safe responses reveal neither account type nor delivery.
    assert_generic_response(unknown.0, unknown.1);
    assert_eq!(unknown_user_count, 0);
    assert_eq!(unknown_events, 0);
    assert_generic_response(google.0, google.1);
    assert_eq!(google_tokens_before, 0);
    assert_eq!(google_tokens_after, google_tokens_before);
    assert_eq!(google_cycles_before, 0);
    assert_eq!(google_cycles_after, google_cycles_before);
    assert_eq!(google_reservations_before, 0);
    assert_eq!(google_reservations_after, google_reservations_before);
    assert_eq!(google_sessions_before, 0);
    assert_eq!(google_sessions_after, google_sessions_before);
    assert_eq!(google_verification_tokens_before, 0);
    assert_eq!(
        google_verification_tokens_after,
        google_verification_tokens_before
    );
    assert_eq!(google_challenges_before, 0);
    assert_eq!(google_challenges_after, google_challenges_before);
    assert_eq!(google_events_before, 0);
    assert_eq!(google_events_after, google_events_before);
}

#[tokio::test]
async fn full_window_has_priority_over_a_newest_row_in_cooldown() {
    // Given: three rows in the window, with the newest row only 120 seconds old.
    let pool = require_pool!();
    let user = create_local_user(&pool).await;
    for seed in [
        TokenSeed {
            code: "PRIORITY15",
            age: "15 minutes",
        },
        TokenSeed {
            code: "PRIORITY10",
            age: "10 minutes",
        },
        TokenSeed {
            code: "PRIORITY120",
            age: "120 seconds",
        },
    ] {
        insert_token(&pool, user.id, seed).await;
    }
    let config = log_config();
    let sender = DynEmailSender::from_config(&config).expect("log sender");

    // When: a request encounters both the rolling-window limit and cooldown.
    let result = post_reset(test_app(&pool, config, sender), &user.email, next_addr()).await;
    let count = token_count(&pool, user.id).await;
    let events = request_event_count(&pool, user.id).await;
    cleanup_user(&pool, user.id).await;

    // Then: the observable result is a silent full-window block, not a delivery.
    assert_generic_response(result.0, result.1);
    assert_eq!(count, 3);
    assert_eq!(events, 0);
}

#[tokio::test]
async fn successful_delivery_invalidates_older_code_and_keeps_latest_valid() {
    // Given: one older known-hash row outside cooldown but inside the rolling window.
    let pool = require_pool!();
    let user = create_local_user(&pool).await;
    let older_code = "OLDER-CODE-RESET";
    insert_token(
        &pool,
        user.id,
        TokenSeed {
            code: older_code,
            age: "5 minutes",
        },
    )
    .await;
    let config = log_config();
    let sender = DynEmailSender::from_config(&config).expect("log sender");

    // When: a new real delivery is completed.
    let result = post_reset(test_app(&pool, config, sender), &user.email, next_addr()).await;
    let rows: Vec<(String, Option<DateTime<Utc>>)> = sqlx::query_as(
        "SELECT token_hash, used_at FROM password_reset_tokens \
         WHERE user_id = $1 ORDER BY created_at ASC",
    )
    .bind(user.id)
    .fetch_all(&pool)
    .await
    .expect("fetch invalidation rows");
    let unused_count = rows.iter().filter(|row| row.1.is_none()).count();
    let older_hash = sha256_hex(older_code);
    let older_used = rows
        .iter()
        .find(|row| row.0 == older_hash)
        .map(|row| row.1.is_some())
        .expect("older hash row");
    let latest_hash = rows
        .iter()
        .find(|row| row.1.is_none())
        .map(|row| row.0.clone())
        .expect("latest unused hash row");
    let latest_valid = repository::find_valid_token_pg(&pool, user.id, &latest_hash)
        .await
        .expect("find latest reset token")
        .is_some();
    let older_valid = repository::find_valid_token_pg(&pool, user.id, &older_hash)
        .await
        .expect("find older reset token")
        .is_some();
    let (cycle_count, locked_until) = read_cycle(&pool, user.id).await;
    let reservations = reservation_count(&pool, user.id).await;
    cleanup_user(&pool, user.id).await;

    // Then: exactly the latest row remains unused and only it is valid by hash.
    assert_generic_response(result.0, result.1);
    assert_eq!(rows.len(), 2);
    assert_eq!(unused_count, 1);
    assert!(older_used);
    assert!(latest_valid);
    assert!(!older_valid);
    // Cycle authority confirms one delivery, no lock, no pending reservation.
    assert_eq!(cycle_count, 1);
    assert!(locked_until.is_none());
    assert_eq!(reservations, 0);
}

#[tokio::test]
async fn stale_reservation_is_cleaned_before_counting() {
    // Given: cycle count 2 and an orphaned reservation older than 5 minutes.
    let pool = require_pool!();
    let user = create_local_user(&pool).await;
    seed_cycle(&pool, user.id, 2).await;
    sqlx::query(
        "INSERT INTO password_reset_delivery_reservations (token_id, user_id, created_at) \
         VALUES ($1, $2, NOW() - INTERVAL '6 minutes')",
    )
    .bind(Uuid::new_v4())
    .bind(user.id)
    .execute(&pool)
    .await
    .expect("insert stale reservation fixture");
    let config = log_config();
    let sender = DynEmailSender::from_config(&config).expect("log sender");

    // When: a password-reset request is made with no recent cooldown token.
    let result = post_reset(test_app(&pool, config, sender), &user.email, next_addr()).await;
    let reservations = reservation_count(&pool, user.id).await;
    let (cycle_count, locked_until) = read_cycle(&pool, user.id).await;
    let count = token_count(&pool, user.id).await;
    cleanup_user(&pool, user.id).await;

    // Then: the stale reservation is cleaned before the count check, allowing a
    // new confirmed delivery that reaches the three-send limit and sets a lock.
    assert_generic_response(result.0, result.1);
    assert_eq!(reservations, 0);
    assert_eq!(cycle_count, 3);
    let lock_seconds = locked_until
        .expect("locked_until should be set after third delivery")
        .signed_duration_since(Utc::now())
        .num_seconds();
    assert!(
        (1150..=1250).contains(&lock_seconds),
        "locked_until should be ~20 minutes ahead, got {lock_seconds}s"
    );
    assert_eq!(count, 1);
}

#[tokio::test]
async fn expired_cycle_lock_resets_and_allows_new_delivery() {
    // Given: a fully consumed cycle (count=3) whose lock has already expired.
    let pool = require_pool!();
    let user = create_local_user(&pool).await;
    sqlx::query(
        "INSERT INTO password_reset_cycles \
         (user_id, confirmed_delivery_count, locked_until) \
         VALUES ($1, 3, NOW() - INTERVAL '1 second')",
    )
    .bind(user.id)
    .execute(&pool)
    .await
    .expect("seed expired cycle fixture");
    let config = log_config();
    let sender = DynEmailSender::from_config(&config).expect("log sender");

    // When: a password-reset request arrives after the lock has expired.
    let result = post_reset(test_app(&pool, config, sender), &user.email, next_addr()).await;
    let count = token_count(&pool, user.id).await;
    let (cycle_count, locked_until) = read_cycle(&pool, user.id).await;
    cleanup_user(&pool, user.id).await;

    // Then: the expired cycle is reset (count->0, lock->NULL) before the count
    // gate; the new delivery confirms, reaching count=1 with no lock.
    assert_generic_response(result.0, result.1);
    assert_eq!(count, 1);
    assert_eq!(cycle_count, 1);
    assert!(locked_until.is_none());
}

// ---------------------------------------------------------------------------
// Password-reset confirm cycle completion
// ---------------------------------------------------------------------------

const CONFIRM_URI: &str = "/auth/password-reset/confirm";

async fn post_confirm(
    app: Router,
    email: &str,
    code: &str,
    new_password: &str,
    addr: SocketAddr,
) -> (StatusCode, Value) {
    let mut request = Request::builder()
        .method("POST")
        .uri(CONFIRM_URI)
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "email": email,
                "code": code,
                "new_password": new_password,
            }))
            .expect("serialize confirm request"),
        ))
        .expect("build confirm request");
    request.extensions_mut().insert(ConnectInfo(addr));
    let response = app
        .oneshot(request)
        .await
        .expect("password-reset confirm oneshot");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("read confirm response");
    (
        status,
        serde_json::from_slice(&bytes).expect("parse confirm response"),
    )
}

async fn insert_reservation(pool: &PgPool, user_id: Uuid) {
    sqlx::query(
        "INSERT INTO password_reset_delivery_reservations (token_id, user_id) \
         VALUES ($1, $2)",
    )
    .bind(Uuid::new_v4())
    .bind(user_id)
    .execute(pool)
    .await
    .expect("insert reservation fixture");
}

async fn seed_confirm_state(pool: &PgPool, user_id: Uuid, code: &str) -> (Uuid, String) {
    let token_id = insert_token_returning_id(
        pool,
        user_id,
        TokenSeed {
            code,
            age: "1 minute",
        },
    )
    .await;
    sqlx::query(
        "INSERT INTO password_reset_cycles \
         (user_id, confirmed_delivery_count, locked_until) \
         VALUES ($1, 2, NOW() + INTERVAL '20 minutes')",
    )
    .bind(user_id)
    .execute(pool)
    .await
    .expect("seed confirm cycle fixture");
    insert_reservation(pool, user_id).await;
    let original_hash = password_hash(pool, user_id).await;
    (token_id, original_hash)
}

fn assert_invalid_confirm(result: &(StatusCode, Value)) {
    assert_eq!(
        result.0,
        StatusCode::BAD_REQUEST,
        "unexpected response: {}",
        result.1
    );
    assert_eq!(result.1["error"]["code"], "validation");
    assert!(
        result.1["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("invalid or expired reset code")),
        "unexpected invalid-reset message: {}",
        result.1
    );
}

fn assert_internal_confirm(result: &(StatusCode, Value)) {
    assert_eq!(
        result.0,
        StatusCode::INTERNAL_SERVER_ERROR,
        "unexpected database-error response: {}",
        result.1
    );
    assert_eq!(result.1["error"]["code"], "internal");
}

#[tokio::test]
async fn confirm_resets_delivery_cycle_success() {
    // Given: a local-password user with an active token, a cycle at count=2
    // with an active lock, one pending reservation, and a known original hash.
    let pool = require_pool!();
    let user = create_local_user(&pool).await;
    let code = "12345678";
    insert_token(
        &pool,
        user.id,
        TokenSeed {
            code,
            age: "1 minute",
        },
    )
    .await;
    sqlx::query(
        "INSERT INTO password_reset_cycles \
         (user_id, confirmed_delivery_count, locked_until) \
         VALUES ($1, 2, NOW() + INTERVAL '20 minutes')",
    )
    .bind(user.id)
    .execute(&pool)
    .await
    .expect("seed cycle fixture");
    insert_reservation(&pool, user.id).await;
    let original_hash: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1")
        .bind(user.id)
        .fetch_one(&pool)
        .await
        .expect("read original password hash");
    let config = log_config();
    let sender = DynEmailSender::from_config(&config).expect("log sender");

    // When: a valid password-reset confirm is submitted with the matching code.
    let result = post_confirm(
        test_app(&pool, config, sender),
        &user.email,
        code,
        "NewSecurePass789!",
        next_addr(),
    )
    .await;
    let (cycle_count, locked_until) = read_cycle(&pool, user.id).await;
    let reservations = reservation_count(&pool, user.id).await;
    let new_hash: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1")
        .bind(user.id)
        .fetch_one(&pool)
        .await
        .expect("read new password hash");
    cleanup_user(&pool, user.id).await;

    // Then: the cycle is unconditionally reset (count->0, lock->NULL),
    // all reservations are removed, the password hash differs, and the
    // HTTP response is 200 with the success message.
    assert_eq!(result.0, StatusCode::OK);
    assert_eq!(
        result.1,
        json!({ "status": "ok", "data": { "message": "Password has been reset successfully." } })
    );
    assert_eq!(cycle_count, 0);
    assert!(locked_until.is_none());
    assert_eq!(reservations, 0);
    assert_ne!(new_hash, original_hash);
}

#[tokio::test]
async fn confirm_resets_delivery_cycle_failure() {
    // Given: the same fixture as the success case — an active token,
    // a cycle at count=2 with an active lock, one pending reservation,
    // and a known original password hash.
    let pool = require_pool!();
    let user = create_local_user(&pool).await;
    let code = "87654321";
    insert_token(
        &pool,
        user.id,
        TokenSeed {
            code,
            age: "1 minute",
        },
    )
    .await;
    sqlx::query(
        "INSERT INTO password_reset_cycles \
         (user_id, confirmed_delivery_count, locked_until) \
         VALUES ($1, 2, NOW() + INTERVAL '20 minutes')",
    )
    .bind(user.id)
    .execute(&pool)
    .await
    .expect("seed cycle fixture");
    insert_reservation(&pool, user.id).await;
    let original_hash: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1")
        .bind(user.id)
        .fetch_one(&pool)
        .await
        .expect("read original password hash");
    let config = log_config();
    let sender = DynEmailSender::from_config(&config).expect("log sender");

    // When: a confirm request with a wrong but well-formed 8-digit code.
    let result = post_confirm(
        test_app(&pool, config, sender),
        &user.email,
        "00000000",
        "NewSecurePass456!",
        next_addr(),
    )
    .await;
    let (cycle_count, locked_until) = read_cycle(&pool, user.id).await;
    let reservations = reservation_count(&pool, user.id).await;
    let current_hash: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1")
        .bind(user.id)
        .fetch_one(&pool)
        .await
        .expect("read unchanged password hash");
    cleanup_user(&pool, user.id).await;

    // Then: the response is a validation error, the cycle and lock are
    // untouched, the reservation remains, and the password hash is unchanged.
    assert_eq!(result.0, StatusCode::BAD_REQUEST);
    assert_eq!(result.1["error"]["code"], "validation");
    assert_eq!(cycle_count, 2);
    assert!(locked_until.is_some());
    assert_eq!(reservations, 1);
    assert_eq!(current_hash, original_hash);
}

#[tokio::test]
async fn confirm_success_consumes_token_and_replay_fails_generically() {
    let pool = require_pool!();
    let user = create_local_user(&pool).await;
    let code = "13572468";
    let token_id = insert_token_returning_id(
        &pool,
        user.id,
        TokenSeed {
            code,
            age: "1 minute",
        },
    )
    .await;
    let original_hash = password_hash(&pool, user.id).await;
    let config = log_config();
    let sender = DynEmailSender::from_config(&config).expect("log sender");
    let app = test_app(&pool, config, sender);

    let first = post_confirm(
        app.clone(),
        &user.email,
        code,
        "ReplaySafePass1!",
        next_addr(),
    )
    .await;
    let replay = post_confirm(app, &user.email, code, "ReplayAttemptPass2!", next_addr()).await;
    let used_at = token_used_at(&pool, token_id).await;
    let current_hash = password_hash(&pool, user.id).await;
    cleanup_user(&pool, user.id).await;

    assert_eq!(first.0, StatusCode::OK);
    assert_invalid_confirm(&replay);
    assert!(used_at.is_some());
    assert_ne!(current_hash, original_hash);
}

#[tokio::test]
async fn confirm_malformed_code_is_generic_and_does_not_consume() {
    let pool = require_pool!();
    let user = create_local_user(&pool).await;
    let token_id = insert_token_returning_id(
        &pool,
        user.id,
        TokenSeed {
            code: "24681357",
            age: "1 minute",
        },
    )
    .await;
    let original_hash = password_hash(&pool, user.id).await;
    let config = log_config();
    let sender = DynEmailSender::from_config(&config).expect("log sender");
    let result = post_confirm(
        test_app(&pool, config, sender),
        &user.email,
        "not-a-code",
        "MalformedCodePass1!",
        next_addr(),
    )
    .await;
    let used_at = token_used_at(&pool, token_id).await;
    let current_hash = password_hash(&pool, user.id).await;
    cleanup_user(&pool, user.id).await;

    assert_invalid_confirm(&result);
    assert!(used_at.is_none());
    assert_eq!(current_hash, original_hash);
}

#[tokio::test]
async fn weak_new_password_fails_before_token_consumption() {
    let pool = require_pool!();
    let user = create_local_user(&pool).await;
    let code = "11223344";
    let token_id = insert_token_returning_id(
        &pool,
        user.id,
        TokenSeed {
            code,
            age: "1 minute",
        },
    )
    .await;
    let original_hash = password_hash(&pool, user.id).await;
    let config = log_config();
    let sender = DynEmailSender::from_config(&config).expect("log sender");
    let result = post_confirm(
        test_app(&pool, config, sender),
        &user.email,
        code,
        "abcdefg1",
        next_addr(),
    )
    .await;
    let used_at = token_used_at(&pool, token_id).await;
    let current_hash = password_hash(&pool, user.id).await;
    cleanup_user(&pool, user.id).await;

    assert_eq!(result.0, StatusCode::BAD_REQUEST);
    assert_eq!(result.1["error"]["code"], "validation");
    assert!(result.1["error"]["message"]
        .as_str()
        .is_some_and(|message| message.contains("password")));
    assert!(used_at.is_none());
    assert_eq!(current_hash, original_hash);
}

#[tokio::test]
async fn expired_token_fails_generically_without_consumption() {
    let pool = require_pool!();
    let user = create_local_user(&pool).await;
    let code = "31415926";
    let token_id = insert_expired_token(&pool, user.id, code).await;
    let original_hash = password_hash(&pool, user.id).await;
    let config = log_config();
    let sender = DynEmailSender::from_config(&config).expect("log sender");
    let result = post_confirm(
        test_app(&pool, config, sender),
        &user.email,
        code,
        "ExpiredTokenPass1!",
        next_addr(),
    )
    .await;
    let used_at = token_used_at(&pool, token_id).await;
    let current_hash = password_hash(&pool, user.id).await;
    cleanup_user(&pool, user.id).await;

    assert_invalid_confirm(&result);
    assert!(used_at.is_none());
    assert_eq!(current_hash, original_hash);
}

#[tokio::test]
async fn already_used_token_fails_generically_without_password_change() {
    let pool = require_pool!();
    let user = create_local_user(&pool).await;
    let code = "27182818";
    let token_id = insert_token_returning_id(
        &pool,
        user.id,
        TokenSeed {
            code,
            age: "1 minute",
        },
    )
    .await;
    sqlx::query("UPDATE password_reset_tokens SET used_at = NOW() WHERE id = $1")
        .bind(token_id)
        .execute(&pool)
        .await
        .expect("mark used password-reset token fixture");
    let original_hash = password_hash(&pool, user.id).await;
    let config = log_config();
    let sender = DynEmailSender::from_config(&config).expect("log sender");
    let result = post_confirm(
        test_app(&pool, config, sender),
        &user.email,
        code,
        "AlreadyUsedPass1!",
        next_addr(),
    )
    .await;
    let used_at = token_used_at(&pool, token_id).await;
    let current_hash = password_hash(&pool, user.id).await;
    cleanup_user(&pool, user.id).await;

    assert_invalid_confirm(&result);
    assert!(used_at.is_some());
    assert_eq!(current_hash, original_hash);
}

#[tokio::test]
async fn wrong_user_token_relationship_fails_generically_and_leaves_both_users_unchanged() {
    let pool = require_pool!();
    let token_owner = create_local_user(&pool).await;
    let wrong_user = create_local_user(&pool).await;
    let code = "80808080";
    let token_id = insert_token_returning_id(
        &pool,
        token_owner.id,
        TokenSeed {
            code,
            age: "1 minute",
        },
    )
    .await;
    let owner_hash = password_hash(&pool, token_owner.id).await;
    let wrong_user_hash = password_hash(&pool, wrong_user.id).await;
    let config = log_config();
    let sender = DynEmailSender::from_config(&config).expect("log sender");
    let result = post_confirm(
        test_app(&pool, config, sender),
        &wrong_user.email,
        code,
        "WrongRelationshipPass1!",
        next_addr(),
    )
    .await;
    let token_used = token_used_at(&pool, token_id).await;
    let owner_current_hash = password_hash(&pool, token_owner.id).await;
    let wrong_user_current_hash = password_hash(&pool, wrong_user.id).await;
    cleanup_user(&pool, token_owner.id).await;
    cleanup_user(&pool, wrong_user.id).await;

    assert_invalid_confirm(&result);
    assert!(token_used.is_none());
    assert_eq!(owner_current_hash, owner_hash);
    assert_eq!(wrong_user_current_hash, wrong_user_hash);
}

#[tokio::test]
async fn concurrent_confirms_using_one_code_have_exactly_one_success() {
    let pool = require_pool!();
    let user = create_local_user(&pool).await;
    let code = "90909090";
    let token_id = insert_token_returning_id(
        &pool,
        user.id,
        TokenSeed {
            code,
            age: "1 minute",
        },
    )
    .await;
    let original_hash = password_hash(&pool, user.id).await;
    let mut holder = pool
        .begin()
        .await
        .expect("begin concurrent password-reset lock holder");
    sqlx::query("SELECT id FROM users WHERE id = $1 FOR UPDATE")
        .bind(user.id)
        .fetch_one(&mut *holder)
        .await
        .expect("lock password-reset test user row");
    sqlx::query("SELECT id FROM password_reset_tokens WHERE id = $1 FOR UPDATE")
        .bind(token_id)
        .fetch_one(&mut *holder)
        .await
        .expect("lock password-reset test token row");
    let config = log_config();
    let sender = DynEmailSender::from_config(&config).expect("log sender");
    let app = test_app(&pool, config, sender);

    let first_request = post_confirm(
        app.clone(),
        &user.email,
        code,
        "ConcurrentResetPass1!",
        next_addr(),
    );
    let second_request = post_confirm(app, &user.email, code, "ConcurrentResetPass2!", next_addr());
    let release_holder = async {
        assert!(
            wait_for_concurrent_reset_lock_waiters(&pool).await,
            "both concurrent confirmations did not reach a database lock wait"
        );
        holder
            .rollback()
            .await
            .expect("release concurrent password-reset lock holder");
    };
    let (first, second, ()) = tokio::join!(first_request, second_request, release_holder);
    let used_at = token_used_at(&pool, token_id).await;
    let current_hash = password_hash(&pool, user.id).await;
    cleanup_user(&pool, user.id).await;

    assert_eq!(
        (first.0 == StatusCode::OK) as u8 + (second.0 == StatusCode::OK) as u8,
        1,
        "responses were {:?} and {:?}: {:?}, {:?}",
        first.0,
        second.0,
        first.1,
        second.1
    );
    if first.0 == StatusCode::OK {
        assert_invalid_confirm(&second);
    } else {
        assert_invalid_confirm(&first);
    }
    assert!(used_at.is_some());
    assert_ne!(current_hash, original_hash);
}

#[tokio::test]
async fn successful_confirm_revokes_sessions_and_refresh_tokens() {
    let pool = require_pool!();
    let user = create_local_user(&pool).await;
    let code = "12121212";
    let (token_id, _) = seed_confirm_state(&pool, user.id, code).await;
    let (session_id, refresh_token_id) = insert_session_with_refresh(&pool, user.id).await;
    let config = log_config();
    let sender = DynEmailSender::from_config(&config).expect("log sender");
    let result = post_confirm(
        test_app(&pool, config, sender),
        &user.email,
        code,
        "RevokeSessionsPass1!",
        next_addr(),
    )
    .await;
    let token_used = token_used_at(&pool, token_id).await;
    let session_revoked = session_revoked_at(&pool, session_id).await;
    let refresh_revoked = refresh_token_revoked_at(&pool, refresh_token_id).await;
    let (cycle_count, locked_until) = read_cycle(&pool, user.id).await;
    let reservations = reservation_count(&pool, user.id).await;
    cleanup_user(&pool, user.id).await;

    assert_eq!(result.0, StatusCode::OK);
    assert!(token_used.is_some());
    assert!(session_revoked.is_some());
    assert!(refresh_revoked.is_some());
    assert_eq!(cycle_count, 0);
    assert!(locked_until.is_none());
    assert_eq!(reservations, 0);
}

#[tokio::test]
async fn successful_confirm_does_not_revoke_an_unrelated_users_session_or_refresh_token() {
    let pool = require_pool!();
    let user = create_local_user(&pool).await;
    let unrelated_user = create_local_user(&pool).await;
    let code = "34343434";
    insert_token_returning_id(
        &pool,
        user.id,
        TokenSeed {
            code,
            age: "1 minute",
        },
    )
    .await;
    let (unrelated_session_id, unrelated_refresh_token_id) =
        insert_session_with_refresh(&pool, unrelated_user.id).await;
    let config = log_config();
    let sender = DynEmailSender::from_config(&config).expect("log sender");
    let result = post_confirm(
        test_app(&pool, config, sender),
        &user.email,
        code,
        "UnrelatedUserPass1!",
        next_addr(),
    )
    .await;
    let unrelated_session_revoked = session_revoked_at(&pool, unrelated_session_id).await;
    let unrelated_refresh_revoked =
        refresh_token_revoked_at(&pool, unrelated_refresh_token_id).await;
    cleanup_user(&pool, user.id).await;
    cleanup_user(&pool, unrelated_user.id).await;

    assert_eq!(result.0, StatusCode::OK);
    assert!(unrelated_session_revoked.is_none());
    assert!(unrelated_refresh_revoked.is_none());
}

#[tokio::test]
async fn token_consume_database_error_rolls_back_before_password_update() {
    let pool = require_pool!();
    let user = create_local_user(&pool).await;
    let code = "56565656";
    let (token_id, original_hash) = seed_confirm_state(&pool, user.id, code).await;
    let trigger = install_token_failure_trigger(&pool, token_id).await;
    let config = log_config();
    let sender = DynEmailSender::from_config(&config).expect("log sender");
    let result = post_confirm(
        test_app(&pool, config, sender),
        &user.email,
        code,
        "TokenFailurePass1!",
        next_addr(),
    )
    .await;
    remove_test_trigger(&pool, trigger).await;
    let token_used = token_used_at(&pool, token_id).await;
    let current_hash = password_hash(&pool, user.id).await;
    let (cycle_count, locked_until) = read_cycle(&pool, user.id).await;
    let reservations = reservation_count(&pool, user.id).await;
    cleanup_user(&pool, user.id).await;

    assert_internal_confirm(&result);
    assert!(token_used.is_none());
    assert_eq!(current_hash, original_hash);
    assert_eq!(cycle_count, 2);
    assert!(locked_until.is_some());
    assert_eq!(reservations, 1);
}

#[tokio::test]
async fn password_update_database_error_rolls_back_token_consumption_and_state() {
    let pool = require_pool!();
    let user = create_local_user(&pool).await;
    let code = "78787878";
    let (token_id, original_hash) = seed_confirm_state(&pool, user.id, code).await;
    let trigger = install_password_update_failure_trigger(&pool, user.id).await;
    let config = log_config();
    let sender = DynEmailSender::from_config(&config).expect("log sender");
    let result = post_confirm(
        test_app(&pool, config, sender),
        &user.email,
        code,
        "PasswordUpdateFail1!",
        next_addr(),
    )
    .await;
    remove_test_trigger(&pool, trigger).await;
    let token_used = token_used_at(&pool, token_id).await;
    let current_hash = password_hash(&pool, user.id).await;
    let (cycle_count, locked_until) = read_cycle(&pool, user.id).await;
    let reservations = reservation_count(&pool, user.id).await;
    cleanup_user(&pool, user.id).await;

    assert_internal_confirm(&result);
    assert!(token_used.is_none());
    assert_eq!(current_hash, original_hash);
    assert_eq!(cycle_count, 2);
    assert!(locked_until.is_some());
    assert_eq!(reservations, 1);
}

#[tokio::test]
async fn session_revocation_database_error_rolls_back_the_entire_reset() {
    let auth_closure::TestPools {
        setup,
        runtime: pool,
    } = validated_isolated_pools().await;
    setup.close().await;
    let user = create_local_user(&pool).await;
    let original_epoch: i64 =
        sqlx::query_scalar("SELECT administrative_security_epoch FROM users WHERE id = $1")
            .bind(user.id)
            .fetch_one(&pool)
            .await
            .expect("read reset fixture security epoch");
    assert_eq!(original_epoch, 0);
    let code = "89898989";
    let (token_id, original_hash) = seed_confirm_state(&pool, user.id, code).await;
    let (session_id, refresh_token_id) = insert_session_with_refresh(&pool, user.id).await;
    let trigger = install_session_revocation_failure_trigger(&pool, user.id).await;
    let config = log_config();
    let sender = DynEmailSender::from_config(&config).expect("log sender");
    let result = post_confirm(
        test_app(&pool, config, sender),
        &user.email,
        code,
        "SessionFailurePass1!",
        next_addr(),
    )
    .await;
    assert_reset_fault_fired(&pool, &trigger).await;
    remove_test_trigger(&pool, trigger).await;
    let token_used = token_used_at(&pool, token_id).await;
    let current_hash = password_hash(&pool, user.id).await;
    let session_revoked = session_revoked_at(&pool, session_id).await;
    let refresh_revoked = refresh_token_revoked_at(&pool, refresh_token_id).await;
    let current_epoch: i64 =
        sqlx::query_scalar("SELECT administrative_security_epoch FROM users WHERE id = $1")
            .bind(user.id)
            .fetch_one(&pool)
            .await
            .expect("read rolled-back security epoch");
    let (cycle_count, locked_until) = read_cycle(&pool, user.id).await;
    let reservations = reservation_count(&pool, user.id).await;
    cleanup_user(&pool, user.id).await;

    assert_internal_confirm(&result);
    assert!(token_used.is_none());
    assert_eq!(current_hash, original_hash);
    assert_eq!(current_epoch, original_epoch);
    assert!(session_revoked.is_none());
    assert!(refresh_revoked.is_none());
    assert_eq!(cycle_count, 2);
    assert!(locked_until.is_some());
    assert_eq!(reservations, 1);
}

#[tokio::test]
async fn refresh_token_revocation_database_error_rolls_back_session_and_reset_state() {
    let pool = require_pool!();
    let user = create_local_user(&pool).await;
    let code = "67676767";
    let (token_id, original_hash) = seed_confirm_state(&pool, user.id, code).await;
    let (session_id, refresh_token_id) = insert_session_with_refresh(&pool, user.id).await;
    let trigger = install_refresh_revocation_failure_trigger(&pool, refresh_token_id).await;
    let config = log_config();
    let sender = DynEmailSender::from_config(&config).expect("log sender");
    let result = post_confirm(
        test_app(&pool, config, sender),
        &user.email,
        code,
        "RefreshFailurePass1!",
        next_addr(),
    )
    .await;
    remove_test_trigger(&pool, trigger).await;
    let token_used = token_used_at(&pool, token_id).await;
    let current_hash = password_hash(&pool, user.id).await;
    let session_revoked = session_revoked_at(&pool, session_id).await;
    let refresh_revoked = refresh_token_revoked_at(&pool, refresh_token_id).await;
    let (cycle_count, locked_until) = read_cycle(&pool, user.id).await;
    let reservations = reservation_count(&pool, user.id).await;
    cleanup_user(&pool, user.id).await;

    assert_internal_confirm(&result);
    assert!(token_used.is_none());
    assert_eq!(current_hash, original_hash);
    assert!(session_revoked.is_none());
    assert!(refresh_revoked.is_none());
    assert_eq!(cycle_count, 2);
    assert!(locked_until.is_some());
    assert_eq!(reservations, 1);
}
