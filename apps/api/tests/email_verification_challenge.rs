//! Integration tests for the pre-session email-verification challenge flow.
//!
//! Covers asynchronous registration continuations, login verification challenges
//! and sessionless verification/resend without issuing credentials before proof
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
use api::common::crypto::outbox as outbox_crypto;
use api::common::email::config::Sensitive;
use api::common::email::DynEmailSender;
use api::common::tokens::sha256_hex;
use api::config::{AppConfig, SmtpTlsMode};
use api::modules::email_verification::repository;
use api::{build_app, AppState};
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use axum::Router;
use chrono::{DateTime, Utc};
use reqwest::Url;
use serde_json::{json, Value};
use sqlx::postgres::PgConnectOptions;
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

#[path = "support/auth_closure.rs"]
mod auth_closure;

const REGISTER_URI: &str = "/auth/register";
const LOGIN_URI: &str = "/auth/login";
const CHALLENGE_STATUS_URI: &str = "/auth/challenge/status";
const CHALLENGE_VERIFY_URI: &str = "/auth/email-verification/challenge/verify";
const CHALLENGE_RESEND_URI: &str = "/auth/email-verification/challenge/resend";
const RESEND_RACE_APPLICATION_NAME: &str = "atlas-email-verification-race";
const TEST_OUTBOX_KEY: &str = "4444444444444444444444444444444444444444444444444444444444444444";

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
    std::env::var("DATABASE_URL")
        .ok()
        .filter(|url| !url.trim().is_empty())
}

async fn try_pool() -> Option<PgPool> {
    let url = database_url()?;
    let selection = isolated_pool_selection(&url);
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(5)
        .acquire_timeout(Duration::from_secs(3))
        .connect_with(
            selection
                .runtime_options
                .options([("statement_timeout", "5000"), ("lock_timeout", "2000")]),
        )
        .await
        .ok()?;
    let identity: (String, String, String, Option<String>, Option<i32>) = sqlx::query_as(
        "SELECT current_database()::text, session_user::text, current_user::text, \
         pg_catalog.host(inet_server_addr())::text, inet_server_port()::integer",
    )
    .fetch_optional(&pool)
    .await
    .ok()??;
    assert!(
        identity.0 == selection.database
            && identity.1 == selection.runtime_role
            && identity.2 == selection.runtime_role
            && identity.3.as_deref() == Some(selection.runtime_host.as_str())
            && identity.4 == Some(selection.runtime_port as i32),
        "isolated runtime database identity mismatch"
    );
    let setup = setup_pool(&pool).await;
    setup.close().await;
    Some(pool)
}

async fn try_named_pool(application_name: &str) -> Option<PgPool> {
    let url = database_url()?;
    let selection = isolated_pool_selection(&url);
    let options = selection.runtime_options.application_name(application_name);
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(5)
        .acquire_timeout(Duration::from_secs(3))
        .connect_with(options.options([("statement_timeout", "5000"), ("lock_timeout", "2000")]))
        .await
        .ok()?;
    let identity: (String, String, String, Option<String>, Option<i32>) = sqlx::query_as(
        "SELECT current_database()::text, session_user::text, current_user::text, \
         pg_catalog.host(inet_server_addr())::text, inet_server_port()::integer",
    )
    .fetch_optional(&pool)
    .await
    .ok()??;
    assert!(
        identity.0 == selection.database
            && identity.1 == selection.runtime_role
            && identity.2 == selection.runtime_role
            && identity.3.as_deref() == Some(selection.runtime_host.as_str())
            && identity.4 == Some(selection.runtime_port as i32),
        "isolated named runtime database identity mismatch"
    );
    Some(pool)
}

fn isolated_options(
    raw: &str,
    expected_database: &str,
    expected_role: &str,
) -> (PgConnectOptions, String, u16) {
    let parsed = Url::parse(raw).unwrap_or_else(|_| panic!("invalid isolated test URL"));
    assert!(
        matches!(parsed.scheme(), "postgres" | "postgresql"),
        "invalid isolated test URL scheme"
    );
    let host = parsed.host_str().unwrap_or_default();
    let normalized_host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    assert!(
        normalized_host
            .parse::<IpAddr>()
            .is_ok_and(|address| address.is_loopback()),
        "isolated test endpoint must be loopback"
    );
    let port = parsed
        .port()
        .filter(|port| *port != 0 && *port != 5432)
        .expect("isolated test endpoint requires a non-default explicit port");
    assert_eq!(
        parsed.path(),
        format!("/{expected_database}"),
        "isolated test database mismatch"
    );
    assert_eq!(
        parsed.username(),
        expected_role,
        "isolated test role mismatch"
    );
    assert!(
        parsed
            .password()
            .is_some_and(|password| !password.is_empty())
            && parsed.fragment().is_none(),
        "invalid isolated test URL"
    );
    let mut seen_ssl = false;
    for (name, value) in parsed.query_pairs() {
        assert!(
            name == "sslmode" && value == "disable" && !seen_ssl,
            "unsupported isolated test URL option"
        );
        seen_ssl = true;
    }
    let options =
        PgConnectOptions::from_str(raw).unwrap_or_else(|_| panic!("invalid isolated test URL"));
    assert_eq!(
        options.get_database(),
        Some(expected_database),
        "isolated test database mismatch"
    );
    assert_eq!(
        options.get_username(),
        expected_role,
        "isolated test role mismatch"
    );
    (options, normalized_host.to_owned(), port)
}

struct IsolatedPoolSelection {
    database: String,
    runtime_role: String,
    runtime_options: PgConnectOptions,
    runtime_host: String,
    runtime_port: u16,
}

fn isolated_pool_selection(runtime_url: &str) -> IsolatedPoolSelection {
    assert_eq!(std::env::var("AUTH_CLOSURE_ISOLATED").as_deref(), Ok("1"));
    assert_eq!(std::env::var("RBAC_TEST_ISOLATED").as_deref(), Ok("1"));
    assert!(
        std::env::vars_os().all(|(key, _)| !key.to_string_lossy().starts_with("PG")),
        "ambient PostgreSQL variables are not permitted"
    );

    let database =
        std::env::var("TEST_SETUP_DATABASE_NAME").expect("isolated test database name is required");
    let setup_role =
        std::env::var("AUTH_CLOSURE_SETUP_ROLE").expect("isolated setup role is required");
    let runtime_role =
        std::env::var("AUTH_CLOSURE_RUNTIME_ROLE").expect("isolated runtime role is required");
    let owner_role =
        std::env::var("AUTH_CLOSURE_OWNER_ROLE").expect("isolated owner role is required");
    let isolated_name = |value: &str| {
        value.starts_with("aa_rbac_closure_")
            && value.len() > "aa_rbac_closure_".len()
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    };
    assert!(
        isolated_name(&database)
            && isolated_name(&setup_role)
            && isolated_name(&runtime_role)
            && isolated_name(&owner_role),
        "invalid isolated test identity"
    );
    assert!(
        setup_role != runtime_role && setup_role != owner_role && runtime_role != owner_role,
        "isolated test roles must differ"
    );
    assert_eq!(owner_role, "aa_rbac_closure_owner");

    let setup_url =
        std::env::var("TEST_SETUP_DATABASE_URL").expect("isolated setup database URL is required");
    let (_, setup_host, setup_port) = isolated_options(&setup_url, &database, &setup_role);
    let (runtime_options, runtime_host, runtime_port) =
        isolated_options(runtime_url, &database, &runtime_role);
    assert!(
        setup_host == runtime_host && setup_port == runtime_port,
        "isolated setup and runtime endpoints differ"
    );
    IsolatedPoolSelection {
        database,
        runtime_role,
        runtime_options,
        runtime_host,
        runtime_port,
    }
}

async fn setup_pool(runtime: &PgPool) -> PgPool {
    assert_eq!(std::env::var("AUTH_CLOSURE_ISOLATED").as_deref(), Ok("1"));
    assert_eq!(std::env::var("RBAC_TEST_ISOLATED").as_deref(), Ok("1"));
    assert!(
        std::env::vars_os().all(|(key, _)| !key.to_string_lossy().starts_with("PG")),
        "ambient PostgreSQL variables are not permitted"
    );
    let expected = std::env::var("TEST_SETUP_DATABASE_NAME")
        .expect("fault fixtures require an explicit isolated database name");
    assert!(expected.starts_with("aa_rbac_closure_"));
    let setup_role = std::env::var("AUTH_CLOSURE_SETUP_ROLE")
        .expect("fault fixtures require an explicit setup identity");
    let runtime_role = std::env::var("AUTH_CLOSURE_RUNTIME_ROLE")
        .expect("fault fixtures require an explicit runtime identity");
    let owner_role = std::env::var("AUTH_CLOSURE_OWNER_ROLE")
        .expect("fault fixtures require an explicit owner identity");
    let isolated_name = |value: &str| {
        value.starts_with("aa_rbac_closure_")
            && value.len() > "aa_rbac_closure_".len()
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    };
    assert!(
        isolated_name(&expected)
            && isolated_name(&setup_role)
            && isolated_name(&runtime_role)
            && isolated_name(&owner_role),
        "invalid isolated test identity"
    );
    assert!(
        setup_role != runtime_role && setup_role != owner_role && runtime_role != owner_role,
        "isolated test roles must differ"
    );
    assert_eq!(owner_role, "aa_rbac_closure_owner");
    let setup_url = std::env::var("TEST_SETUP_DATABASE_URL")
        .expect("fault fixtures require an explicit setup identity");
    let runtime_url =
        std::env::var("DATABASE_URL").expect("fault fixtures require an explicit runtime identity");
    let (setup_options, setup_host, setup_port) =
        isolated_options(&setup_url, &expected, &setup_role);
    let (_runtime_options, runtime_host, runtime_port) =
        isolated_options(&runtime_url, &expected, &runtime_role);
    assert!(
        setup_host == runtime_host && setup_port == runtime_port,
        "isolated setup and runtime endpoints differ"
    );
    let setup = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(3))
        .connect_with(
            setup_options.options([("statement_timeout", "5000"), ("lock_timeout", "2000")]),
        )
        .await
        .unwrap_or_else(|_| panic!("isolated setup identity is unavailable"));
    let identity_sql = "SELECT current_database()::text, session_user::text, current_user::text, \
                        pg_catalog.host(inet_server_addr())::text, inet_server_port()::integer";
    let runtime_identity: (String, String, String, Option<String>, Option<i32>) =
        sqlx::query_as(identity_sql)
            .fetch_one(runtime)
            .await
            .expect("read runtime database identity");
    let setup_identity: (String, String, String, Option<String>, Option<i32>) =
        sqlx::query_as(identity_sql)
            .fetch_one(&setup)
            .await
            .expect("read setup database identity");
    assert!(
        runtime_identity.0 == expected
            && setup_identity.0 == expected
            && runtime_identity.1 == runtime_role
            && runtime_identity.2 == runtime_role
            && setup_identity.1 == setup_role
            && setup_identity.2 == setup_role
            && runtime_identity.3.as_deref() == Some(runtime_host.as_str())
            && setup_identity.3.as_deref() == Some(setup_host.as_str())
            && runtime_identity.4 == Some(runtime_port as i32)
            && setup_identity.4 == Some(setup_port as i32)
            && setup_identity.3 == runtime_identity.3
            && setup_identity.4 == runtime_identity.4,
        "isolated setup and runtime identities differ"
    );

    let fixture_table_owners: (String, String, String) = sqlx::query_as(
        "SELECT (SELECT pg_catalog.pg_get_userbyid(relowner)::text FROM pg_catalog.pg_class \
         WHERE oid = 'public.registration_work'::regclass), \
         (SELECT pg_catalog.pg_get_userbyid(relowner)::text FROM pg_catalog.pg_class \
         WHERE oid = 'public.security_events'::regclass), \
         (SELECT pg_catalog.pg_get_userbyid(relowner)::text FROM pg_catalog.pg_class \
         WHERE oid = 'public.sensitive_reauth_challenges'::regclass)",
    )
    .fetch_one(&setup)
    .await
    .expect("read email-verification fixture table owners");
    assert_eq!(
        fixture_table_owners,
        (
            "aa_rbac_closure_owner".to_owned(),
            "atlas_auth_owner".to_owned(),
            "atlas_auth_owner".to_owned()
        ),
        "email-verification fixture tables must retain their canonical owners"
    );

    let setup_owner_memberships: (bool, bool) = sqlx::query_as(
        "SELECT pg_catalog.pg_has_role(session_user, 'aa_rbac_closure_owner', 'SET'), \
         NOT pg_catalog.pg_has_role(session_user, 'aa_rbac_closure_owner', 'USAGE')",
    )
    .fetch_one(&setup)
    .await
    .expect("read isolated setup role-switch privileges");
    assert!(
        setup_owner_memberships == (true, true),
        "isolated setup must retain its non-inheriting SET membership in the closure owner role"
    );

    let runtime_owner_memberships: (bool, bool, bool, bool) = sqlx::query_as(
        "SELECT pg_catalog.pg_has_role(target_role.oid, 'aa_rbac_closure_owner'::regrole, 'SET'), \
         pg_catalog.pg_has_role(target_role.oid, 'aa_rbac_closure_owner'::regrole, 'USAGE'), \
         pg_catalog.pg_has_role(target_role.oid, 'atlas_auth_owner'::regrole, 'SET'), \
         pg_catalog.pg_has_role(target_role.oid, 'atlas_auth_owner'::regrole, 'USAGE') \
         FROM pg_catalog.pg_roles target_role WHERE target_role.rolname::text = $1",
    )
    .bind(&runtime_role)
    .fetch_one(&setup)
    .await
    .expect("read isolated runtime role memberships");
    assert!(
        runtime_owner_memberships == (false, false, false, false),
        "runtime must not have fixture owner membership"
    );

    let setup_fixture_privileges: (bool, bool, bool, bool, bool) = sqlx::query_as(
        "SELECT has_table_privilege(session_user, 'public.registration_work', 'DELETE'), \
         has_table_privilege(session_user, 'public.security_events', 'DELETE'), \
         has_table_privilege(session_user, 'public.users', 'DELETE'), \
         has_table_privilege(session_user, 'public.registration_work', 'TRIGGER'), \
         has_schema_privilege(session_user, 'public', 'CREATE')",
    )
    .fetch_one(&setup)
    .await
    .expect("read isolated setup fixture privileges");
    assert!(
        setup_fixture_privileges == (true, true, true, true, true),
        "isolated setup lacks a required fixture-only privilege"
    );
    setup
}

async fn fixture_cleanup_pool(runtime: &PgPool) -> PgPool {
    setup_pool(runtime).await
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
        email_outbox_encryption_key: Sensitive::new(TEST_OUTBOX_KEY.to_string()),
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

fn assert_registration_continuation(body: &Value) -> String {
    let root = body.as_object().expect("registration response object");
    assert_eq!(root.len(), 2, "registration envelope must have two fields");
    assert_eq!(body["status"], "ok");
    let data = body["data"]
        .as_object()
        .expect("registration response data object");
    assert_eq!(
        data.len(),
        1,
        "registration data must contain only the continuation"
    );
    let secret = data["continuation_secret"]
        .as_str()
        .expect("registration continuation string");
    assert_eq!(secret.len(), 64);
    assert!(secret.bytes().all(|byte| byte.is_ascii_hexdigit()));
    secret.to_string()
}

#[derive(sqlx::FromRow)]
struct RegistrationResult {
    continuation_state: String,
    user_id: Option<Uuid>,
    challenge_id: Option<Uuid>,
    token_id: Option<Uuid>,
    work_state: String,
}

async fn drive_registration(
    pool: &PgPool,
    config: &AppConfig,
    secrets: &[String],
    expected_delivery: &str,
    workers: usize,
) -> Vec<RegistrationResult> {
    assert!((1..=2).contains(&workers));
    assert_eq!(std::env::var("RBAC_TEST_ISOLATED").as_deref(), Ok("1"));
    let expected = std::env::var("TEST_SETUP_DATABASE_NAME")
        .expect("registration workers require an explicit isolated database name");
    assert!(expected.starts_with("aa_rbac_closure_"));
    let actual: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(pool)
        .await
        .expect("read isolated worker database identity");
    assert!(
        actual == expected,
        "registration worker target must be isolated"
    );
    let state = AppState::new(
        config.clone(),
        pool.clone(),
        None,
        reqwest::Client::new(),
        DynEmailSender::from_config(config).expect("registration fixture sender"),
    );
    let mut handles = Vec::new();
    for _ in 0..workers {
        handles.push(tokio::spawn(api::modules::registration::worker_loop(
            state.clone(),
        )));
    }
    let outcome = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let mut results = Vec::new();
            let mut ready = true;
            for secret in secrets {
                let result = sqlx::query_as::<_, RegistrationResult>(
                    "SELECT continuation_state, user_id, challenge_id, token_id, work_state \
                     FROM registration_work WHERE continuation_hash = $1",
                )
                .bind(sha256_hex(secret))
                .fetch_one(pool)
                .await
                .map_err(|_| ())?;
                ready &= result.work_state == "done";
                if result.continuation_state == "real" {
                    let delivery = sqlx::query_scalar::<_, String>(
                        "SELECT state FROM email_outbox WHERE token_id = $1",
                    )
                    .bind(result.token_id)
                    .fetch_optional(pool)
                    .await
                    .map_err(|_| ())?;
                    ready &= delivery.as_deref() == Some(expected_delivery);
                } else {
                    ready &= result.continuation_state == "neutral";
                }
                results.push(result);
            }
            if ready {
                return Ok::<_, ()>(results);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    for handle in &handles {
        handle.abort();
    }
    let mut stopped = true;
    for handle in handles {
        stopped &= handle.await.is_err_and(|error| error.is_cancelled());
    }
    assert!(stopped, "registration fixture worker exited unexpectedly");
    match outcome {
        Ok(Ok(results)) => results,
        _ => panic!("registration fixture did not reach its expected durable state"),
    }
}

async fn registration_code(pool: &PgPool, token_id: Uuid) -> String {
    let (id, nonce, ciphertext): (Uuid, Vec<u8>, Vec<u8>) = sqlx::query_as(
        "SELECT id, payload_nonce, payload_ciphertext FROM email_outbox WHERE token_id = $1",
    )
    .bind(token_id)
    .fetch_one(pool)
    .await
    .expect("read isolated encrypted delivery");
    let key = outbox_crypto::parse_key(TEST_OUTBOX_KEY).unwrap();
    let plaintext = outbox_crypto::decrypt(&key, &nonce, &ciphertext, id.as_bytes())
        .expect("decrypt isolated registration fixture");
    let payload: Value = serde_json::from_slice(&plaintext).expect("decode isolated delivery");
    payload["sensitive_code"]
        .as_str()
        .expect("isolated delivery proof")
        .to_string()
}

async fn cleanup_registration(runtime: &PgPool, secrets: &[String]) {
    let cleanup_pool = fixture_cleanup_pool(runtime).await;
    for secret in secrets {
        sqlx::query("DELETE FROM registration_work WHERE continuation_hash = $1 OR parent_continuation_hash = $1")
            .bind(sha256_hex(secret)).execute(&cleanup_pool).await.expect("cleanup isolated continuation");
    }
    cleanup_pool.close().await;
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

async fn cleanup_user(runtime: &PgPool, user_id: Uuid) {
    let cleanup_pool = fixture_cleanup_pool(runtime).await;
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
    cleanup_pool.close().await;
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

type SessionEvidence = (
    Option<String>,
    Option<DateTime<Utc>>,
    Option<String>,
    Option<DateTime<Utc>>,
    Option<i64>,
);

async fn issued_session_evidence(pool: &PgPool, user_id: Uuid, body: &Value) -> SessionEvidence {
    let session_id = Uuid::parse_str(
        body["data"]["session"]["id"]
            .as_str()
            .expect("issued session identity"),
    )
    .expect("issued session UUID");
    sqlx::query_as(
        "SELECT primary_authentication_method, primary_authentication_verified_at, \
         second_factor_type, second_factor_verified_at, administrative_security_epoch \
         FROM sessions WHERE id = $1 AND user_id = $2",
    )
    .bind(session_id)
    .bind(user_id)
    .fetch_one(pool)
    .await
    .expect("read committed session authentication evidence")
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
    String,
) {
    sqlx::query_as(
        "SELECT password_hash, first_name, last_name, name, \
         email_verified_at IS NOT NULL, status, role FROM users WHERE id = $1",
    )
    .bind(user_id)
    .fetch_one(pool)
    .await
    .expect("read account snapshot")
}

async fn install_registration_intake_failure_trigger(pool: &PgPool) -> (String, String) {
    let setup = setup_pool(pool).await;
    let mut transaction = setup
        .begin()
        .await
        .expect("begin isolated intake fault setup");
    let suffix = Uuid::new_v4().simple().to_string();
    let function_name = format!("test_registration_intake_failure_{suffix}");
    let trigger_name = format!("test_registration_intake_failure_trigger_{suffix}");
    let function_sql = format!(
        r#"
CREATE FUNCTION "{function_name}"() RETURNS trigger
LANGUAGE plpgsql
AS $function$
BEGIN
    IF NEW.first_name = 'RegistrationFaultFixture' THEN
        RAISE EXCEPTION 'registration intake failure test trigger';
    END IF;
    RETURN NEW;
END;
$function$;
"#,
    );
    sqlx::query(&function_sql)
        .execute(&mut *transaction)
        .await
        .expect("install registration intake failure function");
    let trigger_sql = format!(
        r#"
CREATE TRIGGER "{trigger_name}"
BEFORE INSERT ON registration_work
FOR EACH ROW EXECUTE FUNCTION "{function_name}"();
"#,
    );
    sqlx::query(&trigger_sql)
        .execute(&mut *transaction)
        .await
        .expect("install registration intake failure trigger");
    transaction
        .commit()
        .await
        .expect("commit isolated intake fault setup");
    setup.close().await;
    (function_name, trigger_name)
}

async fn remove_registration_intake_failure_trigger(
    pool: &PgPool,
    function_name: &str,
    trigger_name: &str,
) {
    let setup = setup_pool(pool).await;
    let mut transaction = setup
        .begin()
        .await
        .expect("begin isolated intake trigger cleanup");
    sqlx::query("SET LOCAL ROLE aa_rbac_closure_owner")
        .execute(&mut *transaction)
        .await
        .expect("switch to canonical registration-work table owner");
    sqlx::query(&format!(
        "DROP TRIGGER IF EXISTS \"{trigger_name}\" ON registration_work"
    ))
    .execute(&mut *transaction)
    .await
    .expect("drop registration intake failure trigger as table owner");
    transaction
        .commit()
        .await
        .expect("commit isolated intake trigger cleanup");
    sqlx::query(&format!("DROP FUNCTION IF EXISTS \"{function_name}\"()"))
        .execute(&setup)
        .await
        .expect("remove registration intake failure function");
    setup.close().await;
}

// ---------------------------------------------------------------------------
// 1. Durable registration and delivery, no session until continuation proof
// ---------------------------------------------------------------------------

#[tokio::test]
async fn register_returns_continuation_and_verified_delivery_issues_session() {
    let pool = require_pool!();
    let config = log_sender_config();
    let app = test_app(&pool, config.clone(), log_sender(&config));
    let email = format!("registration-{}@example.test", Uuid::new_v4());
    let (status, body) = post_challenge(
        app.clone(),
        REGISTER_URI,
        None,
        next_addr(),
        json!({
            "email": email, "password": "Password123", "first_name": "Fernando Enrique",
            "last_name": "Montejo Herrera"
        }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "registration intake must be accepted"
    );
    let secret = assert_registration_continuation(&body);
    assert_eq!(
        user_count_by_email(&pool, &email).await,
        0,
        "intake must not create an account"
    );
    let mut results = drive_registration(&pool, &config, &[secret.clone()], "sent", 1).await;
    let result = results.remove(0);
    assert_eq!(result.continuation_state, "real");
    let user_id = result.user_id.expect("real registration user");
    let challenge_id = result.challenge_id.expect("real registration challenge");
    let token_id = result.token_id.expect("real registration token");
    assert_eq!(user_id_by_email(&pool, &email).await, user_id);
    let identity: (Option<String>, Option<String>, Option<String>, bool, bool) = sqlx::query_as(
        "SELECT first_name, last_name, name, password_hash IS NOT NULL, email_verified_at IS NOT NULL FROM users WHERE id = $1",
    ).bind(user_id).fetch_one(&pool).await.expect("read registration identity");
    assert_eq!(
        identity,
        (
            Some("Fernando Enrique".into()),
            Some("Montejo Herrera".into()),
            Some("Fernando Enrique Montejo Herrera".into()),
            true,
            false
        )
    );
    assert_eq!(user_count_by_email(&pool, &email).await, 1);
    assert_eq!(token_count(&pool, user_id).await, 1);
    assert_eq!(
        repository::count_tokens_in_window(&pool, user_id)
            .await
            .unwrap(),
        1
    );
    assert_eq!(email_verification_challenge_count(&pool, user_id).await, 1);
    let challenge_type: String =
        sqlx::query_scalar("SELECT challenge_type FROM auth_challenges WHERE id = $1")
            .bind(challenge_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(challenge_type, "email_verification_login");
    assert_eq!(session_count(&pool, user_id).await, 0);
    assert_eq!(refresh_token_count(&pool, user_id).await, 0);
    let code = registration_code(&pool, token_id).await;
    let (verify_status, verify_body) = post_challenge(
        app,
        "/auth/registration-continuation/verify",
        None,
        next_addr(),
        json!({ "continuation_secret": secret, "code": code }),
    )
    .await;
    assert_eq!(
        verify_status,
        StatusCode::OK,
        "delivered continuation proof must verify"
    );
    assert!(verify_body["data"]["tokens"]["access_token"]
        .as_str()
        .is_some());
    assert!(verify_body["data"].get("session").is_some());
    let verified: bool =
        sqlx::query_scalar("SELECT email_verified_at IS NOT NULL FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    let token_used: bool = sqlx::query_scalar(
        "SELECT used_at IS NOT NULL FROM email_verification_tokens WHERE id = $1",
    )
    .bind(token_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    let challenge_used: bool =
        sqlx::query_scalar("SELECT used_at IS NOT NULL FROM auth_challenges WHERE id = $1")
            .bind(challenge_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(verified && token_used && challenge_used);
    assert_eq!(session_count(&pool, user_id).await, 1);
    assert_eq!(refresh_token_count(&pool, user_id).await, 1);
    assert_eq!(
        issued_session_evidence(&pool, user_id, &verify_body).await,
        (None, None, None, None, None),
        "registration completion must not invent authentication proofs"
    );
    cleanup_registration(&pool, &[secret]).await;
    cleanup_user(&pool, user_id).await;
}

#[tokio::test]
#[ignore = "requires explicitly authorized isolated PostgreSQL identities and database"]
async fn privileged_registration_continuation_verifies_email_without_issuing_session() {
    let pools = auth_closure::try_pools(8)
        .await
        .expect("explicit isolated PostgreSQL identities are required");
    let config = log_sender_config();
    let app = test_app(&pools.runtime, config.clone(), log_sender(&config));
    let email = format!("privileged-registration-{}@example.test", Uuid::new_v4());

    let (register_status, register_body) = post_challenge(
        app.clone(),
        REGISTER_URI,
        None,
        next_addr(),
        json!({
            "email": email,
            "password": "Password123",
            "first_name": "Synthetic",
            "last_name": "Administrator"
        }),
    )
    .await;
    assert_eq!(
        register_status,
        StatusCode::OK,
        "registration intake must be accepted"
    );
    let secret = assert_registration_continuation(&register_body);
    let mut results =
        drive_registration(&pools.runtime, &config, &[secret.clone()], "sent", 1).await;
    let result = results.remove(0);
    assert_eq!(result.continuation_state, "real");
    let user_id = result.user_id.expect("synthetic registration user");
    let challenge_id = result
        .challenge_id
        .expect("synthetic registration challenge");
    let token_id = result.token_id.expect("synthetic verification token");
    let code = registration_code(&pools.setup, token_id).await;
    assert_eq!(
        code.len(),
        8,
        "stored verification code has the expected length"
    );

    let initial_state: (String, String, bool, bool, bool) = sqlx::query_as(
        "SELECT u.role, u.status, u.email_verified_at IS NOT NULL, \
         t.used_at IS NULL AND t.expires_at > NOW(), \
         c.used_at IS NULL AND c.expires_at > NOW() \
         FROM users u \
         JOIN email_verification_tokens t ON t.id = $2 AND t.user_id = u.id \
         JOIN auth_challenges c ON c.id = $3 AND c.user_id = u.id \
         WHERE u.id = $1",
    )
    .bind(user_id)
    .bind(token_id)
    .bind(challenge_id)
    .fetch_one(&pools.setup)
    .await
    .expect("read active synthetic verification request");
    assert_eq!(
        initial_state,
        ("user".into(), "active".into(), false, true, true),
        "registration must create an active ordinary account with live verification evidence"
    );
    let initial_challenge_proof: (Option<String>, Option<DateTime<Utc>>, Option<i64>) =
        sqlx::query_as(
            "SELECT primary_authentication_method, primary_authentication_verified_at, \
             administrative_security_epoch FROM auth_challenges WHERE id = $1 AND user_id = $2",
        )
        .bind(challenge_id)
        .bind(user_id)
        .fetch_one(&pools.setup)
        .await
        .expect("read registration challenge authentication evidence");
    assert_eq!(
        initial_challenge_proof,
        (None, None, None),
        "registration email proof must not carry local-password assurance"
    );
    assert_eq!(session_count(&pools.setup, user_id).await, 0);
    assert_eq!(refresh_token_count(&pools.setup, user_id).await, 0);

    let role: String = sqlx::query_scalar(
        "UPDATE users SET role = 'admin' WHERE id = $1 AND role = 'user' RETURNING role",
    )
    .bind(user_id)
    .fetch_one(&pools.setup)
    .await
    .expect("assign the synthetic privileged role through isolated setup identity");
    assert_eq!(role, "admin");

    let (verify_status, verify_body) = post_challenge(
        app,
        "/auth/registration-continuation/verify",
        None,
        next_addr(),
        json!({ "continuation_secret": secret, "code": code }),
    )
    .await;

    let verified_state: (String, String, bool) = sqlx::query_as(
        "SELECT role, status, email_verified_at IS NOT NULL FROM users WHERE id = $1",
    )
    .bind(user_id)
    .fetch_one(&pools.setup)
    .await
    .expect("read committed email-verification result");
    let token_used: bool = sqlx::query_scalar(
        "SELECT used_at IS NOT NULL FROM email_verification_tokens \
         WHERE id = $1 AND user_id = $2",
    )
    .bind(token_id)
    .bind(user_id)
    .fetch_one(&pools.setup)
    .await
    .expect("read verification-token consumption");
    let challenge_used: bool = sqlx::query_scalar(
        "SELECT used_at IS NOT NULL FROM auth_challenges WHERE id = $1 AND user_id = $2",
    )
    .bind(challenge_id)
    .bind(user_id)
    .fetch_one(&pools.setup)
    .await
    .expect("read verification-challenge consumption");
    let challenge_proof_after_verification: (Option<String>, Option<DateTime<Utc>>, Option<i64>) =
        sqlx::query_as(
            "SELECT primary_authentication_method, primary_authentication_verified_at, \
         administrative_security_epoch FROM auth_challenges WHERE id = $1 AND user_id = $2",
        )
        .bind(challenge_id)
        .bind(user_id)
        .fetch_one(&pools.setup)
        .await
        .expect("read registration challenge evidence after email verification");

    assert_eq!(
        verify_status,
        StatusCode::UNAUTHORIZED,
        "privileged session issuance without trusted local authentication evidence must be denied"
    );
    assert_eq!(verified_state, ("admin".into(), "active".into(), true));
    assert!(token_used, "valid verification token must be consumed");
    assert!(
        challenge_used,
        "valid registration challenge must be consumed"
    );
    assert_eq!(
        challenge_proof_after_verification,
        (None, None, None),
        "email verification must not establish primary-authentication assurance"
    );
    assert!(verify_body["data"].get("session").is_none());
    assert!(verify_body["data"]["tokens"]["access_token"]
        .as_str()
        .is_none());
    assert!(verify_body["data"]["tokens"]["refresh_token"]
        .as_str()
        .is_none());
    assert_eq!(session_count(&pools.setup, user_id).await, 0);
    assert_eq!(refresh_token_count(&pools.setup, user_id).await, 0);

    cleanup_registration(&pools.runtime, &[secret]).await;
    cleanup_user(&pools.runtime, user_id).await;
}

// ---------------------------------------------------------------------------
// 2. Duplicate email on register → 200 anti-enumeration response
// ---------------------------------------------------------------------------

#[tokio::test]
async fn register_duplicate_email_returns_200_with_indistinguishable_response() {
    let pool = require_pool!();
    let config = log_sender_config();
    let app = test_app(&pool, config.clone(), log_sender(&config));
    let local_email = format!("duplicate-{}@example.test", Uuid::new_v4());
    let (first_status, first_body) = post_challenge(app.clone(), REGISTER_URI, None, next_addr(), json!({
        "email": local_email, "password": "Password123", "first_name": "Local", "last_name": "User"
    })).await;
    assert_eq!(first_status, StatusCode::OK);
    let first_secret = assert_registration_continuation(&first_body);
    let first = drive_registration(&pool, &config, &[first_secret.clone()], "sent", 1)
        .await
        .remove(0);
    let local_user_id = first.user_id.unwrap();
    let local_snapshot = account_snapshot(&pool, local_user_id).await;
    let local_counts = (
        user_count_by_email(&pool, &local_email).await,
        session_count(&pool, local_user_id).await,
        refresh_token_count(&pool, local_user_id).await,
        oauth_account_count(&pool, local_user_id).await,
        token_count(&pool, local_user_id).await,
        email_verification_challenge_count(&pool, local_user_id).await,
        repository::count_tokens_in_window(&pool, local_user_id)
            .await
            .unwrap(),
    );
    let (google_user_id, google_email) = insert_google_only_user(&pool).await;
    let google_snapshot = account_snapshot(&pool, google_user_id).await;
    let google_counts = (
        user_count_by_email(&pool, &google_email).await,
        session_count(&pool, google_user_id).await,
        refresh_token_count(&pool, google_user_id).await,
        oauth_account_count(&pool, google_user_id).await,
        token_count(&pool, google_user_id).await,
        email_verification_challenge_count(&pool, google_user_id).await,
        repository::count_tokens_in_window(&pool, google_user_id)
            .await
            .unwrap(),
    );
    let mut duplicate_secrets = Vec::new();
    for email in [&local_email, &google_email] {
        let (status, body) = post_challenge(app.clone(), REGISTER_URI, None, next_addr(), json!({
            "email": email, "password": "ChangedPassword123", "first_name": "Changed", "last_name": "Attempt"
        })).await;
        assert_eq!(status, StatusCode::OK);
        duplicate_secrets.push(assert_registration_continuation(&body));
    }
    assert!(
        duplicate_secrets[0] != duplicate_secrets[1]
            && duplicate_secrets
                .iter()
                .all(|secret| secret != &first_secret)
    );
    let duplicate_results = drive_registration(&pool, &config, &duplicate_secrets, "sent", 1).await;
    for result in duplicate_results {
        assert_eq!(result.continuation_state, "neutral");
        assert!(
            result.user_id.is_none() && result.challenge_id.is_none() && result.token_id.is_none()
        );
    }
    let real_code = registration_code(&pool, first.token_id.unwrap()).await;
    let mut statuses = Vec::new();
    for secret in [&first_secret, &duplicate_secrets[0], &duplicate_secrets[1]] {
        let (status, body) = post_challenge(
            app.clone(),
            "/auth/registration-continuation/status",
            None,
            next_addr(),
            json!({ "continuation_secret": secret }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        statuses.push(body);
    }
    assert_eq!(statuses[0], statuses[1]);
    assert_eq!(statuses[1], statuses[2]);
    for secret in &duplicate_secrets {
        let (status, body) = post_challenge(
            app.clone(),
            "/auth/registration-continuation/verify",
            None,
            next_addr(),
            json!({ "continuation_secret": secret, "code": real_code }),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body.get("data").is_none());
    }
    assert!(
        account_snapshot(&pool, local_user_id).await == local_snapshot,
        "local duplicate must not mutate credentials, identity, verification or status"
    );
    assert!(
        account_snapshot(&pool, google_user_id).await == google_snapshot,
        "Google duplicate must not mutate credentials, identity, verification or status"
    );
    for (id, email, expected) in [
        (local_user_id, &local_email, local_counts),
        (google_user_id, &google_email, google_counts),
    ] {
        let actual = (
            user_count_by_email(&pool, email).await,
            session_count(&pool, id).await,
            refresh_token_count(&pool, id).await,
            oauth_account_count(&pool, id).await,
            token_count(&pool, id).await,
            email_verification_challenge_count(&pool, id).await,
            repository::count_tokens_in_window(&pool, id).await.unwrap(),
        );
        assert_eq!(
            actual, expected,
            "duplicate must not create account, authentication or delivery state"
        );
    }
    let outbox_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM email_outbox WHERE user_id IN ($1, $2)")
            .bind(local_user_id)
            .bind(google_user_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        outbox_count, 1,
        "only the original real registration may queue delivery"
    );
    duplicate_secrets.push(first_secret);
    cleanup_registration(&pool, &duplicate_secrets).await;
    cleanup_user(&pool, local_user_id).await;
    cleanup_user(&pool, google_user_id).await;
}

// ---------------------------------------------------------------------------
// 2a. Concurrent new registration → one user and one verification flow
// ---------------------------------------------------------------------------

#[tokio::test]
async fn concurrent_register_same_email_creates_one_user_and_one_flow() {
    let pool = require_pool!();
    let config = log_sender_config();
    let app = test_app(&pool, config.clone(), log_sender(&config));
    let email = format!("concurrent-register-{}@example.test", Uuid::new_v4());
    let payload = json!({ "email": email, "password": "Password123", "first_name": "Concurrent", "last_name": "Registration" });
    let first = post_challenge(
        app.clone(),
        REGISTER_URI,
        None,
        next_addr(),
        payload.clone(),
    );
    let second = post_challenge(app, REGISTER_URI, None, next_addr(), payload);
    let ((first_status, first_body), (second_status, second_body)) = tokio::join!(first, second);
    assert_eq!(
        [first_status, second_status],
        [StatusCode::OK, StatusCode::OK]
    );
    let secrets = [
        assert_registration_continuation(&first_body),
        assert_registration_continuation(&second_body),
    ];
    assert!(secrets[0] != secrets[1]);
    assert_eq!(
        user_count_by_email(&pool, &email).await,
        0,
        "concurrent intake must not create users"
    );
    let results = drive_registration(&pool, &config, &secrets, "sent", 2).await;
    assert_eq!(
        results
            .iter()
            .filter(|row| row.continuation_state == "real")
            .count(),
        1
    );
    assert_eq!(
        results
            .iter()
            .filter(|row| row.continuation_state == "neutral")
            .count(),
        1
    );
    let user_id = user_id_by_email(&pool, &email).await;
    assert_eq!(user_count_by_email(&pool, &email).await, 1);
    assert_eq!(token_count(&pool, user_id).await, 1);
    assert_eq!(email_verification_challenge_count(&pool, user_id).await, 1);
    assert_eq!(session_count(&pool, user_id).await, 0);
    assert_eq!(refresh_token_count(&pool, user_id).await, 0);
    let deliveries: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM email_outbox WHERE user_id = $1")
            .bind(user_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(deliveries, 1);
    cleanup_registration(&pool, &secrets).await;
    cleanup_user(&pool, user_id).await;
}

// ---------------------------------------------------------------------------
// 2b. Registration intake persistence failures make both branches fail closed
// ---------------------------------------------------------------------------

#[tokio::test]
async fn registration_and_duplicate_intake_failures_are_both_fail_closed() {
    let pool = require_pool!();
    let config = log_sender_config();
    let app = test_app(&pool, config.clone(), log_sender(&config));
    let (duplicate_user_id, duplicate_email) = insert_user(&pool, "Password123", false).await;
    let duplicate_snapshot = account_snapshot(&pool, duplicate_user_id).await;
    let new_email = format!("intake-failure-{}@example.test", Uuid::new_v4());
    let (function_name, trigger_name) = install_registration_intake_failure_trigger(&pool).await;
    let mut responses = Vec::new();
    for email in [&new_email, &duplicate_email] {
        responses.push(post_challenge(app.clone(), REGISTER_URI, None, next_addr(), json!({
            "email": email, "password": "ChangedPassword123", "first_name": "RegistrationFaultFixture",
            "last_name": "Failure"
        })).await);
    }
    remove_registration_intake_failure_trigger(&pool, &function_name, &trigger_name).await;
    for (status, body) in responses {
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(body["error"]["code"], "internal");
        assert_eq!(body["error"]["message"], "An internal error occurred");
        assert!(body.get("data").is_none());
    }
    assert_eq!(user_count_by_email(&pool, &new_email).await, 0);
    assert!(account_snapshot(&pool, duplicate_user_id).await == duplicate_snapshot);
    assert_eq!(token_count(&pool, duplicate_user_id).await, 0);
    assert_eq!(
        email_verification_challenge_count(&pool, duplicate_user_id).await,
        0
    );
    assert_eq!(session_count(&pool, duplicate_user_id).await, 0);
    assert_eq!(refresh_token_count(&pool, duplicate_user_id).await, 0);
    let intake_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM registration_work WHERE email IN ($1, $2)")
            .bind(&new_email)
            .bind(&duplicate_email)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        intake_count, 0,
        "failed durable intake must leave no queued work"
    );
    cleanup_user(&pool, duplicate_user_id).await;
}

// ---------------------------------------------------------------------------
// 2c. Registration delivery failure retains retry state without activating proof
// ---------------------------------------------------------------------------

#[tokio::test]
async fn register_delivery_failure_preserves_retry_without_activating_credentials() {
    let pool = require_pool!();
    let config = AppConfig {
        email_provider: "smtp".into(),
        email_from: "no-reply@example.test".into(),
        smtp_host: "127.0.0.1".into(),
        smtp_port: 1,
        smtp_tls_mode: SmtpTlsMode::Starttls,
        email_outbox_encryption_key: Sensitive::new(TEST_OUTBOX_KEY.into()),
        ..AppConfig::default()
    };
    let app = test_app(
        &pool,
        config.clone(),
        DynEmailSender::from_config(&config).unwrap(),
    );
    let email = format!("delivery-failure-{}@example.test", Uuid::new_v4());
    let (status, body) = post_challenge(app.clone(), REGISTER_URI, None, next_addr(), json!({
        "email": email, "password": "Password123", "first_name": "Delivery", "last_name": "Failure"
    })).await;
    assert_eq!(status, StatusCode::OK);
    let secret = assert_registration_continuation(&body);
    let result = drive_registration(&pool, &config, &[secret.clone()], "retry", 1)
        .await
        .remove(0);
    let user_id = result.user_id.unwrap();
    let token_id = result.token_id.unwrap();
    let challenge_id = result.challenge_id.unwrap();
    assert_eq!(result.continuation_state, "real");
    assert_eq!(user_count_by_email(&pool, &email).await, 1);
    let account: (String, bool) =
        sqlx::query_as("SELECT status, email_verified_at IS NOT NULL FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(account, ("active".to_string(), false));
    let delivery: (String, i32, bool, bool) = sqlx::query_as(
        "SELECT state, attempts, octet_length(payload_ciphertext) > 0, last_error_category IS NOT NULL FROM email_outbox WHERE token_id = $1",
    ).bind(token_id).fetch_one(&pool).await.unwrap();
    assert_eq!(delivery, ("retry".to_string(), 1, true, true));
    assert_eq!(token_count(&pool, user_id).await, 1);
    assert_eq!(email_verification_challenge_count(&pool, user_id).await, 1);
    let token_inactive: bool = sqlx::query_scalar(
        "SELECT used_at IS NOT NULL FROM email_verification_tokens WHERE id = $1",
    )
    .bind(token_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        token_inactive,
        "failed SMTP must not activate the pending verification token"
    );
    let pending_code = registration_code(&pool, token_id).await;
    let (verify_status, verify_body) = post_challenge(
        app,
        "/auth/registration-continuation/verify",
        None,
        next_addr(),
        json!({ "continuation_secret": secret, "code": pending_code }),
    )
    .await;
    assert_eq!(verify_status, StatusCode::BAD_REQUEST);
    assert!(verify_body.get("data").is_none());
    let verified: bool =
        sqlx::query_scalar("SELECT email_verified_at IS NOT NULL FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    let challenge_used: bool =
        sqlx::query_scalar("SELECT used_at IS NOT NULL FROM auth_challenges WHERE id = $1")
            .bind(challenge_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(!verified && !challenge_used);
    assert_eq!(session_count(&pool, user_id).await, 0);
    assert_eq!(refresh_token_count(&pool, user_id).await, 0);
    cleanup_registration(&pool, &[secret]).await;
    cleanup_user(&pool, user_id).await;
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
        app.clone(),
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

    // Then: challenge creation succeeds without consuming account delivery capacity.
    assert_eq!(status, StatusCode::OK, "unexpected login response status");
    let data = &body["data"];
    assert_eq!(data["challenge_type"], "email_verification_login");
    assert!(data["challenge_token"].as_str().is_some());
    assert!(data.get("tokens").is_none(), "no tokens expected");
    assert!(data.get("session").is_none(), "no session expected");
    assert_eq!(account_window_before, 0);
    assert_eq!(account_window_after, account_window_before);
    assert_eq!(tokens, 0, "login must NOT auto-send a verification email");
    assert_eq!(challenge_count, 1, "login must create one challenge");
    assert_eq!(sessions, 0, "unverified login must not create a session");
    let challenge_id = Uuid::parse_str(
        data["challenge_token"]
            .as_str()
            .expect("login verification challenge"),
    )
    .expect("login verification challenge UUID");
    let primary: (Option<String>, Option<DateTime<Utc>>, Option<i64>) = sqlx::query_as(
        "SELECT primary_authentication_method, primary_authentication_verified_at, \
         administrative_security_epoch FROM auth_challenges WHERE id = $1 AND user_id = $2",
    )
    .bind(challenge_id)
    .bind(user_id)
    .fetch_one(&pool)
    .await
    .expect("read committed login verification proof");
    assert_eq!(primary.0.as_deref(), Some("password"));
    assert!(primary.1.is_some());
    assert_eq!(primary.2, Some(0));
    insert_known_token(&pool, user_id, "12345678").await;
    let (verify_status, verify_body) = post_challenge(
        app,
        CHALLENGE_VERIFY_URI,
        None,
        next_addr(),
        json!({ "challenge_token": challenge_id, "code": "12345678" }),
    )
    .await;
    assert_eq!(
        verify_status,
        StatusCode::OK,
        "login-origin verification failed"
    );
    let evidence = issued_session_evidence(&pool, user_id, &verify_body).await;
    assert_eq!((evidence.0, evidence.1, evidence.4), primary);
    assert_eq!((evidence.2, evidence.3), (None, None));
    cleanup_user(&pool, user_id).await;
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
    let evidence = issued_session_evidence(&pool, user_id, &body).await;

    cleanup_user(&pool, user_id).await;

    assert_eq!(status, StatusCode::OK, "unexpected verified login status");
    let data = &body["data"];
    assert!(
        data["tokens"]["access_token"].as_str().is_some(),
        "access token expected"
    );
    assert!(data.get("session").is_some(), "session expected");
    assert!(
        data.get("challenge_token").is_none(),
        "verified user must not get a challenge"
    );
    assert_eq!(sessions, 1, "a session row must exist");
    assert_eq!(evidence.0.as_deref(), Some("password"));
    assert!(evidence.1.is_some());
    assert_eq!((evidence.2, evidence.3, evidence.4), (None, None, Some(0)));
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
    let evidence = issued_session_evidence(&pool, user_id, &body).await;

    cleanup_user(&pool, user_id).await;

    assert_eq!(status, StatusCode::OK, "unexpected verification status");
    let data = &body["data"];
    assert!(
        data["tokens"]["access_token"].as_str().is_some(),
        "tokens expected"
    );
    assert!(data.get("session").is_some(), "session expected");
    assert!(email_verified, "users.email_verified_at must be set");
    assert!(token_used, "token used_at must be set");
    assert!(challenge_used, "challenge used_at must be set");
    assert_eq!(sessions, 1, "a session row must exist");
    assert_eq!(
        evidence,
        (None, None, None, None, None),
        "verification without a trusted primary proof must not invent assurance"
    );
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
        "INSERT INTO email_verification_tokens (user_id, token_hash, generation, expires_at, created_at, used_at) \
         VALUES ($1, $2, 1, NOW() + INTERVAL '15 minutes', NOW() - INTERVAL '10 minutes', NOW())",
    )
    .bind(user_id)
    .bind(sha256_hex("RESEND01"))
    .execute(&pool)
    .await
    .expect("insert prior resend token");

    sqlx::query(
        "INSERT INTO email_verification_tokens (user_id, token_hash, generation, expires_at, created_at) \
         VALUES ($1, $2, 2, NOW() + INTERVAL '15 minutes', NOW() - INTERVAL '4 minutes')",
    )
    .bind(user_id)
    .bind(sha256_hex("RESEND02"))
    .execute(&pool)
    .await
    .expect("insert prior resend token");
    sqlx::query("UPDATE users SET email_verification_generation = 2 WHERE id = $1")
        .bind(user_id)
        .execute(&pool)
        .await
        .expect("align isolated generation counter");
    assert_eq!(
        repository::count_tokens_in_window(&pool, user_id)
            .await
            .unwrap(),
        2
    );
    assert!(!repository::resend_cooldown_active(&pool, user_id)
        .await
        .unwrap());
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
