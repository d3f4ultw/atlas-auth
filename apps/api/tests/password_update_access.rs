//! Focused integration coverage for the action-bound password-update access
//! grant. The test exercises the AuthServer router directly; the BFF remains
//! responsible for keeping the opaque challenge handle in an HttpOnly cookie.

#[path = "support/auth_closure.rs"]
mod auth_closure;

use auth_closure::{try_pools, TestPools};

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::str::FromStr;
use std::time::Duration;

use api::common::crypto::{self, hash_password};
use api::common::email::{DynEmailSender, Sensitive};
use api::common::errors::AppError;
use api::common::jwt::encode_access_token;
use api::config::AppConfig;
use api::modules::auth::{dto::ChangePasswordRequest, service::change_password};
use api::modules::two_factor::service::{build_totp, finalize_password_update_access};
use api::{build_app, AppState};
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use axum::Router;
use chrono::{DateTime, Utc};
use reqwest::Url;
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::{postgres::PgConnectOptions, PgPool};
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

async fn task_setup_pool(runtime: &PgPool) -> PgPool {
    assert_eq!(
        std::env::var("AUTH_CLOSURE_ISOLATED").as_deref(),
        Ok("1"),
        "isolated closure mode is required"
    );
    assert_eq!(
        std::env::var("RBAC_TEST_ISOLATED").as_deref(),
        Ok("1"),
        "isolated test mode is required"
    );
    assert!(
        std::env::vars_os().all(|(key, _)| !key.to_string_lossy().starts_with("PG")),
        "ambient PostgreSQL variables are not permitted"
    );

    let database =
        std::env::var("TEST_SETUP_DATABASE_NAME").expect("isolated test database name is required");
    let setup_role =
        std::env::var("AUTH_CLOSURE_SETUP_ROLE").expect("isolated setup identity is required");
    let runtime_role =
        std::env::var("AUTH_CLOSURE_RUNTIME_ROLE").expect("isolated runtime identity is required");
    let owner_role =
        std::env::var("AUTH_CLOSURE_OWNER_ROLE").expect("isolated owner identity is required");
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
    let runtime_url =
        std::env::var("DATABASE_URL").expect("isolated runtime database URL is required");
    let (setup_options, setup_host, setup_port) =
        isolated_options(&setup_url, &database, &setup_role);
    let (_runtime_options, runtime_host, runtime_port) =
        isolated_options(&runtime_url, &database, &runtime_role);
    assert!(
        setup_host == runtime_host && setup_port == runtime_port,
        "isolated setup and runtime endpoints differ"
    );

    let setup = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .acquire_timeout(Duration::from_secs(3))
        .connect_with(
            setup_options.options([("statement_timeout", "5000"), ("lock_timeout", "2000")]),
        )
        .await
        .unwrap_or_else(|_| panic!("isolated setup connection unavailable"));
    let identity_sql = "SELECT current_database()::text, session_user::text, current_user::text, \
                        pg_catalog.host(inet_server_addr())::text, inet_server_port()::integer";
    let setup_actual: (String, String, String, Option<String>, Option<i32>) =
        sqlx::query_as(identity_sql)
            .fetch_one(&setup)
            .await
            .unwrap_or_else(|_| panic!("isolated setup identity unavailable"));
    let runtime_actual: (String, String, String, Option<String>, Option<i32>) =
        sqlx::query_as(identity_sql)
            .fetch_one(runtime)
            .await
            .unwrap_or_else(|_| panic!("isolated runtime identity unavailable"));
    assert!(
        setup_actual.0 == database
            && runtime_actual.0 == database
            && setup_actual.1 == setup_role
            && setup_actual.2 == setup_role
            && runtime_actual.1 == runtime_role
            && runtime_actual.2 == runtime_role
            && setup_actual.3.as_deref() == Some(setup_host.as_str())
            && runtime_actual.3.as_deref() == Some(runtime_host.as_str())
            && setup_actual.4 == Some(setup_port as i32)
            && runtime_actual.4 == Some(runtime_port as i32)
            && setup_actual.3 == runtime_actual.3
            && setup_actual.4 == runtime_actual.4,
        "isolated setup and runtime identities differ"
    );

    let fixture_table_owners: (String, String) = sqlx::query_as(
        "SELECT (SELECT pg_catalog.pg_get_userbyid(relowner)::text FROM pg_catalog.pg_class \
         WHERE oid = 'public.security_events'::regclass), \
         (SELECT pg_catalog.pg_get_userbyid(relowner)::text FROM pg_catalog.pg_class \
         WHERE oid = 'public.sensitive_reauth_challenges'::regclass)",
    )
    .fetch_one(&setup)
    .await
    .expect("read password-update fixture table owners");
    assert_eq!(
        fixture_table_owners,
        ("atlas_auth_owner".to_owned(), "atlas_auth_owner".to_owned()),
        "password-update fixture tables must retain their canonical owner"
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
        "SELECT pg_catalog.pg_has_role(target_role.oid, 'atlas_auth_owner'::regrole, 'SET'), \
         pg_catalog.pg_has_role(target_role.oid, 'atlas_auth_owner'::regrole, 'USAGE'), \
         pg_catalog.pg_has_role(target_role.oid, 'aa_rbac_closure_owner'::regrole, 'SET'), \
         pg_catalog.pg_has_role(target_role.oid, 'aa_rbac_closure_owner'::regrole, 'USAGE') \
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
        "SELECT has_table_privilege(session_user, 'public.security_events', 'DELETE'), \
         has_table_privilege(session_user, 'public.users', 'DELETE'), \
         has_table_privilege(session_user, 'public.security_events', 'TRIGGER'), \
         has_table_privilege(session_user, 'public.sensitive_reauth_challenges', 'TRIGGER'), \
         has_schema_privilege(session_user, 'public', 'CREATE')",
    )
    .fetch_one(&setup)
    .await
    .expect("read isolated setup fixture privileges");
    assert!(
        setup_fixture_privileges == (true, true, true, true, true),
        "isolated setup lacks a required fixture-only privilege"
    );

    let cleanup_helper_contract: bool = sqlx::query_scalar(
        "SELECT p.proowner = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = 'atlas_auth_owner') \
         AND p.prosecdef \
         AND COALESCE(p.proconfig, ARRAY[]::text[]) @> ARRAY['search_path=pg_catalog']::text[] \
         AND has_function_privilege(session_user, p.oid, 'EXECUTE') \
         AND NOT has_function_privilege($1::regrole, p.oid, 'EXECUTE') \
         AND NOT EXISTS ( \
             SELECT FROM pg_catalog.aclexplode(COALESCE(p.proacl, pg_catalog.acldefault('f', p.proowner))) acl \
             WHERE acl.privilege_type = 'EXECUTE' AND acl.grantee = 0 \
         ) \
         AND NOT EXISTS ( \
             SELECT FROM pg_catalog.aclexplode(COALESCE(p.proacl, pg_catalog.acldefault('f', p.proowner))) acl \
             WHERE acl.privilege_type = 'EXECUTE' \
               AND acl.grantee <> p.proowner \
               AND acl.grantee <> (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = session_user) \
         ) \
         FROM pg_catalog.pg_proc p \
         WHERE p.oid = 'public.aa_pw_grant_drop_fault_trigger(text,text)'::pg_catalog.regprocedure",
    )
    .bind(&runtime_role)
    .fetch_one(&setup)
    .await
    .expect("read isolated fault-trigger cleanup helper contract");
    assert!(
        cleanup_helper_contract,
        "isolated fault-trigger cleanup helper must remain owner-controlled"
    );

    let event_acl_helper_contract: bool = sqlx::query_scalar(
        "SELECT count(*) = 2 AND bool_and( \
            p.proowner = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = 'atlas_auth_owner') \
            AND p.prosecdef \
            AND COALESCE(p.proconfig, ARRAY[]::text[]) @> ARRAY['search_path=pg_catalog']::text[] \
            AND has_function_privilege('aa_rbac_closure_owner', p.oid, 'EXECUTE') \
            AND NOT has_function_privilege($1::regrole, p.oid, 'EXECUTE') \
            AND NOT EXISTS ( \
                SELECT FROM pg_catalog.aclexplode(COALESCE(p.proacl, pg_catalog.acldefault('f', p.proowner))) acl \
                WHERE acl.privilege_type = 'EXECUTE' AND acl.grantee = 0 \
            ) \
            AND EXISTS ( \
                SELECT FROM pg_catalog.aclexplode(COALESCE(p.proacl, pg_catalog.acldefault('f', p.proowner))) acl \
                WHERE acl.privilege_type = 'EXECUTE' \
                  AND acl.grantee = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = 'aa_rbac_closure_owner') \
            ) \
            AND NOT EXISTS ( \
                SELECT FROM pg_catalog.aclexplode(COALESCE(p.proacl, pg_catalog.acldefault('f', p.proowner))) acl \
                WHERE acl.privilege_type = 'EXECUTE' \
                  AND acl.grantee <> p.proowner \
                  AND acl.grantee <> (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = 'aa_rbac_closure_owner') \
            ) \
         ) \
         FROM pg_catalog.pg_proc p \
         WHERE p.oid IN ( \
             'public.aa_pw_revoke_runtime_security_events_acl()'::pg_catalog.regprocedure, \
             'public.aa_pw_restore_runtime_security_events_acl()'::pg_catalog.regprocedure \
         )",
    )
    .bind(&runtime_role)
    .fetch_one(&setup)
    .await
    .expect("read isolated security-event ACL helper contract");
    assert!(
        event_acl_helper_contract,
        "isolated security-event ACL helpers must remain owner-controlled"
    );
    setup
}

fn hash_test_recovery_code(code: &str) -> String {
    hex::encode(Sha256::digest(code.as_bytes()))
}

async fn cleanup_user(setup_pool: &PgPool, user_id: Uuid) {
    sqlx::query("DELETE FROM security_events WHERE user_id = $1")
        .bind(user_id)
        .execute(setup_pool)
        .await
        .expect("cleanup security events");
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(user_id)
        .execute(setup_pool)
        .await
        .expect("cleanup test user");
}

async fn security_snapshot(pool: &PgPool, user_id: Uuid) -> Value {
    sqlx::query_scalar(
        "SELECT jsonb_build_object( \
             'account', (SELECT to_jsonb(u) FROM users u WHERE u.id = $1), \
             'sessions', (SELECT jsonb_agg(to_jsonb(s) ORDER BY s.id) FROM sessions s WHERE s.user_id = $1), \
             'refresh_tokens', (SELECT jsonb_agg(to_jsonb(r) ORDER BY r.id) FROM refresh_tokens r \
                 JOIN sessions s ON s.id = r.session_id WHERE s.user_id = $1), \
             'recovery_codes', (SELECT jsonb_agg(to_jsonb(r) ORDER BY r.id) FROM recovery_codes r WHERE r.user_id = $1), \
             'challenges', (SELECT jsonb_agg(to_jsonb(c) ORDER BY c.id) FROM sensitive_reauth_challenges c WHERE c.user_id = $1), \
             'pending_factor', (SELECT to_jsonb(p) FROM two_factor_pending p WHERE p.user_id = $1) \
         )",
    )
    .bind(user_id)
    .fetch_one(pool)
    .await
    .expect("read isolated fixture security state")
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

fn test_state(pool: &PgPool, config: &AppConfig) -> AppState {
    let sender = DynEmailSender::from_config(config).expect("log sender");
    AppState::new(
        config.clone(),
        pool.clone(),
        None,
        reqwest::Client::new(),
        sender,
    )
}

async fn assert_password_update_path_runtime_privileges(pool: &PgPool) {
    let (
        server_version,
        database,
        current_user,
        session_user,
        server_address,
        server_port,
        password_update_path_acl,
    ): (i32, String, String, String, Option<String>, i32, bool) = sqlx::query_as(
        "SELECT current_setting('server_version_num')::integer, \
            current_database()::text, current_user::text, session_user::text, \
            pg_catalog.host(inet_server_addr())::text, inet_server_port(), \
            current_user = session_user \
            AND pg_catalog.pg_get_userbyid((SELECT relowner FROM pg_catalog.pg_class WHERE oid = 'public.security_events'::regclass)) = 'atlas_auth_owner' \
            AND pg_catalog.pg_get_userbyid((SELECT relowner FROM pg_catalog.pg_class WHERE oid = 'public.sensitive_reauth_challenges'::regclass)) = 'atlas_auth_owner' \
            AND has_table_privilege(current_user, 'public.security_events', 'SELECT') \
            AND has_table_privilege(current_user, 'public.security_events', 'INSERT') \
            AND NOT has_table_privilege(current_user, 'public.security_events', 'UPDATE,DELETE') \
            AND has_table_privilege(current_user, 'public.sensitive_reauth_challenges', 'SELECT') \
            AND has_table_privilege(current_user, 'public.sensitive_reauth_challenges', 'INSERT') \
            AND NOT has_table_privilege(current_user, 'public.sensitive_reauth_challenges', 'UPDATE,DELETE') \
            AND has_column_privilege(current_user, 'public.sensitive_reauth_challenges', 'access_granted_at', 'UPDATE') \
            AND has_column_privilege(current_user, 'public.sensitive_reauth_challenges', 'expires_at', 'UPDATE') \
            AND has_column_privilege(current_user, 'public.sensitive_reauth_challenges', 'factor_recovery_code_id', 'UPDATE') \
            AND has_column_privilege(current_user, 'public.sensitive_reauth_challenges', 'failed_attempts', 'UPDATE') \
            AND has_column_privilege(current_user, 'public.sensitive_reauth_challenges', 'used_at', 'UPDATE') \
            AND NOT EXISTS ( \
                SELECT 1 FROM pg_catalog.pg_attribute a \
                WHERE a.attrelid = 'public.sensitive_reauth_challenges'::regclass \
                  AND a.attnum > 0 AND NOT a.attisdropped \
                  AND a.attname NOT IN ('access_granted_at', 'expires_at', 'failed_attempts', 'factor_recovery_code_id', 'used_at') \
                  AND has_column_privilege(current_user, a.attrelid, a.attname, 'UPDATE') \
            ) \
            AND NOT EXISTS ( \
                SELECT 1 FROM pg_catalog.pg_attribute a \
                WHERE a.attrelid = 'public.security_events'::regclass \
                  AND a.attnum > 0 AND NOT a.attisdropped \
                  AND has_column_privilege(current_user, a.attrelid, a.attname, 'UPDATE') \
            ) \
            AND NOT has_table_privilege(current_user, 'public.security_events', 'TRUNCATE,TRIGGER,REFERENCES,MAINTAIN') \
            AND NOT has_table_privilege(current_user, 'public.sensitive_reauth_challenges', 'TRUNCATE,TRIGGER,REFERENCES,MAINTAIN') \
            AND NOT has_schema_privilege(current_user, 'public', 'CREATE') \
            AND NOT EXISTS ( \
                SELECT 1 FROM pg_catalog.pg_class c \
                CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(c.relacl, pg_catalog.acldefault('r', c.relowner))) acl \
                WHERE c.oid IN ('public.security_events'::regclass, 'public.sensitive_reauth_challenges'::regclass) \
                  AND (acl.grantee = 0 OR (acl.grantee = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = current_user) AND acl.is_grantable)) \
            ) \
            AND NOT EXISTS ( \
                SELECT 1 FROM pg_catalog.pg_attribute a \
                CROSS JOIN LATERAL pg_catalog.aclexplode(a.attacl) acl \
                WHERE a.attrelid IN ('public.security_events'::regclass, 'public.sensitive_reauth_challenges'::regclass) \
                  AND a.attnum > 0 AND NOT a.attisdropped \
                  AND (acl.grantee = 0 OR (acl.grantee = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = current_user) AND acl.is_grantable)) \
            )",
    )
    .fetch_one(pool)
    .await
    .expect("read isolated runtime ACL");
    assert!(
        password_update_path_acl,
        "isolated runtime ACL must satisfy the focused password-update path contract"
    );
    assert_eq!(
        server_version, 190000,
        "selector requires isolated PostgreSQL 19.0"
    );
    assert_eq!(database, std::env::var("TEST_SETUP_DATABASE_NAME").unwrap());
    assert_eq!(
        current_user,
        std::env::var("AUTH_CLOSURE_RUNTIME_ROLE").unwrap()
    );
    assert_eq!(session_user, current_user);
    assert_eq!(server_address.as_deref(), Some("127.0.0.1"));
    assert_ne!(server_port, 5432);
}

async fn install_password_update_grant_event_failure(pool: &PgPool) {
    sqlx::raw_sql(
        "CREATE SEQUENCE public.aa_pw_grant_event_failure_marker START WITH 1; \
         CREATE FUNCTION public.aa_pw_grant_event_failure() RETURNS trigger \
             LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$ \
         BEGIN \
             IF NEW.event_type = 'auth.2fa.password_update_access_granted' THEN \
                 PERFORM pg_catalog.nextval('public.aa_pw_grant_event_failure_marker'::regclass); \
                 RAISE EXCEPTION 'isolated password-update grant event failure' USING ERRCODE = 'P0001'; \
             END IF; \
             RETURN NEW; \
         END $$; \
         CREATE TRIGGER aa_pw_grant_event_failure \
             BEFORE INSERT ON public.security_events \
             FOR EACH ROW EXECUTE FUNCTION public.aa_pw_grant_event_failure();",
    )
    .execute(pool)
    .await
    .expect("install isolated grant-event failure trigger");
}

async fn install_password_update_grant_creation_failure(pool: &PgPool) {
    sqlx::raw_sql(
        "CREATE SEQUENCE public.aa_pw_grant_create_failure_marker START WITH 1; \
         CREATE FUNCTION public.aa_pw_grant_create_failure() RETURNS trigger \
             LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$ \
         BEGIN \
             IF OLD.action = 'access_password_update' AND OLD.access_granted_at IS NULL \
                AND NEW.access_granted_at IS NOT NULL THEN \
                 PERFORM pg_catalog.nextval('public.aa_pw_grant_create_failure_marker'::regclass); \
                 RAISE EXCEPTION 'isolated password-update grant persistence failure' USING ERRCODE = 'P0001'; \
             END IF; \
             RETURN NEW; \
         END $$; \
         CREATE TRIGGER aa_pw_grant_create_failure \
             BEFORE UPDATE ON public.sensitive_reauth_challenges \
             FOR EACH ROW EXECUTE FUNCTION public.aa_pw_grant_create_failure();",
    )
    .execute(pool)
    .await
    .expect("install isolated grant-creation failure trigger");
}

async fn install_password_update_grant_consumption_failure(pool: &PgPool) {
    sqlx::raw_sql(
        "CREATE SEQUENCE public.aa_pw_grant_consume_failure_marker START WITH 1; \
         CREATE FUNCTION public.aa_pw_grant_consume_failure() RETURNS trigger \
             LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$ \
         BEGIN \
             IF OLD.action = 'access_password_update' AND OLD.used_at IS NULL \
                AND NEW.used_at IS NOT NULL THEN \
                 PERFORM pg_catalog.nextval('public.aa_pw_grant_consume_failure_marker'::regclass); \
                 RAISE EXCEPTION 'isolated password-update grant consumption failure' USING ERRCODE = 'P0001'; \
             END IF; \
             RETURN NEW; \
         END $$; \
         CREATE TRIGGER aa_pw_grant_consume_failure \
             BEFORE UPDATE ON public.sensitive_reauth_challenges \
             FOR EACH ROW EXECUTE FUNCTION public.aa_pw_grant_consume_failure();",
    )
    .execute(pool)
    .await
    .expect("install isolated grant-consumption failure trigger");
}

async fn remove_failure_trigger(
    pool: &PgPool,
    trigger: &str,
    function: &str,
    sequence: &str,
    table: &str,
) {
    assert!(matches!(
        (trigger, table),
        ("aa_pw_grant_event_failure", "security_events")
            | ("aa_pw_grant_create_failure", "sensitive_reauth_challenges")
            | ("aa_pw_grant_consume_failure", "sensitive_reauth_challenges")
    ));
    assert!(function.starts_with("aa_pw_grant_") && sequence.ends_with("_marker"));

    sqlx::query("SELECT public.aa_pw_grant_drop_fault_trigger($1, $2)")
        .bind(trigger)
        .bind(table)
        .execute(pool)
        .await
        .expect("drop isolated fault trigger through the owner-controlled helper");

    sqlx::raw_sql(&format!(
        "DROP FUNCTION IF EXISTS public.{function}(); \
         DROP SEQUENCE IF EXISTS public.{sequence};"
    ))
    .execute(pool)
    .await
    .expect("remove isolated password-update fault fixture");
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
    assert_eq!(status, StatusCode::OK, "unexpected start response");
    assert!(
        body["data"]["step"] == "factor",
        "unexpected response field"
    );
    Uuid::parse_str(
        body["data"]["challenge_id"]
            .as_str()
            .expect("password-update challenge handle"),
    )
    .expect("password-update challenge UUID")
}

#[tokio::test]
async fn disabled_account_is_allowed_without_a_password_update_grant() {
    let Some(TestPools {
        setup: closure_setup_pool,
        runtime: runtime_pool,
    }) = try_pools(5).await
    else {
        eprintln!("skipping test: DATABASE_URL is unset or the database is unreachable");
        return;
    };
    closure_setup_pool.close().await;
    let pool = task_setup_pool(&runtime_pool).await;
    let config = test_config();
    let user = create_user(&pool, &config, "DisabledAccount123").await;
    let app = test_app(&runtime_pool, config);

    let (status, body) = post(
        &app,
        "/auth/2fa/sensitive/password-update/access",
        &user.jwt,
        serde_json::json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "disabled access was denied");
    assert!(body["status"] == "ok", "unexpected response field");

    let (status, _body) = post(
        &app,
        "/auth/2fa/sensitive/password-update/start",
        &user.jwt,
        serde_json::json!({}),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "disabled account unexpectedly started a factor challenge"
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
    let Some(TestPools {
        setup: closure_setup_pool,
        runtime: runtime_pool,
    }) = try_pools(5).await
    else {
        eprintln!("skipping test: DATABASE_URL is unset or the database is unreachable");
        return;
    };
    closure_setup_pool.close().await;
    let pool = task_setup_pool(&runtime_pool).await;
    let config = test_config();
    let user = create_user(&pool, &config, "TotpAccount123").await;
    let secret_bytes = enable_test_totp(&pool, user.user_id).await;
    let app = test_app(&runtime_pool, config.clone());

    let (status, body) = post(
        &app,
        "/auth/2fa/sensitive/password-update/access",
        &user.jwt,
        serde_json::json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "grantless access bypass");
    assert!(
        body["error"]["code"] == "password_update_access_required",
        "unexpected response field"
    );

    let challenge_id = start_password_update_access(&app, &user).await;

    let totp =
        build_totp(&secret_bytes, &config.totp_issuer, &user.email).expect("build test TOTP");
    let code = totp.generate_current().expect("generate current TOTP code");
    assert!(totp.check_current(&code).expect("validate fixture TOTP"));

    // A verified primary proof and valid TOTP cannot replace a management visit
    // Seed a legacy mutation row without lineage so earlier proof validation
    // does not intercept the management-source authorization check
    let proof_verified_at = Utc::now();
    let management_challenge_id =
        api::modules::two_factor::repository::create_sensitive_reauth_challenge(
            &runtime_pool,
            user.user_id,
            user.session_id,
            "disable_two_factor",
            true,
            Some(proof_verified_at),
            None,
            "local_password",
            Some(proof_verified_at),
            None,
            Utc::now() + chrono::Duration::minutes(5),
        )
        .await
        .expect("create isolated verified-proof fixture without a management source");
    let before_denial = security_snapshot(&pool, user.user_id).await;
    let (status, body) = post(
        &app,
        "/auth/2fa/sensitive/finalize",
        &user.jwt,
        serde_json::json!({
            "challenge_id": management_challenge_id,
            "code": code,
        }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "management-source authorization was bypassed"
    );
    assert!(
        body["error"]["code"] == "two_factor_visit_required",
        "unexpected response field"
    );
    assert!(
        security_snapshot(&pool, user.user_id).await == before_denial,
        "denied finalization changed account, credential, factor, session, recovery or challenge state"
    );

    // The dedicated password challenge also remains rejected by the generic
    // finalizer without being promoted or consumed
    let (status, body) = post(
        &app,
        "/auth/2fa/sensitive/finalize",
        &user.jwt,
        serde_json::json!({ "challenge_id": challenge_id, "code": code }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        body["error"]["code"] == "validation",
        "unexpected response field"
    );
    assert!(
        security_snapshot(&pool, user.user_id).await == before_denial,
        "wrong finalizer changed the isolated fixture security state"
    );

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
    assert_eq!(status, StatusCode::OK, "unexpected TOTP finalize response");
    assert!(
        body["data"]["action"] == "access_password_update",
        "unexpected response field"
    );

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
    assert_eq!(status, StatusCode::FORBIDDEN, "raw TOTP bypassed the grant");
    assert!(
        body["error"]["code"] == "password_update_access_required",
        "unexpected response field"
    );

    let (status, _body) = post(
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
    assert_eq!(status, StatusCode::UNAUTHORIZED, "wrong current response");

    let used_after_wrong_current: Option<DateTime<Utc>> =
        sqlx::query_scalar("SELECT used_at FROM sensitive_reauth_challenges WHERE id = $1")
            .bind(challenge_id)
            .fetch_one(&pool)
            .await
            .expect("read grant after wrong current password");
    assert!(used_after_wrong_current.is_none());

    let (status, _body) = post(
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
    assert_eq!(status, StatusCode::OK, "valid password change failed");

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
    assert_eq!(status, StatusCode::FORBIDDEN, "used grant remained valid");
    assert!(
        body["error"]["code"] == "password_update_access_required",
        "unexpected response field"
    );

    cleanup_user(&pool, user.user_id).await;
}

#[tokio::test]
async fn password_update_grant_is_session_bound_and_route_exit_revokes_it() {
    let Some(TestPools {
        setup: closure_setup_pool,
        runtime: runtime_pool,
    }) = try_pools(5).await
    else {
        eprintln!("skipping test: DATABASE_URL is unset or the database is unreachable");
        return;
    };
    closure_setup_pool.close().await;
    let pool = task_setup_pool(&runtime_pool).await;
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
    let app = test_app(&runtime_pool, config);
    let challenge_id = start_password_update_access(&app, &user).await;

    let totp = build_totp(&_secret_bytes, &test_config().totp_issuer, &user.email)
        .expect("build test TOTP");
    let code = totp.generate_current().expect("generate current TOTP code");
    let (status, _body) = post(
        &app,
        "/auth/2fa/sensitive/password-update/finalize",
        &user.jwt,
        serde_json::json!({
            "challenge_id": challenge_id,
            "code": code,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "unexpected factor response");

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
        "grant crossed into another live session"
    );
    assert!(
        body["error"]["code"] == "password_update_access_required",
        "unexpected response field"
    );

    let (status, _body) = post(
        &app,
        "/auth/2fa/sensitive/password-update/access/end",
        &user.jwt,
        serde_json::json!({ "challenge_id": challenge_id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "route exit did not revoke grant");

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
        "revoked grant remained valid"
    );
    assert!(
        body["error"]["code"] == "password_update_access_required",
        "unexpected response field"
    );

    cleanup_user(&pool, user.user_id).await;
}

#[tokio::test]
async fn recovery_reference_is_not_consumed_until_password_change_succeeds() {
    let Some(TestPools {
        setup: closure_setup_pool,
        runtime: runtime_pool,
    }) = try_pools(5).await
    else {
        eprintln!("skipping test: DATABASE_URL is unset or the database is unreachable");
        return;
    };
    closure_setup_pool.close().await;
    let pool = task_setup_pool(&runtime_pool).await;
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
    let app = test_app(&runtime_pool, config);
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
    assert_eq!(status, StatusCode::OK, "recovery finalize failed");
    assert!(
        body["data"]["action"] == "access_password_update",
        "unexpected response field"
    );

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

    let (status, _body) = post(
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
    assert_eq!(status, StatusCode::UNAUTHORIZED, "wrong current response");

    let recovery_used_after_failure: Option<DateTime<Utc>> =
        sqlx::query_scalar("SELECT used_at FROM recovery_codes WHERE id = $1")
            .bind(recovery_id)
            .fetch_one(&pool)
            .await
            .expect("read recovery after failed mutation");
    assert!(recovery_used_after_failure.is_none());

    let (status, _body) = post(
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
        "recovery-backed password change failed"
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

#[tokio::test]
async fn password_update_grant_survives_best_effort_event_failure() {
    let Some(TestPools {
        setup: closure_setup_pool,
        runtime: runtime_pool,
    }) = try_pools(5).await
    else {
        eprintln!("skipping test: isolated PostgreSQL 19 configuration is required");
        return;
    };
    closure_setup_pool.close().await;
    let pool = task_setup_pool(&runtime_pool).await;
    assert_password_update_path_runtime_privileges(&runtime_pool).await;

    let config = test_config();
    let user = create_user(&pool, &config, "TotpAccount123").await;
    let secret_bytes = enable_test_totp(&pool, user.user_id).await;
    let app = test_app(&runtime_pool, config.clone());
    let state = test_state(&runtime_pool, &config);
    let challenge_id = start_password_update_access(&app, &user).await;
    install_password_update_grant_event_failure(&pool).await;

    let totp =
        build_totp(&secret_bytes, &config.totp_issuer, &user.email).expect("build test TOTP");
    let code = totp.generate_current().expect("generate current TOTP code");
    let finalize_result = finalize_password_update_access(
        &state,
        user.user_id,
        user.session_id,
        challenge_id,
        &code,
        Some("127.0.0.1"),
        Some("password-update-grant-integrity-test"),
    )
    .await;
    let finalize_description = format!("{finalize_result:?}");
    let (stored_user_id, stored_session_id, action, access_granted_at, expires_at, used_at): (
        Uuid,
        Uuid,
        String,
        Option<DateTime<Utc>>,
        DateTime<Utc>,
        Option<DateTime<Utc>>,
    ) = sqlx::query_as(
        "SELECT user_id, session_id, action, access_granted_at, expires_at, used_at \
         FROM sensitive_reauth_challenges WHERE id = $1",
    )
    .bind(challenge_id)
    .fetch_one(&pool)
    .await
    .expect("read grant after injected event failure");
    let session_expires_at: DateTime<Utc> =
        sqlx::query_scalar("SELECT expires_at FROM sessions WHERE id = $1")
            .bind(user.session_id)
            .fetch_one(&pool)
            .await
            .expect("read bound session expiry");
    let before_credentials: (Option<String>, i64) = sqlx::query_as(
        "SELECT password_hash, administrative_security_epoch FROM users WHERE id = $1",
    )
    .bind(user.user_id)
    .fetch_one(&pool)
    .await
    .expect("read credentials before grant consumption");
    let event_failure_marker: (i64, bool) =
        sqlx::query_as("SELECT last_value, is_called FROM aa_pw_grant_event_failure_marker")
            .fetch_one(&pool)
            .await
            .expect("read event-failure marker");
    let grant_event_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM security_events WHERE user_id = $1 AND session_id = $2 \
         AND event_type = 'auth.2fa.password_update_access_granted'",
    )
    .bind(user.user_id)
    .bind(user.session_id)
    .fetch_one(&pool)
    .await
    .expect("check event failure did not persist an event");
    let grant_active = stored_user_id == user.user_id
        && stored_session_id == user.session_id
        && action == "access_password_update"
        && access_granted_at.is_some()
        && expires_at == session_expires_at
        && expires_at > Utc::now()
        && used_at.is_none();
    remove_failure_trigger(
        &pool,
        "aa_pw_grant_event_failure",
        "aa_pw_grant_event_failure",
        "aa_pw_grant_event_failure_marker",
        "security_events",
    )
    .await;
    let mutation_result = if grant_active {
        Some(
            change_password(
                &state,
                ChangePasswordRequest {
                    current_password: "TotpAccount123".into(),
                    new_password: "ChangedPassword123".into(),
                    password_update_access_grant_id: Some(Sensitive::new(challenge_id)),
                },
                &user.jwt,
                None,
                None,
            )
            .await,
        )
    } else {
        None
    };
    let used_after_mutation: Option<DateTime<Utc>> =
        sqlx::query_scalar("SELECT used_at FROM sensitive_reauth_challenges WHERE id = $1")
            .bind(challenge_id)
            .fetch_one(&pool)
            .await
            .expect("read consumed grant state");
    let after_mutation: Option<(Option<String>, i64)> = if mutation_result
        .as_ref()
        .is_some_and(|result| result.is_ok())
    {
        Some(
            sqlx::query_as(
                "SELECT password_hash, administrative_security_epoch FROM users WHERE id = $1",
            )
            .bind(user.user_id)
            .fetch_one(&pool)
            .await
            .expect("read successful password mutation state"),
        )
    } else {
        None
    };
    let replay_result = if after_mutation.is_some() {
        Some(
            change_password(
                &state,
                ChangePasswordRequest {
                    current_password: "ChangedPassword123".into(),
                    new_password: "ReplayPassword456".into(),
                    password_update_access_grant_id: Some(Sensitive::new(challenge_id)),
                },
                &user.jwt,
                None,
                None,
            )
            .await,
        )
    } else {
        None
    };
    let after_replay: Option<(Option<String>, i64)> = if replay_result.is_some() {
        Some(
            sqlx::query_as(
                "SELECT password_hash, administrative_security_epoch FROM users WHERE id = $1",
            )
            .bind(user.user_id)
            .fetch_one(&pool)
            .await
            .expect("read credential state after grant replay"),
        )
    } else {
        None
    };
    cleanup_user(&pool, user.user_id).await;

    assert!(event_failure_marker.1 && event_failure_marker.0 == 1);
    assert!(
        finalize_result.is_ok(),
        "service result: {finalize_description}"
    );
    assert_eq!(stored_user_id, user.user_id);
    assert_eq!(stored_session_id, user.session_id);
    assert_eq!(action, "access_password_update");
    assert!(
        access_granted_at.is_some(),
        "service returned {finalize_description}, but the grant was not committed"
    );
    assert_eq!(expires_at, session_expires_at);
    assert!(expires_at > Utc::now());
    assert!(used_at.is_none());
    assert_eq!(grant_event_count, 0);
    assert!(matches!(mutation_result, Some(Ok(()))));
    assert!(used_after_mutation.is_some());
    assert!(matches!(
        replay_result,
        Some(Err(AppError::PasswordUpdateAccessRequired))
    ));
    let after_mutation = after_mutation.expect("successful password mutation state");
    assert_eq!(
        after_mutation.1,
        before_credentials.1 + 1,
        "password update must advance the credential epoch"
    );
    assert_eq!(
        after_replay.expect("credential state after replay"),
        after_mutation,
        "replaying a consumed grant changed credentials or epoch"
    );
    assert!(
        crypto::verify_password("ChangedPassword123", after_mutation.0.as_deref().unwrap())
            .expect("verify changed password")
    );
}

#[tokio::test]
async fn password_update_grant_persistence_failure_returns_error_and_rolls_back() {
    let Some(TestPools {
        setup: closure_setup_pool,
        runtime: runtime_pool,
    }) = try_pools(5).await
    else {
        eprintln!("skipping test: isolated PostgreSQL 19 configuration is required");
        return;
    };
    closure_setup_pool.close().await;
    let pool = task_setup_pool(&runtime_pool).await;
    assert_password_update_path_runtime_privileges(&runtime_pool).await;

    let config = test_config();
    let user = create_user(&pool, &config, "TotpAccount123").await;
    let secret_bytes = enable_test_totp(&pool, user.user_id).await;
    let app = test_app(&runtime_pool, config.clone());
    let state = test_state(&runtime_pool, &config);
    let challenge_id = start_password_update_access(&app, &user).await;
    let pending_expiry: DateTime<Utc> =
        sqlx::query_scalar("SELECT expires_at FROM sensitive_reauth_challenges WHERE id = $1")
            .bind(challenge_id)
            .fetch_one(&pool)
            .await
            .expect("read pending challenge expiry");
    let before_credentials: (Option<String>, i64) = sqlx::query_as(
        "SELECT password_hash, administrative_security_epoch FROM users WHERE id = $1",
    )
    .bind(user.user_id)
    .fetch_one(&pool)
    .await
    .expect("read credentials before grant persistence failure");
    install_password_update_grant_creation_failure(&pool).await;

    let totp =
        build_totp(&secret_bytes, &config.totp_issuer, &user.email).expect("build test TOTP");
    let code = totp.generate_current().expect("generate current TOTP code");
    let finalize_result = finalize_password_update_access(
        &state,
        user.user_id,
        user.session_id,
        challenge_id,
        &code,
        None,
        None,
    )
    .await;
    let finalize_description = format!("{finalize_result:?}");
    let (stored_user_id, stored_session_id, action, access_granted_at, expires_at, used_at): (
        Uuid,
        Uuid,
        String,
        Option<DateTime<Utc>>,
        DateTime<Utc>,
        Option<DateTime<Utc>>,
    ) = sqlx::query_as(
        "SELECT user_id, session_id, action, access_granted_at, expires_at, used_at \
         FROM sensitive_reauth_challenges WHERE id = $1",
    )
    .bind(challenge_id)
    .fetch_one(&pool)
    .await
    .expect("read challenge after injected persistence failure");
    let failure_marker: (i64, bool) =
        sqlx::query_as("SELECT last_value, is_called FROM aa_pw_grant_create_failure_marker")
            .fetch_one(&pool)
            .await
            .expect("read grant-persistence failure marker");
    remove_failure_trigger(
        &pool,
        "aa_pw_grant_create_failure",
        "aa_pw_grant_create_failure",
        "aa_pw_grant_create_failure_marker",
        "sensitive_reauth_challenges",
    )
    .await;
    let after_credentials: (Option<String>, i64) = sqlx::query_as(
        "SELECT password_hash, administrative_security_epoch FROM users WHERE id = $1",
    )
    .bind(user.user_id)
    .fetch_one(&pool)
    .await
    .expect("read credentials after grant-persistence failure");
    cleanup_user(&pool, user.user_id).await;

    assert!(failure_marker.1 && failure_marker.0 == 1);
    assert!(
        finalize_result.is_err(),
        "mandatory grant write returned {finalize_description}"
    );
    assert_eq!(stored_user_id, user.user_id);
    assert_eq!(stored_session_id, user.session_id);
    assert_eq!(action, "access_password_update");
    assert!(access_granted_at.is_none());
    assert_eq!(expires_at, pending_expiry);
    assert!(used_at.is_none());
    assert_eq!(after_credentials, before_credentials);
}

#[tokio::test]
async fn password_update_grant_consumption_failure_rolls_back_credentials_and_remains_usable() {
    let Some(TestPools {
        setup: closure_setup_pool,
        runtime: runtime_pool,
    }) = try_pools(5).await
    else {
        eprintln!("skipping test: isolated PostgreSQL 19 configuration is required");
        return;
    };
    closure_setup_pool.close().await;
    let pool = task_setup_pool(&runtime_pool).await;
    assert_password_update_path_runtime_privileges(&runtime_pool).await;

    let config = test_config();
    let user = create_user(&pool, &config, "TotpAccount123").await;
    let secret_bytes = enable_test_totp(&pool, user.user_id).await;
    let app = test_app(&runtime_pool, config.clone());
    let state = test_state(&runtime_pool, &config);
    let challenge_id = start_password_update_access(&app, &user).await;
    let totp =
        build_totp(&secret_bytes, &config.totp_issuer, &user.email).expect("build test TOTP");
    let code = totp.generate_current().expect("generate current TOTP code");
    let finalize_result = finalize_password_update_access(
        &state,
        user.user_id,
        user.session_id,
        challenge_id,
        &code,
        None,
        None,
    )
    .await;
    let grant_event_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM security_events WHERE user_id = $1 AND session_id = $2 \
         AND event_type = 'auth.2fa.password_update_access_granted'",
    )
    .bind(user.user_id)
    .bind(user.session_id)
    .fetch_one(&pool)
    .await
    .expect("check successful grant event control");
    let before: (Option<String>, i64, Option<DateTime<Utc>>) = sqlx::query_as(
        "SELECT u.password_hash, u.administrative_security_epoch, c.used_at \
         FROM users u JOIN sensitive_reauth_challenges c ON c.user_id = u.id \
         WHERE u.id = $1 AND c.id = $2",
    )
    .bind(user.user_id)
    .bind(challenge_id)
    .fetch_one(&pool)
    .await
    .expect("read grant and credentials before injected consumption failure");
    install_password_update_grant_consumption_failure(&pool).await;

    let failed_change = change_password(
        &state,
        ChangePasswordRequest {
            current_password: "TotpAccount123".into(),
            new_password: "ChangedPassword123".into(),
            password_update_access_grant_id: Some(Sensitive::new(challenge_id)),
        },
        &user.jwt,
        None,
        None,
    )
    .await;
    let failure_description = format!("{failed_change:?}");
    let failure_marker: (i64, bool) =
        sqlx::query_as("SELECT last_value, is_called FROM aa_pw_grant_consume_failure_marker")
            .fetch_one(&pool)
            .await
            .expect("read grant-consumption failure marker");
    let after_failure: (Option<String>, i64, Option<DateTime<Utc>>) = sqlx::query_as(
        "SELECT u.password_hash, u.administrative_security_epoch, c.used_at \
         FROM users u JOIN sensitive_reauth_challenges c ON c.user_id = u.id \
         WHERE u.id = $1 AND c.id = $2",
    )
    .bind(user.user_id)
    .bind(challenge_id)
    .fetch_one(&pool)
    .await
    .expect("read state after injected consumption failure");
    let changed_event_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM security_events WHERE user_id = $1 AND session_id = $2 \
         AND event_type = 'auth.password.changed'",
    )
    .bind(user.user_id)
    .bind(user.session_id)
    .fetch_one(&pool)
    .await
    .expect("check failed mutation wrote no success event");
    remove_failure_trigger(
        &pool,
        "aa_pw_grant_consume_failure",
        "aa_pw_grant_consume_failure",
        "aa_pw_grant_consume_failure_marker",
        "sensitive_reauth_challenges",
    )
    .await;

    let valid_change = change_password(
        &state,
        ChangePasswordRequest {
            current_password: "TotpAccount123".into(),
            new_password: "ChangedPassword123".into(),
            password_update_access_grant_id: Some(Sensitive::new(challenge_id)),
        },
        &user.jwt,
        None,
        None,
    )
    .await;
    let after_success: (Option<String>, i64, Option<DateTime<Utc>>) = sqlx::query_as(
        "SELECT u.password_hash, u.administrative_security_epoch, c.used_at \
         FROM users u JOIN sensitive_reauth_challenges c ON c.user_id = u.id \
         WHERE u.id = $1 AND c.id = $2",
    )
    .bind(user.user_id)
    .bind(challenge_id)
    .fetch_one(&pool)
    .await
    .expect("read state after successful retry");
    cleanup_user(&pool, user.user_id).await;

    assert!(
        finalize_result.is_ok(),
        "valid factor control failed: {finalize_result:?}"
    );
    assert_eq!(
        grant_event_count, 1,
        "successful best-effort event positive control"
    );
    assert!(failure_marker.1 && failure_marker.0 == 1);
    assert!(
        failed_change.is_err(),
        "mandatory grant-consumption write returned false success"
    );
    assert_eq!(
        after_failure, before,
        "mandatory failure did not roll back credentials and grant: {failure_description}"
    );
    assert_eq!(changed_event_count, 0);
    assert!(
        valid_change.is_ok(),
        "still-active grant failed after rollback: {valid_change:?}"
    );
    assert!(
        after_success.2.is_some(),
        "successful password change did not persist used_at"
    );
    assert_eq!(
        after_success.1,
        before.1 + 1,
        "password change did not advance the credential epoch"
    );
    assert!(
        crypto::verify_password("ChangedPassword123", after_success.0.as_deref().unwrap())
            .expect("verify changed password")
    );
}

#[tokio::test]
async fn missing_runtime_security_event_acl_does_not_rollback_the_grant() {
    let Some(TestPools {
        setup: closure_setup_pool,
        runtime: runtime_pool,
    }) = try_pools(5).await
    else {
        eprintln!("skipping test: isolated PostgreSQL 19 configuration is required");
        return;
    };
    let pool = task_setup_pool(&runtime_pool).await;
    assert_password_update_path_runtime_privileges(&runtime_pool).await;

    let config = test_config();
    let user = create_user(&pool, &config, "TotpAccount123").await;
    let secret_bytes = enable_test_totp(&pool, user.user_id).await;
    let app = test_app(&runtime_pool, config.clone());
    let state = test_state(&runtime_pool, &config);
    let challenge_id = start_password_update_access(&app, &user).await;
    let totp =
        build_totp(&secret_bytes, &config.totp_issuer, &user.email).expect("build test TOTP");
    let code = totp.generate_current().expect("generate current TOTP code");

    sqlx::query("SELECT public.aa_pw_revoke_runtime_security_events_acl()")
        .execute(&closure_setup_pool)
        .await
        .expect("revoke runtime event rights through the isolated fixture helper");
    let revoked_acl: Result<(bool, bool), sqlx::Error> = sqlx::query_as(
        "SELECT has_table_privilege(current_user, 'public.security_events', 'SELECT'), \
         has_table_privilege(current_user, 'public.security_events', 'INSERT')",
    )
    .fetch_one(&runtime_pool)
    .await;
    let direct_insert_result = sqlx::query(
        "INSERT INTO public.security_events (id, event_type, metadata) \
         VALUES (gen_random_uuid(), 'auth.2fa.password_update_access_granted', '{}'::jsonb) \
         RETURNING id",
    )
    .execute(&runtime_pool)
    .await;
    let direct_insert_sqlstate = match &direct_insert_result {
        Err(sqlx::Error::Database(error)) => error.code().map(|code| code.into_owned()),
        _ => None,
    };
    let finalize_result = finalize_password_update_access(
        &state,
        user.user_id,
        user.session_id,
        challenge_id,
        &code,
        None,
        None,
    )
    .await;
    let finalize_description = format!("{finalize_result:?}");

    sqlx::query("SELECT public.aa_pw_restore_runtime_security_events_acl()")
        .execute(&closure_setup_pool)
        .await
        .expect("restore runtime event rights through the isolated fixture helper");
    let restored_acl: (bool, bool) = sqlx::query_as(
        "SELECT has_table_privilege(current_user, 'public.security_events', 'SELECT'), \
         has_table_privilege(current_user, 'public.security_events', 'INSERT')",
    )
    .fetch_one(&runtime_pool)
    .await
    .expect("verify canonical isolated runtime event rights were restored");
    closure_setup_pool.close().await;

    let (stored_user, stored_session, action, access_granted_at, expires_at, used_at): (
        Uuid,
        Uuid,
        String,
        Option<DateTime<Utc>>,
        DateTime<Utc>,
        Option<DateTime<Utc>>,
    ) = sqlx::query_as(
        "SELECT user_id, session_id, action, access_granted_at, expires_at, used_at \
         FROM public.sensitive_reauth_challenges WHERE id = $1",
    )
    .bind(challenge_id)
    .fetch_one(&pool)
    .await
    .expect("read grant after denied event write");
    let session_expires_at: DateTime<Utc> =
        sqlx::query_scalar("SELECT expires_at FROM public.sessions WHERE id = $1")
            .bind(user.session_id)
            .fetch_one(&pool)
            .await
            .expect("read bound session expiry");
    let event_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM public.security_events WHERE user_id = $1 AND session_id = $2 \
         AND event_type = 'auth.2fa.password_update_access_granted'",
    )
    .bind(user.user_id)
    .bind(user.session_id)
    .fetch_one(&runtime_pool)
    .await
    .expect("check denied event was not persisted");

    assert_password_update_path_runtime_privileges(&runtime_pool).await;
    cleanup_user(&pool, user.user_id).await;

    assert_eq!(
        revoked_acl.expect("read revoked runtime event ACL"),
        (false, false)
    );
    assert_eq!(restored_acl, (true, true));
    assert_eq!(direct_insert_sqlstate.as_deref(), Some("42501"));
    assert!(
        direct_insert_result.is_err(),
        "runtime role without event INSERT must be denied"
    );
    assert!(
        finalize_result.is_ok(),
        "service result: {finalize_description}"
    );
    assert_eq!(stored_user, user.user_id);
    assert_eq!(stored_session, user.session_id);
    assert_eq!(action, "access_password_update");
    assert!(access_granted_at.is_some());
    assert_eq!(expires_at, session_expires_at);
    assert!(used_at.is_none());
    assert_eq!(event_count, 0);
}
