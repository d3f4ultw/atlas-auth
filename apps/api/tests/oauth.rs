//! Focused PostgreSQL tests for the browser-bound OAuth state consume.
//!
//! These tests exercise the real repository SQL without contacting Google or
//! using provider credentials. They skip gracefully when the configured test
//! database is unavailable or has not yet received the OAuth state migrations.

use std::time::Duration;

use api::common::crypto::totp::{encrypt_totp_secret, parse_totp_key_hex};
use api::common::email::DynEmailSender;
use api::common::tokens::sha256_hex;
use api::config::AppConfig;
use api::modules::oauth::repository;
use api::modules::oauth::GoogleOidcProvider;
use api::{build_app, AppState};
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use axum::response::IntoResponse;
use chrono::{Duration as ChronoDuration, Utc};
use oauth2::{PkceCodeChallenge, PkceCodeVerifier};
use openidconnect::core::CoreJsonWebKeySet;
use sqlx::PgPool;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use tower::ServiceExt;
use uuid::Uuid;

const TEST_TOTP_KEY_HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

async fn try_pool() -> Option<PgPool> {
    dotenvy::dotenv().ok();
    let url = std::env::var("DATABASE_URL").ok()?;
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(5)
        .acquire_timeout(Duration::from_secs(3))
        .connect(&url)
        .await
        .ok()?;

    let migrated = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (
           SELECT 1
           FROM information_schema.columns
           WHERE table_schema = 'public'
             AND table_name = 'oauth_states'
             AND column_name IN ('browser_proof_hash', 'pkce_verifier_encrypted')
         )
         AND (
             SELECT COUNT(*)
             FROM information_schema.columns
             WHERE table_schema = 'public'
               AND table_name = 'oauth_states'
               AND column_name IN ('browser_proof_hash', 'pkce_verifier_encrypted')
         ) = 2",
    )
    .fetch_one(&pool)
    .await
    .ok()?;

    if !migrated {
        eprintln!("skipping OAuth state test: OAuth state migrations are not applied");
        return None;
    }

    Some(pool)
}

macro_rules! require_pool {
    () => {
        match try_pool().await {
            Some(pool) => pool,
            None => {
                eprintln!(
                    "skipping OAuth state test: DATABASE_URL is unset or database is unavailable"
                );
                return;
            }
        }
    };
}

async fn insert_state(
    pool: &PgPool,
    raw_state: &str,
    browser_proof: &str,
    expires_at: chrono::DateTime<Utc>,
) -> Uuid {
    let key = parse_totp_key_hex(TEST_TOTP_KEY_HEX).expect("parse test OAuth encryption key");
    let verifier = "A".repeat(43);
    let encrypted_verifier =
        encrypt_totp_secret(&key, verifier.as_bytes()).expect("encrypt test OAuth verifier");

    insert_state_with_encrypted_verifier(
        pool,
        raw_state,
        browser_proof,
        &encrypted_verifier,
        expires_at,
    )
    .await
}

async fn insert_state_with_encrypted_verifier(
    pool: &PgPool,
    raw_state: &str,
    browser_proof: &str,
    encrypted_verifier: &str,
    expires_at: chrono::DateTime<Utc>,
) -> Uuid {
    sqlx::query_scalar::<_, Uuid>(
        "INSERT INTO oauth_states
             (state_hash, browser_proof_hash, nonce, pkce_verifier_encrypted, expires_at)
         VALUES ($1, $2, $3, $4, $5)
         RETURNING id",
    )
    .bind(sha256_hex(raw_state))
    .bind(sha256_hex(browser_proof))
    .bind("test-oauth-nonce")
    .bind(encrypted_verifier)
    .bind(expires_at)
    .fetch_one(pool)
    .await
    .expect("insert OAuth state fixture")
}

async fn cleanup_state(pool: &PgPool, id: Uuid) {
    sqlx::query("DELETE FROM oauth_states WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await
        .expect("delete OAuth state fixture");
}

fn test_addr() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41000)
}

fn test_proof(byte: u8) -> String {
    std::iter::repeat(char::from(byte)).take(43).collect()
}

fn test_config(google_oauth_enabled: bool) -> AppConfig {
    AppConfig {
        google_oauth_enabled,
        google_client_id: "oauth-test-client".into(),
        google_client_secret: "oauth-test-secret".into(),
        google_oauth_redirect_url: "http://localhost:3101/api/bff/auth/oauth/google/callback"
            .into(),
        totp_encryption_key: TEST_TOTP_KEY_HEX.into(),
        ..AppConfig::default()
    }
}

async fn oauth_request(
    pool: &PgPool,
    config: AppConfig,
    uri: &str,
    proof: Option<&str>,
) -> StatusCode {
    let app = build_app(AppState::new(
        config,
        pool.clone(),
        None,
        reqwest::Client::new(),
        DynEmailSender::Disabled,
    ));
    let mut request = Request::builder().method("GET").uri(uri);
    if let Some(proof) = proof {
        request = request.header("x-auth-oauth-browser-proof", proof);
    }
    let mut request = request.body(Body::empty()).expect("build OAuth request");
    request.extensions_mut().insert(ConnectInfo(test_addr()));
    app.oneshot(request)
        .await
        .expect("run OAuth request")
        .status()
}

async fn initiation_location(state: &AppState, browser_proof: &str) -> String {
    let redirect = api::modules::oauth::service::initiate_google_oauth(state, browser_proof)
        .await
        .expect("initiate Google OAuth");
    redirect
        .into_response()
        .headers()
        .get(axum::http::header::LOCATION)
        .expect("OAuth redirect location")
        .to_str()
        .expect("OAuth redirect location is valid UTF-8")
        .to_string()
}

#[tokio::test]
async fn initiation_emits_s256_challenges_without_verifiers() {
    let pool = require_pool!();
    let browser_proof = test_proof(b'e');
    let oidc_provider = Arc::new(
        GoogleOidcProvider::new_for_testing(
            "oauth-test-client".into(),
            "oauth-test-secret".into(),
            "http://localhost:3101/api/bff/auth/oauth/google/callback".into(),
            "https://accounts.google.com".into(),
            "https://accounts.google.com/o/oauth2/v2/auth".into(),
            "https://oauth2.googleapis.com/token".into(),
            "https://www.googleapis.com/oauth2/v3/certs".into(),
            CoreJsonWebKeySet::new(Vec::new()),
        )
        .expect("create deterministic OIDC provider"),
    );
    let state = AppState::new_with_google_oidc(
        test_config(true),
        pool.clone(),
        None,
        reqwest::Client::new(),
        DynEmailSender::Disabled,
        Some(oidc_provider),
    );

    let location_one = initiation_location(&state, &browser_proof).await;
    let location_two = initiation_location(&state, &browser_proof).await;
    let url_one = reqwest::Url::parse(&location_one).expect("parse first OAuth location");
    let url_two = reqwest::Url::parse(&location_two).expect("parse second OAuth location");
    let query_one: std::collections::HashMap<_, _> = url_one.query_pairs().into_owned().collect();
    let query_two: std::collections::HashMap<_, _> = url_two.query_pairs().into_owned().collect();

    assert_eq!(
        query_one.get("code_challenge_method").map(String::as_str),
        Some("S256")
    );
    assert_eq!(
        query_two.get("code_challenge_method").map(String::as_str),
        Some("S256")
    );
    assert!(query_one.get("code_verifier").is_none());
    assert!(query_two.get("code_verifier").is_none());
    assert_ne!(query_one.get("state"), query_two.get("state"));
    assert_ne!(
        query_one.get("code_challenge"),
        query_two.get("code_challenge")
    );
    assert!(query_one.get("nonce").is_some());
    assert!(query_two.get("nonce").is_some());
    assert_ne!(query_one.get("nonce"), query_two.get("nonce"));

    let key = parse_totp_key_hex(TEST_TOTP_KEY_HEX).expect("parse test OAuth encryption key");
    let mut ids = Vec::new();
    let mut nonces = Vec::new();
    for query in [&query_one, &query_two] {
        let raw_state = query
            .get("state")
            .expect("state in OAuth location")
            .to_string();
        let encrypted: String = sqlx::query_scalar(
            "SELECT pkce_verifier_encrypted
             FROM oauth_states
             WHERE state_hash = $1",
        )
        .bind(sha256_hex(&raw_state))
        .fetch_one(&pool)
        .await
        .expect("read encrypted OAuth verifier");
        let verifier_bytes = api::common::crypto::totp::decrypt_totp_secret(&key, &encrypted)
            .expect("decrypt generated OAuth verifier");
        let verifier =
            PkceCodeVerifier::new(String::from_utf8(verifier_bytes).expect("UTF-8 verifier"));
        let expected_challenge = PkceCodeChallenge::from_code_verifier_sha256(&verifier);
        assert_eq!(
            query
                .get("code_challenge")
                .map(String::as_str)
                .expect("challenge in OAuth location"),
            expected_challenge.as_str()
        );
        assert!(!location_one.contains(verifier.secret()));
        assert!(!location_two.contains(verifier.secret()));

        let stored_nonce: String =
            sqlx::query_scalar("SELECT nonce FROM oauth_states WHERE state_hash = $1")
                .bind(sha256_hex(&raw_state))
                .fetch_one(&pool)
                .await
                .expect("read generated OAuth nonce");
        assert_eq!(
            query.get("nonce").map(String::as_str),
            Some(stored_nonce.as_str())
        );
        nonces.push(stored_nonce);

        let id: Uuid = sqlx::query_scalar("SELECT id FROM oauth_states WHERE state_hash = $1")
            .bind(sha256_hex(&raw_state))
            .fetch_one(&pool)
            .await
            .expect("read OAuth state fixture");
        ids.push(id);
    }
    for id in ids {
        cleanup_state(&pool, id).await;
    }
    assert_ne!(nonces[0], nonces[1]);
}

#[tokio::test]
async fn exact_state_and_browser_proof_consumes_once() {
    let pool = require_pool!();
    let raw_state = format!("state-{}", Uuid::new_v4());
    let browser_proof = format!("proof-{}", Uuid::new_v4());
    let state_hash = sha256_hex(&raw_state);
    let proof_hash = sha256_hex(&browser_proof);
    let id = insert_state(
        &pool,
        &raw_state,
        &browser_proof,
        Utc::now() + ChronoDuration::minutes(10),
    )
    .await;

    let consumed = repository::consume_valid_oauth_state(&pool, &state_hash, &proof_hash)
        .await
        .expect("consume exact OAuth state");
    assert_eq!(consumed.as_ref().map(|row| row.id), Some(id));
    assert!(consumed.as_ref().is_some_and(|row| row.used_at.is_some()));

    let replay = repository::consume_valid_oauth_state(&pool, &state_hash, &proof_hash)
        .await
        .expect("replay exact OAuth state");
    assert!(replay.is_none());

    cleanup_state(&pool, id).await;
}

#[tokio::test]
async fn public_oauth_handlers_require_the_internal_browser_proof_header() {
    let pool = require_pool!();

    let initiate_status =
        oauth_request(&pool, test_config(false), "/auth/oauth/google", None).await;
    assert_eq!(initiate_status, StatusCode::BAD_REQUEST);

    let callback_status = oauth_request(
        &pool,
        test_config(true),
        "/auth/oauth/google/callback?code=test-code&state=test-state",
        None,
    )
    .await;
    assert_eq!(callback_status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn public_callback_rejects_wrong_proof_before_provider_exchange() {
    let pool = require_pool!();
    let raw_state = format!("handler-state-{}", Uuid::new_v4());
    let legitimate_proof = test_proof(b'a');
    let wrong_proof = test_proof(b'b');
    let id = insert_state(
        &pool,
        &raw_state,
        &legitimate_proof,
        Utc::now() + ChronoDuration::minutes(10),
    )
    .await;

    let status = oauth_request(
        &pool,
        test_config(true),
        &format!("/auth/oauth/google/callback?code=test-code&state={raw_state}"),
        Some(&wrong_proof),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let used_at = sqlx::query_scalar::<_, Option<chrono::DateTime<Utc>>>(
        "SELECT used_at FROM oauth_states WHERE id = $1",
    )
    .bind(id)
    .fetch_one(&pool)
    .await
    .expect("read OAuth state after public proof mismatch");
    assert!(used_at.is_none());

    cleanup_state(&pool, id).await;
}

#[tokio::test]
async fn invalid_pkce_storage_is_consumed_and_rejected_before_provider_exchange() {
    let pool = require_pool!();
    let key = parse_totp_key_hex(TEST_TOTP_KEY_HEX).expect("parse test OAuth encryption key");
    let wrong_key = parse_totp_key_hex(&"f".repeat(64)).expect("parse wrong OAuth key");
    let invalid_utf8 =
        encrypt_totp_secret(&key, &[0xff, 0xfe]).expect("encrypt invalid UTF-8 fixture");
    let short_verifier =
        encrypt_totp_secret(&key, b"too-short").expect("encrypt short verifier fixture");
    let wrong_key_ciphertext = encrypt_totp_secret(&wrong_key, b"A".repeat(43).as_slice())
        .expect("encrypt wrong-key fixture");
    let fixtures = vec![
        ("legacy-empty", String::new()),
        ("malformed-ciphertext", "not-hex".to_string()),
        ("wrong-key", wrong_key_ciphertext),
        ("invalid-utf8", invalid_utf8),
        ("invalid-verifier-shape", short_verifier),
    ];

    for (label, encrypted_verifier) in fixtures {
        let raw_state = format!("invalid-pkce-{label}-{}", Uuid::new_v4());
        let browser_proof = test_proof(label.as_bytes()[0]);
        let id = insert_state_with_encrypted_verifier(
            &pool,
            &raw_state,
            &browser_proof,
            &encrypted_verifier,
            Utc::now() + ChronoDuration::minutes(10),
        )
        .await;

        let status = oauth_request(
            &pool,
            test_config(true),
            &format!("/auth/oauth/google/callback?code=test-code&state={raw_state}"),
            Some(&browser_proof),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "{label} PKCE storage failure must be generic internal error"
        );

        let used_at = sqlx::query_scalar::<_, Option<chrono::DateTime<Utc>>>(
            "SELECT used_at FROM oauth_states WHERE id = $1",
        )
        .bind(id)
        .fetch_one(&pool)
        .await
        .expect("read consumed invalid PKCE state");
        assert!(
            used_at.is_some(),
            "{label} fixture must be one-shot consumed"
        );
        cleanup_state(&pool, id).await;
    }
}

#[tokio::test]
async fn provider_error_consumes_only_the_matching_browser_bound_state() {
    let pool = require_pool!();
    let raw_state = format!("cancel-state-{}", Uuid::new_v4());
    let browser_proof = test_proof(b'c');
    let id = insert_state(
        &pool,
        &raw_state,
        &browser_proof,
        Utc::now() + ChronoDuration::minutes(10),
    )
    .await;

    let status = oauth_request(
        &pool,
        test_config(true),
        &format!("/auth/oauth/google/callback?error=access_denied&state={raw_state}"),
        Some(&browser_proof),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let used_at = sqlx::query_scalar::<_, Option<chrono::DateTime<Utc>>>(
        "SELECT used_at FROM oauth_states WHERE id = $1",
    )
    .bind(id)
    .fetch_one(&pool)
    .await
    .expect("read OAuth state after provider error");
    assert!(used_at.is_some());

    cleanup_state(&pool, id).await;
}

#[tokio::test]
async fn browser_proof_mismatch_does_not_consume_the_legitimate_state() {
    let pool = require_pool!();
    let raw_state = format!("state-{}", Uuid::new_v4());
    let browser_proof = format!("proof-{}", Uuid::new_v4());
    let id = insert_state(
        &pool,
        &raw_state,
        &browser_proof,
        Utc::now() + ChronoDuration::minutes(10),
    )
    .await;

    let wrong_proof = format!("wrong-{}", Uuid::new_v4());
    let wrong_proof_hash = sha256_hex(&wrong_proof);
    let wrong_consume =
        repository::consume_valid_oauth_state(&pool, &sha256_hex(&raw_state), &wrong_proof_hash)
            .await
            .expect("consume with wrong browser proof");
    assert!(wrong_consume.is_none());

    let used_at = sqlx::query_scalar::<_, Option<chrono::DateTime<Utc>>>(
        "SELECT used_at FROM oauth_states WHERE id = $1",
    )
    .bind(id)
    .fetch_one(&pool)
    .await
    .expect("read OAuth state after proof mismatch");
    assert!(used_at.is_none());

    let legitimate_consume = repository::consume_valid_oauth_state(
        &pool,
        &sha256_hex(&raw_state),
        &sha256_hex(&browser_proof),
    )
    .await
    .expect("consume with legitimate browser proof");
    assert_eq!(legitimate_consume.as_ref().map(|row| row.id), Some(id));

    cleanup_state(&pool, id).await;
}

#[tokio::test]
async fn expired_and_already_used_states_are_not_consumable() {
    let pool = require_pool!();
    let expired_state = format!("expired-state-{}", Uuid::new_v4());
    let expired_proof = format!("expired-proof-{}", Uuid::new_v4());
    let used_state = format!("used-state-{}", Uuid::new_v4());
    let used_proof = format!("used-proof-{}", Uuid::new_v4());
    let expired_id = insert_state(
        &pool,
        &expired_state,
        &expired_proof,
        Utc::now() - ChronoDuration::minutes(1),
    )
    .await;
    let used_id = insert_state(
        &pool,
        &used_state,
        &used_proof,
        Utc::now() + ChronoDuration::minutes(10),
    )
    .await;
    sqlx::query("UPDATE oauth_states SET used_at = NOW() WHERE id = $1")
        .bind(used_id)
        .execute(&pool)
        .await
        .expect("mark used OAuth state fixture");

    let expired = repository::consume_valid_oauth_state(
        &pool,
        &sha256_hex(&expired_state),
        &sha256_hex(&expired_proof),
    )
    .await
    .expect("consume expired OAuth state");
    assert!(expired.is_none());

    let used = repository::consume_valid_oauth_state(
        &pool,
        &sha256_hex(&used_state),
        &sha256_hex(&used_proof),
    )
    .await
    .expect("consume used OAuth state");
    assert!(used.is_none());

    cleanup_state(&pool, expired_id).await;
    cleanup_state(&pool, used_id).await;
}

#[tokio::test]
async fn concurrent_consumes_have_at_most_one_winner() {
    let pool = require_pool!();
    let raw_state = format!("concurrent-state-{}", Uuid::new_v4());
    let browser_proof = format!("concurrent-proof-{}", Uuid::new_v4());
    let state_hash = sha256_hex(&raw_state);
    let proof_hash = sha256_hex(&browser_proof);
    let id = insert_state(
        &pool,
        &raw_state,
        &browser_proof,
        Utc::now() + ChronoDuration::minutes(10),
    )
    .await;

    let (left, right) = tokio::join!(
        repository::consume_valid_oauth_state(&pool, &state_hash, &proof_hash),
        repository::consume_valid_oauth_state(&pool, &state_hash, &proof_hash),
    );
    let left = left.expect("left concurrent consume");
    let right = right.expect("right concurrent consume");
    let winners = usize::from(left.is_some()) + usize::from(right.is_some());
    assert_eq!(winners, 1);
    assert!(left.or(right).is_some_and(|row| row.id == id));

    cleanup_state(&pool, id).await;
}
