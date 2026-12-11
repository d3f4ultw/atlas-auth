//! Real PostgreSQL checks for current RBAC policy eligibility

#[path = "../../../tests/support/auth_closure.rs"]
mod auth_closure;

use std::{env, net::SocketAddr, time::Duration};

use axum::{
    body::{to_bytes, Body},
    extract::ConnectInfo,
    http::{header, Request, StatusCode},
};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use jsonwebtoken::{encode, EncodingKey, Header};
use serde::Serialize;
use sqlx::{
    postgres::{PgConnectOptions, PgPoolOptions},
    PgPool,
};
use totp_rs::Secret;
use tower::ServiceExt;
use uuid::Uuid;

use crate::{
    build_app,
    common::{
        crypto,
        email::{DynEmailSender, Sensitive},
        errors::AppError,
        jwt::{decode_access_token, encode_access_token},
        tokens,
    },
    config::AppConfig,
    modules::{
        auth::{
            dto::{AuthUserResponse, ChangePasswordRequest, LoginRequest, RefreshRequest},
            service as auth_service,
        },
        password_reset::{dto::PasswordResetConfirmRequest, service as password_reset_service},
        two_factor::{dto::SensitiveReauthAction, service as two_factor_service},
        users::repository::UserRow,
    },
    AppState,
};

use super::{
    policy::{
        AssignedRole, EffectiveRole, Permission, SessionVisibility, TargetAction, TargetScope,
    },
    repository,
    service::{
        evaluate_global_policy, evaluate_listing_scope, evaluate_role_change_policy,
        evaluate_target_policy, list_administrative_audit_projection, list_session_projection,
        session_visibility_for_target,
    },
};

async fn synthetic_user(
    setup: &PgPool,
    role: &str,
    status: &str,
    verified: bool,
    local_password: bool,
) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO public.users (id, email, role, status, email_verified_at, password_hash) \
         VALUES ($1, $2, $3, $4, CASE WHEN $5 THEN NOW() ELSE NULL END, \
                 CASE WHEN $6 THEN 'synthetic-hash' ELSE NULL END)",
    )
    .bind(id)
    .bind(format!("{id}@example.test"))
    .bind(role)
    .bind(status)
    .bind(verified)
    .bind(local_password)
    .execute(setup)
    .await
    .expect("insert isolated synthetic account");
    id
}

async fn synthetic_session(setup: &PgPool, user_id: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO public.sessions (id, user_id, expires_at) \
         VALUES ($1, $2, NOW() + INTERVAL '1 hour')",
    )
    .bind(id)
    .bind(user_id)
    .execute(setup)
    .await
    .expect("insert isolated synthetic session");
    id
}

// Fixture-only database evidence exercises policy independently of the authentication flow
async fn synthetic_assured_session(setup: &PgPool, user_id: Uuid, method: &str) -> Uuid {
    sqlx::query(
        "UPDATE public.users SET totp_secret_encrypted = 'synthetic-policy-fixture', \
         totp_enabled_at = NOW() WHERE id = $1 AND totp_enabled_at IS NULL",
    )
    .bind(user_id)
    .execute(setup)
    .await
    .expect("enable isolated policy fixture factor");
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO public.sessions \
         (id, user_id, expires_at, primary_authentication_method, \
          primary_authentication_verified_at, second_factor_type, \
          second_factor_verified_at, administrative_security_epoch) \
         SELECT $1, id, NOW() + INTERVAL '1 hour', $3, NOW(), 'totp', NOW(), \
                administrative_security_epoch FROM public.users WHERE id = $2",
    )
    .bind(id)
    .bind(user_id)
    .bind(method)
    .execute(setup)
    .await
    .expect("insert isolated assured policy fixture");
    id
}

async fn change_role(setup: &PgPool, user_id: Uuid, role: &str) {
    let updated = sqlx::query("UPDATE public.users SET role = $2 WHERE id = $1")
        .bind(user_id)
        .bind(role)
        .execute(setup)
        .await
        .expect("commit isolated role change");
    assert_eq!(updated.rows_affected(), 1);
}

async fn assign_synthetic_owner(setup: &PgPool, user_id: Uuid) {
    let mut tx = setup.begin().await.expect("begin isolated owner fixture");
    let event: Uuid = sqlx::query_scalar(
        "INSERT INTO public.administrative_audit_events \
         (actor_kind, target_user_id, action, outcome, reason, before_role, after_role, correlation_id) \
         VALUES ('private_provisioner', $1, 'owner_provisioned', 'success', \
                 'owner_provisioning', 'user', 'owner', $2) RETURNING event_id",
    )
    .bind(user_id)
    .bind(Uuid::new_v4())
    .fetch_one(&mut *tx)
    .await
    .expect("insert isolated owner audit fixture");
    sqlx::query("INSERT INTO public.owner_assignment (user_id, audit_event_id) VALUES ($1, $2)")
        .bind(user_id)
        .bind(event)
        .execute(&mut *tx)
        .await
        .expect("insert protected owner assignment fixture");
    tx.commit().await.expect("commit isolated owner fixture");
}

#[derive(Serialize)]
struct ForgedPrivilegeClaims {
    sub: Uuid,
    sid: Uuid,
    iat: i64,
    exp: i64,
    role: &'static str,
    provider_role: &'static str,
    is_admin: bool,
}

#[tokio::test]
async fn public_auth_projection_and_router_remain_unchanged() {
    let now = Utc::now();
    let mut user = UserRow {
        id: Uuid::new_v4(),
        email: "synthetic-user@example.test".into(),
        email_verified_at: Some(now),
        password_hash: Some("synthetic-hash".into()),
        name: Some("Synthetic User".into()),
        first_name: Some("Synthetic".into()),
        last_name: Some("User".into()),
        status: "active".into(),
        role: AssignedRole::User,
        administrative_security_epoch: 0,
        created_at: now,
        updated_at: now,
    };
    let original = serde_json::to_value(AuthUserResponse::from_user(&user))
        .expect("serialize synthetic auth projection");
    let object = original.as_object().expect("auth projection object");
    let mut keys = object.keys().map(String::as_str).collect::<Vec<_>>();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "created_at",
            "email",
            "email_verified_at",
            "first_name",
            "has_password",
            "id",
            "last_name",
            "name",
            "status",
            "updated_at",
        ]
    );
    assert_eq!(original["id"], user.id.to_string());
    assert_eq!(original["email"], user.email);
    assert_eq!(original["has_password"], true);
    for role in [AssignedRole::Admin, AssignedRole::Support] {
        user.role = role;
        let projection = serde_json::to_value(AuthUserResponse::from_user(&user))
            .expect("serialize synthetic role projection");
        assert_eq!(projection, original);
    }

    let config = AppConfig {
        jwt_access_secret: "isolated-rbac-policy-jwt-secret-for-tests".into(),
        email_provider: "disabled".into(),
        google_oauth_enabled: false,
        turnstile_enabled: false,
        ..AppConfig::default()
    };
    let unused_pool = PgPoolOptions::new()
        .connect_lazy("postgres://unused@127.0.0.1:1/unused")
        .expect("construct unconnected pool");
    let state = AppState::new(
        config,
        unused_pool,
        None,
        reqwest::Client::new(),
        DynEmailSender::Disabled,
    );
    let router = build_app(state);
    for path in ["/admin", "/admin/users", "/admin/audit"] {
        let mut request = Request::builder()
            .uri(path)
            .body(Body::empty())
            .expect("build representative administrative request");
        request.extensions_mut().insert(ConnectInfo(
            "127.0.0.1:43100"
                .parse::<SocketAddr>()
                .expect("synthetic client address"),
        ));
        let response = router
            .clone()
            .oneshot(request)
            .await
            .expect("invoke router");
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "path {path}");
    }
}

async fn assert_self_service_contract(state: &AppState, token: &str, expected_user: Uuid) {
    let request = Request::builder()
        .uri("/auth/me")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .expect("build self-service request");
    let mut request = request;
    request.extensions_mut().insert(ConnectInfo(
        "127.0.0.1:43100"
            .parse::<SocketAddr>()
            .expect("synthetic client address"),
    ));
    let response = build_app(state.clone())
        .oneshot(request)
        .await
        .expect("invoke self-service router");
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("read self-service response");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("self-service JSON");
    assert_eq!(json["data"]["id"], expected_user.to_string());
    assert!(json["data"].get("role").is_none());
    assert!(json["data"].get("permissions").is_none());
}

async fn assert_panel_denied(state: &AppState, token: &str, context: &str) {
    let result = evaluate_global_policy(state, token, Permission::AccessAdministrativePanel).await;
    assert!(
        matches!(result, Ok(false)),
        "expected a policy denial for {context}"
    );
}

async fn assert_invalid_session(state: &AppState, token: &str, context: &str) {
    let result = evaluate_global_policy(state, token, Permission::AccessAdministrativePanel).await;
    assert!(
        matches!(result, Err(AppError::Authentication(_))),
        "expected an authentication denial for {context}"
    );
}

type SessionEvidence = (
    Option<String>,
    Option<DateTime<Utc>>,
    Option<String>,
    Option<DateTime<Utc>>,
    Option<i64>,
);

async fn isolated_pools() -> auth_closure::TestPools {
    assert_eq!(
        env::var("AUTH_CLOSURE_ISOLATED").as_deref(),
        Ok("1"),
        "explicit isolated closure mode is required"
    );
    assert_eq!(
        env::var("RBAC_TEST_ISOLATED").as_deref(),
        Ok("1"),
        "explicit isolated RBAC mode is required"
    );
    auth_closure::try_pools(8)
        .await
        .expect("isolated setup and runtime pools are required")
}

async fn session_evidence(setup: &PgPool, session_id: Uuid) -> SessionEvidence {
    sqlx::query_as(
        "SELECT primary_authentication_method, primary_authentication_verified_at, \
         second_factor_type, second_factor_verified_at, administrative_security_epoch \
         FROM public.sessions WHERE id = $1",
    )
    .bind(session_id)
    .fetch_one(setup)
    .await
    .expect("read isolated session evidence")
}

type TotpDisableState = (bool, Option<String>, i64, i64, i64);

async fn totp_disable_state(setup: &PgPool, user_id: Uuid) -> TotpDisableState {
    sqlx::query_as(
        "SELECT totp_enabled_at IS NOT NULL, \
         CASE WHEN totp_secret_encrypted IS NULL OR totp_secret_encrypted = '' \
              THEN NULL ELSE md5(totp_secret_encrypted) END, \
         administrative_security_epoch, \
         (SELECT count(*) FROM public.recovery_codes WHERE user_id = $1), \
         (SELECT count(*) FROM public.recovery_codes WHERE user_id = $1 AND used_at IS NOT NULL) \
         FROM public.users WHERE id = $1",
    )
    .bind(user_id)
    .fetch_one(setup)
    .await
    .expect("read isolated TOTP disable state")
}

type RefreshTokenState = (Uuid, Uuid, bool, bool, bool, bool);

async fn insert_refresh_token_fixture(
    setup: &PgPool,
    session_id: Uuid,
    family_id: Uuid,
    raw_token: &str,
    expires_at: DateTime<Utc>,
    revoked_at: Option<DateTime<Utc>>,
) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO public.refresh_tokens \
         (id, session_id, token_hash, token_family_id, expires_at, revoked_at) \
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(id)
    .bind(session_id)
    .bind(tokens::hash_refresh_token(raw_token))
    .bind(family_id)
    .bind(expires_at)
    .bind(revoked_at)
    .execute(setup)
    .await
    .expect("insert isolated refresh-token fixture");
    id
}

async fn refresh_token_fixture_state(setup: &PgPool, raw_token: &str) -> RefreshTokenState {
    sqlx::query_as(
        "SELECT session_id, token_family_id, used_at IS NOT NULL, revoked_at IS NOT NULL, \
         reuse_detected_at IS NOT NULL, expires_at > NOW() \
         FROM public.refresh_tokens WHERE token_hash = $1",
    )
    .bind(tokens::hash_refresh_token(raw_token))
    .fetch_one(setup)
    .await
    .expect("read isolated refresh-token fixture state")
}

async fn refresh_token_count(setup: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM public.refresh_tokens")
        .fetch_one(setup)
        .await
        .expect("count isolated refresh-token fixtures")
}

async fn refresh_session_state(setup: &PgPool, session_id: Uuid) -> (bool, bool) {
    sqlx::query_as(
        "SELECT expires_at > NOW(), revoked_at IS NULL \
         FROM public.sessions WHERE id = $1",
    )
    .bind(session_id)
    .fetch_one(setup)
    .await
    .expect("read isolated refresh-session state")
}

async fn enroll_synthetic_totp(
    state: &AppState,
    setup: &PgPool,
    user_id: Uuid,
    email: &str,
    config: &AppConfig,
) -> (Vec<u8>, Vec<String>) {
    let enrollment = two_factor_service::enroll(state, user_id, None, None, None)
        .await
        .expect("start isolated TOTP enrollment");
    let secret = Secret::Encoded(enrollment.secret_display)
        .to_bytes()
        .expect("decode isolated enrollment secret");
    let verifier = two_factor_service::build_totp(&secret, &config.totp_issuer, email)
        .expect("build isolated enrollment verifier");
    let confirmation_code = verifier
        .generate_current()
        .expect("generate isolated enrollment proof");
    let confirmed = two_factor_service::confirm(state, user_id, &confirmation_code, None, None)
        .await
        .expect("confirm isolated TOTP enrollment");
    assert_eq!(confirmed.recovery_codes.len(), 8);

    let mut expected_hashes: Vec<String> = confirmed
        .recovery_codes
        .iter()
        .map(|code| tokens::sha256_hex(code))
        .collect();
    expected_hashes.sort();
    let persisted_hashes: Vec<String> = sqlx::query_scalar(
        "SELECT code_hash FROM public.recovery_codes WHERE user_id = $1 ORDER BY code_hash",
    )
    .bind(user_id)
    .fetch_all(setup)
    .await
    .expect("read generated recovery-code hashes");
    assert_eq!(persisted_hashes, expected_hashes);

    (secret, confirmed.recovery_codes)
}

async fn authenticate_local_password_challenge(
    state: &AppState,
    setup: &PgPool,
    user_id: Uuid,
    email: &str,
    password: &str,
) -> (Uuid, DateTime<Utc>, i64) {
    let login = auth_service::login(
        state,
        LoginRequest {
            email: email.to_owned(),
            password: password.to_owned(),
            turnstile_token: None,
        },
        None,
        None,
    )
    .await
    .unwrap_or_else(|_| panic!("isolated local-password authentication failed"));
    assert!(login.session.is_none() && login.tokens.is_none());
    let challenge_id = login
        .challenge_token
        .expect("local password must return the enrolled-factor challenge");
    let primary: (Option<String>, Option<DateTime<Utc>>, Option<i64>) = sqlx::query_as(
        "SELECT primary_authentication_method, primary_authentication_verified_at, \
         administrative_security_epoch FROM public.auth_challenges \
         WHERE id = $1 AND user_id = $2",
    )
    .bind(challenge_id)
    .bind(user_id)
    .fetch_one(setup)
    .await
    .expect("read persisted local-password primary proof");
    assert_eq!(primary.0.as_deref(), Some("password"));
    let verified_at = primary
        .1
        .expect("persisted local-password verification time");
    let epoch = primary.2.expect("persisted primary proof epoch");
    (challenge_id, verified_at, epoch)
}

async fn authentication_artifact_counts(setup: &PgPool, user_id: Uuid) -> (i64, i64, i64) {
    sqlx::query_as(
        "SELECT \
            (SELECT count(*) FROM public.sessions WHERE user_id = $1), \
            (SELECT count(*) FROM public.refresh_tokens r \
             JOIN public.sessions s ON s.id = r.session_id WHERE s.user_id = $1), \
            (SELECT count(*) FROM public.sessions \
             WHERE user_id = $1 AND second_factor_type IS NOT NULL)",
    )
    .bind(user_id)
    .fetch_one(setup)
    .await
    .expect("count isolated authentication artifacts")
}

#[tokio::test]
#[ignore = "requires explicitly authorized isolated PostgreSQL identities and database"]
async fn real_local_authentication_and_refresh_preserve_actual_proofs() {
    const TEST_TOTP_KEY_HEX: &str =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const TEST_PASSWORD: &str = "Local-Test-Password-42";
    const TEST_CHANGED_PASSWORD: &str = "Changed-Test-Password-43";
    const TEST_RECOVERY_CODE: &str = "RECOVER001";

    let pools = isolated_pools().await;
    let config = AppConfig {
        jwt_access_secret: "isolated-assurance-lifecycle-jwt-secret-for-tests".into(),
        totp_encryption_key: TEST_TOTP_KEY_HEX.into(),
        email_provider: "disabled".into(),
        google_oauth_enabled: false,
        turnstile_enabled: false,
        ..AppConfig::default()
    };
    let state = AppState::new(
        config.clone(),
        pools.runtime.clone(),
        None,
        reqwest::Client::new(),
        DynEmailSender::Disabled,
    );
    let actor = synthetic_user(&pools.setup, "user", "active", true, true).await;
    let email: String = sqlx::query_scalar("SELECT email FROM public.users WHERE id = $1")
        .bind(actor)
        .fetch_one(&pools.setup)
        .await
        .expect("read isolated account identity");
    let password_hash = crypto::hash_password(TEST_PASSWORD).expect("hash isolated test password");
    let secret = Secret::default()
        .to_bytes()
        .expect("create isolated TOTP secret");
    let key = crypto::totp::parse_totp_key_hex(TEST_TOTP_KEY_HEX)
        .expect("parse isolated TOTP encryption key");
    let encrypted =
        crypto::totp::encrypt_totp_secret(&key, &secret).expect("encrypt isolated TOTP secret");
    sqlx::query(
        "UPDATE public.users SET password_hash = $2, totp_secret_encrypted = $3, \
         totp_enabled_at = NOW() WHERE id = $1",
    )
    .bind(actor)
    .bind(&password_hash)
    .bind(encrypted)
    .execute(&pools.setup)
    .await
    .expect("configure isolated authentication fixture");
    let login = auth_service::login(
        &state,
        LoginRequest {
            email: email.clone(),
            password: TEST_PASSWORD.into(),
            turnstile_token: None,
        },
        None,
        None,
    )
    .await
    .expect("verify isolated local password");
    assert!(login.session.is_none() && login.tokens.is_none());
    let challenge_id = login.challenge_token.expect("local TOTP challenge");
    let primary: (Option<String>, Option<DateTime<Utc>>, Option<i64>) = sqlx::query_as(
        "SELECT primary_authentication_method, primary_authentication_verified_at, \
         administrative_security_epoch FROM public.auth_challenges WHERE id = $1",
    )
    .bind(challenge_id)
    .fetch_one(&pools.setup)
    .await
    .expect("read persisted primary authentication proof");
    assert_eq!(primary.0.as_deref(), Some("password"));
    assert!(primary.1.is_some());
    let fixture_epoch = primary.2.expect("persisted authentication fixture epoch");
    assert!(fixture_epoch > 0);
    let totp = two_factor_service::build_totp(&secret, &config.totp_issuer, &email)
        .expect("build isolated TOTP verifier");
    let code = totp
        .generate_current()
        .expect("generate isolated TOTP proof");
    let issued = two_factor_service::verify_challenge(&state, challenge_id, &code, None, None)
        .await
        .expect("verify isolated TOTP and issue session");
    let session_id = issued.session.expect("TOTP session").id;
    let issued_tokens = issued.tokens.expect("TOTP session tokens");
    let evidence = session_evidence(&pools.setup, session_id).await;
    assert_eq!(evidence.0.as_deref(), Some("password"));
    assert_eq!(evidence.1, primary.1);
    assert_eq!(evidence.2.as_deref(), Some("totp"));
    assert!(evidence.3.is_some());
    assert_eq!(evidence.4, primary.2);
    assert_panel_denied(
        &state,
        &issued_tokens.access_token,
        "User role with real TOTP",
    )
    .await;
    change_role(&pools.setup, actor, "admin").await;
    assert!(evaluate_global_policy(
        &state,
        &issued_tokens.access_token,
        Permission::AccessAdministrativePanel,
    )
    .await
    .expect("evaluate real TOTP session after promotion"));

    let refreshed = auth_service::refresh(
        &state,
        RefreshRequest {
            refresh_token: issued_tokens.refresh_token,
        },
        None,
        None,
    )
    .await
    .expect("rotate isolated assured refresh token");
    let refreshed_claims = decode_access_token(&refreshed.access_token, &state.jwt_access_secret)
        .expect("decode isolated refreshed access token");
    assert_eq!(refreshed_claims.sid, session_id);
    assert_eq!(session_evidence(&pools.setup, session_id).await, evidence);
    assert!(evaluate_global_policy(
        &state,
        &refreshed.access_token,
        Permission::AccessAdministrativePanel,
    )
    .await
    .expect("evaluate refreshed TOTP session"));

    let legacy_session = synthetic_session(&pools.setup, actor).await;
    let legacy_refresh = tokens::generate_refresh_token();
    let legacy_hash = tokens::hash_refresh_token(&legacy_refresh);
    let legacy_family = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO public.refresh_tokens (session_id, token_hash, token_family_id, expires_at) \
         VALUES ($1, $2, $3, NOW() + INTERVAL '1 hour')",
    )
    .bind(legacy_session)
    .bind(&legacy_hash)
    .bind(legacy_family)
    .execute(&pools.setup)
    .await
    .expect("create isolated legacy refresh fixture");
    let legacy_evidence = session_evidence(&pools.setup, legacy_session).await;
    assert_eq!(legacy_evidence, (None, None, None, None, None));
    let legacy_access = encode_access_token(&state.jwt_access_secret, actor, legacy_session, 3600)
        .expect("sign isolated legacy access token");
    assert_panel_denied(&state, &legacy_access, "legacy session before refresh").await;
    assert_self_service_contract(&state, &legacy_access, actor).await;
    let refreshed_legacy = auth_service::refresh(
        &state,
        RefreshRequest {
            refresh_token: legacy_refresh,
        },
        None,
        None,
    )
    .await
    .expect("rotate isolated legacy refresh token");
    let legacy_claims =
        decode_access_token(&refreshed_legacy.access_token, &state.jwt_access_secret)
            .expect("decode isolated refreshed legacy token");
    assert_eq!(legacy_claims.sid, legacy_session);
    assert_eq!(
        session_evidence(&pools.setup, legacy_session).await,
        legacy_evidence
    );
    let old_legacy_token_used: bool = sqlx::query_scalar(
        "SELECT used_at IS NOT NULL FROM public.refresh_tokens WHERE token_hash = $1",
    )
    .bind(&legacy_hash)
    .fetch_one(&pools.setup)
    .await
    .expect("read committed legacy refresh rotation");
    assert!(old_legacy_token_used);
    let replacement_hash = tokens::hash_refresh_token(&refreshed_legacy.refresh_token);
    assert!(
        replacement_hash != legacy_hash,
        "rotation must create a distinct refresh token"
    );
    let replacement: (Uuid, Uuid, bool, bool, bool, bool, bool) = sqlx::query_as(
        "SELECT session_id, token_family_id, previous_token_hash IS NOT DISTINCT FROM $2, \
         used_at IS NULL, revoked_at IS NULL, reuse_detected_at IS NULL, expires_at > NOW() \
         FROM public.refresh_tokens WHERE token_hash = $1",
    )
    .bind(&replacement_hash)
    .bind(&legacy_hash)
    .fetch_one(&pools.setup)
    .await
    .expect("read committed replacement refresh token");
    assert_eq!(
        replacement,
        (legacy_session, legacy_family, true, true, true, true, true)
    );
    assert_panel_denied(
        &state,
        &refreshed_legacy.access_token,
        "refreshed legacy session",
    )
    .await;
    assert_self_service_contract(&state, &refreshed_legacy.access_token, actor).await;

    sqlx::query("INSERT INTO public.recovery_codes (user_id, code_hash) VALUES ($1, $2)")
        .bind(actor)
        .bind(tokens::sha256_hex(TEST_RECOVERY_CODE))
        .execute(&pools.setup)
        .await
        .expect("create isolated recovery-code fixture");
    let recovery_login = auth_service::login(
        &state,
        LoginRequest {
            email: email.clone(),
            password: TEST_PASSWORD.into(),
            turnstile_token: None,
        },
        None,
        None,
    )
    .await
    .expect("verify isolated recovery-login password");
    let recovery = two_factor_service::verify_challenge(
        &state,
        recovery_login.challenge_token.expect("recovery challenge"),
        TEST_RECOVERY_CODE,
        None,
        None,
    )
    .await
    .expect("consume isolated recovery code and issue session");
    let recovery_session = recovery.session.expect("recovery session").id;
    let recovery_tokens = recovery.tokens.expect("recovery session tokens");
    let recovery_evidence = session_evidence(&pools.setup, recovery_session).await;
    assert_eq!(recovery_evidence.0.as_deref(), Some("password"));
    assert_eq!(recovery_evidence.2.as_deref(), Some("recovery_code"));
    assert!(recovery_evidence.3.is_some());
    let consumed: bool = sqlx::query_scalar(
        "SELECT used_at IS NOT NULL FROM public.recovery_codes WHERE user_id = $1",
    )
    .bind(actor)
    .fetch_one(&pools.setup)
    .await
    .expect("check committed recovery consumption");
    assert!(consumed);
    assert_panel_denied(
        &state,
        &recovery_tokens.access_token,
        "real recovery-code session",
    )
    .await;
    assert_self_service_contract(&state, &recovery_tokens.access_token, actor).await;
    let recovery_refresh = auth_service::refresh(
        &state,
        RefreshRequest {
            refresh_token: recovery_tokens.refresh_token,
        },
        None,
        None,
    )
    .await
    .expect("rotate isolated recovery refresh token");
    let recovery_claims =
        decode_access_token(&recovery_refresh.access_token, &state.jwt_access_secret)
            .expect("decode isolated refreshed recovery token");
    assert_eq!(recovery_claims.sid, recovery_session);
    assert_eq!(
        session_evidence(&pools.setup, recovery_session).await,
        recovery_evidence
    );
    assert_panel_denied(
        &state,
        &recovery_refresh.access_token,
        "refreshed recovery session",
    )
    .await;

    let single_factor = synthetic_user(&pools.setup, "admin", "active", true, true).await;
    let single_email: String = sqlx::query_scalar("SELECT email FROM public.users WHERE id = $1")
        .bind(single_factor)
        .fetch_one(&pools.setup)
        .await
        .expect("read isolated single-factor account");
    sqlx::query("UPDATE public.users SET password_hash = $2 WHERE id = $1")
        .bind(single_factor)
        .bind(&password_hash)
        .execute(&pools.setup)
        .await
        .expect("configure isolated single-factor password");
    let password_only = auth_service::login(
        &state,
        LoginRequest {
            email: single_email,
            password: TEST_PASSWORD.into(),
            turnstile_token: None,
        },
        None,
        None,
    )
    .await
    .expect("issue isolated password-only session");
    let password_only_id = password_only.session.expect("password-only session").id;
    let password_only_tokens = password_only.tokens.expect("password-only tokens");
    let password_only_evidence = session_evidence(&pools.setup, password_only_id).await;
    assert_eq!(password_only_evidence.0.as_deref(), Some("password"));
    assert!(password_only_evidence.1.is_some());
    assert!(password_only_evidence.2.is_none());
    assert!(password_only_evidence.3.is_none());
    assert_panel_denied(
        &state,
        &password_only_tokens.access_token,
        "real password-only session",
    )
    .await;
    assert_self_service_contract(&state, &password_only_tokens.access_token, single_factor).await;
    let rotated_password_only = auth_service::refresh(
        &state,
        RefreshRequest {
            refresh_token: password_only_tokens.refresh_token,
        },
        None,
        None,
    )
    .await
    .expect("rotate isolated password-only refresh token");
    assert_eq!(
        session_evidence(&pools.setup, password_only_id).await,
        password_only_evidence
    );
    assert_panel_denied(
        &state,
        &rotated_password_only.access_token,
        "refreshed password-only session",
    )
    .await;

    let grant = two_factor_service::start_sensitive_reauth(
        &state,
        actor,
        session_id,
        SensitiveReauthAction::AccessPasswordUpdate,
        None,
        None,
        None,
    )
    .await
    .expect("start isolated password-update access")
    .challenge_id
    .expect("password-update challenge");
    let password_code = totp
        .generate_current()
        .expect("generate password-update TOTP");
    two_factor_service::finalize_password_update_access(
        &state,
        actor,
        session_id,
        grant,
        &password_code,
        None,
        None,
    )
    .await
    .expect("verify isolated password-update factor");
    let failed_change = auth_service::change_password(
        &state,
        ChangePasswordRequest {
            current_password: "Wrong-Test-Password-47".into(),
            new_password: TEST_CHANGED_PASSWORD.into(),
            password_update_access_grant_id: Some(Sensitive::new(grant)),
        },
        &refreshed.access_token,
        None,
        None,
    )
    .await;
    assert!(failed_change.is_err());
    let (unchanged_epoch, grant_unused): (i64, bool) = sqlx::query_as(
        "SELECT u.administrative_security_epoch, c.used_at IS NULL \
         FROM public.users u JOIN public.sensitive_reauth_challenges c ON c.user_id = u.id \
         WHERE u.id = $1 AND c.id = $2",
    )
    .bind(actor)
    .bind(grant)
    .fetch_one(&pools.setup)
    .await
    .expect("read failed password-change state");
    assert_eq!((unchanged_epoch, grant_unused), (fixture_epoch, true));
    assert_eq!(session_evidence(&pools.setup, session_id).await, evidence);
    auth_service::change_password(
        &state,
        ChangePasswordRequest {
            current_password: TEST_PASSWORD.into(),
            new_password: TEST_CHANGED_PASSWORD.into(),
            password_update_access_grant_id: Some(Sensitive::new(grant)),
        },
        &refreshed.access_token,
        None,
        None,
    )
    .await
    .expect("commit isolated password change");
    let (changed_epoch, grant_consumed, current_live): (i64, bool, bool) = sqlx::query_as(
        "SELECT u.administrative_security_epoch, c.used_at IS NOT NULL, s.revoked_at IS NULL \
         FROM public.users u \
         JOIN public.sensitive_reauth_challenges c ON c.user_id = u.id \
         JOIN public.sessions s ON s.user_id = u.id \
         WHERE u.id = $1 AND c.id = $2 AND s.id = $3",
    )
    .bind(actor)
    .bind(grant)
    .bind(session_id)
    .fetch_one(&pools.setup)
    .await
    .expect("read committed password-change state");
    assert!(changed_epoch > fixture_epoch);
    assert!(grant_consumed && current_live);
    assert_panel_denied(
        &state,
        &refreshed.access_token,
        "session after password change",
    )
    .await;
    assert_self_service_contract(&state, &refreshed.access_token, actor).await;
    let refresh_after_password_change = auth_service::refresh(
        &state,
        RefreshRequest {
            refresh_token: refreshed.refresh_token.clone(),
        },
        None,
        None,
    )
    .await
    .expect("refresh the live session after password change");
    let post_change_claims = decode_access_token(
        &refresh_after_password_change.access_token,
        &state.jwt_access_secret,
    )
    .expect("decode post-change refreshed access token");
    assert_eq!(post_change_claims.sid, session_id);
    assert_eq!(session_evidence(&pools.setup, session_id).await, evidence);
    assert_panel_denied(
        &state,
        &refresh_after_password_change.access_token,
        "refreshed stale assurance after password change",
    )
    .await;
    assert_self_service_contract(&state, &refresh_after_password_change.access_token, actor).await;

    // Release issuance only after a separate reset commits between proof and issuance
    let race_login = auth_service::login(
        &state,
        LoginRequest {
            email: email.clone(),
            password: TEST_CHANGED_PASSWORD.into(),
            turnstile_token: None,
        },
        None,
        None,
    )
    .await
    .expect("start isolated stale-proof challenge");
    let race_challenge = race_login.challenge_token.expect("stale-proof challenge");
    let race_code = totp.generate_current().expect("generate stale-proof TOTP");
    let (verified_tx, verified_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    let proof_state = state.clone();
    let proof_task = tokio::spawn(async move {
        let (user, proof) = two_factor_service::verify_login_challenge_proof(
            &proof_state,
            race_challenge,
            &race_code,
            None,
            None,
        )
        .await?;
        verified_tx
            .send(())
            .expect("signal completed trusted proof");
        release_rx
            .await
            .expect("release stale-proof session issuance");
        auth_service::issue_session_and_tokens(&proof_state, &user, Some(proof), None, None).await
    });
    tokio::time::timeout(Duration::from_secs(30), verified_rx)
        .await
        .expect("trusted proof verification timed out")
        .expect("trusted proof did not complete");
    let prior_epoch: i64 =
        sqlx::query_scalar("SELECT administrative_security_epoch FROM public.users WHERE id = $1")
            .bind(actor)
            .fetch_one(&pools.setup)
            .await
            .expect("read proof-time epoch");
    assert!(prior_epoch > fixture_epoch);
    let reset_token: Uuid = sqlx::query_scalar(
        "INSERT INTO public.password_reset_tokens (user_id, token_hash, expires_at) \
         VALUES ($1, $2, NOW() + INTERVAL '30 minutes') RETURNING id",
    )
    .bind(actor)
    .bind(tokens::sha256_hex("13572468"))
    .fetch_one(&pools.setup)
    .await
    .expect("create isolated reset proof");
    password_reset_service::confirm_password_reset(
        &state,
        PasswordResetConfirmRequest {
            email,
            code: "13572468".into(),
            new_password: "Reset-Test-Password-44".into(),
        },
        None,
        None,
    )
    .await
    .expect("commit isolated password reset between proof and issuance");
    let (current_epoch, reset_consumed): (i64, bool) = sqlx::query_as(
        "SELECT u.administrative_security_epoch, t.used_at IS NOT NULL \
         FROM public.users u JOIN public.password_reset_tokens t ON t.user_id = u.id \
         WHERE u.id = $1 AND t.id = $2",
    )
    .bind(actor)
    .bind(reset_token)
    .fetch_one(&pools.setup)
    .await
    .expect("read committed reset and epoch state");
    assert!(current_epoch > prior_epoch && reset_consumed);
    let old_sessions_revoked: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM public.sessions WHERE user_id = $1 \
         AND id = ANY($2) AND revoked_at IS NOT NULL",
    )
    .bind(actor)
    .bind(vec![session_id, recovery_session])
    .fetch_one(&pools.setup)
    .await
    .expect("verify reset revoked earlier sessions");
    assert_eq!(old_sessions_revoked, 2);
    let refresh_state_before_reset_attempt: (i64, i64) = sqlx::query_as(
        "SELECT count(*), count(*) FILTER (WHERE revoked_at IS NULL) \
         FROM public.refresh_tokens WHERE session_id = $1",
    )
    .bind(session_id)
    .fetch_one(&pools.setup)
    .await
    .expect("read refresh state after password reset");
    assert_eq!(refresh_state_before_reset_attempt.1, 0);
    let reset_refresh_result = auth_service::refresh(
        &state,
        RefreshRequest {
            refresh_token: refresh_after_password_change.refresh_token.clone(),
        },
        None,
        None,
    )
    .await;
    assert!(matches!(
        reset_refresh_result,
        Err(AppError::Authentication(_))
    ));
    let refresh_state_after_reset_attempt: (i64, i64) = sqlx::query_as(
        "SELECT count(*), count(*) FILTER (WHERE revoked_at IS NULL) \
         FROM public.refresh_tokens WHERE session_id = $1",
    )
    .bind(session_id)
    .fetch_one(&pools.setup)
    .await
    .expect("read refresh state after rejected reset-session refresh");
    assert_eq!(
        refresh_state_after_reset_attempt,
        refresh_state_before_reset_attempt
    );
    let before_new_session: i64 =
        sqlx::query_scalar("SELECT count(*) FROM public.sessions WHERE user_id = $1")
            .bind(actor)
            .fetch_one(&pools.setup)
            .await
            .expect("count sessions before stale-proof issuance");
    release_tx.send(()).expect("release stale-proof issuance");
    let stale_result = tokio::time::timeout(Duration::from_secs(30), proof_task)
        .await
        .expect("stale-proof issuance timed out")
        .expect("join stale-proof issuance");
    assert!(
        matches!(stale_result, Err(AppError::Authentication(_))),
        "stale proof must not issue a privileged session"
    );
    let after_new_session: i64 =
        sqlx::query_scalar("SELECT count(*) FROM public.sessions WHERE user_id = $1")
            .bind(actor)
            .fetch_one(&pools.setup)
            .await
            .expect("count sessions after stale-proof issuance");
    assert_eq!(
        after_new_session, before_new_session,
        "stale proof must not persist a new privileged session"
    );

    pools.runtime.close().await;
    pools.setup.close().await;
}

#[tokio::test]
#[ignore = "requires explicitly authorized isolated PostgreSQL identities and database"]
async fn real_recovery_code_authentication_preserves_recovery_without_privileged_assurance() {
    const TEST_TOTP_KEY_HEX: &str =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const TEST_PASSWORD: &str = "Recovery-Role-Password-42";
    const INVALID_RECOVERY_CODE: &str = "ZZZZZZZZZZ";

    let pools = isolated_pools().await;
    let config = AppConfig {
        jwt_access_secret: "isolated-recovery-session-jwt-secret-for-tests".into(),
        totp_encryption_key: TEST_TOTP_KEY_HEX.into(),
        email_provider: "disabled".into(),
        google_oauth_enabled: false,
        turnstile_enabled: false,
        ..AppConfig::default()
    };
    let state = AppState::new(
        config.clone(),
        pools.runtime.clone(),
        None,
        reqwest::Client::new(),
        DynEmailSender::Disabled,
    );
    let password_hash =
        crypto::hash_password(TEST_PASSWORD).expect("hash isolated recovery-role password");

    for (role_name, assigned_role, expects_admin_access) in [
        ("User", "user", false),
        ("Admin", "admin", true),
        ("Support", "support", true),
        ("Owner", "user", true),
    ] {
        let actor = synthetic_user(&pools.setup, assigned_role, "active", true, true).await;
        if role_name == "Owner" {
            assign_synthetic_owner(&pools.setup, actor).await;
        }
        sqlx::query("UPDATE public.users SET password_hash = $2 WHERE id = $1")
            .bind(actor)
            .bind(&password_hash)
            .execute(&pools.setup)
            .await
            .expect("set synthetic local-password fixture");
        let email: String = sqlx::query_scalar("SELECT email FROM public.users WHERE id = $1")
            .bind(actor)
            .fetch_one(&pools.setup)
            .await
            .expect("read isolated recovery-role account");
        let (secret, recovery_codes) =
            enroll_synthetic_totp(&state, &pools.setup, actor, &email, &config).await;
        assert!(!recovery_codes.contains(&INVALID_RECOVERY_CODE.to_owned()));
        let recovery_code = recovery_codes
            .first()
            .expect("generated recovery code")
            .clone();

        let initial_artifacts = authentication_artifact_counts(&pools.setup, actor).await;
        assert_eq!(initial_artifacts, (0, 0, 0), "{role_name} enrollment state");
        let (challenge_id, primary_verified_at, challenge_epoch) =
            authenticate_local_password_challenge(
                &state,
                &pools.setup,
                actor,
                &email,
                TEST_PASSWORD,
            )
            .await;
        let user_epoch: i64 = sqlx::query_scalar(
            "SELECT administrative_security_epoch FROM public.users WHERE id = $1",
        )
        .bind(actor)
        .fetch_one(&pools.setup)
        .await
        .expect("read current recovery-role epoch");
        assert_eq!(challenge_epoch, user_epoch, "{role_name} challenge epoch");

        let invalid = two_factor_service::verify_challenge(
            &state,
            challenge_id,
            INVALID_RECOVERY_CODE,
            Some("198.51.100.21"),
            None,
        )
        .await;
        assert!(
            matches!(invalid, Err(AppError::Validation(_))),
            "{role_name} must reject an incorrect recovery code"
        );
        assert_eq!(
            authentication_artifact_counts(&pools.setup, actor).await,
            initial_artifacts,
            "{role_name} invalid proof must not create session assurance or tokens"
        );
        let challenge_after_invalid: (i32, bool) = sqlx::query_as(
            "SELECT failed_attempts, used_at IS NOT NULL FROM public.auth_challenges WHERE id = $1",
        )
        .bind(challenge_id)
        .fetch_one(&pools.setup)
        .await
        .expect("read invalid-proof challenge outcome");
        assert_eq!(challenge_after_invalid, (1, false));
        let unused_code: bool = sqlx::query_scalar(
            "SELECT used_at IS NOT NULL FROM public.recovery_codes \
             WHERE user_id = $1 AND code_hash = $2",
        )
        .bind(actor)
        .bind(tokens::sha256_hex(&recovery_code))
        .fetch_one(&pools.setup)
        .await
        .expect("read recovery code after invalid proof");
        assert!(
            !unused_code,
            "{role_name} invalid proof must not consume a code"
        );

        let recovery_login = two_factor_service::verify_challenge(
            &state,
            challenge_id,
            &recovery_code,
            Some("198.51.100.22"),
            None,
        )
        .await
        .unwrap_or_else(|_| panic!("{role_name} valid recovery proof was rejected"));
        let recovery_session = recovery_login
            .session
            .expect("valid recovery proof must issue an ordinary session");
        let recovery_tokens = recovery_login
            .tokens
            .expect("valid recovery proof must issue ordinary session tokens");
        assert_eq!(
            authentication_artifact_counts(&pools.setup, actor).await,
            (1, 1, 1),
            "{role_name} recovery session and refresh-token issuance"
        );
        let recovery_evidence = session_evidence(&pools.setup, recovery_session.id).await;
        assert_eq!(recovery_evidence.0.as_deref(), Some("password"));
        assert_eq!(recovery_evidence.1, Some(primary_verified_at));
        assert_eq!(recovery_evidence.2.as_deref(), Some("recovery_code"));
        let recovery_verified_at = recovery_evidence
            .3
            .expect("persisted recovery-code factor time");
        assert!(recovery_verified_at >= primary_verified_at);
        assert_eq!(recovery_evidence.4, Some(user_epoch));

        let consumed_code: (bool, Option<String>) = sqlx::query_as(
            "SELECT used_at IS NOT NULL, used_by_ip::TEXT FROM public.recovery_codes \
             WHERE user_id = $1 AND code_hash = $2",
        )
        .bind(actor)
        .bind(tokens::sha256_hex(&recovery_code))
        .fetch_one(&pools.setup)
        .await
        .expect("read consumed recovery-code state");
        assert_eq!(consumed_code, (true, Some("198.51.100.22/32".into())));
        let consumed_challenge: (i32, bool) = sqlx::query_as(
            "SELECT failed_attempts, used_at IS NOT NULL FROM public.auth_challenges WHERE id = $1",
        )
        .bind(challenge_id)
        .fetch_one(&pools.setup)
        .await
        .expect("read consumed login challenge");
        assert_eq!(consumed_challenge, (1, true));

        let refresh_hash = tokens::hash_refresh_token(&recovery_tokens.refresh_token);
        let persisted_refresh: (Uuid, bool, bool, bool) = sqlx::query_as(
            "SELECT session_id, used_at IS NULL, revoked_at IS NULL, expires_at > NOW() \
             FROM public.refresh_tokens WHERE token_hash = $1",
        )
        .bind(&refresh_hash)
        .fetch_one(&pools.setup)
        .await
        .expect("read persisted recovery refresh token");
        assert_eq!(persisted_refresh, (recovery_session.id, true, true, true));
        let claims = decode_access_token(&recovery_tokens.access_token, &state.jwt_access_secret)
            .expect("decode issued recovery access token");
        assert_eq!(claims.sid, recovery_session.id);
        assert_panel_denied(
            &state,
            &recovery_tokens.access_token,
            "recovery-code session",
        )
        .await;
        assert_self_service_contract(&state, &recovery_tokens.access_token, actor).await;

        let (replay_challenge, _, _) = authenticate_local_password_challenge(
            &state,
            &pools.setup,
            actor,
            &email,
            TEST_PASSWORD,
        )
        .await;
        let artifacts_before_replay = authentication_artifact_counts(&pools.setup, actor).await;
        let replay = two_factor_service::verify_challenge(
            &state,
            replay_challenge,
            &recovery_code,
            Some("198.51.100.23"),
            None,
        )
        .await;
        assert!(
            matches!(replay, Err(AppError::Validation(_))),
            "{role_name} must reject a previously consumed recovery code"
        );
        assert_eq!(
            authentication_artifact_counts(&pools.setup, actor).await,
            artifacts_before_replay,
            "{role_name} recovery replay must not create a session or refresh token"
        );
        let replay_challenge_state: (i32, bool) = sqlx::query_as(
            "SELECT failed_attempts, used_at IS NOT NULL FROM public.auth_challenges WHERE id = $1",
        )
        .bind(replay_challenge)
        .fetch_one(&pools.setup)
        .await
        .expect("read replay challenge outcome");
        assert_eq!(replay_challenge_state, (1, false));

        let (totp_challenge, totp_primary_at, totp_epoch) = authenticate_local_password_challenge(
            &state,
            &pools.setup,
            actor,
            &email,
            TEST_PASSWORD,
        )
        .await;
        let totp = two_factor_service::build_totp(&secret, &config.totp_issuer, &email)
            .expect("build enrolled-account TOTP verifier");
        let totp_code = totp
            .generate_current()
            .expect("generate positive-control TOTP proof");
        let totp_login = two_factor_service::verify_challenge(
            &state,
            totp_challenge,
            &totp_code,
            Some("198.51.100.24"),
            None,
        )
        .await
        .unwrap_or_else(|_| panic!("{role_name} genuine password-plus-TOTP proof was rejected"));
        let totp_session = totp_login.session.expect("TOTP session");
        let totp_tokens = totp_login.tokens.expect("TOTP session tokens");
        let totp_evidence = session_evidence(&pools.setup, totp_session.id).await;
        assert_eq!(totp_evidence.0.as_deref(), Some("password"));
        assert_eq!(totp_evidence.1, Some(totp_primary_at));
        assert_eq!(totp_evidence.2.as_deref(), Some("totp"));
        assert!(totp_evidence.3.is_some());
        assert_eq!(totp_evidence.4, Some(totp_epoch));
        if expects_admin_access {
            assert!(
                evaluate_global_policy(
                    &state,
                    &totp_tokens.access_token,
                    Permission::AccessAdministrativePanel,
                )
                .await
                .expect("evaluate genuine privileged TOTP session"),
                "{role_name} genuine local-password-plus-TOTP session should establish assurance"
            );
        } else {
            assert_panel_denied(
                &state,
                &totp_tokens.access_token,
                "User role with real TOTP",
            )
            .await;
        }
    }

    pools.runtime.close().await;
    pools.setup.close().await;
}

#[tokio::test]
#[ignore = "requires explicitly authorized isolated PostgreSQL identities and database"]
async fn concurrent_recovery_consumers_accept_a_code_only_once() {
    const TEST_TOTP_KEY_HEX: &str =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const TEST_PASSWORD: &str = "Recovery-Race-Password-42";

    let pools = isolated_pools().await;
    let config = AppConfig {
        jwt_access_secret: "isolated-recovery-race-jwt-secret-for-tests".into(),
        totp_encryption_key: TEST_TOTP_KEY_HEX.into(),
        email_provider: "disabled".into(),
        google_oauth_enabled: false,
        turnstile_enabled: false,
        ..AppConfig::default()
    };
    let state = AppState::new(
        config.clone(),
        pools.runtime.clone(),
        None,
        reqwest::Client::new(),
        DynEmailSender::Disabled,
    );
    let actor = synthetic_user(&pools.setup, "user", "active", true, true).await;
    let password_hash =
        crypto::hash_password(TEST_PASSWORD).expect("hash isolated recovery-race password");
    sqlx::query("UPDATE public.users SET password_hash = $2 WHERE id = $1")
        .bind(actor)
        .bind(password_hash)
        .execute(&pools.setup)
        .await
        .expect("set synthetic recovery-race password");
    let email: String = sqlx::query_scalar("SELECT email FROM public.users WHERE id = $1")
        .bind(actor)
        .fetch_one(&pools.setup)
        .await
        .expect("read isolated recovery-race account");
    let (_secret, recovery_codes) =
        enroll_synthetic_totp(&state, &pools.setup, actor, &email, &config).await;
    let recovery_code = recovery_codes
        .first()
        .expect("generated recovery-race code")
        .clone();
    let (challenge_id, _, _) =
        authenticate_local_password_challenge(&state, &pools.setup, actor, &email, TEST_PASSWORD)
            .await;

    let runtime_role = env::var("AUTH_CLOSURE_RUNTIME_ROLE")
        .expect("isolated recovery-race runtime role is required");
    assert!(
        runtime_role.starts_with("aa_rbac_closure_")
            && runtime_role
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_'),
        "invalid isolated runtime role"
    );
    let object_suffix = Uuid::new_v4().simple().to_string();
    let arrival_sequence = format!("aa_recovery_arrivals_{object_suffix}");
    let release_sequence = format!("aa_recovery_releases_{object_suffix}");
    let gate_function = format!("aa_recovery_gate_fn_{object_suffix}");
    let gate_trigger = format!("aa_recovery_gate_{object_suffix}");
    let application_name = format!("aa_recovery_race_{object_suffix}");
    let runtime_url =
        env::var("DATABASE_URL").expect("isolated recovery-race runtime URL is required");
    let runtime_options: PgConnectOptions = runtime_url
        .parse()
        .unwrap_or_else(|_| panic!("invalid isolated recovery-race runtime URL"));
    let tagged_application_name = application_name.clone();
    let tagged_runtime = PgPoolOptions::new()
        .max_connections(8)
        .acquire_timeout(Duration::from_secs(5))
        .after_connect(move |connection, _| {
            let tagged_application_name = tagged_application_name.clone();
            Box::pin(async move {
                sqlx::query(
                    "SELECT pg_catalog.set_config('application_name', $1, false), \
                     pg_catalog.set_config('statement_timeout', '10s', false), \
                     pg_catalog.set_config('lock_timeout', '3s', false)",
                )
                .bind(tagged_application_name)
                .execute(&mut *connection)
                .await?;
                Ok(())
            })
        })
        .connect_with(runtime_options)
        .await
        .unwrap_or_else(|_| panic!("isolated recovery-race runtime pool unavailable"));
    let expected_database = env::var("TEST_SETUP_DATABASE_NAME").expect("isolated database name");
    let mut primed_connections = Vec::with_capacity(2);
    for _ in 0..2 {
        let mut connection = tagged_runtime
            .acquire()
            .await
            .expect("acquire tagged recovery-race runtime connection");
        let tagged_identity: (String, String, String, bool, i32, String) = sqlx::query_as(
            "SELECT current_database()::text, session_user::text, current_user::text, \
             inet_server_addr() <<= '127.0.0.0/8'::cidr \
               OR inet_server_addr() <<= '::1/128'::cidr, \
             inet_server_port()::integer, current_setting('application_name')::text",
        )
        .fetch_one(&mut *connection)
        .await
        .expect("read tagged recovery-race runtime identity");
        assert_eq!(tagged_identity.0, expected_database);
        assert_eq!(tagged_identity.1, runtime_role);
        assert_eq!(tagged_identity.2, runtime_role);
        assert!(tagged_identity.3, "task PostgreSQL server must be loopback");
        assert!(tagged_identity.4 > 0);
        assert_eq!(tagged_identity.5, application_name);
        primed_connections.push(connection);
    }
    drop(primed_connections);
    let race_state = AppState::new(
        config.clone(),
        tagged_runtime.clone(),
        None,
        reqwest::Client::new(),
        DynEmailSender::Disabled,
    );

    let gate_sql = format!(
        r#"CREATE FUNCTION public.{gate_function}() RETURNS trigger
           LANGUAGE plpgsql AS $body$
           DECLARE observed bigint;
           BEGIN
             IF current_setting('application_name') <> '{application_name}' THEN
               RETURN NULL;
             END IF;
             PERFORM nextval('public.{arrival_sequence}');
             FOR attempt IN 1..400 LOOP
               SELECT last_value INTO observed FROM public.{arrival_sequence};
               IF observed >= 2 THEN
                 PERFORM nextval('public.{release_sequence}');
                 RETURN NULL;
               END IF;
               PERFORM pg_sleep(0.02);
             END LOOP;
             RAISE EXCEPTION 'recovery consumer barrier did not rendezvous';
           END
           $body$"#
    );
    let trigger_sql = format!(
        "CREATE TRIGGER {gate_trigger} BEFORE UPDATE ON public.recovery_codes \
         FOR EACH STATEMENT EXECUTE FUNCTION public.{gate_function}()"
    );
    let grants = format!(
        "GRANT USAGE, SELECT ON SEQUENCE public.{arrival_sequence}, \
         public.{release_sequence} TO {runtime_role}"
    );
    let grant_function =
        format!("GRANT EXECUTE ON FUNCTION public.{gate_function}() TO {runtime_role}");
    let mut barrier_setup = pools
        .setup
        .begin()
        .await
        .expect("begin isolated recovery-race barrier setup");
    sqlx::query(&format!(
        "CREATE SEQUENCE public.{arrival_sequence} START WITH 1 INCREMENT BY 1 CACHE 1"
    ))
    .execute(&mut *barrier_setup)
    .await
    .expect("create isolated recovery-race arrival sequence");
    sqlx::query(&format!(
        "CREATE SEQUENCE public.{release_sequence} START WITH 1 INCREMENT BY 1 CACHE 1"
    ))
    .execute(&mut *barrier_setup)
    .await
    .expect("create isolated recovery-race release sequence");
    sqlx::query(&gate_sql)
        .execute(&mut *barrier_setup)
        .await
        .expect("create isolated recovery-race gate function");
    sqlx::query(&trigger_sql)
        .execute(&mut *barrier_setup)
        .await
        .expect("install isolated recovery-race trigger");
    sqlx::query(&grants)
        .execute(&mut *barrier_setup)
        .await
        .expect("grant isolated barrier sequence access");
    sqlx::query(&grant_function)
        .execute(&mut *barrier_setup)
        .await
        .expect("grant isolated barrier function access");
    barrier_setup
        .commit()
        .await
        .expect("commit isolated recovery-race barrier setup");

    let login_state = race_state.clone();
    let login_code = recovery_code.clone();
    let mut login_task = tokio::spawn(async move {
        two_factor_service::verify_challenge(
            &login_state,
            challenge_id,
            &login_code,
            Some("198.51.100.31"),
            None,
        )
        .await
    });
    let verifier_state = race_state.clone();
    let verifier_code = recovery_code.clone();
    let mut verifier_task = tokio::spawn(async move {
        two_factor_service::verify_totp_or_recovery_code(
            &verifier_state,
            actor,
            &verifier_code,
            Some("203.0.113.31"),
            None,
        )
        .await
    });
    let login_abort = login_task.abort_handle();
    let verifier_abort = verifier_task.abort_handle();
    let login_wait = tokio::time::timeout(Duration::from_secs(15), &mut login_task).await;
    let verifier_wait = tokio::time::timeout(Duration::from_secs(15), &mut verifier_task).await;
    if login_wait.is_err() {
        login_abort.abort();
    }
    if verifier_wait.is_err() {
        verifier_abort.abort();
    }
    if login_wait.is_err() {
        let _ = tokio::time::timeout(Duration::from_secs(2), &mut login_task).await;
    }
    if verifier_wait.is_err() {
        let _ = tokio::time::timeout(Duration::from_secs(2), &mut verifier_task).await;
    }

    let arrivals_sql = format!("SELECT is_called, last_value FROM public.{arrival_sequence}");
    let releases_sql = format!("SELECT is_called, last_value FROM public.{release_sequence}");
    let barrier_arrivals = sqlx::query_as::<_, (bool, i64)>(&arrivals_sql)
        .fetch_one(&pools.setup)
        .await;
    let barrier_releases = sqlx::query_as::<_, (bool, i64)>(&releases_sql)
        .fetch_one(&pools.setup)
        .await;
    tagged_runtime.close().await;
    let cleanup_result = async {
        let mut cleanup = pools.setup.begin().await?;
        sqlx::query(&format!(
            "DROP TRIGGER IF EXISTS {gate_trigger} ON public.recovery_codes"
        ))
        .execute(&mut *cleanup)
        .await?;
        sqlx::query(&format!("DROP FUNCTION IF EXISTS public.{gate_function}()"))
            .execute(&mut *cleanup)
            .await?;
        sqlx::query(&format!(
            "DROP SEQUENCE IF EXISTS public.{arrival_sequence}, public.{release_sequence}"
        ))
        .execute(&mut *cleanup)
        .await?;
        cleanup.commit().await
    }
    .await;
    assert!(
        cleanup_result.is_ok(),
        "isolated recovery-race barrier cleanup"
    );
    let barrier_arrivals = barrier_arrivals.expect("read recovery-race arrival count");
    let barrier_releases = barrier_releases.expect("read recovery-race release count");
    assert_eq!(barrier_arrivals, (true, 2));
    assert_eq!(barrier_releases, (true, 2));
    let consumed: (bool, Option<String>) = sqlx::query_as(
        "SELECT used_at IS NOT NULL, used_by_ip::TEXT FROM public.recovery_codes \
         WHERE user_id = $1 AND code_hash = $2",
    )
    .bind(actor)
    .bind(tokens::sha256_hex(&recovery_code))
    .fetch_one(&pools.setup)
    .await
    .expect("read race-consumed recovery code");
    assert!(consumed.0);
    assert!(matches!(
        consumed.1.as_deref(),
        Some("198.51.100.31/32" | "203.0.113.31/32")
    ));
    let challenge_state: (i32, bool) = sqlx::query_as(
        "SELECT failed_attempts, used_at IS NOT NULL FROM public.auth_challenges WHERE id = $1",
    )
    .bind(challenge_id)
    .fetch_one(&pools.setup)
    .await
    .expect("read recovery-race challenge state");
    let login_result = login_wait
        .unwrap_or_else(|_| panic!("recovery-login race timed out"))
        .unwrap_or_else(|_| panic!("recovery-login task panicked"));
    let verifier_result = verifier_wait
        .unwrap_or_else(|_| panic!("recovery-verifier race timed out"))
        .unwrap_or_else(|_| panic!("recovery-verifier task panicked"));
    let recovery_login = match login_result {
        Ok(issued) => Some(issued),
        Err(AppError::Validation(_)) => None,
        Err(_) => panic!("recovery-login race ended with an unexpected error"),
    };
    let verifier_accepted = match verifier_result {
        Ok(accepted) => accepted,
        Err(AppError::Validation(_)) => false,
        Err(_) => panic!("recovery verifier ended with an unexpected error"),
    };
    assert_ne!(
        recovery_login.is_some(),
        verifier_accepted,
        "exactly one concurrent recovery-code consumer must accept the code"
    );
    if let Some(issued) = recovery_login {
        assert_eq!(challenge_state, (0, true));
        let session = issued.session.expect("winning login session");
        let session_tokens = issued.tokens.expect("winning login tokens");
        assert_eq!(
            session_evidence(&pools.setup, session.id)
                .await
                .2
                .as_deref(),
            Some("recovery_code")
        );
        assert_eq!(
            authentication_artifact_counts(&pools.setup, actor).await,
            (1, 1, 1)
        );
        assert_panel_denied(
            &state,
            &session_tokens.access_token,
            "recovery-race session",
        )
        .await;
    } else {
        assert_eq!(challenge_state, (1, false));
        assert_eq!(
            authentication_artifact_counts(&pools.setup, actor).await,
            (0, 0, 0)
        );
    }

    pools.runtime.close().await;
    pools.setup.close().await;
}

#[tokio::test]
#[ignore = "requires explicitly authorized isolated PostgreSQL identities and database"]
async fn real_local_password_and_totp_authentication_covers_each_effective_role() {
    const TEST_TOTP_KEY_HEX: &str =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const TEST_PASSWORD: &str = "Role-Test-Password-42";
    const INVALID_PASSWORD: &str = "Incorrect-Test-Password-42";

    let pools = isolated_pools().await;
    let config = AppConfig {
        jwt_access_secret: "isolated-local-role-assurance-jwt-secret-for-tests".into(),
        totp_encryption_key: TEST_TOTP_KEY_HEX.into(),
        email_provider: "disabled".into(),
        google_oauth_enabled: false,
        turnstile_enabled: false,
        ..AppConfig::default()
    };
    let state = AppState::new(
        config.clone(),
        pools.runtime.clone(),
        None,
        reqwest::Client::new(),
        DynEmailSender::Disabled,
    );
    let password_hash = crypto::hash_password(TEST_PASSWORD).expect("hash isolated role password");
    let key =
        crypto::totp::parse_totp_key_hex(TEST_TOTP_KEY_HEX).expect("parse isolated role TOTP key");

    for (role_name, assigned_role, expects_admin_access) in [
        ("User", "user", false),
        ("Admin", "admin", true),
        ("Support", "support", true),
        ("Owner", "user", true),
    ] {
        let actor = synthetic_user(&pools.setup, assigned_role, "active", true, true).await;
        if role_name == "Owner" {
            assign_synthetic_owner(&pools.setup, actor).await;
        }
        let email: String = sqlx::query_scalar("SELECT email FROM public.users WHERE id = $1")
            .bind(actor)
            .fetch_one(&pools.setup)
            .await
            .expect("read isolated local-role account");
        let secret = Secret::default()
            .to_bytes()
            .expect("create isolated local-role TOTP secret");
        let encrypted = crypto::totp::encrypt_totp_secret(&key, &secret)
            .expect("encrypt isolated local-role TOTP secret");
        sqlx::query(
            "UPDATE public.users SET password_hash = $2, totp_secret_encrypted = $3, \
             totp_enabled_at = NOW() WHERE id = $1",
        )
        .bind(actor)
        .bind(&password_hash)
        .bind(encrypted)
        .execute(&pools.setup)
        .await
        .expect("configure isolated local-role credentials");

        let rejected_password = auth_service::login(
            &state,
            LoginRequest {
                email: email.clone(),
                password: INVALID_PASSWORD.into(),
                turnstile_token: None,
            },
            None,
            None,
        )
        .await;
        assert!(
            matches!(rejected_password, Err(AppError::Authentication(_))),
            "{role_name} must reject an incorrect local password"
        );
        let sessions_after_password_denial: i64 =
            sqlx::query_scalar("SELECT count(*) FROM public.sessions WHERE user_id = $1")
                .bind(actor)
                .fetch_one(&pools.setup)
                .await
                .expect("count sessions after password denial");
        let refresh_tokens_after_password_denial: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM public.refresh_tokens r \
             JOIN public.sessions s ON s.id = r.session_id WHERE s.user_id = $1",
        )
        .bind(actor)
        .fetch_one(&pools.setup)
        .await
        .expect("count refresh tokens after password denial");
        let challenges_after_password_denial: i64 =
            sqlx::query_scalar("SELECT count(*) FROM public.auth_challenges WHERE user_id = $1")
                .bind(actor)
                .fetch_one(&pools.setup)
                .await
                .expect("count challenges after password denial");
        assert_eq!(
            sessions_after_password_denial, 0,
            "{role_name} password denial"
        );
        assert_eq!(
            refresh_tokens_after_password_denial, 0,
            "{role_name} password denial"
        );
        assert_eq!(
            challenges_after_password_denial, 0,
            "{role_name} password denial"
        );

        let login = auth_service::login(
            &state,
            LoginRequest {
                email: email.clone(),
                password: TEST_PASSWORD.into(),
                turnstile_token: None,
            },
            None,
            None,
        )
        .await
        .unwrap_or_else(|error| {
            panic!("{role_name} local password authentication failed: {error}")
        });
        assert!(login.session.is_none() && login.tokens.is_none());
        let challenge_id = login
            .challenge_token
            .expect("local password must return the required TOTP challenge");
        let primary: (Option<String>, Option<DateTime<Utc>>, Option<i64>) = sqlx::query_as(
            "SELECT primary_authentication_method, primary_authentication_verified_at, \
             administrative_security_epoch FROM public.auth_challenges WHERE id = $1 AND user_id = $2",
        )
        .bind(challenge_id)
        .bind(actor)
        .fetch_one(&pools.setup)
        .await
        .expect("read local-role persisted primary proof");
        assert_eq!(primary.0.as_deref(), Some("password"));
        assert!(primary.1.is_some());
        assert!(primary.2.is_some(), "{role_name} primary proof epoch");

        let totp = two_factor_service::build_totp(&secret, &config.totp_issuer, &email)
            .expect("build isolated local-role TOTP verifier");
        let now = Utc::now().timestamp().max(0) as u64;
        let accepted_window_codes = [
            now.saturating_sub(60),
            now.saturating_sub(30),
            now,
            now + 30,
            now + 60,
        ]
        .map(|time| totp.generate(time));
        let incorrect_code = (0..1_000_000)
            .map(|number| format!("{number:06}"))
            .find(|candidate| !accepted_window_codes.contains(candidate))
            .expect("find a TOTP code outside the accepted time window");
        let rejected_factor =
            two_factor_service::verify_challenge(&state, challenge_id, &incorrect_code, None, None)
                .await;
        assert!(
            matches!(
                rejected_factor,
                Err(AppError::Validation(ref message))
                    if message == "invalid TOTP or recovery code"
            ),
            "{role_name} must reject an incorrect required TOTP code"
        );
        let challenge_state: (i32, bool) = sqlx::query_as(
            "SELECT failed_attempts, used_at IS NOT NULL FROM public.auth_challenges WHERE id = $1",
        )
        .bind(challenge_id)
        .fetch_one(&pools.setup)
        .await
        .expect("inspect challenge after incorrect TOTP");
        assert_eq!(challenge_state, (1, false));
        let sessions_after_factor_denial: i64 =
            sqlx::query_scalar("SELECT count(*) FROM public.sessions WHERE user_id = $1")
                .bind(actor)
                .fetch_one(&pools.setup)
                .await
                .expect("count sessions after TOTP denial");
        let refresh_tokens_after_factor_denial: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM public.refresh_tokens r \
             JOIN public.sessions s ON s.id = r.session_id WHERE s.user_id = $1",
        )
        .bind(actor)
        .fetch_one(&pools.setup)
        .await
        .expect("count refresh tokens after TOTP denial");
        assert_eq!(sessions_after_factor_denial, 0, "{role_name} TOTP denial");
        assert_eq!(
            refresh_tokens_after_factor_denial, 0,
            "{role_name} TOTP denial"
        );

        let valid_code = totp
            .generate_current()
            .expect("generate isolated local-role TOTP proof");
        let issued =
            two_factor_service::verify_challenge(&state, challenge_id, &valid_code, None, None)
                .await
                .unwrap_or_else(|error| {
                    panic!("{role_name} valid TOTP authentication failed: {error}")
                });
        let session_id = issued.session.expect("local-role session").id;
        let issued_tokens = issued.tokens.expect("local-role session tokens");
        let evidence = session_evidence(&pools.setup, session_id).await;
        assert_eq!(evidence.0.as_deref(), Some("password"), "{role_name}");
        assert_eq!(evidence.1, primary.1, "{role_name}");
        assert_eq!(evidence.2.as_deref(), Some("totp"), "{role_name}");
        assert!(evidence.3.is_some(), "{role_name} TOTP verification time");
        let current_epoch: i64 = sqlx::query_scalar(
            "SELECT administrative_security_epoch FROM public.users WHERE id = $1",
        )
        .bind(actor)
        .fetch_one(&pools.setup)
        .await
        .expect("read current local-role security epoch");
        assert_eq!(
            primary.2,
            Some(current_epoch),
            "{role_name} challenge epoch"
        );
        assert_eq!(evidence.4, primary.2, "{role_name} issued epoch");
        assert_eq!(evidence.4, Some(current_epoch), "{role_name}");
        let session_count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM public.sessions WHERE user_id = $1")
                .bind(actor)
                .fetch_one(&pools.setup)
                .await
                .expect("count issued local-role sessions");
        let refresh_count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM public.refresh_tokens r \
             JOIN public.sessions s ON s.id = r.session_id WHERE s.user_id = $1",
        )
        .bind(actor)
        .fetch_one(&pools.setup)
        .await
        .expect("count issued local-role refresh tokens");
        assert_eq!(session_count, 1, "{role_name} issued session");
        assert_eq!(refresh_count, 1, "{role_name} issued refresh token");
        let allowed = evaluate_global_policy(
            &state,
            &issued_tokens.access_token,
            Permission::AccessAdministrativePanel,
        )
        .await
        .expect("evaluate local-role administrative access");
        assert_eq!(
            allowed, expects_admin_access,
            "{role_name} access must follow its current effective role"
        );
    }

    for status in ["disabled", "suspended"] {
        let actor = synthetic_user(&pools.setup, "admin", status, true, true).await;
        let email: String = sqlx::query_scalar("SELECT email FROM public.users WHERE id = $1")
            .bind(actor)
            .fetch_one(&pools.setup)
            .await
            .expect("read isolated non-active account");
        sqlx::query("UPDATE public.users SET password_hash = $2 WHERE id = $1")
            .bind(actor)
            .bind(&password_hash)
            .execute(&pools.setup)
            .await
            .expect("configure isolated non-active account password");
        let rejected = auth_service::login(
            &state,
            LoginRequest {
                email,
                password: TEST_PASSWORD.into(),
                turnstile_token: None,
            },
            None,
            None,
        )
        .await;
        assert!(
            matches!(rejected, Err(AppError::Authentication(_))),
            "status={status} must not issue an authentication challenge or session"
        );
        let artifacts: (i64, i64, i64) = sqlx::query_as(
            "SELECT (SELECT count(*) FROM sessions WHERE user_id = $1), \
             (SELECT count(*) FROM refresh_tokens r JOIN sessions s ON s.id = r.session_id WHERE s.user_id = $1), \
             (SELECT count(*) FROM auth_challenges WHERE user_id = $1)",
        )
        .bind(actor)
        .fetch_one(&pools.setup)
        .await
        .expect("count non-active account auth artifacts");
        assert_eq!(artifacts, (0, 0, 0), "status={status}");
    }

    pools.runtime.close().await;
    pools.setup.close().await;
}

#[tokio::test]
#[ignore = "requires explicitly authorized isolated PostgreSQL identities and database"]
async fn real_totp_proof_is_downgraded_when_factor_changes_before_session_issuance() {
    const TEST_TOTP_KEY_HEX: &str =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const TEST_PASSWORD: &str = "Factor-Race-Password-42";

    let pools = isolated_pools().await;
    let config = AppConfig {
        jwt_access_secret: "isolated-factor-race-jwt-secret-for-tests".into(),
        totp_encryption_key: TEST_TOTP_KEY_HEX.into(),
        email_provider: "disabled".into(),
        google_oauth_enabled: false,
        turnstile_enabled: false,
        ..AppConfig::default()
    };
    let state = AppState::new(
        config.clone(),
        pools.runtime.clone(),
        None,
        reqwest::Client::new(),
        DynEmailSender::Disabled,
    );
    let actor = synthetic_user(&pools.setup, "user", "active", true, true).await;
    let email: String = sqlx::query_scalar("SELECT email FROM public.users WHERE id = $1")
        .bind(actor)
        .fetch_one(&pools.setup)
        .await
        .expect("read isolated factor-race account");
    let password_hash = crypto::hash_password(TEST_PASSWORD).expect("hash isolated password");
    let secret = Secret::default()
        .to_bytes()
        .expect("create isolated factor-race TOTP secret");
    let key = crypto::totp::parse_totp_key_hex(TEST_TOTP_KEY_HEX)
        .expect("parse isolated factor-race TOTP key");
    let encrypted = crypto::totp::encrypt_totp_secret(&key, &secret)
        .expect("encrypt isolated factor-race TOTP secret");
    sqlx::query(
        "UPDATE public.users SET password_hash = $2, totp_secret_encrypted = $3, \
         totp_enabled_at = NOW() WHERE id = $1",
    )
    .bind(actor)
    .bind(password_hash)
    .bind(encrypted)
    .execute(&pools.setup)
    .await
    .expect("configure isolated factor-race account");
    let fixture_epoch: i64 =
        sqlx::query_scalar("SELECT administrative_security_epoch FROM public.users WHERE id = $1")
            .bind(actor)
            .fetch_one(&pools.setup)
            .await
            .expect("read isolated factor-race fixture epoch");
    assert!(fixture_epoch > 0);

    let login = auth_service::login(
        &state,
        LoginRequest {
            email: email.clone(),
            password: TEST_PASSWORD.into(),
            turnstile_token: None,
        },
        None,
        None,
    )
    .await
    .expect("verify isolated factor-race local password");
    assert!(login.session.is_none() && login.tokens.is_none());
    let challenge = login
        .challenge_token
        .expect("isolated factor-race challenge");
    let totp = two_factor_service::build_totp(&secret, &config.totp_issuer, &email)
        .expect("build isolated factor-race TOTP verifier");
    let code = totp
        .generate_current()
        .expect("generate isolated factor-race TOTP code");
    let (verified_tx, verified_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    let proof_state = state.clone();
    let proof_task = tokio::spawn(async move {
        let (user, proof) = two_factor_service::verify_login_challenge_proof(
            &proof_state,
            challenge,
            &code,
            None,
            None,
        )
        .await?;
        verified_tx
            .send(())
            .expect("signal verified TOTP proof before issuance");
        release_rx
            .await
            .expect("release factor-race session issuance");
        auth_service::issue_session_and_tokens(&proof_state, &user, Some(proof), None, None).await
    });
    tokio::time::timeout(Duration::from_secs(30), verified_rx)
        .await
        .expect("factor-race proof verification timed out")
        .expect("factor-race proof was not verified");

    let challenge_state: (bool, Option<i64>) = sqlx::query_as(
        "SELECT used_at IS NOT NULL, administrative_security_epoch \
         FROM public.auth_challenges WHERE id = $1",
    )
    .bind(challenge)
    .fetch_one(&pools.setup)
    .await
    .expect("inspect consumed factor-race challenge");
    assert_eq!(challenge_state, (true, Some(fixture_epoch)));
    let sessions_before: i64 =
        sqlx::query_scalar("SELECT count(*) FROM public.sessions WHERE user_id = $1")
            .bind(actor)
            .fetch_one(&pools.setup)
            .await
            .expect("count sessions before factor-race issuance");
    assert_eq!(sessions_before, 0);

    sqlx::query(
        "UPDATE public.users SET totp_secret_encrypted = NULL, totp_enabled_at = NULL \
         WHERE id = $1",
    )
    .bind(actor)
    .execute(&pools.setup)
    .await
    .expect("commit TOTP factor change before session issuance");
    let changed_epoch: i64 =
        sqlx::query_scalar("SELECT administrative_security_epoch FROM public.users WHERE id = $1")
            .bind(actor)
            .fetch_one(&pools.setup)
            .await
            .expect("read factor-race epoch after factor change");
    assert!(changed_epoch > fixture_epoch);

    release_tx
        .send(())
        .expect("release factor-race session issuance");
    let issued = tokio::time::timeout(Duration::from_secs(30), proof_task)
        .await
        .expect("factor-race session issuance timed out")
        .expect("join factor-race session issuance")
        .expect("issue ordinary session after stale factor proof");
    let session_id = issued.session.expect("ordinary factor-race session").id;
    let tokens = issued.tokens.expect("ordinary factor-race session tokens");
    assert_eq!(
        session_evidence(&pools.setup, session_id).await,
        (None, None, None, None, None),
        "a factor change before issuance must discard stale privileged assurance"
    );
    change_role(&pools.setup, actor, "admin").await;
    assert_panel_denied(
        &state,
        &tokens.access_token,
        "stale factor proof after re-enrollment change",
    )
    .await;
    let sessions_after: i64 =
        sqlx::query_scalar("SELECT count(*) FROM public.sessions WHERE user_id = $1")
            .bind(actor)
            .fetch_one(&pools.setup)
            .await
            .expect("count sessions after factor-race issuance");
    assert_eq!(sessions_after, sessions_before + 1);

    pools.runtime.close().await;
    pools.setup.close().await;
}

#[tokio::test]
#[ignore = "requires explicitly authorized isolated PostgreSQL identities and database"]
async fn real_totp_disable_and_reenrollment_invalidate_prior_assurance() {
    const TEST_TOTP_KEY_HEX: &str =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const TEST_PASSWORD: &str = "Factor-Test-Password-42";
    let pools = isolated_pools().await;
    let config = AppConfig {
        jwt_access_secret: "isolated-factor-lifecycle-jwt-secret-for-tests".into(),
        totp_encryption_key: TEST_TOTP_KEY_HEX.into(),
        email_provider: "disabled".into(),
        google_oauth_enabled: false,
        turnstile_enabled: false,
        ..AppConfig::default()
    };
    let state = AppState::new(
        config.clone(),
        pools.runtime.clone(),
        None,
        reqwest::Client::new(),
        DynEmailSender::Disabled,
    );
    let actor = synthetic_user(&pools.setup, "admin", "active", true, true).await;
    let email: String = sqlx::query_scalar("SELECT email FROM public.users WHERE id = $1")
        .bind(actor)
        .fetch_one(&pools.setup)
        .await
        .expect("read isolated account identity");
    let password_hash = crypto::hash_password(TEST_PASSWORD).expect("hash isolated password");
    let secret = Secret::default()
        .to_bytes()
        .expect("create isolated factor secret");
    let key = crypto::totp::parse_totp_key_hex(TEST_TOTP_KEY_HEX)
        .expect("parse isolated factor encryption key");
    let encrypted =
        crypto::totp::encrypt_totp_secret(&key, &secret).expect("encrypt isolated factor secret");
    sqlx::query(
        "UPDATE public.users SET password_hash = $2, totp_secret_encrypted = $3, \
         totp_enabled_at = NOW() WHERE id = $1",
    )
    .bind(actor)
    .bind(password_hash)
    .bind(encrypted)
    .execute(&pools.setup)
    .await
    .expect("configure isolated factor fixture");
    let initial_epoch: i64 =
        sqlx::query_scalar("SELECT administrative_security_epoch FROM public.users WHERE id = $1")
            .bind(actor)
            .fetch_one(&pools.setup)
            .await
            .expect("read initial isolated factor epoch");
    assert!(initial_epoch > 0);
    let login = auth_service::login(
        &state,
        LoginRequest {
            email: email.clone(),
            password: TEST_PASSWORD.into(),
            turnstile_token: None,
        },
        None,
        None,
    )
    .await
    .expect("verify isolated factor account password");
    let totp = two_factor_service::build_totp(&secret, &config.totp_issuer, &email)
        .expect("build isolated factor verifier");
    let code = totp
        .generate_current()
        .expect("generate isolated factor code");
    let issued = two_factor_service::verify_challenge(
        &state,
        login.challenge_token.expect("factor account challenge"),
        &code,
        None,
        None,
    )
    .await
    .expect("issue isolated assured factor session");
    let session = issued.session.expect("factor session").id;
    let token = issued.tokens.expect("factor session tokens").access_token;
    assert!(
        evaluate_global_policy(&state, &token, Permission::AccessAdministrativePanel)
            .await
            .expect("evaluate original factor assurance")
    );

    let visit = two_factor_service::start_sensitive_reauth(
        &state,
        actor,
        session,
        SensitiveReauthAction::AccessTwoFactorManagement,
        None,
        None,
        None,
    )
    .await
    .expect("start isolated factor-management visit")
    .challenge_id
    .expect("factor-management challenge");
    two_factor_service::verify_sensitive_reauth_password(
        &state,
        actor,
        session,
        visit,
        TEST_PASSWORD,
        None,
        None,
    )
    .await
    .expect("verify isolated factor-management password");
    let disable_challenge = two_factor_service::start_sensitive_reauth(
        &state,
        actor,
        session,
        SensitiveReauthAction::DisableTwoFactor,
        Some(visit),
        None,
        None,
    )
    .await
    .expect("start isolated factor disablement")
    .challenge_id
    .expect("factor-disablement challenge");
    let code = totp
        .generate_current()
        .expect("generate disablement factor code");
    two_factor_service::finalize_sensitive_reauth(
        &state,
        actor,
        session,
        disable_challenge,
        &code,
        None,
        None,
    )
    .await
    .expect("commit isolated factor disablement");
    let disabled: (i64, bool, bool) = sqlx::query_as(
        "SELECT administrative_security_epoch, totp_enabled_at IS NULL, \
         totp_secret_encrypted IS NULL FROM public.users WHERE id = $1",
    )
    .bind(actor)
    .fetch_one(&pools.setup)
    .await
    .expect("read committed factor disablement");
    assert!(disabled.0 > initial_epoch && disabled.1 && disabled.2);
    assert_panel_denied(&state, &token, "session after real TOTP disablement").await;
    assert_self_service_contract(&state, &token, actor).await;

    let pending = two_factor_service::enroll(&state, actor, None, None, None)
        .await
        .expect("start isolated replacement enrollment");
    let replacement_secret = Secret::Encoded(pending.secret_display)
        .to_bytes()
        .expect("decode isolated replacement secret");
    let replacement =
        two_factor_service::build_totp(&replacement_secret, &config.totp_issuer, &email)
            .expect("build isolated replacement verifier");
    let replacement_code = replacement
        .generate_current()
        .expect("generate replacement factor code");
    two_factor_service::confirm(&state, actor, &replacement_code, None, None)
        .await
        .expect("commit isolated replacement enrollment");
    let reenrolled: (i64, bool, bool) = sqlx::query_as(
        "SELECT administrative_security_epoch, totp_enabled_at IS NOT NULL, \
         totp_secret_encrypted IS NOT NULL FROM public.users WHERE id = $1",
    )
    .bind(actor)
    .fetch_one(&pools.setup)
    .await
    .expect("read committed replacement enrollment");
    assert!(reenrolled.0 > disabled.0 && reenrolled.1 && reenrolled.2);
    assert_panel_denied(&state, &token, "old session after replacement enrollment").await;
    assert_self_service_contract(&state, &token, actor).await;

    let new_login = auth_service::login(
        &state,
        LoginRequest {
            email,
            password: TEST_PASSWORD.into(),
            turnstile_token: None,
        },
        None,
        None,
    )
    .await
    .expect("start isolated replacement-factor login");
    let new_code = replacement
        .generate_current()
        .expect("generate fresh replacement factor code");
    let new_issued = two_factor_service::verify_challenge(
        &state,
        new_login
            .challenge_token
            .expect("replacement-factor challenge"),
        &new_code,
        None,
        None,
    )
    .await
    .expect("issue replacement-factor session");
    let new_session = new_issued.session.expect("replacement session").id;
    let new_tokens = new_issued.tokens.expect("replacement tokens");
    assert_eq!(
        session_evidence(&pools.setup, new_session).await.4,
        Some(reenrolled.0)
    );
    assert!(evaluate_global_policy(
        &state,
        &new_tokens.access_token,
        Permission::AccessAdministrativePanel,
    )
    .await
    .expect("evaluate replacement-factor session"));

    pools.runtime.close().await;
    pools.setup.close().await;
}

#[tokio::test]
#[ignore = "requires explicitly authorized isolated PostgreSQL identities and database"]
async fn totp_challenge_expiring_while_waiting_on_user_lock_is_not_consumed() {
    const TEST_TOTP_KEY_HEX: &str =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const TEST_PASSWORD: &str = "Expiry-Test-Password-42";
    let pools = isolated_pools().await;
    let config = AppConfig {
        jwt_access_secret: "isolated-expiry-race-jwt-secret-for-tests".into(),
        totp_encryption_key: TEST_TOTP_KEY_HEX.into(),
        email_provider: "disabled".into(),
        google_oauth_enabled: false,
        turnstile_enabled: false,
        ..AppConfig::default()
    };
    let state = AppState::new(
        config.clone(),
        pools.runtime.clone(),
        None,
        reqwest::Client::new(),
        DynEmailSender::Disabled,
    );
    let actor = synthetic_user(&pools.setup, "admin", "active", true, true).await;
    let email: String = sqlx::query_scalar("SELECT email FROM public.users WHERE id = $1")
        .bind(actor)
        .fetch_one(&pools.setup)
        .await
        .expect("read isolated expiry-test identity");
    let password_hash = crypto::hash_password(TEST_PASSWORD).expect("hash isolated password");
    let secret = Secret::default()
        .to_bytes()
        .expect("generate isolated factor secret");
    let key =
        crypto::totp::parse_totp_key_hex(TEST_TOTP_KEY_HEX).expect("parse isolated encryption key");
    let encrypted =
        crypto::totp::encrypt_totp_secret(&key, &secret).expect("encrypt isolated factor secret");
    sqlx::query(
        "UPDATE public.users SET password_hash = $2, totp_secret_encrypted = $3, \
         totp_enabled_at = NOW() WHERE id = $1",
    )
    .bind(actor)
    .bind(password_hash)
    .bind(encrypted)
    .execute(&pools.setup)
    .await
    .expect("configure isolated expiry-test account");
    let login = auth_service::login(
        &state,
        LoginRequest {
            email: email.clone(),
            password: TEST_PASSWORD.into(),
            turnstile_token: None,
        },
        None,
        None,
    )
    .await
    .expect("create isolated login challenge");
    let challenge = login.challenge_token.expect("expiry-test challenge");
    let factor = two_factor_service::build_totp(&secret, &config.totp_issuer, &email)
        .expect("build isolated TOTP verifier");
    let code = factor
        .generate_current()
        .expect("generate isolated TOTP code");
    let before_sessions: i64 =
        sqlx::query_scalar("SELECT count(*) FROM public.sessions WHERE user_id = $1")
            .bind(actor)
            .fetch_one(&pools.setup)
            .await
            .expect("count sessions before expired challenge");
    assert_eq!(before_sessions, 0);

    let mut gate = pools.setup.begin().await.expect("begin isolated lock gate");
    sqlx::query("SELECT id FROM public.users WHERE id = $1 FOR UPDATE")
        .bind(actor)
        .fetch_one(&mut *gate)
        .await
        .expect("hold isolated user lock");
    let gate_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *gate)
        .await
        .expect("read isolated lock-gate backend identity");
    let proof_state = state.clone();
    let proof_task = tokio::spawn(async move {
        two_factor_service::verify_login_challenge_proof(&proof_state, challenge, &code, None, None)
            .await
    });
    let (_waiter_pid, waiter_started): (i32, DateTime<Utc>) =
        tokio::time::timeout(Duration::from_secs(15), async {
            loop {
                let waiting: Option<(i32, DateTime<Utc>)> = sqlx::query_as(
                    "SELECT a.pid, a.xact_start FROM pg_catalog.pg_stat_activity a \
                     WHERE $1 = ANY(pg_catalog.pg_blocking_pids(a.pid)) \
                     AND a.usename = current_user \
                     AND a.datname = current_database() AND a.xact_start IS NOT NULL",
                )
                .bind(gate_pid)
                .fetch_optional(&pools.runtime)
                .await
                .expect("observe isolated transaction waiting for user lock");
                if let Some(waiting) = waiting {
                    break waiting;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("verification did not reach the held user lock");
    let expires_at: DateTime<Utc> = sqlx::query_scalar(
        "UPDATE public.auth_challenges SET expires_at = clock_timestamp() \
         WHERE id = $1 RETURNING expires_at",
    )
    .bind(challenge)
    .fetch_one(&mut *gate)
    .await
    .expect("expire isolated challenge after verifier transaction began");
    assert!(
        expires_at > waiter_started,
        "expiry must follow the verifier transaction start"
    );
    gate.commit()
        .await
        .expect("commit expiry and release user lock");
    let proof_result = tokio::time::timeout(Duration::from_secs(15), proof_task)
        .await
        .expect("expired challenge verification timed out")
        .expect("join expired challenge verification");
    assert!(
        matches!(
            proof_result,
            Err(AppError::Validation(ref message))
                if message == "challenge not found, expired, or already used"
        ),
        "expired challenge did not produce its expected validation error"
    );
    let (expired, unused, failed_attempts): (bool, bool, i32) = sqlx::query_as(
        "SELECT expires_at <= clock_timestamp(), used_at IS NULL, failed_attempts \
         FROM public.auth_challenges WHERE id = $1",
    )
    .bind(challenge)
    .fetch_one(&pools.setup)
    .await
    .expect("inspect committed expired challenge");
    assert!(expired && unused);
    assert_eq!(failed_attempts, 0);
    let after_sessions: i64 =
        sqlx::query_scalar("SELECT count(*) FROM public.sessions WHERE user_id = $1")
            .bind(actor)
            .fetch_one(&pools.setup)
            .await
            .expect("count sessions after expired challenge");
    assert_eq!(after_sessions, before_sessions);
    pools.runtime.close().await;
    pools.setup.close().await;
}

#[tokio::test]
#[ignore = "requires explicitly authorized isolated PostgreSQL identities and database"]
async fn real_totp_disable_service_preserves_password_and_factor_invalidation() {
    const TEST_TOTP_KEY_HEX: &str =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const TEST_PASSWORD: &str = "Disable-Service-Password-42";
    const INVALID_PROOF: &str = "ZZZZZZZZZZ";

    let pools = isolated_pools().await;
    let config = AppConfig {
        jwt_access_secret: "isolated-totp-disable-service-jwt-secret".into(),
        totp_encryption_key: TEST_TOTP_KEY_HEX.into(),
        email_provider: "disabled".into(),
        google_oauth_enabled: false,
        turnstile_enabled: false,
        ..AppConfig::default()
    };
    let state = AppState::new(
        config.clone(),
        pools.runtime.clone(),
        None,
        reqwest::Client::new(),
        DynEmailSender::Disabled,
    );
    let actor = synthetic_user(&pools.setup, "admin", "active", true, true).await;
    let email: String = sqlx::query_scalar("SELECT email FROM public.users WHERE id = $1")
        .bind(actor)
        .fetch_one(&pools.setup)
        .await
        .expect("read isolated disable-service account");
    let password_hash =
        crypto::hash_password(TEST_PASSWORD).expect("hash isolated disable-service password");
    sqlx::query("UPDATE public.users SET password_hash = $2 WHERE id = $1")
        .bind(actor)
        .bind(password_hash)
        .execute(&pools.setup)
        .await
        .expect("configure isolated local-password prerequisite");

    let (secret, recovery_codes) =
        enroll_synthetic_totp(&state, &pools.setup, actor, &email, &config).await;
    assert!(!recovery_codes.contains(&INVALID_PROOF.to_owned()));
    let initial_factor_state = totp_disable_state(&pools.setup, actor).await;
    assert!(initial_factor_state.0 && initial_factor_state.1.is_some());
    assert_eq!(initial_factor_state.3, 8);
    assert_eq!(initial_factor_state.4, 0);

    let (challenge, _, challenge_epoch) =
        authenticate_local_password_challenge(&state, &pools.setup, actor, &email, TEST_PASSWORD)
            .await;
    assert_eq!(challenge_epoch, initial_factor_state.2);
    let totp = two_factor_service::build_totp(&secret, &config.totp_issuer, &email)
        .expect("build isolated disable-service TOTP verifier");
    let totp_code = totp
        .generate_current()
        .expect("generate isolated disable-service login proof");
    let issued = two_factor_service::verify_challenge(&state, challenge, &totp_code, None, None)
        .await
        .expect("issue isolated local-password and TOTP session");
    let session_id = issued.session.expect("disable-service assured session").id;
    let issued_tokens = issued.tokens.expect("disable-service session tokens");
    let original_session_evidence = session_evidence(&pools.setup, session_id).await;
    assert_eq!(original_session_evidence.0.as_deref(), Some("password"));
    assert_eq!(original_session_evidence.2.as_deref(), Some("totp"));
    assert_eq!(original_session_evidence.4, Some(initial_factor_state.2));
    assert!(evaluate_global_policy(
        &state,
        &issued_tokens.access_token,
        Permission::AccessAdministrativePanel,
    )
    .await
    .expect("evaluate actual pre-disable assurance"));

    let disable_code = recovery_codes[1].clone();
    let consumed_recovery_code = recovery_codes[0].clone();
    let wrong_password = two_factor_service::disable(
        &state,
        actor,
        &disable_code,
        Some("Incorrect-Disable-Password-43"),
        None,
        None,
    )
    .await;
    assert!(matches!(
        wrong_password,
        Err(AppError::Validation(ref message)) if message == "incorrect password"
    ));
    assert!(
        totp_disable_state(&pools.setup, actor).await == initial_factor_state,
        "wrong password must preserve the enabled factor, epoch, secret fingerprint, and recovery codes"
    );
    let unconsumed_after_wrong_password: bool = sqlx::query_scalar(
        "SELECT used_at IS NOT NULL FROM public.recovery_codes \
         WHERE user_id = $1 AND code_hash = $2",
    )
    .bind(actor)
    .bind(tokens::sha256_hex(&disable_code))
    .fetch_one(&pools.setup)
    .await
    .expect("read recovery code after rejected password");
    assert!(!unconsumed_after_wrong_password);
    assert_eq!(
        session_evidence(&pools.setup, session_id).await,
        original_session_evidence
    );
    assert!(evaluate_global_policy(
        &state,
        &issued_tokens.access_token,
        Permission::AccessAdministrativePanel,
    )
    .await
    .expect("failed disable must preserve current administrative assurance"));

    let invalid_proof = two_factor_service::disable(
        &state,
        actor,
        INVALID_PROOF,
        Some(TEST_PASSWORD),
        None,
        None,
    )
    .await;
    assert!(matches!(invalid_proof, Err(AppError::Validation(_))));
    assert!(
        totp_disable_state(&pools.setup, actor).await == initial_factor_state,
        "invalid factor proof must preserve factor and epoch state"
    );
    assert_eq!(
        session_evidence(&pools.setup, session_id).await,
        original_session_evidence
    );

    let (recovery_challenge, _, _) =
        authenticate_local_password_challenge(&state, &pools.setup, actor, &email, TEST_PASSWORD)
            .await;
    let recovery_authentication = two_factor_service::verify_challenge(
        &state,
        recovery_challenge,
        &consumed_recovery_code,
        None,
        None,
    )
    .await
    .expect("consume a recovery code through ordinary authentication");
    let recovery_session = recovery_authentication
        .session
        .expect("recovery authentication session")
        .id;
    let recovery_tokens = recovery_authentication
        .tokens
        .expect("recovery authentication tokens");
    assert_eq!(
        session_evidence(&pools.setup, recovery_session)
            .await
            .2
            .as_deref(),
        Some("recovery_code")
    );
    assert_panel_denied(
        &state,
        &recovery_tokens.access_token,
        "recovery authentication before TOTP disable",
    )
    .await;
    let consumed_before_disable: bool = sqlx::query_scalar(
        "SELECT used_at IS NOT NULL FROM public.recovery_codes \
         WHERE user_id = $1 AND code_hash = $2",
    )
    .bind(actor)
    .bind(tokens::sha256_hex(&consumed_recovery_code))
    .fetch_one(&pools.setup)
    .await
    .expect("read recovery code consumed by login");
    assert!(consumed_before_disable);
    let after_recovery_login = totp_disable_state(&pools.setup, actor).await;
    assert!(after_recovery_login.0 && after_recovery_login.1.is_some());
    assert_eq!(after_recovery_login.2, initial_factor_state.2);
    assert_eq!(after_recovery_login.3, 8);
    assert_eq!(after_recovery_login.4, 1);

    let consumed_code_replay = two_factor_service::disable(
        &state,
        actor,
        &consumed_recovery_code,
        Some(TEST_PASSWORD),
        None,
        None,
    )
    .await;
    assert!(matches!(consumed_code_replay, Err(AppError::Validation(_))));
    assert!(
        totp_disable_state(&pools.setup, actor).await == after_recovery_login,
        "replayed recovery proof must not mutate factor or epoch state"
    );
    assert_eq!(
        session_evidence(&pools.setup, session_id).await,
        original_session_evidence
    );

    let recovery_events_before_disable: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM public.security_events \
         WHERE user_id = $1 AND event_type = 'auth.2fa.recovery_code_used'",
    )
    .bind(actor)
    .fetch_one(&pools.setup)
    .await
    .expect("count recovery events before isolated disable");
    sqlx::query(
        "ALTER TABLE public.security_events \
         ADD CONSTRAINT reject_totp_disabled_event \
         CHECK (event_type <> 'auth.2fa.disabled')",
    )
    .execute(&pools.setup)
    .await
    .expect("reject only the best-effort disable event in this isolated database");

    two_factor_service::disable(
        &state,
        actor,
        &disable_code,
        Some(TEST_PASSWORD),
        None,
        None,
    )
    .await
    .expect("disable TOTP with valid password and recovery code");
    sqlx::query("ALTER TABLE public.security_events DROP CONSTRAINT reject_totp_disabled_event")
        .execute(&pools.setup)
        .await
        .expect("restore isolated security-event table");
    let recovery_events_after_disable: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM public.security_events \
         WHERE user_id = $1 AND event_type = 'auth.2fa.recovery_code_used'",
    )
    .bind(actor)
    .fetch_one(&pools.setup)
    .await
    .expect("count recovery events after isolated disable");
    assert_eq!(
        recovery_events_after_disable,
        recovery_events_before_disable + 1,
        "best-effort disable event failure must not block the post-commit recovery event"
    );
    let disabled_events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM public.security_events \
         WHERE user_id = $1 AND event_type = 'auth.2fa.disabled'",
    )
    .bind(actor)
    .fetch_one(&pools.setup)
    .await
    .expect("confirm the constrained disable event was not inserted");
    assert_eq!(disabled_events, 0);
    let disabled_factor_state = totp_disable_state(&pools.setup, actor).await;
    assert!(
        !disabled_factor_state.0
            && disabled_factor_state.1.is_none()
            && disabled_factor_state.2 > after_recovery_login.2
            && disabled_factor_state.3 == 0
            && disabled_factor_state.4 == 0,
        "successful disable must clear TOTP material and recovery codes while advancing the epoch"
    );
    let original_session_is_live: bool = sqlx::query_scalar(
        "SELECT revoked_at IS NULL AND expires_at > NOW() FROM public.sessions WHERE id = $1",
    )
    .bind(session_id)
    .fetch_one(&pools.setup)
    .await
    .expect("read original session state after disable");
    assert!(original_session_is_live);
    assert_eq!(
        session_evidence(&pools.setup, session_id).await,
        original_session_evidence
    );
    assert_panel_denied(
        &state,
        &issued_tokens.access_token,
        "session after service-level TOTP disable",
    )
    .await;
    assert_self_service_contract(&state, &issued_tokens.access_token, actor).await;

    let refreshed_after_disable = auth_service::refresh(
        &state,
        RefreshRequest {
            refresh_token: issued_tokens.refresh_token.clone(),
        },
        None,
        None,
    )
    .await
    .expect("refresh ordinary session after TOTP disable");
    let refreshed_claims = decode_access_token(
        &refreshed_after_disable.access_token,
        &state.jwt_access_secret,
    )
    .expect("decode access token refreshed after TOTP disable");
    assert_eq!(refreshed_claims.sid, session_id);
    assert_eq!(
        session_evidence(&pools.setup, session_id).await,
        original_session_evidence
    );
    assert_panel_denied(
        &state,
        &refreshed_after_disable.access_token,
        "refreshed old assurance after TOTP disable",
    )
    .await;
    assert_self_service_contract(&state, &refreshed_after_disable.access_token, actor).await;

    let pending = two_factor_service::enroll(&state, actor, None, None, None)
        .await
        .expect("start isolated replacement TOTP enrollment");
    let replacement_secret = Secret::Encoded(pending.secret_display)
        .to_bytes()
        .expect("decode isolated replacement TOTP secret");
    let replacement_totp =
        two_factor_service::build_totp(&replacement_secret, &config.totp_issuer, &email)
            .expect("build isolated replacement TOTP verifier");
    let replacement_code = replacement_totp
        .generate_current()
        .expect("generate replacement enrollment proof");
    let replacement = two_factor_service::confirm(&state, actor, &replacement_code, None, None)
        .await
        .expect("commit isolated replacement TOTP enrollment");
    let reenrolled_factor_state = totp_disable_state(&pools.setup, actor).await;
    assert!(
        reenrolled_factor_state.0
            && reenrolled_factor_state.1.is_some()
            && reenrolled_factor_state.2 > disabled_factor_state.2
            && reenrolled_factor_state.3 == 8
            && reenrolled_factor_state.4 == 0,
        "reenrollment must establish new TOTP material and recovery codes at a newer epoch"
    );
    assert_panel_denied(
        &state,
        &refreshed_after_disable.access_token,
        "old session after TOTP replacement",
    )
    .await;
    assert_self_service_contract(&state, &refreshed_after_disable.access_token, actor).await;
    let refresh_after_reenrollment = auth_service::refresh(
        &state,
        RefreshRequest {
            refresh_token: refreshed_after_disable.refresh_token.clone(),
        },
        None,
        None,
    )
    .await
    .expect("refresh the old session after TOTP reenrollment");
    let reenrollment_refresh_claims = decode_access_token(
        &refresh_after_reenrollment.access_token,
        &state.jwt_access_secret,
    )
    .expect("decode access token refreshed after TOTP reenrollment");
    assert_eq!(reenrollment_refresh_claims.sid, session_id);
    assert_eq!(
        session_evidence(&pools.setup, session_id).await,
        original_session_evidence
    );
    assert_panel_denied(
        &state,
        &refresh_after_reenrollment.access_token,
        "refreshed old assurance after TOTP reenrollment",
    )
    .await;

    let stale_recovery_code = recovery_codes
        .iter()
        .find(|candidate| {
            candidate.as_str() != consumed_recovery_code.as_str()
                && candidate.as_str() != disable_code.as_str()
                && !replacement
                    .recovery_codes
                    .iter()
                    .any(|new_code| new_code == *candidate)
        })
        .expect("an unused old recovery code must remain retired after reenrollment")
        .to_string();
    let (replacement_challenge, _, replacement_challenge_epoch) =
        authenticate_local_password_challenge(&state, &pools.setup, actor, &email, TEST_PASSWORD)
            .await;
    assert_eq!(replacement_challenge_epoch, reenrolled_factor_state.2);
    let artifacts_before_stale_recovery = authentication_artifact_counts(&pools.setup, actor).await;
    let stale_recovery_attempt = two_factor_service::verify_challenge(
        &state,
        replacement_challenge,
        &stale_recovery_code,
        None,
        None,
    )
    .await;
    assert!(matches!(
        stale_recovery_attempt,
        Err(AppError::Validation(_))
    ));
    assert_eq!(
        authentication_artifact_counts(&pools.setup, actor).await,
        artifacts_before_stale_recovery
    );
    assert!(
        totp_disable_state(&pools.setup, actor).await == reenrolled_factor_state,
        "retired recovery material must not change the replacement factor or epoch"
    );
    let stale_challenge_state: (i32, bool) = sqlx::query_as(
        "SELECT failed_attempts, used_at IS NOT NULL \
         FROM public.auth_challenges WHERE id = $1",
    )
    .bind(replacement_challenge)
    .fetch_one(&pools.setup)
    .await
    .expect("read stale-recovery challenge outcome");
    assert_eq!(stale_challenge_state, (1, false));

    let new_totp_code = replacement_totp
        .generate_current()
        .expect("generate valid replacement TOTP login proof");
    let replacement_session = two_factor_service::verify_challenge(
        &state,
        replacement_challenge,
        &new_totp_code,
        None,
        None,
    )
    .await
    .expect("issue session from current password and replacement TOTP");
    let replacement_session_id = replacement_session
        .session
        .expect("replacement TOTP session")
        .id;
    let replacement_tokens = replacement_session
        .tokens
        .expect("replacement TOTP session tokens");
    let replacement_evidence = session_evidence(&pools.setup, replacement_session_id).await;
    assert_eq!(replacement_evidence.0.as_deref(), Some("password"));
    assert_eq!(replacement_evidence.2.as_deref(), Some("totp"));
    assert_eq!(replacement_evidence.4, Some(reenrolled_factor_state.2));
    assert!(evaluate_global_policy(
        &state,
        &replacement_tokens.access_token,
        Permission::AccessAdministrativePanel,
    )
    .await
    .expect("current password and replacement TOTP restore valid assurance"));

    let current_totp_disable_code = replacement_totp
        .generate_current()
        .expect("generate current replacement TOTP disable proof");
    two_factor_service::disable(
        &state,
        actor,
        &current_totp_disable_code,
        Some(TEST_PASSWORD),
        None,
        None,
    )
    .await
    .expect("disable replacement TOTP with current password and TOTP proof");
    let final_disabled_state = totp_disable_state(&pools.setup, actor).await;
    assert!(
        !final_disabled_state.0
            && final_disabled_state.1.is_none()
            && final_disabled_state.2 > reenrolled_factor_state.2
            && final_disabled_state.3 == 0
            && final_disabled_state.4 == 0,
        "TOTP-proof disable must clear factor material and recovery codes at a newer epoch"
    );
    assert_eq!(
        session_evidence(&pools.setup, replacement_session_id).await,
        replacement_evidence
    );
    assert_panel_denied(
        &state,
        &replacement_tokens.access_token,
        "session after TOTP-proof disable",
    )
    .await;
    let refreshed_after_replacement_disable = auth_service::refresh(
        &state,
        RefreshRequest {
            refresh_token: replacement_tokens.refresh_token.clone(),
        },
        None,
        None,
    )
    .await
    .expect("refresh session after replacement-factor disable");
    let final_refresh_claims = decode_access_token(
        &refreshed_after_replacement_disable.access_token,
        &state.jwt_access_secret,
    )
    .expect("decode access token refreshed after replacement-factor disable");
    assert_eq!(final_refresh_claims.sid, replacement_session_id);
    assert_eq!(
        session_evidence(&pools.setup, replacement_session_id).await,
        replacement_evidence
    );
    assert_panel_denied(
        &state,
        &refreshed_after_replacement_disable.access_token,
        "refreshed assurance after replacement-factor disable",
    )
    .await;

    let passwordless_actor = synthetic_user(&pools.setup, "user", "active", true, false).await;
    let passwordless_email: String =
        sqlx::query_scalar("SELECT email FROM public.users WHERE id = $1")
            .bind(passwordless_actor)
            .fetch_one(&pools.setup)
            .await
            .expect("read isolated passwordless account identity");
    let (passwordless_secret, _) = enroll_synthetic_totp(
        &state,
        &pools.setup,
        passwordless_actor,
        &passwordless_email,
        &config,
    )
    .await;
    let passwordless_totp = two_factor_service::build_totp(
        &passwordless_secret,
        &config.totp_issuer,
        &passwordless_email,
    )
    .expect("build passwordless TOTP verifier");
    let passwordless_before_disable = totp_disable_state(&pools.setup, passwordless_actor).await;
    assert!(passwordless_before_disable.0 && passwordless_before_disable.1.is_some());
    let passwordless_code = passwordless_totp
        .generate_current()
        .expect("generate passwordless disable proof");
    two_factor_service::disable(
        &state,
        passwordless_actor,
        &passwordless_code,
        None,
        None,
        None,
    )
    .await
    .expect("preserve passwordless-account TOTP disable behavior");
    let passwordless_after_disable = totp_disable_state(&pools.setup, passwordless_actor).await;
    assert!(
        !passwordless_after_disable.0
            && passwordless_after_disable.1.is_none()
            && passwordless_after_disable.2 > passwordless_before_disable.2
            && passwordless_after_disable.3 == 0
            && passwordless_after_disable.4 == 0,
        "passwordless disable must clear factor state and advance the epoch"
    );

    pools.runtime.close().await;
    pools.setup.close().await;
}

#[tokio::test]
#[ignore = "requires explicitly authorized isolated PostgreSQL identities and database"]
async fn real_postgres_assurance_policy_uses_the_exact_live_session() {
    let pools = isolated_pools().await;
    let config = AppConfig {
        jwt_access_secret: "isolated-assurance-policy-jwt-secret-for-tests".into(),
        email_provider: "disabled".into(),
        google_oauth_enabled: false,
        turnstile_enabled: false,
        ..AppConfig::default()
    };
    let state = AppState::new(
        config,
        pools.runtime.clone(),
        None,
        reqwest::Client::new(),
        DynEmailSender::Disabled,
    );
    let actor = synthetic_user(&pools.setup, "admin", "active", true, true).await;
    let password_session = synthetic_assured_session(&pools.setup, actor, "password").await;
    let password_token =
        encode_access_token(&state.jwt_access_secret, actor, password_session, 3600)
            .expect("sign isolated assured password session");
    assert!(evaluate_global_policy(
        &state,
        &password_token,
        Permission::AccessAdministrativePanel,
    )
    .await
    .expect("evaluate assured password fixture"));

    let google_session = synthetic_assured_session(&pools.setup, actor, "google").await;
    let google_token = encode_access_token(&state.jwt_access_secret, actor, google_session, 3600)
        .expect("sign isolated assured Google session");
    assert_panel_denied(&state, &google_token, "privileged Google-primary session").await;
    assert_self_service_contract(&state, &google_token, actor).await;

    // These deliberately incomplete rows are policy fixtures, not evidence that login issued them
    let cases = [
        ("legacy", None, false, None, false, None),
        (
            "password only",
            Some("password"),
            true,
            None,
            false,
            Some(0_i64),
        ),
        (
            "Google only",
            Some("google"),
            true,
            None,
            false,
            Some(0_i64),
        ),
        (
            "recovery code",
            Some("password"),
            true,
            Some("recovery_code"),
            true,
            Some(0_i64),
        ),
        (
            "missing primary method",
            None,
            true,
            Some("totp"),
            true,
            Some(0_i64),
        ),
        (
            "missing primary proof time",
            Some("password"),
            false,
            Some("totp"),
            true,
            Some(0_i64),
        ),
        (
            "missing factor time",
            Some("password"),
            true,
            Some("totp"),
            false,
            Some(0_i64),
        ),
        (
            "missing epoch",
            Some("password"),
            true,
            Some("totp"),
            true,
            None,
        ),
        (
            "mismatched epoch",
            Some("password"),
            true,
            Some("totp"),
            true,
            Some(0_i64),
        ),
    ];
    for (label, method, primary_time, factor, factor_time, epoch) in cases {
        let session = synthetic_session(&pools.setup, actor).await;
        sqlx::query(
            "UPDATE public.sessions SET primary_authentication_method = $2, \
             primary_authentication_verified_at = CASE WHEN $3 THEN NOW() ELSE NULL END, \
             second_factor_type = $4, \
             second_factor_verified_at = CASE WHEN $5 THEN NOW() ELSE NULL END, \
             administrative_security_epoch = $6 WHERE id = $1",
        )
        .bind(session)
        .bind(method)
        .bind(primary_time)
        .bind(factor)
        .bind(factor_time)
        .bind(epoch)
        .execute(&pools.setup)
        .await
        .expect("configure isolated insufficient assurance fixture");
        let token = encode_access_token(&state.jwt_access_secret, actor, session, 3600)
            .expect("sign isolated insufficient assurance session");
        assert_panel_denied(&state, &token, label).await;
        if matches!(
            label,
            "legacy" | "password only" | "Google only" | "recovery code"
        ) {
            assert_self_service_contract(&state, &token, actor).await;
        }
    }

    let unrelated_session = synthetic_session(&pools.setup, actor).await;
    let unrelated_token =
        encode_access_token(&state.jwt_access_secret, actor, unrelated_session, 3600)
            .expect("sign unrelated isolated session");
    assert_panel_denied(
        &state,
        &unrelated_token,
        "unrelated session of the same user",
    )
    .await;
    let other_actor = synthetic_user(&pools.setup, "admin", "active", true, true).await;
    let other_session = synthetic_assured_session(&pools.setup, other_actor, "password").await;
    let wrong_subject = encode_access_token(&state.jwt_access_secret, actor, other_session, 3600)
        .expect("sign isolated mismatched-subject session");
    assert_invalid_session(&state, &wrong_subject, "another user's assured session").await;

    let invalid_times = synthetic_assured_session(&pools.setup, actor, "password").await;
    let invalid_times_token =
        encode_access_token(&state.jwt_access_secret, actor, invalid_times, 3600)
            .expect("sign isolated invalid-time session");
    sqlx::query(
        "UPDATE public.sessions SET primary_authentication_verified_at = NOW() + INTERVAL '1 hour', \
         second_factor_verified_at = NOW() + INTERVAL '1 hour' WHERE id = $1",
    )
    .bind(invalid_times)
    .execute(&pools.setup)
    .await
    .expect("set future isolated proof times");
    assert_panel_denied(&state, &invalid_times_token, "future proof timestamps").await;
    sqlx::query(
        "UPDATE public.sessions SET primary_authentication_verified_at = NOW(), \
         second_factor_verified_at = NOW() - INTERVAL '1 hour' WHERE id = $1",
    )
    .bind(invalid_times)
    .execute(&pools.setup)
    .await
    .expect("set out-of-order isolated proof times");
    assert_panel_denied(
        &state,
        &invalid_times_token,
        "out-of-order proof timestamps",
    )
    .await;
    let negative_epoch_error =
        sqlx::query("UPDATE public.sessions SET administrative_security_epoch = -1 WHERE id = $1")
            .bind(invalid_times)
            .execute(&pools.setup)
            .await
            .expect_err("negative session epoch must violate the database constraint");
    assert_eq!(
        negative_epoch_error
            .as_database_error()
            .and_then(|error| error.code())
            .as_deref(),
        Some("23514")
    );

    change_role(&pools.setup, actor, "user").await;
    assert_panel_denied(&state, &password_token, "User role with assured session").await;
    change_role(&pools.setup, actor, "support").await;
    assert!(evaluate_global_policy(
        &state,
        &password_token,
        Permission::AccessAdministrativePanel,
    )
    .await
    .expect("evaluate current support role"));
    change_role(&pools.setup, actor, "admin").await;
    assert!(
        evaluate_global_policy(&state, &password_token, Permission::ViewAdministrativeAudit,)
            .await
            .expect("evaluate current Admin-only permission after Support promotion")
    );

    let unassured_user = synthetic_user(&pools.setup, "user", "active", true, true).await;
    synthetic_assured_session(&pools.setup, unassured_user, "password").await;
    let password_only_session = synthetic_session(&pools.setup, unassured_user).await;
    sqlx::query(
        "UPDATE public.sessions SET primary_authentication_method = 'password', \
         primary_authentication_verified_at = NOW(), administrative_security_epoch = ( \
             SELECT administrative_security_epoch FROM public.users WHERE id = $2 \
         ) WHERE id = $1",
    )
    .bind(password_only_session)
    .bind(unassured_user)
    .execute(&pools.setup)
    .await
    .expect("configure isolated password-only session");
    let password_only_token = encode_access_token(
        &state.jwt_access_secret,
        unassured_user,
        password_only_session,
        3600,
    )
    .expect("sign isolated password-only session");

    let recovery_only_session = synthetic_session(&pools.setup, unassured_user).await;
    sqlx::query(
        "UPDATE public.sessions SET primary_authentication_method = 'password', \
         primary_authentication_verified_at = NOW(), second_factor_type = 'recovery_code', \
         second_factor_verified_at = NOW(), administrative_security_epoch = ( \
             SELECT administrative_security_epoch FROM public.users WHERE id = $2 \
         ) WHERE id = $1",
    )
    .bind(recovery_only_session)
    .bind(unassured_user)
    .execute(&pools.setup)
    .await
    .expect("configure isolated recovery-only session");
    let recovery_only_token = encode_access_token(
        &state.jwt_access_secret,
        unassured_user,
        recovery_only_session,
        3600,
    )
    .expect("sign isolated recovery-only session");
    assert_panel_denied(
        &state,
        &password_only_token,
        "User password-only session before promotion",
    )
    .await;
    assert_panel_denied(
        &state,
        &recovery_only_token,
        "User recovery-only session before promotion",
    )
    .await;

    change_role(&pools.setup, unassured_user, "admin").await;
    let promoted_role: String = sqlx::query_scalar("SELECT role FROM public.users WHERE id = $1")
        .bind(unassured_user)
        .fetch_one(&pools.setup)
        .await
        .expect("read committed promoted role");
    assert_eq!(promoted_role, "admin");
    assert_panel_denied(
        &state,
        &password_only_token,
        "promoted Admin with unchanged password-only session",
    )
    .await;
    assert_panel_denied(
        &state,
        &recovery_only_token,
        "promoted Admin with unchanged recovery-only session",
    )
    .await;

    let expired_session = synthetic_assured_session(&pools.setup, actor, "password").await;
    let expired_token = encode_access_token(&state.jwt_access_secret, actor, expired_session, 3600)
        .expect("sign isolated unexpired JWT");
    sqlx::query(
        "UPDATE public.sessions SET expires_at = NOW() - INTERVAL '1 second' WHERE id = $1",
    )
    .bind(expired_session)
    .execute(&pools.setup)
    .await
    .expect("expire isolated database session");
    let expired_unrevoked: bool = sqlx::query_scalar(
        "SELECT expires_at < NOW() AND revoked_at IS NULL FROM public.sessions WHERE id = $1",
    )
    .bind(expired_session)
    .fetch_one(&pools.setup)
    .await
    .expect("verify expired unrevoked session state");
    assert!(expired_unrevoked);
    assert_invalid_session(&state, &expired_token, "expired unrevoked database session").await;

    let revoked_session = synthetic_assured_session(&pools.setup, actor, "password").await;
    let revoked_token = encode_access_token(&state.jwt_access_secret, actor, revoked_session, 3600)
        .expect("sign isolated revoked session");
    sqlx::query("UPDATE public.sessions SET revoked_at = NOW() WHERE id = $1")
        .bind(revoked_session)
        .execute(&pools.setup)
        .await
        .expect("revoke isolated database session");
    assert_invalid_session(&state, &revoked_token, "revoked database session").await;

    sqlx::query("UPDATE public.users SET totp_secret_encrypted = NULL WHERE id = $1")
        .bind(actor)
        .execute(&pools.setup)
        .await
        .expect("remove isolated policy fixture secret");
    assert_panel_denied(&state, &password_token, "missing enrolled TOTP secret").await;
    sqlx::query(
        "UPDATE public.users SET totp_secret_encrypted = 'synthetic-policy-fixture', \
         totp_enabled_at = NULL WHERE id = $1",
    )
    .bind(actor)
    .execute(&pools.setup)
    .await
    .expect("disable isolated policy fixture factor");
    assert_panel_denied(&state, &password_token, "disabled TOTP factor").await;

    let epochs_before_refresh: (i64, Option<i64>) = sqlx::query_as(
        "SELECT u.administrative_security_epoch, s.administrative_security_epoch \
         FROM public.users u JOIN public.sessions s ON s.user_id = u.id \
         WHERE u.id = $1 AND s.id = $2",
    )
    .bind(actor)
    .bind(password_session)
    .fetch_one(&pools.setup)
    .await
    .expect("read epochs before isolated factor refresh");
    sqlx::query(
        "UPDATE public.users SET totp_enabled_at = ( \
             SELECT created_at + INTERVAL '1 microsecond' \
             FROM public.sessions WHERE id = $2 \
         ), administrative_security_epoch = administrative_security_epoch + 1 WHERE id = $1",
    )
    .bind(actor)
    .bind(password_session)
    .execute(&pools.setup)
    .await
    .expect("replace isolated policy fixture factor and advance epoch");
    let epochs: (i64, Option<i64>) = sqlx::query_as(
        "SELECT u.administrative_security_epoch, s.administrative_security_epoch \
         FROM public.users u JOIN public.sessions s ON s.user_id = u.id \
         WHERE u.id = $1 AND s.id = $2",
    )
    .bind(actor)
    .bind(password_session)
    .fetch_one(&pools.setup)
    .await
    .expect("inspect committed isolated epochs");
    assert!(
        epochs.0 > epochs_before_refresh.0,
        "factor change must advance the account epoch"
    );
    assert_eq!(epochs.1, epochs_before_refresh.1);
    assert_panel_denied(&state, &password_token, "stale session after epoch change").await;

    let current_session = synthetic_assured_session(&pools.setup, actor, "password").await;
    let current_token = encode_access_token(&state.jwt_access_secret, actor, current_session, 3600)
        .expect("sign isolated post-enrollment session");
    let old_proof: (DateTime<Utc>, DateTime<Utc>, i64, i64) = sqlx::query_as(
        "SELECT s.created_at, u.totp_enabled_at, \
                s.administrative_security_epoch, u.administrative_security_epoch \
         FROM public.sessions s JOIN public.users u ON u.id = s.user_id \
         WHERE s.id = $1 AND u.id = $2",
    )
    .bind(password_session)
    .bind(actor)
    .fetch_one(&pools.setup)
    .await
    .expect("read pre-enrollment actor session");
    assert!(old_proof.0 < old_proof.1);
    assert!(old_proof.1 < Utc::now());
    sqlx::query("UPDATE public.sessions SET administrative_security_epoch = $2 WHERE id = $1")
        .bind(password_session)
        .bind(old_proof.3)
        .execute(&pools.setup)
        .await
        .expect("synthetically rebind the old actor proof to the current epoch");
    let rebound: (DateTime<Utc>, DateTime<Utc>, i64, i64) = sqlx::query_as(
        "SELECT s.created_at, u.totp_enabled_at, \
                s.administrative_security_epoch, u.administrative_security_epoch \
         FROM public.sessions s JOIN public.users u ON u.id = s.user_id \
         WHERE s.id = $1 AND u.id = $2",
    )
    .bind(password_session)
    .bind(actor)
    .fetch_one(&pools.setup)
    .await
    .expect("inspect rebound old actor session");
    assert!(rebound.0 < rebound.1);
    assert_eq!(rebound.2, rebound.3);
    assert!(evaluate_global_policy(
        &state,
        &current_token,
        Permission::AccessAdministrativePanel,
    )
    .await
    .expect("current post-enrollment TOTP session remains eligible"));
    assert_panel_denied(
        &state,
        &password_token,
        "pre-enrollment TOTP proof rebound to current epoch",
    )
    .await;

    sqlx::query(
        "UPDATE public.users SET totp_enabled_at = clock_timestamp() + INTERVAL '1 minute', \
         administrative_security_epoch = administrative_security_epoch + 1 WHERE id = $1",
    )
    .bind(actor)
    .execute(&pools.setup)
    .await
    .expect("configure isolated future TOTP enrollment");
    sqlx::query(
        "UPDATE public.sessions SET administrative_security_epoch = \
         (SELECT administrative_security_epoch FROM public.users WHERE id = $2) WHERE id = $1",
    )
    .bind(current_session)
    .bind(actor)
    .execute(&pools.setup)
    .await
    .expect("rebind current session to future enrollment epoch");
    let future_facts: (bool, bool) = sqlx::query_as(
        "SELECT u.totp_enabled_at > clock_timestamp(), \
                s.created_at <= clock_timestamp() \
         FROM public.users u JOIN public.sessions s ON s.user_id = u.id \
         WHERE u.id = $1 AND s.id = $2 \
           AND s.administrative_security_epoch = u.administrative_security_epoch",
    )
    .bind(actor)
    .bind(current_session)
    .fetch_one(&pools.setup)
    .await
    .expect("inspect future-enrollment fixture");
    assert_eq!(future_facts, (true, true));
    assert_panel_denied(&state, &current_token, "future TOTP enrollment time").await;

    pools.runtime.close().await;
    pools.setup.close().await;
}

#[tokio::test]
#[ignore = "requires explicitly authorized isolated PostgreSQL identities and database"]
async fn real_postgres_global_policy_and_actor_target_boundaries() {
    let pools = isolated_pools().await;
    let config = AppConfig {
        jwt_access_secret: "isolated-rbac-policy-boundaries-jwt-secret".into(),
        email_provider: "disabled".into(),
        google_oauth_enabled: false,
        turnstile_enabled: false,
        ..AppConfig::default()
    };
    let state = AppState::new(
        config,
        pools.runtime.clone(),
        None,
        reqwest::Client::new(),
        DynEmailSender::Disabled,
    );

    let owner = synthetic_user(&pools.setup, "user", "active", true, true).await;
    let admin = synthetic_user(&pools.setup, "admin", "active", true, true).await;
    let admin_peer = synthetic_user(&pools.setup, "admin", "active", true, true).await;
    let support = synthetic_user(&pools.setup, "support", "active", true, true).await;
    let support_peer = synthetic_user(&pools.setup, "support", "active", true, true).await;
    let user = synthetic_user(&pools.setup, "user", "active", true, true).await;
    let other_user = synthetic_user(&pools.setup, "user", "active", true, true).await;

    let owner_session = synthetic_assured_session(&pools.setup, owner, "password").await;
    let admin_session = synthetic_assured_session(&pools.setup, admin, "password").await;
    let support_session = synthetic_assured_session(&pools.setup, support, "password").await;
    let user_session = synthetic_assured_session(&pools.setup, user, "password").await;
    assign_synthetic_owner(&pools.setup, owner).await;

    let owner_token = encode_access_token(&state.jwt_access_secret, owner, owner_session, 3600)
        .expect("sign isolated Owner policy token");
    let admin_token = encode_access_token(&state.jwt_access_secret, admin, admin_session, 3600)
        .expect("sign isolated Admin policy token");
    let support_token =
        encode_access_token(&state.jwt_access_secret, support, support_session, 3600)
            .expect("sign isolated Support policy token");
    let user_token = encode_access_token(&state.jwt_access_secret, user, user_session, 3600)
        .expect("sign isolated User policy token");

    for (label, token, panel, list, audit) in [
        ("Owner", owner_token.as_str(), true, true, true),
        ("Admin", admin_token.as_str(), true, true, true),
        ("Support", support_token.as_str(), true, true, false),
        ("User", user_token.as_str(), false, false, false),
    ] {
        assert_eq!(
            evaluate_global_policy(&state, token, Permission::AccessAdministrativePanel)
                .await
                .expect("evaluate database-derived panel permission"),
            panel,
            "{label} panel policy"
        );
        assert_eq!(
            evaluate_global_policy(&state, token, Permission::ListUsers)
                .await
                .expect("evaluate database-derived list permission"),
            list,
            "{label} list policy"
        );
        assert_eq!(
            evaluate_global_policy(&state, token, Permission::ViewAdministrativeAudit)
                .await
                .expect("evaluate database-derived audit permission"),
            audit,
            "{label} audit policy"
        );
    }

    let owner_scope = evaluate_listing_scope(&state, &owner_token)
        .await
        .expect("evaluate Owner listing scope")
        .expect("Owner listing scope");
    assert!(owner_scope.allows(admin_peer, EffectiveRole::Admin, "active"));
    assert!(owner_scope.allows(support_peer, EffectiveRole::Support, "active"));
    assert!(owner_scope.allows(user, EffectiveRole::User, "active"));
    assert!(!owner_scope.allows(owner, EffectiveRole::Owner, "active"));
    assert!(!owner_scope.allows(owner, EffectiveRole::User, "active"));

    let admin_scope = evaluate_listing_scope(&state, &admin_token)
        .await
        .expect("evaluate Admin listing scope")
        .expect("Admin listing scope");
    assert!(admin_scope.allows(support_peer, EffectiveRole::Support, "active"));
    assert!(admin_scope.allows(user, EffectiveRole::User, "active"));
    assert!(!admin_scope.allows(admin, EffectiveRole::Admin, "active"));
    assert!(!admin_scope.allows(admin_peer, EffectiveRole::Admin, "active"));
    assert!(!admin_scope.allows(owner, EffectiveRole::Owner, "active"));

    let support_scope = evaluate_listing_scope(&state, &support_token)
        .await
        .expect("evaluate Support listing scope")
        .expect("Support listing scope");
    assert!(support_scope.allows(user, EffectiveRole::User, "active"));
    assert!(!support_scope.allows(support, EffectiveRole::Support, "active"));
    assert!(!support_scope.allows(support_peer, EffectiveRole::Support, "active"));
    assert!(!support_scope.allows(admin_peer, EffectiveRole::Admin, "active"));
    assert!(!support_scope.allows(owner, EffectiveRole::Owner, "active"));
    assert!(evaluate_listing_scope(&state, &user_token)
        .await
        .expect("evaluate User listing scope")
        .is_none());

    for target in [admin_peer, support_peer, user] {
        assert!(evaluate_target_policy(
            &state,
            &owner_token,
            TargetAction::ViewAccountDetails,
            target,
        )
        .await
        .expect("evaluate Owner lower-target policy"));
    }
    for target in [support_peer, user] {
        assert!(evaluate_target_policy(
            &state,
            &admin_token,
            TargetAction::ViewAccountDetails,
            target,
        )
        .await
        .expect("evaluate Admin lower-target policy"));
    }
    assert!(evaluate_target_policy(
        &state,
        &support_token,
        TargetAction::ViewAccountDetails,
        user,
    )
    .await
    .expect("evaluate Support User-target policy"));
    for (token, target) in [
        (owner_token.as_str(), owner),
        (admin_token.as_str(), admin),
        (admin_token.as_str(), admin_peer),
        (admin_token.as_str(), owner),
        (support_token.as_str(), support),
        (support_token.as_str(), support_peer),
        (support_token.as_str(), admin),
        (support_token.as_str(), owner),
        (user_token.as_str(), user),
        (user_token.as_str(), other_user),
    ] {
        assert!(
            !evaluate_target_policy(&state, token, TargetAction::ViewAccountDetails, target,)
                .await
                .expect("evaluate prohibited actor-target policy")
        );
    }

    pools.runtime.close().await;
    pools.setup.close().await;
}

#[tokio::test]
#[ignore = "requires explicitly authorized isolated PostgreSQL identities and database"]
async fn real_postgres_scoped_account_queries_filter_before_search_pagination_and_detail() {
    let pools = isolated_pools().await;
    let config = AppConfig {
        jwt_access_secret: "isolated-rbac-account-query-jwt-secret".into(),
        email_provider: "disabled".into(),
        google_oauth_enabled: false,
        turnstile_enabled: false,
        ..AppConfig::default()
    };
    let state = AppState::new(
        config,
        pools.runtime.clone(),
        None,
        reqwest::Client::new(),
        DynEmailSender::Disabled,
    );

    let existing_accounts: i64 = sqlx::query_scalar("SELECT count(*) FROM public.users")
        .fetch_one(&pools.setup)
        .await
        .expect("verify isolated account query fixture starts empty");
    assert_eq!(
        existing_accounts, 0,
        "account query fixture requires a fresh isolated database"
    );

    let owner = synthetic_user(&pools.setup, "user", "active", true, true).await;
    let admin = synthetic_user(&pools.setup, "admin", "active", true, true).await;
    let admin_peer = synthetic_user(&pools.setup, "admin", "active", true, true).await;
    let support = synthetic_user(&pools.setup, "support", "active", true, true).await;
    let support_peer = synthetic_user(&pools.setup, "support", "active", true, true).await;
    let user = synthetic_user(&pools.setup, "user", "active", true, true).await;
    let user_match = synthetic_user(&pools.setup, "user", "active", true, true).await;
    let user_other =
        synthetic_user(&pools.setup, "user", "pending_verification", false, true).await;

    let owner_session = synthetic_assured_session(&pools.setup, owner, "password").await;
    let admin_session = synthetic_assured_session(&pools.setup, admin, "password").await;
    let support_session = synthetic_assured_session(&pools.setup, support, "password").await;
    let user_session = synthetic_assured_session(&pools.setup, user, "password").await;
    assign_synthetic_owner(&pools.setup, owner).await;

    let marker = format!("rbac-query-{}", Uuid::new_v4().simple());
    let nil_target = Uuid::nil();
    sqlx::query(
        "INSERT INTO public.users (id, email, role, status, email_verified_at, created_at) \
         VALUES ($1, $2, 'user', 'active', NOW(), NOW() + INTERVAL '2000 seconds')",
    )
    .bind(nil_target)
    .bind(format!("{marker}-nil-target@example.invalid"))
    .execute(&pools.setup)
    .await
    .expect("insert isolated nil target fixture");

    for (user_id, label, created_offset) in [
        (owner, "owner", 1000_i64),
        (admin, "admin-actor", 900),
        (admin_peer, "admin-peer", 890),
        (support, "support-actor", 800),
        (support_peer, "support-peer", 790),
        (user, "user-actor", 700),
        (user_match, "user-match", 2),
    ] {
        let email = format!("{marker}-{label}@example.invalid");
        let updated = sqlx::query(
            "UPDATE public.users SET email = $2, \
             created_at = NOW() + ($3 * INTERVAL '1 second') WHERE id = $1",
        )
        .bind(user_id)
        .bind(email)
        .bind(created_offset)
        .execute(&pools.setup)
        .await
        .expect("prepare isolated scoped account fixture");
        assert_eq!(updated.rows_affected(), 1);
    }
    let updated = sqlx::query(
        "UPDATE public.users SET email = $2, \
         created_at = NOW() + INTERVAL '1 second' WHERE id = $1",
    )
    .bind(user_other)
    .bind(format!(
        "user-other-{}@example.invalid",
        Uuid::new_v4().simple()
    ))
    .execute(&pools.setup)
    .await
    .expect("prepare nonmatching isolated scoped account fixture");
    assert_eq!(updated.rows_affected(), 1);

    let owner_token = encode_access_token(&state.jwt_access_secret, owner, owner_session, 3600)
        .expect("sign isolated Owner query token");
    let admin_token = encode_access_token(&state.jwt_access_secret, admin, admin_session, 3600)
        .expect("sign isolated Admin query token");
    let support_token =
        encode_access_token(&state.jwt_access_secret, support, support_session, 3600)
            .expect("sign isolated Support query token");
    let user_token = encode_access_token(&state.jwt_access_secret, user, user_session, 3600)
        .expect("sign isolated User query token");

    let owner_scope = evaluate_listing_scope(&state, &owner_token)
        .await
        .expect("evaluate Owner database listing scope")
        .expect("Owner listing scope");
    let admin_scope = evaluate_listing_scope(&state, &admin_token)
        .await
        .expect("evaluate Admin database listing scope")
        .expect("Admin listing scope");
    let support_scope = evaluate_listing_scope(&state, &support_token)
        .await
        .expect("evaluate Support database listing scope")
        .expect("Support listing scope");
    assert!(evaluate_listing_scope(&state, &user_token)
        .await
        .expect("evaluate User database listing scope")
        .is_none());

    assert_eq!(
        repository::count_accounts_in_scope(&pools.runtime, owner_scope, None)
            .await
            .expect("count Owner scoped accounts"),
        7
    );
    assert_eq!(
        repository::count_accounts_in_scope(&pools.runtime, admin_scope, None)
            .await
            .expect("count Admin scoped accounts"),
        5
    );
    assert_eq!(
        repository::count_accounts_in_scope(&pools.runtime, support_scope, None)
            .await
            .expect("count Support scoped accounts"),
        3
    );

    let search = format!("  {}  ", marker.to_uppercase());
    assert_eq!(
        repository::count_accounts_in_scope(&pools.runtime, owner_scope, Some(&search))
            .await
            .expect("count Owner search after target filtering"),
        6
    );
    assert_eq!(
        repository::count_accounts_in_scope(&pools.runtime, admin_scope, Some(&search))
            .await
            .expect("count Admin search after target filtering"),
        4
    );
    assert_eq!(
        repository::count_accounts_in_scope(&pools.runtime, support_scope, Some(&search))
            .await
            .expect("count Support search after target filtering"),
        2
    );
    assert_eq!(
        repository::count_accounts_in_scope(&pools.runtime, support_scope, Some("no-match"))
            .await
            .expect("count nonmatching scoped search"),
        0
    );

    let owner_search =
        repository::list_accounts_in_scope(&pools.runtime, owner_scope, Some(&search), 100, 0)
            .await
            .expect("list Owner search after target filtering");
    let mut owner_search_ids = owner_search
        .iter()
        .map(|account| account.user_id)
        .collect::<Vec<_>>();
    owner_search_ids.sort_unstable();
    let mut expected_owner_search_ids =
        vec![admin, admin_peer, support, support_peer, user, user_match];
    expected_owner_search_ids.sort_unstable();
    assert_eq!(owner_search_ids, expected_owner_search_ids);
    assert!(owner_search.iter().all(|account| {
        account.email.contains(&marker) && account.status == "active" && account.email_verified
    }));
    for (target_id, expected_role) in [
        (admin, AssignedRole::Admin),
        (admin_peer, AssignedRole::Admin),
        (support, AssignedRole::Support),
        (support_peer, AssignedRole::Support),
        (user, AssignedRole::User),
        (user_match, AssignedRole::User),
    ] {
        let account = owner_search
            .iter()
            .find(|account| account.user_id == target_id)
            .expect("find mapped account role");
        assert_eq!(account.assigned_role, expected_role);
    }

    let admin_rows = repository::list_accounts_in_scope(&pools.runtime, admin_scope, None, 100, 0)
        .await
        .expect("list Admin scoped accounts");
    let mut admin_ids = admin_rows
        .iter()
        .map(|account| account.user_id)
        .collect::<Vec<_>>();
    admin_ids.sort_unstable();
    let mut expected_admin_ids = vec![support, support_peer, user, user_match, user_other];
    expected_admin_ids.sort_unstable();
    assert_eq!(admin_ids, expected_admin_ids);

    let support_first_page =
        repository::list_accounts_in_scope(&pools.runtime, support_scope, None, 1, 0)
            .await
            .expect("list first Support page after target filtering");
    let support_second_page =
        repository::list_accounts_in_scope(&pools.runtime, support_scope, None, 1, 1)
            .await
            .expect("list second Support page after target filtering");
    let support_third_page =
        repository::list_accounts_in_scope(&pools.runtime, support_scope, None, 1, 2)
            .await
            .expect("list third Support page after target filtering");
    assert_eq!(
        support_first_page
            .iter()
            .map(|account| account.user_id)
            .collect::<Vec<_>>(),
        vec![user]
    );
    assert_eq!(
        support_second_page
            .iter()
            .map(|account| account.user_id)
            .collect::<Vec<_>>(),
        vec![user_match]
    );
    assert_eq!(
        support_third_page
            .iter()
            .map(|account| account.user_id)
            .collect::<Vec<_>>(),
        vec![user_other]
    );
    assert_eq!(support_third_page[0].status, "pending_verification");
    assert!(support_first_page
        .iter()
        .chain(support_second_page.iter())
        .chain(support_third_page.iter())
        .all(|account| account.user_id != support && account.user_id != support_peer));

    for (scope, actor_id) in [
        (owner_scope, owner),
        (admin_scope, admin),
        (support_scope, support),
    ] {
        assert!(
            repository::find_account_in_scope(&pools.runtime, scope, actor_id)
                .await
                .expect("resolve self detail through scope")
                .is_none()
        );
    }
    assert!(
        repository::find_account_in_scope(&pools.runtime, admin_scope, admin_peer)
            .await
            .expect("resolve Admin peer detail through scope")
            .is_none()
    );
    assert!(
        repository::find_account_in_scope(&pools.runtime, support_scope, support_peer)
            .await
            .expect("resolve Support peer detail through scope")
            .is_none()
    );
    assert!(
        repository::find_account_in_scope(&pools.runtime, support_scope, admin_peer)
            .await
            .expect("resolve higher-role detail through scope")
            .is_none()
    );
    assert!(
        repository::find_account_in_scope(&pools.runtime, admin_scope, owner)
            .await
            .expect("resolve protected Owner detail through Admin scope")
            .is_none()
    );

    for (scope, target_id) in [
        (owner_scope, admin_peer),
        (owner_scope, support_peer),
        (owner_scope, user_match),
        (admin_scope, support_peer),
        (admin_scope, user_match),
        (support_scope, user_match),
        (support_scope, user_other),
    ] {
        assert!(
            repository::find_account_in_scope(&pools.runtime, scope, target_id)
                .await
                .expect("resolve permitted target detail through scope")
                .is_some()
        );
    }

    let synthetic_owner_scope = TargetScope::new(Uuid::new_v4(), EffectiveRole::Owner);
    assert_eq!(
        repository::count_accounts_in_scope(&pools.runtime, synthetic_owner_scope, None)
            .await
            .expect("count without treating protected Owner as the actor"),
        7
    );
    assert!(
        repository::find_account_in_scope(&pools.runtime, synthetic_owner_scope, owner)
            .await
            .expect("exclude protected Owner from independent detail lookup")
            .is_none()
    );
    assert!(
        repository::find_account_in_scope(&pools.runtime, synthetic_owner_scope, nil_target)
            .await
            .expect("exclude nil target from independent detail lookup")
            .is_none()
    );

    let user_scope = TargetScope::new(user, EffectiveRole::User);
    assert_eq!(
        repository::count_accounts_in_scope(&pools.runtime, user_scope, None)
            .await
            .expect("count fail-closed User scope"),
        0
    );
    assert!(
        repository::list_accounts_in_scope(&pools.runtime, user_scope, None, 20, 0)
            .await
            .expect("list fail-closed User scope")
            .is_empty()
    );
    assert!(
        repository::find_account_in_scope(&pools.runtime, user_scope, user_match)
            .await
            .expect("resolve fail-closed User detail")
            .is_none()
    );
    assert!(
        repository::find_account_in_scope(&pools.runtime, user_scope, user)
            .await
            .expect("exclude User actor detail")
            .is_none()
    );

    let nil_actor_scope = TargetScope::new(Uuid::nil(), EffectiveRole::Owner);
    assert_eq!(
        repository::count_accounts_in_scope(&pools.runtime, nil_actor_scope, None)
            .await
            .expect("count fail-closed nil actor scope"),
        0
    );
    assert!(
        repository::list_accounts_in_scope(&pools.runtime, nil_actor_scope, None, 20, 0)
            .await
            .expect("list fail-closed nil actor scope")
            .is_empty()
    );
    assert!(
        repository::find_account_in_scope(&pools.runtime, nil_actor_scope, user_match)
            .await
            .expect("resolve fail-closed nil actor detail")
            .is_none()
    );

    pools.runtime.close().await;
    pools.setup.close().await;
}

#[tokio::test]
#[ignore = "requires explicitly authorized isolated PostgreSQL identities and database"]
async fn real_postgres_policy_authority_and_live_session() {
    assert_eq!(
        env::var("AUTH_CLOSURE_ISOLATED").as_deref(),
        Ok("1"),
        "explicit isolated closure mode is required"
    );
    assert_eq!(
        env::var("RBAC_TEST_ISOLATED").as_deref(),
        Ok("1"),
        "explicit isolated RBAC mode is required"
    );
    let pools = auth_closure::try_pools(8)
        .await
        .expect("isolated setup and runtime pools are required");
    let existing_owners: i64 = sqlx::query_scalar("SELECT count(*) FROM public.owner_assignment")
        .fetch_one(&pools.setup)
        .await
        .expect("verify isolated owner fixture boundary");
    assert_eq!(
        existing_owners, 0,
        "fixture requires an unassigned test database"
    );

    let config = AppConfig {
        jwt_access_secret: "isolated-rbac-policy-jwt-secret-for-tests".into(),
        email_provider: "disabled".into(),
        google_oauth_enabled: false,
        turnstile_enabled: false,
        ..AppConfig::default()
    };
    let state = AppState::new(
        config,
        pools.runtime.clone(),
        None,
        reqwest::Client::new(),
        DynEmailSender::Disabled,
    );
    let actor = synthetic_user(&pools.setup, "user", "active", true, true).await;
    let target = synthetic_user(&pools.setup, "user", "active", true, true).await;
    let peer_admin = synthetic_user(&pools.setup, "admin", "active", true, true).await;
    let session = synthetic_assured_session(&pools.setup, actor, "password").await;
    let token = encode_access_token(&state.jwt_access_secret, actor, session, 3600)
        .expect("sign synthetic access token");

    sqlx::query(
        "INSERT INTO public.users (id, email, role, status, email_verified_at) \
         VALUES ($1, 'nil-policy-actor@example.test', 'admin', 'active', NOW())",
    )
    .bind(Uuid::nil())
    .execute(&pools.setup)
    .await
    .expect("insert isolated invalid actor context");
    let nil_actor_session = synthetic_session(&pools.setup, Uuid::nil()).await;
    let nil_actor_token = encode_access_token(
        &state.jwt_access_secret,
        Uuid::nil(),
        nil_actor_session,
        3600,
    )
    .expect("sign isolated invalid actor context");
    assert!(!matches!(
        evaluate_global_policy(
            &state,
            &nil_actor_token,
            Permission::AccessAdministrativePanel
        )
        .await,
        Ok(true)
    ));
    sqlx::query(
        "INSERT INTO public.sessions (id, user_id, expires_at) \
         VALUES ($1, $2, NOW() + INTERVAL '1 hour')",
    )
    .bind(Uuid::nil())
    .bind(peer_admin)
    .execute(&pools.setup)
    .await
    .expect("insert isolated invalid session context");
    let nil_session_token =
        encode_access_token(&state.jwt_access_secret, peer_admin, Uuid::nil(), 3600)
            .expect("sign isolated invalid session context");
    assert!(!matches!(
        evaluate_global_policy(
            &state,
            &nil_session_token,
            Permission::AccessAdministrativePanel
        )
        .await,
        Ok(true)
    ));

    assert!(
        !evaluate_global_policy(&state, &token, Permission::AccessAdministrativePanel)
            .await
            .expect("evaluate ordinary user")
    );
    assert!(evaluate_listing_scope(&state, &token)
        .await
        .unwrap()
        .is_none());
    let now = Utc::now().timestamp();
    let forged = encode(
        &Header::default(),
        &ForgedPrivilegeClaims {
            sub: actor,
            sid: session,
            iat: now,
            exp: now + 3600,
            role: "owner",
            provider_role: "admin",
            is_admin: true,
        },
        &EncodingKey::from_secret(state.jwt_access_secret.as_bytes()),
    )
    .expect("sign synthetic untrusted claims");
    assert!(
        !evaluate_global_policy(&state, &forged, Permission::ViewAdministrativeAudit)
            .await
            .unwrap()
    );
    assert_self_service_contract(&state, &token, actor).await;

    change_role(&pools.setup, actor, "admin").await;
    assert!(
        evaluate_global_policy(&state, &token, Permission::AccessAdministrativePanel)
            .await
            .unwrap()
    );
    assert!(
        evaluate_global_policy(&state, &token, Permission::ViewAdministrativeAudit)
            .await
            .unwrap()
    );
    let admin_scope = evaluate_listing_scope(&state, &token)
        .await
        .unwrap()
        .expect("admin listing scope");
    assert!(admin_scope.allows(target, EffectiveRole::User, "active"));
    assert!(!admin_scope.allows(actor, EffectiveRole::Admin, "active"));
    assert!(!admin_scope.allows(peer_admin, EffectiveRole::Admin, "active"));
    assert!(
        !evaluate_target_policy(&state, &token, TargetAction::ViewAccountDetails, peer_admin)
            .await
            .unwrap()
    );
    assert!(
        !evaluate_role_change_policy(&state, &token, target, AssignedRole::Support)
            .await
            .unwrap()
    );

    change_role(&pools.setup, actor, "support").await;
    assert!(
        evaluate_target_policy(&state, &token, TargetAction::ViewAccountDetails, target)
            .await
            .unwrap()
    );
    assert_eq!(
        session_visibility_for_target(&state, &token, target)
            .await
            .unwrap(),
        Some(SessionVisibility::Minimized)
    );
    assert!(
        !evaluate_target_policy(&state, &token, TargetAction::RevokeSessions, target)
            .await
            .unwrap()
    );
    assert!(
        !evaluate_global_policy(&state, &token, Permission::ViewAdministrativeAudit)
            .await
            .unwrap()
    );
    assert!(
        !evaluate_target_policy(&state, &token, TargetAction::ViewAccountDetails, actor)
            .await
            .unwrap()
    );
    assert!(evaluate_target_policy(
        &state,
        &token,
        TargetAction::SendPasswordRecoveryEmail,
        target
    )
    .await
    .unwrap());
    assert!(!evaluate_target_policy(
        &state,
        &token,
        TargetAction::ResendEmailVerification,
        target
    )
    .await
    .unwrap());
    sqlx::query("UPDATE public.users SET email_verified_at = NULL WHERE id = $1")
        .bind(target)
        .execute(&pools.setup)
        .await
        .expect("mark isolated target unverified");
    assert!(evaluate_target_policy(
        &state,
        &token,
        TargetAction::ResendEmailVerification,
        target
    )
    .await
    .unwrap());
    change_role(&pools.setup, actor, "user").await;
    let demoted_role: String = sqlx::query_scalar("SELECT role FROM public.users WHERE id = $1")
        .bind(actor)
        .fetch_one(&pools.setup)
        .await
        .expect("read committed Support demotion");
    assert_eq!(demoted_role, "user");
    assert_panel_denied(
        &state,
        &token,
        "same session after Support-to-User demotion",
    )
    .await;

    let owner = synthetic_user(&pools.setup, "user", "active", true, true).await;
    let owner_session = synthetic_assured_session(&pools.setup, owner, "password").await;
    let owner_token = encode_access_token(&state.jwt_access_secret, owner, owner_session, 3600)
        .expect("sign isolated owner fixture token");
    assert_eq!(
        repository::find_effective_role(&state.db, owner)
            .await
            .unwrap(),
        Some(EffectiveRole::User)
    );
    assert!(
        !evaluate_global_policy(&state, &owner_token, Permission::AccessAdministrativePanel)
            .await
            .unwrap()
    );
    assign_synthetic_owner(&pools.setup, owner).await;
    assert_eq!(
        repository::find_effective_role(&state.db, owner)
            .await
            .unwrap(),
        Some(EffectiveRole::Owner)
    );
    assert!(
        evaluate_global_policy(&state, &owner_token, Permission::AccessAdministrativePanel)
            .await
            .unwrap()
    );
    assert!(
        !evaluate_role_change_policy(&state, &owner_token, target, AssignedRole::Support)
            .await
            .unwrap()
    );
    sqlx::query("UPDATE public.users SET email_verified_at = NOW() WHERE id = $1")
        .bind(target)
        .execute(&pools.setup)
        .await
        .expect("verify isolated target");
    assert!(
        !evaluate_role_change_policy(&state, &owner_token, target, AssignedRole::Support)
            .await
            .unwrap(),
        "an active verified candidate without local TOTP assurance is ineligible"
    );
    let local_origin_session = synthetic_assured_session(&pools.setup, target, "password").await;
    sqlx::query(
        "UPDATE public.sessions SET primary_authentication_verified_at = \
         clock_timestamp() - INTERVAL '60 seconds' WHERE id = $1",
    )
    .bind(local_origin_session)
    .execute(&pools.setup)
    .await
    .expect("record local primary proof before Google linking");
    sqlx::query(
        "INSERT INTO public.oauth_accounts \
         (id, user_id, provider, provider_account_id, provider_email_verified, created_at) \
         VALUES ($1, $2, 'google', $3, TRUE, clock_timestamp())",
    )
    .bind(Uuid::new_v4())
    .bind(target)
    .bind(format!("linked-google-{target}"))
    .execute(&pools.setup)
    .await
    .expect("link a Google identity to the eligible local account");
    sqlx::query(
        "UPDATE public.users SET administrative_security_epoch = administrative_security_epoch + 1 \
         WHERE id = $1",
    )
    .bind(target)
    .execute(&pools.setup)
    .await
    .expect("invalidate pre-link current-factor proof at identity-link epoch");
    let target_factor_session = synthetic_assured_session(&pools.setup, target, "password").await;
    sqlx::query(
        "UPDATE public.sessions SET expires_at = NOW() - INTERVAL '1 minute', \
         revoked_at = NOW() WHERE id = $1",
    )
    .bind(target_factor_session)
    .execute(&pools.setup)
    .await
    .expect("retain target factor proof as expired historical evidence");
    assert!(
        evaluate_role_change_policy(&state, &owner_token, target, AssignedRole::Support)
            .await
            .unwrap(),
        "a linked Google identity does not disqualify an otherwise eligible local account"
    );

    let ambiguous_candidate = synthetic_user(&pools.setup, "user", "active", true, true).await;
    sqlx::query(
        "INSERT INTO public.oauth_accounts \
         (id, user_id, provider, provider_account_id, provider_email_verified, created_at) \
         VALUES ($1, $2, 'google', $3, TRUE, clock_timestamp() - INTERVAL '1 minute')",
    )
    .bind(Uuid::new_v4())
    .bind(ambiguous_candidate)
    .bind(format!("linked-google-first-{ambiguous_candidate}"))
    .execute(&pools.setup)
    .await
    .expect("link Google before any local authentication proof");
    sqlx::query(
        "UPDATE public.users SET administrative_security_epoch = administrative_security_epoch + 1 \
         WHERE id = $1",
    )
    .bind(ambiguous_candidate)
    .execute(&pools.setup)
    .await
    .expect("advance ambiguous candidate epoch after Google linking");
    synthetic_assured_session(&pools.setup, ambiguous_candidate, "password").await;
    assert!(
        !evaluate_role_change_policy(
            &state,
            &owner_token,
            ambiguous_candidate,
            AssignedRole::Support,
        )
        .await
        .unwrap(),
        "current local proof cannot establish local origin when Google was linked first"
    );

    let ambiguous_actor = synthetic_user(&pools.setup, "admin", "active", true, true).await;
    sqlx::query(
        "INSERT INTO public.oauth_accounts \
         (id, user_id, provider, provider_account_id, provider_email_verified, created_at) \
         VALUES ($1, $2, 'google', $3, TRUE, clock_timestamp() - INTERVAL '1 minute')",
    )
    .bind(Uuid::new_v4())
    .bind(ambiguous_actor)
    .bind(format!("linked-google-actor-{ambiguous_actor}"))
    .execute(&pools.setup)
    .await
    .expect("link Google before the privileged actor's local authentication proof");
    sqlx::query(
        "UPDATE public.users SET administrative_security_epoch = administrative_security_epoch + 1 \
         WHERE id = $1",
    )
    .bind(ambiguous_actor)
    .execute(&pools.setup)
    .await
    .expect("advance ambiguous actor epoch after Google linking");
    let ambiguous_actor_session =
        synthetic_assured_session(&pools.setup, ambiguous_actor, "password").await;
    let ambiguous_actor_token = encode_access_token(
        &state.jwt_access_secret,
        ambiguous_actor,
        ambiguous_actor_session,
        3600,
    )
    .expect("sign isolated ambiguous actor session");
    assert!(
        !evaluate_global_policy(
            &state,
            &ambiguous_actor_token,
            Permission::AccessAdministrativePanel,
        )
        .await
        .expect("evaluate ambiguous local actor origin"),
        "a privileged actor must have local-origin proof independent of current local assurance"
    );
    sqlx::query("UPDATE public.users SET password_hash = NULL WHERE id = $1")
        .bind(target)
        .execute(&pools.setup)
        .await
        .expect("remove the candidate's local password");
    assert!(
        !evaluate_role_change_policy(&state, &owner_token, target, AssignedRole::Support)
            .await
            .unwrap(),
        "a Google-linked account without a local password is ineligible"
    );
    sqlx::query("UPDATE public.users SET password_hash = 'synthetic-hash' WHERE id = $1")
        .bind(target)
        .execute(&pools.setup)
        .await
        .expect("restore local password for the factor-epoch check");
    sqlx::query(
        "UPDATE public.users SET administrative_security_epoch = administrative_security_epoch + 1 \
         WHERE id = $1",
    )
    .bind(target)
    .execute(&pools.setup)
    .await
    .expect("invalidate the candidate's prior local password and factor proof");
    assert!(
        !evaluate_role_change_policy(&state, &owner_token, target, AssignedRole::Support)
            .await
            .unwrap(),
        "a target proof from an earlier administrative security epoch is stale"
    );

    let google_only_candidate = synthetic_user(&pools.setup, "user", "active", true, false).await;
    synthetic_assured_session(&pools.setup, google_only_candidate, "google").await;
    assert!(
        !evaluate_role_change_policy(
            &state,
            &owner_token,
            google_only_candidate,
            AssignedRole::Support,
        )
        .await
        .unwrap(),
        "a Google-only candidate cannot satisfy local promotion eligibility"
    );
    let missing_target = Uuid::new_v4();
    assert!(!evaluate_target_policy(
        &state,
        &owner_token,
        TargetAction::ViewAccountDetails,
        missing_target,
    )
    .await
    .unwrap());
    assert!(!evaluate_role_change_policy(
        &state,
        &owner_token,
        missing_target,
        AssignedRole::Support,
    )
    .await
    .unwrap());
    assert!(
        !evaluate_role_change_policy(&state, &owner_token, owner, AssignedRole::Admin)
            .await
            .unwrap()
    );
    assert!(
        !evaluate_target_policy(&state, &token, TargetAction::ViewAccountDetails, owner)
            .await
            .unwrap()
    );
    assert_self_service_contract(&state, &owner_token, owner).await;

    change_role(&pools.setup, actor, "admin").await;
    sqlx::query("UPDATE public.users SET email_verified_at = NULL WHERE id = $1")
        .bind(actor)
        .execute(&pools.setup)
        .await
        .expect("mark isolated actor unverified");
    assert!(
        !evaluate_global_policy(&state, &token, Permission::AccessAdministrativePanel)
            .await
            .unwrap()
    );
    sqlx::query(
        "UPDATE public.users SET email_verified_at = NOW(), status = 'disabled' WHERE id = $1",
    )
    .bind(actor)
    .execute(&pools.setup)
    .await
    .expect("disable isolated actor");
    assert!(
        evaluate_global_policy(&state, &token, Permission::AccessAdministrativePanel)
            .await
            .is_err()
    );
    sqlx::query("UPDATE public.users SET status = 'active' WHERE id = $1")
        .bind(actor)
        .execute(&pools.setup)
        .await
        .expect("reactivate isolated actor");
    assert!(
        evaluate_global_policy(&state, &token, Permission::AccessAdministrativePanel)
            .await
            .unwrap()
    );
    sqlx::query("UPDATE public.users SET status = 'suspended' WHERE id = $1")
        .bind(actor)
        .execute(&pools.setup)
        .await
        .expect("suspend isolated actor");
    let suspended_status: String =
        sqlx::query_scalar("SELECT status FROM public.users WHERE id = $1")
            .bind(actor)
            .fetch_one(&pools.setup)
            .await
            .expect("read committed suspended status");
    assert_eq!(suspended_status, "suspended");
    assert_invalid_session(&state, &token, "suspended account status").await;
    sqlx::query("UPDATE public.users SET status = 'active' WHERE id = $1")
        .bind(actor)
        .execute(&pools.setup)
        .await
        .expect("reactivate suspended isolated actor");
    assert!(
        evaluate_global_policy(&state, &token, Permission::AccessAdministrativePanel)
            .await
            .unwrap()
    );
    assert!(evaluate_global_policy(
        &state,
        "invalid-access-token",
        Permission::AccessAdministrativePanel
    )
    .await
    .is_err());
    let missing_session =
        encode_access_token(&state.jwt_access_secret, actor, Uuid::new_v4(), 3600)
            .expect("sign missing-session token");
    assert!(evaluate_global_policy(
        &state,
        &missing_session,
        Permission::AccessAdministrativePanel
    )
    .await
    .is_err());
    let wrong_subject = encode_access_token(&state.jwt_access_secret, target, session, 3600)
        .expect("sign mismatched-subject token");
    assert!(evaluate_global_policy(
        &state,
        &wrong_subject,
        Permission::AccessAdministrativePanel
    )
    .await
    .is_err());
    sqlx::query("UPDATE public.sessions SET revoked_at = NOW() WHERE id = $1")
        .bind(session)
        .execute(&pools.setup)
        .await
        .expect("revoke isolated session");
    assert!(
        evaluate_global_policy(&state, &token, Permission::AccessAdministrativePanel)
            .await
            .is_err()
    );

    // Remove only the task-owned runtime's owner-assignment read and restore it before assertions
    let runtime_role = env::var("AUTH_CLOSURE_RUNTIME_ROLE").expect("isolated runtime role");
    assert!(
        runtime_role.starts_with("aa_rbac_closure_")
            && runtime_role
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    );
    sqlx::query(&format!(
        "REVOKE SELECT ON TABLE public.owner_assignment FROM {runtime_role}"
    ))
    .execute(&pools.setup)
    .await
    .expect("restrict isolated authority lookup");
    let failed_lookup =
        evaluate_global_policy(&state, &owner_token, Permission::AccessAdministrativePanel).await;
    sqlx::query(&format!(
        "GRANT SELECT ON TABLE public.owner_assignment TO {runtime_role}"
    ))
    .execute(&pools.setup)
    .await
    .expect("restore isolated authority lookup");
    assert!(failed_lookup.is_err(), "authority lookup failure must deny");
    assert!(
        evaluate_global_policy(&state, &owner_token, Permission::AccessAdministrativePanel)
            .await
            .unwrap()
    );
    state.db.close().await;
    assert!(
        evaluate_global_policy(&state, &owner_token, Permission::AccessAdministrativePanel)
            .await
            .is_err()
    );
    pools.setup.close().await;
}

#[tokio::test]
#[ignore = "requires explicitly authorized isolated PostgreSQL identities and database"]
async fn real_postgres_session_and_audit_projection_contracts() {
    let pools = isolated_pools().await;

    let existing_accounts: i64 = sqlx::query_scalar("SELECT count(*) FROM public.users")
        .fetch_one(&pools.setup)
        .await
        .expect("verify isolated projection fixture starts empty");
    let existing_sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM public.sessions")
        .fetch_one(&pools.setup)
        .await
        .expect("verify isolated projection sessions start empty");
    let existing_audit_events: i64 =
        sqlx::query_scalar("SELECT count(*) FROM public.administrative_audit_events")
            .fetch_one(&pools.setup)
            .await
            .expect("verify isolated projection audit starts empty");
    let existing_owner_assignments: i64 =
        sqlx::query_scalar("SELECT count(*) FROM public.owner_assignment")
            .fetch_one(&pools.setup)
            .await
            .expect("verify isolated projection owner assignment starts empty");
    assert_eq!(
        existing_accounts, 0,
        "projection fixture requires a fresh database"
    );
    assert_eq!(
        existing_sessions, 0,
        "projection fixture requires no existing sessions"
    );
    assert_eq!(
        existing_audit_events, 0,
        "projection fixture requires no existing audit rows"
    );
    assert_eq!(
        existing_owner_assignments, 0,
        "projection fixture requires an unprovisioned isolated Owner"
    );

    let config = AppConfig {
        jwt_access_secret: "isolated-rbac-projection-jwt-secret".into(),
        email_provider: "disabled".into(),
        google_oauth_enabled: false,
        turnstile_enabled: false,
        ..AppConfig::default()
    };
    let state = AppState::new(
        config,
        pools.runtime.clone(),
        None,
        reqwest::Client::new(),
        DynEmailSender::Disabled,
    );

    let owner = synthetic_user(&pools.setup, "user", "active", true, true).await;
    let admin = synthetic_user(&pools.setup, "admin", "active", true, true).await;
    let admin_peer = synthetic_user(&pools.setup, "admin", "active", true, true).await;
    let support = synthetic_user(&pools.setup, "support", "active", true, true).await;
    let support_peer = synthetic_user(&pools.setup, "support", "active", true, true).await;
    let user = synthetic_user(&pools.setup, "user", "active", true, true).await;
    let target_user = synthetic_user(&pools.setup, "user", "active", true, true).await;

    let owner_session = synthetic_assured_session(&pools.setup, owner, "password").await;
    let admin_session = synthetic_assured_session(&pools.setup, admin, "password").await;
    let admin_peer_session = synthetic_assured_session(&pools.setup, admin_peer, "password").await;
    let support_session = synthetic_assured_session(&pools.setup, support, "password").await;
    let support_peer_session =
        synthetic_assured_session(&pools.setup, support_peer, "password").await;
    let user_session = synthetic_assured_session(&pools.setup, user, "password").await;
    assign_synthetic_owner(&pools.setup, owner).await;
    let owner_provision_event_id: Uuid =
        sqlx::query_scalar("SELECT audit_event_id FROM public.owner_assignment WHERE user_id = $1")
            .bind(owner)
            .fetch_one(&pools.setup)
            .await
            .expect("find isolated Owner provisioning audit event");

    let owner_token = encode_access_token(&state.jwt_access_secret, owner, owner_session, 3600)
        .expect("sign isolated Owner projection token");
    let admin_token = encode_access_token(&state.jwt_access_secret, admin, admin_session, 3600)
        .expect("sign isolated Admin projection token");
    let support_token =
        encode_access_token(&state.jwt_access_secret, support, support_session, 3600)
            .expect("sign isolated Support projection token");
    let user_token = encode_access_token(&state.jwt_access_secret, user, user_session, 3600)
        .expect("sign isolated User projection token");

    let marker = Uuid::new_v4().simple().to_string();
    let raw_user_agent_marker = format!("projection-raw-user-agent-{marker}");
    let proof_secret_marker = format!("projection-proof-secret-{marker}");
    let token_hash_marker = format!("projection-refresh-token-hash-{marker}");
    let ip_marker = "198.51.100.42";
    let fixture_now = Utc::now();
    let target_session_fixtures = [
        (
            format!(
                "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) Mobile Safari/604.1 {raw_user_agent_marker} {proof_secret_marker}"
            ),
            10_i64,
            false,
            false,
        ),
        (
            format!(
                "Mozilla/5.0 (X11; Linux x86_64) Firefox/128 {raw_user_agent_marker}-revoked"
            ),
            20_i64,
            true,
            true,
        ),
        (
            format!("Mozilla/5.0 (iPad; CPU OS 17_0 like Mac OS X) {raw_user_agent_marker}-expired"),
            15_i64,
            false,
            true,
        ),
    ];
    let mut target_session_ids = Vec::new();
    for (user_agent, age_seconds, revoked, expired) in target_session_fixtures {
        let session_id = synthetic_session(&pools.setup, target_user).await;
        let created_at = fixture_now - ChronoDuration::seconds(age_seconds);
        let last_seen_at = Some(fixture_now - ChronoDuration::seconds(2));
        let expires_at = if expired {
            fixture_now - ChronoDuration::minutes(1)
        } else {
            fixture_now + ChronoDuration::hours(1)
        };
        let revoked_at = revoked.then_some(fixture_now - ChronoDuration::seconds(1));
        sqlx::query(
            "UPDATE public.sessions \
             SET user_agent = $2, ip_address = $3::inet, created_at = $4, \
                 last_seen_at = $5, expires_at = $6, revoked_at = $7 \
             WHERE id = $1",
        )
        .bind(session_id)
        .bind(user_agent)
        .bind(ip_marker)
        .bind(created_at)
        .bind(last_seen_at)
        .bind(expires_at)
        .bind(revoked_at)
        .execute(&pools.setup)
        .await
        .expect("prepare isolated session projection row");
        target_session_ids.push(session_id);
    }
    sqlx::query(
        "INSERT INTO public.refresh_tokens \
         (session_id, token_hash, token_family_id, expires_at) \
         VALUES ($1, $2, $3, $4)",
    )
    .bind(target_session_ids[0])
    .bind(&token_hash_marker)
    .bind(Uuid::new_v4())
    .bind(fixture_now + ChronoDuration::hours(1))
    .execute(&pools.setup)
    .await
    .expect("insert isolated refresh-token hash marker");

    let support_first_page = list_session_projection(&state, &support_token, target_user, 1, 0)
        .await
        .expect("read Support page one from the runtime pool")
        .expect("Support may view an eligible ordinary User target");
    let support_second_page = list_session_projection(&state, &support_token, target_user, 1, 1)
        .await
        .expect("read Support page two from the runtime pool")
        .expect("Support may continue paging an eligible ordinary User target");
    let support_after_last_page =
        list_session_projection(&state, &support_token, target_user, 1, 2)
            .await
            .expect("read the page after eligible Support sessions")
            .expect("Support may query beyond the final eligible target session");
    assert_eq!(support_first_page.items.len(), 1);
    assert_eq!(support_first_page.limit, 1);
    assert_eq!(support_first_page.offset, 0);
    assert!(support_first_page.has_more);
    assert_eq!(support_second_page.items.len(), 1);
    assert_eq!(support_second_page.offset, 1);
    assert!(!support_second_page.has_more);
    assert!(support_after_last_page.items.is_empty());
    assert_eq!(support_after_last_page.offset, 2);
    assert!(!support_after_last_page.has_more);

    let first_page_json = serde_json::to_value(&support_first_page)
        .expect("serialize Support active session projection page");
    let second_page_json = serde_json::to_value(&support_second_page)
        .expect("serialize Support revoked session projection page");
    assert_eq!(first_page_json["items"][0]["device_category"], "mobile");
    assert_eq!(first_page_json["items"][0]["state"], "active");
    assert_eq!(second_page_json["items"][0]["device_category"], "desktop");
    assert_eq!(second_page_json["items"][0]["state"], "revoked");

    let capped_page = list_session_projection(&state, &support_token, target_user, 500, -5)
        .await
        .expect("read bounded Support session page")
        .expect("Support may read an eligible ordinary User target");
    assert_eq!(capped_page.limit, 50);
    assert_eq!(capped_page.offset, 0);
    assert_eq!(capped_page.items.len(), 2);
    assert!(!capped_page.has_more);

    let owner_admin_sessions = list_session_projection(&state, &owner_token, admin, 10, 0)
        .await
        .expect("read Owner session projection for an authorized Admin target")
        .expect("Owner may view an eligible Admin target");
    let admin_support_sessions = list_session_projection(&state, &admin_token, support, 10, 0)
        .await
        .expect("read Admin session projection for an authorized Support target")
        .expect("Admin may view an eligible Support target");
    assert_eq!(owner_admin_sessions.items.len(), 1);
    assert_eq!(admin_support_sessions.items.len(), 1);

    for (token, target_id) in [
        (owner_token.as_str(), owner),
        (admin_token.as_str(), admin),
        (admin_token.as_str(), admin_peer),
        (admin_token.as_str(), owner),
        (support_token.as_str(), support),
        (support_token.as_str(), support_peer),
        (support_token.as_str(), admin),
        (support_token.as_str(), owner),
        (user_token.as_str(), user),
        (user_token.as_str(), target_user),
    ] {
        assert!(
            list_session_projection(&state, token, target_id, 10, 0)
                .await
                .expect("evaluate prohibited session projection")
                .is_none(),
            "session projection unexpectedly permitted target {target_id}"
        );
    }

    let session_pages = [
        first_page_json,
        second_page_json,
        serde_json::to_value(&capped_page).expect("serialize bounded Support session projection"),
        serde_json::to_value(&owner_admin_sessions).expect("serialize Owner session projection"),
        serde_json::to_value(&admin_support_sessions).expect("serialize Admin session projection"),
    ];
    let serialized_sessions = serde_json::to_string(&session_pages)
        .expect("serialize all cross-account session projection pages");
    for page in &session_pages {
        for item in page["items"].as_array().expect("projection page items") {
            let object = item.as_object().expect("session projection item object");
            for forbidden in [
                "id",
                "session_id",
                "user_id",
                "ip_address",
                "user_agent",
                "revoked_at",
                "access_token",
                "refresh_token",
                "token",
                "token_hash",
                "refresh_token_hash",
                "password_hash",
                "totp_secret",
                "proof_secret",
                "credentials",
            ] {
                assert!(
                    !object.contains_key(forbidden),
                    "session projection disclosed field {forbidden}"
                );
            }
        }
    }
    for marker in [
        raw_user_agent_marker.as_str(),
        proof_secret_marker.as_str(),
        token_hash_marker.as_str(),
        ip_marker,
    ] {
        assert!(
            !serialized_sessions.contains(marker),
            "session projection disclosed marker {marker}"
        );
    }
    for session_id in [
        owner_session,
        admin_session,
        admin_peer_session,
        support_session,
        support_peer_session,
        user_session,
    ]
    .into_iter()
    .chain(target_session_ids.iter().copied())
    {
        assert!(!serialized_sessions.contains(session_id.to_string().as_str()));
    }
    assert!(!serialized_sessions.contains(target_user.to_string().as_str()));
    for access_token in [
        owner_token.as_str(),
        admin_token.as_str(),
        support_token.as_str(),
        user_token.as_str(),
    ] {
        assert!(!serialized_sessions.contains(access_token));
    }

    let audit_fixtures = [
        (
            admin,
            admin_session,
            owner,
            "admin",
            "sessions_revoked",
            "protected_owner",
        ),
        (
            support,
            support_session,
            admin_peer,
            "support",
            "administrative_recovery_dispatched",
            "unauthorized",
        ),
        (
            owner,
            owner_session,
            target_user,
            "owner",
            "user_suspended",
            "invalid_state",
        ),
    ];
    let mut audit_fixture_ids = Vec::new();
    let audit_now = Utc::now();
    for (index, (actor_id, actor_session_id, target_id, actor_role, action, reason)) in
        audit_fixtures.into_iter().enumerate()
    {
        let event_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO public.administrative_audit_events \
             (event_id, happened_at, actor_kind, actor_user_id, actor_session_id, \
              actor_effective_role, target_user_id, action, outcome, reason, correlation_id) \
             VALUES ($1, $2, 'user', $3, $4, $5, $6, $7, 'denied', $8, $9)",
        )
        .bind(event_id)
        .bind(audit_now + ChronoDuration::seconds(10 - index as i64))
        .bind(actor_id)
        .bind(actor_session_id)
        .bind(actor_role)
        .bind(target_id)
        .bind(action)
        .bind(reason)
        .bind(Uuid::new_v4())
        .execute(&pools.setup)
        .await
        .expect("insert isolated minimized audit projection fixture");
        audit_fixture_ids.push((event_id, actor_id, target_id, actor_session_id));
    }

    let fixture_audit_event_ids = audit_fixture_ids
        .iter()
        .map(|(event_id, _, _, _)| *event_id)
        .collect::<Vec<_>>();
    let expected_owner_audit_event_ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT event_id FROM public.administrative_audit_events \
         WHERE event_id = ANY($1::uuid[]) OR event_id = $2 \
         ORDER BY happened_at DESC, event_id DESC",
    )
    .bind(fixture_audit_event_ids)
    .bind(owner_provision_event_id)
    .fetch_all(&pools.setup)
    .await
    .expect("read ordered isolated audit event fixture IDs");
    assert_eq!(expected_owner_audit_event_ids.len(), 4);

    let owner_audit_first = list_administrative_audit_projection(&state, &owner_token, 2, 0)
        .await
        .expect("read first Owner audit projection page from runtime pool")
        .expect("Owner may view administrative audit");
    let owner_audit_second = list_administrative_audit_projection(&state, &owner_token, 2, 2)
        .await
        .expect("read second Owner audit projection page from runtime pool")
        .expect("Owner may continue paging administrative audit");
    let admin_audit_first = list_administrative_audit_projection(&state, &admin_token, 3, 0)
        .await
        .expect("read Admin audit projection page from runtime pool")
        .expect("Admin may view administrative audit");
    assert_eq!(owner_audit_first.items.len(), 2);
    assert_eq!(owner_audit_first.limit, 2);
    assert!(owner_audit_first.has_more);
    assert_eq!(owner_audit_second.items.len(), 2);
    assert!(!owner_audit_second.has_more);
    assert_eq!(admin_audit_first.items.len(), 3);
    assert!(admin_audit_first.has_more);

    let owner_audit_items: Vec<_> = owner_audit_first
        .items
        .iter()
        .chain(owner_audit_second.items.iter())
        .collect();
    assert_eq!(
        owner_audit_items.len(),
        4,
        "fixture includes owner provision plus three audit rows"
    );
    let projected_owner_audit_event_ids = owner_audit_items
        .iter()
        .map(|event| event.event_id)
        .collect::<Vec<_>>();
    assert_eq!(
        projected_owner_audit_event_ids,
        expected_owner_audit_event_ids
    );
    assert_eq!(
        admin_audit_first
            .items
            .iter()
            .map(|event| event.event_id)
            .collect::<Vec<_>>(),
        expected_owner_audit_event_ids[..3].to_vec()
    );
    for (event_id, actor_id, target_id, _) in &audit_fixture_ids {
        let event = owner_audit_items
            .iter()
            .find(|event| event.event_id == *event_id)
            .expect("audit projection retains each fixture event");
        assert_eq!(event.actor_user_id, Some(*actor_id));
        assert_eq!(event.target_user_id, *target_id);
    }
    assert!(
        list_administrative_audit_projection(&state, &support_token, 10, 0)
            .await
            .expect("evaluate Support audit denial")
            .is_none()
    );
    assert!(
        list_administrative_audit_projection(&state, &user_token, 10, 0)
            .await
            .expect("evaluate User audit denial")
            .is_none()
    );

    let runtime_database_identity: String = sqlx::query_scalar("SELECT SESSION_USER")
        .fetch_one(&pools.runtime)
        .await
        .expect("read isolated runtime identity for disclosure assertion");
    let audit_pages = [
        serde_json::to_value(&owner_audit_first).expect("serialize first Owner audit page"),
        serde_json::to_value(&owner_audit_second).expect("serialize second Owner audit page"),
        serde_json::to_value(&admin_audit_first).expect("serialize Admin audit page"),
    ];
    let serialized_audit =
        serde_json::to_string(&audit_pages).expect("serialize all administrative audit pages");
    for page in &audit_pages {
        for item in page["items"]
            .as_array()
            .expect("audit projection page items")
        {
            let object = item.as_object().expect("audit projection item object");
            for forbidden in [
                "actor_session_id",
                "session_id",
                "target_session_id",
                "metadata",
                "database_session_user",
                "access_token",
                "refresh_token",
                "token",
                "token_hash",
                "refresh_token_hash",
                "password_hash",
                "proof_secret",
                "credentials",
                "totp_secret",
            ] {
                assert!(
                    !object.contains_key(forbidden),
                    "audit projection disclosed field {forbidden}"
                );
            }
        }
    }
    assert!(!serialized_audit.contains(runtime_database_identity.as_str()));
    for access_token in [
        owner_token.as_str(),
        admin_token.as_str(),
        support_token.as_str(),
        user_token.as_str(),
    ] {
        assert!(!serialized_audit.contains(access_token));
    }
    for (_, _, _, actor_session_id) in audit_fixture_ids {
        assert!(!serialized_audit.contains(actor_session_id.to_string().as_str()));
    }
    assert!(!serialized_audit.contains(token_hash_marker.as_str()));
    assert!(serialized_audit.contains(owner.to_string().as_str()));
    assert!(serialized_audit.contains(admin.to_string().as_str()));
    assert!(serialized_audit.contains(target_user.to_string().as_str()));

    pools.runtime.close().await;
    pools.setup.close().await;
}

#[tokio::test]
#[ignore = "requires explicitly authorized isolated PostgreSQL identities and database"]
async fn real_postgres_security_events_endpoint_excludes_administrative_audit() {
    let pools = isolated_pools().await;
    let existing_accounts: i64 = sqlx::query_scalar("SELECT count(*) FROM public.users")
        .fetch_one(&pools.setup)
        .await
        .expect("verify isolated security-event fixture starts empty");
    let existing_sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM public.sessions")
        .fetch_one(&pools.setup)
        .await
        .expect("verify isolated security-event sessions start empty");
    let existing_security_events: i64 =
        sqlx::query_scalar("SELECT count(*) FROM public.security_events")
            .fetch_one(&pools.setup)
            .await
            .expect("verify isolated ordinary security-event table starts empty");
    let existing_audit_events: i64 =
        sqlx::query_scalar("SELECT count(*) FROM public.administrative_audit_events")
            .fetch_one(&pools.setup)
            .await
            .expect("verify isolated administrative audit starts empty");
    assert_eq!(existing_accounts, 0, "fixture requires a fresh database");
    assert_eq!(
        existing_sessions, 0,
        "fixture requires no existing sessions"
    );
    assert_eq!(existing_security_events, 0);
    assert_eq!(existing_audit_events, 0);

    let config = AppConfig {
        jwt_access_secret: "isolated-security-events-jwt-secret".into(),
        email_provider: "disabled".into(),
        google_oauth_enabled: false,
        turnstile_enabled: false,
        ..AppConfig::default()
    };
    let state = AppState::new(
        config,
        pools.runtime.clone(),
        None,
        reqwest::Client::new(),
        DynEmailSender::Disabled,
    );
    let user_id = synthetic_user(&pools.setup, "user", "active", true, true).await;
    let session_id = synthetic_session(&pools.setup, user_id).await;
    let token = encode_access_token(&state.jwt_access_secret, user_id, session_id, 3600)
        .expect("sign isolated live-user security-event token");

    let ordinary_event_id = Uuid::new_v4();
    let ordinary_marker = format!("ordinary-security-event-{}", Uuid::new_v4().simple());
    sqlx::query(
        "INSERT INTO public.security_events \
         (id, user_id, session_id, event_type, metadata) \
         VALUES ($1, $2, $3, 'auth.login.success', $4)",
    )
    .bind(ordinary_event_id)
    .bind(user_id)
    .bind(session_id)
    .bind(serde_json::json!({"marker": ordinary_marker.clone()}))
    .execute(&pools.setup)
    .await
    .expect("insert ordinary user-scoped security event");

    let administrative_action = "sessions_revoked";
    let administrative_event_id: Uuid = sqlx::query_scalar(
        "INSERT INTO public.administrative_audit_events \
         (actor_kind, actor_user_id, actor_session_id, actor_effective_role, target_user_id, \
          action, outcome, reason, correlation_id, metadata) \
         VALUES ('user', $1, $2, 'user', $1, $3, 'denied', 'unauthorized', $4, '{}'::jsonb) \
         RETURNING event_id",
    )
    .bind(user_id)
    .bind(session_id)
    .bind(administrative_action)
    .bind(Uuid::new_v4())
    .fetch_one(&pools.setup)
    .await
    .expect("insert administrative audit event targeted to the same user");

    let mut request = Request::builder()
        .method("GET")
        .uri("/auth/security-events")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .expect("build authenticated security-events request");
    request.extensions_mut().insert(ConnectInfo(
        "127.0.0.1:43100"
            .parse::<SocketAddr>()
            .expect("synthetic client address"),
    ));
    let response = build_app(state)
        .oneshot(request)
        .await
        .expect("invoke authenticated security-events route");
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("read security-events response");
    let json: serde_json::Value =
        serde_json::from_slice(&body).expect("parse security-events JSON response");
    let events = json["data"]["events"]
        .as_array()
        .expect("security-events response contains events");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["id"], ordinary_event_id.to_string());
    assert_eq!(events[0]["event_type"], "auth.login.success");
    assert_eq!(events[0]["metadata"]["marker"], ordinary_marker);
    let serialized_events =
        serde_json::to_string(events).expect("serialize returned ordinary security events");
    assert!(!serialized_events.contains(administrative_event_id.to_string().as_str()));
    assert!(!serialized_events.contains(administrative_action));

    pools.runtime.close().await;
    pools.setup.close().await;
}

#[tokio::test]
#[ignore = "requires explicitly authorized isolated PostgreSQL identities and database"]
async fn real_postgres_audit_snapshot_survives_supported_session_revocation() {
    let pools = isolated_pools().await;
    let existing_accounts: i64 = sqlx::query_scalar("SELECT count(*) FROM public.users")
        .fetch_one(&pools.setup)
        .await
        .expect("verify the audit lifecycle fixture starts empty");
    assert_eq!(existing_accounts, 0, "fixture requires a fresh database");

    let config = AppConfig {
        jwt_access_secret: "isolated-audit-lifecycle-jwt-secret".into(),
        email_provider: "disabled".into(),
        google_oauth_enabled: false,
        turnstile_enabled: false,
        ..AppConfig::default()
    };
    let state = AppState::new(
        config,
        pools.runtime.clone(),
        None,
        reqwest::Client::new(),
        DynEmailSender::Disabled,
    );
    let actor = synthetic_user(&pools.setup, "admin", "active", true, true).await;
    let target = synthetic_user(&pools.setup, "user", "active", true, false).await;
    let actor_session = synthetic_session(&pools.setup, actor).await;
    let current_session = synthetic_session(&pools.setup, actor).await;
    let token = encode_access_token(&state.jwt_access_secret, actor, current_session, 3600)
        .expect("sign the synthetic live actor session token");
    let correlation_id = Uuid::new_v4();

    let mut effect = pools.runtime.begin().await.unwrap();
    let changed_target: Uuid = sqlx::query_scalar(
        "UPDATE public.users SET role='support' WHERE id=$1 AND role='user' RETURNING id",
    )
    .bind(target)
    .fetch_one(&mut *effect)
    .await
    .expect("apply the isolated protected role effect");
    assert_eq!(changed_target, target);
    let event_id: Uuid = sqlx::query_scalar(
        "INSERT INTO public.administrative_audit_events \
         (actor_kind,actor_user_id,actor_session_id,target_user_id,action,outcome,reason, \
          before_role,after_role,correlation_id,actor_effective_role) \
         VALUES ('user',$1,$2,$3,'role_changed','success','role_assignment', \
                 'user','support',$4,'admin') RETURNING event_id",
    )
    .bind(actor)
    .bind(actor_session)
    .bind(target)
    .bind(correlation_id)
    .fetch_one(&mut *effect)
    .await
    .expect("persist the protected role effect audit");
    effect
        .commit()
        .await
        .expect("commit the protected role effect and audit together");

    let mut request = Request::builder()
        .method("DELETE")
        .uri(format!("/auth/sessions/{actor_session}"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .expect("build the authenticated session-revocation request");
    request.extensions_mut().insert(ConnectInfo(
        "127.0.0.1:43101"
            .parse::<SocketAddr>()
            .expect("synthetic client address"),
    ));
    let response = build_app(state)
        .oneshot(request)
        .await
        .expect("invoke the supported session-revocation route");
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("read the session-revocation response");
    let json: serde_json::Value =
        serde_json::from_slice(&body).expect("parse the session-revocation JSON response");
    assert_eq!(json["data"]["revoked"], true);

    let lifecycle_state: (bool, i64, Option<Uuid>) = sqlx::query_as(
        "SELECT s.revoked_at IS NOT NULL, \
                (SELECT count(*) FROM public.security_events e \
                 WHERE e.user_id=$2 AND e.session_id=$1 \
                   AND e.event_type='auth.session.revoked'), \
                (SELECT e.actor_session_id FROM public.administrative_audit_events e \
                 WHERE e.event_id=$3)
         FROM public.sessions s WHERE s.id=$1 AND s.user_id=$2",
    )
    .bind(actor_session)
    .bind(actor)
    .bind(event_id)
    .fetch_one(&pools.setup)
    .await
    .expect("read committed lifecycle and audit state");
    assert_eq!(lifecycle_state, (true, 1, Some(actor_session)));

    let snapshot: (
        Option<Uuid>,
        Option<Uuid>,
        Option<Uuid>,
        String,
        String,
        String,
        Option<String>,
        Option<String>,
        Uuid,
        Option<String>,
    ) = sqlx::query_as(
        "SELECT actor_user_id,actor_session_id,target_user_id,action,outcome,reason, \
                before_role,after_role,correlation_id,actor_effective_role \
         FROM public.administrative_audit_events WHERE event_id=$1",
    )
    .bind(event_id)
    .fetch_one(&pools.setup)
    .await
    .expect("read immutable audit snapshot after supported session revocation");
    assert_eq!(
        snapshot,
        (
            Some(actor),
            Some(actor_session),
            Some(target),
            "role_changed".into(),
            "success".into(),
            "role_assignment".into(),
            Some("user".into()),
            Some("support".into()),
            correlation_id,
            Some("admin".into()),
        )
    );

    pools.runtime.close().await;
    pools.setup.close().await;
}

#[tokio::test]
#[ignore = "requires explicitly authorized isolated PostgreSQL identities and database"]
async fn real_refresh_rejects_invalid_expired_revoked_and_reused_tokens() {
    let pools = isolated_pools().await;
    let config = AppConfig {
        jwt_access_secret: "isolated-refresh-lifecycle-jwt-secret".into(),
        email_provider: "disabled".into(),
        google_oauth_enabled: false,
        turnstile_enabled: false,
        ..AppConfig::default()
    };
    let state = AppState::new(
        config.clone(),
        pools.runtime.clone(),
        None,
        reqwest::Client::new(),
        DynEmailSender::Disabled,
    );
    let actor = synthetic_user(&pools.setup, "user", "active", true, false).await;

    let unknown_session = synthetic_session(&pools.setup, actor).await;
    let unknown_token = tokens::generate_refresh_token();
    let unknown_count_before = refresh_token_count(&pools.setup).await;
    let unknown_session_before = refresh_session_state(&pools.setup, unknown_session).await;
    let unknown_result = auth_service::refresh(
        &state,
        RefreshRequest {
            refresh_token: unknown_token,
        },
        None,
        None,
    )
    .await;
    assert!(matches!(unknown_result, Err(AppError::Authentication(_))));
    assert_eq!(
        refresh_token_count(&pools.setup).await,
        unknown_count_before
    );
    assert_eq!(
        refresh_session_state(&pools.setup, unknown_session).await,
        unknown_session_before
    );

    let expired_token_session = synthetic_session(&pools.setup, actor).await;
    let expired_token = tokens::generate_refresh_token();
    let expired_token_family = Uuid::new_v4();
    insert_refresh_token_fixture(
        &pools.setup,
        expired_token_session,
        expired_token_family,
        &expired_token,
        Utc::now() - ChronoDuration::minutes(1),
        None,
    )
    .await;
    let expired_token_state_before =
        refresh_token_fixture_state(&pools.setup, &expired_token).await;
    let expired_token_count_before = refresh_token_count(&pools.setup).await;
    let expired_token_result = auth_service::refresh(
        &state,
        RefreshRequest {
            refresh_token: expired_token.clone(),
        },
        None,
        None,
    )
    .await;
    assert!(matches!(
        expired_token_result,
        Err(AppError::Authentication(_))
    ));
    assert_eq!(
        refresh_token_fixture_state(&pools.setup, &expired_token).await,
        expired_token_state_before
    );
    assert_eq!(
        refresh_token_count(&pools.setup).await,
        expired_token_count_before
    );
    assert_eq!(
        refresh_session_state(&pools.setup, expired_token_session).await,
        (true, true)
    );

    let expired_session = synthetic_session(&pools.setup, actor).await;
    sqlx::query(
        "UPDATE public.sessions SET expires_at = NOW() - INTERVAL '1 minute' WHERE id = $1",
    )
    .bind(expired_session)
    .execute(&pools.setup)
    .await
    .expect("expire isolated session for refresh rejection");
    let token_for_expired_session = tokens::generate_refresh_token();
    let expired_session_family = Uuid::new_v4();
    insert_refresh_token_fixture(
        &pools.setup,
        expired_session,
        expired_session_family,
        &token_for_expired_session,
        Utc::now() + ChronoDuration::hours(1),
        None,
    )
    .await;
    let expired_session_token_state_before =
        refresh_token_fixture_state(&pools.setup, &token_for_expired_session).await;
    let expired_session_count_before = refresh_token_count(&pools.setup).await;
    let expired_session_state_before = refresh_session_state(&pools.setup, expired_session).await;
    assert_eq!(expired_session_state_before, (false, true));
    let expired_session_result = auth_service::refresh(
        &state,
        RefreshRequest {
            refresh_token: token_for_expired_session.clone(),
        },
        None,
        None,
    )
    .await;
    assert!(matches!(
        expired_session_result,
        Err(AppError::Authentication(_))
    ));
    assert_eq!(
        refresh_token_fixture_state(&pools.setup, &token_for_expired_session).await,
        expired_session_token_state_before
    );
    assert_eq!(
        refresh_token_count(&pools.setup).await,
        expired_session_count_before
    );
    assert_eq!(
        refresh_session_state(&pools.setup, expired_session).await,
        expired_session_state_before
    );

    let revoked_session = synthetic_session(&pools.setup, actor).await;
    sqlx::query("UPDATE public.sessions SET revoked_at = NOW() WHERE id = $1")
        .bind(revoked_session)
        .execute(&pools.setup)
        .await
        .expect("revoke isolated session for refresh rejection");
    let token_for_revoked_session = tokens::generate_refresh_token();
    let revoked_session_family = Uuid::new_v4();
    insert_refresh_token_fixture(
        &pools.setup,
        revoked_session,
        revoked_session_family,
        &token_for_revoked_session,
        Utc::now() + ChronoDuration::hours(1),
        None,
    )
    .await;
    let revoked_session_token_state_before =
        refresh_token_fixture_state(&pools.setup, &token_for_revoked_session).await;
    let revoked_session_count_before = refresh_token_count(&pools.setup).await;
    let revoked_session_state_before = refresh_session_state(&pools.setup, revoked_session).await;
    assert_eq!(revoked_session_state_before, (true, false));
    let revoked_session_result = auth_service::refresh(
        &state,
        RefreshRequest {
            refresh_token: token_for_revoked_session.clone(),
        },
        None,
        None,
    )
    .await;
    assert!(matches!(
        revoked_session_result,
        Err(AppError::Authentication(_))
    ));
    assert_eq!(
        refresh_token_fixture_state(&pools.setup, &token_for_revoked_session).await,
        revoked_session_token_state_before
    );
    assert_eq!(
        refresh_token_count(&pools.setup).await,
        revoked_session_count_before
    );
    assert_eq!(
        refresh_session_state(&pools.setup, revoked_session).await,
        revoked_session_state_before
    );

    let revoked_token_session = synthetic_session(&pools.setup, actor).await;
    let revoked_token_family = Uuid::new_v4();
    let revoked_token = tokens::generate_refresh_token();
    let sibling_token = tokens::generate_refresh_token();
    insert_refresh_token_fixture(
        &pools.setup,
        revoked_token_session,
        revoked_token_family,
        &revoked_token,
        Utc::now() + ChronoDuration::hours(1),
        Some(Utc::now()),
    )
    .await;
    insert_refresh_token_fixture(
        &pools.setup,
        revoked_token_session,
        revoked_token_family,
        &sibling_token,
        Utc::now() + ChronoDuration::hours(1),
        None,
    )
    .await;
    let revoked_token_count_before = refresh_token_count(&pools.setup).await;
    let revoked_token_result = auth_service::refresh(
        &state,
        RefreshRequest {
            refresh_token: revoked_token.clone(),
        },
        None,
        None,
    )
    .await;
    assert!(matches!(
        revoked_token_result,
        Err(AppError::Authentication(_))
    ));
    assert_eq!(
        refresh_token_count(&pools.setup).await,
        revoked_token_count_before
    );
    assert_eq!(
        refresh_token_fixture_state(&pools.setup, &revoked_token).await,
        (
            revoked_token_session,
            revoked_token_family,
            false,
            true,
            true,
            true,
        )
    );
    assert_eq!(
        refresh_token_fixture_state(&pools.setup, &sibling_token).await,
        (
            revoked_token_session,
            revoked_token_family,
            false,
            true,
            false,
            true,
        )
    );
    assert_eq!(
        refresh_session_state(&pools.setup, revoked_token_session).await,
        (true, false)
    );

    let rotation_session = synthetic_session(&pools.setup, actor).await;
    let rotation_family = Uuid::new_v4();
    let original_token = tokens::generate_refresh_token();
    insert_refresh_token_fixture(
        &pools.setup,
        rotation_session,
        rotation_family,
        &original_token,
        Utc::now() + ChronoDuration::hours(1),
        None,
    )
    .await;
    let rotation_count_before = refresh_token_count(&pools.setup).await;
    let rotated = auth_service::refresh(
        &state,
        RefreshRequest {
            refresh_token: original_token.clone(),
        },
        None,
        None,
    )
    .await
    .expect("rotate isolated valid refresh token");
    let rotated_claims = decode_access_token(&rotated.access_token, &state.jwt_access_secret)
        .expect("decode access token from isolated refresh");
    assert_eq!(rotated_claims.sid, rotation_session);
    let original_hash = tokens::hash_refresh_token(&original_token);
    assert_eq!(
        refresh_token_fixture_state(&pools.setup, &original_token).await,
        (rotation_session, rotation_family, true, false, false, true,)
    );
    let replacement_hash = tokens::hash_refresh_token(&rotated.refresh_token);
    let replacement_state: (Uuid, Uuid, bool, bool, bool, bool, bool) = sqlx::query_as(
        "SELECT session_id, token_family_id, previous_token_hash IS NOT DISTINCT FROM $2, \
         used_at IS NULL, revoked_at IS NULL, reuse_detected_at IS NULL, expires_at > NOW() \
         FROM public.refresh_tokens WHERE token_hash = $1",
    )
    .bind(&replacement_hash)
    .bind(&original_hash)
    .fetch_one(&pools.setup)
    .await
    .expect("read rotated refresh-token lineage");
    assert_eq!(
        replacement_state,
        (
            rotation_session,
            rotation_family,
            true,
            true,
            true,
            true,
            true
        )
    );
    assert_eq!(
        refresh_token_count(&pools.setup).await,
        rotation_count_before + 1
    );

    let replay_result = auth_service::refresh(
        &state,
        RefreshRequest {
            refresh_token: original_token.clone(),
        },
        None,
        None,
    )
    .await;
    assert!(matches!(replay_result, Err(AppError::Authentication(_))));
    assert_eq!(
        refresh_token_count(&pools.setup).await,
        rotation_count_before + 1
    );
    assert_eq!(
        refresh_token_fixture_state(&pools.setup, &original_token).await,
        (rotation_session, rotation_family, true, true, true, true,)
    );
    assert_eq!(
        refresh_token_fixture_state(&pools.setup, &rotated.refresh_token).await,
        (rotation_session, rotation_family, false, true, false, true,)
    );
    assert_eq!(
        refresh_session_state(&pools.setup, rotation_session).await,
        (true, false)
    );
    let active_family_tokens: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM public.refresh_tokens \
         WHERE session_id = $1 AND token_family_id = $2 AND revoked_at IS NULL",
    )
    .bind(rotation_session)
    .bind(rotation_family)
    .fetch_one(&pools.setup)
    .await
    .expect("count active family tokens after replay revocation");
    assert_eq!(active_family_tokens, 0);

    pools.runtime.close().await;
    pools.setup.close().await;
}
