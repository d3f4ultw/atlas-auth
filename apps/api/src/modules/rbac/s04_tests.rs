#[path = "../../../tests/support/auth_closure.rs"]
mod auth_closure;

use std::{
    future::Future,
    net::SocketAddr,
    sync::atomic::{AtomicU8, Ordering},
    time::Duration,
};

use axum::{
    body::{to_bytes, Body},
    extract::ConnectInfo,
    http::{header, Method, Request, StatusCode},
    Router,
};
use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use sqlx::PgPool;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use totp_rs::Secret;
use tower::ServiceExt;
use uuid::Uuid;

use crate::{
    build_app,
    common::{
        crypto,
        email::{DynEmailSender, Sensitive},
        jwt::encode_access_token,
    },
    config::{AppConfig, SmtpTlsMode},
    modules::two_factor::service::build_totp,
    AppState,
};

const JWT_SECRET: &str = "isolated-s04-http-authorization-secret";
const PASSWORD: &str = "Isolated-S04-Confirmation-Password-42";
const TOTP_KEY: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const OUTBOX_KEY: &str = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

#[derive(Clone)]
struct Actor {
    id: Uuid,
    session_id: Uuid,
    token: String,
    email: String,
    role: String,
    status: String,
    email_verified: bool,
}

struct Fixture {
    setup: PgPool,
    runtime: PgPool,
    state: AppState,
    router: Router,
    totp_secret: Vec<u8>,
    encrypted_totp_secret: String,
    password_hash: String,
    smtp_listener: Option<tokio::net::TcpListener>,
}

impl Fixture {
    async fn new() -> Self {
        assert_eq!(std::env::var("AUTH_CLOSURE_ISOLATED").as_deref(), Ok("1"));
        assert_eq!(std::env::var("RBAC_TEST_ISOLATED").as_deref(), Ok("1"));
        let pools = auth_closure::try_pools(8)
            .await
            .expect("isolated setup and runtime identities are required");
        Self::from_pools(pools.setup, pools.runtime).await
    }

    async fn new_for_case(
        database_name_key: &str,
        database_name_prefix: &str,
        setup_url_key: &str,
        runtime_url_key: &str,
    ) -> Self {
        let pools = auth_closure::pools_for_case(
            database_name_key,
            database_name_prefix,
            setup_url_key,
            runtime_url_key,
        )
        .await;
        let existing_intents: i64 =
            sqlx::query_scalar("SELECT count(*) FROM public.administrative_email_intents")
                .fetch_one(&pools.setup)
                .await
                .expect("check isolated verification lifecycle intent boundary");
        let existing_tokens: i64 =
            sqlx::query_scalar("SELECT count(*) FROM public.email_verification_tokens")
                .fetch_one(&pools.setup)
                .await
                .expect("check isolated verification lifecycle token boundary");
        let existing_recovery_tokens: i64 =
            sqlx::query_scalar("SELECT count(*) FROM public.password_reset_tokens")
                .fetch_one(&pools.setup)
                .await
                .expect("check isolated recovery lifecycle token boundary");
        assert_eq!(existing_intents, 0, "a fresh isolated database is required");
        assert_eq!(existing_tokens, 0, "a fresh isolated database is required");
        assert_eq!(
            existing_recovery_tokens, 0,
            "a fresh isolated database is required"
        );
        Self::from_pools(pools.setup, pools.runtime).await
    }

    async fn from_pools(setup: PgPool, runtime: PgPool) -> Self {
        let owners: i64 = sqlx::query_scalar("SELECT count(*) FROM public.owner_assignment")
            .fetch_one(&setup)
            .await
            .expect("check isolated owner boundary");
        assert_eq!(owners, 0, "a fresh isolated database is required");

        let smtp_listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind private loopback SMTP observation socket");
        let smtp_port = smtp_listener.local_addr().unwrap().port();
        let config = AppConfig {
            jwt_access_secret: JWT_SECRET.into(),
            totp_encryption_key: TOTP_KEY.into(),
            email_outbox_encryption_key: Sensitive::new(OUTBOX_KEY.into()),
            email_provider: "smtp".into(),
            email_from: "no-reply@atlas.test".into(),
            smtp_host: "127.0.0.1".into(),
            smtp_port,
            smtp_user: String::new(),
            smtp_pass: Sensitive::new(String::new()),
            smtp_tls_mode: SmtpTlsMode::None,
            google_oauth_enabled: false,
            turnstile_enabled: false,
            ..AppConfig::default()
        };
        let sender = DynEmailSender::from_config(&config).expect("build loopback SMTP sender");
        let state = AppState::new(
            config,
            runtime.clone(),
            None,
            reqwest::Client::new(),
            sender,
        );
        let router = build_app(state.clone());
        let totp_secret = Secret::default()
            .to_bytes()
            .expect("create synthetic TOTP secret");
        let key = crypto::totp::parse_totp_key_hex(TOTP_KEY).expect("parse test encryption key");
        let encrypted_totp_secret = crypto::totp::encrypt_totp_secret(&key, &totp_secret)
            .expect("encrypt synthetic TOTP secret");
        let password_hash = crypto::hash_password(PASSWORD).expect("hash synthetic password");
        Self {
            setup,
            runtime,
            state,
            router,
            totp_secret,
            encrypted_totp_secret,
            password_hash,
            smtp_listener: Some(smtp_listener),
        }
    }

    async fn actor(&self, role: &str) -> Actor {
        insert_actor(
            &self.setup,
            role,
            &self.password_hash,
            &self.encrypted_totp_secret,
        )
        .await
    }

    async fn owner(&self) -> Actor {
        let owner = self.actor("user").await;
        let audit_id: Uuid = sqlx::query_scalar(
            "INSERT INTO public.administrative_audit_events \
             (actor_kind,target_user_id,action,outcome,reason,before_role,after_role,correlation_id) \
             VALUES ('private_provisioner',$1,'owner_provisioned','success', \
                     'owner_provisioning','user','owner',$2) RETURNING event_id",
        )
        .bind(owner.id)
        .bind(Uuid::new_v4())
        .fetch_one(&self.setup)
        .await
        .expect("insert isolated owner fixture audit");
        sqlx::query("INSERT INTO public.owner_assignment (user_id,audit_event_id) VALUES ($1,$2)")
            .bind(owner.id)
            .bind(audit_id)
            .execute(&self.setup)
            .await
            .expect("insert isolated owner fixture");
        owner
    }

    async fn target(&self, role: &str, status: &str, verified: bool) -> Actor {
        insert_actor_state(
            &self.setup,
            role,
            status,
            verified,
            &self.password_hash,
            &self.encrypted_totp_secret,
        )
        .await
    }

    fn totp_code(&self, actor: &Actor) -> String {
        build_totp(
            &self.totp_secret,
            &self.state.config.totp_issuer,
            &actor.email,
        )
        .expect("build synthetic TOTP verifier")
        .generate_current()
        .expect("generate current synthetic TOTP code")
    }

    async fn confirmation(&self, actor: &Actor, target: &Actor, action: &str) -> Value {
        let body = json!({
            "action": action,
            "target_user_id": target.id,
            "expected_target": expected_target(target),
            "password": PASSWORD,
            "totp_code": self.totp_code(actor),
            "parameters": {}
        });
        let response = self
            .request(
                self.router.clone(),
                Method::POST,
                "/admin/confirmations",
                Some(&actor.token),
                body,
            )
            .await;
        let status = response.status();
        let result = body_json(response).await;
        assert_eq!(status, StatusCode::OK, "confirmation response: {result}");
        let expires_at: DateTime<Utc> = result["data"]["expires_at"]
            .as_str()
            .expect("confirmation expiry")
            .parse()
            .expect("RFC3339 proof expiry");
        let database_now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
            .fetch_one(&self.setup)
            .await
            .expect("read database time for proof expiry");
        assert!(expires_at > database_now);
        assert!(expires_at <= database_now + chrono::Duration::seconds(300));
        result
    }

    async fn request(
        &self,
        router: Router,
        method: Method,
        path: &str,
        token: Option<&str>,
        body: Value,
    ) -> axum::response::Response {
        static NEXT_CLIENT_IP: AtomicU8 = AtomicU8::new(2);
        let client_host = NEXT_CLIENT_IP.fetch_add(1, Ordering::Relaxed);
        let get = method == Method::GET;
        let mut builder = Request::builder().method(method).uri(path);
        let request_body = if get {
            Body::empty()
        } else {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(body.to_string())
        };
        let mut request = builder
            .body(request_body)
            .expect("build isolated HTTP request");
        request
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from((
                [127, 0, 0, client_host],
                41_004,
            ))));
        if let Some(token) = token {
            request.headers_mut().insert(
                header::AUTHORIZATION,
                format!("Bearer {token}")
                    .parse()
                    .expect("valid bearer header"),
            );
        }
        router
            .oneshot(request)
            .await
            .expect("run isolated API router")
    }

    async fn request_raw(
        &self,
        router: Router,
        path: &str,
        token: &str,
        body: String,
    ) -> axum::response::Response {
        static NEXT_CLIENT_IP: AtomicU8 = AtomicU8::new(80);
        let client_host = NEXT_CLIENT_IP.fetch_add(1, Ordering::Relaxed);
        let mut request = Request::post(path)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body))
            .expect("build raw isolated HTTP request");
        request
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from((
                [127, 0, 0, client_host],
                41_005,
            ))));
        request.headers_mut().insert(
            header::AUTHORIZATION,
            format!("Bearer {token}")
                .parse()
                .expect("valid bearer header"),
        );
        router
            .oneshot(request)
            .await
            .expect("run isolated raw API router")
    }

    async fn assert_no_smtp_connection(&mut self) {
        let accepted = tokio::time::timeout(
            Duration::from_millis(75),
            self.smtp_listener
                .as_ref()
                .expect("private SMTP listener retained")
                .accept(),
        )
        .await;
        assert!(
            accepted.is_err(),
            "administrative acceptance must not contact SMTP"
        );
    }
}

#[tokio::test]
#[ignore = "requires explicitly authorized isolated PostgreSQL identities and fresh database"]
async fn s04_http_acceptance_is_atomic_authorized_single_use_and_shared_with_public_reset_budget() {
    let mut fixture = Fixture::new().await;
    let admin = fixture.actor("admin").await;
    let foreign_admin = fixture.actor("admin").await;
    let recovery_target = fixture.target("user", "active", true).await;
    let verification_target = fixture.target("user", "active", false).await;
    let owner = fixture.owner().await;

    for (actor_role, target_role) in [
        ("owner", "admin"),
        ("owner", "support"),
        ("owner", "user"),
        ("admin", "support"),
        ("admin", "user"),
        ("support", "user"),
    ] {
        for action in ["send_password_recovery_email", "resend_email_verification"] {
            let matrix_actor = if actor_role == "owner" {
                owner.clone()
            } else {
                fixture.actor(actor_role).await
            };
            let (target_status, verified) = if action == "send_password_recovery_email" {
                ("active", true)
            } else {
                ("active", false)
            };
            let matrix_target = fixture.target(target_role, target_status, verified).await;
            let proof = fixture
                .confirmation(&matrix_actor, &matrix_target, action)
                .await;
            let proof = proof_input(&proof);
            let path = if action == "send_password_recovery_email" {
                format!("/admin/users/{}/password-recovery", matrix_target.id)
            } else {
                format!("/admin/users/{}/email-verification", matrix_target.id)
            };
            let operation_id = proof["proof_id"].as_str().unwrap();
            let response = fixture
                .request(
                    fixture.router.clone(),
                    Method::POST,
                    &path,
                    Some(&matrix_actor.token),
                    json!({
                        "operation_id": operation_id,
                        "expected_target": expected_target(&matrix_target),
                        "proof": proof
                    }),
                )
                .await;
            assert_eq!(
                response.status(),
                StatusCode::ACCEPTED,
                "{actor_role} to {target_role} for {action}"
            );
            let accepted = body_json(response).await;
            assert_eq!(accepted["data"]["operation_id"], operation_id);
            assert_eq!(accepted["data"]["dispatch_state"], "pending");
            if actor_role == "owner" && target_role == "admin" {
                let operation_uuid = Uuid::parse_str(operation_id).unwrap();
                fixture.assert_no_smtp_connection().await;
                let listener = fixture
                    .smtp_listener
                    .take()
                    .expect("take private SMTP receiver for authorized worker test");
                let (processed, listener) = tokio::join!(
                    crate::modules::rbac::email_worker::process_one(&fixture.state),
                    receive_one_smtp(listener),
                );
                assert!(processed.expect("process one accepted admin email"));
                fixture.smtp_listener = Some(listener);
                let lookup = fixture
                    .request(
                        fixture.router.clone(),
                        Method::GET,
                        &format!("/admin/operations/{operation_uuid}"),
                        Some(&matrix_actor.token),
                        json!({}),
                    )
                    .await;
                assert_eq!(lookup.status(), StatusCode::OK);
                let lookup = body_json(lookup).await;
                assert_eq!(lookup["data"]["outcome"], "committed");
                assert_eq!(lookup["data"]["dispatch_state"], "submitted");
                let finalized: (String, bool, bool, Option<Uuid>, Option<Uuid>, bool, i64) = sqlx::query_as(
                    "SELECT state,submitted_at IS NOT NULL,token_finalized_at IS NOT NULL, \
                     recovery_token_id,verification_token_id, \
                     (SELECT consumed_at IS NOT NULL FROM public.administrative_action_proofs WHERE id=$1), \
                     (SELECT count(*) FROM public.administrative_audit_events WHERE event_id=$1 \
                      AND outcome='success' AND action=$2) \
                     FROM public.administrative_email_intents WHERE operation_id=$1",
                )
                .bind(operation_uuid)
                .bind(if action == "send_password_recovery_email" {
                    "password_recovery_requested"
                } else {
                    "email_verification_requested"
                })
                .fetch_one(&fixture.setup)
                .await
                .expect("read end-to-end intent submission and token finalization");
                assert_eq!(finalized.0, "submitted");
                assert!(finalized.1 && finalized.2);
                assert!(finalized.5);
                assert_eq!(finalized.6, 1);
                if action == "send_password_recovery_email" {
                    let token = finalized.3.expect("recovery token reference");
                    assert!(finalized.4.is_none());
                    let usable: bool = sqlx::query_scalar(
                        "SELECT used_at IS NULL AND expires_at>clock_timestamp() \
                         FROM public.password_reset_tokens WHERE id=$1",
                    )
                    .bind(token)
                    .fetch_one(&fixture.setup)
                    .await
                    .expect("read finalized recovery token");
                    assert!(usable);
                } else {
                    assert!(finalized.3.is_none());
                    assert!(finalized.4.is_some());
                }
            }
            if actor_role == "support" {
                let owned_lookup = fixture
                    .request(
                        fixture.router.clone(),
                        Method::GET,
                        &format!("/admin/operations/{operation_id}"),
                        Some(&matrix_actor.token),
                        json!({}),
                    )
                    .await;
                assert_eq!(owned_lookup.status(), StatusCode::OK);
                let owned = body_json(owned_lookup).await;
                assert_eq!(owned["data"]["outcome"], "committed");
                assert_eq!(owned["data"]["dispatch_state"], "pending");
                let global_audit = fixture
                    .request(
                        fixture.router.clone(),
                        Method::GET,
                        "/admin/audit",
                        Some(&matrix_actor.token),
                        json!({}),
                    )
                    .await;
                assert_admin_error(
                    global_audit,
                    StatusCode::FORBIDDEN,
                    "ADMIN_FORBIDDEN",
                    "support role cannot read global administrative audit",
                )
                .await;
            }
        }
    }

    let denied_cases = [
        ("user", "user"),
        ("user", "self"),
        ("owner", "owner"),
        ("owner", "self"),
        ("admin", "admin"),
        ("admin", "self"),
        ("admin", "owner"),
        ("support", "support"),
        ("support", "self"),
        ("support", "admin"),
        ("support", "owner"),
    ];
    for (actor_role, target_role) in denied_cases {
        for action in ["send_password_recovery_email", "resend_email_verification"] {
            let denied_actor = if actor_role == "owner" {
                owner.clone()
            } else {
                fixture.actor(actor_role).await
            };
            let (target_status, verified) = if action == "send_password_recovery_email" {
                ("active", true)
            } else {
                ("active", false)
            };
            let denied_target = if target_role == "self" {
                denied_actor.clone()
            } else if target_role == "owner" {
                owner.clone()
            } else {
                fixture.target(target_role, target_status, verified).await
            };
            let before = email_effect_counts(&fixture.setup).await;
            let body = json!({
                "action": action,
                "target_user_id": denied_target.id,
                "expected_target": expected_target(&denied_target),
                "password": PASSWORD,
                "totp_code": fixture.totp_code(&denied_actor),
                "parameters": {}
            });
            let response = fixture
                .request(
                    fixture.router.clone(),
                    Method::POST,
                    "/admin/confirmations",
                    Some(&denied_actor.token),
                    body,
                )
                .await;
            assert_admin_error(
                response,
                StatusCode::NOT_FOUND,
                "ADMIN_TARGET_NOT_FOUND",
                &format!("{actor_role} to {target_role} for {action}"),
            )
            .await;
            assert_eq!(email_effect_counts(&fixture.setup).await, before);
        }
    }

    for (status, verified, passwordless) in [
        ("disabled", false, false),
        ("active", true, false),
        ("active", false, true),
        ("pending_verification", false, false),
    ] {
        let invalid_target = fixture.target("user", status, verified).await;
        if passwordless {
            sqlx::query("UPDATE public.users SET password_hash=NULL WHERE id=$1")
                .bind(invalid_target.id)
                .execute(&fixture.setup)
                .await
                .expect("make synthetic target passwordless");
        }
        let invalid_actor = fixture.actor("admin").await;
        let before = email_effect_counts(&fixture.setup).await;
        let response = fixture
            .request(
                fixture.router.clone(),
                Method::POST,
                "/admin/confirmations",
                Some(&invalid_actor.token),
                json!({
                    "action": "resend_email_verification",
                    "target_user_id": invalid_target.id,
                    "expected_target": expected_target(&invalid_target),
                    "password": PASSWORD,
                    "totp_code": fixture.totp_code(&invalid_actor),
                    "parameters": {}
                }),
            )
            .await;
        assert_admin_error(
            response,
            StatusCode::UNPROCESSABLE_ENTITY,
            "ADMIN_TARGET_INELIGIBLE",
            "email-verification target eligibility denial",
        )
        .await;
        assert_eq!(email_effect_counts(&fixture.setup).await, before);
    }

    for (status, passwordless) in [("disabled", false), ("active", true)] {
        let invalid_target = fixture.target("user", status, true).await;
        if passwordless {
            sqlx::query("UPDATE public.users SET password_hash=NULL WHERE id=$1")
                .bind(invalid_target.id)
                .execute(&fixture.setup)
                .await
                .expect("make synthetic recovery target passwordless");
        }
        let invalid_actor = fixture.actor("admin").await;
        let before = email_effect_counts(&fixture.setup).await;
        let response = fixture
            .request(
                fixture.router.clone(),
                Method::POST,
                "/admin/confirmations",
                Some(&invalid_actor.token),
                json!({
                    "action": "send_password_recovery_email",
                    "target_user_id": invalid_target.id,
                    "expected_target": expected_target(&invalid_target),
                    "password": PASSWORD,
                    "totp_code": fixture.totp_code(&invalid_actor),
                    "parameters": {}
                }),
            )
            .await;
        assert_admin_error(
            response,
            StatusCode::UNPROCESSABLE_ENTITY,
            "ADMIN_TARGET_INELIGIBLE",
            "password-recovery target eligibility denial",
        )
        .await;
        assert_eq!(email_effect_counts(&fixture.setup).await, before);
    }

    let recovery_confirmation = fixture
        .confirmation(&admin, &recovery_target, "send_password_recovery_email")
        .await;
    let recovery_proof = proof_input(&recovery_confirmation);
    let recovery_id = recovery_proof["proof_id"].as_str().unwrap().to_owned();
    let recovery_path = format!("/admin/users/{}/password-recovery", recovery_target.id);
    let secret_json = json!(recovery_proof["proof_secret"]);
    let unknown_key = fixture
        .request_raw(
            fixture.router.clone(),
            &recovery_path,
            &admin.token,
            format!(
                "{{\"operation_id\":\"{recovery_id}\",\"expected_target\":{},\"proof\":{{\"proof_id\":\"{recovery_id}\",\"proof_secret\":{secret_json}}},\"unexpected\":true}}",
                expected_target(&recovery_target)
            ),
        )
        .await;
    assert_eq!(unknown_key.status(), StatusCode::BAD_REQUEST);
    let duplicate_key = fixture
        .request_raw(
            fixture.router.clone(),
            &recovery_path,
            &admin.token,
            format!(
                "{{\"operation_id\":\"{recovery_id}\",\"operation_id\":\"{recovery_id}\",\"expected_target\":{},\"proof\":{{\"proof_id\":\"{recovery_id}\",\"proof_secret\":{secret_json}}}}}",
                expected_target(&recovery_target)
            ),
        )
        .await;
    assert_eq!(duplicate_key.status(), StatusCode::BAD_REQUEST);
    let mismatch = fixture
        .request(
            fixture.router.clone(),
            Method::POST,
            &format!("/admin/users/{}/password-recovery", recovery_target.id),
            Some(&admin.token),
            json!({
                "operation_id": Uuid::new_v4(),
                "expected_target": expected_target(&recovery_target),
                "proof": recovery_proof
            }),
        )
        .await;
    assert_eq!(mismatch.status(), StatusCode::BAD_REQUEST);

    let effects_before_binding_failures = email_effect_counts(&fixture.setup).await;
    let wrong_target = fixture.target("user", "active", true).await;
    let wrong_target_response = fixture
        .request(
            fixture.router.clone(),
            Method::POST,
            &format!("/admin/users/{}/password-recovery", wrong_target.id),
            Some(&admin.token),
            json!({
                "operation_id": recovery_id,
                "expected_target": expected_target(&wrong_target),
                "proof": recovery_proof
            }),
        )
        .await;
    assert_admin_error(
        wrong_target_response,
        StatusCode::FORBIDDEN,
        "ADMIN_PROOF_INVALID",
        "recovery proof cannot authorize a different target",
    )
    .await;
    assert_eq!(
        email_effect_counts(&fixture.setup).await,
        effects_before_binding_failures
    );

    let recovery_body = json!({
        "operation_id": recovery_id,
        "expected_target": expected_target(&recovery_target),
        "proof": recovery_proof
    });
    let (accepted, replay) = tokio::join!(
        fixture.request(
            fixture.router.clone(),
            Method::POST,
            &recovery_path,
            Some(&admin.token),
            recovery_body.clone(),
        ),
        fixture.request(
            fixture.router.clone(),
            Method::POST,
            &recovery_path,
            Some(&admin.token),
            recovery_body,
        ),
    );
    let (accepted, replay) = if accepted.status() == StatusCode::ACCEPTED {
        (accepted, replay)
    } else {
        (replay, accepted)
    };
    assert_eq!(accepted.status(), StatusCode::ACCEPTED);
    assert_admin_error(
        replay,
        StatusCode::CONFLICT,
        "ADMIN_PROOF_CONSUMED",
        "concurrent recovery proof replay is denied",
    )
    .await;
    let acceptance = body_json(accepted).await;
    assert_eq!(acceptance["data"]["operation_id"], recovery_id);
    assert_eq!(acceptance["data"]["acceptance"], "durable");
    assert_eq!(acceptance["data"]["dispatch_state"], "pending");
    fixture.assert_no_smtp_connection().await;

    let (intent_count, recovery_token_count, success_audit_count): (i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM public.administrative_email_intents WHERE operation_id=$1), \
                (SELECT count(*) FROM public.password_reset_tokens WHERE user_id=$2), \
                (SELECT count(*) FROM public.administrative_audit_events WHERE correlation_id=$1 \
                 AND action='password_recovery_requested' AND outcome='success')",
    )
    .bind(Uuid::parse_str(&recovery_id).unwrap())
    .bind(recovery_target.id)
    .fetch_one(&fixture.setup)
    .await
    .expect("read recovery acceptance effects");
    assert_eq!(
        (intent_count, recovery_token_count, success_audit_count),
        (1, 1, 1)
    );

    let foreign_lookup = fixture
        .request(
            fixture.router.clone(),
            Method::GET,
            &format!("/admin/operations/{recovery_id}"),
            Some(&foreign_admin.token),
            json!({}),
        )
        .await;
    assert_eq!(foreign_lookup.status(), StatusCode::OK);
    let foreign_json = body_json(foreign_lookup).await;
    assert_eq!(foreign_json["data"]["outcome"], "unknown");
    assert!(foreign_json["data"].get("dispatch_state").is_none());

    let alternate_session = create_second_session(&fixture.setup, &admin).await;
    assert_ne!(alternate_session.session_id, admin.session_id);
    let session_lookup = fixture
        .request(
            fixture.router.clone(),
            Method::GET,
            &format!("/admin/operations/{recovery_id}"),
            Some(&alternate_session.token),
            json!({}),
        )
        .await;
    assert_eq!(session_lookup.status(), StatusCode::OK);
    let session_json = body_json(session_lookup).await;
    assert_eq!(session_json["data"]["outcome"], "unknown");
    assert!(session_json["data"].get("dispatch_state").is_none());

    for (internal_state, expected_state) in [
        ("pending", "pending"),
        ("dispatching", "pending"),
        ("retry_pending", "pending"),
        ("submitted", "submitted"),
        ("failed", "failed"),
        ("dispatch_unknown", "dispatch_unknown"),
        ("cancelled", "cancelled"),
    ] {
        let state_target = fixture.target("user", "active", true).await;
        let state_confirmation = fixture
            .confirmation(&admin, &state_target, "send_password_recovery_email")
            .await;
        let state_proof = proof_input(&state_confirmation);
        let state_operation = Uuid::parse_str(state_proof["proof_id"].as_str().unwrap()).unwrap();
        let state_response = fixture
            .request(
                fixture.router.clone(),
                Method::POST,
                &format!("/admin/users/{}/password-recovery", state_target.id),
                Some(&admin.token),
                json!({
                    "operation_id": state_operation,
                    "expected_target": expected_target(&state_target),
                    "proof": state_proof
                }),
            )
            .await;
        assert_eq!(state_response.status(), StatusCode::ACCEPTED);
        let claim_id = Uuid::new_v4();
        if internal_state == "cancelled" {
            sqlx::query(
                "UPDATE public.administrative_email_intents SET state='cancelled' \
                 WHERE operation_id=$1 AND state='pending'",
            )
            .bind(state_operation)
            .execute(&fixture.setup)
            .await
            .expect("transition acceptance to cancelled for C08 projection fixture");
        } else if internal_state != "pending" {
            sqlx::query(
                "UPDATE public.administrative_email_intents SET state='dispatching',claim_id=$2 \
                 WHERE operation_id=$1 AND state='pending'",
            )
            .bind(state_operation)
            .bind(claim_id)
            .execute(&fixture.setup)
            .await
            .expect("claim C08 projection fixture through lifecycle trigger");
            if internal_state == "retry_pending" {
                sqlx::query(
                    "UPDATE public.administrative_email_intents SET state='retry_pending', \
                     last_error_category='temporary_failure' WHERE operation_id=$1 AND claim_id=$2",
                )
                .bind(state_operation)
                .bind(claim_id)
                .execute(&fixture.setup)
                .await
                .expect("transition claimed fixture to retry_pending");
            } else if internal_state != "dispatching" {
                let error = if matches!(internal_state, "failed" | "dispatch_unknown") {
                    Some("transport_unknown")
                } else {
                    None
                };
                sqlx::query(
                    "UPDATE public.administrative_email_intents SET state=$3,last_error_category=$4 \
                     WHERE operation_id=$1 AND claim_id=$2 AND state='dispatching'",
                )
                .bind(state_operation)
                .bind(claim_id)
                .bind(internal_state)
                .bind(error)
                .execute(&fixture.setup)
                .await
                .expect("complete C08 projection fixture through lifecycle trigger");
            }
        }
        let lookup = fixture
            .request(
                fixture.router.clone(),
                Method::GET,
                &format!("/admin/operations/{state_operation}"),
                Some(&admin.token),
                json!({}),
            )
            .await;
        assert_eq!(lookup.status(), StatusCode::OK, "internal {internal_state}");
        let lookup = body_json(lookup).await;
        assert_eq!(lookup["data"]["outcome"], "committed");
        assert_eq!(lookup["data"]["dispatch_state"], expected_state);
    }

    let public_reset = fixture
        .request(
            fixture.router.clone(),
            Method::POST,
            "/auth/password-reset/request",
            None,
            json!({ "email": recovery_target.email }),
        )
        .await;
    assert!(public_reset.status().is_success());
    let token_count_after_public: i64 =
        sqlx::query_scalar("SELECT count(*) FROM public.password_reset_tokens WHERE user_id=$1")
            .bind(recovery_target.id)
            .fetch_one(&fixture.setup)
            .await
            .expect("check shared password-reset cycle");
    assert_eq!(token_count_after_public, 1);
    fixture.assert_no_smtp_connection().await;

    let raced_target = fixture.target("user", "active", true).await;
    let raced_confirmation = fixture
        .confirmation(&admin, &raced_target, "send_password_recovery_email")
        .await;
    let raced_proof = proof_input(&raced_confirmation);
    let raced_operation = Uuid::parse_str(raced_proof["proof_id"].as_str().unwrap()).unwrap();
    let mut lock_tx = fixture
        .setup
        .begin()
        .await
        .expect("begin shared budget barrier");
    sqlx::query("SELECT id FROM public.users WHERE id=$1 FOR UPDATE")
        .bind(raced_target.id)
        .fetch_one(&mut *lock_tx)
        .await
        .expect("hold target row lock for concurrent origins");
    let lock_owner_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *lock_tx)
        .await
        .expect("identify test-owned row-lock transaction");
    let admin_router = fixture.router.clone();
    let public_router = fixture.router.clone();
    let admin_token = admin.token.clone();
    let admin_path = format!("/admin/users/{}/password-recovery", raced_target.id);
    let admin_body = json!({
        "operation_id": raced_operation,
        "expected_target": expected_target(&raced_target),
        "proof": raced_proof
    });
    let public_email = raced_target.email.clone();
    let admin_task = tokio::spawn(request_with_ip(
        admin_router,
        Method::POST,
        admin_path,
        Some(admin_token),
        admin_body,
        210,
    ));
    let admin_waiter_pid = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let blocked: Vec<i32> = sqlx::query_scalar(
                "SELECT pid FROM pg_stat_activity WHERE datname=current_database() \
                 AND $1=ANY(pg_blocking_pids(pid))",
            )
            .bind(lock_owner_pid)
            .fetch_all(&fixture.setup)
            .await
            .expect("observe administrative request at held user lock");
            if let Some(pid) = blocked.first() {
                break *pid;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("administrative request reached the shared row lock first");
    let public_task = tokio::spawn(request_with_ip(
        public_router,
        Method::POST,
        "/auth/password-reset/request".to_owned(),
        None,
        json!({"email": public_email}),
        211,
    ));
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let waiting: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM pg_stat_activity \
                 WHERE datname=current_database() AND pid<>pg_backend_pid() \
                 AND ($1=ANY(pg_blocking_pids(pid)) OR $2=ANY(pg_blocking_pids(pid)))",
            )
            .bind(lock_owner_pid)
            .bind(admin_waiter_pid)
            .fetch_one(&fixture.setup)
            .await
            .expect("observe both HTTP requests at the held user lock");
            if waiting >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("both administrative and public paths reached the shared row lock");
    lock_tx
        .commit()
        .await
        .expect("release shared budget barrier");
    let admin_response = admin_task.await.expect("join administrative request");
    let public_response = public_task.await.expect("join public request");
    assert_eq!(public_response.status(), StatusCode::OK);
    assert_eq!(admin_response.status(), StatusCode::ACCEPTED);
    let raced_counts: (i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM public.password_reset_tokens WHERE user_id=$1), \
                (SELECT count(*) FROM public.password_reset_delivery_reservations r \
                 JOIN public.password_reset_tokens t ON t.id=r.token_id WHERE t.user_id=$1), \
                (SELECT count(*) FROM public.administrative_email_intents WHERE operation_id=$2)",
    )
    .bind(raced_target.id)
    .bind(raced_operation)
    .fetch_one(&fixture.setup)
    .await
    .expect("read shared-origin budget result");
    assert_eq!(raced_counts, (1, 1, 1));
    fixture.assert_no_smtp_connection().await;

    let verification_confirmation = fixture
        .confirmation(&admin, &verification_target, "resend_email_verification")
        .await;
    let verification_proof = proof_input(&verification_confirmation);
    let verification_id = verification_proof["proof_id"].as_str().unwrap().to_owned();
    let unconsumed_lookup = fixture
        .request(
            fixture.router.clone(),
            Method::GET,
            &format!("/admin/operations/{verification_id}"),
            Some(&admin.token),
            json!({}),
        )
        .await;
    assert_eq!(unconsumed_lookup.status(), StatusCode::OK);
    let unconsumed_lookup = body_json(unconsumed_lookup).await;
    assert_eq!(unconsumed_lookup["data"]["outcome"], "unknown");
    assert!(unconsumed_lookup["data"].get("dispatch_state").is_none());
    let wrong_action = fixture
        .request(
            fixture.router.clone(),
            Method::POST,
            &format!("/admin/users/{}/password-recovery", verification_target.id),
            Some(&admin.token),
            json!({
                "operation_id": verification_id,
                "expected_target": expected_target(&verification_target),
                "proof": verification_proof.clone()
            }),
        )
        .await;
    assert_admin_error(
        wrong_action,
        StatusCode::FORBIDDEN,
        "ADMIN_PROOF_INVALID",
        "verification proof cannot authorize recovery",
    )
    .await;
    let verification_unconsumed: bool = sqlx::query_scalar(
        "SELECT consumed_at IS NULL FROM public.administrative_action_proofs WHERE id=$1",
    )
    .bind(Uuid::parse_str(&verification_id).unwrap())
    .fetch_one(&fixture.setup)
    .await
    .expect("read proof after wrong-action binding denial");
    assert!(verification_unconsumed);
    let verification_response = fixture
        .request(
            fixture.router.clone(),
            Method::POST,
            &format!("/admin/users/{}/email-verification", verification_target.id),
            Some(&admin.token),
            json!({
                "operation_id": verification_id,
                "expected_target": expected_target(&verification_target),
                "proof": verification_proof
            }),
        )
        .await;
    assert_eq!(verification_response.status(), StatusCode::ACCEPTED);
    let verification_acceptance = body_json(verification_response).await;
    assert_eq!(
        verification_acceptance["data"]["operation_id"],
        verification_id
    );
    assert_eq!(verification_acceptance["data"]["dispatch_state"], "pending");

    // Target detail reports mail operations that match the target's current
    // local-account and verification state
    for (target, expected_actions) in [
        (
            &verification_target,
            vec!["send_password_recovery_email", "resend_email_verification"],
        ),
        (&recovery_target, vec!["send_password_recovery_email"]),
    ] {
        let detail = fixture
            .request(
                fixture.router.clone(),
                Method::GET,
                &format!("/admin/users/{}", target.id),
                Some(&admin.token),
                json!({}),
            )
            .await;
        assert_eq!(detail.status(), StatusCode::OK);
        let detail = body_json(detail).await;
        let actions = detail["data"]["available_actions"]
            .as_array()
            .expect("target available actions");
        let actions = actions
            .iter()
            .map(|action| action.as_str().expect("action name"))
            .collect::<Vec<_>>();
        for expected in expected_actions {
            assert!(
                actions.contains(&expected),
                "missing action {expected}: {actions:?}"
            );
        }
        if target.email_verified {
            assert!(!actions.contains(&"resend_email_verification"));
        }
    }
    let passwordless = fixture.target("user", "active", false).await;
    sqlx::query("UPDATE public.users SET password_hash=NULL WHERE id=$1")
        .bind(passwordless.id)
        .execute(&fixture.setup)
        .await
        .expect("make isolated local account passwordless");
    let inactive = fixture.target("user", "disabled", false).await;
    for target in [&passwordless, &inactive] {
        let detail = fixture
            .request(
                fixture.router.clone(),
                Method::GET,
                &format!("/admin/users/{}", target.id),
                Some(&admin.token),
                json!({}),
            )
            .await;
        assert_eq!(detail.status(), StatusCode::OK);
        let detail = body_json(detail).await;
        let actions = detail["data"]["available_actions"]
            .as_array()
            .expect("ineligible target available actions");
        assert!(!actions.iter().any(|action| {
            matches!(
                action.as_str(),
                Some("send_password_recovery_email" | "resend_email_verification")
            )
        }));
    }

    // The public endpoint and administrative acceptance share token count
    // cooldown, and generation even before the worker dispatches an email
    let admin_pending_target = fixture.target("user", "active", false).await;
    let admin_pending_proof = fixture
        .confirmation(&admin, &admin_pending_target, "resend_email_verification")
        .await;
    let admin_pending_input = proof_input(&admin_pending_proof);
    let admin_pending_id =
        Uuid::parse_str(admin_pending_input["proof_id"].as_str().unwrap()).unwrap();
    let admin_pending_acceptance = fixture
        .request(
            fixture.router.clone(),
            Method::POST,
            &format!(
                "/admin/users/{}/email-verification",
                admin_pending_target.id
            ),
            Some(&admin.token),
            json!({
                "operation_id": admin_pending_id,
                "expected_target": expected_target(&admin_pending_target),
                "proof": admin_pending_input
            }),
        )
        .await;
    assert_eq!(admin_pending_acceptance.status(), StatusCode::ACCEPTED);
    sqlx::query(
        "UPDATE public.email_verification_tokens SET created_at=clock_timestamp()-INTERVAL '181 seconds' \
         WHERE user_id=$1",
    )
    .bind(admin_pending_target.id)
    .execute(&fixture.setup)
    .await
    .expect("age pending admin token outside generic cooldown");
    let admin_pending_before: (i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM public.email_verification_tokens WHERE user_id=$1), \
         (SELECT email_verification_generation FROM public.users WHERE id=$1), \
         (SELECT count(*) FROM public.administrative_email_intents WHERE operation_id=$2)",
    )
    .bind(admin_pending_target.id)
    .bind(admin_pending_id)
    .fetch_one(&fixture.setup)
    .await
    .expect("read pending administrative verification state");
    let public_after_admin = fixture
        .request(
            fixture.router.clone(),
            Method::POST,
            "/auth/email-verification/send",
            Some(&admin_pending_target.token),
            json!({}),
        )
        .await;
    assert_eq!(public_after_admin.status(), StatusCode::TOO_MANY_REQUESTS);
    let public_after_admin_body = body_json(public_after_admin).await;
    assert_eq!(public_after_admin_body["error"]["code"], "resend_cooldown");
    let admin_pending_after: (i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM public.email_verification_tokens WHERE user_id=$1), \
         (SELECT email_verification_generation FROM public.users WHERE id=$1), \
         (SELECT count(*) FROM public.administrative_email_intents WHERE operation_id=$2)",
    )
    .bind(admin_pending_target.id)
    .bind(admin_pending_id)
    .fetch_one(&fixture.setup)
    .await
    .expect("read verification state after public cooldown rejection");
    assert_eq!(admin_pending_before, (1, 1, 1));
    assert_eq!(admin_pending_after, admin_pending_before);
    fixture.assert_no_smtp_connection().await;

    // A real public send spends the shared budget and prevents a later
    // administrative acceptance from consuming its proof
    let public_first_target = fixture.target("user", "active", false).await;
    let public_listener = fixture
        .smtp_listener
        .take()
        .expect("take private receiver for public email send");
    let public_task = tokio::spawn(request_with_ip(
        fixture.router.clone(),
        Method::POST,
        "/auth/email-verification/send".to_owned(),
        Some(public_first_target.token.clone()),
        json!({}),
        214,
    ));
    let (public_first_response, public_listener) =
        tokio::join!(public_task, receive_one_public_smtp(public_listener));
    let public_first_response = public_first_response.expect("join public email send");
    assert_eq!(public_first_response.status(), StatusCode::OK);
    fixture.smtp_listener = Some(public_listener);
    let public_first_before: (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM public.email_verification_tokens WHERE user_id=$1), \
         (SELECT email_verification_generation FROM public.users WHERE id=$1)",
    )
    .bind(public_first_target.id)
    .fetch_one(&fixture.setup)
    .await
    .expect("read public verification lifecycle");
    let public_first_proof = fixture
        .confirmation(&admin, &public_first_target, "resend_email_verification")
        .await;
    let public_first_proof = proof_input(&public_first_proof);
    let public_first_id =
        Uuid::parse_str(public_first_proof["proof_id"].as_str().unwrap()).unwrap();
    let admin_after_public = fixture
        .request(
            fixture.router.clone(),
            Method::POST,
            &format!("/admin/users/{}/email-verification", public_first_target.id),
            Some(&admin.token),
            json!({
                "operation_id": public_first_id,
                "expected_target": expected_target(&public_first_target),
                "proof": public_first_proof
            }),
        )
        .await;
    assert_eq!(admin_after_public.status(), StatusCode::TOO_MANY_REQUESTS);
    let admin_after_public_body = body_json(admin_after_public).await;
    assert_eq!(
        admin_after_public_body["error"]["code"],
        "ADMIN_RATE_LIMITED"
    );
    let public_first_after: (i64, i64, i64, bool) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM public.email_verification_tokens WHERE user_id=$1), \
         (SELECT email_verification_generation FROM public.users WHERE id=$1), \
         (SELECT count(*) FROM public.administrative_email_intents WHERE operation_id=$2), \
         (SELECT consumed_at IS NULL FROM public.administrative_action_proofs WHERE id=$2)",
    )
    .bind(public_first_target.id)
    .bind(public_first_id)
    .fetch_one(&fixture.setup)
    .await
    .expect("read administrative rejection after public send");
    assert_eq!(public_first_before, (1, 1));
    assert_eq!(public_first_after, (1, 1, 0, true));
    fixture.assert_no_smtp_connection().await;

    // Force admin-first shared-lock ordering, so the public request sees the
    // accepted administrative token and cannot advance the lifecycle again
    let raced_verification_target = fixture.target("user", "active", false).await;
    let raced_verification_confirmation = fixture
        .confirmation(
            &admin,
            &raced_verification_target,
            "resend_email_verification",
        )
        .await;
    let raced_verification_proof = proof_input(&raced_verification_confirmation);
    let raced_verification_operation =
        Uuid::parse_str(raced_verification_proof["proof_id"].as_str().unwrap()).unwrap();
    let mut verification_lock_tx = fixture
        .setup
        .begin()
        .await
        .expect("begin public/admin verification lock barrier");
    sqlx::query("SELECT id FROM public.users WHERE id=$1 FOR UPDATE")
        .bind(raced_verification_target.id)
        .fetch_one(&mut *verification_lock_tx)
        .await
        .expect("hold user lock for public/admin verification requests");
    let verification_lock_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *verification_lock_tx)
        .await
        .expect("identify verification lock holder");
    let admin_request = tokio::spawn(request_with_ip(
        fixture.router.clone(),
        Method::POST,
        format!(
            "/admin/users/{}/email-verification",
            raced_verification_target.id
        ),
        Some(admin.token.clone()),
        json!({
            "operation_id": raced_verification_operation,
            "expected_target": expected_target(&raced_verification_target),
            "proof": raced_verification_proof
        }),
        215,
    ));
    let admin_waiter_pid = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let blocked: Vec<i32> = sqlx::query_scalar(
                "SELECT pid FROM pg_stat_activity WHERE datname=current_database() \
                 AND $1=ANY(pg_blocking_pids(pid))",
            )
            .bind(verification_lock_pid)
            .fetch_all(&fixture.setup)
            .await
            .expect("observe admin verification at shared target lock");
            if let Some(pid) = blocked.first() {
                break *pid;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("admin verification request reached the shared lock first");
    let public_request = tokio::spawn(request_with_ip(
        fixture.router.clone(),
        Method::POST,
        "/auth/email-verification/send".to_owned(),
        Some(raced_verification_target.token.clone()),
        json!({}),
        216,
    ));
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let waiting: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() \
                 AND pid<>pg_backend_pid() AND ($1=ANY(pg_blocking_pids(pid)) \
                 OR $2=ANY(pg_blocking_pids(pid)))",
            )
            .bind(verification_lock_pid)
            .bind(admin_waiter_pid)
            .fetch_one(&fixture.setup)
            .await
            .expect("observe both verification HTTP requests at lock barrier");
            if waiting >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("both verification paths reached the shared lock");
    verification_lock_tx
        .commit()
        .await
        .expect("release public/admin verification lock barrier");
    let admin_race_response = admin_request
        .await
        .expect("join admin verification request");
    let public_race_response = public_request
        .await
        .expect("join public verification request");
    assert_eq!(admin_race_response.status(), StatusCode::ACCEPTED);
    assert_eq!(public_race_response.status(), StatusCode::TOO_MANY_REQUESTS);
    let public_race_body = body_json(public_race_response).await;
    assert_eq!(public_race_body["error"]["code"], "resend_cooldown");
    let raced_verification_state: (i64, i64, i64, bool) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM public.email_verification_tokens WHERE user_id=$1), \
         (SELECT email_verification_generation FROM public.users WHERE id=$1), \
         (SELECT count(*) FROM public.administrative_email_intents WHERE operation_id=$2), \
         (SELECT consumed_at IS NOT NULL FROM public.administrative_action_proofs WHERE id=$2)",
    )
    .bind(raced_verification_target.id)
    .bind(raced_verification_operation)
    .fetch_one(&fixture.setup)
    .await
    .expect("read final shared verification lifecycle");
    assert_eq!(raced_verification_state, (1, 1, 1, true));
    fixture.assert_no_smtp_connection().await;

    let mut disabled_config = fixture.state.config.clone();
    disabled_config.email_provider = "disabled".into();
    let disabled_state = AppState::new(
        disabled_config,
        fixture.runtime.clone(),
        None,
        reqwest::Client::new(),
        DynEmailSender::Disabled,
    );
    let disabled_router = build_app(disabled_state);
    let disabled_support = fixture.actor("support").await;
    for available_actor in [&owner, &admin, &disabled_support] {
        let context = fixture
            .request(
                disabled_router.clone(),
                Method::GET,
                "/admin/context",
                Some(&available_actor.token),
                json!({}),
            )
            .await;
        assert_eq!(context.status(), StatusCode::OK);
        let context = body_json(context).await;
        let operations = context["data"]["available_operations"]
            .as_array()
            .expect("context operations array");
        assert!(!operations.iter().any(|item| {
            matches!(
                item.as_str(),
                Some("send_password_recovery_email" | "resend_email_verification")
            )
        }));
    }
    for (disabled_actor, target_role) in [
        (&owner, "admin"),
        (&admin, "user"),
        (&disabled_support, "user"),
    ] {
        for action in ["send_password_recovery_email", "resend_email_verification"] {
            let (status, verified) = if action == "send_password_recovery_email" {
                ("active", true)
            } else {
                ("active", false)
            };
            let target = fixture.target(target_role, status, verified).await;
            let before = email_effect_counts(&fixture.setup).await;
            let unavailable = fixture
                .request(
                    disabled_router.clone(),
                    Method::POST,
                    "/admin/confirmations",
                    Some(&disabled_actor.token),
                    json!({
                        "action": action,
                        "target_user_id": target.id,
                        "expected_target": expected_target(&target),
                        "password": PASSWORD,
                        "totp_code": fixture.totp_code(disabled_actor),
                        "parameters": {}
                    }),
                )
                .await;
            assert_eq!(unavailable.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(email_effect_counts(&fixture.setup).await, before);
        }
    }
    let disabled_user = fixture.actor("user").await;
    let before = email_effect_counts(&fixture.setup).await;
    let forbidden_user = fixture
        .request(
            disabled_router,
            Method::POST,
            "/admin/confirmations",
            Some(&disabled_user.token),
            json!({
                "action": "send_password_recovery_email",
                "target_user_id": disabled_user.id,
                "expected_target": expected_target(&disabled_user),
                "password": PASSWORD,
                "totp_code": fixture.totp_code(&disabled_user),
                "parameters": {}
            }),
        )
        .await;
    assert_admin_error(
        forbidden_user,
        StatusCode::FORBIDDEN,
        "ADMIN_FORBIDDEN",
        "ordinary user cannot confirm administrative recovery",
    )
    .await;
    assert_eq!(email_effect_counts(&fixture.setup).await, before);

    install_audit_failure(&fixture.setup).await;
    let rollback_target = fixture.target("user", "active", true).await;
    let rollback_confirmation = fixture
        .confirmation(&admin, &rollback_target, "send_password_recovery_email")
        .await;
    let rollback_proof = proof_input(&rollback_confirmation);
    let rollback_id = rollback_proof["proof_id"].as_str().unwrap().to_owned();
    let before_rollback: (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM public.password_reset_tokens WHERE user_id=$1), \
                (SELECT count(*) FROM public.administrative_email_intents WHERE operation_id=$2)",
    )
    .bind(rollback_target.id)
    .bind(Uuid::parse_str(&rollback_id).unwrap())
    .fetch_one(&fixture.setup)
    .await
    .expect("read pre-fault transaction state");
    let failed = fixture
        .request(
            fixture.router.clone(),
            Method::POST,
            &format!("/admin/users/{}/password-recovery", rollback_target.id),
            Some(&admin.token),
            json!({
                "operation_id": rollback_id,
                "expected_target": expected_target(&rollback_target),
                "proof": rollback_proof
            }),
        )
        .await;
    assert_ne!(failed.status(), StatusCode::ACCEPTED);
    remove_audit_failure(&fixture.setup).await;
    let after_rollback: (i64, i64, i64, i64, bool) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM public.password_reset_tokens WHERE user_id=$1), \
                (SELECT count(*) FROM public.password_reset_delivery_reservations WHERE user_id=$1), \
                (SELECT count(*) FROM public.administrative_email_intents WHERE operation_id=$2), \
                (SELECT count(*) FROM public.administrative_audit_events WHERE correlation_id=$2 \
                 AND action='password_recovery_requested'), \
                (SELECT consumed_at IS NULL FROM public.administrative_action_proofs WHERE id=$2)",
    )
    .bind(rollback_target.id)
    .bind(Uuid::parse_str(&rollback_id).unwrap())
    .fetch_one(&fixture.setup)
    .await
    .expect("read post-fault transaction state");
    assert_eq!(before_rollback, (0, 0));
    assert_eq!(after_rollback, (0, 0, 0, 0, true));
    fixture.assert_no_smtp_connection().await;

    for failure_point in ["token", "intent"] {
        let failed_target = fixture.target("user", "active", true).await;
        let confirmation = fixture
            .confirmation(&admin, &failed_target, "send_password_recovery_email")
            .await;
        let proof = proof_input(&confirmation);
        let operation_id = Uuid::parse_str(proof["proof_id"].as_str().unwrap()).unwrap();
        install_insert_failure(&fixture.setup, failure_point).await;
        let response = fixture
            .request(
                fixture.router.clone(),
                Method::POST,
                &format!("/admin/users/{}/password-recovery", failed_target.id),
                Some(&admin.token),
                json!({
                    "operation_id": operation_id,
                    "expected_target": expected_target(&failed_target),
                    "proof": proof
                }),
            )
            .await;
        assert_ne!(response.status(), StatusCode::ACCEPTED);
        remove_insert_failure(&fixture.setup, failure_point).await;
        let effects: (i64, i64, i64, i64, i64, bool) = sqlx::query_as(
            "SELECT (SELECT count(*) FROM public.password_reset_tokens WHERE user_id=$1), \
                    (SELECT count(*) FROM public.password_reset_delivery_reservations WHERE user_id=$1), \
                    (SELECT count(*) FROM public.administrative_email_intents WHERE operation_id=$2), \
                    (SELECT count(*) FROM public.administrative_audit_events WHERE correlation_id=$2 \
                     AND action='password_recovery_requested'), \
                    (SELECT count(*) FROM public.email_verification_tokens WHERE user_id=$1), \
                    (SELECT consumed_at IS NULL FROM public.administrative_action_proofs WHERE id=$2)",
        )
        .bind(failed_target.id)
        .bind(operation_id)
        .fetch_one(&fixture.setup)
        .await
        .expect("read token/intent insert fault rollback");
        assert_eq!(effects, (0, 0, 0, 0, 0, true), "fault at {failure_point}");
        fixture.assert_no_smtp_connection().await;
    }

    let expired_target = fixture.target("user", "active", true).await;
    let expired_confirmation = fixture
        .confirmation(&admin, &expired_target, "send_password_recovery_email")
        .await;
    let expired_proof = proof_input(&expired_confirmation);
    let expired_id = Uuid::parse_str(expired_proof["proof_id"].as_str().unwrap()).unwrap();
    sqlx::query(
        "WITH t AS (SELECT clock_timestamp()-INTERVAL '1 second' AS expiry) \
         UPDATE public.administrative_action_proofs \
         SET expires_at=t.expiry, confirmed_at=t.expiry-INTERVAL '5 minutes', \
             primary_verified_at=t.expiry-INTERVAL '5 minutes', \
             totp_verified_at=t.expiry-INTERVAL '5 minutes' FROM t WHERE id=$1",
    )
    .bind(expired_id)
    .execute(&fixture.setup)
    .await
    .expect("expire isolated one-time proof");
    let expired_result = fixture
        .request(
            fixture.router.clone(),
            Method::POST,
            &format!("/admin/users/{}/password-recovery", expired_target.id),
            Some(&admin.token),
            json!({
                "operation_id": expired_id,
                "expected_target": expected_target(&expired_target),
                "proof": expired_proof
            }),
        )
        .await;
    assert_eq!(expired_result.status(), StatusCode::GONE);
    let expired_effects: (i64, i64, bool) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM public.password_reset_tokens WHERE user_id=$1), \
                (SELECT count(*) FROM public.administrative_email_intents WHERE operation_id=$2), \
                (SELECT consumed_at IS NULL FROM public.administrative_action_proofs WHERE id=$2)",
    )
    .bind(expired_target.id)
    .bind(expired_id)
    .fetch_one(&fixture.setup)
    .await
    .expect("read expired proof effects");
    assert_eq!(expired_effects, (0, 0, true));

    let mut two_minute_state = fixture.state.clone();
    two_minute_state.config.password_reset_token_ttl_minutes = 2;
    let two_minute_router = build_app(two_minute_state);
    let mut three_minute_state = fixture.state.clone();
    three_minute_state.config.password_reset_token_ttl_minutes = 3;
    let three_minute_router = build_app(three_minute_state);

    for (router, expected_available) in [
        (two_minute_router.clone(), false),
        (three_minute_router.clone(), true),
    ] {
        let response = fixture
            .request(
                router,
                Method::GET,
                "/admin/context",
                Some(&admin.token),
                json!({}),
            )
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        let context = body_json(response).await;
        let operations = context["data"]["available_operations"]
            .as_array()
            .expect("context operations array");
        assert_eq!(
            operations
                .iter()
                .any(|item| item.as_str() == Some("send_password_recovery_email")),
            expected_available,
            "C14 availability follows the strict 150-second minimum"
        );
        assert!(operations
            .iter()
            .any(|item| item.as_str() == Some("resend_email_verification")));
    }

    let proof_gate_target = fixture.target("user", "active", true).await;
    let effects_before_proof_gate = email_effect_counts(&fixture.setup).await;
    let unavailable_confirmation = fixture
        .request(
            two_minute_router.clone(),
            Method::POST,
            "/admin/confirmations",
            Some(&admin.token),
            json!({
                "action": "send_password_recovery_email",
                "target_user_id": proof_gate_target.id,
                "expected_target": expected_target(&proof_gate_target),
                "password": PASSWORD,
                "totp_code": fixture.totp_code(&admin),
                "parameters": {}
            }),
        )
        .await;
    assert_admin_error(
        unavailable_confirmation,
        StatusCode::SERVICE_UNAVAILABLE,
        "ADMIN_OPERATION_UNAVAILABLE",
        "C14 confirmation is unavailable below the configured token TTL minimum",
    )
    .await;
    let proof_gate_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM public.administrative_action_proofs \
         WHERE target_user_id=$1 AND action='send_password_recovery_email'",
    )
    .bind(proof_gate_target.id)
    .fetch_one(&fixture.setup)
    .await
    .expect("read C14 proof issuance gate");
    assert_eq!(proof_gate_count, 0);
    assert_eq!(
        email_effect_counts(&fixture.setup).await,
        effects_before_proof_gate
    );

    let acceptance_target = fixture.target("user", "active", true).await;
    let available_confirmation = fixture
        .confirmation(&admin, &acceptance_target, "send_password_recovery_email")
        .await;
    let acceptance_proof = proof_input(&available_confirmation);
    let acceptance_id = Uuid::parse_str(acceptance_proof["proof_id"].as_str().unwrap()).unwrap();
    let effects_before_acceptance_gate = email_effect_counts(&fixture.setup).await;
    let rejected_acceptance = fixture
        .request(
            two_minute_router,
            Method::POST,
            &format!("/admin/users/{}/password-recovery", acceptance_target.id),
            Some(&admin.token),
            json!({
                "operation_id": acceptance_id,
                "expected_target": expected_target(&acceptance_target),
                "proof": acceptance_proof
            }),
        )
        .await;
    assert_admin_error(
        rejected_acceptance,
        StatusCode::SERVICE_UNAVAILABLE,
        "ADMIN_SERVICE_UNAVAILABLE",
        "C14 acceptance is unavailable below the configured token TTL minimum",
    )
    .await;
    let acceptance_effects: (i64, i64, i64, i64, bool) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM public.password_reset_tokens WHERE user_id=$1), \
                (SELECT count(*) FROM public.password_reset_delivery_reservations WHERE user_id=$1), \
                (SELECT count(*) FROM public.administrative_email_intents \
                 WHERE operation_id=$2 AND target_user_id=$1), \
                (SELECT count(*) FROM public.administrative_audit_events \
                 WHERE correlation_id=$2 AND action='password_recovery_requested' \
                   AND outcome='success'), \
                (SELECT consumed_at IS NULL FROM public.administrative_action_proofs WHERE id=$2)",
    )
    .bind(acceptance_target.id)
    .bind(acceptance_id)
    .fetch_one(&fixture.setup)
    .await
    .expect("read C14 acceptance gate effects");
    assert_eq!(acceptance_effects, (0, 0, 0, 0, true));
    assert_eq!(
        email_effect_counts(&fixture.setup).await,
        effects_before_acceptance_gate
    );
    fixture.assert_no_smtp_connection().await;

    let available_target = fixture.target("user", "active", true).await;
    let available_confirmation = fixture
        .request(
            three_minute_router.clone(),
            Method::POST,
            "/admin/confirmations",
            Some(&admin.token),
            json!({
                "action": "send_password_recovery_email",
                "target_user_id": available_target.id,
                "expected_target": expected_target(&available_target),
                "password": PASSWORD,
                "totp_code": fixture.totp_code(&admin),
                "parameters": {}
            }),
        )
        .await;
    assert_eq!(available_confirmation.status(), StatusCode::OK);
    let available_confirmation = body_json(available_confirmation).await;
    let available_proof = proof_input(&available_confirmation);
    let available_operation_id =
        Uuid::parse_str(available_proof["proof_id"].as_str().unwrap()).unwrap();
    let accepted_three_minute = fixture
        .request(
            three_minute_router,
            Method::POST,
            &format!("/admin/users/{}/password-recovery", available_target.id),
            Some(&admin.token),
            json!({
                "operation_id": available_operation_id,
                "expected_target": expected_target(&available_target),
                "proof": available_proof
            }),
        )
        .await;
    assert_eq!(accepted_three_minute.status(), StatusCode::ACCEPTED);
    let accepted_three_minute = body_json(accepted_three_minute).await;
    assert_eq!(
        accepted_three_minute["data"]["operation_id"],
        available_operation_id.to_string()
    );
    let accepted_effects: (i64, i64, bool, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM public.password_reset_tokens WHERE user_id=$1), \
                (SELECT count(*) FROM public.administrative_email_intents WHERE operation_id=$2), \
                (SELECT consumed_at IS NOT NULL FROM public.administrative_action_proofs WHERE id=$2), \
                (SELECT count(*) FROM public.administrative_audit_events WHERE correlation_id=$2 \
                 AND action='password_recovery_requested' AND outcome='success')",
    )
    .bind(available_target.id)
    .bind(available_operation_id)
    .fetch_one(&fixture.setup)
    .await
    .expect("read C14 three-minute acceptance effects");
    assert_eq!(accepted_effects, (1, 1, true, 1));
    fixture.assert_no_smtp_connection().await;
}

#[tokio::test]
#[ignore = "requires its fresh, isolated S04 verification lifecycle database"]
async fn s04_verification_generations_preserve_older_codes_across_failed_and_concurrent_admin_delivery(
) {
    let mut fixture = Fixture::new_for_case(
        "S04_VERIFICATION_LIFECYCLE_TEST_DATABASE_NAME",
        "aa_rbac_closure_s04_verification_lifecycle_",
        "S04_VERIFICATION_LIFECYCLE_TEST_SETUP_DATABASE_URL",
        "S04_VERIFICATION_LIFECYCLE_TEST_RUNTIME_DATABASE_URL",
    )
    .await;
    let admin = fixture.actor("admin").await;

    let failed_target = fixture.target("user", "active", false).await;
    let failed_generation_a_code = send_public_verification(
        &mut fixture,
        &failed_target,
        "/auth/email-verification/send",
    )
    .await;
    let failed_generation_a: Uuid = sqlx::query_scalar(
        "SELECT id FROM public.email_verification_tokens WHERE user_id=$1 AND generation=1",
    )
    .bind(failed_target.id)
    .fetch_one(&fixture.setup)
    .await
    .expect("read confirmed public verification generation A");
    let failed_generation_a_matches_email: bool = sqlx::query_scalar(
        "SELECT token_hash=$2 FROM public.email_verification_tokens WHERE id=$1",
    )
    .bind(failed_generation_a)
    .bind(crate::common::tokens::sha256_hex(&failed_generation_a_code))
    .fetch_one(&fixture.setup)
    .await
    .expect("compare delivered generation A code with its stored hash");
    assert!(failed_generation_a_matches_email);
    sqlx::query(
        "UPDATE public.email_verification_tokens \
         SET created_at=clock_timestamp()-INTERVAL '181 seconds' WHERE id=$1",
    )
    .bind(failed_generation_a)
    .execute(&fixture.setup)
    .await
    .expect("age public generation A beyond its resend cooldown");

    let (failed_operation, failed_generation_b) = accept_admin_email_operation(
        &mut fixture,
        &admin,
        &failed_target,
        "resend_email_verification",
        "email-verification",
    )
    .await;
    let reserved_generations: Vec<(i64, bool)> = sqlx::query_as(
        "SELECT generation, used_at IS NULL FROM public.email_verification_tokens \
         WHERE user_id=$1 ORDER BY generation",
    )
    .bind(failed_target.id)
    .fetch_all(&fixture.setup)
    .await
    .expect("read older and reserved verification generations");
    assert_eq!(reserved_generations, [(1, true), (2, true)]);
    let failed_b_generation: i64 =
        sqlx::query_scalar("SELECT generation FROM public.email_verification_tokens WHERE id=$1")
            .bind(failed_generation_b)
            .fetch_one(&fixture.setup)
            .await
            .expect("read reserved administrative generation B");
    assert_eq!(failed_b_generation, 2);
    crate::modules::email_verification::repository::finalize_token_delivery(
        &fixture.runtime,
        failed_target.id,
        failed_generation_a,
    )
    .await
    .expect("complete delayed generation A finalization");
    let old_generation_usable: bool = sqlx::query_scalar(
        "SELECT used_at IS NULL AND expires_at>clock_timestamp() \
         FROM public.email_verification_tokens WHERE id=$1",
    )
    .bind(failed_generation_a)
    .fetch_one(&fixture.setup)
    .await
    .expect("read generation A after delayed finalization");
    assert!(old_generation_usable);

    let failure_receiver = tokio::spawn(receive_smtp_capture(
        fixture
            .smtp_listener
            .take()
            .expect("private SMTP receiver is available"),
        true,
        b"550 5.1.1 synthetic permanent rejection\r\n",
    ));
    let failure_state = fixture.state.clone();
    let failure_worker =
        tokio::spawn(async move { super::email_worker::process_one(&failure_state).await });
    let (listener, _) = failure_receiver
        .await
        .expect("permanent-rejection SMTP receiver task completes");
    fixture.smtp_listener = Some(listener);
    assert!(failure_worker
        .await
        .expect("permanent-rejection worker task completes")
        .expect("permanent-rejection worker records a terminal outcome"));
    let failure_intent: (String, Option<Uuid>, bool) = sqlx::query_as(
        "SELECT state,verification_token_id,token_finalized_at IS NOT NULL \
         FROM public.administrative_email_intents WHERE operation_id=$1",
    )
    .bind(failed_operation)
    .fetch_one(&fixture.setup)
    .await
    .expect("read failed administrative verification intent");
    assert_eq!(failure_intent, ("failed".into(), None, false));
    let failed_target_old_code_is_usable: bool = sqlx::query_scalar(
        "SELECT used_at IS NULL AND expires_at>clock_timestamp() \
         FROM public.email_verification_tokens WHERE id=$1",
    )
    .bind(failed_generation_a)
    .fetch_one(&fixture.setup)
    .await
    .expect("verify failed generation B preserved generation A");
    assert!(failed_target_old_code_is_usable);
    let old_code_response = fixture
        .request(
            fixture.router.clone(),
            Method::POST,
            "/auth/email-verification/verify",
            Some(&failed_target.token),
            json!({ "code": failed_generation_a_code }),
        )
        .await;
    assert_eq!(old_code_response.status(), StatusCode::OK);
    let old_code_verified: bool =
        sqlx::query_scalar("SELECT email_verified_at IS NOT NULL FROM public.users WHERE id=$1")
            .bind(failed_target.id)
            .fetch_one(&fixture.setup)
            .await
            .expect("read account verified by retained generation A");
    assert!(old_code_verified);

    // A reserved public generation must not hide an older code during SMTP delivery
    let inflight_target = fixture.target("user", "active", false).await;
    let inflight_generation_a_code = send_public_verification(
        &mut fixture,
        &inflight_target,
        "/auth/email-verification/send",
    )
    .await;
    let inflight_generation_a: Uuid = sqlx::query_scalar(
        "SELECT id FROM public.email_verification_tokens WHERE user_id=$1 AND generation=1",
    )
    .bind(inflight_target.id)
    .fetch_one(&fixture.setup)
    .await
    .expect("read delivered public generation A before its resend");
    sqlx::query(
        "UPDATE public.email_verification_tokens \
         SET created_at=clock_timestamp()-INTERVAL '181 seconds' WHERE id=$1",
    )
    .bind(inflight_generation_a)
    .execute(&fixture.setup)
    .await
    .expect("age generation A beyond the public resend cooldown");

    let listener = fixture
        .smtp_listener
        .take()
        .expect("private SMTP listener is available");
    let (data_started_tx, data_started_rx) = tokio::sync::oneshot::channel();
    let (data_reply_tx, data_reply_rx) = tokio::sync::oneshot::channel();
    let receiver = tokio::spawn(receive_smtp_capture_with_reply(
        listener,
        false,
        async move {
            data_started_tx
                .send(())
                .expect("verification test waits for the stalled DATA reply");
            data_reply_rx
                .await
                .expect("verification test supplies the SMTP DATA response")
        },
    ));
    let resend_router = fixture.router.clone();
    let resend_token = inflight_target.token.clone();
    let public_resend = tokio::spawn(async move {
        request_with_ip(
            resend_router,
            Method::POST,
            "/auth/email-verification/resend".into(),
            Some(resend_token),
            json!({}),
            120,
        )
        .await
    });
    tokio::time::timeout(Duration::from_secs(10), data_started_rx)
        .await
        .expect("public resend reaches the unacknowledged DATA boundary")
        .expect("SMTP receiver reports the stalled DATA boundary");
    let inflight_generation_b: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM public.email_verification_tokens \
         WHERE user_id=$1 AND generation=2",
    )
    .bind(inflight_target.id)
    .fetch_optional(&fixture.setup)
    .await
    .expect("read the reserved public generation B");
    assert!(inflight_generation_b.is_some());
    let inflight_old_code_response = fixture
        .request(
            fixture.router.clone(),
            Method::POST,
            "/auth/email-verification/verify",
            Some(&inflight_target.token),
            json!({ "code": inflight_generation_a_code }),
        )
        .await;
    assert_eq!(inflight_old_code_response.status(), StatusCode::OK);
    data_reply_tx
        .send(b"550 5.1.1 synthetic public resend rejection\r\n")
        .unwrap();
    let public_resend_response = tokio::time::timeout(Duration::from_secs(10), public_resend)
        .await
        .expect("failed public resend returns within the bounded SMTP operation")
        .unwrap();
    assert_eq!(
        public_resend_response.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    let (listener, _) = receiver
        .await
        .expect("stalled public SMTP receiver task completes after rejection");
    fixture.smtp_listener = Some(listener);
    let failed_public_resend_state: (bool, bool, i64) = sqlx::query_as(
        "SELECT older.used_at IS NOT NULL, users.email_verified_at IS NOT NULL, \
         (SELECT count(*) FROM public.email_verification_tokens newer \
          WHERE newer.user_id=users.id AND newer.generation=2) \
         FROM public.email_verification_tokens older \
         JOIN public.users ON users.id=older.user_id WHERE older.id=$1",
    )
    .bind(inflight_generation_a)
    .fetch_one(&fixture.setup)
    .await
    .expect("confirm old proof succeeded and failed resend was removed");
    assert_eq!(failed_public_resend_state, (true, true, 0));

    // Failed public delivery also preserves an older code that was not consumed in flight
    let failed_public_target = fixture.target("user", "active", false).await;
    let failed_public_generation_a_code = send_public_verification(
        &mut fixture,
        &failed_public_target,
        "/auth/email-verification/send",
    )
    .await;
    let failed_public_generation_a: Uuid = sqlx::query_scalar(
        "SELECT id FROM public.email_verification_tokens WHERE user_id=$1 AND generation=1",
    )
    .bind(failed_public_target.id)
    .fetch_one(&fixture.setup)
    .await
    .expect("read public generation A before a rejected public resend");
    sqlx::query(
        "UPDATE public.email_verification_tokens \
         SET created_at=clock_timestamp()-INTERVAL '181 seconds' WHERE id=$1",
    )
    .bind(failed_public_generation_a)
    .execute(&fixture.setup)
    .await
    .expect("age public generation A beyond the resend cooldown");
    let listener = fixture
        .smtp_listener
        .take()
        .expect("private SMTP listener is available");
    let (data_started_tx, data_started_rx) = tokio::sync::oneshot::channel();
    let (data_reply_tx, data_reply_rx) = tokio::sync::oneshot::channel();
    let receiver = tokio::spawn(receive_smtp_capture_with_reply(
        listener,
        false,
        async move {
            data_started_tx
                .send(())
                .expect("verification test waits for the failed DATA result");
            data_reply_rx
                .await
                .expect("verification test supplies the failed DATA result")
        },
    ));
    let resend_router = fixture.router.clone();
    let resend_token = failed_public_target.token.clone();
    let failed_public_resend = tokio::spawn(async move {
        request_with_ip(
            resend_router,
            Method::POST,
            "/auth/email-verification/resend".into(),
            Some(resend_token),
            json!({}),
            121,
        )
        .await
    });
    tokio::time::timeout(Duration::from_secs(10), data_started_rx)
        .await
        .expect("public resend reaches the rejected DATA boundary")
        .expect("SMTP receiver reports the rejected DATA boundary");
    let pending_public_generation_b: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM public.email_verification_tokens \
         WHERE user_id=$1 AND generation=2",
    )
    .bind(failed_public_target.id)
    .fetch_optional(&fixture.setup)
    .await
    .expect("read the public generation B reserved before SMTP acceptance");
    assert!(pending_public_generation_b.is_some());
    data_reply_tx
        .send(b"550 5.1.1 synthetic public resend rejection\r\n")
        .unwrap();
    let failed_public_response =
        tokio::time::timeout(Duration::from_secs(10), failed_public_resend)
            .await
            .expect("failed public resend returns within the SMTP bound")
            .unwrap();
    assert_eq!(
        failed_public_response.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    let (listener, _) = receiver
        .await
        .expect("failed public SMTP receiver task completes");
    fixture.smtp_listener = Some(listener);
    let preserved_public_code: bool = sqlx::query_scalar(
        "SELECT used_at IS NULL AND expires_at>clock_timestamp() \
         FROM public.email_verification_tokens WHERE id=$1",
    )
    .bind(failed_public_generation_a)
    .fetch_one(&fixture.setup)
    .await
    .expect("read generation A after rejected public resend");
    assert!(preserved_public_code);
    let failed_public_generation_b_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM public.email_verification_tokens \
         WHERE user_id=$1 AND generation=2",
    )
    .bind(failed_public_target.id)
    .fetch_one(&fixture.setup)
    .await
    .expect("verify rejected generation B was removed");
    assert_eq!(failed_public_generation_b_count, 0);
    let failed_public_old_code_response = fixture
        .request(
            fixture.router.clone(),
            Method::POST,
            "/auth/email-verification/verify",
            Some(&failed_public_target.token),
            json!({ "code": failed_public_generation_a_code }),
        )
        .await;
    assert_eq!(failed_public_old_code_response.status(), StatusCode::OK);

    let replacement_target = fixture.target("user", "active", false).await;
    let generation_a_code = send_public_verification(
        &mut fixture,
        &replacement_target,
        "/auth/email-verification/send",
    )
    .await;
    let generation_a: Uuid = sqlx::query_scalar(
        "SELECT id FROM public.email_verification_tokens WHERE user_id=$1 AND generation=1",
    )
    .bind(replacement_target.id)
    .fetch_one(&fixture.setup)
    .await
    .expect("read public verification generation A");
    let generation_a_matches_email: bool = sqlx::query_scalar(
        "SELECT token_hash=$2 FROM public.email_verification_tokens WHERE id=$1",
    )
    .bind(generation_a)
    .bind(crate::common::tokens::sha256_hex(&generation_a_code))
    .fetch_one(&fixture.setup)
    .await
    .expect("compare delivered generation A code with its stored hash");
    assert!(generation_a_matches_email);
    sqlx::query(
        "UPDATE public.email_verification_tokens \
         SET created_at=clock_timestamp()-INTERVAL '181 seconds' WHERE id=$1",
    )
    .bind(generation_a)
    .execute(&fixture.setup)
    .await
    .expect("age public generation A beyond its resend cooldown");

    let public_generation_b_code = send_public_verification(
        &mut fixture,
        &replacement_target,
        "/auth/email-verification/resend",
    )
    .await;
    let public_generation_b: Uuid = sqlx::query_scalar(
        "SELECT id FROM public.email_verification_tokens WHERE user_id=$1 AND generation=2",
    )
    .bind(replacement_target.id)
    .fetch_one(&fixture.setup)
    .await
    .expect("read confirmed public verification generation B");
    let public_generation_b_retired_old_a: bool = sqlx::query_scalar(
        "SELECT used_at IS NOT NULL FROM public.email_verification_tokens WHERE id=$1",
    )
    .bind(generation_a)
    .fetch_one(&fixture.setup)
    .await
    .expect("read retired generation A after public resend");
    assert!(public_generation_b_retired_old_a);
    let public_generation_b_matches_email: bool = sqlx::query_scalar(
        "SELECT token_hash=$2 AND used_at IS NULL AND expires_at>clock_timestamp() \
         FROM public.email_verification_tokens WHERE id=$1",
    )
    .bind(public_generation_b)
    .bind(crate::common::tokens::sha256_hex(&public_generation_b_code))
    .fetch_one(&fixture.setup)
    .await
    .expect("compare confirmed public generation B code with its active token");
    assert!(public_generation_b_matches_email);
    sqlx::query(
        "UPDATE public.email_verification_tokens \
         SET created_at=clock_timestamp()-INTERVAL '181 seconds' WHERE id=$1",
    )
    .bind(public_generation_b)
    .execute(&fixture.setup)
    .await
    .expect("age public generation B beyond its resend cooldown");

    let (replacement_operation, admin_generation_c) = accept_admin_email_operation(
        &mut fixture,
        &admin,
        &replacement_target,
        "resend_email_verification",
        "email-verification",
    )
    .await;
    let delayed_finalization =
        crate::modules::email_verification::repository::finalize_token_delivery(
            &fixture.runtime,
            replacement_target.id,
            public_generation_b,
        );
    let success_receiver = tokio::spawn(receive_smtp_capture(
        fixture
            .smtp_listener
            .take()
            .expect("private SMTP receiver is available"),
        true,
        b"250 queued\r\n",
    ));
    let success_state = fixture.state.clone();
    let success_worker =
        tokio::spawn(async move { super::email_worker::process_one(&success_state).await });
    let (delayed_result, worker_result) = tokio::join!(delayed_finalization, success_worker);
    delayed_result.expect("concurrent delayed generation B finalization completes");
    assert!(worker_result
        .expect("successful administrative worker task completes")
        .expect("successful administrative worker records submission"));
    let (listener, successful_admin_email) = success_receiver
        .await
        .expect("successful administrative SMTP receiver task completes");
    fixture.smtp_listener = Some(listener);
    let admin_generation_c_code = code_from_smtp_message(&successful_admin_email, true);
    let generation_states: Vec<(i64, bool)> = sqlx::query_as(
        "SELECT generation, used_at IS NULL FROM public.email_verification_tokens \
         WHERE user_id=$1 ORDER BY generation",
    )
    .bind(replacement_target.id)
    .fetch_all(&fixture.setup)
    .await
    .expect("read all replacement verification generations");
    assert_eq!(generation_states, [(1, false), (2, false), (3, true)]);
    let successful_intent: (String, bool) = sqlx::query_as(
        "SELECT state,token_finalized_at IS NOT NULL \
         FROM public.administrative_email_intents WHERE operation_id=$1",
    )
    .bind(replacement_operation)
    .fetch_one(&fixture.setup)
    .await
    .expect("read successfully submitted generation C intent");
    assert_eq!(successful_intent, ("submitted".into(), true));

    crate::modules::email_verification::repository::finalize_token_delivery(
        &fixture.runtime,
        replacement_target.id,
        generation_a,
    )
    .await
    .expect("late generation A finalization completes after generation C");
    let generation_c_stays_usable: bool = sqlx::query_scalar(
        "SELECT used_at IS NULL AND expires_at>clock_timestamp() \
         FROM public.email_verification_tokens WHERE id=$1",
    )
    .bind(admin_generation_c)
    .fetch_one(&fixture.setup)
    .await
    .expect("verify late generation A finalization preserved C");
    assert!(generation_c_stays_usable);
    let generation_c_response = fixture
        .request(
            fixture.router.clone(),
            Method::POST,
            "/auth/email-verification/verify",
            Some(&replacement_target.token),
            json!({ "code": admin_generation_c_code }),
        )
        .await;
    assert_eq!(generation_c_response.status(), StatusCode::OK);
    let replacement_target_verified: bool =
        sqlx::query_scalar("SELECT email_verified_at IS NOT NULL FROM public.users WHERE id=$1")
            .bind(replacement_target.id)
            .fetch_one(&fixture.setup)
            .await
            .expect("read target verified by generation C");
    assert!(replacement_target_verified);
}

#[tokio::test]
#[ignore = "requires its fresh, isolated S04 administrative recovery cooldown database"]
async fn s04_admin_recovery_cooldown_ignores_consumed_unknown_token_and_preserves_live_unknown_block(
) {
    let mut fixture = Fixture::new_for_case(
        "S04_ADMIN_RECOVERY_COOLDOWN_TEST_DATABASE_NAME",
        "aa_rbac_closure_s04_admin_recovery_cooldown_",
        "S04_ADMIN_RECOVERY_COOLDOWN_TEST_SETUP_DATABASE_URL",
        "S04_ADMIN_RECOVERY_COOLDOWN_TEST_RUNTIME_DATABASE_URL",
    )
    .await;
    let admin = fixture.actor("admin").await;
    let log_config = AppConfig {
        jwt_access_secret: JWT_SECRET.into(),
        email_provider: "log".into(),
        email_from: "no-reply@atlas.test".into(),
        redis_enabled: false,
        google_oauth_enabled: false,
        turnstile_enabled: false,
        ..AppConfig::default()
    };
    let log_sender = DynEmailSender::from_config(&log_config).expect("build isolated log sender");
    let log_state = AppState::new(
        log_config,
        fixture.runtime.clone(),
        None,
        reqwest::Client::new(),
        log_sender,
    );
    assert!(log_state.redis.is_none());
    let log_router = build_app(log_state);

    let recovered_target = fixture.target("user", "active", true).await;
    let (recovery_operation, recovery_token) = accept_admin_email_operation(
        &mut fixture,
        &admin,
        &recovered_target,
        "send_password_recovery_email",
        "password-recovery",
    )
    .await;
    let receiver = tokio::spawn(disconnect_smtp_after_data(
        fixture
            .smtp_listener
            .take()
            .expect("private SMTP receiver is available"),
    ));
    let recovery_state = fixture.state.clone();
    let recovery_worker =
        tokio::spawn(async move { super::email_worker::process_one(&recovery_state).await });
    let (listener, recovery_email) = receiver
        .await
        .expect("ambiguous SMTP receiver task completes");
    fixture.smtp_listener = Some(listener);
    assert!(recovery_worker
        .await
        .expect("ambiguous recovery worker task completes")
        .expect("ambiguous recovery worker records its outcome"));
    let recovery_state: String = sqlx::query_scalar(
        "SELECT state FROM public.administrative_email_intents WHERE operation_id=$1",
    )
    .bind(recovery_operation)
    .fetch_one(&fixture.setup)
    .await
    .expect("read uncertain recovery delivery state");
    assert_eq!(recovery_state, "dispatch_unknown");
    let recovery_code = code_from_smtp_message(&recovery_email, false);
    sqlx::query(
        "UPDATE public.password_reset_tokens \
         SET created_at=clock_timestamp()-INTERVAL '181 seconds' WHERE id=$1",
    )
    .bind(recovery_token)
    .execute(&fixture.setup)
    .await
    .expect("age possibly-delivered recovery token past the ordinary cooldown");
    let aged_recovery_token: (bool, bool) = sqlx::query_as(
        "SELECT created_at<=clock_timestamp()-INTERVAL '180 seconds', \
                expires_at>clock_timestamp() FROM public.password_reset_tokens WHERE id=$1",
    )
    .bind(recovery_token)
    .fetch_one(&fixture.setup)
    .await
    .expect("verify aged recovery token remains unexpired");
    assert_eq!(aged_recovery_token, (true, true));

    let confirmation = fixture
        .request(
            fixture.router.clone(),
            Method::POST,
            "/auth/password-reset/confirm",
            None,
            json!({
                "email": recovered_target.email,
                "code": recovery_code,
                "new_password": "Recovered-Password-42"
            }),
        )
        .await;
    assert_eq!(confirmation.status(), StatusCode::OK);
    let consumed_unknown_token: (bool, String) = sqlx::query_as(
        "SELECT used_at IS NOT NULL, i.state FROM public.password_reset_tokens t \
         JOIN public.administrative_email_intents i ON i.recovery_token_id=t.id \
         WHERE t.id=$1",
    )
    .bind(recovery_token)
    .fetch_one(&fixture.setup)
    .await
    .expect("verify successful recovery consumed the uncertain token");
    assert_eq!(consumed_unknown_token, (true, "dispatch_unknown".into()));
    let request_before: i64 =
        sqlx::query_scalar("SELECT count(*) FROM public.password_reset_tokens WHERE user_id=$1")
            .bind(recovered_target.id)
            .fetch_one(&fixture.setup)
            .await
            .expect("count recovery tokens before the eligible request");
    let eligible_request = fixture
        .request(
            log_router.clone(),
            Method::POST,
            "/auth/password-reset/request",
            None,
            json!({ "email": recovered_target.email }),
        )
        .await;
    assert_eq!(eligible_request.status(), StatusCode::OK);
    let request_after: i64 =
        sqlx::query_scalar("SELECT count(*) FROM public.password_reset_tokens WHERE user_id=$1")
            .bind(recovered_target.id)
            .fetch_one(&fixture.setup)
            .await
            .expect("count recovery tokens after the eligible request");
    assert_eq!(request_before, 1);
    assert_eq!(request_after, 2);

    let unresolved_target = fixture.target("user", "active", true).await;
    let (unresolved_operation, unresolved_token) = accept_admin_email_operation(
        &mut fixture,
        &admin,
        &unresolved_target,
        "send_password_recovery_email",
        "password-recovery",
    )
    .await;
    let receiver = tokio::spawn(disconnect_smtp_after_data(
        fixture
            .smtp_listener
            .take()
            .expect("private SMTP receiver is available"),
    ));
    let unresolved_state = fixture.state.clone();
    let unresolved_worker =
        tokio::spawn(async move { super::email_worker::process_one(&unresolved_state).await });
    let (listener, _) = receiver
        .await
        .expect("unresolved SMTP receiver task completes");
    fixture.smtp_listener = Some(listener);
    assert!(unresolved_worker
        .await
        .expect("unresolved worker task completes")
        .expect("unresolved worker records its outcome"));
    let unresolved_state: String = sqlx::query_scalar(
        "SELECT state FROM public.administrative_email_intents WHERE operation_id=$1",
    )
    .bind(unresolved_operation)
    .fetch_one(&fixture.setup)
    .await
    .expect("read unresolved recovery delivery state");
    assert_eq!(unresolved_state, "dispatch_unknown");
    let unresolved_token_state: (bool, bool) = sqlx::query_as(
        "SELECT used_at IS NULL, expires_at>clock_timestamp() \
         FROM public.password_reset_tokens WHERE id=$1",
    )
    .bind(unresolved_token)
    .fetch_one(&fixture.setup)
    .await
    .expect("verify unresolved recovery token remains live");
    assert_eq!(unresolved_token_state, (true, true));
    sqlx::query(
        "UPDATE public.password_reset_tokens \
         SET created_at=clock_timestamp()-INTERVAL '181 seconds' WHERE id=$1",
    )
    .bind(unresolved_token)
    .execute(&fixture.setup)
    .await
    .expect("age live unresolved token past the ordinary cooldown");
    let unresolved_before: i64 =
        sqlx::query_scalar("SELECT count(*) FROM public.password_reset_tokens WHERE user_id=$1")
            .bind(unresolved_target.id)
            .fetch_one(&fixture.setup)
            .await
            .expect("count unresolved tokens before a blocked request");
    let blocked_request = fixture
        .request(
            log_router,
            Method::POST,
            "/auth/password-reset/request",
            None,
            json!({ "email": unresolved_target.email }),
        )
        .await;
    assert_eq!(blocked_request.status(), StatusCode::OK);
    let unresolved_after: i64 =
        sqlx::query_scalar("SELECT count(*) FROM public.password_reset_tokens WHERE user_id=$1")
            .bind(unresolved_target.id)
            .fetch_one(&fixture.setup)
            .await
            .expect("count unresolved tokens after the blocked request");
    assert_eq!(unresolved_before, 1);
    assert_eq!(unresolved_after, 1);
}

async fn send_public_verification(fixture: &mut Fixture, target: &Actor, path: &str) -> String {
    let receiver = tokio::spawn(receive_smtp_capture(
        fixture
            .smtp_listener
            .take()
            .expect("private SMTP receiver is available"),
        false,
        b"250 queued\r\n",
    ));
    let response = fixture
        .request(
            fixture.router.clone(),
            Method::POST,
            path,
            Some(&target.token),
            json!({}),
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let (listener, message) = receiver
        .await
        .expect("public verification SMTP receiver task completes");
    fixture.smtp_listener = Some(listener);
    code_from_smtp_message(&message, true)
}

async fn accept_admin_email_operation(
    fixture: &mut Fixture,
    actor: &Actor,
    target: &Actor,
    action: &str,
    endpoint: &str,
) -> (Uuid, Uuid) {
    let confirmation = fixture.confirmation(actor, target, action).await;
    let proof = proof_input(&confirmation);
    let operation_id = Uuid::parse_str(
        proof["proof_id"]
            .as_str()
            .expect("administrative proof identifier"),
    )
    .expect("valid administrative proof identifier");
    let path = format!("/admin/users/{}/{endpoint}", target.id);
    let response = fixture
        .request(
            fixture.router.clone(),
            Method::POST,
            &path,
            Some(&actor.token),
            json!({
                "operation_id": operation_id,
                "expected_target": expected_target(target),
                "proof": proof
            }),
        )
        .await;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    let acceptance = body_json(response).await;
    assert_eq!(acceptance["data"]["operation_id"], operation_id.to_string());
    assert_eq!(acceptance["data"]["acceptance"], "durable");
    assert_eq!(acceptance["data"]["dispatch_state"], "pending");
    fixture.assert_no_smtp_connection().await;
    let token_id = match action {
        "send_password_recovery_email" => sqlx::query_scalar(
            "SELECT recovery_token_id FROM public.administrative_email_intents \
                 WHERE operation_id=$1",
        )
        .bind(operation_id)
        .fetch_one(&fixture.setup)
        .await
        .expect("read accepted administrative recovery token reference"),
        "resend_email_verification" => sqlx::query_scalar(
            "SELECT verification_token_id FROM public.administrative_email_intents \
                 WHERE operation_id=$1",
        )
        .bind(operation_id)
        .fetch_one(&fixture.setup)
        .await
        .expect("read accepted administrative verification token reference"),
        _ => panic!("unsupported isolated email operation"),
    };
    (operation_id, token_id)
}

fn code_from_smtp_message(message: &str, verification_code: bool) -> String {
    let code = message
        .lines()
        .find_map(|line| line.split_once("Code:").map(|(_, value)| value.trim()))
        .and_then(|value| value.split_whitespace().next())
        .filter(|value| value.len() == 8)
        .expect("synthetic SMTP email contains its eight-character code");
    let valid = if verification_code {
        code.bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    } else {
        code.bytes().all(|byte| byte.is_ascii_digit())
    };
    assert!(
        valid,
        "synthetic SMTP email contains the expected code format"
    );
    code.to_owned()
}

fn expected_target(actor: &Actor) -> Value {
    json!({
        "assigned_role": actor.role,
        "status": actor.status,
        "email_verified": actor.email_verified,
        "email": actor.email
    })
}

fn proof_input(confirmation: &Value) -> Value {
    json!({
        "proof_id": confirmation["data"]["proof_id"],
        "proof_secret": confirmation["data"]["proof_secret"]
    })
}

async fn insert_actor(pool: &PgPool, role: &str, password_hash: &str, encrypted: &str) -> Actor {
    insert_actor_state(pool, role, "active", true, password_hash, encrypted).await
}

async fn insert_actor_state(
    pool: &PgPool,
    role: &str,
    status: &str,
    verified: bool,
    password_hash: &str,
    encrypted: &str,
) -> Actor {
    let id = Uuid::new_v4();
    let email = format!("{id}@example.test");
    sqlx::query(
        "INSERT INTO public.users \
         (id,email,role,status,email_verified_at,password_hash,totp_enabled_at,totp_secret_encrypted) \
         VALUES ($1,$2,$3,$4,CASE WHEN $5 THEN clock_timestamp() ELSE NULL END,$6, \
                 clock_timestamp() - INTERVAL '10 seconds',$7)",
    )
    .bind(id)
    .bind(&email)
    .bind(role)
    .bind(status)
    .bind(verified)
    .bind(password_hash)
    .bind(encrypted)
    .execute(pool)
    .await
    .expect("insert synthetic RBAC account");
    let session_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO public.sessions \
         (id,user_id,expires_at,primary_authentication_method,primary_authentication_verified_at, \
          second_factor_type,second_factor_verified_at,administrative_security_epoch) \
         SELECT $1,id,clock_timestamp() + INTERVAL '1 hour','password', \
                clock_timestamp() - INTERVAL '2 seconds','totp', \
                clock_timestamp() - INTERVAL '1 second',administrative_security_epoch \
         FROM public.users WHERE id=$2",
    )
    .bind(session_id)
    .bind(id)
    .execute(pool)
    .await
    .expect("insert synthetic assured session");
    let token = encode_access_token(JWT_SECRET, id, session_id, 3_600)
        .expect("sign synthetic bearer token");
    Actor {
        id,
        session_id,
        token,
        email,
        role: role.to_owned(),
        status: status.to_owned(),
        email_verified: verified,
    }
}

async fn create_second_session(setup: &PgPool, actor: &Actor) -> Actor {
    let session_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO public.sessions \
         (id,user_id,expires_at,primary_authentication_method,primary_authentication_verified_at, \
          second_factor_type,second_factor_verified_at,administrative_security_epoch) \
         SELECT $1,id,clock_timestamp()+INTERVAL '1 hour','password', \
                clock_timestamp()-INTERVAL '2 seconds','totp', \
                clock_timestamp()-INTERVAL '1 second',administrative_security_epoch \
         FROM public.users WHERE id=$2",
    )
    .bind(session_id)
    .bind(actor.id)
    .execute(setup)
    .await
    .expect("insert second synthetic assured session");
    Actor {
        session_id,
        token: encode_access_token(JWT_SECRET, actor.id, session_id, 3_600)
            .expect("sign second synthetic bearer token"),
        ..actor.clone()
    }
}

async fn email_effect_counts(setup: &PgPool) -> (i64, i64, i64, i64) {
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM public.administrative_email_intents), \
                (SELECT count(*) FROM public.password_reset_tokens), \
                (SELECT count(*) FROM public.email_verification_tokens), \
                (SELECT count(*) FROM public.administrative_audit_events \
                 WHERE action IN ('password_recovery_requested','email_verification_requested') \
                   AND outcome='success')",
    )
    .fetch_one(setup)
    .await
    .expect("read isolated mail effects")
}

async fn body_json(response: axum::response::Response) -> Value {
    let bytes = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("read isolated HTTP response");
    serde_json::from_slice(&bytes).expect("decode isolated JSON response")
}

async fn assert_admin_error(
    response: axum::response::Response,
    expected_status: StatusCode,
    expected_code: &str,
    context: &str,
) {
    assert_eq!(response.status(), expected_status, "{context}");
    let body = body_json(response).await;
    assert_eq!(body["error"]["code"], expected_code, "{context}: {body}");
}

async fn request_with_ip(
    router: Router,
    method: Method,
    path: String,
    token: Option<String>,
    body: Value,
    client_host: u8,
) -> axum::response::Response {
    let mut builder = Request::builder().method(method.clone()).uri(path);
    let request_body = if method == Method::GET {
        Body::empty()
    } else {
        builder = builder.header(header::CONTENT_TYPE, "application/json");
        Body::from(body.to_string())
    };
    let mut request = builder
        .body(request_body)
        .expect("build concurrent HTTP request");
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from((
            [127, 0, 0, client_host],
            41_006,
        ))));
    if let Some(token) = token {
        request.headers_mut().insert(
            header::AUTHORIZATION,
            format!("Bearer {token}")
                .parse()
                .expect("valid bearer header"),
        );
    }
    router
        .oneshot(request)
        .await
        .expect("run concurrent API router")
}

async fn receive_one_smtp(listener: tokio::net::TcpListener) -> tokio::net::TcpListener {
    receive_smtp(listener, true).await
}

async fn receive_one_public_smtp(listener: tokio::net::TcpListener) -> tokio::net::TcpListener {
    receive_smtp(listener, false).await
}

async fn receive_smtp(
    listener: tokio::net::TcpListener,
    require_message_id: bool,
) -> tokio::net::TcpListener {
    receive_smtp_capture(listener, require_message_id, b"250 queued\r\n")
        .await
        .0
}

async fn receive_smtp_capture(
    listener: tokio::net::TcpListener,
    require_message_id: bool,
    data_reply: &'static [u8],
) -> (tokio::net::TcpListener, String) {
    receive_smtp_capture_with_reply(listener, require_message_id, async move { data_reply }).await
}

async fn receive_smtp_capture_with_reply<F>(
    listener: tokio::net::TcpListener,
    require_message_id: bool,
    data_reply: F,
) -> (tokio::net::TcpListener, String)
where
    F: Future<Output = &'static [u8]> + Send + 'static,
{
    let (stream, _) = tokio::time::timeout(Duration::from_secs(10), listener.accept())
        .await
        .expect("worker connects to private SMTP receiver")
        .expect("accept private SMTP connection");
    let mut reader = BufReader::new(stream);
    reader
        .get_mut()
        .write_all(b"220 private S04 receiver\r\n")
        .await
        .expect("greet private SMTP worker");
    let mut saw_message_id = false;
    let mut accepted_data_count = 0;
    let mut message = String::new();
    let mut data_reply = Some(data_reply);
    loop {
        let mut line = String::new();
        assert_ne!(
            tokio::time::timeout(Duration::from_secs(10), reader.read_line(&mut line))
                .await
                .expect("read SMTP command within bound")
                .expect("read SMTP command"),
            0,
            "SMTP worker closed before QUIT"
        );
        let command = line.to_ascii_uppercase();
        if command.starts_with("EHLO ") {
            reader
                .get_mut()
                .write_all(b"250 private S04 receiver\r\n")
                .await
                .expect("answer SMTP EHLO");
        } else if command.starts_with("MAIL FROM:") || command.starts_with("RCPT TO:") {
            reader
                .get_mut()
                .write_all(b"250 accepted\r\n")
                .await
                .expect("accept synthetic SMTP envelope");
        } else if command == "DATA\r\n" {
            reader
                .get_mut()
                .write_all(b"354 continue\r\n")
                .await
                .expect("accept SMTP DATA command");
            loop {
                let mut data_line = String::new();
                assert_ne!(
                    tokio::time::timeout(
                        Duration::from_secs(10),
                        reader.read_line(&mut data_line),
                    )
                    .await
                    .expect("read SMTP data within bound")
                    .expect("read SMTP data line"),
                    0,
                    "SMTP worker closed before DATA terminator"
                );
                if data_line == ".\r\n" {
                    break;
                }
                message.push_str(&data_line);
                if data_line.to_ascii_lowercase().starts_with("message-id:") {
                    saw_message_id = true;
                }
            }
            let reply = data_reply
                .take()
                .expect("one-shot DATA response future is consumed at most once")
                .await;
            reader
                .get_mut()
                .write_all(reply)
                .await
                .expect("acknowledge complete private SMTP DATA");
            accepted_data_count += 1;
        } else if command == "QUIT\r\n" {
            reader
                .get_mut()
                .write_all(b"221 closing\r\n")
                .await
                .expect("close private SMTP session");
            break;
        } else {
            panic!("unexpected private SMTP protocol command");
        }
    }
    assert_eq!(
        accepted_data_count, 1,
        "one complete message per SMTP connection"
    );
    assert!(
        !require_message_id || saw_message_id,
        "message carries stable administrative Message-ID"
    );
    drop(reader);
    (listener, message)
}

async fn disconnect_smtp_after_data(
    listener: tokio::net::TcpListener,
) -> (tokio::net::TcpListener, String) {
    let (stream, _) = tokio::time::timeout(Duration::from_secs(10), listener.accept())
        .await
        .expect("worker connects to private SMTP receiver")
        .expect("accept private SMTP connection");
    let mut reader = BufReader::new(stream);
    reader
        .get_mut()
        .write_all(b"220 private S04 receiver\r\n")
        .await
        .expect("greet private SMTP worker");
    loop {
        let mut line = String::new();
        assert_ne!(
            tokio::time::timeout(Duration::from_secs(10), reader.read_line(&mut line))
                .await
                .expect("read SMTP command within bound")
                .expect("read SMTP command"),
            0,
            "SMTP worker closed before DATA"
        );
        let command = line.to_ascii_uppercase();
        if command.starts_with("EHLO ") {
            reader
                .get_mut()
                .write_all(b"250 private S04 receiver\r\n")
                .await
                .expect("answer SMTP EHLO");
        } else if command.starts_with("MAIL FROM:") || command.starts_with("RCPT TO:") {
            reader
                .get_mut()
                .write_all(b"250 accepted\r\n")
                .await
                .expect("accept synthetic SMTP envelope");
        } else if command == "DATA\r\n" {
            reader
                .get_mut()
                .write_all(b"354 continue\r\n")
                .await
                .expect("accept SMTP DATA command");
            let mut message = String::new();
            loop {
                let mut data_line = String::new();
                assert_ne!(
                    tokio::time::timeout(
                        Duration::from_secs(10),
                        reader.read_line(&mut data_line),
                    )
                    .await
                    .expect("read SMTP data within bound")
                    .expect("read SMTP data line"),
                    0,
                    "SMTP worker closed before DATA terminator"
                );
                if data_line == ".\r\n" {
                    break;
                }
                message.push_str(&data_line);
            }
            drop(reader);
            return (listener, message);
        } else {
            panic!("unexpected private SMTP protocol command before DATA");
        }
    }
}

async fn install_audit_failure(setup: &PgPool) {
    sqlx::query(
        "CREATE FUNCTION public.s04_reject_required_email_audit() RETURNS trigger \
         LANGUAGE plpgsql AS $$ BEGIN \
           IF NEW.action = 'password_recovery_requested' THEN \
             RAISE EXCEPTION 'isolated S04 required audit fault'; \
           END IF; \
           RETURN NEW; \
         END $$",
    )
    .execute(setup)
    .await
    .expect("install isolated required-audit failure");
    sqlx::query(
        "CREATE TRIGGER s04_reject_required_email_audit \
         BEFORE INSERT ON public.administrative_audit_events \
         FOR EACH ROW EXECUTE FUNCTION public.s04_reject_required_email_audit()",
    )
    .execute(setup)
    .await
    .expect("attach isolated required-audit failure");
}

async fn remove_audit_failure(setup: &PgPool) {
    sqlx::query(
        "DROP TRIGGER s04_reject_required_email_audit ON public.administrative_audit_events",
    )
    .execute(setup)
    .await
    .expect("remove isolated required-audit failure");
    sqlx::query("DROP FUNCTION public.s04_reject_required_email_audit()")
        .execute(setup)
        .await
        .expect("remove isolated required-audit function");
}

async fn install_insert_failure(setup: &PgPool, point: &str) {
    let (table, trigger) = match point {
        "token" => ("password_reset_tokens", "s04_reject_reset_token"),
        "intent" => ("administrative_email_intents", "s04_reject_email_intent"),
        _ => panic!("unsupported isolated failure point"),
    };
    let function = format!("{trigger}_fn");
    sqlx::query(&format!(
        "CREATE FUNCTION public.{function}() RETURNS trigger LANGUAGE plpgsql AS $$ \
         BEGIN RAISE EXCEPTION 'isolated S04 {point} insert fault'; END $$"
    ))
    .execute(setup)
    .await
    .expect("install isolated insert failure function");
    sqlx::query(&format!(
        "CREATE TRIGGER {trigger} BEFORE INSERT ON public.{table} \
         FOR EACH ROW EXECUTE FUNCTION public.{function}()"
    ))
    .execute(setup)
    .await
    .expect("install isolated insert failure trigger");
}

async fn remove_insert_failure(setup: &PgPool, point: &str) {
    let (table, trigger) = match point {
        "token" => ("password_reset_tokens", "s04_reject_reset_token"),
        "intent" => ("administrative_email_intents", "s04_reject_email_intent"),
        _ => panic!("unsupported isolated failure point"),
    };
    let function = format!("{trigger}_fn");
    sqlx::query(&format!("DROP TRIGGER {trigger} ON public.{table}"))
        .execute(setup)
        .await
        .expect("remove isolated insert failure trigger");
    sqlx::query(&format!("DROP FUNCTION public.{function}()"))
        .execute(setup)
        .await
        .expect("remove isolated insert failure function");
}
