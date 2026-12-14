//! Production selected-session revocation and refresh rotation interleavings

#[path = "support/auth_closure.rs"]
mod auth_closure;

use api::common::{crypto, email::DynEmailSender, jwt::encode_access_token};
use api::{build_app, config::AppConfig, AppState};
use axum::{
    body::{to_bytes, Body},
    extract::ConnectInfo,
    http::{Request, StatusCode},
    Router,
};
use serde_json::{json, Value};
use sqlx::PgPool;
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
};
use tower::ServiceExt;
use uuid::Uuid;

const KEY: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const JWT: &str = "isolated-s03-uncertainty-bearer-signing-secret";
const PASSWORD: &str = "Isolated-S03-Uncertainty-Password-42";

struct Actor {
    id: Uuid,
    token: String,
}
async fn actor(pool: &PgPool, encrypted: &str, hash: &str) -> Actor {
    let id = Uuid::new_v4();
    let session = Uuid::new_v4();
    sqlx::query("INSERT INTO public.users(id,email,role,status,email_verified_at,password_hash,totp_enabled_at,totp_secret_encrypted) VALUES($1,$2,'user','active',clock_timestamp(),$3,clock_timestamp()-interval '10 seconds',$4)")
        .bind(id).bind(format!("{id}@example.test")).bind(hash).bind(encrypted).execute(pool).await.unwrap();
    sqlx::query("INSERT INTO public.sessions(id,user_id,expires_at,primary_authentication_method,primary_authentication_verified_at,second_factor_type,second_factor_verified_at,administrative_security_epoch) SELECT $1,id,clock_timestamp()+interval '1 hour','password',clock_timestamp()-interval '2 seconds','totp',clock_timestamp()-interval '1 second',administrative_security_epoch FROM public.users WHERE id=$2")
        .bind(session).bind(id).execute(pool).await.unwrap();
    Actor {
        id,
        token: encode_access_token(JWT, id, session, 3600).unwrap(),
    }
}
fn app(pool: PgPool) -> Router {
    let config = AppConfig {
        jwt_access_secret: JWT.into(),
        totp_encryption_key: KEY.into(),
        email_provider: "disabled".into(),
        google_oauth_enabled: false,
        turnstile_enabled: false,
        ..AppConfig::default()
    };
    build_app(AppState::new(
        config,
        pool,
        None,
        reqwest::Client::new(),
        DynEmailSender::Disabled,
    ))
}
async fn request(
    app: &Router,
    method: &str,
    path: &str,
    token: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header("authorization", format!("Bearer {token}"));
    let body = if let Some(body) = body {
        builder = builder.header("content-type", "application/json");
        Body::from(serde_json::to_vec(&body).unwrap())
    } else {
        Body::empty()
    };
    let mut request = builder.body(body).unwrap();
    request.extensions_mut().insert(ConnectInfo(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(10, 8, 1, 1)),
        45001,
    )));
    let response = app.clone().oneshot(request).await.unwrap();
    if path.starts_with("/admin/") {
        assert_eq!(
            response.headers().get("cache-control").unwrap(),
            "private, no-store"
        );
    }
    let status = response.status();
    let body = to_bytes(response.into_body(), 8192).await.unwrap();
    (status, serde_json::from_slice(&body).unwrap())
}
fn expected(target: Uuid) -> Value {
    json!({"assigned_role":"user","status":"active","email_verified":true,"email":format!("{target}@example.test")})
}
async fn confirm(
    app: &Router,
    owner: &Actor,
    target: Uuid,
    secret: &[u8],
    selector: Option<Uuid>,
) -> Value {
    let code = api::modules::two_factor::service::build_totp(secret, "S03", "fixture")
        .unwrap()
        .generate_current()
        .unwrap();
    let (action, parameters) = match selector {
        Some(id) => ("revoke_session", json!({"management_id":id})),
        None => ("suspend_account", json!({})),
    };
    let (status, result) = request(
        app,
        "POST",
        "/admin/confirmations",
        &owner.token,
        Some(
            json!({"action":action,"target_user_id":target,"expected_target":expected(target),
        "password":PASSWORD,"totp_code":code,"parameters":parameters}),
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "confirmation failed: {}",
        result["error"]["code"]
    );
    result["data"].clone()
}
fn mutation(target: Uuid, proof: &Value, id: Uuid) -> Value {
    json!({"operation_id":id,"expected_target":expected(target),"proof":{"proof_id":proof["proof_id"],"proof_secret":proof["proof_secret"]}})
}
async fn state(
    pool: &PgPool,
    target: Uuid,
    selector: Option<Uuid>,
    id: Uuid,
) -> (String, bool, i64, bool, bool) {
    let (status, consumed, audits): (String, bool, i64) = sqlx::query_as("SELECT u.status,p.consumed_at IS NOT NULL,(SELECT count(*) FROM public.administrative_audit_events WHERE event_id=$2) FROM public.users u JOIN public.administrative_action_proofs p ON p.id=$2 WHERE u.id=$1")
        .bind(target).bind(id).fetch_one(pool).await.unwrap();
    let (session_revoked, tokens_revoked) = if let Some(id) = selector {
        sqlx::query_as("SELECT s.revoked_at IS NOT NULL, NOT EXISTS (SELECT 1 FROM public.refresh_tokens t WHERE t.session_id=s.id AND t.revoked_at IS NULL) FROM public.sessions s WHERE s.id=$1")
            .bind(id).fetch_one(pool).await.unwrap()
    } else {
        (false, false)
    };
    (status, consumed, audits, session_revoked, tokens_revoked)
}
async fn selected_session(pool: &PgPool, target: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO public.sessions(id,user_id,expires_at) VALUES($1,$2,clock_timestamp()+interval '1 hour')")
        .bind(id).bind(target).execute(pool).await.unwrap();
    sqlx::query("INSERT INTO public.refresh_tokens(id,session_id,token_hash,token_family_id,expires_at) VALUES($1,$2,$3,$4,clock_timestamp()+interval '1 hour')")
        .bind(Uuid::new_v4()).bind(id).bind(Uuid::new_v4().to_string()).bind(Uuid::new_v4()).execute(pool).await.unwrap();
    id
}
fn route(target: Uuid, selector: Option<Uuid>) -> String {
    match selector {
        Some(id) => format!("/admin/users/{target}/sessions/{id}/revoke"),
        None => format!("/admin/users/{target}/suspend"),
    }
}

#[tokio::test]
#[ignore = "requires explicitly authorized isolated PostgreSQL identities and database"]
async fn s03_rotation_and_selected_revocation_both_orders() {
    let pools = auth_closure::pools_for_case(
        "S03_CONCURRENCY_DATABASE_NAME",
        "aa_rbac_closure_s03_",
        "S03_CONCURRENCY_SETUP_URL",
        "S03_CONCURRENCY_RUNTIME_URL",
    )
    .await;
    let major: i32 = sqlx::query_scalar("SELECT current_setting('server_version_num')::int/10000")
        .fetch_one(&pools.setup)
        .await
        .unwrap();
    assert_eq!(major, 19);
    let existing: i64 = sqlx::query_scalar("SELECT count(*) FROM public.owner_assignment")
        .fetch_one(&pools.setup)
        .await
        .unwrap();
    assert_eq!(existing, 0);
    let secret = totp_rs::Secret::default().to_bytes().unwrap();
    let encrypted =
        crypto::totp::encrypt_totp_secret(&crypto::totp::parse_totp_key_hex(KEY).unwrap(), &secret)
            .unwrap();
    let hash = crypto::hash_password(PASSWORD).unwrap();
    let owner = actor(&pools.setup, &encrypted, &hash).await;
    let event: Uuid = sqlx::query_scalar("INSERT INTO public.administrative_audit_events(actor_kind,target_user_id,action,outcome,reason,before_role,after_role,correlation_id) VALUES('private_provisioner',$1,'owner_provisioned','success','owner_provisioning','user','owner',$2) RETURNING event_id")
        .bind(owner.id).bind(Uuid::new_v4()).fetch_one(&pools.setup).await.unwrap();
    sqlx::query("INSERT INTO public.owner_assignment(user_id,audit_event_id) VALUES($1,$2)")
        .bind(owner.id)
        .bind(event)
        .execute(&pools.setup)
        .await
        .unwrap();
    let app = app(pools.runtime.clone());
    let runtime_role = std::env::var("AUTH_CLOSURE_RUNTIME_ROLE").expect("isolated runtime role");
    assert!(runtime_role
        .bytes()
        .all(|v| v.is_ascii_alphanumeric() || v == b'_'));
    for scenario in 0..3 {
        let rotation_first = scenario == 0;
        let crossing = scenario == 2;
        let target = actor(&pools.setup, &encrypted, &hash).await;
        let selector = selected_session(&pools.setup, target.id).await;
        let sibling = selected_session(&pools.setup, target.id).await;
        let raw = api::common::tokens::generate_refresh_token();
        api::modules::refresh_tokens::repository::create_refresh_token(
            &pools.setup,
            selector,
            &api::common::tokens::hash_refresh_token(&raw),
            Uuid::new_v4(),
            None,
            7,
        )
        .await
        .unwrap();
        let proof = confirm(&app, &owner, target.id, &secret, Some(selector)).await;
        let id = Uuid::parse_str(proof["proof_id"].as_str().unwrap()).unwrap();
        let gate_id: i64 = 46214095601 + scenario;
        let deadlocks_before: i64 = sqlx::query_scalar(
            "SELECT deadlocks::bigint FROM pg_stat_database WHERE datname=current_database()",
        )
        .fetch_one(&pools.setup)
        .await
        .unwrap();
        let trigger = if rotation_first {
            format!("CREATE FUNCTION public.s03_rotation_gate() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.session_id = '{selector}'::uuid THEN PERFORM nextval('public.s03_race_marker'); PERFORM pg_advisory_xact_lock({gate_id}); END IF; RETURN NEW; END $$; CREATE TRIGGER s03_race_gate AFTER INSERT ON public.refresh_tokens FOR EACH ROW EXECUTE FUNCTION public.s03_rotation_gate();")
        } else if crossing {
            format!("CREATE FUNCTION public.s03_cross_gate() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.id = '{selector}'::uuid AND OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL THEN PERFORM nextval('public.s03_race_marker'); PERFORM pg_advisory_xact_lock({gate_id}); END IF; RETURN NEW; END $$; CREATE TRIGGER s03_race_gate AFTER UPDATE ON public.sessions FOR EACH ROW EXECUTE FUNCTION public.s03_cross_gate();")
        } else {
            format!("CREATE FUNCTION public.s03_revoke_gate() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.event_id = '{id}'::uuid THEN PERFORM nextval('public.s03_race_marker'); PERFORM pg_advisory_xact_lock({gate_id}); END IF; RETURN NEW; END $$; CREATE TRIGGER s03_race_gate AFTER INSERT ON public.administrative_audit_events FOR EACH ROW EXECUTE FUNCTION public.s03_revoke_gate();")
        };
        sqlx::query("CREATE SEQUENCE public.s03_race_marker")
            .execute(&pools.setup)
            .await
            .unwrap();
        sqlx::query(&format!(
            "GRANT USAGE, SELECT ON SEQUENCE public.s03_race_marker TO {runtime_role}"
        ))
        .execute(&pools.setup)
        .await
        .unwrap();
        sqlx::raw_sql(&trigger).execute(&pools.setup).await.unwrap();
        let mut gate = pools.setup.begin().await.unwrap();
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(gate_id)
            .execute(&mut *gate)
            .await
            .unwrap();
        let launch_refresh = || {
            let app = app.clone();
            let raw = raw.clone();
            tokio::spawn(async move {
                request(
                    &app,
                    "POST",
                    "/auth/refresh",
                    "",
                    Some(json!({"refresh_token":raw})),
                )
                .await
            })
        };
        let launch_revoke = || {
            let app = app.clone();
            let token = owner.token.clone();
            let body = mutation(target.id, &proof, id);
            let path = route(target.id, Some(selector));
            tokio::spawn(async move { request(&app, "POST", &path, &token, Some(body)).await })
        };
        let (refresh, revoke) = if rotation_first {
            let refresh = launch_refresh();
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    let called: bool =
                        sqlx::query_scalar("SELECT is_called FROM public.s03_race_marker")
                            .fetch_one(&pools.setup)
                            .await
                            .unwrap();
                    if called {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("rotation reaches replacement insert gate");
            let revoke = launch_revoke();
            (refresh, revoke)
        } else {
            let revoke = launch_revoke();
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    let called: bool =
                        sqlx::query_scalar("SELECT is_called FROM public.s03_race_marker")
                            .fetch_one(&pools.setup)
                            .await
                            .unwrap();
                    if called {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("revocation reaches audit gate");
            let refresh = launch_refresh();
            (refresh, revoke)
        };
        let blocker: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *gate)
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), async { loop {
            let count: i64 = sqlx::query_scalar("SELECT count(*) FROM pg_stat_activity WHERE cardinality(pg_blocking_pids(pid)) > 0 AND datname=current_database()").fetch_one(&pools.setup).await.unwrap();
            let gate_waiter: bool = sqlx::query_scalar("SELECT EXISTS(SELECT FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))").bind(blocker).fetch_one(&pools.setup).await.unwrap();
            if count >= 2 && gate_waiter { break; } tokio::task::yield_now().await;
        }}).await.expect("both concurrent requests reached controlled lock waits");
        gate.rollback().await.unwrap();
        let (refresh_status, _) = tokio::time::timeout(Duration::from_secs(20), refresh)
            .await
            .unwrap()
            .unwrap();
        let (revoke_status, result) = tokio::time::timeout(Duration::from_secs(20), revoke)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            revoke_status,
            StatusCode::OK,
            "revocation failed: {}",
            result["error"]["code"]
        );
        if crossing {
            assert!(
                [
                    StatusCode::OK,
                    StatusCode::UNAUTHORIZED,
                    StatusCode::INTERNAL_SERVER_ERROR
                ]
                .contains(&refresh_status),
                "unexpected refresh status {refresh_status}"
            );
            tokio::time::timeout(Duration::from_secs(5), async { loop {
                let deadlocks: i64 = sqlx::query_scalar("SELECT deadlocks::bigint FROM pg_stat_database WHERE datname=current_database()").fetch_one(&pools.setup).await.unwrap();
                if deadlocks > deadlocks_before { break; }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }}).await.expect("PostgreSQL observed the controlled deadlock");
        } else {
            assert_eq!(
                refresh_status,
                if rotation_first {
                    StatusCode::OK
                } else {
                    StatusCode::UNAUTHORIZED
                }
            );
        }
        let selected: (bool, i64) = sqlx::query_as("SELECT revoked_at IS NOT NULL,(SELECT count(*) FROM public.refresh_tokens WHERE session_id=$1 AND revoked_at IS NULL) FROM public.sessions WHERE id=$1").bind(selector).fetch_one(&pools.setup).await.unwrap();
        let retained: (bool, i64) = sqlx::query_as("SELECT revoked_at IS NULL,(SELECT count(*) FROM public.refresh_tokens WHERE session_id=$1 AND revoked_at IS NULL) FROM public.sessions WHERE id=$1").bind(sibling).fetch_one(&pools.setup).await.unwrap();
        assert_eq!(selected, (true, 0));
        assert_eq!(retained, (true, 1));
        assert_eq!(
            state(&pools.setup, target.id, Some(selector), id).await,
            ("active".into(), true, 1, true, true)
        );
        if rotation_first {
            sqlx::raw_sql("DROP TRIGGER s03_race_gate ON public.refresh_tokens; DROP FUNCTION public.s03_rotation_gate(); DROP SEQUENCE public.s03_race_marker;").execute(&pools.setup).await.unwrap();
        } else if crossing {
            sqlx::raw_sql("DROP TRIGGER s03_race_gate ON public.sessions; DROP FUNCTION public.s03_cross_gate(); DROP SEQUENCE public.s03_race_marker;").execute(&pools.setup).await.unwrap();
        } else {
            sqlx::raw_sql("DROP TRIGGER s03_race_gate ON public.administrative_audit_events; DROP FUNCTION public.s03_revoke_gate(); DROP SEQUENCE public.s03_race_marker;").execute(&pools.setup).await.unwrap();
        }
    }
    pools.runtime.close().await;
    pools.setup.close().await;
}
