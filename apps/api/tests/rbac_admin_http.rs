//! Real-router administrative read checks against a task-owned PostgreSQL fixture

#[path = "support/auth_closure.rs"]
mod auth_closure;

use api::common::{crypto, email::DynEmailSender, jwt::encode_access_token};
use api::config::AppConfig;
use api::{build_app, AppState};
use axum::{
    body::{to_bytes, Body},
    extract::ConnectInfo,
    http::{Request, StatusCode},
    Router,
};
use serde_json::Value;
use sqlx::{
    postgres::{PgConnectOptions, PgPoolOptions, PgSslMode},
    PgPool,
};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::str::FromStr;
use std::sync::atomic::{AtomicU32, Ordering};
use tower::ServiceExt;
use uuid::Uuid;

const KEY: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const JWT_SECRET: &str = "isolated-s01-administrative-http-test-secret";
const PASSWORD: &str = "Isolated-S01-Password-42";

static NEXT_CLIENT: AtomicU32 = AtomicU32::new(1);
fn test_addr() -> SocketAddr {
    let client = NEXT_CLIENT.fetch_add(1, Ordering::Relaxed);
    assert!(client < 65536);
    SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(10, 4, (client >> 8) as u8, client as u8)),
        45123,
    )
}

struct Actor {
    id: Uuid,
    session: Uuid,
    token: String,
}

async fn actor(pool: &PgPool, role: &str, encrypted: &str, password_hash: &str) -> Actor {
    let id = Uuid::new_v4();
    let session = Uuid::new_v4();
    sqlx::query("INSERT INTO public.users (id,email,role,status,email_verified_at,password_hash,totp_enabled_at,totp_secret_encrypted) VALUES ($1,$2,$3,'active',clock_timestamp(),$4,clock_timestamp()-INTERVAL '10 seconds',$5)")
        .bind(id).bind(format!("{id}@example.test")).bind(role).bind(password_hash).bind(encrypted)
        .execute(pool).await.expect("insert isolated actor");
    sqlx::query("INSERT INTO public.sessions (id,user_id,expires_at,primary_authentication_method,primary_authentication_verified_at,second_factor_type,second_factor_verified_at,administrative_security_epoch) SELECT $1,id,clock_timestamp()+INTERVAL '1 hour','password',clock_timestamp()-INTERVAL '2 seconds','totp',clock_timestamp()-INTERVAL '1 second',administrative_security_epoch FROM public.users WHERE id=$2")
        .bind(session).bind(id).execute(pool).await.expect("insert assured session");
    let token = encode_access_token(JWT_SECRET, id, session, 3600).expect("sign test bearer");
    Actor { id, session, token }
}

async fn request(app: &Router, path: &str, token: Option<&str>) -> (StatusCode, String, Value) {
    let mut builder = Request::builder().method("GET").uri(path);
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    let mut req = builder.body(Body::empty()).unwrap();
    req.extensions_mut().insert(ConnectInfo(test_addr()));
    let response = app.clone().oneshot(req).await.expect("router request");
    let status = response.status();
    let cache = response
        .headers()
        .get("cache-control")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("bounded response");
    let value = serde_json::from_slice(&bytes).expect("JSON response");
    (status, cache, value)
}

async fn request_with_authorization(
    app: &Router,
    values: &[axum::http::HeaderValue],
) -> (StatusCode, axum::http::HeaderMap, Value) {
    let mut req = Request::builder()
        .method("GET")
        .uri("/admin/context")
        .body(Body::empty())
        .unwrap();
    for value in values {
        req.headers_mut()
            .append(axum::http::header::AUTHORIZATION, value.clone());
    }
    req.extensions_mut().insert(ConnectInfo(test_addr()));
    let response = app.clone().oneshot(req).await.expect("router request");
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("bounded response");
    (
        status,
        headers,
        serde_json::from_slice(&bytes).expect("JSON response"),
    )
}

fn assert_auth_failure(
    status: StatusCode,
    headers: &axum::http::HeaderMap,
    body: &Value,
    code: &str,
) {
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        headers.get(axum::http::header::WWW_AUTHENTICATE).unwrap(),
        "Bearer"
    );
    assert_eq!(
        headers.get(axum::http::header::CACHE_CONTROL).unwrap(),
        "private, no-store"
    );
    let message = match code {
        "AUTH_REQUIRED" => "Authentication required",
        "SESSION_EXPIRED" => "Session expired",
        "SESSION_REVOKED" => "Session revoked",
        _ => panic!("unexpected authentication error code"),
    };
    assert_eq!(
        *body,
        serde_json::json!({"status":"error", "error":{"code":code, "message":message}})
    );
}

async fn wait_for_blocker(pool: &PgPool, blocker: i32) {
    let runtime = std::env::var("AUTH_CLOSURE_RUNTIME_ROLE").expect("isolated runtime role");
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        loop {
            let blocked: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_stat_activity WHERE usename=$1 AND $2=ANY(pg_catalog.pg_blocking_pids(pid)))")
                .bind(&runtime).bind(blocker).fetch_one(pool).await.unwrap();
            if blocked { break; }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }).await.expect("runtime request did not wait on the controlled writer");
}

fn property<'a>(schema: &'a Value, name: &str) -> Option<&'a Value> {
    if let Some(value) = schema.get("properties").and_then(|props| props.get(name)) {
        return Some(value);
    }
    schema
        .get("allOf")
        .and_then(Value::as_array)
        .and_then(|parts| parts.iter().find_map(|part| property(part, name)))
}

fn exact_keys(value: &Value, expected: &[&str]) {
    let mut actual: Vec<_> = value
        .as_object()
        .expect("object")
        .keys()
        .map(String::as_str)
        .collect();
    actual.sort_unstable();
    let mut expected = expected.to_vec();
    expected.sort_unstable();
    assert_eq!(actual, expected);
}

#[tokio::test]
#[ignore = "requires explicitly authorized isolated PostgreSQL identities and database"]
async fn s01_http_role_scope_contracts_and_minimization() {
    let pools = auth_closure::try_pools(8)
        .await
        .expect("isolated setup and runtime required");
    let version: i32 =
        sqlx::query_scalar("SELECT current_setting('server_version_num')::integer / 10000")
            .fetch_one(&pools.setup)
            .await
            .unwrap();
    assert_eq!(version, 19);
    let existing: i64 = sqlx::query_scalar("SELECT count(*) FROM public.owner_assignment")
        .fetch_one(&pools.setup)
        .await
        .unwrap();
    assert_eq!(existing, 0, "test requires a fresh disposable database");
    let key = crypto::totp::parse_totp_key_hex(KEY).unwrap();
    let secret = totp_rs::Secret::default().to_bytes().unwrap();
    let encrypted = crypto::totp::encrypt_totp_secret(&key, &secret).unwrap();
    let password_hash = crypto::hash_password(PASSWORD).unwrap();
    let owner = actor(&pools.setup, "user", &encrypted, &password_hash).await;
    let event: Uuid = sqlx::query_scalar("INSERT INTO public.administrative_audit_events (actor_kind,target_user_id,action,outcome,reason,before_role,after_role,correlation_id) VALUES ('private_provisioner',$1,'owner_provisioned','success','owner_provisioning','user','owner',$2) RETURNING event_id")
        .bind(owner.id).bind(Uuid::new_v4()).fetch_one(&pools.setup).await.unwrap();
    sqlx::query("INSERT INTO public.owner_assignment (user_id,audit_event_id) VALUES ($1,$2)")
        .bind(owner.id)
        .bind(event)
        .execute(&pools.setup)
        .await
        .unwrap();
    let admin = actor(&pools.setup, "admin", &encrypted, &password_hash).await;
    let support = actor(&pools.setup, "support", &encrypted, &password_hash).await;
    let user = actor(&pools.setup, "user", &encrypted, &password_hash).await;
    let unassured = actor(&pools.setup, "admin", &encrypted, &password_hash).await;
    let unassured_session = Uuid::new_v4();
    sqlx::query("INSERT INTO public.sessions (id,user_id,expires_at) VALUES ($1,$2,clock_timestamp()+INTERVAL '1 hour')")
        .bind(unassured_session).bind(unassured.id).execute(&pools.setup).await.unwrap();
    let unassured_token =
        encode_access_token(JWT_SECRET, unassured.id, unassured_session, 3600).unwrap();

    sqlx::query("UPDATE public.sessions SET user_agent='S01-SENSITIVE-AGENT',ip_address='198.51.100.42' WHERE id=$1")
        .bind(user.session).execute(&pools.setup).await.unwrap();
    sqlx::query("INSERT INTO public.sessions (id,user_id,expires_at,user_agent,ip_address) VALUES ($1,$2,clock_timestamp()-INTERVAL '1 hour','S01-EXPIRED-AGENT','198.51.100.43')")
        .bind(Uuid::new_v4()).bind(user.id).execute(&pools.setup).await.unwrap();
    sqlx::query("INSERT INTO public.sessions (id,user_id,expires_at,revoked_at,user_agent,ip_address) VALUES ($1,$2,clock_timestamp()+INTERVAL '1 hour',clock_timestamp(),'S01-REVOKED-AGENT','198.51.100.44')")
        .bind(Uuid::new_v4()).bind(user.id).execute(&pools.setup).await.unwrap();
    let deleted_actor = actor(&pools.setup, "user", &encrypted, &password_hash).await;
    let deleted_id = deleted_actor.id;
    for target in [user.id, deleted_id] {
        sqlx::query("INSERT INTO public.administrative_audit_events (actor_kind,actor_user_id,actor_effective_role,target_user_id,action,outcome,reason,correlation_id) VALUES ('user',$1,'admin',$2,'role_changed','denied','unauthorized',$3)")
            .bind(admin.id).bind(target).bind(Uuid::new_v4()).execute(&pools.setup).await.unwrap();
    }
    sqlx::query("DELETE FROM public.users WHERE id=$1")
        .bind(deleted_id)
        .execute(&pools.setup)
        .await
        .unwrap();
    let retained: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM public.administrative_audit_events WHERE target_user_id=$1",
    )
    .bind(deleted_id)
    .fetch_one(&pools.setup)
    .await
    .unwrap();
    assert_eq!(retained, 1, "audit history retains the deleted target UUID");
    let tied_target = Uuid::new_v4();
    let tie_low = Uuid::parse_str("00000000-0000-4000-8000-000000000001").unwrap();
    let tie_high = Uuid::parse_str("00000000-0000-4000-8000-000000000002").unwrap();
    for event_id in [tie_low, tie_high] {
        sqlx::query("INSERT INTO public.administrative_audit_events (event_id,happened_at,actor_kind,actor_user_id,actor_effective_role,target_user_id,action,outcome,reason,correlation_id) VALUES ($1,'2000-01-01T00:00:00Z','user',$2,'admin',$3,'role_changed','denied','unauthorized',$4)")
            .bind(event_id).bind(admin.id).bind(tied_target).bind(Uuid::new_v4()).execute(&pools.setup).await.unwrap();
    }
    let config = AppConfig {
        jwt_access_secret: JWT_SECRET.into(),
        totp_encryption_key: KEY.into(),
        email_provider: "disabled".into(),
        google_oauth_enabled: false,
        turnstile_enabled: false,
        openapi_enabled: true,
        cors_allowed_origins: "https://s01.example.test".into(),
        ..AppConfig::default()
    };
    let app = build_app(AppState::new(
        config,
        pools.runtime.clone(),
        None,
        reqwest::Client::new(),
        DynEmailSender::Disabled,
    ));

    // All variants exercise the same signed token without altering its bytes
    assert!(owner.token.chars().any(|c| c.is_ascii_uppercase()));
    assert!(owner.token.chars().any(|c| c.is_ascii_lowercase()));
    let mut expected_context: Option<Value> = None;
    for prefix in ["Bearer ", "bearer ", "BEARER ", "BeArEr ", "Bearer    "] {
        let value = axum::http::HeaderValue::from_str(&format!("{prefix}{}", owner.token)).unwrap();
        let (status, headers, body) = request_with_authorization(&app, &[value]).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            headers.get(axum::http::header::CACHE_CONTROL).unwrap(),
            "private, no-store"
        );
        assert!(headers.get(axum::http::header::WWW_AUTHENTICATE).is_none());
        assert_eq!(body["data"]["actor_user_id"], owner.id.to_string());
        if let Some(expected) = &expected_context {
            assert_eq!(&body, expected);
        } else {
            expected_context = Some(body);
        }
    }

    let (status, headers, body) = request_with_authorization(&app, &[]).await;
    assert_auth_failure(status, &headers, &body, "AUTH_REQUIRED");
    for value in [
        "".to_owned(),
        "Bearer".to_owned(),
        "Bearer ".to_owned(),
        format!("Basic {}", owner.token),
        format!("BearerX {}", owner.token),
        format!("Bearer\t{}", owner.token),
        format!("Bearer {} ", owner.token),
        format!("Bearer {} {}", owner.token, owner.token),
        "Bearer invalid.jwt.signature".to_owned(),
        "Bearer abc:xyz".to_owned(),
        "Bearer =abc".to_owned(),
        "Bearer abc==x".to_owned(),
        owner.token.clone(),
    ] {
        let value = axum::http::HeaderValue::from_str(&value).unwrap();
        let (status, headers, body) = request_with_authorization(&app, &[value]).await;
        assert_auth_failure(status, &headers, &body, "AUTH_REQUIRED");
    }
    let bad_bytes = axum::http::HeaderValue::from_bytes(b"Bearer \xff").unwrap();
    let (status, headers, body) = request_with_authorization(&app, &[bad_bytes]).await;
    assert_auth_failure(status, &headers, &body, "AUTH_REQUIRED");
    let first = axum::http::HeaderValue::from_str(&format!("Bearer {}", owner.token)).unwrap();
    let second = first.clone();
    let (status, headers, body) = request_with_authorization(&app, &[first, second]).await;
    assert_auth_failure(status, &headers, &body, "AUTH_REQUIRED");

    let expired_jwt = encode_access_token(JWT_SECRET, owner.id, owner.session, -3600).unwrap();
    let expired_session = Uuid::new_v4();
    let revoked_session = Uuid::new_v4();
    sqlx::query("INSERT INTO public.sessions (id,user_id,expires_at) VALUES ($1,$2,clock_timestamp()-INTERVAL '1 hour')")
        .bind(expired_session).bind(owner.id).execute(&pools.setup).await.unwrap();
    sqlx::query("INSERT INTO public.sessions (id,user_id,expires_at,revoked_at) VALUES ($1,$2,clock_timestamp()+INTERVAL '1 hour',clock_timestamp())")
        .bind(revoked_session).bind(owner.id).execute(&pools.setup).await.unwrap();
    let expired_session_token =
        encode_access_token(JWT_SECRET, owner.id, expired_session, 3600).unwrap();
    let revoked_session_token =
        encode_access_token(JWT_SECRET, owner.id, revoked_session, 3600).unwrap();
    for (token, code) in [
        (&expired_jwt, "SESSION_EXPIRED"),
        (&expired_session_token, "SESSION_EXPIRED"),
        (&revoked_session_token, "SESSION_REVOKED"),
    ] {
        let value = axum::http::HeaderValue::from_str(&format!("Bearer {token}")).unwrap();
        let (status, headers, body) = request_with_authorization(&app, &[value]).await;
        assert_auth_failure(status, &headers, &body, code);
    }
    for (token, code, message) in [
        (
            &user.token,
            "ADMIN_FORBIDDEN",
            "Administrative access denied",
        ),
        (
            &unassured_token,
            "ADMIN_ASSURANCE_REQUIRED",
            "Administrative assurance required",
        ),
    ] {
        let value = axum::http::HeaderValue::from_str(&format!("Bearer {token}")).unwrap();
        let (status, headers, body) = request_with_authorization(&app, &[value]).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(headers.get(axum::http::header::WWW_AUTHENTICATE).is_none());
        assert_eq!(
            headers.get(axum::http::header::CACHE_CONTROL).unwrap(),
            "private, no-store"
        );
        assert_eq!(
            body,
            serde_json::json!({"status":"error", "error":{"code":code, "message":message}})
        );
    }

    let (status, _, schema) = request(&app, "/api-docs/openapi.json", None).await;
    assert_eq!(status, StatusCode::OK);
    for path in [
        "/admin/context",
        "/admin/users",
        "/admin/users/{user_id}",
        "/admin/users/{user_id}/sessions",
        "/admin/audit",
    ] {
        assert!(
            schema["paths"][path]["get"].is_object(),
            "OpenAPI GET missing for {path}"
        );
        assert!(schema["paths"][path]["get"]["security"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.get("bearer_auth").is_some()));
        assert_eq!(
            schema["paths"][path]["get"]["responses"]["401"]["headers"]["WWW-Authenticate"]
                ["schema"]["type"],
            "string"
        );
        for status in ["200", "400", "401", "403", "500", "503"] {
            assert!(
                schema["paths"][path]["get"]["responses"][status].is_object(),
                "OpenAPI response {status} missing for {path}"
            );
        }
    }
    let email_mutation_routes = [
        "/admin/users/{user_id}/password-recovery",
        "/admin/users/{user_id}/email-verification",
    ];
    for path in email_mutation_routes {
        let operation = &schema["paths"][path]["post"];
        assert!(operation.is_object(), "OpenAPI POST missing for {path}");
        assert!(operation["security"]
            .as_array()
            .unwrap()
            .iter()
            .any(|value| value.get("bearer_auth").is_some()));
    }
    assert_eq!(
        schema["components"]["schemas"]["AdminContext"]["properties"]["available_operations"]
            ["type"],
        "array"
    );
    assert_eq!(
        schema["components"]["securitySchemes"]["bearer_auth"]["scheme"],
        "bearer"
    );
    assert_eq!(
        property(
            &schema["components"]["schemas"]["AdminUserDetail"],
            "available_actions"
        )
        .unwrap()["type"],
        "array"
    );
    exact_keys(
        &schema["components"]["schemas"]["SessionView"]["properties"],
        &[
            "device_category",
            "created_at",
            "last_seen_at",
            "expires_at",
            "state",
        ],
    );
    for (path, maximum) in [
        ("/admin/users", 100),
        ("/admin/users/{user_id}/sessions", 50),
        ("/admin/audit", 50),
    ] {
        let parameters = schema["paths"][path]["get"]["parameters"]
            .as_array()
            .unwrap();
        let limit = parameters.iter().find(|p| p["name"] == "limit").unwrap();
        let offset = parameters.iter().find(|p| p["name"] == "offset").unwrap();
        assert_eq!(limit["schema"]["minimum"], 1);
        assert_eq!(limit["schema"]["maximum"], maximum);
        assert_eq!(offset["schema"]["minimum"], 0);
        assert_eq!(offset["schema"]["maximum"], 100000);
        let error = &schema["paths"][path]["get"]["responses"]["400"]["content"]
            ["application/json"]["schema"];
        assert_eq!(error["$ref"], "#/components/schemas/AdminErrorResponse");
    }
    let mut request_with_body = Request::builder()
        .method("GET")
        .uri("/admin/context")
        .header("authorization", format!("Bearer {}", owner.token))
        .body(Body::from("{}"))
        .unwrap();
    request_with_body
        .extensions_mut()
        .insert(ConnectInfo(test_addr()));
    let response = app.clone().oneshot(request_with_body).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(response.headers()["cache-control"], "private, no-store");
    let body: Value =
        serde_json::from_slice(&to_bytes(response.into_body(), 8192).await.unwrap()).unwrap();
    assert_eq!(body["error"]["code"], "ADMIN_INVALID_REQUEST");
    for path in email_mutation_routes {
        let operation_id = Uuid::new_v4();
        let request_body = serde_json::json!({
            "operation_id": operation_id,
            "expected_target": {
                "assigned_role": "admin",
                "status": "active",
                "email_verified": true,
                "email": format!("{}@example.test", admin.id),
            },
            "proof": {
                "proof_id": operation_id,
                "proof_secret": "x".repeat(64),
            },
        });
        let path = path.replace("{user_id}", &admin.id.to_string());
        let (status, body) =
            s02_request(&app, "POST", &path, &user.token, Some(request_body)).await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "a regular user must not reach an administrative target through {path}"
        );
        assert_eq!(body["status"], "error");
        assert_eq!(body["error"]["code"], "ADMIN_TARGET_NOT_FOUND");
        assert_eq!(body["error"]["message"], "Target not found");
        assert!(body.get("data").is_none());
    }
    let no_peer = Request::builder()
        .method("GET")
        .uri("/admin/context")
        .header("origin", "https://s01.example.test")
        .header("authorization", format!("Bearer {}", owner.token))
        .body(Body::empty())
        .unwrap();
    let response = app.clone().oneshot(no_peer).await.unwrap();
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(response.headers()["cache-control"], "private, no-store");
    assert_eq!(
        response.headers()["access-control-allow-origin"],
        "https://s01.example.test"
    );
    let body: Value =
        serde_json::from_slice(&to_bytes(response.into_body(), 8192).await.unwrap()).unwrap();
    assert_eq!(body["error"]["code"], "ADMIN_INTERNAL_ERROR");
    assert!(body.get("data").is_none());

    let (status, cache, body) = request(&app, "/admin/context", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(cache, "private, no-store");
    assert_eq!(body["error"]["code"], "AUTH_REQUIRED");
    let (status, _, _) = request(&app, "/admin/context", Some(&user.token)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _, body) = request(&app, "/admin/context", Some(&unassured_token)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"]["code"], "ADMIN_ASSURANCE_REQUIRED");
    let (status, _, _) = request(&app, "/auth/me", Some(&unassured_token)).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "administrative denial preserves ordinary authentication"
    );
    for (actor, assigned, effective) in [
        (&owner, "user", "owner"),
        (&admin, "admin", "admin"),
        (&support, "support", "support"),
    ] {
        let (status, cache, body) = request(&app, "/admin/context", Some(&actor.token)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(cache, "private, no-store");
        assert_eq!(body["status"], "ok");
        let data = &body["data"];
        exact_keys(
            data,
            &[
                "actor_user_id",
                "assigned_role",
                "effective_role",
                "account_eligible",
                "session_assurance",
                "capabilities",
                "available_operations",
            ],
        );
        assert_eq!(data["actor_user_id"], actor.id.to_string());
        assert_eq!(data["assigned_role"], assigned);
        assert_eq!(data["effective_role"], effective);
        assert_eq!(data["account_eligible"], true);
        assert_eq!(
            data["session_assurance"],
            "local_password_totp_current_epoch"
        );
        let expected_operations = if effective == "owner" {
            serde_json::json!([
                "change_role",
                "suspend_account",
                "disable_account",
                "reactivate_account",
                "revoke_session"
            ])
        } else if effective == "admin" {
            serde_json::json!([
                "suspend_account",
                "disable_account",
                "reactivate_account",
                "revoke_session"
            ])
        } else {
            serde_json::json!([])
        };
        assert_eq!(data["available_operations"], expected_operations);
        let mut expected = vec![
            "access_administrative_panel",
            "list_users",
            "view_account_details",
            "send_password_recovery_email",
            "resend_email_verification",
            "view_third_party_sessions",
        ];
        if effective == "owner" || effective == "admin" {
            expected.extend([
                "revoke_third_party_sessions",
                "suspend_accounts",
                "disable_accounts",
                "reactivate_accounts",
                "view_administrative_audit",
            ]);
        }
        if effective == "owner" {
            expected.extend(["assign_admin_role", "assign_support_role"]);
        }
        expected.sort_unstable();
        let mut actual: Vec<_> = data["capabilities"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        actual.sort_unstable();
        assert_eq!(
            actual, expected,
            "capabilities match the explicit role allowlist"
        );
    }
    for (viewer, expected_total) in [(&owner, 4), (&admin, 2), (&support, 1)] {
        let (status, _, all) = request(&app, "/admin/users", Some(&viewer.token)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(all["data"]["total"], expected_total);
        assert_eq!(
            all["data"]["items"].as_array().unwrap().len(),
            expected_total as usize
        );
        let (status, _, first) =
            request(&app, "/admin/users?limit=1&offset=0", Some(&viewer.token)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(first["data"]["total"], expected_total);
        assert_eq!(first["data"]["items"][0], all["data"]["items"][0]);
        if expected_total > 1 {
            let (_, _, second) =
                request(&app, "/admin/users?limit=1&offset=1", Some(&viewer.token)).await;
            assert_eq!(second["data"]["items"][0], all["data"]["items"][1]);
            assert_eq!(second["data"]["total"], expected_total);
        }
    }
    for (viewer, target, allowed) in [
        (&owner, &admin, true),
        (&owner, &support, true),
        (&owner, &user, true),
        (&owner, &owner, false),
        (&admin, &support, true),
        (&admin, &user, true),
        (&admin, &owner, false),
        (&admin, &unassured, false),
        (&admin, &admin, false),
        (&support, &user, true),
        (&support, &owner, false),
        (&support, &admin, false),
        (&support, &support, false),
    ] {
        let (status, _, _) = request(
            &app,
            &format!("/admin/users/{}", target.id),
            Some(&viewer.token),
        )
        .await;
        assert_eq!(
            status,
            if allowed {
                StatusCode::OK
            } else {
                StatusCode::NOT_FOUND
            }
        );
        let (status, _, _) = request(
            &app,
            &format!("/admin/users/{}/sessions", target.id),
            Some(&viewer.token),
        )
        .await;
        assert_eq!(
            status,
            if allowed {
                StatusCode::OK
            } else {
                StatusCode::NOT_FOUND
            }
        );
    }
    for viewer in [&owner, &admin, &support] {
        let (status, _, first) = request(
            &app,
            &format!("/admin/users/{}/sessions?limit=1", user.id),
            Some(&viewer.token),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(first["data"]["has_more"], true);
        let (status, _, second) = request(
            &app,
            &format!("/admin/users/{}/sessions?limit=1&offset=1", user.id),
            Some(&viewer.token),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(second["data"]["has_more"], false);
        assert_ne!(first["data"]["items"][0], second["data"]["items"][0]);
        exact_keys(
            &first["data"]["items"][0],
            &[
                "device_category",
                "created_at",
                "last_seen_at",
                "expires_at",
                "state",
            ],
        );
        exact_keys(
            &second["data"]["items"][0],
            &[
                "device_category",
                "created_at",
                "last_seen_at",
                "expires_at",
                "state",
            ],
        );
        let (_, _, hidden) = request(
            &app,
            &format!("/admin/users/{}/sessions", viewer.id),
            Some(&viewer.token),
        )
        .await;
        let (_, _, missing) = request(
            &app,
            &format!("/admin/users/{}/sessions", Uuid::new_v4()),
            Some(&viewer.token),
        )
        .await;
        assert_eq!(hidden, missing);
    }
    let (status, _, body) = request(&app, "/admin/users", Some(&support.token)).await;
    assert_eq!(status, StatusCode::OK);
    exact_keys(&body["data"], &["items", "total", "limit", "offset"]);
    let items = body["data"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(body["data"]["total"], 1);
    assert_eq!(items[0]["user_id"], user.id.to_string());
    exact_keys(
        &items[0],
        &[
            "user_id",
            "email",
            "assigned_role",
            "status",
            "email_verified",
        ],
    );
    let (status, _, body) = request(
        &app,
        &format!("/admin/users?search={}", admin.id),
        Some(&support.token),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body["data"]["total"], 0,
        "hidden matching account must not affect search or count"
    );
    let (status, _, body) = request(&app, "/admin/users?search=%25", Some(&support.token)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body["data"]["total"], 0,
        "percent is a literal search character"
    );
    let (hidden_status, hidden_cache, hidden) = request(
        &app,
        &format!("/admin/users/{}", admin.id),
        Some(&support.token),
    )
    .await;
    let (missing_status, _, missing) = request(
        &app,
        &format!("/admin/users/{}", Uuid::new_v4()),
        Some(&support.token),
    )
    .await;
    assert_eq!(hidden_status, StatusCode::NOT_FOUND);
    assert_eq!(hidden_cache, "private, no-store");
    assert_eq!(missing_status, StatusCode::NOT_FOUND);
    assert_eq!(hidden, missing);
    let (status, _, body) = request(
        &app,
        &format!("/admin/users/{}", user.id),
        Some(&support.token),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    exact_keys(
        &body["data"],
        &[
            "user_id",
            "email",
            "assigned_role",
            "status",
            "email_verified",
            "available_actions",
        ],
    );
    assert_eq!(body["data"]["available_actions"], serde_json::json!([]));
    let (status, _, body) = request(
        &app,
        &format!("/admin/users/{}/sessions", user.id),
        Some(&support.token),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    exact_keys(&body["data"], &["items", "has_more", "limit", "offset"]);
    let sessions = body["data"]["items"].as_array().unwrap();
    assert_eq!(
        sessions.len(),
        2,
        "expired unrevoked session must be omitted"
    );
    let states: Vec<_> = sessions
        .iter()
        .map(|item| item["state"].as_str().unwrap())
        .collect();
    assert!(states.contains(&"active") && states.contains(&"revoked"));
    let serialized = body.to_string();
    for canary in [
        "S01-SENSITIVE-AGENT",
        "S01-EXPIRED-AGENT",
        "S01-REVOKED-AGENT",
        "198.51.100.",
    ] {
        assert!(
            !serialized.contains(canary),
            "session data must remain minimized"
        );
    }
    exact_keys(
        &sessions[0],
        &[
            "device_category",
            "created_at",
            "last_seen_at",
            "expires_at",
            "state",
        ],
    );
    let (status, _, _) = request(&app, "/admin/audit", Some(&support.token)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _, body) = request(
        &app,
        &format!("/admin/audit?target_user_id={}", user.id),
        Some(&admin.token),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let events = body["data"]["items"].as_array().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["target_user_id"], user.id.to_string());
    exact_keys(
        &events[0],
        &[
            "event_id",
            "happened_at",
            "actor_kind",
            "actor_user_id",
            "target_user_id",
            "action",
            "outcome",
            "reason",
            "before_role",
            "after_role",
            "before_status",
            "after_status",
            "actor_effective_role_at_event",
            "actor_current_identity",
            "target_current_identity",
        ],
    );
    exact_keys(
        &events[0]["target_current_identity"],
        &["display_name", "email"],
    );

    assert!(events[0]["target_current_identity"].is_object());
    assert!(
        events[0]["actor_current_identity"].is_null(),
        "admin self identity is outside target scope"
    );
    let (status, _, body) = request(
        &app,
        &format!("/admin/audit?target_user_id={}", owner.id),
        Some(&admin.token),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let events = body["data"]["items"].as_array().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["target_user_id"], owner.id.to_string());
    assert!(
        events[0]["target_current_identity"].is_null(),
        "protected Owner identity is hidden"
    );
    assert_eq!(events[0]["before_role"], "user");
    assert_eq!(events[0]["after_role"], "owner");
    let (status, _, body) = request(
        &app,
        &format!("/admin/audit?target_user_id={deleted_id}"),
        Some(&admin.token),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let events = body["data"]["items"].as_array().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["target_user_id"], deleted_id.to_string());
    assert!(
        events[0]["target_current_identity"].is_null(),
        "missing identity retains UUID only"
    );
    for path in [
        "/admin/users?limit=0",
        "/admin/users?offset=100001",
        "/admin/users?unexpected=1",
        "/admin/users?limit=1&limit=2",
        "/admin/users?limit=abc",
        "/admin/users?search=%",
        "/admin/users?search=%FF",
        "/admin/users?search=%00",
        "/admin/users/not-a-uuid",
        "/admin/users/00000000-0000-0000-0000-000000000000",
    ] {
        let (status, cache, body) = request(&app, path, Some(&owner.token)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}");
        assert_eq!(cache, "private, no-store");
        assert_eq!(body["error"]["code"], "ADMIN_INVALID_REQUEST");
    }

    let (status, _, complete_audit) =
        request(&app, "/admin/audit?limit=50", Some(&owner.token)).await;
    assert_eq!(status, StatusCode::OK);
    let events = complete_audit["data"]["items"].as_array().unwrap();
    assert!(events.len() >= 3);
    let expected_events: Vec<Uuid> = sqlx::query_scalar("SELECT event_id FROM public.administrative_audit_events ORDER BY happened_at DESC,event_id DESC LIMIT 50")
        .fetch_all(&pools.setup).await.unwrap();
    let observed_events: Vec<Uuid> = events
        .iter()
        .map(|event| Uuid::parse_str(event["event_id"].as_str().unwrap()).unwrap())
        .collect();
    assert_eq!(
        observed_events, expected_events,
        "audit ordering must match PostgreSQL timestamp and UUID ordering"
    );
    let high_index = observed_events
        .iter()
        .position(|id| *id == tie_high)
        .unwrap();
    let low_index = observed_events
        .iter()
        .position(|id| *id == tie_low)
        .unwrap();
    assert_eq!(
        high_index + 1,
        low_index,
        "equal timestamps use descending event UUID"
    );

    let (status, _, audit_first) =
        request(&app, "/admin/audit?limit=1&offset=0", Some(&owner.token)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(audit_first["data"]["has_more"], true);
    assert_eq!(audit_first["data"]["items"][0], events[0]);
    let (status, _, audit_second) =
        request(&app, "/admin/audit?limit=1&offset=1", Some(&owner.token)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(audit_second["data"]["items"][0], events[1]);

    let mixed_proven = actor(&pools.setup, "support", &encrypted, &password_hash).await;
    sqlx::query("INSERT INTO public.oauth_accounts (user_id,provider,provider_account_id,provider_email,provider_email_verified) VALUES ($1,'google',$2,$3,true)")
        .bind(mixed_proven.id).bind(Uuid::new_v4().to_string()).bind("proven@example.test").execute(&pools.setup).await.unwrap();
    let earlier_local: bool = sqlx::query_scalar("SELECT s.created_at < o.created_at AND s.administrative_security_epoch=u.administrative_security_epoch FROM public.sessions s JOIN public.users u ON u.id=s.user_id JOIN public.oauth_accounts o ON o.user_id=u.id WHERE s.id=$1")
        .bind(mixed_proven.session).fetch_one(&pools.setup).await.unwrap();
    assert!(earlier_local, "local proof must predate the Google link");
    let (status, _, body) = request(&app, "/admin/context", Some(&mixed_proven.token)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"]["effective_role"], "support");

    let google_only = Uuid::new_v4();
    let google_session = Uuid::new_v4();
    sqlx::query("INSERT INTO public.users (id,email,role,status,email_verified_at,password_hash,totp_enabled_at,totp_secret_encrypted) VALUES ($1,$2,'support','active',clock_timestamp(),NULL,clock_timestamp()-INTERVAL '10 seconds',$3)")
        .bind(google_only).bind(format!("{google_only}@example.test")).bind(&encrypted).execute(&pools.setup).await.unwrap();
    sqlx::query("INSERT INTO public.oauth_accounts (user_id,provider,provider_account_id,provider_email,provider_email_verified) VALUES ($1,'google',$2,$3,true)")
        .bind(google_only).bind(Uuid::new_v4().to_string()).bind("googleonly@example.test").execute(&pools.setup).await.unwrap();
    sqlx::query("INSERT INTO public.sessions (id,user_id,expires_at,primary_authentication_method,primary_authentication_verified_at,second_factor_type,second_factor_verified_at,administrative_security_epoch) SELECT $1,id,clock_timestamp()+INTERVAL '1 hour','google',clock_timestamp()-INTERVAL '2 seconds','totp',clock_timestamp()-INTERVAL '1 second',administrative_security_epoch FROM public.users WHERE id=$2")
        .bind(google_session).bind(google_only).execute(&pools.setup).await.unwrap();
    let google_token = encode_access_token(JWT_SECRET, google_only, google_session, 3600).unwrap();
    let (status, _, body) = request(&app, "/admin/context", Some(&google_token)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(body.get("data").is_none());
    let (status, _, _) = request(&app, "/auth/me", Some(&google_token)).await;
    assert_eq!(status, StatusCode::OK);

    let stale = actor(&pools.setup, "support", &encrypted, &password_hash).await;
    sqlx::query("UPDATE public.users SET administrative_security_epoch=administrative_security_epoch+1 WHERE id=$1")
        .bind(stale.id).execute(&pools.setup).await.unwrap();
    sqlx::query("INSERT INTO public.sessions (id,user_id,expires_at,primary_authentication_method,primary_authentication_verified_at,second_factor_type,second_factor_verified_at,administrative_security_epoch) SELECT $1,id,clock_timestamp()+INTERVAL '1 hour','password',clock_timestamp()-INTERVAL '2 seconds','totp',clock_timestamp()-INTERVAL '1 second',administrative_security_epoch FROM public.users WHERE id=$2")
        .bind(Uuid::new_v4()).bind(stale.id).execute(&pools.setup).await.unwrap();
    let (status, _, body) = request(&app, "/admin/context", Some(&stale.token)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"]["code"], "ADMIN_ASSURANCE_REQUIRED");
    let (status, _, _) = request(&app, "/auth/me", Some(&stale.token)).await;
    assert_eq!(status, StatusCode::OK);

    for (role, suffix) in [
        ("user", "1"),
        ("support", "2"),
        ("user", "3"),
        ("admin", "4"),
    ] {
        let matching = actor(&pools.setup, role, &encrypted, &password_hash).await;
        sqlx::query("UPDATE public.users SET email=$1 WHERE id=$2")
            .bind(format!("s01-scope-{suffix}@example.test"))
            .bind(matching.id)
            .execute(&pools.setup)
            .await
            .unwrap();
    }
    let (status, _, first) = request(
        &app,
        "/admin/users?search=s01-scope-&limit=1&offset=0",
        Some(&support.token),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(first["data"]["total"], 2);
    assert_eq!(
        first["data"]["items"][0]["email"],
        "s01-scope-3@example.test"
    );
    let (status, _, second) = request(
        &app,
        "/admin/users?search=s01-scope-&limit=1&offset=1",
        Some(&support.token),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(second["data"]["total"], 2);
    assert_eq!(
        second["data"]["items"][0]["email"],
        "s01-scope-1@example.test"
    );
    for path in [
        format!("/admin/users/{}/sessions?limit=51", user.id),
        "/admin/audit?limit=51".to_owned(),
        "/admin/audit?offset=100001".to_owned(),
        "/admin/audit?target_user_id=00000000-0000-0000-0000-000000000000".to_owned(),
        "/admin/users?limit=101".to_owned(),
    ] {
        let (status, _, body) = request(&app, &path, Some(&owner.token)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"]["code"], "ADMIN_INVALID_REQUEST");
    }

    let mixed = actor(&pools.setup, "support", &encrypted, &password_hash).await;
    sqlx::query("INSERT INTO public.oauth_accounts (user_id,provider,provider_account_id,provider_email,provider_email_verified,created_at) VALUES ($1,'google',$2,$3,true,clock_timestamp()-INTERVAL '1 day')")
        .bind(mixed.id).bind(Uuid::new_v4().to_string()).bind("mixed@example.test").execute(&pools.setup).await.unwrap();
    let origin_ambiguous: bool = sqlx::query_scalar("SELECT s.created_at > o.created_at AND s.administrative_security_epoch=u.administrative_security_epoch AND s.second_factor_type='totp' FROM public.sessions s JOIN public.users u ON u.id=s.user_id JOIN public.oauth_accounts o ON o.user_id=u.id WHERE s.id=$1")
        .bind(mixed.session).fetch_one(&pools.setup).await.unwrap();
    assert!(origin_ambiguous);
    let (status, _, _) = request(&app, "/admin/context", Some(&mixed.token)).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "mixed identity without earlier local origin must be denied"
    );
    let (status, _, _) = request(&app, "/auth/me", Some(&mixed.token)).await;
    assert_eq!(status, StatusCode::OK);

    let alternate = actor(&pools.setup, "support", &encrypted, &password_hash).await;
    for (primary, factor) in [("password", "recovery_code"), ("google", "totp")] {
        let session = Uuid::new_v4();
        sqlx::query("INSERT INTO public.sessions (id,user_id,expires_at,primary_authentication_method,primary_authentication_verified_at,second_factor_type,second_factor_verified_at,administrative_security_epoch) SELECT $1,id,clock_timestamp()+INTERVAL '1 hour',$3,clock_timestamp()-INTERVAL '2 seconds',$4,clock_timestamp()-INTERVAL '1 second',administrative_security_epoch FROM public.users WHERE id=$2")
            .bind(session).bind(alternate.id).bind(primary).bind(factor).execute(&pools.setup).await.unwrap();
        let token = encode_access_token(JWT_SECRET, alternate.id, session, 3600).unwrap();
        let (status, _, body) = request(&app, "/admin/context", Some(&token)).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["error"]["code"], "ADMIN_ASSURANCE_REQUIRED");
        let (status, _, _) = request(&app, "/auth/me", Some(&token)).await;
        assert_eq!(status, StatusCode::OK);
    }
    for change in ["totp", "password"] {
        let changed = actor(&pools.setup, "support", &encrypted, &password_hash).await;
        if change == "totp" {
            sqlx::query("UPDATE public.users SET totp_secret_encrypted=NULL,totp_enabled_at=NULL WHERE id=$1")
                .bind(changed.id).execute(&pools.setup).await.unwrap();
        } else {
            let replacement = crypto::hash_password("Isolated-Replaced-Password-43").unwrap();
            sqlx::query("UPDATE public.users SET password_hash=$1 WHERE id=$2")
                .bind(replacement)
                .bind(changed.id)
                .execute(&pools.setup)
                .await
                .unwrap();
        }
        let (status, _, body) = request(&app, "/admin/context", Some(&changed.token)).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(body.get("data").is_none());
        let (status, _, _) = request(&app, "/auth/me", Some(&changed.token)).await;
        assert_eq!(status, StatusCode::OK);
    }

    // Hold the audit relation after the reader acquires the actor and session locks
    let mut gate = pools.setup.begin().await.unwrap();
    let gate_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *gate)
        .await
        .unwrap();
    sqlx::query("LOCK TABLE public.administrative_audit_events IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *gate)
        .await
        .unwrap();
    let pending_app = app.clone();
    let token = admin.token.clone();
    let reader =
        tokio::spawn(async move { request(&pending_app, "/admin/audit", Some(&token)).await });
    wait_for_blocker(&pools.setup, gate_pid).await;
    let runtime_role = std::env::var("AUTH_CLOSURE_RUNTIME_ROLE").unwrap();
    let reader_pid: i32 = sqlx::query_scalar("SELECT pid FROM pg_catalog.pg_stat_activity WHERE usename=$1 AND $2=ANY(pg_catalog.pg_blocking_pids(pid))")
        .bind(runtime_role).bind(gate_pid).fetch_one(&pools.setup).await.unwrap();
    let mut revoker = pools.setup.begin().await.unwrap();
    let revoker_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *revoker)
        .await
        .unwrap();
    let session = admin.session;
    let revoke = tokio::spawn(async move {
        sqlx::query("UPDATE public.sessions SET revoked_at=clock_timestamp() WHERE id=$1")
            .bind(session)
            .execute(&mut *revoker)
            .await
            .unwrap();
        revoker.commit().await.unwrap();
    });
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        loop {
            let waits: bool = sqlx::query_scalar("SELECT $1=ANY(pg_catalog.pg_blocking_pids($2))")
                .bind(reader_pid)
                .bind(revoker_pid)
                .fetch_one(&pools.setup)
                .await
                .unwrap();
            if waits {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("session revoker did not wait for the authorized reader");
    gate.commit().await.unwrap();
    let (status, _, _) = tokio::time::timeout(std::time::Duration::from_secs(5), reader)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        status,
        StatusCode::OK,
        "reader-first request completes under held authority"
    );
    tokio::time::timeout(std::time::Duration::from_secs(5), revoke)
        .await
        .unwrap()
        .unwrap();
    let (status, _, body) = request(&app, "/admin/context", Some(&admin.token)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(body.get("data").is_none());

    let mut writer = pools.setup.begin().await.unwrap();
    let writer_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *writer)
        .await
        .unwrap();
    sqlx::query("UPDATE public.users SET role='user' WHERE id=$1")
        .bind(support.id)
        .execute(&mut *writer)
        .await
        .unwrap();
    let pending_app = app.clone();
    let token = support.token.clone();
    let read =
        tokio::spawn(async move { request(&pending_app, "/admin/context", Some(&token)).await });
    wait_for_blocker(&pools.setup, writer_pid).await;
    writer.commit().await.unwrap();
    let (status, _, body) = tokio::time::timeout(std::time::Duration::from_secs(5), read)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "writer-first role change must be observed"
    );
    assert!(body.get("data").is_none());

    let expiring = actor(&pools.setup, "admin", &encrypted, &password_hash).await;
    sqlx::query(
        "UPDATE public.sessions SET expires_at=clock_timestamp()+INTERVAL '1 second' WHERE id=$1",
    )
    .bind(expiring.session)
    .execute(&pools.setup)
    .await
    .unwrap();
    let mut writer = pools.setup.begin().await.unwrap();
    let writer_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *writer)
        .await
        .unwrap();
    sqlx::query("SELECT id FROM public.users WHERE id=$1 FOR UPDATE")
        .bind(expiring.id)
        .fetch_one(&mut *writer)
        .await
        .unwrap();
    let pending_app = app.clone();
    let token = expiring.token.clone();
    let read =
        tokio::spawn(async move { request(&pending_app, "/admin/context", Some(&token)).await });
    wait_for_blocker(&pools.setup, writer_pid).await;
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        loop {
            let expired: bool = sqlx::query_scalar(
                "SELECT expires_at <= clock_timestamp() FROM public.sessions WHERE id=$1",
            )
            .bind(expiring.session)
            .fetch_one(&pools.setup)
            .await
            .unwrap();
            if expired {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("isolated session did not expire by database time");
    writer.commit().await.unwrap();
    let (status, _, body) = tokio::time::timeout(std::time::Duration::from_secs(5), read)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "expiry during lock wait must fail closed"
    );
    assert!(body.get("data").is_none());

    let before_seen: Option<chrono::DateTime<chrono::Utc>> =
        sqlx::query_scalar("SELECT last_seen_at FROM public.sessions WHERE id=$1")
            .bind(owner.session)
            .fetch_one(&pools.setup)
            .await
            .unwrap();
    let (status, _, _) = request(&app, "/admin/context", Some(&owner.token)).await;
    assert_eq!(status, StatusCode::OK);
    let after_seen: Option<chrono::DateTime<chrono::Utc>> =
        sqlx::query_scalar("SELECT last_seen_at FROM public.sessions WHERE id=$1")
            .bind(owner.session)
            .fetch_one(&pools.setup)
            .await
            .unwrap();
    assert_eq!(
        before_seen, after_seen,
        "administrative read does not touch the session"
    );

    let timeout_actor = actor(&pools.setup, "admin", &encrypted, &password_hash).await;
    let mut timeout_writer = pools.setup.begin().await.unwrap();
    let blocker: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *timeout_writer)
        .await
        .unwrap();
    sqlx::query("SELECT id FROM public.users WHERE id=$1 FOR UPDATE")
        .bind(timeout_actor.id)
        .fetch_one(&mut *timeout_writer)
        .await
        .unwrap();
    let pending_app = app.clone();
    let token = timeout_actor.token.clone();
    let timed_read =
        tokio::spawn(async move { request(&pending_app, "/admin/context", Some(&token)).await });
    wait_for_blocker(&pools.setup, blocker).await;
    let (status, _, body) = tokio::time::timeout(std::time::Duration::from_secs(5), timed_read)
        .await
        .unwrap()
        .unwrap();
    timeout_writer.rollback().await.unwrap();
    assert_eq!(
        status,
        StatusCode::SERVICE_UNAVAILABLE,
        "lock timeout fails closed"
    );
    assert!(body.get("data").is_none());

    let cancel_actor = actor(&pools.setup, "admin", &encrypted, &password_hash).await;
    let mut cancel_gate = pools.setup.begin().await.unwrap();
    let blocker: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *cancel_gate)
        .await
        .unwrap();
    sqlx::query("SELECT id FROM public.users WHERE id=$1 FOR UPDATE")
        .bind(cancel_actor.id)
        .fetch_one(&mut *cancel_gate)
        .await
        .unwrap();
    // This observer is checked out before the request so it has a distinct backend
    let mut observer = pools.runtime.acquire().await.unwrap();
    let pending_app = app.clone();
    let token = cancel_actor.token.clone();
    let canceled =
        tokio::spawn(async move { request(&pending_app, "/admin/context", Some(&token)).await });
    let (canceled_pid, canceled_start): (i32, chrono::DateTime<chrono::Utc>) =
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            loop {
                let blocked: Vec<(i32, chrono::DateTime<chrono::Utc>)> = sqlx::query_as(
                    "SELECT a.pid,a.backend_start FROM pg_catalog.pg_stat_activity a \
                     WHERE a.usename=current_user AND a.pid<>pg_backend_pid() \
                       AND $1=ANY(pg_catalog.pg_blocking_pids(a.pid))",
                )
                .bind(blocker)
                .fetch_all(&mut *observer)
                .await
                .unwrap();
                assert!(
                    blocked.len() <= 1,
                    "only one runtime request may wait on the controlled blocker"
                );
                if let Some(identity) = blocked.into_iter().next() {
                    break identity;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("canceled request backend did not reach the controlled lock");
    canceled.abort();
    assert!(canceled.await.unwrap_err().is_cancelled());
    cancel_gate.rollback().await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let (transaction_ended, locks_released): (bool, bool) = sqlx::query_as(
                "SELECT a.pid IS NULL OR a.xact_start IS NULL, \
                        a.pid IS NULL OR NOT EXISTS ( \
                            SELECT 1 FROM pg_catalog.pg_locks l WHERE l.pid=a.pid AND ( \
                                l.locktype IN ('transactionid','virtualxid') OR \
                                (l.locktype IN ('relation','tuple') AND l.relation IN \
                                  ('public.users'::regclass,'public.sessions'::regclass)) \
                            ) \
                        ) \
                 FROM (VALUES (1)) AS probe(n) LEFT JOIN pg_catalog.pg_stat_activity a \
                   ON a.pid=$1 AND a.backend_start=$2",
            )
            .bind(canceled_pid)
            .bind(canceled_start)
            .fetch_one(&mut *observer)
            .await
            .unwrap();
            if transaction_ended && locks_released {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("canceled request backend retained an active transaction or relevant locks");
    drop(observer);
    let (status, _, body) = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        request(&app, "/admin/context", Some(&cancel_actor.token)),
    )
    .await
    .unwrap();
    assert_eq!(
        status,
        StatusCode::OK,
        "a valid request succeeds after cancellation cleanup"
    );
    assert_eq!(body["data"]["actor_user_id"], cancel_actor.id.to_string());

    // Form one bounded real deadlock and verify the actual reader victim
    let setup_deadlock: String = sqlx::query_scalar("SHOW deadlock_timeout")
        .fetch_one(&pools.setup)
        .await
        .unwrap();
    let runtime_deadlock: String = sqlx::query_scalar("SHOW deadlock_timeout")
        .fetch_one(&pools.runtime)
        .await
        .unwrap();
    assert_eq!(setup_deadlock, "10s");
    assert_eq!(runtime_deadlock, "1s");
    let deadlock_actor = actor(&pools.setup, "admin", &encrypted, &password_hash).await;
    let deadlock_log = std::env::var("S01_TEST_SERVER_LOG").expect("private server log required");
    let log_before = std::fs::read(&deadlock_log).unwrap().len();
    let mut deadlock_gate = pools.setup.begin().await.unwrap();
    let gate_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *deadlock_gate)
        .await
        .unwrap();
    sqlx::query("LOCK TABLE public.administrative_audit_events IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *deadlock_gate)
        .await
        .unwrap();
    let pending_app = app.clone();
    let token = deadlock_actor.token.clone();
    let deadlocked_read =
        tokio::spawn(async move { request(&pending_app, "/admin/audit", Some(&token)).await });
    wait_for_blocker(&pools.setup, gate_pid).await;
    let runtime_role = std::env::var("AUTH_CLOSURE_RUNTIME_ROLE").unwrap();
    let reader_pid: i32 = sqlx::query_scalar("SELECT pid FROM pg_catalog.pg_stat_activity WHERE usename=$1 AND $2=ANY(pg_catalog.pg_blocking_pids(pid))")
        .bind(runtime_role).bind(gate_pid).fetch_one(&pools.setup).await.unwrap();
    let target = deadlock_actor.id;
    let waiting_writer = tokio::spawn(async move {
        match sqlx::query("UPDATE public.users SET status=status WHERE id=$1")
            .bind(target)
            .execute(&mut *deadlock_gate)
            .await
        {
            Ok(_) => deadlock_gate.commit().await,
            Err(error) => {
                let _ = deadlock_gate.rollback().await;
                Err(error)
            }
        }
    });
    tokio::time::timeout(std::time::Duration::from_millis(900), async {
        loop {
            let cycle: bool = sqlx::query_scalar("SELECT $1=ANY(pg_catalog.pg_blocking_pids($2)) AND $2=ANY(pg_catalog.pg_blocking_pids($1))")
                .bind(reader_pid).bind(gate_pid).fetch_one(&pools.setup).await.unwrap();
            if cycle { break; }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }).await.expect("isolated deadlock cycle was not observed");
    let (status, _, body) =
        tokio::time::timeout(std::time::Duration::from_secs(5), deadlocked_read)
            .await
            .unwrap()
            .unwrap();
    let gate_result = tokio::time::timeout(std::time::Duration::from_secs(5), waiting_writer)
        .await
        .unwrap()
        .unwrap();
    let log = std::fs::read(&deadlock_log).unwrap();
    let new_log = String::from_utf8_lossy(&log[log_before..]);
    let reader_tag = format!("[{reader_pid}] 40P01");
    assert!(
        new_log
            .lines()
            .any(|line| line.contains(&reader_tag) && line.contains("deadlock detected")),
        "reader must be the confirmed PostgreSQL deadlock victim"
    );
    assert!(
        gate_result.is_ok(),
        "controlled writer must finish after reader is aborted"
    );
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["error"]["code"], "ADMIN_SERVICE_UNAVAILABLE");
    assert!(
        body.get("data").is_none(),
        "deadlock must not release protected data"
    );
    let (status, _, _) = request(&app, "/admin/context", Some(&deadlock_actor.token)).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "connection and authorization recover after deadlock"
    );

    // Keep the data query waiting until the locked actor session expires
    let final_expiry = actor(&pools.setup, "admin", &encrypted, &password_hash).await;
    sqlx::query(
        "UPDATE public.sessions SET expires_at=clock_timestamp()+INTERVAL '1 second' WHERE id=$1",
    )
    .bind(final_expiry.session)
    .execute(&pools.setup)
    .await
    .unwrap();
    let mut audit_gate = pools.setup.begin().await.unwrap();
    let gate_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *audit_gate)
        .await
        .unwrap();
    sqlx::query("LOCK TABLE public.administrative_audit_events IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *audit_gate)
        .await
        .unwrap();
    let pending_app = app.clone();
    let token = final_expiry.token.clone();
    let reader =
        tokio::spawn(async move { request(&pending_app, "/admin/audit", Some(&token)).await });
    wait_for_blocker(&pools.setup, gate_pid).await;
    let runtime_role = std::env::var("AUTH_CLOSURE_RUNTIME_ROLE").unwrap();
    let reader_pid: i32 = sqlx::query_scalar("SELECT pid FROM pg_catalog.pg_stat_activity WHERE usename=$1 AND $2=ANY(pg_catalog.pg_blocking_pids(pid))")
        .bind(runtime_role).bind(gate_pid).fetch_one(&pools.setup).await.unwrap();
    let mut lock_probe = pools.setup.begin().await.unwrap();
    let probe_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *lock_probe)
        .await
        .unwrap();
    let session = final_expiry.session;
    let probe = tokio::spawn(async move {
        sqlx::query("SELECT id FROM public.sessions WHERE id=$1 FOR UPDATE")
            .bind(session)
            .fetch_one(&mut *lock_probe)
            .await
            .unwrap();
        lock_probe.rollback().await.unwrap();
    });
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        loop {
            let waits: bool = sqlx::query_scalar("SELECT $1=ANY(pg_catalog.pg_blocking_pids($2))")
                .bind(reader_pid)
                .bind(probe_pid)
                .fetch_one(&pools.setup)
                .await
                .unwrap();
            if waits {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("reader must hold the exact session share lock");
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        loop {
            let expired: bool = sqlx::query_scalar(
                "SELECT expires_at <= clock_timestamp() FROM public.sessions WHERE id=$1",
            )
            .bind(final_expiry.session)
            .fetch_one(&pools.setup)
            .await
            .unwrap();
            if expired {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("session did not expire during the protected data wait");
    audit_gate.commit().await.unwrap();
    let (status, _, body) = tokio::time::timeout(std::time::Duration::from_secs(5), reader)
        .await
        .unwrap()
        .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), probe)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "final database-time check rejects expiry after locks"
    );
    assert_eq!(body["error"]["code"], "SESSION_EXPIRED");
    assert!(body.get("data").is_none());

    // Inject a deferred foreign-key failure in this disposable database only
    let log_path = std::env::var("S01_TEST_SERVER_LOG").expect("private server log required");
    let log_before = std::fs::read(&log_path)
        .expect("read private server log")
        .len();
    let fault_runtime = std::env::var("AUTH_CLOSURE_RUNTIME_ROLE").unwrap();
    assert!(
        fault_runtime.starts_with("aa_rbac_closure_")
            && fault_runtime
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    );
    let setup_sql = format!(
        r#"
        CREATE TABLE public.s01_failure_parent (id integer PRIMARY KEY);
        CREATE TABLE public.s01_failure_child (parent_id integer REFERENCES public.s01_failure_parent(id) DEFERRABLE INITIALLY DEFERRED);
        CREATE SEQUENCE public.s01_failure_marker;
        CREATE FUNCTION public.s01_inject_deferred_failure() RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,public,pg_temp AS $$
        BEGIN
            PERFORM pg_catalog.setval('public.s01_failure_marker', pg_catalog.pg_backend_pid(), true);
            INSERT INTO public.s01_failure_child(parent_id) VALUES (42);
            RETURN true;
        END $$;
        REVOKE ALL ON FUNCTION public.s01_inject_deferred_failure() FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION public.s01_inject_deferred_failure() TO "{fault_runtime}";
        ALTER TABLE public.administrative_audit_events RENAME TO s01_audit_base;
        CREATE VIEW public.administrative_audit_events WITH (security_invoker=true) AS
            SELECT * FROM public.s01_audit_base WHERE public.s01_inject_deferred_failure();
        GRANT SELECT ON public.administrative_audit_events TO "{fault_runtime}";
    "#
    );
    sqlx::raw_sql(&setup_sql)
        .execute(&pools.setup)
        .await
        .expect("prepare isolated commit fault");
    let (status, cache, body) = request(&app, "/admin/audit", Some(&owner.token)).await;
    let (marker_pid, called): (i64, bool) =
        sqlx::query_as("SELECT last_value, is_called FROM public.s01_failure_marker")
            .fetch_one(&pools.setup)
            .await
            .unwrap();
    let children: i64 = sqlx::query_scalar("SELECT count(*) FROM public.s01_failure_child")
        .fetch_one(&pools.setup)
        .await
        .unwrap();
    let server_log = std::fs::read(&log_path).expect("read private server log");
    let new_log = String::from_utf8_lossy(&server_log[log_before..]);
    let backend = format!("[{marker_pid}]");
    let foreign_key_error = new_log.lines().any(|line| {
        line.contains(&backend)
            && line.contains("23503")
            && line.contains("s01_failure_child_parent_id_fkey")
    });
    let commit_statement = new_log.lines().any(|line| {
        line.contains(&backend) && line.contains("STATEMENT:") && line.contains("COMMIT")
    });
    let cleanup_sql = r#"
        DROP VIEW public.administrative_audit_events;
        ALTER TABLE public.s01_audit_base RENAME TO administrative_audit_events;
        DROP FUNCTION public.s01_inject_deferred_failure();
        DROP TABLE public.s01_failure_child;
        DROP TABLE public.s01_failure_parent;
        DROP SEQUENCE public.s01_failure_marker;
    "#;
    sqlx::raw_sql(cleanup_sql)
        .execute(&pools.setup)
        .await
        .expect("restore isolated audit table");
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(cache, "private, no-store");
    assert_eq!(body["error"]["code"], "ADMIN_SERVICE_UNAVAILABLE");
    assert!(
        body.get("data").is_none(),
        "no protected rows escape after failed COMMIT"
    );
    assert!(
        called && foreign_key_error && commit_statement,
        "same backend must report SQLSTATE 23503 on COMMIT"
    );
    assert_eq!(children, 0, "faulting transaction must roll back");
    let restored: bool = sqlx::query_scalar("SELECT (SELECT relkind='r' FROM pg_catalog.pg_class WHERE oid='public.administrative_audit_events'::regclass) AND to_regclass('public.s01_audit_base') IS NULL AND to_regclass('public.s01_failure_child') IS NULL AND to_regclass('public.s01_failure_marker') IS NULL AND to_regprocedure('public.s01_inject_deferred_failure()') IS NULL")
        .fetch_one(&pools.setup).await.unwrap();
    assert!(restored, "fault fixture must be completely removed");
    let (status, _, body) = request(&app, "/admin/audit", Some(&owner.token)).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "normal runtime audit read works after restoration"
    );
    assert!(!body["data"]["items"].as_array().unwrap().is_empty());
}

#[tokio::test]
#[ignore = "requires explicitly authorized isolated PostgreSQL identities and database"]
async fn s01_z_begin_expiry_between_session_and_authority_checks() {
    let pools = auth_closure::try_pools(8)
        .await
        .expect("isolated setup and runtime required");
    let key = crypto::totp::parse_totp_key_hex(KEY).unwrap();
    let secret = totp_rs::Secret::default().to_bytes().unwrap();
    let encrypted = crypto::totp::encrypt_totp_secret(&key, &secret).unwrap();
    let password_hash = crypto::hash_password(PASSWORD).unwrap();
    let actor = actor(&pools.setup, "support", &encrypted, &password_hash).await;
    let ordinary_session = Uuid::new_v4();
    sqlx::query("INSERT INTO public.sessions (id,user_id,expires_at) VALUES ($1,$2,clock_timestamp()+INTERVAL '1 hour')")
        .bind(ordinary_session).bind(actor.id).execute(&pools.setup).await.unwrap();
    let ordinary_token = encode_access_token(JWT_SECRET, actor.id, ordinary_session, 3600).unwrap();
    let config = AppConfig {
        jwt_access_secret: JWT_SECRET.into(),
        totp_encryption_key: KEY.into(),
        email_provider: "disabled".into(),
        google_oauth_enabled: false,
        turnstile_enabled: false,
        ..AppConfig::default()
    };
    let app = build_app(AppState::new(
        config,
        pools.runtime.clone(),
        None,
        reqwest::Client::new(),
        DynEmailSender::Disabled,
    ));
    let mut gate = pools.setup.begin().await.unwrap();
    let gate_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *gate)
        .await
        .unwrap();
    sqlx::query("LOCK TABLE public.owner_assignment IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *gate)
        .await
        .unwrap();
    sqlx::query("UPDATE public.sessions SET expires_at=clock_timestamp()+INTERVAL '1500 milliseconds' WHERE id=$1")
        .bind(actor.session).execute(&pools.setup).await.unwrap();
    let pending_app = app.clone();
    let token = actor.token.clone();
    let reader =
        tokio::spawn(async move { request(&pending_app, "/admin/context", Some(&token)).await });
    let reader_pid: i32 = tokio::time::timeout(std::time::Duration::from_secs(1), async {
        loop {
            let state: Option<(i32, String)> = sqlx::query_as(
                "SELECT a.pid,a.query FROM pg_catalog.pg_stat_activity a \
                 JOIN pg_catalog.pg_locks l ON l.pid=a.pid \
                 WHERE a.usename=current_user AND l.relation='public.owner_assignment'::regclass \
                   AND NOT l.granted AND a.wait_event_type='Lock' \
                   AND $1=ANY(pg_catalog.pg_blocking_pids(a.pid))",
            )
            .bind(gate_pid)
            .fetch_optional(&pools.runtime)
            .await
            .unwrap();
            if let Some((pid, query)) = state {
                assert!(
                    query.starts_with("SELECT u.role, EXISTS"),
                    "expected the first current-authority query"
                );
                break pid;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("authority query did not reach the controlled table lock");
    let live: bool = sqlx::query_scalar(
        "SELECT expires_at > clock_timestamp() FROM public.sessions WHERE id=$1",
    )
    .bind(actor.session)
    .fetch_one(&pools.setup)
    .await
    .unwrap();
    assert!(
        live,
        "session must still be live when the authority query is blocked"
    );
    let mut probe = pools.setup.begin().await.unwrap();
    let probe_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *probe)
        .await
        .unwrap();
    let session = actor.session;
    let session_probe = tokio::spawn(async move {
        sqlx::query("SELECT id FROM public.sessions WHERE id=$1 FOR UPDATE")
            .bind(session)
            .fetch_one(&mut *probe)
            .await
            .unwrap();
        probe.rollback().await.unwrap();
    });
    tokio::time::timeout(std::time::Duration::from_secs(1), async {
        loop {
            let waiting: bool =
                sqlx::query_scalar("SELECT $1=ANY(pg_catalog.pg_blocking_pids($2))")
                    .bind(reader_pid)
                    .bind(probe_pid)
                    .fetch_one(&pools.setup)
                    .await
                    .unwrap();
            if waiting {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("authority reader must hold the exact session SHARE lock");
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        loop {
            let expired: bool = sqlx::query_scalar(
                "SELECT expires_at <= clock_timestamp() FROM public.sessions WHERE id=$1",
            )
            .bind(actor.session)
            .fetch_one(&pools.setup)
            .await
            .unwrap();
            if expired {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("session must expire while authority query is blocked");
    gate.commit().await.unwrap();
    let (status, cache, body) = tokio::time::timeout(std::time::Duration::from_secs(5), reader)
        .await
        .unwrap()
        .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), session_probe)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(cache, "private, no-store");
    assert_eq!(body["error"]["code"], "SESSION_EXPIRED");
    assert!(body.get("data").is_none());
    let (status, _, body) = request(&app, "/admin/context", Some(&ordinary_token)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"]["code"], "ADMIN_ASSURANCE_REQUIRED");
    assert!(body.get("data").is_none());
    let (status, _, _) = request(&app, "/auth/me", Some(&ordinary_token)).await;
    assert_eq!(status, StatusCode::OK);
}

struct C02Fixture {
    spare: Option<sqlx::pool::PoolConnection<sqlx::Postgres>>,
    pools: auth_closure::TestPools,
    runtime: PgPool,
    app: Router,
    actor: Actor,
    search: String,
    old_visible: Uuid,
    old_hidden: Uuid,
    list_sql: String,
    authority_sql: String,
}

fn c02_roles() -> Vec<String> {
    vec!["user".into()]
}

fn c02_statuses() -> Vec<String> {
    [
        "active",
        "pending_verification",
        "disabled",
        "locked",
        "suspended",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}

fn c02_complete_page_is_consistent(length: usize, total: i64) -> bool {
    i64::try_from(length).ok() == Some(total)
}

async fn c02_insert_account(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    search: &str,
    suffix: &str,
    role: &str,
) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO public.users (id,email,role,status,email_verified_at) VALUES ($1,$2,$3,'active',clock_timestamp())")
        .bind(id).bind(format!("{search}-{suffix}@example.test")).bind(role)
        .execute(&mut **tx).await.expect("insert synthetic scoped account");
    id
}

async fn c02_commit_pair(setup: &PgPool, search: &str, suffix: &str) -> (Uuid, Uuid, String) {
    let mut writer = setup.begin().await.expect("begin isolated target writer");
    let xid: String = sqlx::query_scalar("SELECT pg_current_xact_id()::text")
        .fetch_one(&mut *writer)
        .await
        .expect("allocate target writer transaction ID");
    let visible =
        c02_insert_account(&mut writer, search, &format!("{suffix}-visible"), "user").await;
    let hidden =
        c02_insert_account(&mut writer, search, &format!("{suffix}-hidden"), "support").await;
    writer
        .commit()
        .await
        .expect("commit isolated target changes");
    (visible, hidden, xid)
}

async fn c02_fixture() -> C02Fixture {
    let pools = auth_closure::try_pools(8)
        .await
        .expect("isolated role and privilege validation required");
    let key = crypto::totp::parse_totp_key_hex(KEY).unwrap();
    let secret = totp_rs::Secret::default().to_bytes().unwrap();
    let encrypted = crypto::totp::encrypt_totp_secret(&key, &secret).unwrap();
    let password_hash = crypto::hash_password(PASSWORD).unwrap();
    let actor = actor(&pools.setup, "support", &encrypted, &password_hash).await;
    let search = format!("s01-c02-{}", Uuid::new_v4());
    let (old_visible, old_hidden, _) = c02_commit_pair(&pools.setup, &search, "old").await;

    // The fixture has already validated this exact restricted runtime URL
    let url = std::env::var("DATABASE_URL").expect("isolated runtime URL required");
    let runtime = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .acquire_timeout(std::time::Duration::from_secs(5))
        .after_connect(|connection, _| Box::pin(async move {
            sqlx::query("SELECT pg_catalog.set_config('statement_timeout','10s',false), pg_catalog.set_config('lock_timeout','3s',false)")
                .execute(&mut *connection).await?;
            Ok(())
        }))
        .connect(&url).await.unwrap_or_else(|_| panic!("isolated restricted runtime pool unavailable"));
    // Keep one connection checked out so the other is the only possible HTTP backend
    let spare = runtime
        .acquire()
        .await
        .expect("reserve isolated spare connection");
    let expected_backend: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&runtime)
        .await
        .expect("identify sole available backend");
    type DbIdentity = (String, String, String, String, i32);
    let identity = "SELECT current_database()::text,session_user::text,current_user::text,inet_server_addr()::text,inet_server_port()::integer";
    let expected: DbIdentity = sqlx::query_as(identity)
        .fetch_one(&pools.runtime)
        .await
        .unwrap();
    let actual: DbIdentity = sqlx::query_as(identity).fetch_one(&runtime).await.unwrap();
    assert_eq!(
        actual, expected,
        "single runtime pool must use the fixture-validated identity and endpoint"
    );
    let config = AppConfig {
        jwt_access_secret: JWT_SECRET.into(),
        totp_encryption_key: KEY.into(),
        email_provider: "disabled".into(),
        google_oauth_enabled: false,
        turnstile_enabled: false,
        ..AppConfig::default()
    };
    let app = build_app(AppState::new(
        config,
        runtime.clone(),
        None,
        reqwest::Client::new(),
        DynEmailSender::Disabled,
    ));
    let uri = format!("/admin/users?search={search}&limit=100&offset=0");
    let (status, _, body) = request(&app, &uri, Some(&actor.token)).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the production HTTP path must admit the actor"
    );
    assert_eq!(body["data"]["total"], 1);
    let items = body["data"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["user_id"], old_visible.to_string());
    assert!(items
        .iter()
        .all(|item| item["user_id"] != old_hidden.to_string()));

    // The reserved spare leaves a single backend for both HTTP and cached-statement inspection
    let mut connection = runtime.acquire().await.unwrap();
    let actual_backend: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *connection)
        .await
        .unwrap();
    assert_eq!(
        actual_backend, expected_backend,
        "HTTP statement cache must use the sole available backend"
    );
    let cached: Vec<(String, Vec<String>)> = sqlx::query_as(
        "SELECT statement, ARRAY(SELECT arg::text FROM unnest(parameter_types) AS arg) FROM pg_catalog.pg_prepared_statements WHERE statement LIKE 'WITH scoped AS MATERIALIZED (%'",
    ).fetch_all(&mut *connection).await.expect("capture production C02 prepared statement");
    assert_eq!(
        cached.len(),
        1,
        "one production C02 statement must be cached"
    );
    assert_eq!(
        cached[0].1,
        ["uuid", "uuid", "text[]", "text[]", "text", "bigint", "bigint"]
    );
    let authority: Vec<(String, Vec<String>)> = sqlx::query_as(
        "SELECT statement, ARRAY(SELECT arg::text FROM unnest(parameter_types) AS arg) FROM pg_catalog.pg_prepared_statements WHERE statement LIKE 'SELECT u.role, EXISTS (%'",
    ).fetch_all(&mut *connection).await.expect("capture production authority prepared statement");
    assert_eq!(
        authority.len(),
        1,
        "one production authority statement must be cached"
    );
    assert_eq!(authority[0].1, ["uuid", "uuid", "boolean"]);
    let list_sql = cached.into_iter().next().unwrap().0;
    let authority_sql = authority.into_iter().next().unwrap().0;
    assert!(
        list_sql.contains("FROM public.users u") && list_sql.contains("public.owner_assignment")
    );
    assert!(
        list_sql.contains("count(*) AS total FROM scoped")
            && list_sql.contains("LIMIT $6 OFFSET $7")
    );
    drop(connection);
    C02Fixture {
        spare: Some(spare),
        pools,
        runtime,
        app,
        actor,
        search,
        old_visible,
        old_hidden,
        list_sql,
        authority_sql,
    }
}

async fn c02_lock_and_authorize(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    actor: &Actor,
    authority_sql: &str,
) {
    let isolation: String = sqlx::query_scalar("SHOW transaction_isolation")
        .fetch_one(&mut **transaction)
        .await
        .unwrap();
    assert_eq!(isolation, "read committed");
    for command in [
        "SET LOCAL statement_timeout = '5s'",
        "SET LOCAL lock_timeout = '2s'",
        "SET LOCAL transaction_timeout = '10s'",
    ] {
        sqlx::query(command)
            .execute(&mut **transaction)
            .await
            .unwrap();
    }
    let user: Uuid = sqlx::query_scalar("SELECT id FROM public.users WHERE id=$1 FOR SHARE")
        .bind(actor.id)
        .fetch_one(&mut **transaction)
        .await
        .unwrap();
    assert_eq!(user, actor.id);
    let state: (bool, bool) = sqlx::query_as("SELECT revoked_at IS NOT NULL, expires_at > clock_timestamp() FROM public.sessions WHERE id=$1 AND user_id=$2 FOR SHARE")
        .bind(actor.session).bind(actor.id).fetch_one(&mut **transaction).await.unwrap();
    assert_eq!(state, (false, true));
    c02_recheck_authority(transaction, actor, authority_sql).await;
}

async fn c02_recheck_authority(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    actor: &Actor,
    authority_sql: &str,
) {
    let value: (String, bool, String, bool, bool, bool, bool) = sqlx::query_as(authority_sql)
        .bind(actor.id)
        .bind(Some(actor.session))
        .bind(true)
        .fetch_one(&mut **transaction)
        .await
        .expect("current production authority must resolve");
    assert_eq!(
        value,
        (
            "support".into(),
            false,
            "active".into(),
            true,
            true,
            true,
            true
        )
    );
}

fn c02_ids(body: &Value) -> Vec<Uuid> {
    body["data"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| Uuid::parse_str(item["user_id"].as_str().unwrap()).unwrap())
        .collect()
}

#[tokio::test]
#[ignore = "requires explicitly authorized isolated PostgreSQL identities and database"]
async fn s01_zz_c02_cursor_snapshot_survives_committed_target_change() {
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
    use sqlx::Acquire;
    let mut f = c02_fixture().await;
    let mut connection = f.runtime.acquire().await.unwrap();
    let mut reader = connection.begin().await.unwrap();
    sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
        .execute(&mut *reader)
        .await
        .unwrap();
    c02_lock_and_authorize(&mut reader, &f.actor, &f.authority_sql).await;
    let declaration = format!("DECLARE s01_c02_cursor NO SCROLL CURSOR FOR {}", f.list_sql);
    sqlx::query(&declaration)
        .bind(f.actor.id)
        .bind(Uuid::nil())
        .bind(c02_roles())
        .bind(c02_statuses())
        .bind(Some(f.search.as_str()))
        .bind(100_i64)
        .bind(0_i64)
        .execute(&mut *reader)
        .await
        .expect("declare bound cursor for exact captured production SQL");
    let cursor: (String, bool, bool) = sqlx::query_as("SELECT statement,is_holdable,is_scrollable FROM pg_catalog.pg_cursors WHERE name='s01_c02_cursor'")
        .fetch_one(&mut *reader).await.expect("cursor is open");
    assert_eq!(cursor, (declaration, false, false));
    let prior_snapshot: String = sqlx::query_scalar("SELECT pg_current_snapshot()::text")
        .fetch_one(&mut *reader)
        .await
        .unwrap();

    // The writer commits before the cursor's first FETCH
    let (new_visible, new_hidden, writer_xid) =
        c02_commit_pair(&f.pools.setup, &f.search, "new").await;
    let visibility: (bool, bool) = sqlx::query_as("SELECT pg_visible_in_snapshot($1::text::xid8,$2::text::pg_snapshot),pg_visible_in_snapshot($1::text::xid8,pg_current_snapshot())")
        .bind(&writer_xid).bind(&prior_snapshot).fetch_one(&mut *reader).await.unwrap();
    assert_eq!(
        visibility,
        (false, true),
        "writer commits after the old snapshot and is visible to a fresh statement"
    );
    type Row = (
        Option<Uuid>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<bool>,
        i64,
    );
    let rows: Vec<Row> = sqlx::query_as("FETCH ALL FROM s01_c02_cursor")
        .fetch_all(&mut *reader)
        .await
        .expect("fetch first production cursor results after writer commit");
    assert_eq!(rows.len(), 1);
    assert!(c02_complete_page_is_consistent(rows.len(), rows[0].5));
    assert_eq!(rows[0].0, Some(f.old_visible));
    assert_eq!(
        rows[0].1.as_deref(),
        Some(format!("{}-old-visible@example.test", f.search).as_str())
    );
    assert_eq!(rows[0].2.as_deref(), Some("user"));
    assert_eq!(rows[0].3.as_deref(), Some("active"));
    assert_eq!(rows[0].4, Some(true));
    assert!(!rows.iter().any(|row| row.0 == Some(new_visible)
        || row.0 == Some(new_hidden)
        || row.0 == Some(f.old_hidden)));
    sqlx::query("CLOSE s01_c02_cursor")
        .execute(&mut *reader)
        .await
        .unwrap();
    c02_recheck_authority(&mut reader, &f.actor, &f.authority_sql).await;
    reader
        .commit()
        .await
        .expect("close authorized read transaction before release");
    drop(connection);
    let uri = format!("/admin/users?search={}&limit=100&offset=0", f.search);
    let (status, _, body) = request(&f.app, &uri, Some(&f.actor.token)).await;
    assert_eq!(status, StatusCode::OK);
    let ids = c02_ids(&body);
    assert!(c02_complete_page_is_consistent(
        ids.len(),
        body["data"]["total"].as_i64().unwrap()
    ));
    assert_eq!(ids.len(), 2);
    assert!(ids.contains(&f.old_visible) && ids.contains(&new_visible));
    assert!(!ids.contains(&f.old_hidden) && !ids.contains(&new_hidden));
    drop(f.spare.take());
    f.runtime.close().await;
    }).await.expect("bounded C02 scenario exceeded its deadline");
}

#[tokio::test]
#[ignore = "requires explicitly authorized isolated PostgreSQL identities and database"]
async fn s01_zzz_c02_split_statement_negative_control() {
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        use sqlx::Acquire;
        let mut f = c02_fixture().await;
        let (scoped, _) = f
            .list_sql
            .split_once("), page AS (")
            .expect("extract the actual production scoped CTE");
        assert!(scoped.starts_with("WITH scoped AS MATERIALIZED ("));
        let list_sql = format!("{scoped}) SELECT id FROM scoped ORDER BY created_at DESC, id ASC");
        let count_sql = format!("{scoped}) SELECT count(*) FROM scoped");
        let mut connection = f.runtime.acquire().await.unwrap();
        let mut reader = connection.begin().await.unwrap();
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *reader)
            .await
            .unwrap();
        c02_lock_and_authorize(&mut reader, &f.actor, &f.authority_sql).await;
        let listed: Vec<Uuid> = sqlx::query_scalar(&list_sql)
            .bind(f.actor.id)
            .bind(Uuid::nil())
            .bind(c02_roles())
            .bind(c02_statuses())
            .bind(Some(f.search.as_str()))
            .fetch_all(&mut *reader)
            .await
            .unwrap();
        assert_eq!(listed, vec![f.old_visible]);
        let (new_visible, new_hidden, _) =
            c02_commit_pair(&f.pools.setup, &f.search, "negative").await;
        let count: i64 = sqlx::query_scalar(&count_sql)
            .bind(f.actor.id)
            .bind(Uuid::nil())
            .bind(c02_roles())
            .bind(c02_statuses())
            .bind(Some(f.search.as_str()))
            .fetch_one(&mut *reader)
            .await
            .unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(count, 2);
        assert!(
            !c02_complete_page_is_consistent(listed.len(), count),
            "the same consistency predicate must reject split-statement results"
        );
        c02_recheck_authority(&mut reader, &f.actor, &f.authority_sql).await;
        reader.commit().await.unwrap();
        drop(connection);
        let uri = format!("/admin/users?search={}&limit=100&offset=0", f.search);
        let (status, _, body) = request(&f.app, &uri, Some(&f.actor.token)).await;
        assert_eq!(status, StatusCode::OK);
        let ids = c02_ids(&body);
        assert_eq!(body["data"]["total"], 2);
        assert!(ids.contains(&f.old_visible) && ids.contains(&new_visible));
        assert!(!ids.contains(&f.old_hidden) && !ids.contains(&new_hidden));
        drop(f.spare.take());
        f.runtime.close().await;
    })
    .await
    .expect("bounded C02 scenario exceeded its deadline");
}

struct AdmissionTasks(Vec<tokio::task::JoinHandle<(StatusCode, String, Value)>>);

impl Drop for AdmissionTasks {
    fn drop(&mut self) {
        for task in &self.0 {
            task.abort();
        }
    }
}

async fn admission_blocked_backend(
    observer: &mut sqlx::pool::PoolConnection<sqlx::Postgres>,
    blocker: i32,
) -> (i32, chrono::DateTime<chrono::Utc>) {
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        loop {
            let matches: Vec<(i32, chrono::DateTime<chrono::Utc>)> = sqlx::query_as(
                "SELECT a.pid,a.backend_start FROM pg_catalog.pg_stat_activity a \
                 WHERE a.usename=current_user AND a.pid<>pg_backend_pid() \
                   AND $1=ANY(pg_catalog.pg_blocking_pids(a.pid))",
            )
            .bind(blocker)
            .fetch_all(&mut **observer)
            .await
            .unwrap();
            assert!(
                matches.len() <= 1,
                "only one request may wait for this actor"
            );
            if let Some(identity) = matches.into_iter().next() {
                return identity;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("administrative request did not reach its row-lock barrier")
}

fn assert_admission_unavailable(response: (StatusCode, String, Value)) {
    assert_eq!(response.0, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(response.1, "private, no-store");
    assert_eq!(
        response.2,
        serde_json::json!({
            "status":"error", "error":{
                "code":"ADMIN_SERVICE_UNAVAILABLE", "message":"Administrative service unavailable"
            }
        })
    );
}

#[tokio::test]
#[ignore = "requires explicitly authorized isolated PostgreSQL identities and database"]
async fn s01_zzzz_admission_shared_budget_revocation_and_cancellation() {
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        let pools = auth_closure::try_pools(8).await.expect("isolated roles required");
        let key = crypto::totp::parse_totp_key_hex(KEY).unwrap();
        let secret = totp_rs::Secret::default().to_bytes().unwrap();
        let encrypted = crypto::totp::encrypt_totp_secret(&key, &secret).unwrap();
        let password_hash = crypto::hash_password(PASSWORD).unwrap();
        let first = actor(&pools.setup, "admin", &encrypted, &password_hash).await;
        let second = actor(&pools.setup, "admin", &encrypted, &password_hash).await;
        let ordinary = actor(&pools.setup, "user", &encrypted, &password_hash).await;
        let revoke_target = Uuid::new_v4();
        sqlx::query("INSERT INTO public.sessions (id,user_id,expires_at) VALUES ($1,$2,clock_timestamp()+INTERVAL '1 hour')")
            .bind(revoke_target).bind(ordinary.id).execute(&pools.setup).await.unwrap();

        // The existing fixture verifies the restricted endpoint and role for this exact URL
        let url = std::env::var("DATABASE_URL").expect("isolated runtime URL required");
        let connection_events = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let after_connect_events = connection_events.clone();
        let before_acquire_events = connection_events.clone();
        let runtime = sqlx::postgres::PgPoolOptions::new()
            .max_connections(4)
            .after_connect(move |_, _| {
                after_connect_events.fetch_add(1, Ordering::SeqCst);
                Box::pin(async { Ok(()) })
            })
            .before_acquire(move |_, _| {
                before_acquire_events.fetch_add(1, Ordering::SeqCst);
                Box::pin(async { Ok(true) })
            })
            .acquire_timeout(std::time::Duration::from_secs(5))
            .connect(&url).await.expect("isolated runtime pool unavailable");
        let identity = "SELECT current_database()::text,session_user::text,current_user::text,inet_server_addr()::text,inet_server_port()::integer";
        type DbIdentity = (String, String, String, String, i32);
        let actual: DbIdentity = sqlx::query_as(identity).fetch_one(&runtime).await.unwrap();
        let expected: DbIdentity = sqlx::query_as(identity).fetch_one(&pools.runtime).await.unwrap();
        assert_eq!(actual, expected);
        let config = AppConfig {
            jwt_access_secret: JWT_SECRET.into(), totp_encryption_key: KEY.into(),
            email_provider: "disabled".into(), google_oauth_enabled: false,
            turnstile_enabled: false, ..AppConfig::default()
        };
        let state = AppState::new(config, runtime.clone(), None, reqwest::Client::new(), DynEmailSender::Disabled);
        let first_app = build_app(state.clone());
        let second_app = build_app(state.clone());
        let mut first_gate = pools.setup.begin().await.unwrap();
        let first_blocker: i32 = sqlx::query_scalar("SELECT pg_backend_pid()").fetch_one(&mut *first_gate).await.unwrap();
        sqlx::query("SELECT id FROM public.users WHERE id=$1 FOR UPDATE")
            .bind(first.id).fetch_one(&mut *first_gate).await.unwrap();
        let mut second_gate = pools.setup.begin().await.unwrap();
        let second_blocker: i32 = sqlx::query_scalar("SELECT pg_backend_pid()").fetch_one(&mut *second_gate).await.unwrap();
        sqlx::query("SELECT id FROM public.users WHERE id=$1 FOR UPDATE")
            .bind(second.id).fetch_one(&mut *second_gate).await.unwrap();
        assert_ne!(first_blocker, second_blocker);
        let mut observer = pools.runtime.acquire().await.unwrap();
        let mut tasks = AdmissionTasks(Vec::new());
        let app = first_app.clone();
        let token = first.token.clone();
        tasks.0.push(tokio::spawn(async move { request(&app, "/admin/context", Some(&token)).await }));
        let first_backend = admission_blocked_backend(&mut observer, first_blocker).await;
        let app = second_app.clone();
        let token = second.token.clone();
        tasks.0.push(tokio::spawn(async move { request(&app, "/admin/users", Some(&token)).await }));
        let second_backend = admission_blocked_backend(&mut observer, second_blocker).await;
        assert_ne!(first_backend, second_backend);
        assert_eq!(runtime.size(), 2, "only the admitted requests acquired application pool connections");
        let acquisitions_before = connection_events.load(Ordering::SeqCst);
        let routes = [
            "/admin/context".to_owned(), "/admin/users".to_owned(),
            format!("/admin/users/{}", ordinary.id),
            format!("/admin/users/{}/sessions", ordinary.id), "/admin/audit".to_owned()
        ];
        for route in routes {
            for token in [&first.token, &ordinary.token] {
                let response = tokio::time::timeout(std::time::Duration::from_secs(1), request(&second_app, &route, Some(token))).await.expect("overload rejection must be immediate");
                assert_admission_unavailable(response);
                assert_eq!(connection_events.load(Ordering::SeqCst), acquisitions_before, "rejected administrative work checked out or opened no connection");
                assert_eq!(runtime.size(), 2);
            }
        }

        assert_eq!(admission_blocked_backend(&mut observer, first_blocker).await, first_backend);
        assert_eq!(admission_blocked_backend(&mut observer, second_blocker).await, second_backend);
        let mut req = Request::builder().method("DELETE").uri(format!("/auth/sessions/{revoke_target}"))
            .header("authorization", format!("Bearer {}", ordinary.token)).body(Body::empty()).unwrap();
        req.extensions_mut().insert(ConnectInfo(test_addr()));
        let response = tokio::time::timeout(std::time::Duration::from_secs(1), first_app.clone().oneshot(req))
            .await.expect("ordinary session revocation must remain available").unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body: Value = serde_json::from_slice(&to_bytes(response.into_body(), 1024 * 1024).await.unwrap()).unwrap();
        assert_eq!(body["data"]["revoked"], true);
        let revoked: bool = sqlx::query_scalar("SELECT revoked_at IS NOT NULL FROM public.sessions WHERE id=$1 AND user_id=$2")
            .bind(revoke_target).bind(ordinary.id).fetch_one(&pools.setup).await.unwrap();
        assert!(revoked, "ordinary session revocation must commit");

        assert_eq!(admission_blocked_backend(&mut observer, first_blocker).await, first_backend);
        assert_eq!(admission_blocked_backend(&mut observer, second_blocker).await, second_backend);
        let canceled = tasks.0.remove(0);
        canceled.abort();
        assert!(canceled.await.unwrap_err().is_cancelled());
        assert_eq!(admission_blocked_backend(&mut observer, first_blocker).await, first_backend);
        assert_admission_unavailable(request(&second_app, "/admin/context", Some(&ordinary.token)).await);
        assert_eq!(admission_blocked_backend(&mut observer, first_blocker).await, first_backend);
        first_gate.rollback().await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let clean: (bool, bool) = sqlx::query_as(
                    "SELECT a.pid IS NULL OR a.xact_start IS NULL, \
                            a.pid IS NULL OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_locks l WHERE l.pid=a.pid AND \
                              (l.locktype IN ('transactionid','virtualxid') OR (l.locktype IN ('relation','tuple') AND \
                               l.relation IN ('public.users'::regclass,'public.sessions'::regclass)))) \
                     FROM (VALUES (1)) AS probe(n) LEFT JOIN pg_catalog.pg_stat_activity a ON a.pid=$1 AND a.backend_start=$2"
                ).bind(first_backend.0).bind(first_backend.1).fetch_one(&mut *observer).await.unwrap();
                if clean == (true, true) { break; }
                tokio::task::yield_now().await;
            }
        }).await.expect("canceled backend retained its transaction or locks");
        let (status, _, body) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let response = request(&first_app, "/admin/context", Some(&first.token)).await;
                if response.0 != StatusCode::SERVICE_UNAVAILABLE { break response; }
                tokio::task::yield_now().await;
            }
        }).await.expect("admission did not recover after cancellation cleanup");
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["data"]["actor_user_id"], first.id.to_string());
        second_gate.rollback().await.unwrap();
        let second_task = tasks.0.pop().unwrap();
        assert_eq!(tokio::time::timeout(std::time::Duration::from_secs(5), second_task).await.unwrap().unwrap().0, StatusCode::OK);
        let (status, _, _) = request(&first_app, "/admin/context", Some(&ordinary.token)).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(request(&second_app, "/admin/context", Some(&first.token)).await.0, StatusCode::OK);
        drop(observer);
        runtime.close().await;

        let tiny_runtime = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(std::time::Duration::from_secs(5))
            .connect(&url).await.expect("isolated tiny runtime pool unavailable");
        let config = AppConfig {
            jwt_access_secret: JWT_SECRET.into(), totp_encryption_key: KEY.into(),
            email_provider: "disabled".into(), google_oauth_enabled: false,
            turnstile_enabled: false, ..AppConfig::default()
        };
        let tiny_app = build_app(AppState::new(config, tiny_runtime.clone(), None,
            reqwest::Client::new(), DynEmailSender::Disabled));
        assert_admission_unavailable(request(&tiny_app, "/admin/context", Some(&first.token)).await);
        let (status, _, body) = request(&tiny_app, "/auth/me", Some(&ordinary.token)).await;
        assert_eq!(status, StatusCode::OK, "a one-connection pool must retain ordinary authentication");
        assert_eq!(body["status"], "ok");
        tiny_runtime.close().await;
    }).await.expect("bounded admission scenario exceeded its deadline");
}

#[tokio::test]
#[ignore = "requires explicitly authorized isolated PostgreSQL identities and database"]
async fn s01_zzzz_admission_canceled_lock_timeout_releases_permit() {
    tokio::time::timeout(std::time::Duration::from_secs(20), async {
        let pools = auth_closure::try_pools(8).await.expect("isolated roles required");
        let key = crypto::totp::parse_totp_key_hex(KEY).unwrap();
        let secret = totp_rs::Secret::default().to_bytes().unwrap();
        let encrypted = crypto::totp::encrypt_totp_secret(&key, &secret).unwrap();
        let password_hash = crypto::hash_password(PASSWORD).unwrap();
        let blocked_actor = actor(&pools.setup, "admin", &encrypted, &password_hash).await;
        let other_actor = actor(&pools.setup, "admin", &encrypted, &password_hash).await;
        let ordinary_actor = actor(&pools.setup, "user", &encrypted, &password_hash).await;
        let url = std::env::var("DATABASE_URL").expect("isolated runtime URL required");
        let runtime = sqlx::postgres::PgPoolOptions::new()
            .max_connections(2)
            .acquire_timeout(std::time::Duration::from_secs(5))
            .connect(&url).await.expect("isolated runtime pool unavailable");
        type DbIdentity = (String, String, String, String, i32);
        let identity = "SELECT current_database()::text,session_user::text,current_user::text,inet_server_addr()::text,inet_server_port()::integer";
        let actual: DbIdentity = sqlx::query_as(identity).fetch_one(&runtime).await.unwrap();
        let expected: DbIdentity = sqlx::query_as(identity).fetch_one(&pools.runtime).await.unwrap();
        assert_eq!(actual, expected);
        let config = AppConfig {
            jwt_access_secret: JWT_SECRET.into(), totp_encryption_key: KEY.into(),
            email_provider: "disabled".into(), google_oauth_enabled: false,
            turnstile_enabled: false, ..AppConfig::default()
        };
        let app = build_app(AppState::new(config, runtime.clone(), None,
            reqwest::Client::new(), DynEmailSender::Disabled));
        let log_path = std::env::var("S01_TEST_SERVER_LOG").expect("private server log required");
        let log_offset = std::fs::metadata(&log_path).unwrap().len() as usize;
        let mut gate = pools.setup.begin().await.unwrap();
        let gate_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()").fetch_one(&mut *gate).await.unwrap();
        sqlx::query("SELECT id FROM public.users WHERE id=$1 FOR UPDATE")
            .bind(blocked_actor.id).fetch_one(&mut *gate).await.unwrap();
        let gate_xid: String = sqlx::query_scalar("SELECT pg_current_xact_id()::text")
            .fetch_one(&mut *gate).await.unwrap();
        let mut observer = pools.runtime.acquire().await.unwrap();
        let pending_app = app.clone();
        let token = blocked_actor.token.clone();
        let mut tasks = AdmissionTasks(vec![tokio::spawn(async move {
            request(&pending_app, "/admin/context", Some(&token)).await
        })]);
        let backend = admission_blocked_backend(&mut observer, gate_pid).await;
        let pending = tasks.0.pop().unwrap();
        pending.abort();
        assert!(pending.await.unwrap_err().is_cancelled());
        assert_eq!(admission_blocked_backend(&mut observer, gate_pid).await, backend);
        let tag = format!("[{}] 55P03", backend.0);
        tokio::time::timeout(std::time::Duration::from_secs(6), async {
            loop {
                let log = std::fs::read(&log_path).expect("read private PostgreSQL log");
                assert!(log.len() >= log_offset);
                let timed_out = String::from_utf8_lossy(&log[log_offset..]).lines()
                    .any(|line| line.contains(&tag) && line.contains("lock timeout"));
                let clean: (bool, bool) = sqlx::query_as(
                    "SELECT a.pid IS NULL OR a.xact_start IS NULL, \
                            a.pid IS NULL OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_locks l WHERE l.pid=a.pid AND \
                              (l.locktype IN ('transactionid','virtualxid') OR (l.locktype IN ('relation','tuple') AND \
                               l.relation IN ('public.users'::regclass,'public.sessions'::regclass)))) \
                     FROM (VALUES (1)) AS probe(n) LEFT JOIN pg_catalog.pg_stat_activity a ON a.pid=$1 AND a.backend_start=$2"
                ).bind(backend.0).bind(backend.1).fetch_one(&mut *observer).await.unwrap();
                if timed_out && clean == (true, true) { break; }
                tokio::task::yield_now().await;
            }
        }).await.expect("canceled reader did not time out and release its transaction and locks");
        let gate_still_open: bool = sqlx::query_scalar("SELECT pg_backend_pid()=$1 AND pg_current_xact_id()::text=$2 AND EXISTS (SELECT 1 FROM pg_catalog.pg_locks WHERE pid=pg_backend_pid() AND relation='public.users'::regclass AND mode='RowShareLock' AND granted)")
            .bind(gate_pid).bind(&gate_xid).fetch_one(&mut *gate).await.unwrap();
        assert!(gate_still_open, "the actor-row writer gate must remain held");
        let (_, _, body) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let response = request(&app, "/admin/context", Some(&other_actor.token)).await;
                if response.0 == StatusCode::OK { break response; }
                assert_admission_unavailable(response);
                tokio::task::yield_now().await;
            }
        }).await.expect("sole permit did not recover after canceled lock timeout");
        assert_eq!(body["data"]["actor_user_id"], other_actor.id.to_string());
        let denied = request(&app, "/admin/context", Some(&ordinary_actor.token)).await;
        assert_eq!(denied.0, StatusCode::FORBIDDEN);
        assert_eq!(denied.2["error"]["code"], "ADMIN_FORBIDDEN");
        assert_eq!(request(&app, "/admin/context", Some(&other_actor.token)).await.0, StatusCode::OK,
            "the sole permit must recover after authorization denial");
        let second_log_offset = std::fs::metadata(&log_path).unwrap().len() as usize;
        let pending_app = app.clone();
        let token = blocked_actor.token.clone();
        tasks.0.push(tokio::spawn(async move {
            request(&pending_app, "/admin/context", Some(&token)).await
        }));
        let second_backend = admission_blocked_backend(&mut observer, gate_pid).await;
        let timed_out = tokio::time::timeout(std::time::Duration::from_secs(5), &mut tasks.0[0])
            .await.expect("the database lock timeout must be bounded").unwrap();
        tasks.0.pop();
        assert_admission_unavailable(timed_out);
        let log = std::fs::read(&log_path).expect("read private PostgreSQL log");
        let second_tag = format!("[{}] 55P03", second_backend.0);
        assert!(String::from_utf8_lossy(&log[second_log_offset..]).lines()
            .any(|line| line.contains(&second_tag) && line.contains("lock timeout")),
            "the non-canceled backend must report an actual PostgreSQL lock timeout");
        assert_eq!(request(&app, "/admin/context", Some(&other_actor.token)).await.0, StatusCode::OK,
            "the sole permit must recover after a database lock timeout error");
        let gate_still_open: bool = sqlx::query_scalar("SELECT pg_backend_pid()=$1 AND pg_current_xact_id()::text=$2 AND EXISTS (SELECT 1 FROM pg_catalog.pg_locks WHERE pid=pg_backend_pid() AND relation='public.users'::regclass AND mode='RowShareLock' AND granted)")
            .bind(gate_pid).bind(&gate_xid).fetch_one(&mut *gate).await.unwrap();
        assert!(gate_still_open, "the writer gate must remain held through recovery");
        gate.rollback().await.unwrap();
        drop(observer);
        runtime.close().await;
    }).await.expect("bounded canceled lock-timeout scenario exceeded its deadline");
}

#[tokio::test]
#[ignore = "requires explicitly authorized isolated PostgreSQL identities and database"]
async fn s01_zzzz_admission_zz_pool_saturation_rejections_preserve_budget() {
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        let pools = auth_closure::try_pools(8).await.expect("isolated roles required");
        let key = crypto::totp::parse_totp_key_hex(KEY).unwrap();
        let secret = totp_rs::Secret::default().to_bytes().unwrap();
        let encrypted = crypto::totp::encrypt_totp_secret(&key, &secret).unwrap();
        let password_hash = crypto::hash_password(PASSWORD).unwrap();
        let first = actor(&pools.setup, "admin", &encrypted, &password_hash).await;
        let second = actor(&pools.setup, "admin", &encrypted, &password_hash).await;
        let overflow = actor(&pools.setup, "admin", &encrypted, &password_hash).await;

        let url = std::env::var("DATABASE_URL").expect("isolated runtime URL required");
        let runtime = sqlx::postgres::PgPoolOptions::new()
            .max_connections(4)
            .acquire_timeout(std::time::Duration::from_millis(250))
            .connect(&url)
            .await
            .expect("isolated runtime pool unavailable");
        type DbIdentity = (String, String, String, String, i32);
        let identity = "SELECT current_database()::text,session_user::text,current_user::text,inet_server_addr()::text,inet_server_port()::integer";
        let actual: DbIdentity = sqlx::query_as(identity).fetch_one(&runtime).await.unwrap();
        let expected: DbIdentity = sqlx::query_as(identity)
            .fetch_one(&pools.runtime)
            .await
            .unwrap();
        assert_eq!(actual, expected);

        let config = AppConfig {
            jwt_access_secret: JWT_SECRET.into(),
            totp_encryption_key: KEY.into(),
            email_provider: "disabled".into(),
            google_oauth_enabled: false,
            turnstile_enabled: false,
            ..AppConfig::default()
        };
        let state = AppState::new(
            config,
            runtime.clone(),
            None,
            reqwest::Client::new(),
            DynEmailSender::Disabled,
        );
        let first_app = build_app(state.clone());
        let second_app = build_app(state.clone());
        let mut observer = pools.runtime.acquire().await.unwrap();

        for _ in 0..2 {
            let mut held = Vec::with_capacity(4);
            for _ in 0..4 {
                held.push(runtime.acquire().await.unwrap());
            }
            assert_eq!(runtime.size(), 4);
            assert_eq!(runtime.num_idle(), 0);

            for attempt in 0..5 {
                let response = tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    request(&first_app, "/admin/context", Some(&overflow.token)),
                )
                .await
                .unwrap_or_else(|_| panic!("pool-saturation request {attempt} did not reject"));
                assert_admission_unavailable(response);
                assert_eq!(runtime.size(), 4, "the saturated pool must not grow");
                assert_eq!(runtime.num_idle(), 0, "held connections remain checked out");
            }

            drop(held);
            tokio::time::timeout(std::time::Duration::from_secs(2), async {
                while runtime.num_idle() != 4 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("all held pool connections must return before recovery checks");

            let mut first_gate = pools.setup.begin().await.unwrap();
            let first_blocker: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
                .fetch_one(&mut *first_gate)
                .await
                .unwrap();
            sqlx::query("SELECT id FROM public.users WHERE id=$1 FOR UPDATE")
                .bind(first.id)
                .fetch_one(&mut *first_gate)
                .await
                .unwrap();
            let mut second_gate = pools.setup.begin().await.unwrap();
            let second_blocker: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
                .fetch_one(&mut *second_gate)
                .await
                .unwrap();
            sqlx::query("SELECT id FROM public.users WHERE id=$1 FOR UPDATE")
                .bind(second.id)
                .fetch_one(&mut *second_gate)
                .await
                .unwrap();
            assert_ne!(first_blocker, second_blocker);

            let mut tasks = AdmissionTasks(Vec::new());
            let app = first_app.clone();
            let token = first.token.clone();
            tasks.0.push(tokio::spawn(async move {
                request(&app, "/admin/context", Some(&token)).await
            }));
            let first_backend = admission_blocked_backend(&mut observer, first_blocker).await;
            let app = second_app.clone();
            let token = second.token.clone();
            tasks.0.push(tokio::spawn(async move {
                request(&app, "/admin/context", Some(&token)).await
            }));
            let second_backend = admission_blocked_backend(&mut observer, second_blocker).await;
            assert_ne!(first_backend, second_backend);
            assert_eq!(runtime.num_idle(), 2, "exactly two administrative requests hold pool connections");

            let overflow_response = tokio::time::timeout(
                std::time::Duration::from_secs(1),
                request(&first_app, "/admin/context", Some(&overflow.token)),
            )
            .await
            .expect("excess administrative work must reject immediately");
            assert_admission_unavailable(overflow_response);
            assert_eq!(runtime.num_idle(), 2, "overload rejection must not check out a connection");
            assert_eq!(admission_blocked_backend(&mut observer, first_blocker).await, first_backend);
            assert_eq!(admission_blocked_backend(&mut observer, second_blocker).await, second_backend);

            first_gate.rollback().await.unwrap();
            second_gate.rollback().await.unwrap();
            let first_response = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                &mut tasks.0[0],
            )
            .await
            .expect("first admitted read must finish after its row lock is released")
            .unwrap();
            let second_response = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                &mut tasks.0[1],
            )
            .await
            .expect("second admitted read must finish after its row lock is released")
            .unwrap();
            tasks.0.clear();
            assert_eq!(first_response.0, StatusCode::OK);
            assert_eq!(first_response.2["data"]["actor_user_id"], first.id.to_string());
            assert_eq!(second_response.0, StatusCode::OK);
            assert_eq!(second_response.2["data"]["actor_user_id"], second.id.to_string());
            assert_eq!(runtime.num_idle(), 4, "both connections must return before the next recovery cycle");
        }

        drop(observer);
        runtime.close().await;
    })
    .await
    .expect("bounded pool-saturation recovery scenario exceeded its deadline");
}

#[tokio::test]
#[ignore = "requires explicitly authorized isolated PostgreSQL identities and database"]
async fn s01_zzzz_admission_zzz_failed_connects_release_permits_after_cleanup() {
    tokio::time::timeout(std::time::Duration::from_secs(40), async {
        let pools = auth_closure::try_pools(8).await.expect("isolated roles required");
        let key = crypto::totp::parse_totp_key_hex(KEY).unwrap();
        let secret = totp_rs::Secret::default().to_bytes().unwrap();
        let encrypted = crypto::totp::encrypt_totp_secret(&key, &secret).unwrap();
        let password_hash = crypto::hash_password(PASSWORD).unwrap();
        let first = actor(&pools.setup, "admin", &encrypted, &password_hash).await;
        let second = actor(&pools.setup, "admin", &encrypted, &password_hash).await;
        let overflow = actor(&pools.setup, "admin", &encrypted, &password_hash).await;

        let fail_connect = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let panic_on_connect = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let failed_hooks = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let failed_backend_identities =
            std::sync::Arc::new(std::sync::Mutex::new(Vec::<(i32, String)>::new()));
        let panicked_backend_identities =
            std::sync::Arc::new(std::sync::Mutex::new(Vec::<(i32, String)>::new()));
        let initial_pair = std::sync::Arc::new(tokio::sync::Barrier::new(2));
        let fail_in_hook = fail_connect.clone();
        let panic_in_hook = panic_on_connect.clone();
        let failed_hooks_in_hook = failed_hooks.clone();
        let failed_identities_in_hook = failed_backend_identities.clone();
        let panicked_identities_in_hook = panicked_backend_identities.clone();
        let initial_pair_in_hook = initial_pair.clone();

        let url = std::env::var("DATABASE_URL").expect("isolated runtime URL required");
        let runtime = sqlx::postgres::PgPoolOptions::new()
            .max_connections(4)
            .acquire_timeout(std::time::Duration::from_millis(250))
            .after_connect(move |connection, _| {
                let fail_in_hook = fail_in_hook.clone();
                let panic_in_hook = panic_in_hook.clone();
                let failed_hooks_in_hook = failed_hooks_in_hook.clone();
                let failed_identities_in_hook = failed_identities_in_hook.clone();
                let panicked_identities_in_hook = panicked_identities_in_hook.clone();
                let initial_pair_in_hook = initial_pair_in_hook.clone();
                Box::pin(async move {
                    let backend_identity: (i32, String) = sqlx::query_as(
                        "SELECT pid, backend_start::text FROM pg_catalog.pg_stat_activity \
                         WHERE pid=pg_backend_pid()",
                    )
                    .fetch_one(&mut *connection)
                    .await?;
                    if panic_in_hook.load(Ordering::SeqCst) {
                        panicked_identities_in_hook
                            .lock()
                            .expect("panicked connection identity list lock")
                            .push(backend_identity.clone());
                        panic!("task-controlled after_connect panic");
                    }
                    if fail_in_hook.load(Ordering::SeqCst) {
                        let failure_number = failed_hooks_in_hook.fetch_add(1, Ordering::SeqCst);
                        failed_identities_in_hook
                            .lock()
                            .expect("failed connection identity list lock")
                            .push(backend_identity);
                        if failure_number < 2 {
                            initial_pair_in_hook.wait().await;
                        }
                        return Err(sqlx::Error::Protocol(
                            "task-controlled after_connect failure".into(),
                        ));
                    }
                    Ok(())
                })
            })
            .connect(&url)
            .await
            .expect("isolated runtime pool unavailable");
        type DbIdentity = (String, String, String, String, i32);
        let identity = "SELECT current_database()::text,session_user::text,current_user::text,inet_server_addr()::text,inet_server_port()::integer";
        let mut held = runtime.acquire().await.unwrap();
        let actual: DbIdentity = sqlx::query_as(identity)
            .fetch_one(&mut *held)
            .await
            .unwrap();
        let expected: DbIdentity = sqlx::query_as(identity)
            .fetch_one(&pools.runtime)
            .await
            .unwrap();
        assert_eq!(actual, expected);

        let original_backend: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *held)
            .await
            .unwrap();
        assert_eq!(
            sqlx::query_scalar::<_, i32>("SELECT pg_backend_pid()")
                .fetch_one(&mut *held)
                .await
                .unwrap(),
            original_backend,
            "the warmed connection must remain checked out through the failure phase"
        );
        assert_eq!(runtime.size(), 1);
        assert_eq!(runtime.num_idle(), 0);

        let config = AppConfig {
            jwt_access_secret: JWT_SECRET.into(),
            totp_encryption_key: KEY.into(),
            email_provider: "disabled".into(),
            google_oauth_enabled: false,
            turnstile_enabled: false,
            ..AppConfig::default()
        };
        let state = AppState::new(
            config,
            runtime.clone(),
            None,
            reqwest::Client::new(),
            DynEmailSender::Disabled,
        );
        let first_app = build_app(state.clone());
        let second_app = build_app(state.clone());
        let mut observer = pools.runtime.acquire().await.unwrap();
        fail_connect.store(true, Ordering::SeqCst);

        let failed_before = failed_hooks.load(Ordering::SeqCst);
        let mut tasks = AdmissionTasks(Vec::new());
        let app = first_app.clone();
        let token = first.token.clone();
        tasks.0.push(tokio::spawn(async move {
            request(&app, "/admin/context", Some(&token)).await
        }));
        let app = second_app.clone();
        let token = second.token.clone();
        tasks.0.push(tokio::spawn(async move {
            request(&app, "/admin/context", Some(&token)).await
        }));
        let first_response = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            &mut tasks.0[0],
        )
        .await
        .expect("first concurrent acquisition failure must finish")
        .unwrap();
        let second_response = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            &mut tasks.0[1],
        )
        .await
        .expect("second concurrent acquisition failure must finish")
        .unwrap();
        tasks.0.clear();
        assert_admission_unavailable(first_response);
        assert_admission_unavailable(second_response);
        assert!(
            failed_hooks.load(Ordering::SeqCst) >= failed_before + 2,
            "both concurrent requests must reach failing after_connect hooks"
        );

        for attempt in 0..3 {
            let hooks_before = failed_hooks.load(Ordering::SeqCst);
            let response = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                request(&first_app, "/admin/context", Some(&overflow.token)),
            )
            .await
            .unwrap_or_else(|_| panic!("acquisition failure request {attempt} did not finish"));
            assert_admission_unavailable(response);
            assert!(
                failed_hooks.load(Ordering::SeqCst) > hooks_before,
                "each request must reach a new failing after_connect hook"
            );

            let failed_identities = failed_backend_identities
                .lock()
                .expect("failed connection identity list lock")
                .clone();
            assert!(
                failed_identities.len() > 2,
                "more than the admission budget must fail"
            );
            let failed_pids = failed_identities
                .iter()
                .map(|(pid, _)| *pid)
                .collect::<Vec<_>>();
            let failed_backend_starts = failed_identities
                .iter()
                .map(|(_, backend_start)| backend_start.clone())
                .collect::<Vec<_>>();
            tokio::time::timeout(std::time::Duration::from_secs(3), async {
                loop {
                    let live_failed_connections: i64 = sqlx::query_scalar(
                        "SELECT count(*) FROM pg_catalog.pg_stat_activity a \
                         WHERE EXISTS (SELECT FROM unnest($1::int4[],$2::text[]) \
                                       AS failed(pid,backend_start) \
                                       WHERE a.pid=failed.pid \
                                         AND a.backend_start::text=failed.backend_start)",
                    )
                    .bind(&failed_pids)
                    .bind(&failed_backend_starts)
                    .fetch_one(&mut *observer)
                    .await
                    .unwrap();
                    if live_failed_connections == 0 {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("every failed after_connect backend identity must be hard-closed before recovery");
            assert_eq!(
                sqlx::query_scalar::<_, i32>("SELECT pg_backend_pid()")
                    .fetch_one(&mut *held)
                    .await
                    .unwrap(),
                original_backend,
                "failed new connections must not disturb the held healthy connection"
            );
            assert_eq!(runtime.size(), 1, "failed connections must leave no pool leases");
            assert_eq!(runtime.num_idle(), 0);
        }

        fail_connect.store(false, Ordering::SeqCst);
        panic_on_connect.store(true, Ordering::SeqCst);
        let panic_response = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            request(&first_app, "/admin/context", Some(&overflow.token)),
        )
        .await
        .expect("supervisor termination during acquisition must finish");
        assert_admission_unavailable(panic_response);
        let panicked_identities = panicked_backend_identities
            .lock()
            .expect("panicked connection identity list lock")
            .clone();
        assert_eq!(
            panicked_identities.len(),
            1,
            "the controlled supervisor-termination hook must run once"
        );
        let panicked_pids = panicked_identities
            .iter()
            .map(|(pid, _)| *pid)
            .collect::<Vec<_>>();
        let panicked_backend_starts = panicked_identities
            .iter()
            .map(|(_, backend_start)| backend_start.clone())
            .collect::<Vec<_>>();
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            loop {
                let live_panicked_connections: i64 = sqlx::query_scalar(
                    "SELECT count(*) FROM pg_catalog.pg_stat_activity a \
                     WHERE EXISTS (SELECT FROM unnest($1::int4[],$2::text[]) \
                                   AS panicked(pid,backend_start) \
                                   WHERE a.pid=panicked.pid \
                                     AND a.backend_start::text=panicked.backend_start)",
                )
                .bind(&panicked_pids)
                .bind(&panicked_backend_starts)
                .fetch_one(&mut *observer)
                .await
                .unwrap();
                if live_panicked_connections == 0 {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("panicked after_connect backend identity must be disposed before recovery");
        panic_on_connect.store(false, Ordering::SeqCst);
        assert_eq!(
            sqlx::query_scalar::<_, i32>("SELECT pg_backend_pid()")
                .fetch_one(&mut *held)
                .await
                .unwrap(),
            original_backend,
            "supervisor termination must not disturb the held healthy connection"
        );

        drop(held);
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while runtime.num_idle() != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the original healthy connection must return to the pool");

        let mut first_gate = pools.setup.begin().await.unwrap();
        let first_blocker: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *first_gate)
            .await
            .unwrap();
        sqlx::query("SELECT id FROM public.users WHERE id=$1 FOR UPDATE")
            .bind(first.id)
            .fetch_one(&mut *first_gate)
            .await
            .unwrap();
        let mut second_gate = pools.setup.begin().await.unwrap();
        let second_blocker: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *second_gate)
            .await
            .unwrap();
        sqlx::query("SELECT id FROM public.users WHERE id=$1 FOR UPDATE")
            .bind(second.id)
            .fetch_one(&mut *second_gate)
            .await
            .unwrap();

        let mut recovery_tasks = AdmissionTasks(Vec::new());
        let app = first_app.clone();
        let token = first.token.clone();
        recovery_tasks.0.push(tokio::spawn(async move {
            request(&app, "/admin/context", Some(&token)).await
        }));
        let first_backend = admission_blocked_backend(&mut observer, first_blocker).await;
        assert_eq!(first_backend.0, original_backend);
        let app = second_app.clone();
        let token = second.token.clone();
        recovery_tasks.0.push(tokio::spawn(async move {
            request(&app, "/admin/context", Some(&token)).await
        }));
        let second_backend = admission_blocked_backend(&mut observer, second_blocker).await;
        assert_ne!(first_backend, second_backend);
        assert_eq!(runtime.size(), 2, "the same pool must grow for the second admitted request");

        assert_admission_unavailable(
            tokio::time::timeout(
                std::time::Duration::from_secs(1),
                request(&first_app, "/admin/context", Some(&overflow.token)),
            )
            .await
            .expect("third administrative request must reject immediately"),
        );
        assert_eq!(runtime.size(), 2, "third request must not lease a connection");

        first_gate.rollback().await.unwrap();
        second_gate.rollback().await.unwrap();
        let first_response = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            &mut recovery_tasks.0[0],
        )
        .await
        .expect("first recovered request must finish")
        .unwrap();
        let second_response = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            &mut recovery_tasks.0[1],
        )
        .await
        .expect("second recovered request must finish")
        .unwrap();
        recovery_tasks.0.clear();
        assert_eq!(first_response.0, StatusCode::OK);
        assert_eq!(first_response.2["data"]["actor_user_id"], first.id.to_string());
        assert_eq!(second_response.0, StatusCode::OK);
        assert_eq!(second_response.2["data"]["actor_user_id"], second.id.to_string());
        assert_eq!(runtime.num_idle(), 2, "both successful connections must return to the pool");

        drop(observer);
        runtime.close().await;
    })
    .await
    .expect("bounded failed-connect recovery scenario exceeded its deadline");
}

struct AcquireHookBarrier {
    armed: std::sync::atomic::AtomicBool,
    entered: tokio::sync::Notify,
    resume: tokio::sync::Notify,
    crossed: tokio::sync::Notify,
    finish: tokio::sync::Notify,
    returning: tokio::sync::Notify,
}

impl AcquireHookBarrier {
    fn new() -> Self {
        Self {
            armed: std::sync::atomic::AtomicBool::new(false),
            entered: tokio::sync::Notify::new(),
            resume: tokio::sync::Notify::new(),
            crossed: tokio::sync::Notify::new(),
            finish: tokio::sync::Notify::new(),
            returning: tokio::sync::Notify::new(),
        }
    }

    fn arm(&self) {
        self.armed.store(true, Ordering::SeqCst);
    }

    async fn wait_until_returning(&self) {
        tokio::time::timeout(std::time::Duration::from_secs(5), self.returning.notified())
            .await
            .expect("SQLx before-acquire barrier did not return");
    }

    async fn wait_until_crossed(&self) {
        tokio::time::timeout(std::time::Duration::from_secs(5), self.crossed.notified())
            .await
            .expect("SQLx before-acquire barrier did not cross its first gate");
    }
}

fn lifecycle_runtime_options(application_name: &str) -> PgConnectOptions {
    let url = std::env::var("DATABASE_URL").expect("isolated runtime URL required");
    let options = PgConnectOptions::from_str(&url).expect("isolated runtime URL must parse");
    let host = options
        .get_host()
        .parse::<IpAddr>()
        .expect("isolated runtime host must be an IP address");
    assert!(
        host.is_loopback(),
        "lifecycle tests require loopback PostgreSQL"
    );
    options
        .ssl_mode(PgSslMode::Disable)
        .application_name(application_name)
}

fn lifecycle_app(runtime: PgPool) -> Router {
    let config = AppConfig {
        jwt_access_secret: JWT_SECRET.into(),
        totp_encryption_key: KEY.into(),
        email_provider: "disabled".into(),
        google_oauth_enabled: false,
        turnstile_enabled: false,
        ..AppConfig::default()
    };
    build_app(AppState::new(
        config,
        runtime,
        None,
        reqwest::Client::new(),
        DynEmailSender::Disabled,
    ))
}

type LifecycleBackend = (
    i32,
    chrono::DateTime<chrono::Utc>,
    Option<chrono::DateTime<chrono::Utc>>,
    Option<String>,
);

async fn lifecycle_backend(pool: &PgPool, application_name: &str) -> Option<LifecycleBackend> {
    sqlx::query_as(
        "SELECT pid,backend_start,xact_start,state::text FROM pg_catalog.pg_stat_activity \
         WHERE datname=current_database() AND usename=current_user AND application_name=$1",
    )
    .bind(application_name)
    .fetch_optional(pool)
    .await
    .expect("read isolated PostgreSQL backend identity")
}

async fn wait_for_lifecycle_backend(pool: &PgPool, application_name: &str) -> LifecycleBackend {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            if let Some(backend) = lifecycle_backend(pool, application_name).await {
                return backend;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("task-owned application backend did not appear in pg_stat_activity")
}

async fn assert_lifecycle_backend_gone(pool: &PgPool, application_name: &str) {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            if lifecycle_backend(pool, application_name).await.is_none() {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("task-owned application backend remained after local connection disposal");
}

async fn lifecycle_transaction_is_clean(pool: &PgPool, application_name: &str, pid: i32) -> bool {
    sqlx::query_as::<_, (bool, bool)>(
        "SELECT a.xact_start IS NULL, NOT EXISTS ( \
         SELECT 1 FROM pg_catalog.pg_locks l WHERE l.pid=a.pid \
           AND l.locktype IN ('transactionid','virtualxid')) \
         FROM pg_catalog.pg_stat_activity a \
         WHERE a.pid=$1 AND a.application_name=$2 AND a.usename=current_user",
    )
    .bind(pid)
    .bind(application_name)
    .fetch_optional(pool)
    .await
    .expect("observe transaction cleanup for the exact isolated backend")
    .is_some_and(|clean| clean == (true, true))
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires explicitly authorized isolated PostgreSQL identities and database"]
async fn s01_lifecycle_cancels_real_pool_acquire_and_closes_ready_acquire_race() {
    tokio::time::timeout(std::time::Duration::from_secs(45), async {
        let pools = auth_closure::try_pools(8).await.expect("isolated roles required");
        let key = crypto::totp::parse_totp_key_hex(KEY).unwrap();
        let secret = totp_rs::Secret::default().to_bytes().unwrap();
        let encrypted = crypto::totp::encrypt_totp_secret(&key, &secret).unwrap();
        let password_hash = crypto::hash_password(PASSWORD).unwrap();
        let admin = actor(&pools.setup, "admin", &encrypted, &password_hash).await;
        let application_name = format!("s01_lifecycle_acquire_{}", Uuid::new_v4().simple());
        let hook = std::sync::Arc::new(AcquireHookBarrier::new());
        let hook_for_pool = hook.clone();
        let runtime = PgPoolOptions::new()
            .max_connections(2)
            .acquire_timeout(std::time::Duration::from_secs(5))
            .before_acquire(move |_, _| {
                let hook = hook_for_pool.clone();
                Box::pin(async move {
                    if hook.armed.swap(false, Ordering::SeqCst) {
                        hook.entered.notify_one();
                        hook.resume.notified().await;
                        hook.crossed.notify_one();
                        hook.finish.notified().await;
                        hook.returning.notify_one();
                    }
                    Ok::<bool, sqlx::Error>(true)
                })
            })
            .connect_with(lifecycle_runtime_options(&application_name))
            .await
            .expect("isolated lifecycle application pool unavailable");
        sqlx::query("SELECT 1")
            .fetch_one(&runtime)
            .await
            .expect("prewarm the task-owned application pool");
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while runtime.num_idle() != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("prewarmed SQLx connection did not return to the idle pool");
        assert_eq!(runtime.size(), 1);
        assert_eq!(runtime.num_idle(), 1);

        let app = lifecycle_app(runtime.clone());
        let mut response = Box::pin(request(&app, "/admin/context", Some(&admin.token)));
        hook.arm();
        tokio::select! {
            result = &mut response => panic!("administrative read completed while before-acquire was held: {result:?}"),
            _ = hook.entered.notified() => {}
        }
        let pending_backend = wait_for_lifecycle_backend(&pools.runtime, &application_name).await;
        assert!(pending_backend.2.is_none(), "an acquire-pending backend has no application transaction");
        assert_eq!(runtime.size(), 1);
        assert_eq!(runtime.num_idle(), 0, "SQLx removed the idle connection while acquisition is pending");

        // Dropping the HTTP call closes the reply channel while the real SQLx acquire is still pending
        drop(response);
        assert_lifecycle_backend_gone(&pools.runtime, &application_name).await;
        assert_eq!(runtime.size(), 0, "canceled SQLx acquisition must not retain a local pool lease");
        let (status, _, body) = request(&app, "/admin/context", Some(&admin.token)).await;
        assert_eq!(status, StatusCode::OK, "admission and pool capacity recover on the same AppState");
        assert_eq!(body["data"]["actor_user_id"], admin.id.to_string());
        assert_eq!(runtime.num_idle(), 1);

        // Hold SQLx after it has removed the idle connection; release both ready branches without yielding
        hook.arm();
        let mut response = Box::pin(request(&app, "/admin/context", Some(&admin.token)));
        tokio::select! {
            result = &mut response => panic!("administrative read completed before the acquire race barrier: {result:?}"),
            _ = hook.entered.notified() => {}
        }
        let raced_backend = wait_for_lifecycle_backend(&pools.runtime, &application_name).await;
        hook.resume.notify_one();
        hook.wait_until_crossed().await;
        assert_eq!(runtime.size(), 1);
        assert_eq!(runtime.num_idle(), 0, "SQLx has removed the connection while the acquire hook is held");
        drop(response);
        hook.finish.notify_one();
        hook.wait_until_returning().await;
        assert_lifecycle_backend_gone(&pools.runtime, &application_name).await;
        assert_eq!(runtime.size(), 0, "a concurrently completed acquire is closed after caller disconnect");

        let (status, _, body) = request(&app, "/admin/context", Some(&admin.token)).await;
        assert_eq!(status, StatusCode::OK, "the ready-acquire race must release capacity without restarting");
        assert_eq!(body["data"]["actor_user_id"], admin.id.to_string());
        let recovered_backend = wait_for_lifecycle_backend(&pools.runtime, &application_name).await;
        assert_ne!(
            (recovered_backend.0, recovered_backend.1),
            (raced_backend.0, raced_backend.1),
            "the successful request uses a new PostgreSQL backend after the race cleanup"
        );
        assert_eq!(runtime.num_idle(), 1);

        runtime.close().await;
        assert_lifecycle_backend_gone(&pools.runtime, &application_name).await;
        pools.runtime.close().await;
        pools.setup.close().await;
    })
    .await
    .expect("bounded real-pool acquisition cancellation scenario exceeded its deadline");
}

#[derive(Clone, Copy)]
enum LifecycleFaultTarget {
    Query(&'static [u8]),
    ReturnToPoolPing,
}

struct LifecycleFaultGate {
    target: LifecycleFaultTarget,
    phase: std::sync::atomic::AtomicU8,
    hold_next_response: std::sync::atomic::AtomicBool,
    return_to_pool_ping_armed: std::sync::atomic::AtomicBool,
    reached: tokio::sync::Notify,
    release: tokio::sync::Notify,
}

impl LifecycleFaultGate {
    fn new(target: LifecycleFaultTarget) -> Self {
        Self {
            target,
            phase: std::sync::atomic::AtomicU8::new(0),
            hold_next_response: std::sync::atomic::AtomicBool::new(false),
            return_to_pool_ping_armed: std::sync::atomic::AtomicBool::new(false),
            reached: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
        }
    }

    fn mark_target(&self) {
        if self
            .phase
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            self.hold_next_response.store(true, Ordering::Release);
        }
    }

    fn arm_return_to_pool_ping(&self) {
        self.return_to_pool_ping_armed
            .store(true, Ordering::Release);
    }

    async fn hold_response(&self) {
        if !self.hold_next_response.swap(false, Ordering::AcqRel) {
            return;
        }
        self.reached.notify_one();
        if self.phase.load(Ordering::Acquire) != 2 {
            self.release.notified().await;
        }
    }

    async fn wait_until_reached(&self) {
        tokio::time::timeout(std::time::Duration::from_secs(10), self.reached.notified())
            .await
            .expect("PostgreSQL transport proxy did not reach the configured fault barrier");
    }

    fn release(&self) {
        self.phase.store(2, Ordering::Release);
        self.release.notify_waiters();
        self.release.notify_one();
    }
}

struct PgFrontendDetector {
    startup_message: bool,
    buffer: Vec<u8>,
    query_since_sync: bool,
    target_query_since_sync: bool,
}

struct PgBackendDetector {
    buffer: Vec<u8>,
}

impl PgBackendDetector {
    fn new() -> Self {
        Self { buffer: Vec::new() }
    }

    fn feed(&mut self, bytes: &[u8]) -> bool {
        self.buffer.extend_from_slice(bytes);
        let mut ready_for_query = false;
        loop {
            if self.buffer.len() < 5 {
                return ready_for_query;
            }
            let tag = self.buffer[0];
            let message_len = u32::from_be_bytes(self.buffer[1..5].try_into().unwrap()) as usize;
            if message_len < 4 {
                return ready_for_query;
            }
            let frame_len = message_len + 1;
            if self.buffer.len() < frame_len {
                return ready_for_query;
            }
            ready_for_query |= tag == b'Z';
            self.buffer.drain(..frame_len);
        }
    }
}

impl PgFrontendDetector {
    fn new() -> Self {
        Self {
            startup_message: true,
            buffer: Vec::new(),
            query_since_sync: false,
            target_query_since_sync: false,
        }
    }

    fn feed(&mut self, bytes: &[u8], gate: &LifecycleFaultGate) {
        self.buffer.extend_from_slice(bytes);
        loop {
            if self.startup_message {
                if self.buffer.len() < 4 {
                    return;
                }
                let message_len = u32::from_be_bytes(self.buffer[..4].try_into().unwrap()) as usize;
                if message_len < 8 || self.buffer.len() < message_len {
                    return;
                }
                self.buffer.drain(..message_len);
                self.startup_message = false;
                continue;
            }
            if self.buffer.len() < 5 {
                return;
            }
            let tag = self.buffer[0];
            let message_len = u32::from_be_bytes(self.buffer[1..5].try_into().unwrap()) as usize;
            if message_len < 4 {
                return;
            }
            let frame_len = message_len + 1;
            if self.buffer.len() < frame_len {
                return;
            }
            let frame = &self.buffer[..frame_len];
            let mut matched = false;
            if tag == b'P' {
                self.query_since_sync = true;
                if let LifecycleFaultTarget::Query(query) = gate.target {
                    self.target_query_since_sync =
                        frame.windows(query.len()).any(|window| window == query);
                }
            } else if tag == b'Q' {
                self.query_since_sync = true;
                if let LifecycleFaultTarget::Query(query) = gate.target {
                    matched = frame.windows(query.len()).any(|window| window == query);
                }
            } else if tag == b'S' {
                matched = self.target_query_since_sync;
                self.target_query_since_sync = false;
                if !self.query_since_sync {
                    if matches!(gate.target, LifecycleFaultTarget::ReturnToPoolPing) {
                        matched |= gate.return_to_pool_ping_armed.swap(false, Ordering::AcqRel);
                    }
                }
                self.query_since_sync = false;
            }
            if matched {
                gate.mark_target();
            }
            self.buffer.drain(..frame_len);
        }
    }
}

struct LifecycleFaultProxy {
    address: SocketAddr,
    gate: std::sync::Arc<LifecycleFaultGate>,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl LifecycleFaultProxy {
    async fn start(upstream_options: &PgConnectOptions, target: LifecycleFaultTarget) -> Self {
        use tokio::net::TcpListener;

        let upstream_host = upstream_options
            .get_host()
            .parse::<IpAddr>()
            .expect("isolated upstream PostgreSQL host must be an IP address");
        assert!(
            upstream_host.is_loopback(),
            "fault proxy may reach loopback only"
        );
        let upstream_address = SocketAddr::new(upstream_host, upstream_options.get_port());
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind private PostgreSQL fault proxy");
        let address = listener.local_addr().expect("read proxy listener address");
        let gate = std::sync::Arc::new(LifecycleFaultGate::new(target));
        let proxy_gate = gate.clone();
        let (shutdown, mut shutdown_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    joined = connections.join_next(), if !connections.is_empty() => {
                        let _ = joined;
                    }
                    accepted = listener.accept() => {
                        let Ok((client, _)) = accepted else { break; };
                        let gate = proxy_gate.clone();
                        connections.spawn(async move {
                            let Ok(Ok(server)) = tokio::time::timeout(
                                std::time::Duration::from_secs(2),
                                tokio::net::TcpStream::connect(upstream_address),
                            ).await else { return; };
                            relay_lifecycle_connection(client, server, gate).await;
                        });
                    }
                }
            }
            connections.abort_all();
            while connections.join_next().await.is_some() {}
        });
        Self {
            address,
            gate,
            shutdown: Some(shutdown),
            task: Some(task),
        }
    }

    fn connect_options(&self, options: PgConnectOptions) -> PgConnectOptions {
        options.host("127.0.0.1").port(self.address.port())
    }

    async fn wait_until_reached(&self) {
        self.gate.wait_until_reached().await;
    }

    fn release(&self) {
        self.gate.release();
    }

    async fn stop(mut self) {
        self.gate.release();
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for LifecycleFaultProxy {
    fn drop(&mut self) {
        self.gate.release();
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

async fn relay_lifecycle_connection(
    client: tokio::net::TcpStream,
    server: tokio::net::TcpStream,
    gate: std::sync::Arc<LifecycleFaultGate>,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (mut client_read, mut client_write) = client.into_split();
    let (mut server_read, mut server_write) = server.into_split();
    let mut relays = tokio::task::JoinSet::new();
    let client_to_server_gate = gate.clone();
    relays.spawn(async move {
        let mut detector = PgFrontendDetector::new();
        let mut buffer = [0_u8; 16 * 1024];
        loop {
            let read = client_read.read(&mut buffer).await?;
            if read == 0 {
                break;
            }
            detector.feed(&buffer[..read], &client_to_server_gate);
            server_write.write_all(&buffer[..read]).await?;
        }
        server_write.shutdown().await?;
        Ok::<(), std::io::Error>(())
    });
    relays.spawn(async move {
        let mut detector = PgBackendDetector::new();
        let mut buffer = [0_u8; 16 * 1024];
        loop {
            let read = server_read.read(&mut buffer).await?;
            if read == 0 {
                break;
            }
            if detector.feed(&buffer[..read]) {
                gate.hold_response().await;
            }
            client_write.write_all(&buffer[..read]).await?;
        }
        client_write.shutdown().await?;
        Ok::<(), std::io::Error>(())
    });
    let _ = relays.join_next().await;
    relays.abort_all();
    while relays.join_next().await.is_some() {}
}

async fn assert_lifecycle_backend_has_no_transaction_locks(
    pool: &PgPool,
    application_name: &str,
    backend_pid: i32,
) {
    let clean = lifecycle_transaction_is_clean(pool, application_name, backend_pid).await;
    if clean {
        return;
    }
    let Some(backend) = lifecycle_backend(pool, application_name).await else {
        return;
    };
    let locks: Vec<(String, String, bool)> = sqlx::query_as(
        "SELECT locktype::text, mode::text, granted FROM pg_catalog.pg_locks \
         WHERE pid=$1 AND locktype IN ('transactionid','virtualxid') ORDER BY locktype,mode",
    )
    .bind(backend_pid)
    .fetch_all(pool)
    .await
    .expect("inspect exact isolated PostgreSQL transaction locks");
    assert!(
        clean,
        "PostgreSQL backend retained a transaction or transaction lock: backend={backend:?}, locks={locks:?}"
    );
}

async fn assert_lifecycle_backend_clean_or_gone(pool: &PgPool, application_name: &str) {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let Some(backend) = lifecycle_backend(pool, application_name).await else {
                break;
            };
            if lifecycle_transaction_is_clean(pool, application_name, backend.0).await {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("PostgreSQL backend retained a transaction after uncertain-connection cleanup");
}

#[tokio::test]
#[ignore = "requires explicitly authorized isolated PostgreSQL identities and database"]
async fn s01_lifecycle_handler_deadline_returns_503_and_closes_uncertain_postgres_backend() {
    tokio::time::timeout(std::time::Duration::from_secs(35), async {
        let pools = auth_closure::try_pools(8)
            .await
            .expect("isolated roles required");
        let key = crypto::totp::parse_totp_key_hex(KEY).unwrap();
        let secret = totp_rs::Secret::default().to_bytes().unwrap();
        let encrypted = crypto::totp::encrypt_totp_secret(&key, &secret).unwrap();
        let password_hash = crypto::hash_password(PASSWORD).unwrap();
        let admin = actor(&pools.setup, "admin", &encrypted, &password_hash).await;
        let application_name = format!("s01_lifecycle_deadline_{}", Uuid::new_v4().simple());
        let direct_options = lifecycle_runtime_options(&application_name);
        let proxy = LifecycleFaultProxy::start(
            &direct_options,
            LifecycleFaultTarget::Query(b"SET TRANSACTION ISOLATION LEVEL READ COMMITTED"),
        )
        .await;
        let runtime = PgPoolOptions::new()
            .max_connections(2)
            .acquire_timeout(std::time::Duration::from_secs(5))
            .connect_with(proxy.connect_options(direct_options))
            .await
            .expect("isolated proxied application pool unavailable");
        assert_eq!(runtime.size(), 1);
        assert_eq!(
            runtime.num_idle(),
            1,
            "SQLx connect_with preopens one idle connection"
        );
        let app = lifecycle_app(runtime.clone());
        let mut response_tasks = AdmissionTasks(Vec::new());
        response_tasks.0.push(tokio::spawn({
            let app = app.clone();
            let token = admin.token.clone();
            async move { request(&app, "/admin/context", Some(&token)).await }
        }));
        proxy.wait_until_reached().await;
        let fault_stalled_at = std::time::Instant::now();
        let backend = wait_for_lifecycle_backend(&pools.runtime, &application_name).await;
        assert!(
            backend.2.is_some(),
            "the held PostgreSQL response belongs to an open read transaction"
        );
        assert_eq!(backend.3.as_deref(), Some("idle in transaction"));
        assert_eq!(
            runtime.num_idle(),
            0,
            "the uncertain connection remains leased during the stall"
        );

        let response =
            tokio::time::timeout(std::time::Duration::from_secs(20), &mut response_tasks.0[0])
                .await
                .expect("12-second administrative handler deadline did not bound the request")
                .expect("HTTP request task panicked");
        response_tasks.0.clear();
        let elapsed = fault_stalled_at.elapsed();
        assert!(
            elapsed >= std::time::Duration::from_secs(11),
            "response arrived before the handler deadline: {elapsed:?}"
        );
        assert!(
            elapsed < std::time::Duration::from_secs(18),
            "connection close exceeded its five-second bound: {elapsed:?}"
        );
        assert_admission_unavailable(response);
        assert_eq!(
            runtime.size(),
            0,
            "the uncertain SQLx connection was removed from local pool accounting"
        );
        assert_eq!(runtime.num_idle(), 0);
        assert_lifecycle_backend_clean_or_gone(&pools.runtime, &application_name).await;
        assert_lifecycle_backend_gone(&pools.runtime, &application_name).await;

        proxy.release();
        let (status, _, body) = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            request(&app, "/admin/context", Some(&admin.token)),
        )
        .await
        .expect("same AppState did not recover after resolving the transport fault");
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["data"]["actor_user_id"], admin.id.to_string());
        runtime.close().await;
        assert_lifecycle_backend_gone(&pools.runtime, &application_name).await;
        proxy.stop().await;
        pools.runtime.close().await;
        pools.setup.close().await;
    })
    .await
    .expect("bounded administrative handler-deadline scenario exceeded its deadline");
}

#[tokio::test]
#[ignore = "requires explicitly authorized isolated PostgreSQL identities and database"]
async fn s01_lifecycle_return_to_pool_deadline_retains_permit_until_sqlx_cleanup_resolves() {
    tokio::time::timeout(std::time::Duration::from_secs(25), async {
        let pools = auth_closure::try_pools(8)
            .await
            .expect("isolated roles required");
        let key = crypto::totp::parse_totp_key_hex(KEY).unwrap();
        let secret = totp_rs::Secret::default().to_bytes().unwrap();
        let encrypted = crypto::totp::encrypt_totp_secret(&key, &secret).unwrap();
        let password_hash = crypto::hash_password(PASSWORD).unwrap();
        let admin = actor(&pools.setup, "admin", &encrypted, &password_hash).await;
        let application_name = format!("s01_lifecycle_return_{}", Uuid::new_v4().simple());
        let direct_options = lifecycle_runtime_options(&application_name);
        // Arm the proxy from SQLx's after_release hook so it holds the return-to-pool ping
        let proxy =
            LifecycleFaultProxy::start(&direct_options, LifecycleFaultTarget::ReturnToPoolPing)
                .await;
        let return_to_pool_gate = proxy.gate.clone();
        let (return_to_pool_started_tx, mut return_to_pool_started_rx) =
            tokio::sync::mpsc::unbounded_channel();
        let runtime = PgPoolOptions::new()
            .max_connections(2)
            .acquire_timeout(std::time::Duration::from_secs(5))
            .after_release(move |_, _| {
                let gate = return_to_pool_gate.clone();
                let return_to_pool_started = return_to_pool_started_tx.clone();
                Box::pin(async move {
                    let _ = return_to_pool_started.send(std::time::Instant::now());
                    gate.arm_return_to_pool_ping();
                    Ok::<bool, sqlx::Error>(true)
                })
            })
            .connect_with(proxy.connect_options(direct_options))
            .await
            .expect("isolated proxied application pool unavailable");
        assert_eq!(runtime.size(), 1);
        assert_eq!(
            runtime.num_idle(),
            1,
            "SQLx connect_with preopens one idle connection"
        );
        let app = lifecycle_app(runtime.clone());
        let mut response_tasks = AdmissionTasks(Vec::new());
        response_tasks.0.push(tokio::spawn({
            let app = app.clone();
            let token = admin.token.clone();
            async move { request(&app, "/admin/context", Some(&token)).await }
        }));
        let cleanup_started = return_to_pool_started_rx
            .recv()
            .await
            .expect("SQLx after_release hook did not start return-to-pool validation");
        proxy.wait_until_reached().await;
        assert_admission_unavailable(
            tokio::time::timeout(
                std::time::Duration::from_secs(1),
                request(&app, "/admin/context", Some(&admin.token)),
            )
            .await
            .expect("unresolved return-to-pool cleanup must retain its admission permit"),
        );
        assert!(
            cleanup_started.elapsed() < std::time::Duration::from_secs(2),
            "admission check occurred after the SQLx cleanup deadline began: {:?}",
            cleanup_started.elapsed()
        );
        assert_eq!(
            runtime.size(),
            1,
            "pending cleanup rejects before a second checkout"
        );
        assert_eq!(runtime.num_idle(), 0);

        let backend = wait_for_lifecycle_backend(&pools.runtime, &application_name).await;
        assert_eq!(
            backend.3.as_deref(),
            Some("idle"),
            "handler committed before return-to-pool validation"
        );
        assert!(
            backend.2.is_none(),
            "return-to-pool stall must not retain a PostgreSQL transaction"
        );
        assert_lifecycle_backend_has_no_transaction_locks(
            &pools.runtime,
            &application_name,
            backend.0,
        )
        .await;

        let response =
            tokio::time::timeout(std::time::Duration::from_secs(5), &mut response_tasks.0[0])
                .await
                .expect("three-second return-to-pool deadline did not bound the HTTP request")
                .expect("HTTP request task panicked");
        response_tasks.0.clear();
        assert!(cleanup_started.elapsed() >= std::time::Duration::from_millis(2_800));
        assert_admission_unavailable(response);
        assert!(
            runtime.size() <= 1,
            "cleanup may hold one application lease at most"
        );
        assert_eq!(
            runtime.num_idle(),
            0,
            "a connection under timed-out return validation is not idle or reusable"
        );
        assert_lifecycle_backend_has_no_transaction_locks(
            &pools.runtime,
            &application_name,
            backend.0,
        )
        .await;

        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while runtime.size() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("timed-out SQLx return operation retained a local pool lease");
        assert_eq!(
            runtime.num_idle(),
            0,
            "the timed-out connection was discarded instead of reused"
        );
        assert_lifecycle_backend_clean_or_gone(&pools.runtime, &application_name).await;
        assert_lifecycle_backend_gone(&pools.runtime, &application_name).await;

        proxy.release();
        let recovered = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let result = request(&app, "/admin/context", Some(&admin.token)).await;
                if result.0 == StatusCode::OK {
                    break result;
                }
                if result.0 == StatusCode::SERVICE_UNAVAILABLE {
                    assert_admission_unavailable(result);
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("capacity did not recover after timed-out SQLx cleanup discarded the connection");
        assert_eq!(recovered.2["data"]["actor_user_id"], admin.id.to_string());
        assert_eq!(runtime.size(), 1);
        assert_eq!(runtime.num_idle(), 1);
        let recovered_backend = wait_for_lifecycle_backend(&pools.runtime, &application_name).await;
        assert_ne!(
            (recovered_backend.0, recovered_backend.1),
            (backend.0, backend.1),
            "recovery created a new backend after discarding the uncertain connection"
        );
        assert_lifecycle_backend_has_no_transaction_locks(
            &pools.runtime,
            &application_name,
            recovered_backend.0,
        )
        .await;

        runtime.close().await;
        assert_lifecycle_backend_gone(&pools.runtime, &application_name).await;
        proxy.stop().await;
        pools.runtime.close().await;
        pools.setup.close().await;
    })
    .await
    .expect("bounded return-to-pool cleanup scenario exceeded its deadline");
}

fn s02_app(runtime: &PgPool) -> Router {
    let config = AppConfig {
        jwt_access_secret: JWT_SECRET.into(),
        totp_encryption_key: KEY.into(),
        email_provider: "disabled".into(),
        google_oauth_enabled: false,
        turnstile_enabled: false,
        openapi_enabled: true,
        ..AppConfig::default()
    };
    build_app(AppState::new(
        config,
        runtime.clone(),
        None,
        reqwest::Client::new(),
        DynEmailSender::Disabled,
    ))
}

async fn s02_request(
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
    let payload = match body {
        Some(value) => {
            builder = builder.header("content-type", "application/json");
            Body::from(serde_json::to_vec(&value).unwrap())
        }
        None => Body::empty(),
    };
    let mut req = builder.body(payload).unwrap();
    req.extensions_mut().insert(ConnectInfo(test_addr()));
    let response = app.clone().oneshot(req).await.expect("router request");
    let status = response.status();
    assert_eq!(
        response
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("private, no-store")
    );
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).expect("JSON response"),
    )
}

async fn s02_raw_request(
    app: &Router,
    method: &str,
    path: &str,
    token: &str,
    body: String,
) -> (StatusCode, Value) {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(Body::from(body))
        .unwrap();
    request.extensions_mut().insert(ConnectInfo(test_addr()));
    let response = app.clone().oneshot(request).await.expect("router request");
    let status = response.status();
    assert_eq!(
        response
            .headers()
            .get("cache-control")
            .and_then(|value| value.to_str().ok()),
        Some("private, no-store")
    );
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).expect("JSON response"),
    )
}

fn s02_expected(target: Uuid, role: &str) -> Value {
    serde_json::json!({"assigned_role": role, "status": "active", "email_verified": true, "email": format!("{target}@example.test")})
}

fn s02_confirmation(target: Uuid, role: &str, next: &str, code: &str) -> Value {
    serde_json::json!({"action":"change_role", "target_user_id":target, "expected_target":s02_expected(target, role), "password":PASSWORD, "totp_code":code, "parameters":{"previous_role":role, "new_role":next}})
}

fn s02_mutation(target: Uuid, role: &str, next: &str, proof: &Value, operation: Uuid) -> Value {
    serde_json::json!({"operation_id":operation, "expected_target":s02_expected(target,role), "proof":{"proof_id":proof["proof_id"], "proof_secret":proof["proof_secret"]}, "previous_role":role, "new_role":next})
}

async fn s02_confirm(
    app: &Router,
    owner: &Actor,
    target: Uuid,
    role: &str,
    next: &str,
    code: &str,
) -> Value {
    let (status, result) = s02_request(
        app,
        "POST",
        "/admin/confirmations",
        &owner.token,
        Some(s02_confirmation(target, role, next, code)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "confirmation status");
    let proof = result.get("data").expect("confirmation data");
    assert!(proof["proof_id"]
        .as_str()
        .and_then(|s| Uuid::parse_str(s).ok())
        .is_some());
    assert!(proof["proof_secret"]
        .as_str()
        .is_some_and(|s| !s.is_empty()));
    assert!(proof["expires_at"].is_string());
    proof.clone()
}

async fn s02_proof_state(pool: &PgPool, proof: &Value) -> (bool, bool) {
    let id = Uuid::parse_str(proof["proof_id"].as_str().unwrap()).unwrap();
    sqlx::query_as("SELECT consumed_at IS NOT NULL, expires_at <= confirmed_at + interval '5 minutes' FROM public.administrative_action_proofs WHERE id=$1")
        .bind(id).fetch_one(pool).await.unwrap()
}

#[tokio::test]
async fn h13_effect_admission_rejection_is_distinct_from_generic_unavailability() {
    // The one-slot pool gives administrative requests zero permits without opening a connection
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect_lazy_with(PgConnectOptions::new().host("127.0.0.1").port(1));
    let app = s02_app(&pool);
    let token = encode_access_token(JWT_SECRET, Uuid::new_v4(), Uuid::new_v4(), 60).unwrap();
    let target = Uuid::new_v4();
    let operation = Uuid::new_v4();
    let proof = serde_json::json!({"proof_id": operation, "proof_secret": "synthetic-proof"});

    for (method, path, body) in [
        (
            "PATCH",
            format!("/admin/users/{target}/role"),
            s02_mutation(target, "user", "support", &proof, operation),
        ),
        (
            "POST",
            format!("/admin/users/{target}/suspend"),
            serde_json::json!({"operation_id": operation, "expected_target": s02_expected(target, "user"), "proof": proof}),
        ),
    ] {
        let (status, body) = s02_request(&app, method, &path, &token, Some(body)).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            body,
            serde_json::json!({"status":"error", "error":{
                "code":"ADMIN_OPERATION_UNAVAILABLE", "message":"Administrative operation unavailable"
            }})
        );
    }

    let (status, body) = s02_request(
        &app,
        "POST",
        "/admin/confirmations",
        &token,
        Some(s02_confirmation(target, "user", "support", "123456")),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["error"]["code"], "ADMIN_SERVICE_UNAVAILABLE");
    assert_admission_unavailable(
        request(
            &app,
            &format!("/admin/operations/{operation}"),
            Some(&token),
        )
        .await,
    );
    assert_eq!(pool.size(), 0);
}

#[tokio::test]
#[ignore = "requires explicitly authorized isolated PostgreSQL identities and database"]
async fn s02_http_confirmation_roles_proof_and_status() {
    let pools = auth_closure::try_pools(8)
        .await
        .expect("isolated setup and runtime required");
    let major: i32 =
        sqlx::query_scalar("SELECT current_setting('server_version_num')::integer / 10000")
            .fetch_one(&pools.setup)
            .await
            .unwrap();
    assert_eq!(major, 19);
    let existing: i64 = sqlx::query_scalar("SELECT count(*) FROM public.owner_assignment")
        .fetch_one(&pools.setup)
        .await
        .unwrap();
    assert_eq!(existing, 0, "test requires a fresh disposable database");
    let secret = totp_rs::Secret::default().to_bytes().unwrap();
    let key = crypto::totp::parse_totp_key_hex(KEY).unwrap();
    let encrypted = crypto::totp::encrypt_totp_secret(&key, &secret).unwrap();
    let password_hash = crypto::hash_password(PASSWORD).unwrap();
    let owner = actor(&pools.setup, "user", &encrypted, &password_hash).await;
    let event: Uuid = sqlx::query_scalar("INSERT INTO public.administrative_audit_events (actor_kind,target_user_id,action,outcome,reason,before_role,after_role,correlation_id) VALUES ('private_provisioner',$1,'owner_provisioned','success','owner_provisioning','user','owner',$2) RETURNING event_id")
        .bind(owner.id).bind(Uuid::new_v4()).fetch_one(&pools.setup).await.unwrap();
    sqlx::query("INSERT INTO public.owner_assignment (user_id,audit_event_id) VALUES ($1,$2)")
        .bind(owner.id)
        .bind(event)
        .execute(&pools.setup)
        .await
        .unwrap();
    let admin = actor(&pools.setup, "admin", &encrypted, &password_hash).await;
    let support = actor(&pools.setup, "support", &encrypted, &password_hash).await;
    let user = actor(&pools.setup, "user", &encrypted, &password_hash).await;
    let target = actor(&pools.setup, "user", &encrypted, &password_hash).await;
    let other_target = actor(&pools.setup, "user", &encrypted, &password_hash).await;
    let code = api::modules::two_factor::service::build_totp(&secret, "S02", "fixture")
        .unwrap()
        .generate_current()
        .unwrap();
    let app = s02_app(&pools.runtime);
    // Reject positional, duplicate and unknown fields without creating a proof or effect
    let count_before: i64 =
        sqlx::query_scalar("SELECT count(*) FROM public.administrative_action_proofs")
            .fetch_one(&pools.setup)
            .await
            .unwrap();
    let confirmation = s02_confirmation(target.id, "user", "admin", &code);
    let mut expected_array = confirmation.clone();
    expected_array["expected_target"] = serde_json::json!([
        "user",
        "active",
        true,
        format!("{}@example.test", target.id)
    ]);
    let mut parameters_array = confirmation.clone();
    parameters_array["parameters"] = serde_json::json!(["user", "admin"]);
    let mut unknown_nested = confirmation.clone();
    unknown_nested["expected_target"]["unexpected"] = Value::Bool(true);
    let encoded = serde_json::to_string(&confirmation).unwrap();
    let duplicate = format!("{{\"action\":\"change_role\",{}", &encoded[1..]);
    let duplicate_nested = encoded.replacen(
        "\"previous_role\":\"user\"",
        "\"previous_role\":\"user\",\"previous_role\":\"user\"",
        1,
    );
    assert_ne!(duplicate_nested, encoded);
    for body in [
        serde_json::json!([
            confirmation["action"],
            confirmation["target_user_id"],
            confirmation["expected_target"],
            confirmation["password"],
            confirmation["totp_code"],
            confirmation["parameters"]
        ])
        .to_string(),
        expected_array.to_string(),
        parameters_array.to_string(),
        unknown_nested.to_string(),
        duplicate,
        duplicate_nested,
    ] {
        let (status, failure) =
            s02_raw_request(&app, "POST", "/admin/confirmations", &owner.token, body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(failure["error"]["code"], "ADMIN_INVALID_REQUEST");
    }
    let dummy_id = Uuid::new_v4();
    let dummy_proof = serde_json::json!({"proof_id":dummy_id,"proof_secret":"invalid-synthetic"});
    let mutation = s02_mutation(target.id, "user", "admin", &dummy_proof, dummy_id);
    let mut proof_array = mutation.clone();
    proof_array["proof"] = serde_json::json!([dummy_id, "invalid-synthetic"]);
    let mut expected_array = mutation.clone();
    expected_array["expected_target"] = serde_json::json!([
        "user",
        "active",
        true,
        format!("{}@example.test", target.id)
    ]);
    let mut unknown_proof = mutation.clone();
    unknown_proof["proof"]["unexpected"] = Value::Bool(true);
    let encoded = serde_json::to_string(&mutation).unwrap();
    let duplicate = format!("{{\"new_role\":\"admin\",{}", &encoded[1..]);
    for body in [
        serde_json::json!([
            mutation["operation_id"],
            mutation["expected_target"],
            mutation["proof"],
            mutation["previous_role"],
            mutation["new_role"]
        ])
        .to_string(),
        proof_array.to_string(),
        expected_array.to_string(),
        unknown_proof.to_string(),
        duplicate,
    ] {
        let (status, failure) = s02_raw_request(
            &app,
            "PATCH",
            &format!("/admin/users/{}/role", target.id),
            &owner.token,
            body,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(failure["error"]["code"], "ADMIN_INVALID_REQUEST");
    }
    let count_after: i64 =
        sqlx::query_scalar("SELECT count(*) FROM public.administrative_action_proofs")
            .fetch_one(&pools.setup)
            .await
            .unwrap();
    assert_eq!(count_before, count_after);
    let unchanged: String = sqlx::query_scalar("SELECT role FROM public.users WHERE id=$1")
        .bind(target.id)
        .fetch_one(&pools.setup)
        .await
        .unwrap();
    assert_eq!(unchanged, "user");

    // An unauthorized actor is rejected while a separate connection holds the target row
    let mut target_gate = pools.setup.begin().await.unwrap();
    sqlx::query("SELECT id FROM public.users WHERE id=$1 FOR UPDATE")
        .bind(target.id)
        .execute(&mut *target_gate)
        .await
        .unwrap();
    let (status, unauthorized) = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        s02_request(
            &app,
            "POST",
            "/admin/confirmations",
            &user.token,
            Some(s02_confirmation(target.id, "user", "admin", &code)),
        ),
    )
    .await
    .expect("unauthorized request must not wait for target lock");
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(unauthorized["error"]["code"], "ADMIN_FORBIDDEN");
    target_gate.rollback().await.unwrap();

    // Rejections before password verification do not spend the Owner password-attempt budget
    let stale_target = actor(&pools.setup, "user", &encrypted, &password_hash).await;
    let mut stale_request = s02_confirmation(stale_target.id, "user", "admin", &code);
    stale_request["expected_target"]["email"] = Value::String("stale-s02@example.test".into());
    for _ in 0..6 {
        let (status, failure) = s02_request(
            &app,
            "POST",
            "/admin/confirmations",
            &owner.token,
            Some(stale_request.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(failure["error"]["code"], "ADMIN_STATE_CONFLICT");
    }
    let code = api::modules::two_factor::service::build_totp(&secret, "S02", "fixture")
        .unwrap()
        .generate_current()
        .unwrap();
    let _valid_after_stale =
        s02_confirm(&app, &owner, stale_target.id, "user", "admin", &code).await;
    let revoked_session = Uuid::new_v4();
    sqlx::query("INSERT INTO public.sessions (id,user_id,expires_at,revoked_at,primary_authentication_method,primary_authentication_verified_at,second_factor_type,second_factor_verified_at,administrative_security_epoch) SELECT $1,id,clock_timestamp()+interval '1 hour',clock_timestamp(),'password',clock_timestamp()-interval '2 seconds','totp',clock_timestamp()-interval '1 second',administrative_security_epoch FROM public.users WHERE id=$2").bind(revoked_session).bind(owner.id).execute(&pools.setup).await.unwrap();
    let revoked_token = encode_access_token(JWT_SECRET, owner.id, revoked_session, 3600).unwrap();
    for _ in 0..6 {
        let (status, failure) = s02_request(
            &app,
            "POST",
            "/admin/confirmations",
            &revoked_token,
            Some(s02_confirmation(stale_target.id, "user", "admin", &code)),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(failure["error"]["code"], "SESSION_REVOKED");
    }
    let code = api::modules::two_factor::service::build_totp(&secret, "S02", "fixture")
        .unwrap()
        .generate_current()
        .unwrap();
    let _valid_after_revoked =
        s02_confirm(&app, &owner, stale_target.id, "user", "admin", &code).await;

    for actor in [&admin, &support, &user] {
        let (status, _) = s02_request(
            &app,
            "POST",
            "/admin/confirmations",
            &actor.token,
            Some(s02_confirmation(target.id, "user", "admin", &code)),
        )
        .await;
        assert_ne!(
            status,
            StatusCode::OK,
            "non-owner must not receive role proof"
        );
    }
    let mut bad = s02_confirmation(target.id, "user", "admin", &code);
    bad["password"] = Value::String("incorrect synthetic password".into());
    let (status, _) = s02_request(
        &app,
        "POST",
        "/admin/confirmations",
        &owner.token,
        Some(bad),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let mut bad = s02_confirmation(target.id, "user", "admin", &code);
    bad["action"] = Value::String("send_password_recovery_email".into());
    bad["parameters"] = serde_json::json!({});
    let proofs_before: i64 =
        sqlx::query_scalar("SELECT count(*) FROM public.administrative_action_proofs")
            .fetch_one(&pools.setup)
            .await
            .unwrap();
    for field in ["target_user_id", "password", "totp_code"] {
        let mut malformed = bad.clone();
        malformed[field] = match field {
            "target_user_id" => serde_json::json!(Uuid::nil()),
            "password" => Value::String("x".repeat(1025)),
            _ => Value::String("not-totp".into()),
        };
        let (status, failure) = s02_request(
            &app,
            "POST",
            "/admin/confirmations",
            &owner.token,
            Some(malformed),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(failure["error"]["code"], "ADMIN_INVALID_REQUEST");
    }
    let (status, _) = s02_request(
        &app,
        "POST",
        "/admin/confirmations",
        &owner.token,
        Some(bad.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    let (status, _) = s02_request(
        &app,
        "POST",
        "/admin/confirmations",
        "invalid.jwt",
        Some(bad.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let expired = encode_access_token(JWT_SECRET, owner.id, owner.session, -600).unwrap();
    let (status, _) = s02_request(
        &app,
        "POST",
        "/admin/confirmations",
        &expired,
        Some(bad.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) =
        s02_request(&app, "POST", "/admin/confirmations", &user.token, Some(bad)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let proofs_after: i64 =
        sqlx::query_scalar("SELECT count(*) FROM public.administrative_action_proofs")
            .fetch_one(&pools.setup)
            .await
            .unwrap();
    assert_eq!(proofs_after, proofs_before);
    let (status, context) = s02_request(&app, "GET", "/admin/context", &owner.token, None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(context["data"]["available_operations"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v == "change_role"));
    let (status, detail) = s02_request(
        &app,
        "GET",
        &format!("/admin/users/{}", target.id),
        &owner.token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(detail["data"]["available_actions"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v == "change_role"));

    let unassured_session = Uuid::new_v4();
    sqlx::query("INSERT INTO public.sessions (id,user_id,expires_at) VALUES ($1,$2,clock_timestamp()+interval '1 hour')").bind(unassured_session).bind(owner.id).execute(&pools.setup).await.unwrap();
    let unassured_token =
        encode_access_token(JWT_SECRET, owner.id, unassured_session, 3600).unwrap();
    let (status, failure) = s02_request(
        &app,
        "POST",
        "/admin/confirmations",
        &unassured_token,
        Some(s02_confirmation(target.id, "user", "admin", &code)),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(failure["error"]["code"], "ADMIN_ASSURANCE_REQUIRED");
    let invalid_code = if code == "000000" { "111111" } else { "000000" };
    let (status, failure) = s02_request(
        &app,
        "POST",
        "/admin/confirmations",
        &owner.token,
        Some(s02_confirmation(target.id, "user", "admin", invalid_code)),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(failure["error"]["code"], "ADMIN_CONFIRMATION_FAILED");
    let (status, _, _) = request(&app, "/auth/me", Some(&owner.token)).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "failed factor preserves ordinary session"
    );
    for (id, role, next) in [
        (owner.id, "user", "admin"),
        (target.id, "user", "user"),
        (Uuid::new_v4(), "user", "admin"),
    ] {
        let isolated_app = s02_app(&pools.runtime);
        let (status, _) = s02_request(
            &isolated_app,
            "POST",
            "/admin/confirmations",
            &owner.token,
            Some(s02_confirmation(id, role, next, &code)),
        )
        .await;
        assert!(
            matches!(
                status,
                StatusCode::NOT_FOUND | StatusCode::FORBIDDEN | StatusCode::UNPROCESSABLE_ENTITY
            ),
            "forbidden target or no-op has no proof"
        );
    }
    let ineligible = actor(&pools.setup, "user", &encrypted, &password_hash).await;
    sqlx::query("UPDATE public.users SET email_verified_at=NULL WHERE id=$1")
        .bind(ineligible.id)
        .execute(&pools.setup)
        .await
        .unwrap();
    let mut ineligible_request = s02_confirmation(ineligible.id, "user", "admin", &code);
    ineligible_request["expected_target"]["email_verified"] = Value::Bool(false);
    let (status, _) = s02_request(
        &s02_app(&pools.runtime),
        "POST",
        "/admin/confirmations",
        &owner.token,
        Some(ineligible_request),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "unverified user cannot be promoted"
    );
    let unchanged: String = sqlx::query_scalar("SELECT role FROM public.users WHERE id=$1")
        .bind(ineligible.id)
        .fetch_one(&pools.setup)
        .await
        .unwrap();
    assert_eq!(unchanged, "user");

    // Inactive and passwordless Google targets cannot receive privileged roles
    for google_only in [false, true] {
        let denied_target = actor(&pools.setup, "user", &encrypted, &password_hash).await;
        let mut input = s02_confirmation(denied_target.id, "user", "admin", &code);
        if google_only {
            sqlx::query("DELETE FROM public.sessions WHERE user_id=$1")
                .bind(denied_target.id)
                .execute(&pools.setup)
                .await
                .unwrap();
            let local_history: i64 = sqlx::query_scalar("SELECT count(*) FROM public.sessions WHERE user_id=$1 AND primary_authentication_method='password'").bind(denied_target.id).fetch_one(&pools.setup).await.unwrap();
            assert_eq!(
                local_history, 0,
                "Google-only fixture has no historical local session"
            );
            sqlx::query("UPDATE public.users SET password_hash=NULL WHERE id=$1")
                .bind(denied_target.id)
                .execute(&pools.setup)
                .await
                .unwrap();
            sqlx::query("INSERT INTO public.oauth_accounts(user_id,provider,provider_account_id,provider_email,provider_email_verified) VALUES($1,'google',$2,$3,true)").bind(denied_target.id).bind(Uuid::new_v4().to_string()).bind(format!("{}@example.test",denied_target.id)).execute(&pools.setup).await.unwrap();
        } else {
            sqlx::query("UPDATE public.users SET status='disabled' WHERE id=$1")
                .bind(denied_target.id)
                .execute(&pools.setup)
                .await
                .unwrap();
            input["expected_target"]["status"] = Value::String("disabled".into());
        }
        let (status, failure) = s02_request(
            &s02_app(&pools.runtime),
            "POST",
            "/admin/confirmations",
            &owner.token,
            Some(input),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(failure["error"]["code"], "ADMIN_TARGET_INELIGIBLE");
        let state: (String, i64, i64) = sqlx::query_as("SELECT role,(SELECT count(*) FROM public.administrative_action_proofs WHERE target_user_id=$1),(SELECT count(*) FROM public.administrative_audit_events WHERE target_user_id=$1) FROM public.users WHERE id=$1").bind(denied_target.id).fetch_one(&pools.setup).await.unwrap();
        assert_eq!(state, ("user".into(), 0, 0));
    }
    // An inactive privileged target remains eligible for the accepted ordinary-role demotion
    let inactive_admin = actor(&pools.setup, "admin", &encrypted, &password_hash).await;
    sqlx::query("UPDATE public.users SET status='disabled' WHERE id=$1")
        .bind(inactive_admin.id)
        .execute(&pools.setup)
        .await
        .unwrap();
    let demotion_app = s02_app(&pools.runtime);
    let code = api::modules::two_factor::service::build_totp(&secret, "S02", "fixture")
        .unwrap()
        .generate_current()
        .unwrap();
    let mut input = s02_confirmation(inactive_admin.id, "admin", "user", &code);
    input["expected_target"]["status"] = Value::String("disabled".into());
    let (status, confirmed) = s02_request(
        &demotion_app,
        "POST",
        "/admin/confirmations",
        &owner.token,
        Some(input),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let demotion_id = Uuid::parse_str(confirmed["data"]["proof_id"].as_str().unwrap()).unwrap();
    let mut input = s02_mutation(
        inactive_admin.id,
        "admin",
        "user",
        &confirmed["data"],
        demotion_id,
    );
    input["expected_target"]["status"] = Value::String("disabled".into());
    let (status, result) = s02_request(
        &demotion_app,
        "PATCH",
        &format!("/admin/users/{}/role", inactive_admin.id),
        &owner.token,
        Some(input),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(result["data"]["outcome"], "committed");
    let state: (String, String, bool, i64) = sqlx::query_as("SELECT u.role,u.status,p.consumed_at IS NOT NULL,(SELECT count(*) FROM public.administrative_audit_events WHERE event_id=$3 AND before_role='admin' AND after_role='user') FROM public.users u CROSS JOIN public.administrative_action_proofs p WHERE u.id=$1 AND p.id=$2").bind(inactive_admin.id).bind(Uuid::parse_str(confirmed["data"]["proof_id"].as_str().unwrap()).unwrap()).bind(demotion_id).fetch_one(&pools.setup).await.unwrap();
    assert_eq!(state, ("user".into(), "disabled".into(), true, 1));

    let mixed = actor(&pools.setup, "user", &encrypted, &password_hash).await;
    sqlx::query("INSERT INTO public.oauth_accounts (user_id,provider,provider_account_id,provider_email,provider_email_verified,created_at) VALUES ($1,'google',$2,$3,true,clock_timestamp()-interval '1 day')").bind(mixed.id).bind(Uuid::new_v4().to_string()).bind("mixed-s02@example.test").execute(&pools.setup).await.unwrap();
    let (status, _) = s02_request(
        &s02_app(&pools.runtime),
        "POST",
        "/admin/confirmations",
        &owner.token,
        Some(s02_confirmation(mixed.id, "user", "admin", &code)),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "ambiguous mixed-origin user cannot be promoted"
    );
    let unchanged: String = sqlx::query_scalar("SELECT role FROM public.users WHERE id=$1")
        .bind(mixed.id)
        .fetch_one(&pools.setup)
        .await
        .unwrap();
    assert_eq!(unchanged, "user");
    sqlx::query("UPDATE public.sessions SET revoked_at=clock_timestamp() WHERE id=$1")
        .bind(target.session)
        .execute(&pools.setup)
        .await
        .unwrap();
    let online: i64=sqlx::query_scalar("SELECT count(*) FROM public.sessions WHERE user_id=$1 AND revoked_at IS NULL AND expires_at>clock_timestamp()").bind(target.id).fetch_one(&pools.setup).await.unwrap();
    assert_eq!(online, 0, "historical target has no live session");
    let app = s02_app(&pools.runtime);
    let code = api::modules::two_factor::service::build_totp(&secret, "S02", "fixture")
        .unwrap()
        .generate_current()
        .unwrap();
    let proof = s02_confirm(&app, &owner, target.id, "user", "admin", &code).await;
    let proof_id = Uuid::parse_str(proof["proof_id"].as_str().unwrap()).unwrap();
    // A historical unbound event cannot serve as a receipt for this new proof contract
    let legacy_operation = Uuid::new_v4();
    sqlx::query("INSERT INTO public.administrative_audit_events(event_id,actor_kind,actor_user_id,actor_session_id,target_user_id,actor_effective_role,action,outcome,reason,before_role,after_role,correlation_id) VALUES($1,'user',$2,$3,$4,'owner','role_changed','success','role_assignment','user','admin',$5)").bind(legacy_operation).bind(owner.id).bind(owner.session).bind(target.id).bind(Uuid::new_v4()).execute(&pools.setup).await.unwrap();
    let (status, legacy_receipt) = s02_request(
        &app,
        "GET",
        &format!("/admin/operations/{legacy_operation}"),
        &owner.token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(legacy_receipt["data"]["outcome"], "unknown");
    let (effective_expiry, primary_earlier): (chrono::DateTime<chrono::Utc>,bool)=sqlx::query_as("SELECT LEAST(primary_verified_at+interval '5 minutes',totp_verified_at+interval '5 minutes',expires_at), primary_verified_at < totp_verified_at FROM public.administrative_action_proofs WHERE id=$1").bind(proof_id).fetch_one(&pools.setup).await.unwrap();
    assert!(
        primary_earlier,
        "password verification timestamp precedes TOTP evidence"
    );
    let advertised = chrono::DateTime::parse_from_rfc3339(proof["expires_at"].as_str().unwrap())
        .unwrap()
        .with_timezone(&chrono::Utc);
    assert_eq!(
        advertised, effective_expiry,
        "advertised proof deadline matches effective database evidence"
    );
    assert_eq!(s02_proof_state(&pools.setup, &proof).await, (false, true));
    let op = proof_id;
    let changed = s02_mutation(target.id, "user", "admin", &proof, op);
    // A different operation identifier is invalid and cannot consume the proof or create an event
    let mismatched_id = Uuid::new_v4();
    let mismatched = s02_mutation(target.id, "user", "admin", &proof, mismatched_id);
    let (status, failure) = s02_request(
        &app,
        "PATCH",
        &format!("/admin/users/{}/role", target.id),
        &owner.token,
        Some(mismatched),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(failure["error"]["code"], "ADMIN_INVALID_REQUEST");
    let unchanged: (String,bool,i64)=sqlx::query_as("SELECT u.role,p.consumed_at IS NOT NULL,(SELECT count(*) FROM public.administrative_audit_events WHERE event_id=$3) FROM public.users u CROSS JOIN public.administrative_action_proofs p WHERE u.id=$1 AND p.id=$2").bind(target.id).bind(proof_id).bind(mismatched_id).fetch_one(&pools.setup).await.unwrap();
    assert_eq!(unchanged, ("user".into(), false, 0));
    // C07 independently rejects every ordinary non-Owner role with no protected effect
    for denied_actor in [&admin, &support, &user] {
        let denied_operation = op;
        let mut denied_body = changed.clone();
        denied_body["operation_id"] = serde_json::json!(denied_operation);
        let (status, denied) = s02_request(
            &app,
            "PATCH",
            &format!("/admin/users/{}/role", target.id),
            &denied_actor.token,
            Some(denied_body),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(denied["error"]["code"], "ADMIN_FORBIDDEN");
        let protected: (String, bool, i64) = sqlx::query_as("SELECT u.role,p.consumed_at IS NOT NULL,(SELECT count(*) FROM public.administrative_audit_events WHERE event_id=$3) FROM public.users u CROSS JOIN public.administrative_action_proofs p WHERE u.id=$1 AND p.id=$2")
            .bind(target.id).bind(Uuid::parse_str(proof["proof_id"].as_str().unwrap()).unwrap()).bind(denied_operation).fetch_one(&pools.setup).await.unwrap();
        assert_eq!(protected, ("user".into(), false, 0));
    }
    let stale_operation = op;
    let mut stale_visible = changed.clone();
    stale_visible["operation_id"] = serde_json::json!(stale_operation);
    stale_visible["expected_target"]["email"] = Value::String("stale@example.test".into());
    let (status, stale) = s02_request(
        &app,
        "PATCH",
        &format!("/admin/users/{}/role", target.id),
        &owner.token,
        Some(stale_visible),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(stale["error"]["code"], "ADMIN_STATE_CONFLICT");
    let protected: (String, bool, i64) = sqlx::query_as("SELECT u.role,p.consumed_at IS NOT NULL,(SELECT count(*) FROM public.administrative_audit_events WHERE event_id=$3) FROM public.users u CROSS JOIN public.administrative_action_proofs p WHERE u.id=$1 AND p.id=$2")
        .bind(target.id).bind(Uuid::parse_str(proof["proof_id"].as_str().unwrap()).unwrap()).bind(stale_operation).fetch_one(&pools.setup).await.unwrap();
    assert_eq!(protected, ("user".into(), false, 0));
    let mut bad_secret = changed.clone();
    bad_secret["proof"]["proof_secret"] = Value::String("not-the-proof-secret".into());
    let (status, bad_response) = s02_request(
        &app,
        "PATCH",
        &format!("/admin/users/{}/role", target.id),
        &owner.token,
        Some(bad_secret),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(bad_response["error"]["code"], "ADMIN_PROOF_INVALID");
    assert!(!s02_proof_state(&pools.setup, &proof).await.0);
    let mut wrong = changed.clone();
    wrong["new_role"] = Value::String("support".into());
    let (status, _) = s02_request(
        &app,
        "PATCH",
        &format!("/admin/users/{}/role", target.id),
        &owner.token,
        Some(wrong),
    )
    .await;
    assert_ne!(status, StatusCode::OK);
    let role: String = sqlx::query_scalar("SELECT role FROM public.users WHERE id=$1")
        .bind(target.id)
        .fetch_one(&pools.setup)
        .await
        .unwrap();
    assert_eq!(role, "user");
    assert!(!s02_proof_state(&pools.setup, &proof).await.0);
    let (status, _) = s02_request(
        &app,
        "PATCH",
        &format!("/admin/users/{}/role", other_target.id),
        &owner.token,
        Some(changed.clone()),
    )
    .await;
    assert_ne!(status, StatusCode::OK);
    assert!(!s02_proof_state(&pools.setup, &proof).await.0);
    let (status, result) = s02_request(
        &app,
        "PATCH",
        &format!("/admin/users/{}/role", target.id),
        &owner.token,
        Some(changed.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "role change status");
    assert_eq!(result["data"]["operation_id"], op.to_string());
    assert_eq!(result["data"]["outcome"], "committed");
    let role: String = sqlx::query_scalar("SELECT role FROM public.users WHERE id=$1")
        .bind(target.id)
        .fetch_one(&pools.setup)
        .await
        .unwrap();
    assert_eq!(role, "admin");
    assert!(s02_proof_state(&pools.setup, &proof).await.0);
    let audit: (i64,bool) = sqlx::query_as("SELECT count(*), coalesce(bool_and(actor_user_id=$2 AND actor_session_id=$3 AND target_user_id=$4 AND actor_effective_role='owner' AND action='role_changed' AND outcome='success' AND before_role='user' AND after_role='admin'),false) FROM public.administrative_audit_events WHERE event_id=$1").bind(op).bind(owner.id).bind(owner.session).bind(target.id).fetch_one(&pools.setup).await.unwrap();
    assert_eq!(audit, (1, true));
    let (status, own) = s02_request(
        &app,
        "GET",
        &format!("/admin/operations/{op}"),
        &owner.token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(own["data"]["outcome"], "committed");
    let (status, missing) = s02_request(
        &app,
        "GET",
        &format!("/admin/operations/{}", Uuid::new_v4()),
        &owner.token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(missing["data"]["outcome"], "unknown");
    let (status, foreign) = s02_request(
        &app,
        "GET",
        &format!("/admin/operations/{op}"),
        &admin.token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(foreign["data"]["outcome"], "unknown");
    let (status, _) = s02_request(
        &app,
        "PATCH",
        &format!("/admin/users/{}/role", target.id),
        &owner.token,
        Some(changed),
    )
    .await;
    assert_ne!(status, StatusCode::OK, "consumed proof replay");
    let audit_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM public.administrative_audit_events WHERE event_id=$1",
    )
    .bind(op)
    .fetch_one(&pools.setup)
    .await
    .unwrap();
    assert_eq!(audit_count, 1);

    // A new proof with an existing event ID cannot consume the proof or change the role
    let code = api::modules::two_factor::service::build_totp(&secret, "S02", "fixture")
        .unwrap()
        .generate_current()
        .unwrap();
    let demotion = s02_confirm(&app, &owner, target.id, "admin", "user", &code).await;
    let (status, conflict) = s02_request(
        &app,
        "PATCH",
        &format!("/admin/users/{}/role", target.id),
        &owner.token,
        Some(s02_mutation(target.id, "admin", "user", &demotion, op)),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(conflict["error"]["code"], "ADMIN_INVALID_REQUEST");
    assert!(!s02_proof_state(&pools.setup, &demotion).await.0);
    let role: String = sqlx::query_scalar("SELECT role FROM public.users WHERE id=$1")
        .bind(target.id)
        .fetch_one(&pools.setup)
        .await
        .unwrap();
    assert_eq!(role, "admin");
    let new_op = Uuid::parse_str(demotion["proof_id"].as_str().unwrap()).unwrap();
    let (status, _) = s02_request(
        &app,
        "PATCH",
        &format!("/admin/users/{}/role", target.id),
        &owner.token,
        Some(s02_mutation(target.id, "admin", "user", &demotion, new_op)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(s02_proof_state(&pools.setup, &demotion).await.0);
    let role: String = sqlx::query_scalar("SELECT role FROM public.users WHERE id=$1")
        .bind(target.id)
        .fetch_one(&pools.setup)
        .await
        .unwrap();
    assert_eq!(role, "user");

    // A second live session of the same actor cannot use or reconcile the first session's proof or operation
    let second_session = Uuid::new_v4();
    sqlx::query("INSERT INTO public.sessions (id,user_id,expires_at,primary_authentication_method,primary_authentication_verified_at,second_factor_type,second_factor_verified_at,administrative_security_epoch) SELECT $1,id,clock_timestamp()+interval '1 hour','password',clock_timestamp()-interval '2 seconds','totp',clock_timestamp()-interval '1 second',administrative_security_epoch FROM public.users WHERE id=$2").bind(second_session).bind(owner.id).execute(&pools.setup).await.unwrap();
    let second_token = encode_access_token(JWT_SECRET, owner.id, second_session, 3600).unwrap();
    let (status, foreign_session) = s02_request(
        &app,
        "GET",
        &format!("/admin/operations/{op}"),
        &second_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(foreign_session["data"]["outcome"], "unknown");

    let code = api::modules::two_factor::service::build_totp(&secret, "S02", "fixture")
        .unwrap()
        .generate_current()
        .unwrap();
    let race_proof = s02_confirm(&app, &owner, other_target.id, "user", "support", &code).await;
    let race_id_one = Uuid::parse_str(race_proof["proof_id"].as_str().unwrap()).unwrap();
    let race_id_two = race_id_one;
    let path = format!("/admin/users/{}/role", other_target.id);
    let (status, foreign_proof) = s02_request(
        &app,
        "PATCH",
        &path,
        &second_token,
        Some(s02_mutation(
            other_target.id,
            "user",
            "support",
            &race_proof,
            race_id_one,
        )),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(foreign_proof["error"]["code"], "ADMIN_PROOF_INVALID");
    assert!(!s02_proof_state(&pools.setup, &race_proof).await.0);
    let mut gate = pools.setup.begin().await.unwrap();
    sqlx::query("SELECT id FROM public.users WHERE id=$1 FOR UPDATE")
        .bind(other_target.id)
        .execute(&mut *gate)
        .await
        .unwrap();
    let gate_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *gate)
        .await
        .unwrap();
    let app_one = app.clone();
    let app_two = app.clone();
    let path_one = path.clone();
    let path_two = path.clone();
    let token_one = owner.token.clone();
    let token_two = owner.token.clone();
    let first_body = s02_mutation(other_target.id, "user", "support", &race_proof, race_id_one);
    let second_body = s02_mutation(other_target.id, "user", "support", &race_proof, race_id_two);
    let first = tokio::spawn(async move {
        s02_request(&app_one, "PATCH", &path_one, &token_one, Some(first_body)).await
    });
    let second = tokio::spawn(async move {
        s02_request(&app_two, "PATCH", &path_two, &token_two, Some(second_body)).await
    });
    let runtime_name = std::env::var("AUTH_CLOSURE_RUNTIME_ROLE").unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(2),async {
        loop {
            let (waiting,direct): (i64,i64)=sqlx::query_as("SELECT count(*) FILTER (WHERE cardinality(pg_catalog.pg_blocking_pids(pid)) > 0), count(*) FILTER (WHERE $2=ANY(pg_catalog.pg_blocking_pids(pid))) FROM pg_catalog.pg_stat_activity WHERE usename=$1").bind(&runtime_name).bind(gate_pid).fetch_one(&pools.setup).await.unwrap();
            if waiting>=2 && direct>=1 { break; }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }).await.expect("both contenders must reach their controlled lock waits");
    gate.rollback().await.unwrap();
    let (first, second) = tokio::join!(first, second);
    let (first, second) = (first.unwrap(), second.unwrap());
    assert_eq!(
        usize::from(first.0 == StatusCode::OK) + usize::from(second.0 == StatusCode::OK),
        1,
        "one proof consumer commits"
    );
    assert!(s02_proof_state(&pools.setup, &race_proof).await.0);
    let role: String = sqlx::query_scalar("SELECT role FROM public.users WHERE id=$1")
        .bind(other_target.id)
        .fetch_one(&pools.setup)
        .await
        .unwrap();
    assert_eq!(role, "support");
    let audit_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM public.administrative_audit_events WHERE event_id = ANY($1)",
    )
    .bind(&[race_id_one, race_id_two][..])
    .fetch_one(&pools.setup)
    .await
    .unwrap();
    assert_eq!(audit_count, 1);

    // Exercise remaining ordinary-role edges against the real guarded endpoint
    for (before, after) in [
        ("support", "admin"),
        ("admin", "support"),
        ("support", "user"),
    ] {
        let code = api::modules::two_factor::service::build_totp(&secret, "S02", "fixture")
            .unwrap()
            .generate_current()
            .unwrap();
        let role_proof = s02_confirm(&app, &owner, other_target.id, before, after, &code).await;
        let operation = Uuid::parse_str(role_proof["proof_id"].as_str().unwrap()).unwrap();
        let (status, _) = s02_request(
            &app,
            "PATCH",
            &format!("/admin/users/{}/role", other_target.id),
            &owner.token,
            Some(s02_mutation(
                other_target.id,
                before,
                after,
                &role_proof,
                operation,
            )),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "ordinary role edge");
        let role: String = sqlx::query_scalar("SELECT role FROM public.users WHERE id=$1")
            .bind(other_target.id)
            .fetch_one(&pools.setup)
            .await
            .unwrap();
        assert_eq!(role, after);
        assert!(s02_proof_state(&pools.setup, &role_proof).await.0);
        let count: i64=sqlx::query_scalar("SELECT count(*) FROM public.administrative_audit_events WHERE event_id=$1 AND outcome='success' AND before_role=$2 AND after_role=$3").bind(operation).bind(before).bind(after).fetch_one(&pools.setup).await.unwrap();
        assert_eq!(count, 1);
    }

    // Expiry while waiting on the target row cannot commit a role, proof, or audit
    let expiry_target = actor(&pools.setup, "user", &encrypted, &password_hash).await;
    let code = api::modules::two_factor::service::build_totp(&secret, "S02", "fixture")
        .unwrap()
        .generate_current()
        .unwrap();
    let expiry_proof = s02_confirm(&app, &owner, expiry_target.id, "user", "support", &code).await;
    let expiry_id = Uuid::parse_str(expiry_proof["proof_id"].as_str().unwrap()).unwrap();
    let mut expiry_gate = pools.setup.begin().await.unwrap();
    sqlx::query("SELECT id FROM public.users WHERE id=$1 FOR UPDATE")
        .bind(expiry_target.id)
        .execute(&mut *expiry_gate)
        .await
        .unwrap();
    let expiry_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *expiry_gate)
        .await
        .unwrap();
    let expiry_operation = expiry_id;
    let expiry_body = s02_mutation(
        expiry_target.id,
        "user",
        "support",
        &expiry_proof,
        expiry_operation,
    );
    let expiry_path = format!("/admin/users/{}/role", expiry_target.id);
    let expiry_app = app.clone();
    let expiry_token = owner.token.clone();
    let pending = tokio::spawn(async move {
        s02_request(
            &expiry_app,
            "PATCH",
            &expiry_path,
            &expiry_token,
            Some(expiry_body),
        )
        .await
    });
    wait_for_blocker(&pools.setup, expiry_pid).await;
    sqlx::query("WITH t AS (SELECT clock_timestamp() + interval '700 milliseconds' AS expiry) UPDATE public.administrative_action_proofs SET expires_at=t.expiry, confirmed_at=t.expiry-interval '5 minutes', primary_verified_at=t.expiry-interval '5 minutes', totp_verified_at=t.expiry-interval '5 minutes' FROM t WHERE id=$1").bind(expiry_id).execute(&pools.setup).await.unwrap();
    let live_while_blocked: bool = sqlx::query_scalar("SELECT expires_at > clock_timestamp() FROM public.administrative_action_proofs WHERE id=$1").bind(expiry_id).fetch_one(&pools.setup).await.unwrap();
    assert!(
        live_while_blocked,
        "proof is live after entering the controlled lock wait"
    );
    tokio::time::timeout(std::time::Duration::from_secs(1), async {
        loop {
            let expired: bool = sqlx::query_scalar("SELECT expires_at <= clock_timestamp() FROM public.administrative_action_proofs WHERE id=$1").bind(expiry_id).fetch_one(&pools.setup).await.unwrap();
            if expired { break; }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }).await.expect("database time reaches proof expiry while target lock remains held");
    expiry_gate.rollback().await.unwrap();
    let (status, expired) = pending.await.unwrap();
    assert_eq!(status, StatusCode::GONE);
    assert_eq!(expired["error"]["code"], "ADMIN_PROOF_EXPIRED");
    let role: String = sqlx::query_scalar("SELECT role FROM public.users WHERE id=$1")
        .bind(expiry_target.id)
        .fetch_one(&pools.setup)
        .await
        .unwrap();
    assert_eq!(role, "user");
    assert!(!s02_proof_state(&pools.setup, &expiry_proof).await.0);
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM public.administrative_audit_events WHERE event_id=$1",
    )
    .bind(expiry_operation)
    .fetch_one(&pools.setup)
    .await
    .unwrap();
    assert_eq!(count, 0);

    // Required audit and effect failures leave the role, proof, and success audit untouched
    let fault_target = actor(&pools.setup, "user", &encrypted, &password_hash).await;
    let code = api::modules::two_factor::service::build_totp(&secret, "S02", "fixture")
        .unwrap()
        .generate_current()
        .unwrap();
    let fault_proof = s02_confirm(&app, &owner, fault_target.id, "user", "admin", &code).await;
    let failed_op = Uuid::parse_str(fault_proof["proof_id"].as_str().unwrap()).unwrap();
    let audit_fault=format!("CREATE FUNCTION public.s02_fail_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.event_id = '{failed_op}'::uuid THEN RAISE EXCEPTION 'isolated audit fault'; END IF; RETURN NEW; END $$; CREATE TRIGGER s02_fail_audit BEFORE INSERT ON public.administrative_audit_events FOR EACH ROW EXECUTE FUNCTION public.s02_fail_audit();");
    sqlx::raw_sql(&audit_fault)
        .execute(&pools.setup)
        .await
        .unwrap();
    let fault_path = format!("/admin/users/{}/role", fault_target.id);
    let (status, _) = s02_request(
        &app,
        "PATCH",
        &fault_path,
        &owner.token,
        Some(s02_mutation(
            fault_target.id,
            "user",
            "admin",
            &fault_proof,
            failed_op,
        )),
    )
    .await;
    assert_ne!(status, StatusCode::OK);
    let role: String = sqlx::query_scalar("SELECT role FROM public.users WHERE id=$1")
        .bind(fault_target.id)
        .fetch_one(&pools.setup)
        .await
        .unwrap();
    assert_eq!(role, "user");
    assert!(!s02_proof_state(&pools.setup, &fault_proof).await.0);
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM public.administrative_audit_events WHERE event_id=$1",
    )
    .bind(failed_op)
    .fetch_one(&pools.setup)
    .await
    .unwrap();
    assert_eq!(count, 0);
    sqlx::raw_sql("DROP TRIGGER s02_fail_audit ON public.administrative_audit_events; DROP FUNCTION public.s02_fail_audit();").execute(&pools.setup).await.unwrap();
    let effect_fault=format!("CREATE FUNCTION public.s02_fail_effect() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.id = '{}'::uuid AND NEW.role <> OLD.role THEN RAISE EXCEPTION 'isolated effect fault'; END IF; RETURN NEW; END $$; CREATE TRIGGER s02_fail_effect BEFORE UPDATE ON public.users FOR EACH ROW EXECUTE FUNCTION public.s02_fail_effect();",fault_target.id);
    sqlx::raw_sql(&effect_fault)
        .execute(&pools.setup)
        .await
        .unwrap();
    let effect_op = failed_op;
    let (status, _) = s02_request(
        &app,
        "PATCH",
        &fault_path,
        &owner.token,
        Some(s02_mutation(
            fault_target.id,
            "user",
            "admin",
            &fault_proof,
            effect_op,
        )),
    )
    .await;
    assert_ne!(status, StatusCode::OK);
    let role: String = sqlx::query_scalar("SELECT role FROM public.users WHERE id=$1")
        .bind(fault_target.id)
        .fetch_one(&pools.setup)
        .await
        .unwrap();
    assert_eq!(role, "user");
    assert!(!s02_proof_state(&pools.setup, &fault_proof).await.0);
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM public.administrative_audit_events WHERE event_id=$1",
    )
    .bind(effect_op)
    .fetch_one(&pools.setup)
    .await
    .unwrap();
    assert_eq!(count, 0);
    sqlx::raw_sql(
        "DROP TRIGGER s02_fail_effect ON public.users; DROP FUNCTION public.s02_fail_effect();",
    )
    .execute(&pools.setup)
    .await
    .unwrap();

    // A target's hidden security epoch is bound even when visible expected fields are unchanged
    let stale_target = actor(&pools.setup, "user", &encrypted, &password_hash).await;
    let code = api::modules::two_factor::service::build_totp(&secret, "S02", "fixture")
        .unwrap()
        .generate_current()
        .unwrap();
    let stale_proof = s02_confirm(&app, &owner, stale_target.id, "user", "admin", &code).await;
    sqlx::query("UPDATE public.users SET administrative_security_epoch=administrative_security_epoch+1 WHERE id=$1").bind(stale_target.id).execute(&pools.setup).await.unwrap();
    let stale_op = Uuid::parse_str(stale_proof["proof_id"].as_str().unwrap()).unwrap();
    let (status, _) = s02_request(
        &app,
        "PATCH",
        &format!("/admin/users/{}/role", stale_target.id),
        &owner.token,
        Some(s02_mutation(
            stale_target.id,
            "user",
            "admin",
            &stale_proof,
            stale_op,
        )),
    )
    .await;
    assert_ne!(status, StatusCode::OK);
    let role: String = sqlx::query_scalar("SELECT role FROM public.users WHERE id=$1")
        .bind(stale_target.id)
        .fetch_one(&pools.setup)
        .await
        .unwrap();
    assert_eq!(role, "user");
    assert!(!s02_proof_state(&pools.setup, &stale_proof).await.0);
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM public.administrative_audit_events WHERE event_id=$1",
    )
    .bind(stale_op)
    .fetch_one(&pools.setup)
    .await
    .unwrap();
    assert_eq!(count, 0);

    // A delayed audit exhausts proof lifetime inside the transaction before final checks
    let proof_id = Uuid::parse_str(fault_proof["proof_id"].as_str().unwrap()).unwrap();
    let expired_op = proof_id;
    let delay=format!("CREATE FUNCTION public.s02_delay_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.event_id = '{expired_op}'::uuid THEN PERFORM nextval('public.s02_final_expiry_marker'); PERFORM pg_sleep(2); END IF; RETURN NEW; END $$; CREATE TRIGGER s02_delay_audit AFTER INSERT ON public.administrative_audit_events FOR EACH ROW EXECUTE FUNCTION public.s02_delay_audit();");
    sqlx::query("CREATE SEQUENCE public.s02_final_expiry_marker")
        .execute(&pools.setup)
        .await
        .unwrap();
    let runtime_role = std::env::var("AUTH_CLOSURE_RUNTIME_ROLE").unwrap();
    assert!(runtime_role
        .bytes()
        .all(|v| v.is_ascii_alphanumeric() || v == b'_'));
    sqlx::query(&format!(
        "GRANT USAGE ON SEQUENCE public.s02_final_expiry_marker TO {runtime_role}"
    ))
    .execute(&pools.setup)
    .await
    .unwrap();
    sqlx::raw_sql(&delay).execute(&pools.setup).await.unwrap();
    sqlx::query("WITH t AS (SELECT clock_timestamp() + interval '1 second' AS expiry) UPDATE public.administrative_action_proofs SET expires_at=t.expiry, confirmed_at=t.expiry-interval '5 minutes', primary_verified_at=t.expiry-interval '5 minutes', totp_verified_at=t.expiry-interval '5 minutes' FROM t WHERE id=$1").bind(proof_id).execute(&pools.setup).await.unwrap();
    let (status, final_expired) = s02_request(
        &app,
        "PATCH",
        &fault_path,
        &owner.token,
        Some(s02_mutation(
            fault_target.id,
            "user",
            "admin",
            &fault_proof,
            expired_op,
        )),
    )
    .await;
    assert_eq!(status, StatusCode::GONE);
    assert_eq!(final_expired["error"]["code"], "ADMIN_PROOF_EXPIRED");
    let reached: bool = sqlx::query_scalar("SELECT is_called FROM public.s02_final_expiry_marker")
        .fetch_one(&pools.setup)
        .await
        .unwrap();
    assert!(
        reached,
        "required audit executes before final proof-expiry rejection"
    );
    let role: String = sqlx::query_scalar("SELECT role FROM public.users WHERE id=$1")
        .bind(fault_target.id)
        .fetch_one(&pools.setup)
        .await
        .unwrap();
    assert_eq!(role, "user");
    assert!(!s02_proof_state(&pools.setup, &fault_proof).await.0);
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM public.administrative_audit_events WHERE event_id=$1",
    )
    .bind(expired_op)
    .fetch_one(&pools.setup)
    .await
    .unwrap();
    assert_eq!(count, 0);
    sqlx::raw_sql("DROP TRIGGER s02_delay_audit ON public.administrative_audit_events; DROP FUNCTION public.s02_delay_audit(); DROP SEQUENCE public.s02_final_expiry_marker;").execute(&pools.setup).await.unwrap();

    // Proof insertion cannot commit when its exact actor session expires during a controlled wait
    let expiry_session = Uuid::new_v4();
    sqlx::query("INSERT INTO public.sessions (id,user_id,expires_at,primary_authentication_method,primary_authentication_verified_at,second_factor_type,second_factor_verified_at,administrative_security_epoch) SELECT $1,id,clock_timestamp()+interval '1 hour','password',clock_timestamp()-interval '2 seconds','totp',clock_timestamp()-interval '1 second',administrative_security_epoch FROM public.users WHERE id=$2").bind(expiry_session).bind(owner.id).execute(&pools.setup).await.unwrap();
    let expiry_token = encode_access_token(JWT_SECRET, owner.id, expiry_session, 3600).unwrap();
    let expiry_confirm_target = actor(&pools.setup, "user", &encrypted, &password_hash).await;
    let role = std::env::var("AUTH_CLOSURE_RUNTIME_ROLE").unwrap();
    assert!(role
        .bytes()
        .all(|value| value.is_ascii_alphanumeric() || value == b'_'));
    let trigger = format!("CREATE SEQUENCE public.s02_confirmation_wait_marker; GRANT USAGE ON SEQUENCE public.s02_confirmation_wait_marker TO {role}; CREATE FUNCTION public.s02_confirmation_wait() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.actor_session_id = '{expiry_session}'::uuid THEN PERFORM nextval('public.s02_confirmation_wait_marker'); PERFORM pg_advisory_xact_lock(46214095501); END IF; RETURN NEW; END $$; CREATE TRIGGER s02_confirmation_wait AFTER INSERT ON public.administrative_action_proofs FOR EACH ROW EXECUTE FUNCTION public.s02_confirmation_wait();");
    sqlx::raw_sql(&trigger).execute(&pools.setup).await.unwrap();
    let mut gate = pools.setup.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(46214095501)")
        .execute(&mut *gate)
        .await
        .unwrap();
    let gate_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *gate)
        .await
        .unwrap();
    let deadline: chrono::DateTime<chrono::Utc> = sqlx::query_scalar("UPDATE public.sessions SET expires_at=clock_timestamp()+interval '2 seconds' WHERE id=$1 RETURNING expires_at").bind(expiry_session).fetch_one(&pools.setup).await.unwrap();
    let code = api::modules::two_factor::service::build_totp(&secret, "S02", "fixture")
        .unwrap()
        .generate_current()
        .unwrap();
    let app_for_expiry = app.clone();
    let body = s02_confirmation(expiry_confirm_target.id, "user", "admin", &code);
    let pending = tokio::spawn(async move {
        s02_request(
            &app_for_expiry,
            "POST",
            "/admin/confirmations",
            &expiry_token,
            Some(body),
        )
        .await
    });
    tokio::time::timeout(std::time::Duration::from_millis(1500), async {
        loop {
            let reached: bool =
                sqlx::query_scalar("SELECT is_called FROM public.s02_confirmation_wait_marker")
                    .fetch_one(&pools.setup)
                    .await
                    .unwrap();
            if reached {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("proof insertion did not reach controlled gate");
    wait_for_blocker(&pools.setup, gate_pid).await;
    let live: bool = sqlx::query_scalar("SELECT clock_timestamp() < $1")
        .bind(deadline)
        .fetch_one(&pools.setup)
        .await
        .unwrap();
    assert!(live, "session is live when proof insertion reaches gate");
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        loop {
            let expired: bool = sqlx::query_scalar("SELECT clock_timestamp() >= $1")
                .bind(deadline)
                .fetch_one(&pools.setup)
                .await
                .unwrap();
            if expired {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("database clock did not reach session expiry");
    gate.rollback().await.unwrap();
    let (status, response) = pending.await.unwrap();
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(response["error"]["code"], "SESSION_EXPIRED");
    let persisted: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM public.administrative_action_proofs WHERE actor_session_id=$1",
    )
    .bind(expiry_session)
    .fetch_one(&pools.setup)
    .await
    .unwrap();
    assert_eq!(persisted, 0, "expired session cannot leave an issued proof");
    sqlx::raw_sql("DROP TRIGGER s02_confirmation_wait ON public.administrative_action_proofs; DROP FUNCTION public.s02_confirmation_wait(); DROP SEQUENCE public.s02_confirmation_wait_marker;").execute(&pools.setup).await.unwrap();

    // Configured-mail intents use the implemented confirmation route, which
    // reports unavailable until an administrative delivery sender is configured.
    let proofs_before_unavailable: i64 =
        sqlx::query_scalar("SELECT count(*) FROM public.administrative_action_proofs")
            .fetch_one(&pools.setup)
            .await
            .unwrap();
    for action in ["send_password_recovery_email", "resend_email_verification"] {
        let mut unavailable = s02_confirmation(target.id, "user", "admin", &code);
        unavailable["action"] = serde_json::json!(action);
        unavailable["parameters"] = serde_json::json!({});
        let (status, failure) = s02_request(
            &app,
            "POST",
            "/admin/confirmations",
            &owner.token,
            Some(unavailable),
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(failure["error"]["code"], "ADMIN_OPERATION_UNAVAILABLE");
    }
    let proofs_after_unavailable: i64 =
        sqlx::query_scalar("SELECT count(*) FROM public.administrative_action_proofs")
            .fetch_one(&pools.setup)
            .await
            .unwrap();
    assert_eq!(proofs_after_unavailable, proofs_before_unavailable);
    let (status, unavailable_status) = s02_request(
        &app,
        "GET",
        &format!("/admin/operations/{}", Uuid::new_v4()),
        &owner.token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(unavailable_status["data"]["outcome"], "unknown");
    let epoch_target = actor(&pools.setup, "user", &encrypted, &password_hash).await;
    let code = api::modules::two_factor::service::build_totp(&secret, "S02", "fixture")
        .unwrap()
        .generate_current()
        .unwrap();
    let epoch_proof = s02_confirm(
        &s02_app(&pools.runtime),
        &owner,
        epoch_target.id,
        "user",
        "admin",
        &code,
    )
    .await;
    let epoch_op = Uuid::parse_str(epoch_proof["proof_id"].as_str().unwrap()).unwrap();
    sqlx::query("UPDATE public.users SET administrative_security_epoch=administrative_security_epoch+1 WHERE id=$1").bind(owner.id).execute(&pools.setup).await.unwrap();
    let path = format!("/admin/users/{}/role", epoch_target.id);
    let body = s02_mutation(epoch_target.id, "user", "admin", &epoch_proof, epoch_op);
    let (status, failed_epoch) =
        s02_request(&app, "PATCH", &path, &owner.token, Some(body.clone())).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(failed_epoch["error"]["code"], "ADMIN_FORBIDDEN");
    // Restore current authoritative fixture assurance without renewing the old action proof
    sqlx::query("UPDATE public.sessions SET administrative_security_epoch=(SELECT administrative_security_epoch FROM public.users WHERE id=$1) WHERE id=$2").bind(owner.id).bind(owner.session).execute(&pools.setup).await.unwrap();
    let (status, stale_proof) =
        s02_request(&app, "PATCH", &path, &owner.token, Some(body.clone())).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(stale_proof["error"]["code"], "ADMIN_PROOF_INVALID");
    sqlx::query("UPDATE public.sessions SET revoked_at=clock_timestamp() WHERE id=$1")
        .bind(owner.session)
        .execute(&pools.setup)
        .await
        .unwrap();
    let (status, revoked) = s02_request(&app, "PATCH", &path, &owner.token, Some(body)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(revoked["error"]["code"], "SESSION_REVOKED");
    let protected: (String, bool, i64) = sqlx::query_as("SELECT u.role,p.consumed_at IS NOT NULL,(SELECT count(*) FROM public.administrative_audit_events WHERE event_id=$3) FROM public.users u CROSS JOIN public.administrative_action_proofs p WHERE u.id=$1 AND p.id=$2")
        .bind(epoch_target.id).bind(Uuid::parse_str(epoch_proof["proof_id"].as_str().unwrap()).unwrap()).bind(epoch_op).fetch_one(&pools.setup).await.unwrap();
    assert_eq!(protected, ("user".into(), false, 0));
}

#[tokio::test]
#[ignore = "requires explicitly authorized isolated PostgreSQL identities and database"]
async fn b01_http_prepared_reference_binds_confirmation_to_the_reserved_id() {
    let pools = auth_closure::try_pools(8)
        .await
        .expect("isolated setup and runtime required");
    let major: i32 =
        sqlx::query_scalar("SELECT current_setting('server_version_num')::integer / 10000")
            .fetch_one(&pools.setup)
            .await
            .unwrap();
    assert_eq!(major, 19);
    let existing: i64 = sqlx::query_scalar("SELECT count(*) FROM public.owner_assignment")
        .fetch_one(&pools.setup)
        .await
        .unwrap();
    assert_eq!(existing, 0, "test requires a fresh disposable database");

    let secret = totp_rs::Secret::default().to_bytes().unwrap();
    let key = crypto::totp::parse_totp_key_hex(KEY).unwrap();
    let encrypted = crypto::totp::encrypt_totp_secret(&key, &secret).unwrap();
    let password_hash = crypto::hash_password(PASSWORD).unwrap();
    let owner = actor(&pools.setup, "user", &encrypted, &password_hash).await;
    let event: Uuid = sqlx::query_scalar("INSERT INTO public.administrative_audit_events (actor_kind,target_user_id,action,outcome,reason,before_role,after_role,correlation_id) VALUES ('private_provisioner',$1,'owner_provisioned','success','owner_provisioning','user','owner',$2) RETURNING event_id")
        .bind(owner.id).bind(Uuid::new_v4()).fetch_one(&pools.setup).await.unwrap();
    sqlx::query("INSERT INTO public.owner_assignment (user_id,audit_event_id) VALUES ($1,$2)")
        .bind(owner.id)
        .bind(event)
        .execute(&pools.setup)
        .await
        .unwrap();
    let owner_actor = owner;
    let target = actor(&pools.setup, "user", &encrypted, &password_hash).await;
    let code = api::modules::two_factor::service::build_totp(&secret, "B01", "fixture")
        .unwrap()
        .generate_current()
        .unwrap();
    let app = s02_app(&pools.runtime);

    let initial_proofs: i64 =
        sqlx::query_scalar("SELECT count(*) FROM public.administrative_action_proofs")
            .fetch_one(&pools.setup)
            .await
            .unwrap();
    let initial_audits: i64 =
        sqlx::query_scalar("SELECT count(*) FROM public.administrative_audit_events")
            .fetch_one(&pools.setup)
            .await
            .unwrap();
    let intent = serde_json::json!({
        "action": "change_role",
        "target_user_id": target.id,
        "expected_target": s02_expected(target.id, "user"),
        "parameters": {"previous_role": "user", "new_role": "support"}
    });
    let oversized = format!("{}{}", " ".repeat(8192), intent);
    let (status, denied) = s02_raw_request(
        &app,
        "POST",
        "/admin/operation-references",
        &owner_actor.token,
        oversized,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(denied["error"]["code"], "ADMIN_INVALID_REQUEST");

    let (status, prepared) = s02_raw_request(
        &app,
        "POST",
        "/admin/operation-references",
        &owner_actor.token,
        intent.to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "prepare status");
    let reference = &prepared["data"];
    let operation_id = Uuid::parse_str(reference["operation_id"].as_str().unwrap())
        .expect("reference operation UUID");
    assert!(!operation_id.is_nil());
    let tag = reference["tag"].as_str().expect("reference authenticator");
    assert_eq!(tag.len(), 64);
    assert!(tag
        .bytes()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)));
    let expires_at =
        chrono::DateTime::parse_from_rfc3339(reference["expires_at"].as_str().unwrap())
            .expect("reference RFC3339 expiry");
    let database_now: chrono::DateTime<chrono::Utc> =
        sqlx::query_scalar("SELECT clock_timestamp()")
            .fetch_one(&pools.setup)
            .await
            .unwrap();
    assert!(expires_at > database_now);
    assert!(expires_at <= database_now + chrono::Duration::minutes(5));
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM public.administrative_action_proofs")
            .fetch_one(&pools.setup)
            .await
            .unwrap(),
        initial_proofs,
        "preparation must not issue a proof"
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM public.administrative_audit_events")
            .fetch_one(&pools.setup)
            .await
            .unwrap(),
        initial_audits,
        "preparation must not write an audit"
    );

    let (status, pending) = s02_request(
        &app,
        "GET",
        &format!("/admin/operations/{operation_id}"),
        &owner_actor.token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(pending["data"]["outcome"], "unknown");

    let second_session = Uuid::new_v4();
    sqlx::query("INSERT INTO public.sessions (id,user_id,expires_at,primary_authentication_method,primary_authentication_verified_at,second_factor_type,second_factor_verified_at,administrative_security_epoch) SELECT $1,id,clock_timestamp()+interval '1 hour','password',clock_timestamp()-interval '2 seconds','totp',clock_timestamp()-interval '1 second',administrative_security_epoch FROM public.users WHERE id=$2")
        .bind(second_session)
        .bind(owner_actor.id)
        .execute(&pools.setup)
        .await
        .unwrap();
    let second_token =
        encode_access_token(JWT_SECRET, owner_actor.id, second_session, 3600).unwrap();

    let mut other_session_confirmation = s02_confirmation(target.id, "user", "support", &code);
    other_session_confirmation["operation_reference"] = reference.clone();
    let (status, denied) = s02_request(
        &app,
        "POST",
        "/admin/confirmations",
        &second_token,
        Some(other_session_confirmation),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(denied["error"]["code"], "ADMIN_INVALID_REQUEST");

    let mut changed_parameters = s02_confirmation(target.id, "user", "support", &code);
    changed_parameters["operation_reference"] = reference.clone();
    changed_parameters["parameters"]["new_role"] = Value::String("admin".into());
    let (status, denied) = s02_request(
        &app,
        "POST",
        "/admin/confirmations",
        &owner_actor.token,
        Some(changed_parameters),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(denied["error"]["code"], "ADMIN_INVALID_REQUEST");

    let mut changed_action = s02_confirmation(target.id, "user", "support", &code);
    changed_action["operation_reference"] = reference.clone();
    changed_action["action"] = Value::String("suspend_account".into());
    changed_action["parameters"] = serde_json::json!({});
    let (status, denied) = s02_request(
        &app,
        "POST",
        "/admin/confirmations",
        &owner_actor.token,
        Some(changed_action),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(denied["error"]["code"], "ADMIN_INVALID_REQUEST");

    let mut valid_envelope = s02_confirmation(target.id, "user", "support", &code);
    valid_envelope["operation_reference"] = reference.clone();
    let mut stale_snapshot = valid_envelope.clone();
    stale_snapshot["expected_target"]["email_verified"] = Value::Bool(false);
    let (status, denied) = s02_request(
        &app,
        "POST",
        "/admin/confirmations",
        &owner_actor.token,
        Some(stale_snapshot),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(denied["error"]["code"], "ADMIN_STATE_CONFLICT");

    let mut elapsed_reference = valid_envelope.clone();
    elapsed_reference["operation_reference"]["expires_at"] =
        serde_json::json!((database_now - chrono::Duration::seconds(1)).to_rfc3339());
    let (status, denied) = s02_request(
        &app,
        "POST",
        "/admin/confirmations",
        &owner_actor.token,
        Some(elapsed_reference),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(denied["error"]["code"], "ADMIN_INVALID_REQUEST");

    let mut null_reference = valid_envelope.clone();
    null_reference["operation_reference"] = Value::Null;
    let (status, denied) = s02_request(
        &app,
        "POST",
        "/admin/confirmations",
        &owner_actor.token,
        Some(null_reference),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(denied["error"]["code"], "ADMIN_INVALID_REQUEST");

    let mut unknown_reference_field = valid_envelope.clone();
    unknown_reference_field["operation_reference"]["unexpected"] = Value::Bool(true);
    let (status, denied) = s02_request(
        &app,
        "POST",
        "/admin/confirmations",
        &owner_actor.token,
        Some(unknown_reference_field),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(denied["error"]["code"], "ADMIN_INVALID_REQUEST");

    let mut unknown_confirmation_field = valid_envelope.clone();
    unknown_confirmation_field["unexpected"] = Value::Bool(true);
    let (status, denied) = s02_request(
        &app,
        "POST",
        "/admin/confirmations",
        &owner_actor.token,
        Some(unknown_confirmation_field),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(denied["error"]["code"], "ADMIN_INVALID_REQUEST");

    let encoded_envelope = serde_json::to_string(&valid_envelope).unwrap();
    let encoded_reference = serde_json::to_string(&reference).unwrap();
    let duplicate_reference = format!(
        "{{\"operation_reference\":{encoded_reference},{}",
        &encoded_envelope[1..]
    );
    let (status, denied) = s02_raw_request(
        &app,
        "POST",
        "/admin/confirmations",
        &owner_actor.token,
        duplicate_reference,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(denied["error"]["code"], "ADMIN_INVALID_REQUEST");

    let different_target = actor(&pools.setup, "user", &encrypted, &password_hash).await;
    let mut changed_target = valid_envelope;
    changed_target["target_user_id"] = serde_json::json!(different_target.id);
    changed_target["expected_target"] = s02_expected(different_target.id, "user");
    let (status, denied) = s02_request(
        &app,
        "POST",
        "/admin/confirmations",
        &owner_actor.token,
        Some(changed_target),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(denied["error"]["code"], "ADMIN_INVALID_REQUEST");

    let rejected_proofs: i64 =
        sqlx::query_scalar("SELECT count(*) FROM public.administrative_action_proofs WHERE id=$1")
            .bind(operation_id)
            .fetch_one(&pools.setup)
            .await
            .unwrap();
    assert_eq!(
        rejected_proofs, 0,
        "invalid references must not issue proofs"
    );

    let concurrent_code = api::modules::two_factor::service::build_totp(&secret, "B01", "fixture")
        .unwrap()
        .generate_current()
        .unwrap();
    let mut confirmation = intent;
    confirmation["password"] = Value::String(PASSWORD.into());
    confirmation["totp_code"] = Value::String(concurrent_code);
    confirmation["operation_reference"] = reference.clone();
    let confirmation_copy = confirmation.clone();
    let app_left = app.clone();
    let app_right = app.clone();
    let token_left = owner_actor.token.clone();
    let token_right = owner_actor.token.clone();
    let left = tokio::spawn(async move {
        s02_request(
            &app_left,
            "POST",
            "/admin/confirmations",
            &token_left,
            Some(confirmation_copy),
        )
        .await
    });
    let right = tokio::spawn(async move {
        s02_request(
            &app_right,
            "POST",
            "/admin/confirmations",
            &token_right,
            Some(confirmation),
        )
        .await
    });
    let left = left.await.unwrap();
    let right = right.await.unwrap();
    let outcomes = [left, right];
    let successes: Vec<_> = outcomes
        .iter()
        .filter(|(status, _)| *status == StatusCode::OK)
        .collect();
    let conflicts: Vec<_> = outcomes
        .iter()
        .filter(|(status, _)| *status == StatusCode::CONFLICT)
        .collect();
    assert_eq!(successes.len(), 1, "one concurrent confirmation must win");
    assert_eq!(conflicts.len(), 1, "the losing confirmation must conflict");
    assert_eq!(conflicts[0].1["error"]["code"], "ADMIN_OPERATION_CONFLICT");
    let result = &successes[0].1;
    let proof_id = Uuid::parse_str(result["data"]["proof_id"].as_str().unwrap()).unwrap();
    assert_eq!(proof_id, operation_id, "proof must use the prepared UUID");
    let stored: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM public.administrative_action_proofs WHERE id=$1 AND actor_user_id=$2 AND actor_session_id=$3 AND target_user_id=$4",
    )
    .bind(operation_id)
    .bind(owner_actor.id)
    .bind(owner_actor.session)
    .bind(target.id)
    .fetch_one(&pools.setup)
    .await
    .unwrap();
    assert_eq!(
        stored, 1,
        "prepared proof must preserve owner, session and target binding"
    );

    let proof = &result["data"];
    let mutation = s02_mutation(target.id, "user", "support", proof, operation_id);
    let (status, effect) = s02_request(
        &app,
        "PATCH",
        &format!("/admin/users/{}/role", target.id),
        &owner_actor.token,
        Some(mutation),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "prepared guarded effect status");
    assert_eq!(effect["data"]["operation_id"], operation_id.to_string());
    assert_eq!(effect["data"]["outcome"], "committed");
    let committed: (String, bool, i64) = sqlx::query_as("SELECT u.role,p.consumed_at IS NOT NULL,(SELECT count(*) FROM public.administrative_audit_events WHERE event_id=$3 AND actor_user_id=$4 AND actor_session_id=$5 AND target_user_id=$6 AND before_role='user' AND after_role='support') FROM public.users u CROSS JOIN public.administrative_action_proofs p WHERE u.id=$1 AND p.id=$2")
        .bind(target.id).bind(operation_id).bind(operation_id).bind(owner_actor.id).bind(owner_actor.session).bind(target.id)
        .fetch_one(&pools.setup).await.unwrap();
    assert_eq!(committed, ("support".into(), true, 1));

    let foreign = actor(&pools.setup, "admin", &encrypted, &password_hash).await;
    for token in [&second_token, &foreign.token] {
        let (status, receipt) = s02_request(
            &app,
            "GET",
            &format!("/admin/operations/{operation_id}"),
            token,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(receipt["data"]["outcome"], "unknown");
    }
    let (status, receipt) = s02_request(
        &app,
        "GET",
        &format!("/admin/operations/{operation_id}"),
        &owner_actor.token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(receipt["data"]["outcome"], "committed");

    let managed = actor(&pools.setup, "user", &encrypted, &password_hash).await;
    let sibling = Uuid::new_v4();
    sqlx::query("INSERT INTO public.sessions (id,user_id,expires_at) VALUES ($1,$2,clock_timestamp()+interval '1 hour')")
        .bind(sibling).bind(managed.id).execute(&pools.setup).await.unwrap();
    let session_intent = serde_json::json!({
        "action": "revoke_session",
        "target_user_id": managed.id,
        "expected_target": s02_expected(managed.id, "user"),
        "parameters": {"management_id": managed.session}
    });
    let (status, prepared_session) = s02_request(
        &app,
        "POST",
        "/admin/operation-references",
        &owner_actor.token,
        Some(session_intent.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let session_ref = &prepared_session["data"];
    let revoke_id = Uuid::parse_str(session_ref["operation_id"].as_str().unwrap()).unwrap();
    let mut session_confirmation = session_intent;
    session_confirmation["operation_reference"] = session_ref.clone();
    session_confirmation["password"] = serde_json::json!(PASSWORD);
    session_confirmation["totp_code"] = serde_json::json!(
        api::modules::two_factor::service::build_totp(&secret, "B01", "fixture")
            .unwrap()
            .generate_current()
            .unwrap()
    );
    let mut wrong_selector = session_confirmation.clone();
    wrong_selector["parameters"]["management_id"] = serde_json::json!(sibling);
    for (token, request) in [
        (&owner_actor.token, wrong_selector),
        (&foreign.token, session_confirmation.clone()),
    ] {
        let (status, denied) =
            s02_request(&app, "POST", "/admin/confirmations", token, Some(request)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(denied["error"]["code"], "ADMIN_INVALID_REQUEST");
    }
    let (status, session_proof) = s02_request(
        &app,
        "POST",
        "/admin/confirmations",
        &owner_actor.token,
        Some(session_confirmation),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let proof = &session_proof["data"];
    assert_eq!(proof["proof_id"], revoke_id.to_string());
    let (status, revoked) = s02_request(
        &app,
        "POST",
        &format!(
            "/admin/users/{}/sessions/{}/revoke",
            managed.id, managed.session
        ),
        &owner_actor.token,
        Some(serde_json::json!({
            "operation_id": revoke_id,
            "expected_target": s02_expected(managed.id, "user"),
            "proof": {"proof_id": proof["proof_id"], "proof_secret": proof["proof_secret"]}
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(revoked["data"]["operation_id"], revoke_id.to_string());
    assert_eq!(revoked["data"]["outcome"], "committed");
    let sessions: (bool, bool) = sqlx::query_as("SELECT (SELECT revoked_at IS NOT NULL FROM public.sessions WHERE id=$1), (SELECT revoked_at IS NULL FROM public.sessions WHERE id=$2)")
        .bind(managed.session).bind(sibling).fetch_one(&pools.setup).await.unwrap();
    assert_eq!(sessions, (true, true));
    let (status, receipt) = s02_request(
        &app,
        "GET",
        &format!("/admin/operations/{revoke_id}"),
        &owner_actor.token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(receipt["data"]["outcome"], "committed");

    let collision_target = actor(&pools.setup, "user", &encrypted, &password_hash).await;
    let collision_intent = serde_json::json!({
        "action": "change_role",
        "target_user_id": collision_target.id,
        "expected_target": s02_expected(collision_target.id, "user"),
        "parameters": {"previous_role": "user", "new_role": "support"}
    });
    let (status, collision_reference) = s02_request(
        &app,
        "POST",
        "/admin/operation-references",
        &owner_actor.token,
        Some(collision_intent.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let collision_id = Uuid::parse_str(
        collision_reference["data"]["operation_id"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    sqlx::query("INSERT INTO public.administrative_audit_events (event_id,actor_kind,target_user_id,action,outcome,reason,before_role,after_role,correlation_id) VALUES ($1,'private_provisioner',$2,'owner_provisioned','success','owner_provisioning','user','owner',$1)")
        .bind(collision_id)
        .bind(collision_target.id)
        .execute(&pools.setup)
        .await
        .unwrap();
    let mut occupied_confirmation = collision_intent;
    occupied_confirmation["password"] = Value::String(PASSWORD.into());
    occupied_confirmation["totp_code"] = Value::String(
        api::modules::two_factor::service::build_totp(&secret, "B01", "fixture")
            .unwrap()
            .generate_current()
            .unwrap(),
    );
    occupied_confirmation["operation_reference"] = collision_reference["data"].clone();
    let (status, conflict) = s02_request(
        &app,
        "POST",
        "/admin/confirmations",
        &owner_actor.token,
        Some(occupied_confirmation),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(conflict["error"]["code"], "ADMIN_OPERATION_CONFLICT");
    let proof_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM public.administrative_action_proofs WHERE id=$1")
            .bind(collision_id)
            .fetch_one(&pools.setup)
            .await
            .unwrap();
    assert_eq!(proof_count, 0, "audit collision must not create a proof");

    let rollback_target = actor(&pools.setup, "user", &encrypted, &password_hash).await;
    let rollback_intent = serde_json::json!({
        "action": "change_role",
        "target_user_id": rollback_target.id,
        "expected_target": s02_expected(rollback_target.id, "user"),
        "parameters": {"previous_role": "user", "new_role": "support"}
    });
    let (status, rollback_reference) = s02_request(
        &app,
        "POST",
        "/admin/operation-references",
        &owner_actor.token,
        Some(rollback_intent.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let rollback_id =
        Uuid::parse_str(rollback_reference["data"]["operation_id"].as_str().unwrap()).unwrap();
    let mut rollback_confirmation = rollback_intent;
    rollback_confirmation["password"] = Value::String(PASSWORD.into());
    rollback_confirmation["totp_code"] = Value::String(
        api::modules::two_factor::service::build_totp(&secret, "B01", "fixture")
            .unwrap()
            .generate_current()
            .unwrap(),
    );
    rollback_confirmation["operation_reference"] = rollback_reference["data"].clone();
    let (status, rollback_proof) = s02_request(
        &app,
        "POST",
        "/admin/confirmations",
        &owner_actor.token,
        Some(rollback_confirmation),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(rollback_proof["data"]["proof_id"], rollback_id.to_string());
    sqlx::query("INSERT INTO public.administrative_audit_events (event_id,actor_kind,target_user_id,action,outcome,reason,before_role,after_role,correlation_id) VALUES ($1,'private_provisioner',$2,'owner_provisioned','success','owner_provisioning','user','owner',$1)")
        .bind(rollback_id)
        .bind(rollback_target.id)
        .execute(&pools.setup)
        .await
        .unwrap();
    let (status, conflict) = s02_request(
        &app,
        "PATCH",
        &format!("/admin/users/{}/role", rollback_target.id),
        &owner_actor.token,
        Some(s02_mutation(
            rollback_target.id,
            "user",
            "support",
            &rollback_proof["data"],
            rollback_id,
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(conflict["error"]["code"], "ADMIN_OPERATION_CONFLICT");
    let rollback_state: (String, bool) = sqlx::query_as(
        "SELECT u.role,p.consumed_at IS NOT NULL FROM public.users u CROSS JOIN public.administrative_action_proofs p WHERE u.id=$1 AND p.id=$2",
    )
    .bind(rollback_target.id)
    .bind(rollback_id)
    .fetch_one(&pools.setup)
    .await
    .unwrap();
    assert_eq!(rollback_state, ("user".into(), false));
    let (status, receipt) = s02_request(
        &app,
        "GET",
        &format!("/admin/operations/{rollback_id}"),
        &owner_actor.token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(receipt["data"]["outcome"], "unknown");

    let legacy_target = actor(&pools.setup, "user", &encrypted, &password_hash).await;
    let legacy_proof = s02_confirm(
        &app,
        &owner_actor,
        legacy_target.id,
        "user",
        "support",
        &api::modules::two_factor::service::build_totp(&secret, "B01", "fixture")
            .unwrap()
            .generate_current()
            .unwrap(),
    )
    .await;
    let legacy_id = Uuid::parse_str(legacy_proof["proof_id"].as_str().unwrap()).unwrap();
    let (status, legacy_effect) = s02_request(
        &app,
        "PATCH",
        &format!("/admin/users/{}/role", legacy_target.id),
        &owner_actor.token,
        Some(s02_mutation(
            legacy_target.id,
            "user",
            "support",
            &legacy_proof,
            legacy_id,
        )),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(legacy_effect["data"]["operation_id"], legacy_id.to_string());
    let (status, legacy_receipt) = s02_request(
        &app,
        "GET",
        &format!("/admin/operations/{legacy_id}"),
        &owner_actor.token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(legacy_receipt["data"]["outcome"], "committed");

    let epoch_target = actor(&pools.setup, "user", &encrypted, &password_hash).await;
    let epoch_intent = serde_json::json!({
        "action": "change_role",
        "target_user_id": epoch_target.id,
        "expected_target": s02_expected(epoch_target.id, "user"),
        "parameters": {"previous_role": "user", "new_role": "support"}
    });
    let (status, epoch_reference) = s02_request(
        &app,
        "POST",
        "/admin/operation-references",
        &owner_actor.token,
        Some(epoch_intent.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    sqlx::query("UPDATE public.users SET administrative_security_epoch=administrative_security_epoch+1 WHERE id=$1")
        .bind(owner_actor.id)
        .execute(&pools.setup)
        .await
        .unwrap();
    sqlx::query("UPDATE public.sessions SET administrative_security_epoch=(SELECT administrative_security_epoch FROM public.users WHERE id=$1) WHERE id=$2")
        .bind(owner_actor.id)
        .bind(owner_actor.session)
        .execute(&pools.setup)
        .await
        .unwrap();
    let refreshed_same_session =
        encode_access_token(JWT_SECRET, owner_actor.id, owner_actor.session, 3600).unwrap();
    let mut stale_epoch_confirmation = epoch_intent;
    stale_epoch_confirmation["password"] = Value::String(PASSWORD.into());
    stale_epoch_confirmation["totp_code"] = Value::String(
        api::modules::two_factor::service::build_totp(&secret, "B01", "fixture")
            .unwrap()
            .generate_current()
            .unwrap(),
    );
    stale_epoch_confirmation["operation_reference"] = epoch_reference["data"].clone();
    let (status, denied) = s02_request(
        &app,
        "POST",
        "/admin/confirmations",
        &refreshed_same_session,
        Some(stale_epoch_confirmation),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(denied["error"]["code"], "ADMIN_INVALID_REQUEST");

    let disabled_mail_intent = serde_json::json!({
        "action": "send_password_recovery_email",
        "target_user_id": epoch_target.id,
        "expected_target": s02_expected(epoch_target.id, "user"),
        "parameters": {}
    });
    let (status, unavailable) = s02_request(
        &app,
        "POST",
        "/admin/operation-references",
        &refreshed_same_session,
        Some(disabled_mail_intent),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(unavailable["error"]["code"], "ADMIN_OPERATION_UNAVAILABLE");
}

fn s03_expected(target: &Actor, role: &str, status: &str) -> Value {
    serde_json::json!({"assigned_role":role,"status":status,"email_verified":true,"email":format!("{}@example.test",target.id)})
}

fn s03_confirmation(
    target: &Actor,
    role: &str,
    status: &str,
    action: &str,
    selector: Option<Uuid>,
    code: &str,
) -> Value {
    let parameters = selector.map_or_else(
        || serde_json::json!({}),
        |id| serde_json::json!({"management_id":id}),
    );
    serde_json::json!({"action":action,"target_user_id":target.id,"expected_target":s03_expected(target,role,status),"password":PASSWORD,"totp_code":code,"parameters":parameters})
}

async fn s03_confirm(
    runtime: &PgPool,
    who: &Actor,
    target: &Actor,
    role: &str,
    status: &str,
    action: &str,
    selector: Option<Uuid>,
    secret: &[u8],
) -> Value {
    // Independent scenarios retain actual production credential limits within each AppState
    let code = api::modules::two_factor::service::build_totp(secret, "S03", "fixture")
        .unwrap()
        .generate_current()
        .unwrap();
    let (status, body) = s02_request(
        &s02_app(runtime),
        "POST",
        "/admin/confirmations",
        &who.token,
        Some(s03_confirmation(
            target, role, status, action, selector, &code,
        )),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "S03 confirmation: {}",
        body["error"]["code"]
    );
    body["data"].clone()
}

fn s03_mutation(target: &Actor, role: &str, status: &str, proof: &Value) -> Value {
    serde_json::json!({"operation_id":proof["proof_id"],"expected_target":s03_expected(target,role,status),"proof":{"proof_id":proof["proof_id"],"proof_secret":proof["proof_secret"]}})
}

async fn s03_raw_auth(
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
    request.extensions_mut().insert(ConnectInfo(test_addr()));
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    (
        status,
        if bytes.is_empty() && status == StatusCode::NOT_FOUND {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap()
        },
    )
}

async fn s03_refresh_fixture(pool: &PgPool, session: Uuid) -> String {
    let raw = api::common::tokens::generate_refresh_token();
    api::modules::refresh_tokens::repository::create_refresh_token(
        pool,
        session,
        &api::common::tokens::hash_refresh_token(&raw),
        Uuid::new_v4(),
        None,
        7,
    )
    .await
    .unwrap();
    raw
}

async fn s03_receipt(app: &Router, who: &Actor, proof: &Value, expected: &str) {
    let (status, body) = s02_request(
        app,
        "GET",
        &format!("/admin/operations/{}", proof["proof_id"].as_str().unwrap()),
        &who.token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"]["outcome"], expected);
}

#[tokio::test]
#[ignore = "requires explicitly authorized isolated PostgreSQL identities and database"]
async fn s03_http_accounts_sessions_authority_binding_and_atomicity() {
    let pools = auth_closure::try_pools(8)
        .await
        .expect("isolated setup and runtime required");
    let major: i32 =
        sqlx::query_scalar("SELECT current_setting('server_version_num')::integer / 10000")
            .fetch_one(&pools.setup)
            .await
            .unwrap();
    assert_eq!(major, 19);
    let existing: i64 = sqlx::query_scalar("SELECT count(*) FROM public.owner_assignment")
        .fetch_one(&pools.setup)
        .await
        .unwrap();
    assert_eq!(existing, 0, "fresh disposable database required");
    let secret = totp_rs::Secret::default().to_bytes().unwrap();
    let key = crypto::totp::parse_totp_key_hex(KEY).unwrap();
    let encrypted = crypto::totp::encrypt_totp_secret(&key, &secret).unwrap();
    let hash = crypto::hash_password(PASSWORD).unwrap();
    let owner = actor(&pools.setup, "user", &encrypted, &hash).await;
    let event:Uuid=sqlx::query_scalar("INSERT INTO public.administrative_audit_events(actor_kind,target_user_id,action,outcome,reason,before_role,after_role,correlation_id) VALUES('private_provisioner',$1,'owner_provisioned','success','owner_provisioning','user','owner',$2) RETURNING event_id").bind(owner.id).bind(Uuid::new_v4()).fetch_one(&pools.setup).await.unwrap();
    sqlx::query("INSERT INTO public.owner_assignment(user_id,audit_event_id) VALUES($1,$2)")
        .bind(owner.id)
        .bind(event)
        .execute(&pools.setup)
        .await
        .unwrap();
    let admin = actor(&pools.setup, "admin", &encrypted, &hash).await;
    let peer = actor(&pools.setup, "admin", &encrypted, &hash).await;
    let support = actor(&pools.setup, "support", &encrypted, &hash).await;
    let user = actor(&pools.setup, "user", &encrypted, &hash).await;
    let target = actor(&pools.setup, "user", &encrypted, &hash).await;
    let app = s02_app(&pools.runtime);
    let code = api::modules::two_factor::service::build_totp(&secret, "S03", "fixture")
        .unwrap()
        .generate_current()
        .unwrap();
    // C01 advertises delivered production effects only to current permitted roles
    for who in [&owner, &admin] {
        let (status, context) = s02_request(&app, "GET", "/admin/context", &who.token, None).await;
        assert_eq!(status, StatusCode::OK);
        let operations = context["data"]["available_operations"].as_array().unwrap();
        for action in [
            "suspend_account",
            "disable_account",
            "reactivate_account",
            "revoke_session",
        ] {
            assert!(operations.contains(&serde_json::json!(action)));
        }
        for action in ["send_password_recovery_email", "resend_email_verification"] {
            assert!(!operations.contains(&serde_json::json!(action)));
        }
    }
    // Strict map-only mutation input, nonnil UUIDs, and identity equality precede dispatch
    let dummy =
        serde_json::json!({"proof_id":Uuid::new_v4(),"proof_secret":"synthetic-unusable-proof"});
    let valid = s03_mutation(&target, "user", "active", &dummy);
    for suffix in ["suspend", "disable", "reactivate"] {
        let path = format!("/admin/users/{}/{suffix}", target.id);
        for body in [
            "[]".to_owned(),
            "null".to_owned(),
            format!(
                "{{\"operation_id\":\"{}\",\"operation_id\":\"{}\"}}",
                Uuid::new_v4(),
                Uuid::new_v4()
            ),
        ] {
            let (status, _) = s02_raw_request(&app, "POST", &path, &owner.token, body).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
        }
        let mut bad = valid.clone();
        bad["extra"] = serde_json::json!(true);
        let (status, _) = s02_request(&app, "POST", &path, &owner.token, Some(bad)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let mut bad = valid.clone();
        bad["operation_id"] = serde_json::json!(Uuid::new_v4());
        let (status, _) = s02_request(&app, "POST", &path, &owner.token, Some(bad)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, _) = s02_request(
            &app,
            "POST",
            &format!("/admin/users/{}/{suffix}", Uuid::nil()),
            &owner.token,
            Some(valid.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    // Scope rejection occurs before proof creation; Support cannot obtain selectors
    for who in [&support, &user] {
        for action in [
            "suspend_account",
            "disable_account",
            "reactivate_account",
            "revoke_session",
        ] {
            let selector = (action == "revoke_session").then_some(target.session);
            let (status, _) = s02_request(
                &app,
                "POST",
                "/admin/confirmations",
                &who.token,
                Some(s03_confirmation(
                    &target, "user", "active", action, selector, &code,
                )),
            )
            .await;
            assert_eq!(status, StatusCode::FORBIDDEN);
        }
        let (status, denied) = s02_request(
            &app,
            "GET",
            &format!("/admin/users/{}/manageable-sessions", target.id),
            &who.token,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(!denied.to_string().contains(&target.session.to_string()));
    }
    for (who, protected, role) in [
        (&owner, &owner, "user"),
        (&admin, &admin, "admin"),
        (&admin, &peer, "admin"),
        (&admin, &owner, "user"),
    ] {
        let (status, _) = s02_request(
            &app,
            "POST",
            "/admin/confirmations",
            &who.token,
            Some(s03_confirmation(
                protected,
                role,
                "active",
                "suspend_account",
                None,
                &code,
            )),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
    let proofs: i64 =
        sqlx::query_scalar("SELECT count(*) FROM public.administrative_action_proofs")
            .fetch_one(&pools.setup)
            .await
            .unwrap();
    assert_eq!(proofs, 0);
    let mut invalid = s03_confirmation(&target, "user", "active", "suspend_account", None, &code);
    invalid["password"] = serde_json::json!("wrong-isolated-password");
    let (status, _) = s02_request(
        &app,
        "POST",
        "/admin/confirmations",
        &owner.token,
        Some(invalid),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let mut invalid = s03_confirmation(&target, "user", "active", "suspend_account", None, &code);
    invalid["totp_code"] = serde_json::json!(format!(
        "{:06}",
        (code.parse::<u32>().unwrap() + 123456) % 1000000
    ));
    let (status, _) = s02_request(
        &app,
        "POST",
        "/admin/confirmations",
        &owner.token,
        Some(invalid),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // All invalid transition categories are refused, with authoritative state unchanged
    for status_before in [
        "active",
        "suspended",
        "disabled",
        "locked",
        "pending_verification",
    ] {
        sqlx::query("UPDATE public.users SET status=$2 WHERE id=$1")
            .bind(target.id)
            .bind(status_before)
            .execute(&pools.setup)
            .await
            .unwrap();
        for action in ["suspend_account", "disable_account", "reactivate_account"] {
            let allowed = matches!(
                (action, status_before),
                ("suspend_account" | "disable_account", "active")
                    | ("reactivate_account", "suspended" | "disabled")
            );
            if allowed {
                continue;
            }
            let (status, _) = s02_request(
                &s02_app(&pools.runtime),
                "POST",
                "/admin/confirmations",
                &owner.token,
                Some(s03_confirmation(
                    &target,
                    "user",
                    status_before,
                    action,
                    None,
                    &code,
                )),
            )
            .await;
            assert_eq!(
                status,
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid {action} from {status_before}"
            );
            let persisted: String =
                sqlx::query_scalar("SELECT status FROM public.users WHERE id=$1")
                    .bind(target.id)
                    .fetch_one(&pools.setup)
                    .await
                    .unwrap();
            assert_eq!(persisted, status_before);
        }
    }
    sqlx::query("UPDATE public.users SET status='active' WHERE id=$1")
        .bind(target.id)
        .execute(&pools.setup)
        .await
        .unwrap();
    // Every allowed transition executes real authentication and refresh checks
    let expired = Uuid::new_v4();
    let revoked = Uuid::new_v4();
    sqlx::query("INSERT INTO public.sessions(id,user_id,expires_at,revoked_at) VALUES($1,$3,clock_timestamp()-interval '1 second',NULL),($2,$3,clock_timestamp()+interval '1 hour',clock_timestamp())").bind(expired).bind(revoked).bind(target.id).execute(&pools.setup).await.unwrap();
    let expired_access = encode_access_token(JWT_SECRET, target.id, expired, 3600).unwrap();
    let revoked_access = encode_access_token(JWT_SECRET, target.id, revoked, 3600).unwrap();
    let expired_refresh = s03_refresh_fixture(&pools.setup, expired).await;
    let revoked_refresh = s03_refresh_fixture(&pools.setup, revoked).await;
    let mut refresh = s03_refresh_fixture(&pools.setup, target.session).await;
    let epoch: i64 =
        sqlx::query_scalar("SELECT administrative_security_epoch FROM public.users WHERE id=$1")
            .bind(target.id)
            .fetch_one(&pools.setup)
            .await
            .unwrap();
    for (action, suffix, before, after, audit) in [
        (
            "suspend_account",
            "suspend",
            "active",
            "suspended",
            "user_suspended",
        ),
        (
            "reactivate_account",
            "reactivate",
            "suspended",
            "active",
            "user_reactivated",
        ),
        (
            "disable_account",
            "disable",
            "active",
            "disabled",
            "user_disabled",
        ),
        (
            "reactivate_account",
            "reactivate",
            "disabled",
            "active",
            "user_reactivated",
        ),
    ] {
        let (detail_status, detail) = s02_request(
            &app,
            "GET",
            &format!("/admin/users/{}", target.id),
            &owner.token,
            None,
        )
        .await;
        assert_eq!(detail_status, StatusCode::OK);
        let actions = detail["data"]["available_actions"].as_array().unwrap();
        assert!(actions.contains(&serde_json::json!(action)));
        assert_eq!(
            actions.contains(&serde_json::json!("reactivate_account")),
            before != "active"
        );
        assert_eq!(
            actions.contains(&serde_json::json!("suspend_account")),
            before == "active"
        );
        assert_eq!(
            actions.contains(&serde_json::json!("disable_account")),
            before == "active"
        );
        let proof = s03_confirm(
            &pools.runtime,
            &owner,
            &target,
            "user",
            before,
            action,
            None,
            &secret,
        )
        .await;
        let (status, result) = s02_request(
            &app,
            "POST",
            &format!("/admin/users/{}/{suffix}", target.id),
            &owner.token,
            Some(s03_mutation(&target, "user", before, &proof)),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "mutation {action}: {}",
            result["error"]["code"]
        );
        assert_eq!(result["data"]["operation_id"], proof["proof_id"]);
        let state:(String,String,i64,bool,bool,i64)=sqlx::query_as("SELECT u.status,u.role,u.administrative_security_epoch,u.password_hash=$2,u.totp_secret_encrypted=$3,(SELECT count(*) FROM public.sessions WHERE user_id=u.id AND revoked_at IS NULL) FROM public.users u WHERE u.id=$1").bind(target.id).bind(&hash).bind(&encrypted).fetch_one(&pools.setup).await.unwrap();
        assert_eq!(state, (after.into(), "user".into(), epoch, true, true, 2));
        let id = Uuid::parse_str(proof["proof_id"].as_str().unwrap()).unwrap();
        let event:(String,String,String,Uuid,Uuid,Uuid)=sqlx::query_as("SELECT action,before_status,after_status,correlation_id,request_id,actor_session_id FROM public.administrative_audit_events WHERE event_id=$1").bind(id).fetch_one(&pools.setup).await.unwrap();
        assert_eq!(
            event,
            (
                audit.into(),
                before.into(),
                after.into(),
                id,
                id,
                owner.session
            )
        );
        assert!(s02_proof_state(&pools.setup, &proof).await.0);
        s03_receipt(&app, &owner, &proof, "committed").await;
        let (status, _) = s03_raw_auth(&app, "GET", "/auth/me", &target.token, None).await;
        assert_eq!(
            status,
            if after == "active" {
                StatusCode::OK
            } else {
                StatusCode::UNAUTHORIZED
            }
        );
        let (status, rotation) = s03_raw_auth(
            &app,
            "POST",
            "/auth/refresh",
            "",
            Some(serde_json::json!({"refresh_token":refresh})),
        )
        .await;
        if after == "active" {
            assert_eq!(status, StatusCode::OK);
            refresh = rotation["data"]["refresh_token"]
                .as_str()
                .unwrap()
                .to_owned();
        } else {
            assert_eq!(status, StatusCode::UNAUTHORIZED);
            let live:i64=sqlx::query_scalar("SELECT count(*) FROM public.refresh_tokens WHERE session_id=$1 AND revoked_at IS NULL AND used_at IS NULL").bind(target.session).fetch_one(&pools.setup).await.unwrap();
            assert_eq!(live, 1);
        }
        let (status, _) = s02_request(
            &app,
            "POST",
            &format!("/admin/users/{}/{suffix}", target.id),
            &owner.token,
            Some(s03_mutation(&target, "user", before, &proof)),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
    }
    for (access, raw) in [
        (&expired_access, &expired_refresh),
        (&revoked_access, &revoked_refresh),
    ] {
        let (status, _) = s03_raw_auth(&app, "GET", "/auth/me", access, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let (status, _) = s03_raw_auth(
            &app,
            "POST",
            "/auth/refresh",
            "",
            Some(serde_json::json!({"refresh_token":raw})),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    // Owner manages Admin, and Admin manages Support/User without changing their roles
    for (who, managed, role) in [
        (&owner, &peer, "admin"),
        (&admin, &support, "support"),
        (&admin, &user, "user"),
    ] {
        let proof = s03_confirm(
            &pools.runtime,
            who,
            managed,
            role,
            "active",
            "suspend_account",
            None,
            &secret,
        )
        .await;
        let (status, _) = s02_request(
            &app,
            "POST",
            &format!("/admin/users/{}/suspend", managed.id),
            &who.token,
            Some(s03_mutation(managed, role, "active", &proof)),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let proof = s03_confirm(
            &pools.runtime,
            who,
            managed,
            role,
            "suspended",
            "reactivate_account",
            None,
            &secret,
        )
        .await;
        let (status, _) = s02_request(
            &app,
            "POST",
            &format!("/admin/users/{}/reactivate", managed.id),
            &who.token,
            Some(s03_mutation(managed, role, "suspended", &proof)),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }

    for (who, protected) in [
        (&owner, &owner),
        (&admin, &owner),
        (&admin, &admin),
        (&admin, &peer),
    ] {
        let (status, denied) = s02_request(
            &app,
            "GET",
            &format!("/admin/users/{}/manageable-sessions", protected.id),
            &who.token,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(denied["error"]["code"], "ADMIN_TARGET_NOT_FOUND");
    }
    let tied = actor(&pools.setup, "user", &encrypted, &hash).await;
    let tie_low = Uuid::parse_str("00000000-0000-4000-8000-000000000031").unwrap();
    let tie_high = Uuid::parse_str("00000000-0000-4000-8000-000000000032").unwrap();
    for id in [tie_low, tie_high] {
        sqlx::query("INSERT INTO public.sessions(id,user_id,expires_at,created_at) VALUES($1,$2,clock_timestamp()+interval '1 hour','2000-01-01')").bind(id).bind(tied.id).execute(&pools.setup).await.unwrap();
    }
    let (status, ties) = s02_request(
        &app,
        "GET",
        &format!(
            "/admin/users/{}/manageable-sessions?limit=2&offset=1",
            tied.id
        ),
        &owner.token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let ids: Vec<_> = ties["data"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["management_id"].clone())
        .collect();
    assert_eq!(
        ids,
        vec![serde_json::json!(tie_high), serde_json::json!(tie_low)]
    );
    let (status, defaults) = s02_request(
        &app,
        "GET",
        &format!("/admin/users/{}/manageable-sessions", tied.id),
        &owner.token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(defaults["data"]["limit"], 20);
    assert_eq!(defaults["data"]["offset"], 0);
    assert_eq!(defaults["data"]["items"].as_array().unwrap().len(), 3);
    let (status, empty) = s02_request(
        &app,
        "GET",
        &format!(
            "/admin/users/{}/manageable-sessions?limit=50&offset=100000",
            tied.id
        ),
        &owner.token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(empty["data"]["items"], serde_json::json!([]));
    assert_eq!(empty["data"]["has_more"], false);
    // C12 selects only live sessions and uses a stable minimized management projection
    let sibling = Uuid::new_v4();
    sqlx::query("INSERT INTO public.sessions(id,user_id,expires_at,created_at,user_agent,ip_address) VALUES($1,$2,clock_timestamp()+interval '1 hour','2000-01-01','S03-SENSITIVE-AGENT','198.51.100.42')").bind(sibling).bind(target.id).execute(&pools.setup).await.unwrap();
    let sibling_refresh = s03_refresh_fixture(&pools.setup, sibling).await;
    let path = format!("/admin/users/{}/manageable-sessions", target.id);
    let (status, page) = s02_request(
        &app,
        "GET",
        &format!("{path}?limit=1&offset=0"),
        &admin.token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["data"]["has_more"], true);
    assert_eq!(page["data"]["limit"], 1);
    assert_eq!(page["data"]["offset"], 0);
    assert_eq!(
        page["data"]["items"][0]["management_id"],
        serde_json::json!(target.session)
    );
    exact_keys(
        &page["data"]["items"][0],
        &[
            "management_id",
            "device_category",
            "created_at",
            "last_seen_at",
            "expires_at",
            "state",
        ],
    );
    let serialized = page.to_string();
    for forbidden in [
        "ip_address",
        "user_agent",
        "administrative_security_epoch",
        "proof_secret",
        "token_hash",
        "198.51.100.42",
        "S03-SENSITIVE-AGENT",
    ] {
        assert!(!serialized.contains(forbidden));
    }
    let (status, page) = s02_request(
        &app,
        "GET",
        &format!("{path}?limit=1&offset=1"),
        &owner.token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        page["data"]["items"][0]["management_id"],
        serde_json::json!(sibling)
    );
    assert_eq!(page["data"]["has_more"], false);
    for query in [
        "limit=0",
        "limit=51",
        "offset=-1",
        "offset=100001",
        "limit=1&limit=2",
        "extra=1",
    ] {
        let (status, _) =
            s02_request(&app, "GET", &format!("{path}?{query}"), &owner.token, None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    let proof = s03_confirm(
        &pools.runtime,
        &owner,
        &target,
        "user",
        "active",
        "suspend_account",
        None,
        &secret,
    )
    .await;
    let (status, _) = s02_request(
        &app,
        "POST",
        &format!("/admin/users/{}/suspend", target.id),
        &owner.token,
        Some(s03_mutation(&target, "user", "active", &proof)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, page) = s02_request(&app, "GET", &path, &admin.token, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["data"]["items"].as_array().unwrap().len(), 2);
    let proof = s03_confirm(
        &pools.runtime,
        &owner,
        &target,
        "user",
        "suspended",
        "reactivate_account",
        None,
        &secret,
    )
    .await;
    let (status, _) = s02_request(
        &app,
        "POST",
        &format!("/admin/users/{}/reactivate", target.id),
        &owner.token,
        Some(s03_mutation(&target, "user", "suspended", &proof)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    // Selectors are exact proof parameters; foreign/expired/revoked/missing selectors cannot issue proofs
    for selected in [user.session, expired, revoked, Uuid::new_v4()] {
        let (status, _) = s02_request(
            &s02_app(&pools.runtime),
            "POST",
            "/admin/confirmations",
            &owner.token,
            Some(s03_confirmation(
                &target,
                "user",
                "active",
                "revoke_session",
                Some(selected),
                &code,
            )),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    let proof = s03_confirm(
        &pools.runtime,
        &admin,
        &target,
        "user",
        "active",
        "revoke_session",
        Some(target.session),
        &secret,
    )
    .await;
    let body = s03_mutation(&target, "user", "active", &proof);
    let revoke_path = format!(
        "/admin/users/{}/sessions/{}/revoke",
        target.id, target.session
    );
    for (path, expected) in [
        (
            format!("/admin/users/{}/sessions/{sibling}/revoke", target.id),
            StatusCode::FORBIDDEN,
        ),
        (
            format!("/admin/users/{}/sessions/{}/revoke", user.id, user.session),
            StatusCode::CONFLICT,
        ),
    ] {
        let (status, _) = s02_request(&app, "POST", &path, &admin.token, Some(body.clone())).await;
        assert_eq!(status, expected);
        assert!(!s02_proof_state(&pools.setup, &proof).await.0);
    }
    let (status, _) =
        s02_request(&app, "POST", &revoke_path, &owner.token, Some(body.clone())).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(!s02_proof_state(&pools.setup, &proof).await.0);
    let (status, result) =
        s02_request(&app, "POST", &revoke_path, &admin.token, Some(body.clone())).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "revoke: {}",
        result["error"]["code"]
    );
    assert!(s02_proof_state(&pools.setup, &proof).await.0);
    s03_receipt(&app, &admin, &proof, "committed").await;
    s03_receipt(&app, &owner, &proof, "unknown").await;
    let selected:(bool,i64)=sqlx::query_as("SELECT revoked_at IS NOT NULL,(SELECT count(*) FROM public.refresh_tokens WHERE session_id=s.id AND revoked_at IS NULL) FROM public.sessions s WHERE id=$1").bind(target.session).fetch_one(&pools.setup).await.unwrap();
    assert_eq!(selected, (true, 0));
    let preserved:(bool,i64)=sqlx::query_as("SELECT revoked_at IS NULL,(SELECT count(*) FROM public.refresh_tokens WHERE session_id=s.id AND revoked_at IS NULL) FROM public.sessions s WHERE id=$1").bind(sibling).fetch_one(&pools.setup).await.unwrap();
    assert_eq!(preserved, (true, 1));
    let unchanged:(String,i64,bool)=sqlx::query_as("SELECT status,administrative_security_epoch,(SELECT revoked_at IS NULL FROM public.sessions WHERE id=$2) FROM public.users WHERE id=$1").bind(target.id).bind(user.session).fetch_one(&pools.setup).await.unwrap();
    assert_eq!(unchanged, ("active".into(), epoch, true));
    let (status, _) = s03_raw_auth(
        &app,
        "POST",
        "/auth/refresh",
        "",
        Some(serde_json::json!({"refresh_token":sibling_refresh})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = s03_raw_auth(&app, "GET", "/auth/me", &target.token, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = s02_request(&app, "POST", &revoke_path, &admin.token, Some(body)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, page) = s02_request(&app, "GET", &path, &admin.token, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["data"]["items"].as_array().unwrap().len(), 1);
    // Configured-mail intents are implemented through confirmation and remain
    // unavailable with this disabled test sender, without issuing a proof.
    let proof_count_before_unavailable: i64 =
        sqlx::query_scalar("SELECT count(*) FROM public.administrative_action_proofs")
            .fetch_one(&pools.setup)
            .await
            .unwrap();
    for action in ["send_password_recovery_email", "resend_email_verification"] {
        let mut unavailable = s02_confirmation(target.id, "user", "admin", &code);
        unavailable["action"] = serde_json::json!(action);
        unavailable["parameters"] = serde_json::json!({});
        let (status, failure) = s02_request(
            &app,
            "POST",
            "/admin/confirmations",
            &owner.token,
            Some(unavailable),
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(failure["error"]["code"], "ADMIN_OPERATION_UNAVAILABLE");
    }
    let proof_count_after_unavailable: i64 =
        sqlx::query_scalar("SELECT count(*) FROM public.administrative_action_proofs")
            .fetch_one(&pools.setup)
            .await
            .unwrap();
    assert_eq!(
        proof_count_after_unavailable,
        proof_count_before_unavailable
    );
    s03_transaction_checks(&pools, &owner, &secret, &encrypted, &hash).await;
    pools.runtime.close().await;
    pools.setup.close().await;
}

async fn s03_assert_rollback(pool: &PgPool, target: &Actor, proof: &Value) {
    let id = Uuid::parse_str(proof["proof_id"].as_str().unwrap()).unwrap();
    let state: (String, bool, i64, bool) = sqlx::query_as("SELECT u.status,p.consumed_at IS NOT NULL,(SELECT count(*) FROM public.administrative_audit_events WHERE event_id=p.id),(SELECT revoked_at IS NULL FROM public.sessions WHERE id=$3) FROM public.users u CROSS JOIN public.administrative_action_proofs p WHERE u.id=$1 AND p.id=$2").bind(target.id).bind(id).bind(target.session).fetch_one(pool).await.unwrap();
    assert_eq!(state, ("active".into(), false, 0, true));
}

async fn s03_transaction_checks(
    pools: &auth_closure::TestPools,
    owner: &Actor,
    secret: &[u8],
    encrypted: &str,
    hash: &str,
) {
    let app = s02_app(&pools.runtime);
    let target = actor(&pools.setup, "user", encrypted, hash).await;
    let proof = s03_confirm(
        &pools.runtime,
        owner,
        &target,
        "user",
        "active",
        "suspend_account",
        None,
        secret,
    )
    .await;
    let body = s03_mutation(&target, "user", "active", &proof);
    let path = format!("/admin/users/{}/suspend", target.id);

    for role in ["support", "user"] {
        let denied_actor = actor(&pools.setup, role, encrypted, hash).await;
        for suffix in [
            "suspend".to_owned(),
            "disable".to_owned(),
            "reactivate".to_owned(),
            format!("sessions/{}/revoke", target.session),
        ] {
            let (status, denied) = s02_request(
                &app,
                "POST",
                &format!("/admin/users/{}/{suffix}", target.id),
                &denied_actor.token,
                Some(body.clone()),
            )
            .await;
            assert_eq!(status, StatusCode::FORBIDDEN);
            assert_eq!(denied["error"]["code"], "ADMIN_FORBIDDEN");
            s03_assert_rollback(&pools.setup, &target, &proof).await;
        }
    }
    let alternate = Uuid::new_v4();
    sqlx::query("INSERT INTO public.sessions(id,user_id,expires_at,primary_authentication_method,primary_authentication_verified_at,second_factor_type,second_factor_verified_at,administrative_security_epoch) SELECT $1,user_id,expires_at,primary_authentication_method,primary_authentication_verified_at,second_factor_type,second_factor_verified_at,administrative_security_epoch FROM public.sessions WHERE id=$2").bind(alternate).bind(owner.session).execute(&pools.setup).await.unwrap();
    let token = encode_access_token(JWT_SECRET, owner.id, alternate, 3600).unwrap();
    let (status, _) = s02_request(&app, "POST", &path, &token, Some(body.clone())).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = s02_request(
        &app,
        "POST",
        &format!("/admin/users/{}/disable", target.id),
        &owner.token,
        Some(body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    sqlx::query("UPDATE public.users SET administrative_security_epoch=administrative_security_epoch+1 WHERE id=$1").bind(target.id).execute(&pools.setup).await.unwrap();
    let (status, _) = s02_request(&app, "POST", &path, &owner.token, Some(body)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    s03_assert_rollback(&pools.setup, &target, &proof).await;
    s03_fault_and_single_winner(pools, owner, secret, encrypted, hash).await;
    s03_phase_checks(pools, secret, encrypted, hash).await;
    s03_preeffect_races(pools, secret, encrypted, hash).await;
}

async fn s03_fault_and_single_winner(
    pools: &auth_closure::TestPools,
    owner: &Actor,
    secret: &[u8],
    encrypted: &str,
    hash: &str,
) {
    let app = s02_app(&pools.runtime);
    for revoke in [false, true] {
        let selected = actor(&pools.setup, "user", encrypted, hash).await;
        let _raw = s03_refresh_fixture(&pools.setup, selected.session).await;
        let action = if revoke {
            "revoke_session"
        } else {
            "disable_account"
        };
        let proof = s03_confirm(
            &pools.runtime,
            owner,
            &selected,
            "user",
            "active",
            action,
            revoke.then_some(selected.session),
            secret,
        )
        .await;
        let id = Uuid::parse_str(proof["proof_id"].as_str().unwrap()).unwrap();
        let path = if revoke {
            format!(
                "/admin/users/{}/sessions/{}/revoke",
                selected.id, selected.session
            )
        } else {
            format!("/admin/users/{}/disable", selected.id)
        };
        for audit in [true, false] {
            let (table, predicate) = if audit {
                (
                    "administrative_audit_events",
                    format!("NEW.event_id='{id}'::uuid"),
                )
            } else if revoke {
                (
                    "refresh_tokens",
                    format!(
                        "NEW.session_id='{}'::uuid AND NEW.revoked_at IS NOT NULL",
                        selected.session
                    ),
                )
            } else {
                (
                    "users",
                    format!("NEW.id='{}'::uuid AND NEW.status<>OLD.status", selected.id),
                )
            };
            let event = if audit { "INSERT" } else { "UPDATE" };
            let sql=format!("CREATE FUNCTION public.s03_fail_effect() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF {predicate} THEN RAISE EXCEPTION 'isolated S03 transaction fault'; END IF; RETURN NEW; END $$; CREATE TRIGGER s03_fail_effect BEFORE {event} ON public.{table} FOR EACH ROW EXECUTE FUNCTION public.s03_fail_effect();");
            sqlx::raw_sql(&sql).execute(&pools.setup).await.unwrap();
            let (status, _) = s02_request(
                &app,
                "POST",
                &path,
                &owner.token,
                Some(s03_mutation(&selected, "user", "active", &proof)),
            )
            .await;
            assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
            s03_assert_rollback(&pools.setup, &selected, &proof).await;
            let live:i64=sqlx::query_scalar("SELECT count(*) FROM public.refresh_tokens WHERE session_id=$1 AND revoked_at IS NULL").bind(selected.session).fetch_one(&pools.setup).await.unwrap();
            assert_eq!(live, 1);
            sqlx::raw_sql(&format!("DROP TRIGGER s03_fail_effect ON public.{table}; DROP FUNCTION public.s03_fail_effect();")).execute(&pools.setup).await.unwrap();
        }
    }
    let raced = actor(&pools.setup, "user", encrypted, hash).await;
    let proof = s03_confirm(
        &pools.runtime,
        owner,
        &raced,
        "user",
        "active",
        "disable_account",
        None,
        secret,
    )
    .await;
    let path = format!("/admin/users/{}/disable", raced.id);
    let body = s03_mutation(&raced, "user", "active", &proof);
    let mut gate = pools.setup.begin().await.unwrap();
    sqlx::query("SELECT id FROM public.users WHERE id=$1 FOR UPDATE")
        .bind(raced.id)
        .execute(&mut *gate)
        .await
        .unwrap();
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *gate)
        .await
        .unwrap();
    let mut tasks = Vec::new();
    for _ in 0..2 {
        let app = app.clone();
        let token = owner.token.clone();
        let path = path.clone();
        let body = body.clone();
        tasks.push(tokio::spawn(async move {
            s02_request(&app, "POST", &path, &token, Some(body)).await
        }));
    }
    tokio::time::timeout(std::time::Duration::from_secs(2),async{loop{let count:i64=sqlx::query_scalar("SELECT count(*) FROM pg_stat_activity WHERE usename=$1 AND cardinality(pg_blocking_pids(pid))>0").bind(std::env::var("AUTH_CLOSURE_RUNTIME_ROLE").unwrap()).fetch_one(&pools.setup).await.unwrap();if count>=2{break;}tokio::time::sleep(std::time::Duration::from_millis(10)).await;}}).await.expect("both proof consumers reached controlled waits");
    wait_for_blocker(&pools.setup, pid).await;
    gate.rollback().await.unwrap();
    let mut winners = 0;
    for task in tasks {
        let (status, result) = task.await.unwrap();
        if status == StatusCode::OK {
            winners += 1;
        } else {
            assert_eq!(status, StatusCode::CONFLICT);
            assert_eq!(result["error"]["code"], "ADMIN_STATE_CONFLICT");
        }
    }
    assert_eq!(winners, 1);
    assert!(s02_proof_state(&pools.setup, &proof).await.0);
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM public.administrative_audit_events WHERE event_id=$1",
    )
    .bind(Uuid::parse_str(proof["proof_id"].as_str().unwrap()).unwrap())
    .fetch_one(&pools.setup)
    .await
    .unwrap();
    assert_eq!(count, 1);
}

async fn s03_wait_marker(pool: &PgPool) {
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        loop {
            let reached: bool = sqlx::query_scalar("SELECT is_called FROM public.s03_wait_marker")
                .fetch_one(pool)
                .await
                .unwrap();
            if reached {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("controlled audit reached marker");
}

async fn s03_phase_checks(
    pools: &auth_closure::TestPools,
    secret: &[u8],
    encrypted: &str,
    hash: &str,
) {
    let app = s02_app(&pools.runtime);
    for phase in ["proof", "actor", "selected"] {
        let selected = actor(&pools.setup, "user", encrypted, hash).await;
        let _raw = s03_refresh_fixture(&pools.setup, selected.session).await;
        let acting = actor(&pools.setup, "admin", encrypted, hash).await;
        let proof = s03_confirm(
            &pools.runtime,
            &acting,
            &selected,
            "user",
            "active",
            "revoke_session",
            Some(selected.session),
            secret,
        )
        .await;
        let id = Uuid::parse_str(proof["proof_id"].as_str().unwrap()).unwrap();
        let role = std::env::var("AUTH_CLOSURE_RUNTIME_ROLE").unwrap();
        assert!(role.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'));
        let sql=format!("CREATE SEQUENCE public.s03_wait_marker; GRANT USAGE ON SEQUENCE public.s03_wait_marker TO {role}; CREATE FUNCTION public.s03_wait_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.event_id='{id}'::uuid THEN PERFORM nextval('public.s03_wait_marker'); PERFORM pg_advisory_xact_lock(46214095503); END IF; RETURN NEW; END $$; CREATE TRIGGER s03_wait_audit AFTER INSERT ON public.administrative_audit_events FOR EACH ROW EXECUTE FUNCTION public.s03_wait_audit();");
        sqlx::raw_sql(&sql).execute(&pools.setup).await.unwrap();
        let mut gate = pools.setup.begin().await.unwrap();
        sqlx::query("SELECT pg_advisory_xact_lock(46214095503)")
            .execute(&mut *gate)
            .await
            .unwrap();
        match phase {
            "proof" => {
                sqlx::query("WITH t AS (SELECT clock_timestamp()+interval '1500 milliseconds' expiry) UPDATE public.administrative_action_proofs SET expires_at=t.expiry,confirmed_at=t.expiry-interval '5 minutes',primary_verified_at=t.expiry-interval '5 minutes',totp_verified_at=t.expiry-interval '5 minutes' FROM t WHERE id=$1").bind(id).execute(&pools.setup).await.unwrap();
            }
            "actor" => {
                sqlx::query("UPDATE public.sessions SET expires_at=clock_timestamp()+interval '1500 milliseconds' WHERE id=$1").bind(acting.session).execute(&pools.setup).await.unwrap();
            }
            _ => {
                sqlx::query("UPDATE public.sessions SET expires_at=clock_timestamp()+interval '1500 milliseconds' WHERE id=$1").bind(selected.session).execute(&pools.setup).await.unwrap();
            }
        }
        let path = format!(
            "/admin/users/{}/sessions/{}/revoke",
            selected.id, selected.session
        );
        let body = s03_mutation(&selected, "user", "active", &proof);
        let clone = app.clone();
        let token = acting.token.clone();
        let pending =
            tokio::spawn(
                async move { s02_request(&clone, "POST", &path, &token, Some(body)).await },
            );
        s03_wait_marker(&pools.setup).await;
        let wait_id = if phase == "actor" {
            acting.session
        } else {
            selected.session
        };
        tokio::time::timeout(std::time::Duration::from_secs(3),async{loop{
            let expired:bool=if phase=="proof"{sqlx::query_scalar("SELECT expires_at<=clock_timestamp() FROM public.administrative_action_proofs WHERE id=$1").bind(id).fetch_one(&pools.setup).await.unwrap()}else{sqlx::query_scalar("SELECT expires_at<=clock_timestamp() FROM public.sessions WHERE id=$1").bind(wait_id).fetch_one(&pools.setup).await.unwrap()};
            if expired{break;}tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }}).await.expect("database expiry observed under audit gate");
        gate.rollback().await.unwrap();
        let (status, result) = pending.await.unwrap();
        if phase == "selected" {
            assert_eq!(
                status,
                StatusCode::OK,
                "post-effect selected expiry: {}",
                result["error"]["code"]
            );
            assert!(s02_proof_state(&pools.setup, &proof).await.0);
            let live:i64=sqlx::query_scalar("SELECT count(*) FROM public.refresh_tokens WHERE session_id=$1 AND revoked_at IS NULL").bind(selected.session).fetch_one(&pools.setup).await.unwrap();
            assert_eq!(live, 0);
            let witness:(bool,i64)=sqlx::query_as("SELECT s.revoked_at IS NOT NULL,(SELECT count(*) FROM public.administrative_audit_events e JOIN public.administrative_action_proofs p ON p.id=e.event_id WHERE e.event_id=$2 AND p.consumed_at IS NOT NULL AND e.target_user_id=$3 AND e.target_session_id=s.id AND e.action='sessions_revoked' AND e.outcome='success' AND e.before_session_state='live' AND e.after_session_state='revoked') FROM public.sessions s WHERE s.id=$1").bind(selected.session).bind(id).bind(selected.id).fetch_one(&pools.setup).await.unwrap();
            assert_eq!(witness, (true, 1));
        } else {
            assert_eq!(
                status,
                if phase == "proof" {
                    StatusCode::GONE
                } else {
                    StatusCode::UNAUTHORIZED
                }
            );
            s03_assert_rollback(&pools.setup, &selected, &proof).await;
        }
        sqlx::raw_sql("DROP TRIGGER s03_wait_audit ON public.administrative_audit_events; DROP FUNCTION public.s03_wait_audit(); DROP SEQUENCE public.s03_wait_marker;").execute(&pools.setup).await.unwrap();
    }
}

async fn s03_preeffect_races(
    pools: &auth_closure::TestPools,
    secret: &[u8],
    encrypted: &str,
    hash: &str,
) {
    for race in ["state", "scope", "actor", "session", "selector", "proof"] {
        let who = actor(&pools.setup, "admin", encrypted, hash).await;
        let target = actor(&pools.setup, "user", encrypted, hash).await;
        let selected = matches!(race, "selector" | "scope");
        let action = if selected {
            "revoke_session"
        } else {
            "suspend_account"
        };
        let proof = s03_confirm(
            &pools.runtime,
            &who,
            &target,
            "user",
            "active",
            action,
            selected.then_some(target.session),
            secret,
        )
        .await;
        let id = Uuid::parse_str(proof["proof_id"].as_str().unwrap()).unwrap();
        let app = s02_app(&pools.runtime);
        let mut gate = pools.setup.begin().await.unwrap();
        sqlx::query("SELECT id FROM public.users WHERE id=ANY($1) ORDER BY id FOR UPDATE")
            .bind(vec![who.id, target.id])
            .execute(&mut *gate)
            .await
            .unwrap();
        let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *gate)
            .await
            .unwrap();
        let path = if selected {
            format!(
                "/admin/users/{}/sessions/{}/revoke",
                target.id, target.session
            )
        } else {
            format!("/admin/users/{}/suspend", target.id)
        };
        let body = s03_mutation(&target, "user", "active", &proof);
        let token = who.token.clone();
        let pending =
            tokio::spawn(async move { s02_request(&app, "POST", &path, &token, Some(body)).await });
        wait_for_blocker(&pools.setup, pid).await;
        match race {
            "state" => {
                sqlx::query("UPDATE public.users SET status='disabled' WHERE id=$1")
                    .bind(target.id)
                    .execute(&mut *gate)
                    .await
                    .unwrap();
            }
            "scope" => {
                sqlx::query("UPDATE public.users SET role='admin' WHERE id=$1")
                    .bind(target.id)
                    .execute(&mut *gate)
                    .await
                    .unwrap();
            }
            "actor" => {
                sqlx::query("UPDATE public.users SET role='support' WHERE id=$1")
                    .bind(who.id)
                    .execute(&mut *gate)
                    .await
                    .unwrap();
            }
            "session" => {
                sqlx::query("UPDATE public.sessions SET revoked_at=clock_timestamp() WHERE id=$1")
                    .bind(who.session)
                    .execute(&mut *gate)
                    .await
                    .unwrap();
            }
            "selector" => {
                sqlx::query("UPDATE public.sessions SET expires_at=clock_timestamp()-interval '1 second' WHERE id=$1").bind(target.session).execute(&mut *gate).await.unwrap();
            }
            _ => {
                sqlx::query("WITH t AS (SELECT clock_timestamp()+interval '700 milliseconds' expiry) UPDATE public.administrative_action_proofs SET expires_at=t.expiry,confirmed_at=t.expiry-interval '5 minutes',primary_verified_at=t.expiry-interval '5 minutes',totp_verified_at=t.expiry-interval '5 minutes' FROM t WHERE id=$1").bind(id).execute(&pools.setup).await.unwrap();
                tokio::time::timeout(std::time::Duration::from_secs(2),async{loop{let expired:bool=sqlx::query_scalar("SELECT expires_at<=clock_timestamp() FROM public.administrative_action_proofs WHERE id=$1").bind(id).fetch_one(&pools.setup).await.unwrap();if expired{break;}tokio::time::sleep(std::time::Duration::from_millis(10)).await;}}).await.expect("proof expires while scope lock is held");
            }
        }
        gate.commit().await.unwrap();
        let (status, result) = pending.await.unwrap();
        match race {
            "state" => {
                assert_eq!(status, StatusCode::CONFLICT);
                assert_eq!(result["error"]["code"], "ADMIN_STATE_CONFLICT");
            }
            "session" => {
                assert_eq!(status, StatusCode::UNAUTHORIZED);
                assert_eq!(result["error"]["code"], "SESSION_REVOKED");
            }
            "proof" => {
                assert_eq!(status, StatusCode::GONE);
                assert_eq!(result["error"]["code"], "ADMIN_PROOF_EXPIRED");
            }
            "scope" => {
                assert_eq!(status, StatusCode::NOT_FOUND);
                assert_eq!(result["error"]["code"], "ADMIN_TARGET_NOT_FOUND");
            }
            "actor" | "selector" => {
                assert_eq!(status, StatusCode::FORBIDDEN);
                assert_eq!(result["error"]["code"], "ADMIN_FORBIDDEN");
            }
            _ => unreachable!(),
        }

        if race == "scope" {
            for selector in [target.session, who.session, Uuid::new_v4()] {
                let app = s02_app(&pools.runtime);
                let (status, denied) = s02_request(
                    &app,
                    "POST",
                    &format!("/admin/users/{}/sessions/{selector}/revoke", target.id),
                    &who.token,
                    Some(s03_mutation(&target, "user", "active", &proof)),
                )
                .await;
                assert_eq!(status, StatusCode::NOT_FOUND);
                assert_eq!(denied["error"]["code"], "ADMIN_TARGET_NOT_FOUND");
            }
        }
        let protected:(bool,i64,String,bool)=sqlx::query_as("SELECT p.consumed_at IS NOT NULL,(SELECT count(*) FROM public.administrative_audit_events WHERE event_id=p.id),u.status,(SELECT revoked_at IS NULL FROM public.sessions WHERE id=$3) FROM public.administrative_action_proofs p CROSS JOIN public.users u WHERE p.id=$1 AND u.id=$2").bind(id).bind(target.id).bind(target.session).fetch_one(&pools.setup).await.unwrap();
        assert_eq!(
            protected,
            (
                false,
                0,
                if race == "state" {
                    "disabled"
                } else {
                    "active"
                }
                .into(),
                true
            )
        );
    }
}

#[path = "support/b02a_lifecycle.rs"]
mod b02a_lifecycle;

#[path = "support/b02b_lifecycle.rs"]
mod b02b_lifecycle;
