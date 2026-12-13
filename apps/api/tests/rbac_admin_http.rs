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
use sqlx::PgPool;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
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
    for path in [
        "/admin/confirmations",
        "/admin/operations/{operation_id}",
        "/admin/users/{user_id}/role",
        "/admin/users/{user_id}/manageable-sessions",
    ] {
        assert!(
            schema["paths"].get(path).is_none(),
            "future route documented: {path}"
        );
    }
    assert_eq!(
        schema["components"]["schemas"]["AdminContext"]["properties"]["available_operations"]
            ["maxItems"],
        0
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
        .unwrap()["maxItems"],
        0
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
    for path in [
        "/admin/confirmations",
        "/admin/operations/00000000-0000-0000-0000-000000000001",
        "/admin/users/00000000-0000-0000-0000-000000000001/role",
        "/admin/users/00000000-0000-0000-0000-000000000001/manageable-sessions",
    ] {
        let mut request = Request::builder()
            .method("GET")
            .uri(path)
            .body(Body::empty())
            .unwrap();
        request.extensions_mut().insert(ConnectInfo(test_addr()));
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(
            response.status(),
            StatusCode::NOT_FOUND,
            "future route is absent: {path}"
        );
        assert_eq!(response.headers()["cache-control"], "private, no-store");
    }
    for (method, path) in [
        ("POST", "/admin/confirmations"),
        ("PATCH", "/admin/users/00000000-0000-0000-0000-000000000001/role"),
        ("POST", "/admin/users/00000000-0000-0000-0000-000000000001/suspend"),
        ("POST", "/admin/users/00000000-0000-0000-0000-000000000001/disable"),
        ("POST", "/admin/users/00000000-0000-0000-0000-000000000001/reactivate"),
        ("POST", "/admin/users/00000000-0000-0000-0000-000000000001/password-recovery"),
        ("POST", "/admin/users/00000000-0000-0000-0000-000000000001/email-verification"),
        ("POST", "/admin/users/00000000-0000-0000-0000-000000000001/sessions/00000000-0000-0000-0000-000000000002/revoke"),
    ] {
        let mut req = Request::builder().method(method).uri(path).body(Body::empty()).unwrap();
        req.extensions_mut().insert(ConnectInfo(test_addr()));
        let response = app.clone().oneshot(req).await.unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "future mutation route must be absent: {path}");
        assert_eq!(response.headers()["cache-control"], "private, no-store");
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
        assert_eq!(data["available_operations"], serde_json::json!([]));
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
        .max_connections(1)
        .acquire_timeout(std::time::Duration::from_secs(5))
        .after_connect(|connection, _| Box::pin(async move {
            sqlx::query("SELECT pg_catalog.set_config('statement_timeout','10s',false), pg_catalog.set_config('lock_timeout','3s',false)")
                .execute(&mut *connection).await?;
            Ok(())
        }))
        .connect(&url).await.unwrap_or_else(|_| panic!("isolated single runtime connection unavailable"));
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

    // A fresh one-connection pool guarantees these are statements prepared by the HTTP request above
    let mut connection = runtime.acquire().await.unwrap();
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
    let f = c02_fixture().await;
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
    f.runtime.close().await;
    }).await.expect("bounded C02 scenario exceeded its deadline");
}

#[tokio::test]
#[ignore = "requires explicitly authorized isolated PostgreSQL identities and database"]
async fn s01_zzz_c02_split_statement_negative_control() {
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        use sqlx::Acquire;
        let f = c02_fixture().await;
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
        f.runtime.close().await;
    })
    .await
    .expect("bounded C02 scenario exceeded its deadline");
}
