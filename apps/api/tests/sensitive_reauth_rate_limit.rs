//! Focused regression coverage for sensitive 2FA route-level IP budgets.
//!
//! These tests drive the real `build_app` router, but deliberately omit a
//! Bearer token. A 401 is the sentinel that the request passed the Governor
//! and reached the AuthServer handler; a 429 proves that the route-level
//! Governor rejected it before authentication/handler execution. No database
//! connection is opened and no user state is mutated.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering};

use api::common::email::DynEmailSender;
use api::config::AppConfig;
use api::{build_app, AppState};
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{header, Request, StatusCode};
use axum::Router;
use serde_json::{json, Value};
use sqlx::postgres::PgPoolOptions;
use tower::ServiceExt;

static NEXT_IP_OCTET: AtomicU32 = AtomicU32::new(40);

fn next_addr() -> SocketAddr {
    let octet = NEXT_IP_OCTET.fetch_add(1, Ordering::SeqCst) as u8;
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 42, 0, octet)), 43000)
}

fn test_app() -> Router {
    let config = AppConfig {
        email_provider: "log".to_string(),
        email_from: "no-reply@example.com".to_string(),
        turnstile_enabled: false,
        ..AppConfig::default()
    };
    let sender = DynEmailSender::from_config(&config).expect("log sender");
    let pool = PgPoolOptions::new()
        .connect_lazy(&config.database_url)
        .expect("lazy test pool");

    build_app(AppState::new(
        config,
        pool,
        None,
        reqwest::Client::new(),
        sender,
    ))
}

async fn post(app: &Router, uri: &str, addr: SocketAddr, body: Value) -> (StatusCode, Value) {
    let mut request = Request::builder()
        .method("POST")
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::to_vec(&body).expect("serialize body"),
        ))
        .expect("build request");
    request.extensions_mut().insert(ConnectInfo(addr));

    let response = app.clone().oneshot(request).await.expect("router response");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("read response body");
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, body)
}

fn assert_handler_reached(status: StatusCode, body: &Value, context: &str) {
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "{context}: expected handler 401, got {status}: {body}"
    );
}

fn assert_route_limited(status: StatusCode, body: &Value, context: &str) {
    assert_eq!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "{context}: expected route 429, got {status}: {body}"
    );
    assert_eq!(
        body["error"]["code"], "rate_limited",
        "{context}: expected AuthServer rate_limited code, got {body}"
    );
}

#[tokio::test]
async fn two_immediate_sensitive_workflows_cross_routes_without_shared_ip_block() {
    let app = test_app();
    let addr = next_addr();

    for action in ["disable_two_factor", "regenerate_recovery_codes"] {
        let (status, body) = post(
            &app,
            "/auth/2fa/sensitive/start",
            addr,
            json!({ "action": action }),
        )
        .await;
        assert_handler_reached(status, &body, "start");

        let (status, body) = post(
            &app,
            "/auth/2fa/sensitive/password",
            addr,
            json!({
                "challenge_id": "00000000-0000-0000-0000-000000000000",
                "password": "not-used-by-this-sentinel"
            }),
        )
        .await;
        assert_handler_reached(status, &body, "password");

        let (status, body) = post(
            &app,
            "/auth/2fa/sensitive/finalize",
            addr,
            json!({
                "challenge_id": "00000000-0000-0000-0000-000000000000",
                "code": "000000"
            }),
        )
        .await;
        assert_handler_reached(status, &body, "finalize");
    }
}

#[tokio::test]
async fn lifecycle_routes_do_not_consume_password_or_factor_ip_budgets() {
    let app = test_app();
    let addr = next_addr();

    for _ in 0..6 {
        let (status, body) = post(
            &app,
            "/auth/2fa/sensitive/start",
            addr,
            json!({ "action": "disable_two_factor" }),
        )
        .await;
        assert_handler_reached(status, &body, "start lifecycle request");
    }
    for _ in 0..6 {
        let (status, body) = post(
            &app,
            "/auth/2fa/sensitive/cancel",
            addr,
            json!({ "challenge_id": "00000000-0000-0000-0000-000000000000" }),
        )
        .await;
        assert_handler_reached(status, &body, "cancel lifecycle request");
    }

    for _ in 0..5 {
        let (status, body) = post(
            &app,
            "/auth/2fa/sensitive/password",
            addr,
            json!({
                "challenge_id": "00000000-0000-0000-0000-000000000000",
                "password": "not-used-by-this-sentinel"
            }),
        )
        .await;
        assert_handler_reached(status, &body, "password after lifecycle");
    }
    let (status, body) = post(
        &app,
        "/auth/2fa/sensitive/password",
        addr,
        json!({
            "challenge_id": "00000000-0000-0000-0000-000000000000",
            "password": "not-used-by-this-sentinel"
        }),
    )
    .await;
    assert_route_limited(status, &body, "password sixth request");

    for _ in 0..5 {
        let (status, body) = post(
            &app,
            "/auth/2fa/sensitive/finalize",
            addr,
            json!({
                "challenge_id": "00000000-0000-0000-0000-000000000000",
                "code": "000000"
            }),
        )
        .await;
        assert_handler_reached(status, &body, "factor after lifecycle");
    }
    let (status, body) = post(
        &app,
        "/auth/2fa/sensitive/finalize",
        addr,
        json!({
            "challenge_id": "00000000-0000-0000-0000-000000000000",
            "code": "000000"
        }),
    )
    .await;
    assert_route_limited(status, &body, "factor sixth request");
}

#[tokio::test]
async fn password_and_finalize_ip_budgets_are_independent_and_each_keeps_five_burst() {
    let app = test_app();
    let addr = next_addr();

    for _ in 0..5 {
        let (status, body) = post(
            &app,
            "/auth/2fa/sensitive/password",
            addr,
            json!({
                "challenge_id": "00000000-0000-0000-0000-000000000000",
                "password": "not-used-by-this-sentinel"
            }),
        )
        .await;
        assert_handler_reached(status, &body, "password burst");
    }

    // A full password budget must not block the first factor request.
    let (status, body) = post(
        &app,
        "/auth/2fa/sensitive/finalize",
        addr,
        json!({
            "challenge_id": "00000000-0000-0000-0000-000000000000",
            "code": "000000"
        }),
    )
    .await;
    assert_handler_reached(status, &body, "factor after password burst");

    // Four more factor requests make five in the independent factor bucket.
    for _ in 0..4 {
        let (status, body) = post(
            &app,
            "/auth/2fa/sensitive/finalize",
            addr,
            json!({
                "challenge_id": "00000000-0000-0000-0000-000000000000",
                "code": "000000"
            }),
        )
        .await;
        assert_handler_reached(status, &body, "factor burst");
    }
    let (status, body) = post(
        &app,
        "/auth/2fa/sensitive/finalize",
        addr,
        json!({
            "challenge_id": "00000000-0000-0000-0000-000000000000",
            "code": "000000"
        }),
    )
    .await;
    assert_route_limited(status, &body, "factor sixth request");

    // The factor burst must not make the password route return early.
    let (status, body) = post(
        &app,
        "/auth/2fa/sensitive/password",
        addr,
        json!({
            "challenge_id": "00000000-0000-0000-0000-000000000000",
            "password": "not-used-by-this-sentinel"
        }),
    )
    .await;
    assert_route_limited(status, &body, "password sixth request");
}

#[tokio::test]
async fn finalize_requests_do_not_consume_password_ip_budget() {
    let app = test_app();
    let addr = next_addr();

    for _ in 0..5 {
        let (status, body) = post(
            &app,
            "/auth/2fa/sensitive/finalize",
            addr,
            json!({
                "challenge_id": "00000000-0000-0000-0000-000000000000",
                "code": "000000"
            }),
        )
        .await;
        assert_handler_reached(status, &body, "factor burst before password");
    }

    // A full factor budget must not block the first password request.
    let (status, body) = post(
        &app,
        "/auth/2fa/sensitive/password",
        addr,
        json!({
            "challenge_id": "00000000-0000-0000-0000-000000000000",
            "password": "not-used-by-this-sentinel"
        }),
    )
    .await;
    assert_handler_reached(status, &body, "password after factor burst");

    for _ in 0..4 {
        let (status, body) = post(
            &app,
            "/auth/2fa/sensitive/password",
            addr,
            json!({
                "challenge_id": "00000000-0000-0000-0000-000000000000",
                "password": "not-used-by-this-sentinel"
            }),
        )
        .await;
        assert_handler_reached(status, &body, "password burst after factor");
    }
    let (status, body) = post(
        &app,
        "/auth/2fa/sensitive/password",
        addr,
        json!({
            "challenge_id": "00000000-0000-0000-0000-000000000000",
            "password": "not-used-by-this-sentinel"
        }),
    )
    .await;
    assert_route_limited(status, &body, "password sixth request after factor");
}
