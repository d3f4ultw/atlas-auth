#![cfg(test)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use axum::{
    body::{to_bytes, Body},
    extract::ConnectInfo,
    http::{Request, StatusCode},
    middleware::from_fn_with_state,
    routing::get,
    Extension, Router,
};
use tower::ServiceExt;

use crate::{
    common::middleware::{
        attach_canonical_client_ip, make_governor_layer, resolve_client_ip, CanonicalClientIp,
        ClientIpResolutionError,
    },
    config::{AppConfig, ClientIpConfig, ClientIpMode, IpCidr},
};

use crate::common::email::DynEmailSender;
use crate::{build_app, AppState};

fn trusted_config() -> ClientIpConfig {
    ClientIpConfig::trusted_header(vec![
        IpCidr::parse("10.0.0.0/8").expect("test CIDR must parse"),
        IpCidr::parse("2001:db8:ffff::/48").expect("test CIDR must parse"),
    ])
}

fn request(peer: &str, headers: &[&str]) -> Request<Body> {
    let mut request = Request::new(Body::empty());
    request.extensions_mut().insert(ConnectInfo(
        peer.parse::<SocketAddr>().expect("test peer must parse"),
    ));
    for value in headers {
        request.headers_mut().append(
            "x-auth-client-ip",
            value.parse().expect("test header must parse"),
        );
    }
    request
}

fn request_for_user(peer: &str, client_ip: &str, user: &str) -> Request<Body> {
    let mut request = request(peer, &[client_ip]);
    request.headers_mut().insert(
        "authorization",
        format!("Bearer {user}")
            .parse()
            .expect("authorization must parse"),
    );
    request
}

#[test]
fn real_client_ip_trusted_header_accepts_native_and_mapped_addresses() {
    let config = trusted_config();

    assert_eq!(
        resolve_client_ip(&request("10.1.2.3:4000", &["192.0.2.7"]), &config)
            .expect("trusted IPv4 header"),
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7))
    );
    assert_eq!(
        resolve_client_ip(&request("10.1.2.3:4000", &["2001:db8::7"]), &config)
            .expect("trusted IPv6 header"),
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 7))
    );
    assert_eq!(
        resolve_client_ip(&request("10.1.2.3:4000", &["::ffff:192.0.2.7"]), &config)
            .expect("trusted mapped header"),
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7))
    );
}

#[test]
fn real_client_ip_trusted_header_requires_one_usable_value_from_a_trusted_cidr() {
    let config = trusted_config();
    let invalid_headers = [
        vec![],
        vec![" 192.0.2.7"],
        vec!["192.0.2.7 "],
        vec!["192.0.2.7,198.51.100.8"],
        vec!["not-an-ip"],
        vec!["0.0.0.0"],
        vec!["::"],
        vec!["::ffff:0.0.0.0"],
        vec!["192.0.2.7", "198.51.100.8"],
    ];

    for headers in invalid_headers {
        assert!(
            resolve_client_ip(&request("10.1.2.3:4000", &headers), &config).is_err(),
            "unexpectedly accepted headers {headers:?}"
        );
    }
    assert!(resolve_client_ip(&request("192.0.2.4:4000", &["192.0.2.7"]), &config).is_err());
    assert!(resolve_client_ip(&request("10.1.2.3:4000", &["192.0.2.7"]), &config).is_ok());
}

#[test]
fn real_client_ip_local_development_explicitly_falls_back_to_the_direct_peer_only() {
    let config = ClientIpConfig::local_development();
    let resolved = resolve_client_ip(&request("192.0.2.4:4000", &["198.51.100.7"]), &config)
        .expect("explicit development fallback");

    assert_eq!(resolved, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 4)));
    assert_eq!(config.mode, ClientIpMode::LocalDevelopment);
    assert!(ClientIpConfig::from_env_values("local-development", "", "staging").is_err());
    assert!(ClientIpConfig::from_env_values("local-development", "", "production").is_err());
}

#[test]
fn real_client_ip_trusted_mode_fails_closed_for_staging_and_production() {
    for environment in ["staging", "production"] {
        let config = ClientIpConfig::from_env_values("trusted-header", "10.0.0.0/8", environment)
            .expect("trusted-header mode is valid with a CIDR");
        assert_eq!(
            resolve_client_ip(&request("10.1.2.3:4000", &[]), &config),
            Err(ClientIpResolutionError::MissingHeader)
        );
        assert!(ClientIpConfig::from_env_values("trusted-header", "", environment).is_err());
    }
}

#[test]
fn real_client_ip_requires_a_direct_connect_info_peer() {
    let request = Request::new(Body::empty());
    assert_eq!(
        resolve_client_ip(&request, &trusted_config()),
        Err(ClientIpResolutionError::MissingPeer)
    );
}

#[tokio::test]
async fn real_client_ip_middleware_exposes_the_canonical_ip_to_downstream_handlers() {
    let app = Router::new()
        .route(
            "/",
            get(
                |Extension(client_ip): Extension<CanonicalClientIp>| async move {
                    client_ip.ip().to_string()
                },
            ),
        )
        .layer(from_fn_with_state(
            trusted_config(),
            attach_canonical_client_ip,
        ));
    let response = app
        .oneshot(request("10.1.2.3:4000", &["::ffff:192.0.2.7"]))
        .await
        .expect("middleware response");

    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), 1024)
        .await
        .expect("read middleware response");
    assert_eq!(&body[..], b"192.0.2.7");
}

#[tokio::test]
async fn real_client_ip_middleware_rejects_untrusted_peers_generically() {
    let app = Router::new()
        .route("/", get(|| async { "must not run" }))
        .layer(from_fn_with_state(
            trusted_config(),
            attach_canonical_client_ip,
        ));
    let response = app
        .oneshot(request("192.0.2.4:4000", &["198.51.100.8"]))
        .await
        .expect("middleware response");

    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        response
            .headers()
            .get("content-type")
            .and_then(|value| value.to_str().ok()),
        Some("application/json")
    );
    let body = to_bytes(response.into_body(), 1024)
        .await
        .expect("read middleware response");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&body).expect("read JSON error response"),
        serde_json::json!({
            "error": { "code": "internal", "message": "An internal error occurred" }
        })
    );
}

#[tokio::test]
async fn real_client_ip_governor_uses_independent_ip_buckets_shared_across_users() {
    let app = Router::new()
        .route("/", get(|| async { "ok" }))
        .layer(make_governor_layer(2, 3600))
        .layer(from_fn_with_state(
            trusted_config(),
            attach_canonical_client_ip,
        ));

    let first_ip_user_a = || request_for_user("10.1.2.3:4000", "192.0.2.7", "user-a");
    let first_ip_user_b = || request_for_user("10.1.2.3:4000", "192.0.2.7", "user-b");
    let second_ip_user_a = || request_for_user("10.1.2.3:4000", "198.51.100.8", "user-a");
    let second_ip_user_b = || request_for_user("10.1.2.3:4000", "198.51.100.8", "user-b");
    assert_eq!(
        app.clone()
            .oneshot(first_ip_user_a())
            .await
            .expect("request")
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        app.clone()
            .oneshot(first_ip_user_b())
            .await
            .expect("request")
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        app.clone()
            .oneshot(second_ip_user_a())
            .await
            .expect("request")
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        app.clone()
            .oneshot(second_ip_user_b())
            .await
            .expect("request")
            .status(),
        StatusCode::OK
    );

    let response = app
        .oneshot(first_ip_user_a())
        .await
        .expect("rate-limited request");
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    let body = to_bytes(response.into_body(), 1024)
        .await
        .expect("read rate-limit response");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&body).expect("rate-limit JSON"),
        serde_json::json!({
            "error": { "code": "rate_limited", "message": "too many requests" }
        })
    );
}

// ── Router-boundary health-bypass test ─────────────────────────────────────

/// Proves that DB-free health routes (`/health`, `/api/health`, and
/// `/api/health/redis` with disabled Redis) bypass canonical-IP
/// enforcement, while a confirmed protected route
/// (`/auth/2fa/status`) stays fail-closed (HTTP 500) when no trusted
/// peer identity is available.
///
/// # Setup
/// - Production `AppConfig` with `trusted-header` mode trusting `10.0.0.0/8`.
/// - Lazy never-connected Postgres pool (no real connection opened).
/// - `redis: None`, `reqwest::Client::new()`, `DynEmailSender::Disabled`.
/// - Full `build_app(…)` router — no services, no live sockets, no DB.
///
/// # Assertions
/// All requests are built *without* `ConnectInfo` and *without* the
/// `X-Auth-Client-IP` header:
/// - `GET /health`        → 200 (liveness, DB-free)
/// - `GET /api/health`    → 200 (versioned alias, DB-free)
/// - `GET /api/health/redis` → 200 (Redis disabled)
/// - `GET /auth/2fa/status`  → 500 (canonical-IP resolution fails)
///
/// `/api/health/db` is intentionally NOT asserted — the lazy pool is
/// disconnected and a DB round-trip is not the canonical-IP proof.
#[tokio::test]
async fn health_routes_bypass_canonical_ip_while_protected_routes_stay_wrapped() {
    // ── Build a production-like AppState with trusted-header mode ────────

    let config = AppConfig {
        client_ip: ClientIpConfig::trusted_header(vec![
            IpCidr::parse("10.0.0.0/8").expect("test CIDR must parse")
        ]),
        ..AppConfig::default()
    };

    // Lazy pool — never opens a connection unless a handler touches it.
    // Health routes never touch the DB; the protected route is intercepted
    // by canonical-IP middleware before any handler runs.
    let pool = sqlx::PgPool::connect_lazy("postgres://localhost/nonexistent")
        .expect("lazy pool must parse the URL");

    let state = AppState::new(
        config,
        pool,
        None, // redis: None
        reqwest::Client::new(),
        DynEmailSender::Disabled,
    );

    let app = build_app(state);

    // ── Health routes bypass canonical-IP enforcement ────────────────────
    // These are merged OUTSIDE the `protected` router that carries
    // `attach_canonical_client_ip`, so they should succeed even with
    // no ConnectInfo and no X-Auth-Client-IP header.

    {
        let request = Request::builder()
            .method("GET")
            .uri("/health")
            .body(Body::empty())
            .expect("build /health request");
        let response = app.clone().oneshot(request).await.expect("oneshot /health");
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "/health must return 200 — DB-free liveness probe"
        );
    }

    {
        let request = Request::builder()
            .method("GET")
            .uri("/api/health")
            .body(Body::empty())
            .expect("build /api/health request");
        let response = app
            .clone()
            .oneshot(request)
            .await
            .expect("oneshot /api/health");
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "/api/health must return 200 — versioned liveness alias"
        );
    }

    {
        let request = Request::builder()
            .method("GET")
            .uri("/api/health/redis")
            .body(Body::empty())
            .expect("build /api/health/redis request");
        let response = app
            .clone()
            .oneshot(request)
            .await
            .expect("oneshot /api/health/redis");
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "/api/health/redis must return 200 — Redis is disabled"
        );
    }

    // ── Protected route stays fail-closed ─────────────────────────────────
    // `/auth/2fa/status` lives inside the `protected` router which IS
    // wrapped by `attach_canonical_client_ip`. Without ConnectInfo and
    // without the trusted client-IP header, resolution must fail → 500.

    {
        let request = Request::builder()
            .method("GET")
            .uri("/auth/2fa/status")
            .body(Body::empty())
            .expect("build /auth/2fa/status request");
        let response = app
            .oneshot(request)
            .await
            .expect("oneshot /auth/2fa/status");
        assert_eq!(
            response.status(),
            StatusCode::INTERNAL_SERVER_ERROR,
            "/auth/2fa/status must return 500 — canonical-IP resolution failed"
        );
    }
}
