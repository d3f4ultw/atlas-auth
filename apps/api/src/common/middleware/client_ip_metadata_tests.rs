#![cfg(test)]

use std::net::SocketAddr;

use axum::{
    body::{to_bytes, Body},
    extract::ConnectInfo,
    http::{HeaderMap, Request, StatusCode},
    middleware::from_fn_with_state,
    routing::get,
    Extension, Router,
};
use tower::ServiceExt;

use crate::{
    common::middleware::{attach_canonical_client_ip, CanonicalClientIp},
    config::{ClientIpConfig, IpCidr},
};

fn trusted_config() -> ClientIpConfig {
    ClientIpConfig::trusted_header(vec![
        IpCidr::parse("10.0.0.0/8").expect("test CIDR must parse")
    ])
}

fn request(peer: &str, client_ip: &str) -> Request<Body> {
    let mut request = Request::new(Body::empty());
    request.extensions_mut().insert(ConnectInfo(
        peer.parse::<SocketAddr>().expect("test peer must parse"),
    ));
    request.headers_mut().insert(
        "x-auth-client-ip",
        client_ip.parse().expect("test client IP must parse"),
    );
    request
}

#[test]
fn real_client_ip_formats_for_metadata_adapters() {
    assert_eq!(
        CanonicalClientIp::new("192.0.2.7".parse().expect("IPv4")).to_string(),
        "192.0.2.7"
    );
    assert_eq!(
        CanonicalClientIp::new("2001:db8::7".parse().expect("IPv6")).to_string(),
        "2001:db8::7"
    );
}

#[tokio::test]
async fn real_client_ip_metadata_consumers_receive_the_canonical_ipv4_and_ipv6() {
    let app = Router::new()
        .route(
            "/",
            get(
                |Extension(client_ip): Extension<CanonicalClientIp>, headers: HeaderMap| async move {
                    let ip = client_ip.to_string();
                    axum::Json(serde_json::json!({
                        "session_ip": ip.clone(),
                        "audit_ip": ip.clone(),
                        "oauth_ip": ip.clone(),
                        "turnstile_remoteip": ip,
                        "user_agent": headers
                            .get("user-agent")
                            .and_then(|value| value.to_str().ok()),
                    }))
                },
            ),
        )
        .layer(from_fn_with_state(
            trusted_config(),
            attach_canonical_client_ip,
        ));

    let mut ipv4_request = request("10.1.2.3:4000", "192.0.2.7");
    ipv4_request.headers_mut().insert(
        "user-agent",
        "metadata-test/1.0".parse().expect("user-agent"),
    );
    let ipv4_response = app
        .clone()
        .oneshot(ipv4_request)
        .await
        .expect("IPv4 metadata response");
    let ipv4_body = to_bytes(ipv4_response.into_body(), 1024)
        .await
        .expect("read IPv4 metadata response");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&ipv4_body).expect("IPv4 metadata JSON"),
        serde_json::json!({
            "session_ip": "192.0.2.7",
            "audit_ip": "192.0.2.7",
            "oauth_ip": "192.0.2.7",
            "turnstile_remoteip": "192.0.2.7",
            "user_agent": "metadata-test/1.0",
        })
    );

    let ipv6_response = app
        .oneshot(request("10.1.2.3:4000", "2001:db8::7"))
        .await
        .expect("IPv6 metadata response");
    let ipv6_body = to_bytes(ipv6_response.into_body(), 1024)
        .await
        .expect("read IPv6 metadata response");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&ipv6_body).expect("IPv6 metadata JSON"),
        serde_json::json!({
            "session_ip": "2001:db8::7",
            "audit_ip": "2001:db8::7",
            "oauth_ip": "2001:db8::7",
            "turnstile_remoteip": "2001:db8::7",
            "user_agent": null,
        })
    );
}

#[tokio::test]
async fn real_client_ip_metadata_consumers_never_receive_a_forged_value_from_an_untrusted_peer() {
    let app = Router::new()
        .route(
            "/",
            get(
                |Extension(_client_ip): Extension<CanonicalClientIp>| async {
                    "metadata handler must not run"
                },
            ),
        )
        .layer(from_fn_with_state(
            trusted_config(),
            attach_canonical_client_ip,
        ));
    let response = app
        .oneshot(request("192.0.2.4:4000", "198.51.100.8"))
        .await
        .expect("untrusted metadata response");

    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        response
            .headers()
            .get(axum::http::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("application/json")
    );
    let body = to_bytes(response.into_body(), 1024)
        .await
        .expect("read untrusted metadata response");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&body).expect("untrusted metadata error JSON"),
        serde_json::json!({
            "error": {
                "code": "internal",
                "message": "An internal error occurred",
            }
        })
    );
}
