//! Cross-cutting middleware for the application.
//!
//! Rate limiting uses in-process `tower_governor` keyed on the direct TCP
//! socket address (from `ConnectInfo<SocketAddr>`).
//!
//! ## Limitations (documented)
//!
//! - In-process state resets on server restart.
//! - Does not work across multiple server instances.
//! - IP is the direct TCP socket address — `X-Forwarded-For` is NOT parsed.
//!   When deployed behind a reverse proxy, the proxy IP is used, not the
//!   client IP. Proxy-awareness requires a future enhancement
//!   (e.g. Redis-backed rate limiter or reverse-proxy-level limiting).
//! - These limitations are acceptable for single-instance deployments and
//!   can be addressed by upgrading to a Redis-backed rate limiter or using
//!   a reverse proxy for rate limiting.

use std::sync::Arc;

use axum::{
    body::Body,
    http::{Response, StatusCode},
};
use governor::middleware::NoOpMiddleware;
use serde_json::json;
use tower_governor::{
    governor::GovernorConfigBuilder, key_extractor::PeerIpKeyExtractor, GovernorError,
    GovernorLayer,
};

/// Build a rate-limiting layer that returns 429 with JSON body on
/// `TooManyRequests`. Call `.layer(...)` on a `Router` to activate.
pub fn make_governor_layer(
    burst_size: u32,
    per_seconds: u64,
) -> GovernorLayer<PeerIpKeyExtractor, NoOpMiddleware, Body> {
    let config = Arc::new(
        GovernorConfigBuilder::default()
            .per_second(per_seconds)
            .burst_size(burst_size)
            .finish()
            .expect("governor config must be valid"),
    );

    GovernorLayer::new(config).error_handler(|error: GovernorError| -> Response<Body> {
        match error {
            GovernorError::TooManyRequests { .. } => {
                let body = json!({
                    "error": {
                        "code": "rate_limited",
                        "message": "too many requests",
                    }
                });
                let mut resp =
                    Response::new(Body::from(serde_json::to_vec(&body).unwrap_or_default()));
                *resp.status_mut() = StatusCode::TOO_MANY_REQUESTS;
                resp.headers_mut()
                    .insert("content-type", "application/json".parse().unwrap());
                resp
            }
            GovernorError::UnableToExtractKey => {
                tracing::error!("rate limiter unable to extract peer IP key");
                let mut resp = Response::new(Body::from("internal server error"));
                *resp.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
                resp
            }
            GovernorError::Other { msg, .. } => {
                tracing::error!(?msg, "rate limiter internal error");
                let mut resp = Response::new(Body::from("internal server error"));
                *resp.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
                resp
            }
        }
    })
}
