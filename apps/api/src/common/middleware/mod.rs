//! Cross-cutting middleware for the application.
//!
//! Rate limiting uses in-process `tower_governor` keyed on the canonical client
//! IP attached by the request identity middleware.
//!
//! ## Limitations (documented)
//!
//! - In-process state resets on server restart.
//! - Does not work across multiple server instances.
//! - AuthServer accepts the internal `X-Auth-Client-IP` header only from a
//!   configured trusted BFF peer. Public proxy headers are never considered.
//! - Local direct-peer identity is available only in explicit development mode.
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
use tower_governor::{governor::GovernorConfigBuilder, GovernorError, GovernorLayer};

mod client_ip;

#[cfg(test)]
mod client_ip_tests;

#[cfg(test)]
mod client_ip_metadata_tests;

pub use client_ip::{
    attach_canonical_client_ip, resolve_client_ip, CanonicalClientIp, CanonicalIpKeyExtractor,
    ClientIpResolutionError,
};

/// Build a rate-limiting layer that returns 429 with JSON body on
/// `TooManyRequests`. Call `.layer(...)` on a `Router` to activate.
pub fn make_governor_layer(
    burst_size: u32,
    per_seconds: u64,
) -> GovernorLayer<CanonicalIpKeyExtractor, NoOpMiddleware, Body> {
    let mut builder = GovernorConfigBuilder::default();
    builder.per_second(per_seconds);
    builder.burst_size(burst_size);
    let config = Arc::new(
        builder
            .key_extractor(CanonicalIpKeyExtractor)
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
