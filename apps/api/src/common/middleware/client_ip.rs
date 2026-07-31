use std::{
    fmt,
    net::{IpAddr, SocketAddr},
};

use axum::{
    extract::{ConnectInfo, Request, State},
    middleware::Next,
    response::{IntoResponse, Response},
};
use tower_governor::{key_extractor::KeyExtractor, GovernorError};

use crate::config::{parse_canonical_ip, ClientIpConfig, ClientIpMode};

const AUTH_CLIENT_IP_HEADER: http::header::HeaderName =
    http::header::HeaderName::from_static("x-auth-client-ip");

/// Canonical client identity for downstream middleware and handlers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CanonicalClientIp(IpAddr);

impl CanonicalClientIp {
    /// Creates an extension from an already parsed canonical address.
    pub const fn new(ip: IpAddr) -> Self {
        Self(ip)
    }

    /// Returns the canonical address carried by this request extension.
    pub const fn ip(self) -> IpAddr {
        self.0
    }
}

impl fmt::Display for CanonicalClientIp {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

/// Errors are intentionally category-only so trust-boundary details cannot
/// leak through responses or logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientIpResolutionError {
    MissingPeer,
    InvalidPeer,
    UntrustedPeer,
    MissingHeader,
    MultipleHeaders,
    InvalidHeader,
}

/// Resolves one canonical client IP from the direct peer and configured policy.
pub fn resolve_client_ip<T>(
    request: &http::Request<T>,
    config: &ClientIpConfig,
) -> Result<IpAddr, ClientIpResolutionError> {
    let peer = direct_peer(request)?;

    match config.mode {
        ClientIpMode::LocalDevelopment => Ok(peer),
        ClientIpMode::TrustedHeader => {
            if !config.trusts_peer(peer) {
                return Err(ClientIpResolutionError::UntrustedPeer);
            }
            parse_header(request.headers())
        }
    }
}

/// Attaches the trusted canonical identity before route-local middleware runs.
pub async fn attach_canonical_client_ip(
    State(config): State<ClientIpConfig>,
    mut request: Request,
    next: Next,
) -> Response {
    match resolve_client_ip(&request, &config) {
        Ok(ip) => {
            request.extensions_mut().insert(CanonicalClientIp::new(ip));
            next.run(request).await
        }
        Err(_) => (
            http::StatusCode::INTERNAL_SERVER_ERROR,
            "internal server error",
        )
            .into_response(),
    }
}

/// Governor key extractor that accepts only the middleware-produced extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CanonicalIpKeyExtractor;

impl KeyExtractor for CanonicalIpKeyExtractor {
    type Key = IpAddr;

    fn extract<T>(&self, request: &http::Request<T>) -> Result<Self::Key, GovernorError> {
        request
            .extensions()
            .get::<CanonicalClientIp>()
            .map(|client_ip| client_ip.ip())
            .ok_or(GovernorError::UnableToExtractKey)
    }
}

fn direct_peer<T>(request: &http::Request<T>) -> Result<IpAddr, ClientIpResolutionError> {
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .ok_or(ClientIpResolutionError::MissingPeer)?
        .0
        .ip();
    parse_canonical_ip(&peer.to_string()).map_err(|_| ClientIpResolutionError::InvalidPeer)
}

fn parse_header(headers: &http::HeaderMap) -> Result<IpAddr, ClientIpResolutionError> {
    let mut values = headers.get_all(AUTH_CLIENT_IP_HEADER).iter();
    let value = values
        .next()
        .ok_or(ClientIpResolutionError::MissingHeader)?;
    if values.next().is_some() {
        return Err(ClientIpResolutionError::MultipleHeaders);
    }
    let raw = value
        .to_str()
        .map_err(|_| ClientIpResolutionError::InvalidHeader)?;
    parse_canonical_ip(raw).map_err(|_| ClientIpResolutionError::InvalidHeader)
}
