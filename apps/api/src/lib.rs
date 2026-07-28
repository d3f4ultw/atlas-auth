//! Library crate for the `advanced-auth-api` backend.
//!
//! `main.rs` is intentionally thin: it loads configuration, builds an
//! [`AppState`], and hands it to [`build_app`]. All routing, middleware,
//! and cross-cutting concerns live in this file (or its submodules) so
//! integration tests can spin up the router without booting Tokio.

pub mod common;
pub mod config;
pub mod db;
pub mod modules;

use axum::{extract::DefaultBodyLimit, Router};
use sqlx::PgPool;
use tower_http::{cors::AllowOrigin, trace::TraceLayer};

use crate::common::email::DynEmailSender;
use crate::common::middleware;
use crate::common::redis::RedisClient;
use crate::config::AppConfig;

/// Application state shared with every Axum handler via
/// `axum::extract::State<AppState>`.
///
/// Phase 2 added the `sqlx::PgPool` alongside the existing `AppConfig`.
/// Phase 4 added `jwt_access_secret`.
/// Phase 6 adds an optional `RedisClient` (only populated when
/// `REDIS_ENABLED=true`). The email-verification phase adds
/// `email_sender` (provider-dispatched: disabled / log / SMTP).
///
/// `Clone` is required because `Router::with_state` clones the state
/// into every worker. `PgPool` is internally an `Arc` clone, so the
/// per-worker copy is cheap. `RedisClient` wraps a cheaply-cloneable
/// multiplexed connection.
/// `reqwest::Client` is an `Arc`-based clone so sharing it across
/// handlers is essentially free.
#[derive(Debug, Clone)]
pub struct AppState {
    /// Loaded, validated application configuration.
    pub config: AppConfig,
    /// Postgres connection pool. Created once at boot in `main.rs`
    /// via `db::create_pool` and shared across every handler.
    pub db: PgPool,
    /// Secret key used to sign and verify JWT access tokens.
    pub jwt_access_secret: String,
    /// Optional Redis multiplexed connection. Populated only when
    /// `REDIS_ENABLED=true`; `None` otherwise.
    pub redis: Option<RedisClient>,
    /// Shared HTTP client for outbound requests (OAuth, Turnstile).
    pub oauth_client: reqwest::Client,
    /// Provider-dispatched email sender built from `EMAIL_PROVIDER`.
    pub email_sender: DynEmailSender,
}

impl AppState {
    /// Builds a new state from an already-loaded config, pool, optional
    /// Redis client, a shared reqwest client, and the email sender.
    pub fn new(
        config: AppConfig,
        db: PgPool,
        redis: Option<RedisClient>,
        oauth_client: reqwest::Client,
        email_sender: DynEmailSender,
    ) -> Self {
        let jwt_access_secret = config.jwt_access_secret.clone();
        Self {
            config,
            db,
            jwt_access_secret,
            redis,
            oauth_client,
            email_sender,
        }
    }
}

/// Builds the Axum application router with global middleware applied.
///
/// Layer order (innermost → outermost):
///
/// 1. Per-route-group rate-limiting (`GovernorLayer` — applied to individual
///    sub-routers before they are merged) — only affects login, register,
///    refresh, OAuth, password-reset, 2FA challenge-verify, and
///    email-verification.
/// 2. `TraceLayer` — observes every request and emits the default HTTP span.
/// 3. `CorsLayer` — handles preflight `OPTIONS` and injects CORS headers.
/// 4. `DefaultBodyLimit` (innermost) — caps request bodies at 1 MiB.
///
/// Rate-limited sub-routers each clone the `AppState` — cheap because
/// `PgPool` and `reqwest::Client` are `Arc`-backed.
pub fn build_app(state: AppState) -> Router {
    let cors = build_cors_layer(&state.config);
    let openapi_enabled = state.config.openapi_enabled;
    let openapi_swagger_ui_enabled = state.config.openapi_swagger_ui_enabled;

    let governor_10_60 = middleware::make_governor_layer(10, 6);
    let governor_5_60 = middleware::make_governor_layer(5, 12);

    // Rate-limited auth routes: 10 req / 60s
    let auth_rl = modules::auth::rate_limited_router()
        .with_state(state.clone())
        .layer(governor_10_60);

    // Rate-limited password-reset routes: 10 req / 60s
    let password_reset_rl = modules::password_reset::router()
        .with_state(state.clone())
        .layer(middleware::make_governor_layer(10, 6));

    // Rate-limited 2FA challenge-verify: 5 req / 60s
    let two_factor_rl = modules::two_factor::rate_limited_router()
        .with_state(state.clone())
        .layer(governor_5_60);

    // Rate-limited OAuth routes: 10 req / 60s
    let oauth_rl = modules::oauth::router()
        .with_state(state.clone())
        .layer(middleware::make_governor_layer(10, 6));

    // Rate-limited email-verification send/resend: 5 req / 60s
    let email_verification_send_rl = modules::email_verification::send_router()
        .with_state(state.clone())
        .layer(middleware::make_governor_layer(5, 12));

    // Rate-limited email-verification verify: 10 req / 60s
    let email_verification_verify_rl = modules::email_verification::verify_router()
        .with_state(state.clone())
        .layer(middleware::make_governor_layer(10, 6));

    // Rate-limited email-verification challenge verify: 10 req / 60s
    let email_verification_challenge_verify_rl =
        modules::email_verification::challenge_verify_router()
            .with_state(state.clone())
            .layer(middleware::make_governor_layer(10, 6));

    // Rate-limited email-verification challenge resend: 5 req / 60s
    let email_verification_challenge_resend_rl =
        modules::email_verification::challenge_resend_router()
            .with_state(state.clone())
            .layer(middleware::make_governor_layer(5, 12));

    // Non-rate-limited sub-routers
    let main = Router::new()
        .merge(modules::health::router())
        .merge(modules::auth::router())
        .merge(modules::two_factor::router())
        .merge(modules::security_events::router())
        .merge(modules::openapi::router(
            openapi_enabled,
            openapi_swagger_ui_enabled,
        ))
        .with_state(state);

    main.merge(auth_rl)
        .merge(password_reset_rl)
        .merge(two_factor_rl)
        .merge(oauth_rl)
        .merge(email_verification_send_rl)
        .merge(email_verification_verify_rl)
        .merge(email_verification_challenge_verify_rl)
        .merge(email_verification_challenge_resend_rl)
        .layer(TraceLayer::new_for_http())
        .layer(cors)
        .layer(DefaultBodyLimit::max(1024 * 1024))
}

/// Translates the comma-separated `CORS_ALLOWED_ORIGINS` config into a
/// real `CorsLayer`. The list is parsed with `HeaderValue::from_str`,
/// and any malformed entries are dropped (with a `tracing::warn!`)
/// rather than aborting boot — a single typo in an env var should
/// never prevent the API from starting.
fn build_cors_layer(config: &AppConfig) -> tower_http::cors::CorsLayer {
    use http::{header, HeaderValue, Method};

    let origins: Vec<HeaderValue> = config
        .cors_origin_list()
        .iter()
        .filter_map(|origin| match HeaderValue::from_str(origin) {
            Ok(value) => Some(value),
            Err(err) => {
                tracing::warn!(%origin, %err, "ignoring invalid CORS origin");
                None
            }
        })
        .collect();

    // `AllowOrigin::list` with an empty vec is a misconfiguration in
    // practice (the loader guarantees a default), but fall back to a
    // single localhost entry rather than risk a panic at runtime.
    let allow_origin = if origins.is_empty() {
        tracing::warn!("CORS_ALLOWED_ORIGINS produced an empty list; using default");
        AllowOrigin::list(vec![HeaderValue::from_static("http://localhost:3001")])
    } else {
        AllowOrigin::list(origins)
    };

    tower_http::cors::CorsLayer::new()
        .allow_origin(allow_origin)
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers([header::AUTHORIZATION, header::CONTENT_TYPE, header::ACCEPT])
        .allow_credentials(true)
}
