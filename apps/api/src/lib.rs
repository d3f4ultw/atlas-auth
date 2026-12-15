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
use tower_http::{
    cors::AllowOrigin,
    trace::{DefaultMakeSpan, MakeSpan, TraceLayer},
};

use std::sync::Arc;

use crate::common::email::DynEmailSender;
use crate::common::middleware;
use crate::common::rate_limit::{HmacSha256Digest, VolatileRateLimiter};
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
/// `VolatileRateLimiter` wraps an `Arc<Mutex<...>>` so cloning is cheap.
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
    /// Optional trusted Google OIDC provider state.  It is initialized only
    /// when Google OAuth is enabled; the cache and provider endpoints are
    /// never exposed to the browser.
    pub(crate) google_oidc: Option<Arc<modules::oauth::GoogleOidcProvider>>,
    /// Provider-dispatched email sender built from `EMAIL_PROVIDER`.
    pub email_sender: DynEmailSender,
    /// Phase 2 bounded volatile rate limiter for identity + IP buckets.
    /// Keyed on the JWT access secret for opaque account digests.
    /// Constructed once at boot; all state is process-local.
    pub rate_limiter: Arc<VolatileRateLimiter>,
    pub(crate) administrative_read_admission: Arc<tokio::sync::Semaphore>,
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
        Self::new_with_google_oidc(config, db, redis, oauth_client, email_sender, None)
    }

    /// Builds application state with an explicitly initialized trusted Google
    /// OIDC provider.  Application startup uses this only after successful
    /// discovery/JWKS bootstrap; tests may inject the deterministic provider
    /// seam without changing runtime configuration.
    pub fn new_with_google_oidc(
        config: AppConfig,
        db: PgPool,
        redis: Option<RedisClient>,
        oauth_client: reqwest::Client,
        email_sender: DynEmailSender,
        google_oidc: Option<Arc<modules::oauth::GoogleOidcProvider>>,
    ) -> Self {
        let jwt_access_secret = config.jwt_access_secret.clone();
        let digest_provider = Box::new(HmacSha256Digest::new(&jwt_access_secret));
        let rate_limiter = Arc::new(VolatileRateLimiter::new(digest_provider));
        let administrative_budget = (db.options().get_max_connections() / 2).min(4) as usize;
        let administrative_read_admission =
            Arc::new(tokio::sync::Semaphore::new(administrative_budget));
        Self {
            config,
            db,
            jwt_access_secret,
            redis,
            oauth_client,
            google_oidc,
            email_sender,
            rate_limiter,
            administrative_read_admission,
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
/// 2. `attach_canonical_client_ip` — resolves trusted client identity; applied
///    only to the `protected` router (all non-health routes).
/// 3. `TraceLayer` — omits administrative query strings from HTTP spans.
/// 4. `CorsLayer` — handles preflight `OPTIONS` and injects CORS headers.
/// 5. `DefaultBodyLimit` — caps request bodies at 1 MiB.
/// 6. Administrative cache and error protection — applies only to `/admin`.
///
/// Rate-limited sub-routers each clone the `AppState` — cheap because
/// `PgPool` and `reqwest::Client` are `Arc`-backed.
pub fn build_app(state: AppState) -> Router {
    let cors = build_cors_layer(&state.config);
    let openapi_enabled = state.config.openapi_enabled;
    let openapi_swagger_ui_enabled = state.config.openapi_swagger_ui_enabled;
    let client_ip_config = state.config.client_ip.clone();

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

    // Sensitive 2FA lifecycle routes are authenticated/session-bound but do
    // not consume a password or factor credential-attempt budget.
    let sensitive_reauth_lifecycle =
        modules::two_factor::sensitive_reauth_lifecycle_router().with_state(state.clone());

    // Keep independent canonical-IP Governors for password and factor proof.
    // Each preserves the existing burst 5 / replenish one token per 12s
    // policy, while preventing one proof type from consuming the other.
    let sensitive_reauth_password_rl =
        modules::two_factor::sensitive_reauth_password_rate_limited_router()
            .with_state(state.clone())
            .layer(middleware::make_governor_layer(5, 12));
    let sensitive_reauth_factor_rl =
        modules::two_factor::sensitive_reauth_factor_rate_limited_router()
            .with_state(state.clone())
            .layer(middleware::make_governor_layer(5, 12));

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

    let registration_continuation_status_rl = modules::registration::continuation_status_router()
        .with_state(state.clone())
        .layer(middleware::make_governor_layer(10, 6));
    let registration_continuation_verify_rl = modules::registration::continuation_verify_router()
        .with_state(state.clone())
        .layer(middleware::make_governor_layer(10, 6));
    let registration_continuation_resend_rl = modules::registration::continuation_resend_router()
        .with_state(state.clone())
        .layer(middleware::make_governor_layer(5, 12));

    // Protected application routes — canonical-IP enforced (outermost for these routes)
    let protected = Router::new()
        .merge(modules::auth::router())
        .merge(modules::rbac::admin_http::router())
        .merge(modules::two_factor::router())
        .merge(modules::security_events::router())
        .merge(modules::openapi::router(
            openapi_enabled,
            openapi_swagger_ui_enabled,
            &state.config.api_name,
        ))
        .with_state(state.clone())
        .merge(auth_rl)
        .merge(password_reset_rl)
        .merge(two_factor_rl)
        .merge(sensitive_reauth_lifecycle)
        .merge(sensitive_reauth_password_rl)
        .merge(sensitive_reauth_factor_rl)
        .merge(oauth_rl)
        .merge(email_verification_send_rl)
        .merge(email_verification_verify_rl)
        .merge(email_verification_challenge_verify_rl)
        .merge(email_verification_challenge_resend_rl)
        .merge(registration_continuation_status_rl)
        .merge(registration_continuation_verify_rl)
        .merge(registration_continuation_resend_rl)
        .layer(axum::middleware::from_fn_with_state(
            client_ip_config,
            middleware::attach_canonical_client_ip,
        ));

    // Health routes — shared middleware only, NO canonical-IP layer
    Router::new()
        .merge(modules::health::router().with_state(state))
        .merge(protected)
        .layer(TraceLayer::new_for_http().make_span_with(make_request_span))
        .layer(cors)
        .layer(DefaultBodyLimit::max(1024 * 1024))
        .layer(axum::middleware::from_fn(
            modules::rbac::admin_http::private_admin_cache,
        ))
}

fn make_request_span(request: &http::Request<axum::body::Body>) -> tracing::Span {
    let path = request.uri().path();
    if path == "/admin" || path.starts_with("/admin/") {
        tracing::debug_span!(
            "request",
            method = %request.method(),
            uri = %path,
            version = ?request.version(),
        )
    } else {
        DefaultMakeSpan::new().make_span(request)
    }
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

#[cfg(test)]
mod administrative_trace_tests {
    use std::io::{self, Write};
    use std::sync::{Arc, Mutex};

    use super::make_request_span;

    #[derive(Clone)]
    struct Capture(Arc<Mutex<Vec<u8>>>);

    impl Write for Capture {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0
                .lock()
                .expect("capture lock")
                .extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn administrative_trace_hides_query_and_preserves_other_request_spans() {
        let output = Arc::new(Mutex::new(Vec::new()));
        let capture = Capture(output.clone());
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(move || capture.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            for uri in [
                "/admin/users?search=private_marker",
                "/health?probe=public_marker",
            ] {
                let request = http::Request::builder()
                    .uri(uri)
                    .body(axum::body::Body::empty())
                    .unwrap();
                let span = make_request_span(&request);
                let _entered = span.enter();
                tracing::debug!("span evidence");
            }
        });
        let contents = String::from_utf8(output.lock().expect("capture lock").clone()).unwrap();
        assert!(contents.contains("/admin/users"));
        assert!(!contents.contains("private_marker"));
        assert!(contents.contains("/health?probe=public_marker"));
    }
}

/// Runs the bounded administrative mail processor owned by the application lifecycle
pub async fn administrative_email_worker(
    state: AppState,
    shutdown: tokio::sync::watch::Receiver<bool>,
) {
    modules::rbac::email_worker::worker_loop(state, shutdown).await
}
