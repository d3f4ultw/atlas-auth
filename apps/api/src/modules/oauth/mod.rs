pub mod dto;
pub(crate) mod oidc;
pub mod repository;
pub(crate) mod sensitive;
pub mod service;

#[doc(hidden)]
pub use oidc::GoogleOidcProvider;

use axum::extract::{Extension, Query, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Json, Redirect};
use axum::Router;
use std::time::Instant;
use uuid::Uuid;

use crate::common::authz;
use crate::common::errors::{AppError, AppResult};
use crate::common::middleware::CanonicalClientIp;
use crate::common::response::ApiResponse;
use crate::modules::openapi::dto::{ErrorResponse, OAuthCapabilitiesApiResponse};
use crate::AppState;

use self::dto::{OAuthCallbackQuery, OAuthCallbackResponse};

const OAUTH_BROWSER_PROOF_HEADER: &str = "x-auth-oauth-browser-proof";
const SENSITIVE_OIDC_BROWSER_PROOF_HEADER: &str = "x-auth-sensitive-oidc-browser-proof";

fn required_browser_proof(headers: &HeaderMap) -> AppResult<&str> {
    headers
        .get(OAUTH_BROWSER_PROOF_HEADER)
        .and_then(|value| value.to_str().ok())
        .filter(|value| !value.is_empty())
        .ok_or_else(|| AppError::Validation("OAuth browser proof required".into()))
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/auth/oauth/capabilities",
            axum::routing::get(capabilities_handler),
        )
        .route("/auth/oauth/google", axum::routing::get(initiate_handler))
        .route(
            "/auth/oauth/google/callback",
            axum::routing::get(callback_handler),
        )
        .route(
            "/auth/2fa/sensitive/google/start",
            axum::routing::post(sensitive_google_start_handler),
        )
        .route(
            "/auth/2fa/sensitive/google/callback",
            axum::routing::post(sensitive_google_callback_handler),
        )
}

fn required_sensitive_browser_proof(headers: &HeaderMap) -> AppResult<&str> {
    headers
        .get(SENSITIVE_OIDC_BROWSER_PROOF_HEADER)
        .and_then(|value| value.to_str().ok())
        .filter(|value| !value.is_empty())
        .ok_or_else(|| AppError::Validation("sensitive browser proof required".into()))
}

fn request_correlation_id(headers: &HeaderMap) -> Option<String> {
    headers
        .get("x-correlation-id")
        .and_then(|value| value.to_str().ok())
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned)
}

async fn validate_bearer_session(state: &AppState, headers: &HeaderMap) -> AppResult<(Uuid, Uuid)> {
    let token = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            AppError::Authentication("missing or invalid Authorization header".into())
        })?;
    let context = authz::require_live_session(state, token).await?;
    Ok((context.user.id, context.session.id))
}

#[utoipa::path(
    post,
    path = "/auth/2fa/sensitive/google/start",
    tag = "2fa",
    summary = "Start sensitive Google reauthentication",
    description = "Starts Google OIDC reauthentication for access to protected two-factor management. The transaction ID is an internal BFF handoff and must remain in an HttpOnly cookie.",
    security(
        ("bearer_auth" = [])
    ),
    params(
        ("x-auth-sensitive-oidc-browser-proof" = String, Header, description = "BFF-generated browser proof for this sensitive OIDC flow")
    ),
    responses(
        (status = 200, description = "Google authorization URL and internal transaction handoff", body = crate::modules::openapi::dto::SensitiveGoogleReauthStartApiResponse),
        (status = 400, description = "Browser proof, account state, or Google reauthentication rejected", body = ErrorResponse),
        (status = 401, description = "Missing or invalid bearer token", body = ErrorResponse),
        (status = 403, description = "This account cannot use sensitive Google reauthentication", body = ErrorResponse),
        (status = 429, description = "Too many requests", body = ErrorResponse),
        (status = 500, description = "Internal server error", body = ErrorResponse)
    )
)]
async fn sensitive_google_start_handler(
    State(state): State<AppState>,
    Extension(client_ip): Extension<CanonicalClientIp>,
    headers: HeaderMap,
) -> AppResult<Json<ApiResponse<dto::SensitiveGoogleReauthStartResponse>>> {
    let correlation_id = request_correlation_id(&headers);
    let (user_id, session_id) = validate_bearer_session(&state, &headers).await?;
    let browser_proof = required_sensitive_browser_proof(&headers)?;
    let ip = client_ip.to_string();
    let user_agent = headers
        .get("user-agent")
        .and_then(|value| value.to_str().ok());
    let response = sensitive::start(
        &state,
        user_id,
        session_id,
        browser_proof,
        Some(&ip),
        user_agent,
        correlation_id.as_deref(),
    )
    .await?;
    Ok(Json(ApiResponse::ok(response)))
}

#[utoipa::path(
    post,
    path = "/auth/2fa/sensitive/google/callback",
    tag = "2fa",
    summary = "Complete sensitive Google reauthentication",
    description = "Consumes the one-time OIDC transaction and returns an internal access-grant handoff. The BFF must store the grant in an HttpOnly cookie and must not expose it to browser JavaScript.",
    security(
        ("bearer_auth" = [])
    ),
    params(
        ("x-auth-sensitive-oidc-browser-proof" = String, Header, description = "BFF-generated browser proof bound to the start request")
    ),
    request_body(
        content = dto::SensitiveGoogleReauthCallbackRequest,
        description = "One-time transaction ID and Google OIDC callback fields"
    ),
    responses(
        (status = 200, description = "Google identity reauthenticated; access-grant handoff returned", body = crate::modules::openapi::dto::SensitiveGoogleReauthCallbackApiResponse),
        (status = 400, description = "The callback, transaction, or Google identity was rejected", body = ErrorResponse),
        (status = 401, description = "Missing or invalid bearer token", body = ErrorResponse),
        (status = 403, description = "This account cannot use sensitive Google reauthentication", body = ErrorResponse),
        (status = 422, description = "Malformed request body", body = ErrorResponse),
        (status = 429, description = "Too many requests", body = ErrorResponse),
        (status = 500, description = "Internal server error", body = ErrorResponse)
    )
)]
async fn sensitive_google_callback_handler(
    State(state): State<AppState>,
    Extension(client_ip): Extension<CanonicalClientIp>,
    headers: HeaderMap,
    Json(body): Json<dto::SensitiveGoogleReauthCallbackRequest>,
) -> AppResult<Json<ApiResponse<dto::SensitiveGoogleReauthCallbackResponse>>> {
    let correlation_id = request_correlation_id(&headers);
    let handler_start = Instant::now();
    sensitive::diagnostic_event(
        correlation_id.as_deref(),
        "google_sensitive_account_confirmation.handler_entry",
    );
    let live_session_start = Instant::now();
    let live_session = validate_bearer_session(&state, &headers).await;
    sensitive::diagnostic_timing(
        correlation_id.as_deref(),
        "live_session_validation_ms",
        live_session_start,
    );
    let (user_id, session_id) = live_session?;
    let browser_proof = required_sensitive_browser_proof(&headers)?;
    let ip = client_ip.to_string();
    let user_agent = headers
        .get("user-agent")
        .and_then(|value| value.to_str().ok());
    let response = sensitive::callback(
        &state,
        user_id,
        session_id,
        browser_proof,
        body,
        Some(&ip),
        user_agent,
        correlation_id.as_deref(),
    )
    .await;
    sensitive::diagnostic_timing(
        correlation_id.as_deref(),
        "authserver_handler_total_ms",
        handler_start,
    );
    let response = response?;
    Ok(Json(ApiResponse::ok(response)))
}

/// Redirect to Google OAuth consent screen.
///
/// The response is an HTTP 302 redirect; the `Location` header points
/// to Google's OAuth 2.0 authorization endpoint with the configured
/// client ID, scopes, and a CSRF state token.
#[utoipa::path(
    get,
    path = "/auth/oauth/google",
    tag = "oauth",
    responses(
        (status = 302, description = "Redirect to Google OAuth consent screen"),
        (status = 500, description = "Internal server error during redirect URL construction",
         body = ErrorResponse)
    )
)]
async fn initiate_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> AppResult<Redirect> {
    let browser_proof = required_browser_proof(&headers)?;
    service::initiate_google_oauth(&state, browser_proof).await
}

/// Handle the Google OAuth callback.
///
/// Exchanges the authorization code for tokens via Google's token
/// endpoint, looks up or creates the local user, creates a session,
/// and returns user + session + token pair as JSON.
///
/// **Note:** Frontend redirect behaviour is deferred to Nuxt/Sidebase
/// integration and is not part of this phase.
#[utoipa::path(
    get,
    path = "/auth/oauth/google/callback",
    tag = "oauth",
    params(
        ("code" = Option<String>, Query, description = "OAuth authorization code from Google (absent on cancellation)"),
        ("state" = String, Query, description = "CSRF state token for verification"),
        ("error" = Option<String>, Query, description = "Google error parameter (e.g. access_denied when the user cancels)")
    ),
    responses(
        (status = 200, description = "Callback processed successfully — user, session, and token pair returned as JSON",
         body = OAuthCallbackResponse),
        (status = 400, description = "Invalid or expired OAuth state / code, or oauth authorization denied", body = ErrorResponse),
        (status = 409, description = "Email already registered with a different provider", body = ErrorResponse),
        (status = 500, description = "OAuth provider or internal server error", body = ErrorResponse)
    )
)]
async fn callback_handler(
    State(state): State<AppState>,
    Extension(client_ip): Extension<CanonicalClientIp>,
    Query(query): Query<OAuthCallbackQuery>,
    headers: HeaderMap,
) -> AppResult<impl IntoResponse> {
    let browser_proof = required_browser_proof(&headers)?;
    let ip_address = client_ip.to_string();
    let user_agent = headers.get("user-agent").and_then(|v| v.to_str().ok());
    let correlation_id = headers
        .get("x-correlation-id")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    // Handle Google cancellation (user clicked "Cancel" on consent screen)
    if let Some(ref error) = query.error {
        service::consume_google_oauth_state(
            &state,
            &query.state,
            browser_proof,
            Some(&ip_address),
            user_agent,
        )
        .await?;

        if error == "access_denied" {
            return Err(AppError::Validation("oauth authorization denied".into()));
        }
        return Err(AppError::Validation(format!("oauth error: {error}")));
    }

    // Code is required for a normal callback; state is always required by the query contract
    let code = query
        .code
        .ok_or_else(|| AppError::Validation("missing oauth authorization code".into()))?;

    let response = service::handle_google_callback(
        &state,
        code,
        query.state,
        browser_proof,
        correlation_id,
        Some(&ip_address),
        user_agent,
    )
    .await?;

    Ok(Json(response))
}

/// Report the OAuth capabilities advertised by this AuthServer instance.
///
/// Returns a minimal, public-safe snapshot of the OAuth module's
/// availability flags so the frontend can decide whether to surface a
/// "Sign in with Google" button without leaking client credentials,
/// redirect URIs, or other provider internals.
#[utoipa::path(
    get,
    path = "/auth/oauth/capabilities",
    tag = "oauth",
    responses(
        (status = 200, description = "OAuth capabilities snapshot — Google availability flag",
         body = OAuthCapabilitiesApiResponse),
        (status = 500, description = "Internal server error", body = ErrorResponse)
    )
)]
async fn capabilities_handler(
    State(state): State<AppState>,
) -> AppResult<Json<crate::common::response::ApiResponse<dto::OAuthCapabilitiesResponse>>> {
    Ok(Json(crate::common::response::ApiResponse::ok(
        dto::OAuthCapabilitiesResponse {
            google_oauth_enabled: state.config.google_oauth_enabled,
        },
    )))
}
