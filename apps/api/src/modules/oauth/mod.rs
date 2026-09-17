pub mod dto;
pub(crate) mod oidc;
pub mod repository;
pub mod service;

#[doc(hidden)]
pub use oidc::GoogleOidcProvider;

use axum::Router;
use axum::extract::{Extension, Query, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Json, Redirect};

use crate::AppState;
use crate::common::errors::{AppError, AppResult};
use crate::common::middleware::CanonicalClientIp;
use crate::modules::openapi::dto::{ErrorResponse, OAuthCapabilitiesApiResponse};

use self::dto::{OAuthCallbackQuery, OAuthCallbackResponse};

const OAUTH_BROWSER_PROOF_HEADER: &str = "x-auth-oauth-browser-proof";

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
