//! OpenAPI/Swagger documentation module.
//!
//! Provides auto-generated OpenAPI 3.x JSON at `/api-docs/openapi.json` and
//! an interactive Swagger UI at `/docs` when enabled via configuration.
//!
//! Wrapper schemas in [`dto`] mirror the runtime `ApiResponse<T>` envelope
//! shape and are used exclusively in `utoipa` path annotations. They are
//! never instantiated at runtime.

pub mod api_doc;
pub mod dto;

use axum::{routing::get, Json, Router};
use utoipa::OpenApi;

use crate::AppState;
use api_doc::ApiDoc;

/// Returns an Axum `Router` that conditionally serves the OpenAPI spec and
/// Swagger UI based on the provided feature flags.
///
/// - When `enabled` is `false`, returns an **empty** router so neither the
///   JSON endpoint nor the Swagger UI are mounted.
/// - When `enabled` is `true` and `swagger_ui_enabled` is `false`, only the
///   raw OpenAPI 3.x JSON is served at `GET /api-docs/openapi.json`.
/// - When both flags are `true`, the Swagger UI is served at `/docs` (which
///   also serves the spec internally via `utoipa-swagger-ui`).
pub fn router(enabled: bool, swagger_ui_enabled: bool) -> Router<AppState> {
    if !enabled {
        return Router::new();
    }

    let openapi = ApiDoc::openapi();

    if swagger_ui_enabled {
        // SwaggerUi serves BOTH the UI at /docs AND the spec at
        // /api-docs/openapi.json via its .url() builder.  Use an
        // explicit state type on the Router so the compiler finds
        // `From<SwaggerUi> for Router<AppState>`.
        Router::<AppState>::new().merge(
            utoipa_swagger_ui::SwaggerUi::new("/docs").url("/api-docs/openapi.json", openapi),
        )
    } else {
        // Only the raw OpenAPI JSON — no Swagger UI.
        Router::new().route(
            "/api-docs/openapi.json",
            get({
                let spec = openapi;
                move || async move { Json(spec.clone()) }
            }),
        )
    }
}
