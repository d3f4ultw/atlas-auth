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

use crate::{config::DEFAULT_API_NAME, AppState};
use api_doc::ApiDoc;

fn apply_api_name(openapi: &mut utoipa::openapi::OpenApi, api_name: &str) {
    let resolved_name = api_name.trim();
    let resolved_name = if resolved_name.is_empty() {
        DEFAULT_API_NAME
    } else {
        resolved_name
    };

    openapi.info.title = format!("{resolved_name} API");
}

/// Returns an Axum `Router` that conditionally serves the OpenAPI spec and
/// Swagger UI based on the provided feature flags.
///
/// - When `enabled` is `false`, returns an **empty** router so neither the
///   JSON endpoint nor the Swagger UI are mounted.
/// - When `enabled` is `true` and `swagger_ui_enabled` is `false`, only the
///   raw OpenAPI 3.x JSON is served at `GET /api-docs/openapi.json`.
/// - When both flags are `true`, the Swagger UI is served at `/docs` (which
///   also serves the spec internally via `utoipa-swagger-ui`).
pub fn router(enabled: bool, swagger_ui_enabled: bool, api_name: &str) -> Router<AppState> {
    if !enabled {
        return Router::new();
    }

    let mut openapi = ApiDoc::openapi();
    apply_api_name(&mut openapi, api_name);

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

#[cfg(test)]
mod tests {
    use super::{apply_api_name, ApiDoc};
    use utoipa::OpenApi;

    #[test]
    fn openapi_title_uses_configured_api_name() {
        let mut openapi = ApiDoc::openapi();
        apply_api_name(&mut openapi, "New Product");

        assert_eq!(openapi.info.title, "New Product API");
    }

    #[test]
    fn openapi_title_uses_neutral_fallback_when_name_is_missing() {
        let mut openapi = ApiDoc::openapi();
        apply_api_name(&mut openapi, "   ");

        assert_eq!(openapi.info.title, "Application API");
    }

    #[test]
    fn auth_user_schema_contains_nullable_split_name_fields() {
        let document = serde_json::to_value(ApiDoc::openapi()).expect("serialize OpenAPI document");
        let user_schema = &document["components"]["schemas"]["AuthUserResponse"];
        assert!(user_schema["properties"]["name"].is_object());
        for field in ["first_name", "last_name"] {
            assert_eq!(
                user_schema["properties"][field]["type"],
                serde_json::json!(["string", "null"]),
                "{field} must be nullable"
            );
        }
    }
}
