//! Success-response helpers.
//!
//! Every successful handler should return an [`ApiResponse<T>`] so the
//! JSON shape stays consistent across the API. The on-the-wire form
//! is either:
//!
//! ```json
//! { "status": "ok", "data": { ... } }
//! ```
//! when the handler carries a payload, or
//!
//! ```json
//! { "status": "ok" }
//! ```
//! when there is nothing to return.
//!
//! The health endpoint uses the empty form to keep its response tiny
//! while still going through the same envelope as the rest of the API.

use axum::{response::IntoResponse, Json};
use serde::Serialize;
use serde_json::{json, Value};

/// Standard envelope for every successful response.
#[derive(Debug, Clone, Serialize)]
pub struct ApiResponse<T> {
    /// Always `"ok"` on the success path.
    pub status: &'static str,
    /// Optional payload. `None` serialises as the field being absent
    /// thanks to `#[serde(skip_serializing_if = "Option::is_none")]`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<T>,
}

impl<T> ApiResponse<T> {
    /// Wraps a payload in the `{ "status": "ok", "data": ... }` envelope.
    pub fn ok(data: T) -> Self {
        Self {
            status: "ok",
            data: Some(data),
        }
    }
}

impl ApiResponse<()> {
    /// Builds a payload-less `{ "status": "ok" }` response.
    pub const fn empty() -> Self {
        Self {
            status: "ok",
            data: None,
        }
    }
}

impl<T: Serialize> IntoResponse for ApiResponse<T> {
    fn into_response(self) -> axum::response::Response {
        // Manual conversion keeps `data` absent (rather than `null`) on
        // the empty variant, which matches the documented wire shape.
        let value: Value = match self.data {
            Some(data) => json!({ "status": self.status, "data": data }),
            None => json!({ "status": self.status }),
        };
        Json(value).into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_response_has_no_data_field() {
        let resp = ApiResponse::<()>::empty();
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json, json!({ "status": "ok" }));
    }

    #[test]
    fn ok_response_carries_data() {
        #[derive(Serialize)]
        struct Payload {
            name: &'static str,
        }
        let resp = ApiResponse::ok(Payload { name: "auth-api" });
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(
            json,
            json!({ "status": "ok", "data": { "name": "auth-api" } })
        );
    }
}
