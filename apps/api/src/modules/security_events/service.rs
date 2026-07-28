use uuid::Uuid;

use crate::common::errors::AppResult;
use crate::modules::security_events::dto::{
    PaginationMeta, SecurityEventListResponse, SecurityEventResponse,
};
use crate::modules::security_events::repository::{self, SecurityEventRow};
use crate::AppState;

const DEFAULT_LIMIT: i64 = 20;
const MAX_LIMIT: i64 = 100;
const DEFAULT_OFFSET: i64 = 0;

/// Clamp pagination parameters to safe bounds.
///
/// This is a pure function extracted so it can be unit-tested without
/// a database connection.
fn clamp_pagination(limit: i64, offset: i64) -> (i64, i64) {
    let limit = if limit <= 0 {
        DEFAULT_LIMIT
    } else {
        limit.min(MAX_LIMIT)
    };
    let offset = if offset < 0 { DEFAULT_OFFSET } else { offset };
    (limit, offset)
}

/// List security events for the authenticated user.
///
/// Pagination parameters are clamped to safe ranges before reaching
/// the repository layer.
pub async fn list(
    state: &AppState,
    user_id: Uuid,
    limit: i64,
    offset: i64,
    event_type: Option<String>,
) -> AppResult<SecurityEventListResponse> {
    let (limit, offset) = clamp_pagination(limit, offset);

    let total = repository::count_for_user(&state.db, user_id, event_type.as_deref()).await?;

    let rows =
        repository::list_for_user(&state.db, user_id, limit, offset, event_type.as_deref()).await?;

    let events: Vec<SecurityEventResponse> = rows.into_iter().map(map_row).collect();

    Ok(SecurityEventListResponse {
        events,
        pagination: PaginationMeta {
            total,
            limit,
            offset,
        },
    })
}

/// Map a repository row to the public DTO, deliberately dropping
/// `user_id` and `session_id`.
fn map_row(row: SecurityEventRow) -> SecurityEventResponse {
    SecurityEventResponse {
        id: row.id,
        event_type: row.event_type,
        ip_address: row.ip_address,
        user_agent: row.user_agent,
        metadata: row.metadata,
        created_at: row.created_at,
    }
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;

    // -- clamp_pagination tests ------------------------------------------

    #[test]
    fn clamp_limit_above_max() {
        let (limit, offset) = clamp_pagination(200, 0);
        assert_eq!(limit, 100);
        assert_eq!(offset, 0);
    }

    #[test]
    fn clamp_defaults_non_positive_limit() {
        let (limit, offset) = clamp_pagination(0, 10);
        assert_eq!(limit, 20);
        assert_eq!(offset, 10);
    }

    #[test]
    fn clamp_defaults_negative_offset() {
        let (limit, offset) = clamp_pagination(30, -5);
        assert_eq!(limit, 30);
        assert_eq!(offset, 0);
    }

    #[test]
    fn clamp_within_bounds_is_unchanged() {
        let (limit, offset) = clamp_pagination(50, 5);
        assert_eq!(limit, 50);
        assert_eq!(offset, 5);
    }

    // -- map_row tests ---------------------------------------------------

    #[test]
    fn map_row_drops_identity_fields() {
        let row = SecurityEventRow {
            id: Uuid::new_v4(),
            user_id: Some(Uuid::new_v4()),
            session_id: Some(Uuid::new_v4()),
            event_type: "auth.login.success".into(),
            ip_address: Some("192.168.1.1".into()),
            user_agent: Some("Mozilla/5.0".into()),
            metadata: serde_json::json!({"method": "password"}),
            created_at: Utc::now(),
        };

        let dto = map_row(row);

        assert_eq!(dto.event_type, "auth.login.success");
        assert_eq!(dto.ip_address, Some("192.168.1.1".into()));
        assert_eq!(dto.user_agent, Some("Mozilla/5.0".into()));
        assert_eq!(dto.metadata, serde_json::json!({"method": "password"}));
        // Safety check: fields are present but we cannot assert on
        // runtime-generated values.
        assert!(!dto.id.is_nil());
    }
}
