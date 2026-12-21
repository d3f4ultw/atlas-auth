use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{PgPool, Postgres};
use uuid::Uuid;

use crate::common::errors::{AppError, AppResult};

use super::policy::{AssignedRole, TargetScope};

const DEFAULT_PAGE_SIZE: i64 = 20;
const MAX_PAGE_SIZE: i64 = 50;
const MAX_PAGE_OFFSET: i64 = 100_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ProjectionPageRequest {
    limit: i64,
    offset: i64,
}

impl ProjectionPageRequest {
    pub(crate) fn new(limit: i64, offset: i64) -> Self {
        Self {
            limit: if limit <= 0 {
                DEFAULT_PAGE_SIZE
            } else {
                limit.min(MAX_PAGE_SIZE)
            },
            offset: offset.clamp(0, MAX_PAGE_OFFSET),
        }
    }

    fn fetch_limit(self) -> i64 {
        self.limit + 1
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct ProjectionPage<T> {
    pub(crate) items: Vec<T>,
    pub(crate) has_more: bool,
    pub(crate) limit: i64,
    pub(crate) offset: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum CoarseDeviceCategory {
    Desktop,
    Mobile,
    Tablet,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ProjectedSessionState {
    Active,
    Revoked,
}

/// Cross-account session metadata contains no session or account identifier
#[derive(Debug, Serialize)]
pub(crate) struct SessionProjectionItem {
    pub(crate) device_category: CoarseDeviceCategory,
    pub(crate) created_at: DateTime<Utc>,
    pub(crate) last_seen_at: Option<DateTime<Utc>>,
    pub(crate) expires_at: DateTime<Utc>,
    pub(crate) state: ProjectedSessionState,
}

pub(crate) type SessionProjectionPage = ProjectionPage<SessionProjectionItem>;

#[derive(Debug, sqlx::FromRow)]
struct SessionProjectionRow {
    user_agent: Option<String>,
    created_at: DateTime<Utc>,
    last_seen_at: Option<DateTime<Utc>>,
    expires_at: DateTime<Utc>,
    revoked_at: Option<DateTime<Utc>>,
    observed_at: DateTime<Utc>,
}

fn project_session(row: SessionProjectionRow) -> Option<SessionProjectionItem> {
    if row.revoked_at.is_none() && row.expires_at <= row.observed_at {
        return None;
    }

    let state = if row.revoked_at.is_some() {
        ProjectedSessionState::Revoked
    } else {
        ProjectedSessionState::Active
    };

    Some(SessionProjectionItem {
        device_category: coarse_device_category(row.user_agent.as_deref()),
        created_at: row.created_at,
        last_seen_at: row.last_seen_at,
        expires_at: row.expires_at,
        state,
    })
}

pub(super) fn coarse_device_category(user_agent: Option<&str>) -> CoarseDeviceCategory {
    let Some(user_agent) = user_agent.filter(|value| !value.is_empty()) else {
        return CoarseDeviceCategory::Unknown;
    };
    let user_agent = user_agent.to_ascii_lowercase();

    if user_agent.contains("ipad") || user_agent.contains("tablet") {
        CoarseDeviceCategory::Tablet
    } else if user_agent.contains("mobile")
        || user_agent.contains("iphone")
        || (user_agent.contains("android") && !user_agent.contains("tablet"))
    {
        CoarseDeviceCategory::Mobile
    } else {
        CoarseDeviceCategory::Desktop
    }
}

pub(crate) async fn list_target_sessions(
    executor: impl sqlx::Executor<'_, Database = Postgres>,
    scope: TargetScope,
    target_id: Uuid,
    page: ProjectionPageRequest,
) -> AppResult<SessionProjectionPage> {
    let assigned_roles: Vec<String> = scope
        .allowed_assigned_roles()
        .iter()
        .map(|role: &AssignedRole| role.as_str().to_owned())
        .collect();
    let allowed_statuses: Vec<String> = scope
        .allowed_statuses()
        .iter()
        .map(|status| (*status).to_owned())
        .collect();

    let rows = sqlx::query_as::<Postgres, SessionProjectionRow>(
        "SELECT s.user_agent, s.created_at, s.last_seen_at, s.expires_at, s.revoked_at, \
                statement_timestamp() AS observed_at \
         FROM public.sessions s \
         JOIN public.users target ON target.id = s.user_id \
         WHERE target.id = $1 \
           AND target.id <> $2 \
           AND target.id <> '00000000-0000-0000-0000-000000000000'::uuid \
           AND target.role = ANY($3::text[]) \
           AND target.status = ANY($4::text[]) \
           AND NOT EXISTS ( \
               SELECT 1 FROM public.owner_assignment owner \
               WHERE owner.user_id = target.id \
           ) \
           AND (s.revoked_at IS NOT NULL OR s.expires_at > statement_timestamp()) \
         ORDER BY s.created_at DESC, s.id DESC \
         LIMIT $5 OFFSET $6",
    )
    .bind(target_id)
    .bind(scope.excluded_actor_id())
    .bind(assigned_roles)
    .bind(allowed_statuses)
    .bind(page.fetch_limit())
    .bind(page.offset)
    .fetch_all(executor)
    .await?;

    let mut items: Vec<_> = rows.into_iter().filter_map(project_session).collect();
    let has_more = items.len() > page.limit as usize;
    items.truncate(page.limit as usize);

    Ok(ProjectionPage {
        items,
        has_more,
        limit: page.limit,
        offset: page.offset,
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AuditActorKind {
    User,
    PrivateProvisioner,
}

/// Global audit disclosure omits session IDs, raw metadata and database identities
#[derive(Debug, Serialize)]
pub(crate) struct AuditProjectionItem {
    pub(crate) event_id: Uuid,
    pub(crate) happened_at: DateTime<Utc>,
    pub(crate) actor_kind: AuditActorKind,
    pub(crate) actor_user_id: Option<Uuid>,
    pub(crate) target_user_id: Uuid,
    pub(crate) action: String,
    pub(crate) outcome: String,
    pub(crate) reason: String,
    pub(crate) before_role: Option<String>,
    pub(crate) after_role: Option<String>,
}

pub(crate) type AuditProjectionPage = ProjectionPage<AuditProjectionItem>;

#[derive(Debug, sqlx::FromRow)]
struct AuditProjectionRow {
    event_id: Uuid,
    happened_at: DateTime<Utc>,
    actor_kind: String,
    actor_user_id: Option<Uuid>,
    target_user_id: Uuid,
    action: String,
    outcome: String,
    reason: String,
    before_role: Option<String>,
    after_role: Option<String>,
}

fn project_audit_event(row: AuditProjectionRow) -> AppResult<AuditProjectionItem> {
    let actor_kind = match row.actor_kind.as_str() {
        "user" => AuditActorKind::User,
        "private_provisioner" => AuditActorKind::PrivateProvisioner,
        _ => return Err(AppError::Internal("invalid audit actor kind".into())),
    };

    Ok(AuditProjectionItem {
        event_id: row.event_id,
        happened_at: row.happened_at,
        actor_kind,
        actor_user_id: row.actor_user_id,
        target_user_id: row.target_user_id,
        action: row.action,
        outcome: row.outcome,
        reason: row.reason,
        before_role: row.before_role,
        after_role: row.after_role,
    })
}

pub(crate) async fn list_administrative_audit(
    pool: &PgPool,
    page: ProjectionPageRequest,
) -> AppResult<AuditProjectionPage> {
    let rows = sqlx::query_as::<Postgres, AuditProjectionRow>(
        "SELECT event_id, happened_at, actor_kind, actor_user_id, target_user_id, \
                action, outcome, reason, before_role, after_role \
         FROM public.administrative_audit_events \
         ORDER BY happened_at DESC, event_id DESC \
         LIMIT $1 OFFSET $2",
    )
    .bind(page.fetch_limit())
    .bind(page.offset)
    .fetch_all(pool)
    .await?;

    let mut items: Vec<_> = rows
        .into_iter()
        .map(project_audit_event)
        .collect::<AppResult<_>>()?;
    let has_more = items.len() > page.limit as usize;
    items.truncate(page.limit as usize);

    Ok(ProjectionPage {
        items,
        has_more,
        limit: page.limit,
        offset: page.offset,
    })
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;
    use serde_json::{json, to_value};

    use super::*;

    fn timestamp(day: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, day, 12, 0, 0)
            .single()
            .expect("valid UTC timestamp")
    }

    #[test]
    fn page_bounds_are_applied_before_database_limits() {
        assert_eq!(
            ProjectionPageRequest::new(0, -5),
            ProjectionPageRequest {
                limit: DEFAULT_PAGE_SIZE,
                offset: 0,
            }
        );
        assert_eq!(
            ProjectionPageRequest::new(500, 200_000),
            ProjectionPageRequest {
                limit: MAX_PAGE_SIZE,
                offset: MAX_PAGE_OFFSET,
            }
        );
        assert_eq!(
            ProjectionPageRequest::new(30, 10),
            ProjectionPageRequest {
                limit: 30,
                offset: 10,
            }
        );
    }

    #[test]
    fn device_category_is_coarse_and_does_not_retain_user_agent() {
        assert_eq!(
            coarse_device_category(Some("Mozilla/5.0 (iPad; CPU OS 17_0 like Mac OS X)")),
            CoarseDeviceCategory::Tablet
        );
        assert_eq!(
            coarse_device_category(Some("Mozilla/5.0 (iPhone; CPU iPhone OS 17_0) Mobile")),
            CoarseDeviceCategory::Mobile
        );
        assert_eq!(
            coarse_device_category(Some("Mozilla/5.0 (X11; Linux x86_64) Firefox/128")),
            CoarseDeviceCategory::Desktop
        );
        assert_eq!(coarse_device_category(None), CoarseDeviceCategory::Unknown);

        let projected = project_session(SessionProjectionRow {
            user_agent: Some("Mozilla/5.0 (iPhone; Mobile) unique-marker".into()),
            created_at: timestamp(1),
            last_seen_at: Some(timestamp(2)),
            expires_at: timestamp(4),
            revoked_at: None,
            observed_at: timestamp(3),
        })
        .expect("include an unexpired session");
        let serialized = to_value(projected).expect("serialize Support-safe projection");
        let object = serialized.as_object().expect("projection object");
        let mut keys = object.keys().map(String::as_str).collect::<Vec<_>>();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "created_at",
                "device_category",
                "expires_at",
                "last_seen_at",
                "state"
            ]
        );
        assert_eq!(serialized["device_category"], "mobile");
        assert_eq!(serialized["state"], "active");
        assert!(!serialized.to_string().contains("unique-marker"));
        assert!(serialized.get("id").is_none());
        assert!(serialized.get("session_id").is_none());
        assert!(serialized.get("user_id").is_none());
        assert!(serialized.get("ip_address").is_none());
        assert!(serialized.get("token").is_none());
        assert!(serialized.get("token_hash").is_none());
    }

    #[test]
    fn session_projection_includes_active_or_revoked_without_revocation_time() {
        let active = project_session(SessionProjectionRow {
            user_agent: None,
            created_at: timestamp(1),
            last_seen_at: None,
            expires_at: timestamp(4),
            revoked_at: None,
            observed_at: timestamp(3),
        })
        .expect("include an unexpired session");
        let revoked = project_session(SessionProjectionRow {
            user_agent: None,
            created_at: timestamp(1),
            last_seen_at: None,
            expires_at: timestamp(2),
            revoked_at: Some(timestamp(2)),
            observed_at: timestamp(3),
        })
        .expect("include a revoked session even after expiry");
        let expired = project_session(SessionProjectionRow {
            user_agent: None,
            created_at: timestamp(1),
            last_seen_at: None,
            expires_at: timestamp(2),
            revoked_at: None,
            observed_at: timestamp(3),
        });

        assert_eq!(active.state, ProjectedSessionState::Active);
        assert_eq!(revoked.state, ProjectedSessionState::Revoked);
        assert!(expired.is_none(), "omit expired unrevoked sessions");
        assert!(to_value(revoked)
            .expect("serialize revoked projection")
            .get("revoked_at")
            .is_none());
    }

    #[test]
    fn audit_projection_keeps_identity_snapshots_and_omits_sensitive_columns() {
        let actor_id = Uuid::new_v4();
        let target_id = Uuid::new_v4();
        let projection = AuditProjectionItem {
            event_id: Uuid::new_v4(),
            happened_at: timestamp(3),
            actor_kind: AuditActorKind::User,
            actor_user_id: Some(actor_id),
            target_user_id: target_id,
            action: "role_changed".into(),
            outcome: "success".into(),
            reason: "role_assignment".into(),
            before_role: Some("user".into()),
            after_role: Some("support".into()),
        };

        let serialized = to_value(projection).expect("serialize minimized audit projection");
        let object = serialized.as_object().expect("audit projection object");
        let mut keys = object.keys().map(String::as_str).collect::<Vec<_>>();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "action",
                "actor_kind",
                "actor_user_id",
                "after_role",
                "before_role",
                "event_id",
                "happened_at",
                "outcome",
                "reason",
                "target_user_id",
            ]
        );
        assert_eq!(serialized["actor_user_id"], actor_id.to_string());
        assert_eq!(serialized["target_user_id"], target_id.to_string());
        for forbidden in [
            "actor_session_id",
            "session_id",
            "metadata",
            "database_session_user",
            "access_token",
            "refresh_token",
            "token_hash",
            "proof_secret",
            "credentials",
        ] {
            assert!(serialized.get(forbidden).is_none(), "field {forbidden}");
        }
        assert_eq!(
            serialized,
            json!({
                "event_id": serialized["event_id"],
                "happened_at": serialized["happened_at"],
                "actor_kind": "user",
                "actor_user_id": actor_id,
                "target_user_id": target_id,
                "action": "role_changed",
                "outcome": "success",
                "reason": "role_assignment",
                "before_role": "user",
                "after_role": "support",
            })
        );
    }
}
