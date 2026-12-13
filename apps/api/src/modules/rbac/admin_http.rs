use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AssignedRole {
    User,
    Admin,
    Support,
}
#[derive(Debug, Clone, Copy, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum EffectiveRole {
    Owner,
    Admin,
    Support,
}
#[derive(Debug, Clone, Copy, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AuditRoleSnapshot {
    User,
    Admin,
    Support,
    Owner,
}
#[derive(Debug, Clone, Copy, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AccountStatus {
    Active,
    PendingVerification,
    Disabled,
    Locked,
    Suspended,
}
#[derive(Debug, Clone, Copy, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AdminCapability {
    AccessAdministrativePanel,
    ListUsers,
    ViewAccountDetails,
    SendPasswordRecoveryEmail,
    ResendEmailVerification,
    ViewThirdPartySessions,
    RevokeThirdPartySessions,
    SuspendAccounts,
    DisableAccounts,
    ReactivateAccounts,
    AssignAdminRole,
    AssignSupportRole,
    ViewAdministrativeAudit,
}
#[derive(Debug, Clone, Copy, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AdminOperation {
    ChangeRole,
    SuspendAccount,
    DisableAccount,
    ReactivateAccount,
    RevokeSession,
    SendPasswordRecoveryEmail,
    ResendEmailVerification,
}
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AdminSessionAssurance {
    LocalPasswordTotpCurrentEpoch,
}
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AdminSuccessStatus {
    Ok,
}
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AdminFailureStatus {
    Error,
}
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub(crate) enum AdminErrorCode {
    AdminInvalidRequest,
    AuthRequired,
    SessionExpired,
    SessionRevoked,
    AdminForbidden,
    AdminAssuranceRequired,
    AdminTargetNotFound,
    AdminServiceUnavailable,
    AdminInternalError,
}

fn eligible_true_schema() -> utoipa::openapi::schema::Object {
    utoipa::openapi::schema::ObjectBuilder::new()
        .schema_type(utoipa::openapi::schema::Type::Boolean)
        .enum_values(Some([true]))
        .build()
}

#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct AdminContext {
    pub actor_user_id: Uuid,
    pub assigned_role: AssignedRole,
    pub effective_role: EffectiveRole,
    #[schema(schema_with = eligible_true_schema)]
    pub account_eligible: bool,
    #[schema(value_type = AdminSessionAssurance, example = "local_password_totp_current_epoch")]
    pub session_assurance: &'static str,
    pub capabilities: Vec<AdminCapability>,
    #[schema(max_items = 0)]
    pub available_operations: Vec<AdminOperation>,
}
#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct AdminAccount {
    pub user_id: Uuid,
    pub email: String,
    pub assigned_role: AssignedRole,
    pub status: AccountStatus,
    pub email_verified: bool,
}
#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct UsersPage {
    pub items: Vec<AdminAccount>,
    pub total: i64,
    pub limit: i64,
    pub offset: i64,
}
#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct AdminUserDetail {
    #[serde(flatten)]
    pub account: AdminAccount,
    #[schema(max_items = 0)]
    pub available_actions: Vec<AdminOperation>,
}
#[derive(Debug, Clone, Copy, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DeviceCategory {
    Desktop,
    Mobile,
    Tablet,
    Unknown,
}
#[derive(Debug, Clone, Copy, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SessionState {
    Active,
    Revoked,
}
#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct SessionView {
    pub device_category: DeviceCategory,
    pub created_at: DateTime<Utc>,
    #[schema(required = true)]
    pub last_seen_at: Option<DateTime<Utc>>,
    pub expires_at: DateTime<Utc>,
    pub state: SessionState,
}
#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct SessionPage {
    pub items: Vec<SessionView>,
    pub has_more: bool,
    pub limit: i64,
    pub offset: i64,
}
#[derive(Debug, Clone, Copy, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AuditActorKind {
    User,
    PrivateProvisioner,
}
#[derive(Debug, Clone, Copy, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AuditAction {
    OwnerProvisioned,
    RoleChanged,
    UserSuspended,
    UserDisabled,
    UserReactivated,
    SessionsRevoked,
    AdministrativeRecoveryDispatched,
    EmailVerificationDispatched,
}
#[derive(Debug, Clone, Copy, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AuditOutcome {
    Success,
    Denied,
}
#[derive(Debug, Clone, Copy, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AuditReason {
    OwnerProvisioning,
    RoleAssignment,
    StatusChange,
    SessionRevocation,
    RecoveryDispatch,
    VerificationDispatch,
    Unauthorized,
    InvalidTarget,
    InvalidState,
    ProtectedOwner,
}
#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct AuditIdentity {
    #[schema(required = true)]
    pub display_name: Option<String>,
    pub email: String,
}
#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct AuditView {
    pub event_id: Uuid,
    pub happened_at: DateTime<Utc>,
    pub actor_kind: AuditActorKind,
    #[schema(required = true)]
    pub actor_user_id: Option<Uuid>,
    pub target_user_id: Uuid,
    pub action: AuditAction,
    pub outcome: AuditOutcome,
    pub reason: AuditReason,
    #[schema(required = true)]
    pub before_role: Option<AuditRoleSnapshot>,
    #[schema(required = true)]
    pub after_role: Option<AuditRoleSnapshot>,
    #[schema(required = true)]
    pub before_status: Option<AccountStatus>,
    #[schema(required = true)]
    pub after_status: Option<AccountStatus>,
    #[schema(required = true)]
    pub actor_effective_role_at_event: Option<AuditRoleSnapshot>,
    /// Null when the account is absent or outside the actor's permitted target scope
    #[schema(required = true)]
    pub actor_current_identity: Option<AuditIdentity>,
    /// Null when the account is absent or outside the actor's permitted target scope
    #[schema(required = true)]
    pub target_current_identity: Option<AuditIdentity>,
}
#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct AuditPage {
    pub items: Vec<AuditView>,
    pub has_more: bool,
    pub limit: i64,
    pub offset: i64,
}
#[derive(Debug)]
pub(crate) struct UsersQuery {
    pub search: Option<String>,
    pub limit: i64,
    pub offset: i64,
}
#[derive(Debug)]
pub(crate) struct SmallPageQuery {
    pub limit: i64,
    pub offset: i64,
}
#[derive(Debug)]
pub(crate) struct AuditQuery {
    pub target_user_id: Option<Uuid>,
    pub limit: i64,
    pub offset: i64,
}
#[derive(Debug)]
pub(crate) enum AdminError {
    InvalidRequest,
    AuthRequired,
    SessionExpired,
    SessionRevoked,
    Forbidden,
    AssuranceRequired,
    TargetNotFound,
    ServiceUnavailable,
    Internal,
}

use super::admin_read;
use crate::{common::response::ApiResponse, AppState};
use axum::{
    body::to_bytes,
    extract::{rejection::PathRejection, Path, Query, Request, State},
    http::{header, HeaderValue, StatusCode, Uri},
    middleware::Next,
    response::{IntoResponse, Response},
    routing::get,
    Router,
};

impl IntoResponse for AdminError {
    fn into_response(self) -> Response {
        let (status, code, message) = match self {
            Self::InvalidRequest => (
                StatusCode::BAD_REQUEST,
                "ADMIN_INVALID_REQUEST",
                "Invalid request",
            ),
            Self::AuthRequired => (
                StatusCode::UNAUTHORIZED,
                "AUTH_REQUIRED",
                "Authentication required",
            ),
            Self::SessionExpired => (
                StatusCode::UNAUTHORIZED,
                "SESSION_EXPIRED",
                "Session expired",
            ),
            Self::SessionRevoked => (
                StatusCode::UNAUTHORIZED,
                "SESSION_REVOKED",
                "Session revoked",
            ),
            Self::Forbidden => (
                StatusCode::FORBIDDEN,
                "ADMIN_FORBIDDEN",
                "Administrative access denied",
            ),
            Self::AssuranceRequired => (
                StatusCode::FORBIDDEN,
                "ADMIN_ASSURANCE_REQUIRED",
                "Administrative assurance required",
            ),
            Self::TargetNotFound => (
                StatusCode::NOT_FOUND,
                "ADMIN_TARGET_NOT_FOUND",
                "Target not found",
            ),
            Self::ServiceUnavailable => (
                StatusCode::SERVICE_UNAVAILABLE,
                "ADMIN_SERVICE_UNAVAILABLE",
                "Administrative service unavailable",
            ),
            Self::Internal => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "ADMIN_INTERNAL_ERROR",
                "Internal server error",
            ),
        };
        let mut response = (
            status,
            axum::Json(
                serde_json::json!({"status":"error", "error":{"code":code,"message":message}}),
            ),
        )
            .into_response();
        if status == StatusCode::UNAUTHORIZED {
            response
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        }
        response
    }
}

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route("/admin/context", get(context_handler))
        .route("/admin/users", get(users_handler))
        .route("/admin/users/{user_id}", get(user_handler))
        .route("/admin/users/{user_id}/sessions", get(sessions_handler))
        .route("/admin/audit", get(audit_handler))
}

pub(crate) async fn private_admin_cache(request: Request, next: Next) -> Response {
    let path = request.uri().path();
    let admin = path == "/admin" || path.starts_with("/admin/");
    let mut response = next.run(request).await;
    if admin {
        if response.status() == StatusCode::UNAUTHORIZED {
            response
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        }
        if response.status() == StatusCode::INTERNAL_SERVER_ERROR {
            let previous_headers = std::mem::take(response.headers_mut());
            response = AdminError::Internal.into_response();
            for (name, value) in &previous_headers {
                if !matches!(
                    name.as_str(),
                    "content-type"
                        | "content-length"
                        | "content-encoding"
                        | "transfer-encoding"
                        | "etag"
                        | "content-range"
                ) {
                    response.headers_mut().append(name, value.clone());
                }
            }
        }
        response.headers_mut().insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("private, no-store"),
        );
    }
    response
}

fn valid_query_encoding(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let Some(high) = bytes.get(index + 1).and_then(|c| (*c as char).to_digit(16)) else {
                return false;
            };
            let Some(low) = bytes.get(index + 2).and_then(|c| (*c as char).to_digit(16)) else {
                return false;
            };
            decoded.push((high * 16 + low) as u8);
            index += 3;
        } else {
            decoded.push(bytes[index]);
            index += 1;
        }
    }
    !decoded.contains(&0) && std::str::from_utf8(&decoded).is_ok()
}

async fn validate_request(request: Request) -> Result<(String, Uri), AdminError> {
    let (parts, body) = request.into_parts();
    if parts
        .uri
        .query()
        .is_some_and(|query| !valid_query_encoding(query))
    {
        return Err(AdminError::InvalidRequest);
    }
    let mut authorization = parts.headers.get_all(header::AUTHORIZATION).iter();
    let value = authorization.next().ok_or(AdminError::AuthRequired)?;
    if authorization.next().is_some() {
        return Err(AdminError::AuthRequired);
    }
    let value = value.to_str().map_err(|_| AdminError::AuthRequired)?;
    let (scheme, credentials) = value.split_once(' ').ok_or(AdminError::AuthRequired)?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return Err(AdminError::AuthRequired);
    }
    let token = credentials.trim_start_matches(' ');
    let (base, padding) = token.split_once('=').unwrap_or((token, ""));
    if base.is_empty()
        || !base.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'+' | b'/')
        })
        || !padding.bytes().all(|byte| byte == b'=')
    {
        return Err(AdminError::AuthRequired);
    }
    let token = token.to_owned();
    let bytes = tokio::time::timeout(std::time::Duration::from_secs(3), to_bytes(body, 8192))
        .await
        .map_err(|_| AdminError::InvalidRequest)?
        .map_err(|_| AdminError::InvalidRequest)?;
    if !bytes.is_empty() {
        return Err(AdminError::InvalidRequest);
    }
    Ok((token, parts.uri))
}
fn target_uuid(value: &str) -> Result<Uuid, AdminError> {
    let id = Uuid::parse_str(value).map_err(|_| AdminError::InvalidRequest)?;
    if id.is_nil() {
        return Err(AdminError::InvalidRequest);
    }
    Ok(id)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawUsersQuery {
    search: Option<String>,
    limit: Option<i64>,
    offset: Option<i64>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSmallPage {
    limit: Option<i64>,
    offset: Option<i64>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAuditQuery {
    target_user_id: Option<String>,
    limit: Option<i64>,
    offset: Option<i64>,
}
fn bounds(limit: Option<i64>, offset: Option<i64>, maximum: i64) -> Result<(i64, i64), AdminError> {
    let limit = limit.unwrap_or(20);
    let offset = offset.unwrap_or(0);
    if !(1..=maximum).contains(&limit) || !(0..=100_000).contains(&offset) {
        return Err(AdminError::InvalidRequest);
    }
    Ok((limit, offset))
}
fn users_query(uri: &Uri) -> Result<UsersQuery, AdminError> {
    let Query(raw) =
        Query::<RawUsersQuery>::try_from_uri(uri).map_err(|_| AdminError::InvalidRequest)?;
    let (limit, offset) = bounds(raw.limit, raw.offset, 100)?;
    let search = raw
        .search
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    if search.as_ref().is_some_and(|s| s.chars().count() > 254) {
        return Err(AdminError::InvalidRequest);
    }
    Ok(UsersQuery {
        search,
        limit,
        offset,
    })
}
fn small_page(uri: &Uri) -> Result<SmallPageQuery, AdminError> {
    let Query(raw) =
        Query::<RawSmallPage>::try_from_uri(uri).map_err(|_| AdminError::InvalidRequest)?;
    let (limit, offset) = bounds(raw.limit, raw.offset, 50)?;
    Ok(SmallPageQuery { limit, offset })
}
fn audit_query(uri: &Uri) -> Result<AuditQuery, AdminError> {
    let Query(raw) =
        Query::<RawAuditQuery>::try_from_uri(uri).map_err(|_| AdminError::InvalidRequest)?;
    let (limit, offset) = bounds(raw.limit, raw.offset, 50)?;
    let target_user_id = raw.target_user_id.as_deref().map(target_uuid).transpose()?;
    Ok(AuditQuery {
        target_user_id,
        limit,
        offset,
    })
}

#[derive(ToSchema)]
#[schema(example = json!({"status":"ok","data":{"actor_user_id":"11111111-1111-4111-8111-111111111111","assigned_role":"user","effective_role":"owner","account_eligible":true,"session_assurance":"local_password_totp_current_epoch","capabilities":["access_administrative_panel","list_users","view_account_details","send_password_recovery_email","resend_email_verification","view_third_party_sessions","revoke_third_party_sessions","suspend_accounts","disable_accounts","reactivate_accounts","assign_admin_role","assign_support_role","view_administrative_audit"],"available_operations":[]}}))]
pub(crate) struct ContextResponse {
    #[schema(value_type = AdminSuccessStatus)]
    status: String,
    data: AdminContext,
}
#[derive(ToSchema)]
#[schema(example = json!({"status":"ok","data":{"items":[{"user_id":"22222222-2222-4222-8222-222222222222","email":"user@example.test","assigned_role":"user","status":"active","email_verified":true}],"total":1,"limit":20,"offset":0}}))]
pub(crate) struct UsersResponse {
    #[schema(value_type = AdminSuccessStatus)]
    status: String,
    data: UsersPage,
}
#[derive(ToSchema)]
#[schema(example = json!({"status":"ok","data":{"user_id":"22222222-2222-4222-8222-222222222222","email":"user@example.test","assigned_role":"user","status":"active","email_verified":true,"available_actions":[]}}))]
pub(crate) struct UserResponse {
    #[schema(value_type = AdminSuccessStatus)]
    status: String,
    data: AdminUserDetail,
}
#[derive(ToSchema)]
#[schema(example = json!({"status":"ok","data":{"items":[{"device_category":"desktop","created_at":"2026-12-13T12:00:00Z","last_seen_at":null,"expires_at":"2026-12-14T12:00:00Z","state":"active"}],"has_more":false,"limit":20,"offset":0}}))]
pub(crate) struct SessionsResponse {
    #[schema(value_type = AdminSuccessStatus)]
    status: String,
    data: SessionPage,
}
#[derive(ToSchema)]
#[schema(example = json!({"status":"ok","data":{"items":[{"event_id":"33333333-3333-4333-8333-333333333333","happened_at":"2026-12-13T12:00:00Z","actor_kind":"private_provisioner","actor_user_id":null,"target_user_id":"22222222-2222-4222-8222-222222222222","action":"owner_provisioned","outcome":"success","reason":"owner_provisioning","before_role":"user","after_role":"owner","before_status":null,"after_status":null,"actor_effective_role_at_event":null,"actor_current_identity":null,"target_current_identity":null}],"has_more":false,"limit":20,"offset":0}}))]
pub(crate) struct AuditResponse {
    #[schema(value_type = AdminSuccessStatus)]
    status: String,
    data: AuditPage,
}
#[derive(ToSchema)]
pub(crate) struct AdminErrorDetail {
    #[schema(value_type = AdminErrorCode)]
    code: String,
    message: String,
}
#[derive(ToSchema)]
#[schema(example = json!({"status":"error","error":{"code":"ADMIN_INVALID_REQUEST","message":"Invalid request"}}))]
pub(crate) struct AdminErrorResponse {
    #[schema(value_type = AdminFailureStatus)]
    status: String,
    error: AdminErrorDetail,
}

#[utoipa::path(
    get, path = "/admin/context", tag = "admin", security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Current eligible administrative context", body = ContextResponse),
        (status = 400, description = "ADMIN_INVALID_REQUEST: invalid query or body", body = AdminErrorResponse),
        (status = 401, description = "AUTH_REQUIRED, SESSION_EXPIRED or SESSION_REVOKED", headers(("WWW-Authenticate" = String, description = "Bearer authentication challenge")), body = AdminErrorResponse),
        (status = 403, description = "ADMIN_FORBIDDEN or ADMIN_ASSURANCE_REQUIRED", body = AdminErrorResponse),
        (status = 500, description = "ADMIN_INTERNAL_ERROR: internal error", body = AdminErrorResponse),
        (status = 503, description = "ADMIN_SERVICE_UNAVAILABLE: administrative service unavailable", body = AdminErrorResponse)
    )
)]
pub(crate) async fn context_handler(
    State(state): State<AppState>,
    request: Request,
) -> Result<ApiResponse<AdminContext>, AdminError> {
    let (token, uri) = validate_request(request).await?;
    if uri.query().is_some() {
        return Err(AdminError::InvalidRequest);
    }
    Ok(ApiResponse::ok(admin_read::context(&state, &token).await?))
}

#[utoipa::path(
    get, path = "/admin/users", tag = "admin", security(("bearer_auth" = [])),
    params(
        ("search" = Option<String>, Query, description = "Trimmed literal case-insensitive email substring, maximum 254 Unicode characters"),
        ("limit" = Option<i64>, Query, minimum = 1, maximum = 100, description = "Page size, default 20"),
        ("offset" = Option<i64>, Query, minimum = 0, maximum = 100000, description = "Page offset, default 0")
    ),
    responses(
        (status = 200, description = "Scoped account page", body = UsersResponse),
        (status = 400, description = "ADMIN_INVALID_REQUEST: invalid query or body", body = AdminErrorResponse),
        (status = 401, description = "AUTH_REQUIRED, SESSION_EXPIRED or SESSION_REVOKED", headers(("WWW-Authenticate" = String, description = "Bearer authentication challenge")), body = AdminErrorResponse),
        (status = 403, description = "ADMIN_FORBIDDEN or ADMIN_ASSURANCE_REQUIRED", body = AdminErrorResponse),
        (status = 500, description = "ADMIN_INTERNAL_ERROR: internal error", body = AdminErrorResponse),
        (status = 503, description = "ADMIN_SERVICE_UNAVAILABLE: administrative service unavailable", body = AdminErrorResponse)
    )
)]
pub(crate) async fn users_handler(
    State(state): State<AppState>,
    request: Request,
) -> Result<ApiResponse<UsersPage>, AdminError> {
    let (token, uri) = validate_request(request).await?;
    let query = users_query(&uri)?;
    Ok(ApiResponse::ok(
        admin_read::list_users(&state, &token, query).await?,
    ))
}

#[utoipa::path(
    get, path = "/admin/users/{user_id}", tag = "admin", security(("bearer_auth" = [])),
    params(("user_id" = Uuid, Path, description = "Non-nil target UUID")),
    responses(
        (status = 200, description = "Scoped account detail", body = UserResponse),
        (status = 400, description = "ADMIN_INVALID_REQUEST: invalid target, query or body", body = AdminErrorResponse),
        (status = 401, description = "AUTH_REQUIRED, SESSION_EXPIRED or SESSION_REVOKED", headers(("WWW-Authenticate" = String, description = "Bearer authentication challenge")), body = AdminErrorResponse),
        (status = 403, description = "ADMIN_FORBIDDEN or ADMIN_ASSURANCE_REQUIRED", body = AdminErrorResponse),
        (status = 404, description = "ADMIN_TARGET_NOT_FOUND: target unavailable", body = AdminErrorResponse),
        (status = 500, description = "ADMIN_INTERNAL_ERROR: internal error", body = AdminErrorResponse),
        (status = 503, description = "ADMIN_SERVICE_UNAVAILABLE: administrative service unavailable", body = AdminErrorResponse)
    )
)]
pub(crate) async fn user_handler(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    request: Request,
) -> Result<ApiResponse<AdminUserDetail>, AdminError> {
    let Path(raw) = path.map_err(|_| AdminError::InvalidRequest)?;
    let (token, uri) = validate_request(request).await?;
    if uri.query().is_some() {
        return Err(AdminError::InvalidRequest);
    }
    let target = target_uuid(&raw)?;
    Ok(ApiResponse::ok(
        admin_read::user_detail(&state, &token, target).await?,
    ))
}

#[utoipa::path(
    get, path = "/admin/users/{user_id}/sessions", tag = "admin", security(("bearer_auth" = [])),
    params(
        ("user_id" = Uuid, Path, description = "Non-nil target UUID"),
        ("limit" = Option<i64>, Query, minimum = 1, maximum = 50, description = "Page size, default 20"),
        ("offset" = Option<i64>, Query, minimum = 0, maximum = 100000, description = "Page offset, default 0")
    ),
    responses(
        (status = 200, description = "Minimized scoped session page", body = SessionsResponse),
        (status = 400, description = "ADMIN_INVALID_REQUEST: invalid target, query or body", body = AdminErrorResponse),
        (status = 401, description = "AUTH_REQUIRED, SESSION_EXPIRED or SESSION_REVOKED", headers(("WWW-Authenticate" = String, description = "Bearer authentication challenge")), body = AdminErrorResponse),
        (status = 403, description = "ADMIN_FORBIDDEN or ADMIN_ASSURANCE_REQUIRED", body = AdminErrorResponse),
        (status = 404, description = "ADMIN_TARGET_NOT_FOUND: target unavailable", body = AdminErrorResponse),
        (status = 500, description = "ADMIN_INTERNAL_ERROR: internal error", body = AdminErrorResponse),
        (status = 503, description = "ADMIN_SERVICE_UNAVAILABLE: administrative service unavailable", body = AdminErrorResponse)
    )
)]
pub(crate) async fn sessions_handler(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    request: Request,
) -> Result<ApiResponse<SessionPage>, AdminError> {
    let Path(raw) = path.map_err(|_| AdminError::InvalidRequest)?;
    let (token, uri) = validate_request(request).await?;
    let target = target_uuid(&raw)?;
    let query = small_page(&uri)?;
    Ok(ApiResponse::ok(
        admin_read::user_sessions(&state, &token, target, query).await?,
    ))
}

#[utoipa::path(
    get, path = "/admin/audit", tag = "admin", security(("bearer_auth" = [])),
    params(
        ("target_user_id" = Option<Uuid>, Query, description = "Optional non-nil target UUID"),
        ("limit" = Option<i64>, Query, minimum = 1, maximum = 50, description = "Page size, default 20"),
        ("offset" = Option<i64>, Query, minimum = 0, maximum = 100000, description = "Page offset, default 0")
    ),
    responses(
        (status = 200, description = "Minimized global administrative audit page", body = AuditResponse),
        (status = 400, description = "ADMIN_INVALID_REQUEST: invalid query or body", body = AdminErrorResponse),
        (status = 401, description = "AUTH_REQUIRED, SESSION_EXPIRED or SESSION_REVOKED", headers(("WWW-Authenticate" = String, description = "Bearer authentication challenge")), body = AdminErrorResponse),
        (status = 403, description = "ADMIN_FORBIDDEN or ADMIN_ASSURANCE_REQUIRED", body = AdminErrorResponse),
        (status = 500, description = "ADMIN_INTERNAL_ERROR: internal error", body = AdminErrorResponse),
        (status = 503, description = "ADMIN_SERVICE_UNAVAILABLE: administrative service unavailable", body = AdminErrorResponse)
    )
)]
pub(crate) async fn audit_handler(
    State(state): State<AppState>,
    request: Request,
) -> Result<ApiResponse<AuditPage>, AdminError> {
    let (token, uri) = validate_request(request).await?;
    let query = audit_query(&uri)?;
    Ok(ApiResponse::ok(
        admin_read::audit(&state, &token, query).await?,
    ))
}
