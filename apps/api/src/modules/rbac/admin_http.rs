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

enum AdministrativeRead {
    Context(String),
    Users(String, UsersQuery),
    User(String, Uuid),
    Sessions(String, Uuid, SmallPageQuery),
    Audit(String, AuditQuery),
}

impl AdministrativeRead {
    fn token(&self) -> &str {
        match self {
            Self::Context(token)
            | Self::Users(token, _)
            | Self::User(token, _)
            | Self::Sessions(token, _, _)
            | Self::Audit(token, _) => token,
        }
    }
}

#[derive(Clone)]
struct AdministrativeConnection(
    std::sync::Arc<tokio::sync::Mutex<Option<sqlx::pool::PoolConnection<sqlx::Postgres>>>>,
);

struct AdministrativeAdmissionPermit(Option<tokio::sync::OwnedSemaphorePermit>);

impl AdministrativeAdmissionPermit {
    fn release(mut self) {
        drop(self.0.take());
    }

    fn forget(mut self) {
        if let Some(permit) = self.0.take() {
            permit.forget();
        }
    }
}

// Fail closed if the supervisor unwinds before cleanup proves its lease is resolved
impl Drop for AdministrativeAdmissionPermit {
    fn drop(&mut self) {
        if let Some(permit) = self.0.take() {
            permit.forget();
        }
    }
}

// Keep a checked-out lease reachable while the supervisor can still unwind
struct AdministrativeReadRecovery {
    connection: AdministrativeConnection,
    local_connection: Option<sqlx::pool::PoolConnection<sqlx::Postgres>>,
    permit: Option<AdministrativeAdmissionPermit>,
    handler: Option<tokio::task::JoinHandle<Response>>,
    cleanup: Option<tokio::task::JoinHandle<bool>>,
    recovery_attempts: u8,
}

#[derive(Clone, Copy)]
enum AdministrativeConnectionCleanup {
    Close,
    ReturnToPool,
}

impl AdministrativeReadRecovery {
    fn new(connection: AdministrativeConnection, permit: AdministrativeAdmissionPermit) -> Self {
        Self {
            connection,
            local_connection: None,
            permit: Some(permit),
            handler: None,
            cleanup: None,
            recovery_attempts: 0,
        }
    }

    fn release(&mut self) {
        if let Some(permit) = self.permit.take() {
            permit.release();
        }
    }

    fn store_acquired_connection(
        &mut self,
        connection: sqlx::pool::PoolConnection<sqlx::Postgres>,
    ) -> bool {
        self.local_connection = Some(connection);
        match self.connection.0.try_lock() {
            Ok(mut slot) if slot.is_none() => {
                *slot = self.local_connection.take();
                true
            }
            _ => false,
        }
    }

    fn spawn_cleanup(&mut self, action: AdministrativeConnectionCleanup) {
        let connection_owner = self.connection.clone();
        let mut local_connection = self.local_connection.take();
        if matches!(action, AdministrativeConnectionCleanup::Close) {
            if let Some(connection) = local_connection.as_mut() {
                connection.close_on_drop();
            }
        }
        self.cleanup = Some(tokio::spawn(async move {
            let connection = match local_connection {
                Some(connection) => Some(connection),
                None => connection_owner.0.lock().await.take(),
            };
            let Some(mut connection) = connection else {
                return false;
            };
            match action {
                AdministrativeConnectionCleanup::Close => {
                    connection.close_on_drop();
                    matches!(
                        bounded_connection_operation(
                            connection.close(),
                            std::time::Duration::from_secs(5),
                        )
                        .await,
                        Some(Ok(()))
                    )
                }
                AdministrativeConnectionCleanup::ReturnToPool => bounded_connection_operation(
                    connection.return_to_pool(),
                    std::time::Duration::from_secs(3),
                )
                .await
                .is_some(),
            }
        }));
    }

    async fn stop_handler(&mut self) {
        if let Some(handler) = self.handler.as_mut() {
            handler.abort();
            let _ = handler.await;
        }
        self.handler.take();
    }

    async fn has_connection(&self) -> bool {
        self.local_connection.is_some()
            || match self.connection.0.try_lock() {
                Ok(connection) => connection.is_some(),
                Err(_) => true,
            }
    }

    async fn close_owned(mut self) {
        self.stop_handler().await;
        if self.cleanup.is_none() {
            self.spawn_cleanup(AdministrativeConnectionCleanup::Close);
        }
        if let Some(cleanup) = self.cleanup.as_mut() {
            let _ = cleanup.await;
        }
        self.cleanup.take();
        if !self.has_connection().await {
            self.release();
        }
    }

    async fn return_owned(mut self) -> bool {
        self.stop_handler().await;
        self.spawn_cleanup(AdministrativeConnectionCleanup::ReturnToPool);
        let completed = if let Some(cleanup) = self.cleanup.as_mut() {
            cleanup.await.unwrap_or(false)
        } else {
            false
        };
        self.cleanup.take();
        if !self.has_connection().await {
            self.release();
            completed
        } else {
            false
        }
    }
}

impl Drop for AdministrativeReadRecovery {
    fn drop(&mut self) {
        let Some(permit) = self.permit.take() else {
            return;
        };
        if let Some(handler) = self.handler.as_ref() {
            handler.abort();
        }

        let has_connection = self.local_connection.is_some()
            || self.cleanup.is_some()
            || match self.connection.0.try_lock() {
                Ok(connection) => connection.is_some(),
                Err(_) => true,
            };
        if !has_connection {
            permit.release();
            return;
        }
        if self.recovery_attempts >= 2 {
            permit.forget();
            return;
        }

        // Transfer the shared lease to one recovery task after supervisor unwind
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            permit.forget();
            if let Some(connection) = self.local_connection.take() {
                std::mem::forget(connection);
            }
            std::mem::forget(self.connection.clone());
            return;
        };
        let recovery = Self {
            connection: self.connection.clone(),
            local_connection: self.local_connection.take(),
            permit: Some(permit),
            handler: self.handler.take(),
            cleanup: self.cleanup.take(),
            recovery_attempts: self.recovery_attempts + 1,
        };
        drop(runtime.spawn(async move {
            recovery.close_owned().await;
        }));
    }
}

async fn close_uncertain_connection(recovery: AdministrativeReadRecovery) {
    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), recovery.close_owned()).await;
}

async fn bounded_connection_operation<F>(
    operation: F,
    deadline: std::time::Duration,
) -> Option<F::Output>
where
    F: std::future::Future,
{
    tokio::time::timeout(deadline, operation).await.ok()
}

enum AdministrativeAcquire<T, E> {
    Acquired(Result<T, E>),
    ClientDisconnected,
}

async fn acquire_or_client_disconnect<T, E, F>(
    acquire: F,
    reply: &mut tokio::sync::oneshot::Sender<Response>,
) -> AdministrativeAcquire<T, E>
where
    F: std::future::Future<Output = Result<T, E>>,
{
    tokio::select! {
        biased;
        result = acquire => AdministrativeAcquire::Acquired(result),
        _ = reply.closed() => AdministrativeAcquire::ClientDisconnected,
    }
}

enum AdministrativeHandlerOutcome {
    Completed(Response),
    ClientDisconnected,
    DeadlineExceeded,
}

async fn await_administrative_handler(
    handler: &mut Option<tokio::task::JoinHandle<Response>>,
    reply: &mut tokio::sync::oneshot::Sender<Response>,
    deadline: std::time::Duration,
) -> AdministrativeHandlerOutcome {
    let outcome = {
        let Some(task) = handler.as_mut() else {
            return AdministrativeHandlerOutcome::Completed(AdminError::Internal.into_response());
        };
        tokio::select! {
            biased;
            result = task => AdministrativeHandlerOutcome::Completed(
                result.unwrap_or_else(|_| AdminError::Internal.into_response()),
            ),
            _ = reply.closed() => AdministrativeHandlerOutcome::ClientDisconnected,
            _ = tokio::time::sleep(deadline) => AdministrativeHandlerOutcome::DeadlineExceeded,
        }
    };

    if !matches!(&outcome, AdministrativeHandlerOutcome::Completed(_)) {
        if let Some(task) = handler.as_mut() {
            task.abort();
            let _ = task.await;
        }
    }
    handler.take();
    outcome
}

async fn dispatch_read(
    state: AppState,
    connection: AdministrativeConnection,
    read: AdministrativeRead,
) -> Response {
    let mut guard = connection.0.lock().await;
    let Some(database) = guard.as_mut() else {
        return AdminError::ServiceUnavailable.into_response();
    };
    match read {
        AdministrativeRead::Context(token) => admin_read::context(&state, database, &token)
            .await
            .map(ApiResponse::ok)
            .into_response(),
        AdministrativeRead::Users(token, query) => {
            admin_read::list_users(&state, database, &token, query)
                .await
                .map(ApiResponse::ok)
                .into_response()
        }
        AdministrativeRead::User(token, user_id) => {
            admin_read::user_detail(&state, database, &token, user_id)
                .await
                .map(ApiResponse::ok)
                .into_response()
        }
        AdministrativeRead::Sessions(token, user_id, query) => {
            admin_read::user_sessions(&state, database, &token, user_id, query)
                .await
                .map(ApiResponse::ok)
                .into_response()
        }
        AdministrativeRead::Audit(token, query) => {
            admin_read::audit(&state, database, &token, query)
                .await
                .map(ApiResponse::ok)
                .into_response()
        }
    }
}

async fn admitted_read(state: AppState, read: AdministrativeRead) -> Result<Response, AdminError> {
    let claims = crate::common::jwt::decode_access_token(read.token(), &state.jwt_access_secret)
        .map_err(|error| match error.kind() {
            jsonwebtoken::errors::ErrorKind::ExpiredSignature => AdminError::SessionExpired,
            _ => AdminError::AuthRequired,
        })?;
    if claims.sub.is_nil() || claims.sid.is_nil() {
        return Err(AdminError::AuthRequired);
    }
    let permit = state
        .administrative_read_admission
        .clone()
        .try_acquire_owned()
        .map_err(|_| AdminError::ServiceUnavailable)?;
    let permit = AdministrativeAdmissionPermit(Some(permit));
    let connection = AdministrativeConnection(std::sync::Arc::new(tokio::sync::Mutex::new(None)));
    let mut recovery = AdministrativeReadRecovery::new(connection.clone(), permit);
    let (mut reply, response) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        use sqlx::Connection;

        if reply.is_closed() {
            recovery.release();
            return;
        }
        let acquired = match acquire_or_client_disconnect(state.db.acquire(), &mut reply).await {
            AdministrativeAcquire::Acquired(Ok(connection)) => connection,
            AdministrativeAcquire::Acquired(Err(_)) => {
                recovery.release();
                let _ = reply.send(AdminError::ServiceUnavailable.into_response());
                return;
            }
            AdministrativeAcquire::ClientDisconnected => {
                recovery.release();
                return;
            }
        };
        if !recovery.store_acquired_connection(acquired) {
            close_uncertain_connection(recovery).await;
            let _ = reply.send(AdminError::ServiceUnavailable.into_response());
            return;
        }
        if reply.is_closed() {
            close_uncertain_connection(recovery).await;
            return;
        }
        let synchronized = {
            let mut guard = connection.0.lock().await;
            match guard.as_mut() {
                Some(database) => matches!(
                    tokio::time::timeout(std::time::Duration::from_secs(12), database.ping(),)
                        .await,
                    Ok(Ok(()))
                ),
                None => false,
            }
        };
        if !synchronized {
            close_uncertain_connection(recovery).await;
            let _ = reply.send(AdminError::ServiceUnavailable.into_response());
            return;
        }
        let handler_outcome = if reply.is_closed() {
            None
        } else {
            let handler_connection = connection.clone();
            recovery.handler = Some(tokio::spawn(dispatch_read(state, handler_connection, read)));
            Some(
                await_administrative_handler(
                    &mut recovery.handler,
                    &mut reply,
                    std::time::Duration::from_secs(12),
                )
                .await,
            )
        };
        if matches!(
            &handler_outcome,
            Some(AdministrativeHandlerOutcome::DeadlineExceeded)
        ) {
            close_uncertain_connection(recovery).await;
            let _ = reply.send(AdminError::ServiceUnavailable.into_response());
            return;
        }
        let handler_response = match handler_outcome {
            Some(AdministrativeHandlerOutcome::Completed(response)) => Some(response),
            Some(AdministrativeHandlerOutcome::ClientDisconnected) | None => None,
            Some(AdministrativeHandlerOutcome::DeadlineExceeded) => unreachable!(),
        };
        let mut guard = connection.0.lock().await;
        let Some(database) = guard.as_mut() else {
            drop(guard);
            recovery.release();
            let _ = reply.send(AdminError::ServiceUnavailable.into_response());
            return;
        };
        let uncertain = handler_response
            .as_ref()
            .is_none_or(|response| response.status().is_server_error());
        if uncertain {
            let rolled_back = match tokio::time::timeout(
                std::time::Duration::from_secs(12),
                sqlx::query("ROLLBACK").execute(&mut **database),
            )
            .await
            {
                Ok(Ok(_)) => true,
                Ok(Err(_)) => {
                    // A queued error from the canceled statement may precede the rollback
                    matches!(
                        tokio::time::timeout(
                            std::time::Duration::from_secs(12),
                            sqlx::query("ROLLBACK").execute(&mut **database),
                        )
                        .await,
                        Ok(Ok(_))
                    )
                }
                Err(_) => false,
            };
            if !rolled_back {
                drop(guard);
                close_uncertain_connection(recovery).await;
                let _ = reply.send(AdminError::ServiceUnavailable.into_response());
                return;
            }
        }
        let synchronized = matches!(
            tokio::time::timeout(std::time::Duration::from_secs(12), database.ping()).await,
            Ok(Ok(()))
        );
        if !synchronized {
            drop(guard);
            close_uncertain_connection(recovery).await;
            let _ = reply.send(AdminError::ServiceUnavailable.into_response());
            return;
        }
        drop(guard);
        match tokio::time::timeout(std::time::Duration::from_secs(3), recovery.return_owned()).await
        {
            Ok(true) => {}
            Ok(false) | Err(_) => {
                let _ = reply.send(AdminError::ServiceUnavailable.into_response());
                return;
            }
        }
        if let Some(response) = handler_response {
            let _ = reply.send(response);
        }
    });
    response.await.map_err(|_| AdminError::ServiceUnavailable)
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
) -> Result<Response, AdminError> {
    let (token, uri) = validate_request(request).await?;
    if uri.query().is_some() {
        return Err(AdminError::InvalidRequest);
    }
    admitted_read(state, AdministrativeRead::Context(token)).await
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
) -> Result<Response, AdminError> {
    let (token, uri) = validate_request(request).await?;
    let query = users_query(&uri)?;
    admitted_read(state, AdministrativeRead::Users(token, query)).await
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
) -> Result<Response, AdminError> {
    let Path(raw) = path.map_err(|_| AdminError::InvalidRequest)?;
    let (token, uri) = validate_request(request).await?;
    if uri.query().is_some() {
        return Err(AdminError::InvalidRequest);
    }
    let target = target_uuid(&raw)?;
    admitted_read(state, AdministrativeRead::User(token, target)).await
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
) -> Result<Response, AdminError> {
    let Path(raw) = path.map_err(|_| AdminError::InvalidRequest)?;
    let (token, uri) = validate_request(request).await?;
    let target = target_uuid(&raw)?;
    let query = small_page(&uri)?;
    admitted_read(state, AdministrativeRead::Sessions(token, target, query)).await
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
) -> Result<Response, AdminError> {
    let (token, uri) = validate_request(request).await?;
    let query = audit_query(&uri)?;
    admitted_read(state, AdministrativeRead::Audit(token, query)).await
}

#[cfg(test)]
mod lifecycle_tests {
    use super::*;
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };

    struct DropFlag(Arc<AtomicBool>);

    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn bounded_connection_operation_drops_expired_io_before_returning() {
        let dropped = Arc::new(AtomicBool::new(false));
        let semaphore = Arc::new(tokio::sync::Semaphore::new(1));
        let permit = semaphore.clone().acquire_owned().await.unwrap();
        let operation_dropped = dropped.clone();
        let operation = async move {
            let _drop_flag = DropFlag(operation_dropped);
            std::future::pending::<()>().await;
        };

        assert!(
            bounded_connection_operation(operation, std::time::Duration::ZERO)
                .await
                .is_none()
        );
        assert!(dropped.load(Ordering::SeqCst));
        drop(permit);
        assert!(semaphore.try_acquire().is_ok());
    }

    #[tokio::test]
    async fn disconnected_client_cancels_pending_pool_acquisition() {
        let (mut reply, receiver) = tokio::sync::oneshot::channel::<Response>();
        drop(receiver);
        let dropped = Arc::new(AtomicBool::new(false));
        let acquire_dropped = dropped.clone();
        let acquire = async move {
            let _drop_flag = DropFlag(acquire_dropped);
            std::future::pending::<Result<(), ()>>().await
        };

        assert!(matches!(
            acquire_or_client_disconnect(acquire, &mut reply).await,
            AdministrativeAcquire::ClientDisconnected
        ));
        assert!(dropped.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn ready_pool_acquisition_wins_a_simultaneous_disconnect() {
        let (mut reply, receiver) = tokio::sync::oneshot::channel::<Response>();
        drop(receiver);

        assert!(matches!(
            acquire_or_client_disconnect(std::future::ready(Ok::<_, ()>(7)), &mut reply).await,
            AdministrativeAcquire::Acquired(Ok(7))
        ));
    }

    #[tokio::test]
    async fn handler_deadline_aborts_and_joins_without_returning_handler_data() {
        let dropped = Arc::new(AtomicBool::new(false));
        let handler_dropped = dropped.clone();
        let (started_sender, started_receiver) = tokio::sync::oneshot::channel();
        let handler = tokio::spawn(async move {
            let _drop_flag = DropFlag(handler_dropped);
            let _ = started_sender.send(());
            std::future::pending::<Response>().await
        });
        started_receiver.await.unwrap();

        let mut handler = Some(handler);
        let (mut reply, _receiver) = tokio::sync::oneshot::channel::<Response>();
        assert!(matches!(
            await_administrative_handler(&mut handler, &mut reply, std::time::Duration::ZERO,)
                .await,
            AdministrativeHandlerOutcome::DeadlineExceeded
        ));
        assert!(handler.is_none());
        assert!(dropped.load(Ordering::SeqCst));
    }
}
