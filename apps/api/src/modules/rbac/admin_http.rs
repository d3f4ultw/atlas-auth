use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AssignedRole {
    User,
    Admin,
    Support,
}
#[derive(Debug, Clone, Copy, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum EffectiveRole {
    Owner,
    Admin,
    Support,
}
#[derive(Debug, Clone, Copy, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AuditRoleSnapshot {
    User,
    Admin,
    Support,
    Owner,
}
#[derive(Debug, Clone, Copy, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AccountStatus {
    Active,
    PendingVerification,
    Disabled,
    Locked,
    Suspended,
}
#[derive(Debug, Clone, Copy, Deserialize, Serialize, ToSchema)]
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
#[derive(Debug, Clone, Copy, Deserialize, Serialize, ToSchema)]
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
    AdminConfirmationFailed,
    AdminProofInvalid,
    AdminProofConsumed,
    AdminProofExpired,
    AdminStateConflict,
    AdminOperationConflict,
    AdminTargetIneligible,
    AdminRateLimited,
    AdminOperationUnavailable,
    AdminOutcomeUnknown,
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
    pub available_actions: Vec<AdminOperation>,
}
#[derive(Debug, Clone, Copy, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DeviceCategory {
    Desktop,
    Mobile,
    Tablet,
    Unknown,
}
#[derive(Debug, Clone, Copy, Deserialize, Serialize, ToSchema)]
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
#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct ManageableSessionView {
    pub management_id: Uuid,
    pub device_category: DeviceCategory,
    pub created_at: DateTime<Utc>,
    #[schema(required = true)]
    pub last_seen_at: Option<DateTime<Utc>>,
    pub expires_at: DateTime<Utc>,
    pub state: SessionState,
}
#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct ManageableSessionPage {
    pub items: Vec<ManageableSessionView>,
    pub has_more: bool,
    pub limit: i64,
    pub offset: i64,
}
#[derive(Debug, Clone, Copy, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AuditActorKind {
    User,
    PrivateProvisioner,
}
#[derive(Debug, Clone, Copy, Deserialize, Serialize, ToSchema)]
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
    PasswordRecoveryRequested,
    EmailVerificationRequested,
}
#[derive(Debug, Clone, Copy, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AuditOutcome {
    Success,
    Denied,
}
#[derive(Debug, Clone, Copy, Deserialize, Serialize, ToSchema)]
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
pub(crate) struct OperationLedgerQuery {
    pub limit: i64,
    pub cursor: Option<OperationLedgerCursor>,
    pub recovery: bool,
}
#[derive(Debug, Clone, Serialize, ToSchema)]
pub(crate) struct OperationLedgerCursor {
    pub registered_at: DateTime<Utc>,
    pub operation_id: Uuid,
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
    ConfirmationFailed,
    ProofInvalid,
    ProofConsumed,
    ProofExpired,
    StateConflict,
    OperationConflict,
    TargetIneligible,
    RateLimited,
    OperationUnavailable,
    OutcomeUnknown(Option<Uuid>),
}

use super::admin_read;
use crate::{common::response::ApiResponse, AppState};
use axum::{
    body::to_bytes,
    extract::{rejection::PathRejection, Path, Query, Request, State},
    http::{header, HeaderValue, StatusCode, Uri},
    middleware::Next,
    response::{IntoResponse, Response},
    routing::{get, patch, post},
    Router,
};

impl IntoResponse for AdminError {
    fn into_response(self) -> Response {
        let operation_id = match &self {
            Self::OutcomeUnknown(id) => *id,
            _ => None,
        };
        let (status, code, message) = match self {
            Self::ConfirmationFailed => (
                StatusCode::FORBIDDEN,
                "ADMIN_CONFIRMATION_FAILED",
                "Administrative confirmation failed",
            ),
            Self::ProofInvalid => (
                StatusCode::FORBIDDEN,
                "ADMIN_PROOF_INVALID",
                "Administrative proof invalid",
            ),
            Self::ProofConsumed => (
                StatusCode::CONFLICT,
                "ADMIN_PROOF_CONSUMED",
                "Administrative proof consumed",
            ),
            Self::ProofExpired => (
                StatusCode::GONE,
                "ADMIN_PROOF_EXPIRED",
                "Administrative proof expired",
            ),
            Self::StateConflict => (
                StatusCode::CONFLICT,
                "ADMIN_STATE_CONFLICT",
                "Target state changed",
            ),
            Self::OperationConflict => (
                StatusCode::CONFLICT,
                "ADMIN_OPERATION_CONFLICT",
                "Operation identifier conflict",
            ),
            Self::TargetIneligible => (
                StatusCode::UNPROCESSABLE_ENTITY,
                "ADMIN_TARGET_INELIGIBLE",
                "Target is ineligible",
            ),
            Self::RateLimited => (
                StatusCode::TOO_MANY_REQUESTS,
                "ADMIN_RATE_LIMITED",
                "Administrative request rate limited",
            ),
            Self::OperationUnavailable => (
                StatusCode::SERVICE_UNAVAILABLE,
                "ADMIN_OPERATION_UNAVAILABLE",
                "Administrative operation unavailable",
            ),
            Self::OutcomeUnknown(_) => (
                StatusCode::SERVICE_UNAVAILABLE,
                "ADMIN_OUTCOME_UNKNOWN",
                "Operation outcome unknown; reconcile before retrying",
            ),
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
        let mut body =
            serde_json::json!({"status":"error", "error":{"code":code,"message":message}});
        if let Some(id) = operation_id {
            body["error"]["operation_id"] = serde_json::json!(id);
        }
        let mut response = (status, axum::Json(body)).into_response();
        if status == StatusCode::TOO_MANY_REQUESTS {
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
        }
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
    ManageableSessions(String, Uuid, SmallPageQuery),
    Audit(String, AuditQuery),
    Operation(String, Uuid),
    VersionedOperation(String, Uuid),
    ResolveOperation(String, Uuid),
    OperationLedger(String, OperationLedgerQuery),
}

impl AdministrativeRead {
    fn token(&self) -> &str {
        match self {
            Self::Context(token)
            | Self::Users(token, _)
            | Self::User(token, _)
            | Self::Sessions(token, _, _)
            | Self::ManageableSessions(token, _, _)
            | Self::Audit(token, _)
            | Self::Operation(token, _)
            | Self::VersionedOperation(token, _)
            | Self::ResolveOperation(token, _)
            | Self::OperationLedger(token, _) => token,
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
        AdministrativeRead::Operation(token, id) => {
            admin_read::operation_status(&state, database, &token, id)
                .await
                .map(ApiResponse::ok)
                .into_response()
        }
        AdministrativeRead::VersionedOperation(token, id) => {
            admin_read::versioned_operation_status(&state, database, &token, id)
                .await
                .map(ApiResponse::ok)
                .into_response()
        }
        AdministrativeRead::ResolveOperation(token, id) => {
            admin_read::resolve_registered_operation(&state, database, &token, id)
                .await
                .map(ApiResponse::ok)
                .into_response()
        }
        AdministrativeRead::OperationLedger(token, query) => {
            admin_read::operation_ledger(&state, database, &token, query)
                .await
                .map(ApiResponse::ok)
                .into_response()
        }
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
        AdministrativeRead::ManageableSessions(token, user_id, query) => {
            admin_read::manageable_sessions(&state, database, &token, user_id, query)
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
        .route(
            "/admin/users/{user_id}/password-recovery",
            post(password_recovery_handler),
        )
        .route(
            "/admin/users/{user_id}/email-verification",
            post(email_verification_handler),
        )
        .route("/admin/confirmations", post(confirmation_handler))
        .route("/admin/confirmations/v2", post(confirmation_v2_handler))
        .route(
            "/admin/operation-references",
            post(operation_reference_handler),
        )
        .route(
            "/admin/operation-references/v2",
            post(operation_reference_v2_handler),
        )
        .route("/admin/operations", get(operation_ledger_handler))
        .route("/admin/users/{user_id}/role", patch(change_role_handler))
        .route("/admin/users/{user_id}/suspend", post(suspend_handler))
        .route("/admin/users/{user_id}/disable", post(disable_handler))
        .route(
            "/admin/users/{user_id}/reactivate",
            post(reactivate_handler),
        )
        .route(
            "/admin/users/{user_id}/sessions/{management_id}/revoke",
            post(revoke_managed_session_handler),
        )
        .route("/admin/operations/{operation_id}", get(operation_handler))
        .route(
            "/admin/operations/{operation_id}/resolve",
            post(resolve_operation_handler),
        )
        .route("/admin/users", get(users_handler))
        .route("/admin/users/{user_id}", get(user_handler))
        .route("/admin/users/{user_id}/sessions", get(sessions_handler))
        .route(
            "/admin/users/{user_id}/manageable-sessions",
            get(manageable_sessions_handler),
        )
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
    let (token, uri, bytes) = request_parts(request).await?;
    if !bytes.is_empty() {
        return Err(AdminError::InvalidRequest);
    }
    Ok((token, uri))
}

async fn request_parts(request: Request) -> Result<(String, Uri, axum::body::Bytes), AdminError> {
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
    Ok((token, parts.uri, bytes))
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
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawOperationStatusQuery {
    version: u8,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawOperationLedgerQuery {
    version: u8,
    view: Option<OperationLedgerView>,
    limit: Option<i64>,
    after_registered_at: Option<DateTime<Utc>>,
    after_operation_id: Option<String>,
}
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum OperationLedgerView {
    Recovery,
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
fn versioned_operation_query(uri: &Uri) -> Result<(), AdminError> {
    let Query(raw) = Query::<RawOperationStatusQuery>::try_from_uri(uri)
        .map_err(|_| AdminError::InvalidRequest)?;
    if raw.version != 2 {
        return Err(AdminError::InvalidRequest);
    }
    Ok(())
}
fn operation_ledger_query(uri: &Uri) -> Result<OperationLedgerQuery, AdminError> {
    let Query(raw) = Query::<RawOperationLedgerQuery>::try_from_uri(uri)
        .map_err(|_| AdminError::InvalidRequest)?;
    if raw.version != 2 {
        return Err(AdminError::InvalidRequest);
    }
    let limit = raw.limit.unwrap_or(50);
    if !(1..=100).contains(&limit) {
        return Err(AdminError::InvalidRequest);
    }
    let cursor = match (raw.after_registered_at, raw.after_operation_id) {
        (Some(registered_at), Some(operation_id)) => Some(OperationLedgerCursor {
            registered_at,
            operation_id: target_uuid(&operation_id)?,
        }),
        (None, None) => None,
        _ => return Err(AdminError::InvalidRequest),
    };
    Ok(OperationLedgerQuery {
        limit,
        cursor,
        recovery: raw.view.is_some(),
    })
}

#[derive(ToSchema)]
#[schema(example = json!({"status":"ok","data":{"actor_user_id":"11111111-1111-4111-8111-111111111111","assigned_role":"user","effective_role":"owner","account_eligible":true,"session_assurance":"local_password_totp_current_epoch","capabilities":["access_administrative_panel","list_users","view_account_details","send_password_recovery_email","resend_email_verification","view_third_party_sessions","revoke_third_party_sessions","suspend_accounts","disable_accounts","reactivate_accounts","assign_admin_role","assign_support_role","view_administrative_audit"],"available_operations":["change_role"]}}))]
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
    #[schema(required = false)]
    operation_id: Option<Uuid>,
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

#[derive(Serialize, ToSchema)]
pub(crate) struct ManageableSessionsResponse {
    status: AdminSuccessStatus,
    data: ManageableSessionPage,
}

#[utoipa::path(
    get, path = "/admin/users/{user_id}/manageable-sessions", tag = "admin", security(("bearer_auth" = [])),
    params(("user_id" = Uuid, Path, description = "Non-nil target UUID"),
        ("limit" = Option<i64>, Query, minimum = 1, maximum = 50, description = "Page size, default 20"),
        ("offset" = Option<i64>, Query, minimum = 0, maximum = 100000, description = "Page offset, default 0")),
    responses((status = 200, description = "Live selectable target sessions", body = ManageableSessionsResponse),
        (status = 400, description = "ADMIN_INVALID_REQUEST", body = AdminErrorResponse),
        (status = 401, description = "AUTH_REQUIRED, SESSION_EXPIRED or SESSION_REVOKED", headers(("WWW-Authenticate" = String, description = "Bearer authentication challenge")), body = AdminErrorResponse),
        (status = 403, description = "ADMIN_FORBIDDEN or ADMIN_ASSURANCE_REQUIRED", body = AdminErrorResponse),
        (status = 404, description = "ADMIN_TARGET_NOT_FOUND", body = AdminErrorResponse),
        (status = 500, description = "ADMIN_INTERNAL_ERROR", body = AdminErrorResponse),
        (status = 503, description = "ADMIN_SERVICE_UNAVAILABLE", body = AdminErrorResponse))
)]
pub(crate) async fn manageable_sessions_handler(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    request: Request,
) -> Result<Response, AdminError> {
    let Path(raw) = path.map_err(|_| AdminError::InvalidRequest)?;
    let (token, uri) = validate_request(request).await?;
    let target = target_uuid(&raw)?;
    let query = small_page(&uri)?;
    admitted_read(
        state,
        AdministrativeRead::ManageableSessions(token, target, query),
    )
    .await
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

// Delegate field validation to Serde while refusing positional struct representations
macro_rules! object_input {
    ($name:ident) => {
        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
            where
                D: serde::Deserializer<'de>,
            {
                struct ObjectVisitor;
                impl<'de> serde::de::Visitor<'de> for ObjectVisitor {
                    type Value = $name;
                    fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                        formatter.write_str("a JSON object")
                    }
                    fn visit_map<M>(self, map: M) -> Result<Self::Value, M::Error>
                    where
                        M: serde::de::MapAccess<'de>,
                    {
                        $name::deserialize(serde::de::value::MapAccessDeserializer::new(map))
                    }
                }
                deserializer.deserialize_map(ObjectVisitor)
            }
        }
    };
}

#[derive(Deserialize, ToSchema)]
#[serde(remote = "Self", deny_unknown_fields)]
pub(crate) struct ExpectedTargetInput {
    assigned_role: AssignedRole,
    status: AccountStatus,
    email_verified: bool,
    #[schema(max_length = 254)]
    email: String,
}
object_input!(ExpectedTargetInput);
impl ExpectedTargetInput {
    fn trusted_comparison(&self) -> Result<super::operation::ExpectedTarget, AdminError> {
        if self.email.is_empty() || self.email.chars().count() > 254 {
            return Err(AdminError::InvalidRequest);
        }
        Ok(super::operation::ExpectedTarget {
            assigned_role: self.assigned_role.policy_role(),
            status: match self.status {
                AccountStatus::Active => "active",
                AccountStatus::PendingVerification => "pending_verification",
                AccountStatus::Disabled => "disabled",
                AccountStatus::Locked => "locked",
                AccountStatus::Suspended => "suspended",
            }
            .to_owned(),
            email_verified: self.email_verified,
            email: self.email.clone(),
        })
    }
}
impl AssignedRole {
    fn policy_role(self) -> super::policy::AssignedRole {
        match self {
            Self::User => super::policy::AssignedRole::User,
            Self::Admin => super::policy::AssignedRole::Admin,
            Self::Support => super::policy::AssignedRole::Support,
        }
    }
}
#[derive(Deserialize, ToSchema)]
#[serde(remote = "Self", deny_unknown_fields)]
pub(crate) struct RoleParameters {
    previous_role: AssignedRole,
    new_role: AssignedRole,
}
object_input!(RoleParameters);
#[derive(Deserialize, ToSchema)]
#[serde(remote = "Self", deny_unknown_fields)]
pub(crate) struct EmptyParameters {}
object_input!(EmptyParameters);
#[derive(Deserialize, ToSchema)]
#[serde(remote = "Self", deny_unknown_fields)]
pub(crate) struct SessionParameters {
    management_id: Uuid,
}
object_input!(SessionParameters);
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ChangeRoleAction {
    ChangeRole,
}
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RevokeSessionAction {
    RevokeSession,
}
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum UnsupportedEmptyAction {
    SuspendAccount,
    DisableAccount,
    ReactivateAccount,
    SendPasswordRecoveryEmail,
    ResendEmailVerification,
}

macro_rules! confirmation_input {
    ($name:ident, $action:ty, $parameters:ty) => {
        #[derive(Deserialize, ToSchema)]
        #[serde(remote = "Self", deny_unknown_fields)]
        pub(crate) struct $name {
            action: $action,
            target_user_id: Uuid,
            expected_target: ExpectedTargetInput,
            #[schema(write_only = true, min_length = 1, max_length = 1024)]
            password: String,
            #[schema(write_only = true, min_length = 6, max_length = 6)]
            totp_code: String,
            parameters: $parameters,
            #[serde(default, deserialize_with = "deserialize_optional_operation_reference")]
            #[schema(required = false, value_type = OperationReferenceInput)]
            operation_reference: Option<OperationReferenceInput>,
        }
        object_input!($name);
    };
}

#[derive(Deserialize, ToSchema)]
#[serde(remote = "Self", deny_unknown_fields)]
pub(crate) struct OperationReferenceInput {
    operation_id: Uuid,
    expires_at: DateTime<Utc>,
    #[schema(pattern = "^[0-9a-f]{64}$", min_length = 64, max_length = 64)]
    tag: String,
}
object_input!(OperationReferenceInput);

fn deserialize_optional_operation_reference<'de, D>(
    deserializer: D,
) -> Result<Option<OperationReferenceInput>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    OperationReferenceInput::deserialize(deserializer).map(Some)
}

impl OperationReferenceInput {
    fn into_reference(
        self,
        registered: bool,
    ) -> Result<super::confirmation::OperationReference, AdminError> {
        if self.operation_id.is_nil()
            || self.tag.len() != 64
            || !self
                .tag
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(AdminError::InvalidRequest);
        }
        Ok(super::confirmation::OperationReference {
            registered,
            operation_id: self.operation_id,
            expires_at: self.expires_at,
            tag: self.tag,
        })
    }
}
confirmation_input!(RoleConfirmationInput, ChangeRoleAction, RoleParameters);
confirmation_input!(
    SessionConfirmationInput,
    RevokeSessionAction,
    SessionParameters
);
confirmation_input!(
    EmptyConfirmationInput,
    UnsupportedEmptyAction,
    EmptyParameters
);

#[derive(Deserialize, ToSchema)]
#[serde(untagged)]
pub(crate) enum ConfirmationInput {
    Role(RoleConfirmationInput),
    Session(SessionConfirmationInput),
    Empty(EmptyConfirmationInput),
}

struct ConfirmationCommon {
    target_user_id: Uuid,
    expected_target: ExpectedTargetInput,
    password: String,
    totp_code: String,
    operation_reference: Option<OperationReferenceInput>,
}

enum ConfirmationIntent {
    Role(RoleParameters),
    Session(SessionParameters),
    Empty(UnsupportedEmptyAction),
}

impl ConfirmationIntent {
    fn operation(
        self,
        expected: &super::operation::ExpectedTarget,
    ) -> Result<super::operation::SensitiveOperation, AdminError> {
        use super::operation::SensitiveOperation as Op;
        Ok(match self {
            Self::Role(parameters) => {
                if expected.assigned_role != parameters.previous_role.policy_role() {
                    return Err(AdminError::StateConflict);
                }
                Op::ChangeRole {
                    previous_role: parameters.previous_role.policy_role(),
                    new_role: parameters.new_role.policy_role(),
                }
            }
            Self::Session(SessionParameters { management_id }) => {
                if management_id.is_nil() {
                    return Err(AdminError::InvalidRequest);
                }
                Op::RevokeSession {
                    target_session_id: management_id,
                }
            }
            Self::Empty(action) => match action {
                UnsupportedEmptyAction::SuspendAccount => Op::SuspendAccount,
                UnsupportedEmptyAction::DisableAccount => Op::DisableAccount,
                UnsupportedEmptyAction::ReactivateAccount => Op::ReactivateAccount,
                UnsupportedEmptyAction::SendPasswordRecoveryEmail => Op::SendPasswordRecoveryEmail,
                UnsupportedEmptyAction::ResendEmailVerification => Op::ResendEmailVerification,
            },
        })
    }
}

impl ConfirmationInput {
    fn into_parts(self) -> (ConfirmationCommon, ConfirmationIntent) {
        macro_rules! unpack {
            ($input:ident, $intent:expr) => {{
                let common = ConfirmationCommon {
                    target_user_id: $input.target_user_id,
                    expected_target: $input.expected_target,
                    password: $input.password,
                    totp_code: $input.totp_code,
                    operation_reference: $input.operation_reference,
                };
                (common, $intent)
            }};
        }
        match self {
            Self::Role(input) => unpack!(input, ConfirmationIntent::Role(input.parameters)),
            Self::Session(input) => unpack!(input, ConfirmationIntent::Session(input.parameters)),
            Self::Empty(input) => unpack!(input, {
                let _ = input.parameters;
                ConfirmationIntent::Empty(input.action)
            }),
        }
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(remote = "Self", deny_unknown_fields)]
pub(crate) struct RoleReferencePrepareInput {
    action: ChangeRoleAction,
    target_user_id: Uuid,
    expected_target: ExpectedTargetInput,
    parameters: RoleParameters,
}
object_input!(RoleReferencePrepareInput);
#[derive(Deserialize, ToSchema)]
#[serde(remote = "Self", deny_unknown_fields)]
pub(crate) struct SessionReferencePrepareInput {
    action: RevokeSessionAction,
    target_user_id: Uuid,
    expected_target: ExpectedTargetInput,
    parameters: SessionParameters,
}
object_input!(SessionReferencePrepareInput);
#[derive(Deserialize, ToSchema)]
#[serde(remote = "Self", deny_unknown_fields)]
pub(crate) struct EmptyReferencePrepareInput {
    action: UnsupportedEmptyAction,
    target_user_id: Uuid,
    expected_target: ExpectedTargetInput,
    parameters: EmptyParameters,
}
object_input!(EmptyReferencePrepareInput);
#[derive(Deserialize, ToSchema)]
#[serde(untagged)]
pub(crate) enum OperationReferenceRequest {
    Role(RoleReferencePrepareInput),
    Session(SessionReferencePrepareInput),
    Empty(EmptyReferencePrepareInput),
}
#[derive(Deserialize, ToSchema)]
#[serde(remote = "Self", deny_unknown_fields)]
pub(crate) struct ProofInput {
    proof_id: Uuid,
    #[schema(write_only = true, min_length = 1, max_length = 256)]
    proof_secret: String,
}
object_input!(ProofInput);
#[derive(Deserialize, ToSchema)]
#[serde(remote = "Self", deny_unknown_fields)]
pub(crate) struct RoleChangeInput {
    /// The proof_id issued by C06 for this exact confirmed intention
    operation_id: Uuid,
    expected_target: ExpectedTargetInput,
    proof: ProofInput,
    previous_role: AssignedRole,
    new_role: AssignedRole,
}
object_input!(RoleChangeInput);
#[derive(Deserialize, ToSchema)]
#[serde(remote = "Self", deny_unknown_fields)]
pub(crate) struct MutationInput {
    operation_id: Uuid,
    expected_target: ExpectedTargetInput,
    proof: ProofInput,
}
object_input!(MutationInput);
#[derive(Serialize, ToSchema)]
pub(crate) struct ConfirmationResult {
    proof_id: Uuid,
    proof_secret: String,
    expires_at: DateTime<Utc>,
}
#[derive(Serialize, ToSchema)]
pub(crate) struct OperationReferenceResult {
    operation_id: Uuid,
    expires_at: DateTime<Utc>,
    #[schema(pattern = "^[0-9a-f]{64}$", min_length = 64, max_length = 64)]
    tag: String,
}
#[derive(ToSchema)]
pub(crate) struct OperationReferenceResponse {
    status: AdminSuccessStatus,
    data: OperationReferenceResult,
}
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum OperationOutcome {
    Committed,
    Unknown,
}

#[derive(Serialize, ToSchema)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub(crate) enum VersionedOperationStatus {
    Pending {
        operation_id: Uuid,
    },
    Committed {
        operation_id: Uuid,
        #[serde(skip_serializing_if = "Option::is_none")]
        dispatch_state: Option<DispatchState>,
    },
    NotExecuted {
        operation_id: Uuid,
    },
    Unknown {
        operation_id: Uuid,
    },
}
#[derive(ToSchema)]
pub(crate) struct VersionedOperationResponse {
    status: AdminSuccessStatus,
    data: VersionedOperationStatus,
}

#[derive(Debug, Clone, Copy, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum OperationRegistrationStatus {
    Registered,
    Prepared,
}
#[derive(Serialize, ToSchema)]
pub(crate) struct OperationLedgerItem {
    pub operation_id: Uuid,
    pub status: OperationRegistrationStatus,
    pub registered_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}
#[derive(Serialize, ToSchema)]
pub(crate) struct OperationLedgerPage {
    pub items: Vec<OperationLedgerItem>,
    #[schema(required = true)]
    pub next_cursor: Option<OperationLedgerCursor>,
}
#[derive(ToSchema)]
pub(crate) struct OperationLedgerResponse {
    status: AdminSuccessStatus,
    data: OperationLedgerPage,
}

#[utoipa::path(post, path = "/admin/operation-references", tag = "admin", security(("bearer_auth" = [])), request_body = OperationReferenceRequest,
    responses((status = 200, description = "Short-lived Rust-authenticated reference bound to the exact current session and administrative intent", body = OperationReferenceResponse),
    (status = 400, description = "ADMIN_INVALID_REQUEST", body = AdminErrorResponse),
    (status = 401, description = "AUTH_REQUIRED, SESSION_EXPIRED, SESSION_REVOKED", body = AdminErrorResponse),
    (status = 403, description = "ADMIN_FORBIDDEN, ADMIN_ASSURANCE_REQUIRED", body = AdminErrorResponse),
    (status = 404, description = "ADMIN_TARGET_NOT_FOUND", body = AdminErrorResponse),
    (status = 409, description = "ADMIN_STATE_CONFLICT", body = AdminErrorResponse),
    (status = 422, description = "ADMIN_TARGET_INELIGIBLE", body = AdminErrorResponse),
    (status = 500, description = "ADMIN_INTERNAL_ERROR", body = AdminErrorResponse),
    (status = 503, description = "ADMIN_OPERATION_UNAVAILABLE, ADMIN_SERVICE_UNAVAILABLE, ADMIN_OUTCOME_UNKNOWN", body = AdminErrorResponse))) ]
pub(crate) async fn operation_reference_handler(
    State(state): State<AppState>,
    request: Request,
) -> Result<Response, AdminError> {
    let (token, input): (_, OperationReferenceRequest) = mutation_body(request).await?;
    let (target_user_id, expected_input, intent) = match input {
        OperationReferenceRequest::Role(value) => (
            value.target_user_id,
            value.expected_target,
            ConfirmationIntent::Role(value.parameters),
        ),
        OperationReferenceRequest::Session(value) => (
            value.target_user_id,
            value.expected_target,
            ConfirmationIntent::Session(value.parameters),
        ),
        OperationReferenceRequest::Empty(value) => (
            value.target_user_id,
            value.expected_target,
            ConfirmationIntent::Empty(value.action),
        ),
    };
    if target_user_id.is_nil() {
        return Err(AdminError::InvalidRequest);
    }
    let expected = expected_input.trusted_comparison()?;
    let operation = intent.operation(&expected)?;
    if !operation.configured_available(&state) {
        let authority = admitted_read(state, AdministrativeRead::Context(token)).await?;
        return if authority.status().is_success() {
            Err(AdminError::OperationUnavailable)
        } else {
            Ok(authority)
        };
    }
    let task_state = state.clone();
    let task_token = token.clone();
    admitted_mutation(
        &state,
        &token,
        None,
        std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        move |connection| {
            Box::pin(async move {
                let reference = super::confirmation::prepare_operation_reference(
                    &task_state,
                    connection,
                    &task_token,
                    target_user_id,
                    operation,
                    &expected,
                )
                .await
                .map_err(|error| mutation_error(error, None))?;
                Ok(ApiResponse::ok(OperationReferenceResult {
                    operation_id: reference.operation_id,
                    expires_at: reference.expires_at,
                    tag: reference.tag,
                })
                .into_response())
            })
        },
    )
    .await
}

#[derive(Serialize, ToSchema)]
pub(crate) struct OperationReferenceV2Result {
    #[schema(example = 2)]
    version: u8,
    operation_id: Uuid,
    expires_at: DateTime<Utc>,
    #[schema(pattern = "^[0-9a-f]{64}$", min_length = 64, max_length = 64)]
    tag: String,
}
#[derive(ToSchema)]
pub(crate) struct OperationReferenceV2Response {
    status: AdminSuccessStatus,
    data: OperationReferenceV2Result,
}

#[utoipa::path(post, path = "/admin/operation-references/v2", tag = "admin", security(("bearer_auth" = [])), request_body = OperationReferenceRequest,
    responses((status = 200, description = "Short-lived, server-registered v2 reference bound to the exact current actor, session and administrative intent. The version marker and separate HMAC domain make this reference invalid at the legacy confirmation boundary.", body = OperationReferenceV2Response),
    (status = 400, description = "ADMIN_INVALID_REQUEST", body = AdminErrorResponse),
    (status = 401, description = "AUTH_REQUIRED, SESSION_EXPIRED, SESSION_REVOKED", body = AdminErrorResponse),
    (status = 403, description = "ADMIN_FORBIDDEN, ADMIN_ASSURANCE_REQUIRED", body = AdminErrorResponse),
    (status = 404, description = "ADMIN_TARGET_NOT_FOUND", body = AdminErrorResponse),
    (status = 409, description = "ADMIN_STATE_CONFLICT, ADMIN_OPERATION_CONFLICT", body = AdminErrorResponse),
    (status = 422, description = "ADMIN_TARGET_INELIGIBLE", body = AdminErrorResponse),
    (status = 429, description = "ADMIN_RATE_LIMITED", body = AdminErrorResponse),
    (status = 500, description = "ADMIN_INTERNAL_ERROR", body = AdminErrorResponse),
    (status = 503, description = "ADMIN_OPERATION_UNAVAILABLE, ADMIN_SERVICE_UNAVAILABLE, ADMIN_OUTCOME_UNKNOWN", body = AdminErrorResponse))) ]
pub(crate) async fn operation_reference_v2_handler(
    State(state): State<AppState>,
    request: Request,
) -> Result<Response, AdminError> {
    let (token, input): (_, OperationReferenceRequest) = mutation_body(request).await?;
    let (target_user_id, expected_input, intent) = match input {
        OperationReferenceRequest::Role(value) => (
            value.target_user_id,
            value.expected_target,
            ConfirmationIntent::Role(value.parameters),
        ),
        OperationReferenceRequest::Session(value) => (
            value.target_user_id,
            value.expected_target,
            ConfirmationIntent::Session(value.parameters),
        ),
        OperationReferenceRequest::Empty(value) => (
            value.target_user_id,
            value.expected_target,
            ConfirmationIntent::Empty(value.action),
        ),
    };
    if target_user_id.is_nil() {
        return Err(AdminError::InvalidRequest);
    }
    let expected = expected_input.trusted_comparison()?;
    let operation = intent.operation(&expected)?;
    if !operation.configured_available(&state) {
        let authority = admitted_read(state, AdministrativeRead::Context(token)).await?;
        return if authority.status().is_success() {
            Err(AdminError::OperationUnavailable)
        } else {
            Ok(authority)
        };
    }
    let task_state = state.clone();
    let task_token = token.clone();
    admitted_mutation(
        &state,
        &token,
        None,
        std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        move |connection| {
            Box::pin(async move {
                let reference = super::confirmation::prepare_registered_operation_reference(
                    &task_state,
                    connection,
                    &task_token,
                    target_user_id,
                    operation,
                    &expected,
                )
                .await
                .map_err(|error| mutation_error(error, None))?;
                Ok(ApiResponse::ok(OperationReferenceV2Result {
                    version: 2,
                    operation_id: reference.operation_id,
                    expires_at: reference.expires_at,
                    tag: reference.tag,
                })
                .into_response())
            })
        },
    )
    .await
}

#[derive(Serialize, ToSchema)]
pub(crate) struct OperationResult {
    pub(crate) operation_id: Uuid,
    pub(crate) outcome: OperationOutcome,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) dispatch_state: Option<DispatchState>,
}
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DispatchState {
    Pending,
    Submitted,
    Failed,
    DispatchUnknown,
    Cancelled,
}
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DurableAcceptance {
    Durable,
}
#[derive(Serialize, ToSchema)]
pub(crate) struct EmailAcceptance {
    operation_id: Uuid,
    acceptance: DurableAcceptance,
    dispatch_state: DispatchState,
}
#[derive(ToSchema)]
pub(crate) struct EmailAcceptanceResponse {
    status: AdminSuccessStatus,
    data: EmailAcceptance,
}
#[derive(ToSchema)]
pub(crate) struct ConfirmationResponse {
    status: AdminSuccessStatus,
    data: ConfirmationResult,
}
#[derive(ToSchema)]
pub(crate) struct OperationResponse {
    status: AdminSuccessStatus,
    data: OperationResult,
}

fn mutation_error(
    error: super::operation::MutationError,
    operation_id: Option<Uuid>,
) -> AdminError {
    use super::operation::MutationError as E;
    use crate::common::errors::AppError;
    match error {
        E::AuthRequired => AdminError::AuthRequired,
        E::SessionExpired => AdminError::SessionExpired,
        E::SessionRevoked => AdminError::SessionRevoked,
        E::Forbidden => AdminError::Forbidden,
        E::AssuranceRequired => AdminError::AssuranceRequired,
        E::TargetNotFound => AdminError::TargetNotFound,
        E::TargetIneligible => AdminError::TargetIneligible,
        E::ConfirmationFailed => AdminError::ConfirmationFailed,
        E::StateConflict => AdminError::StateConflict,
        E::ProofInvalid => AdminError::ProofInvalid,
        E::ProofConsumed => AdminError::ProofConsumed,
        E::ProofExpired => AdminError::ProofExpired,
        E::OperationConflict => AdminError::OperationConflict,
        E::OutcomeUnknown => AdminError::OutcomeUnknown(operation_id),
        E::App(
            AppError::ResendCooldown
            | AppError::AccountResendLimitReached
            | AppError::ResendLimitReached,
        ) => AdminError::RateLimited,
        E::App(AppError::RateLimited) => AdminError::RateLimited,
        E::App(AppError::Authentication(_)) => AdminError::SessionRevoked,
        E::App(AppError::Unavailable(_)) => AdminError::ServiceUnavailable,
        E::App(AppError::Validation(_)) => AdminError::InvalidRequest,
        E::App(AppError::Forbidden(_)) => AdminError::Forbidden,
        E::App(_) => AdminError::Internal,
    }
}

async fn mutation_body<T: serde::de::DeserializeOwned>(
    request: Request,
) -> Result<(String, T), AdminError> {
    let content_type = request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !content_type
        .split(';')
        .next()
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/json"))
    {
        return Err(AdminError::InvalidRequest);
    }
    let (token, uri, bytes) = request_parts(request).await?;
    if uri.query().is_some() {
        return Err(AdminError::InvalidRequest);
    }
    let input = serde_json::from_slice(&bytes).map_err(|_| AdminError::InvalidRequest)?;
    Ok((token, input))
}

fn reconciliation_reference(
    operation_id: Option<Uuid>,
    identity_checked: &std::sync::atomic::AtomicBool,
) -> Option<Uuid> {
    operation_id.filter(|_| identity_checked.load(std::sync::atomic::Ordering::Acquire))
}

// Own the database lease through bounded execution and cleanup after caller disconnect
async fn admitted_mutation<F>(
    state: &AppState,
    token: &str,
    operation_id: Option<Uuid>,
    identity_checked: std::sync::Arc<std::sync::atomic::AtomicBool>,
    operation: F,
) -> Result<Response, AdminError>
where
    F: for<'a> FnOnce(
            &'a mut sqlx::PgConnection,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<Response, AdminError>> + Send + 'a>,
        > + Send
        + 'static,
{
    let claims = crate::common::jwt::decode_access_token(token, &state.jwt_access_secret).map_err(
        |error| match error.kind() {
            jsonwebtoken::errors::ErrorKind::ExpiredSignature => AdminError::SessionExpired,
            _ => AdminError::AuthRequired,
        },
    )?;
    if claims.sub.is_nil() || claims.sid.is_nil() {
        return Err(AdminError::AuthRequired);
    }
    // Only effect requests that stop before the operation starts can use this rejection
    let rejected_before_execution = move || match operation_id {
        Some(_) => AdminError::OperationUnavailable,
        None => AdminError::ServiceUnavailable,
    };
    let permit = state
        .administrative_read_admission
        .clone()
        .try_acquire_owned()
        .map_err(|_| rejected_before_execution())?;
    let connection = AdministrativeConnection(std::sync::Arc::new(tokio::sync::Mutex::new(None)));
    let mut recovery = AdministrativeReadRecovery::new(
        connection.clone(),
        AdministrativeAdmissionPermit(Some(permit)),
    );
    let pool = state.db.clone();
    let (reply, response) = tokio::sync::oneshot::channel();
    let task_identity = identity_checked.clone();
    tokio::spawn(async move {
        use sqlx::Connection;
        if reply.is_closed() {
            recovery.release();
            return;
        }
        let acquired =
            match tokio::time::timeout(std::time::Duration::from_secs(5), pool.acquire()).await {
                Ok(Ok(connection)) => connection,
                Ok(Err(_)) | Err(_) => {
                    recovery.release();
                    let _ = reply.send(Err(rejected_before_execution()));
                    return;
                }
            };
        if !recovery.store_acquired_connection(acquired) {
            recovery.close_owned().await;
            let _ = reply.send(Err(rejected_before_execution()));
            return;
        }
        if reply.is_closed() {
            recovery.close_owned().await;
            return;
        }
        let mut lease = connection.0.lock().await;
        let Some(database) = lease.as_mut() else {
            drop(lease);
            recovery.release();
            let _ = reply.send(Err(rejected_before_execution()));
            return;
        };
        let synchronized = matches!(
            tokio::time::timeout(std::time::Duration::from_secs(5), database.ping()).await,
            Ok(Ok(()))
        );
        if !synchronized {
            drop(lease);
            recovery.close_owned().await;
            let _ = reply.send(Err(rejected_before_execution()));
            return;
        }
        let result =
            tokio::time::timeout(std::time::Duration::from_secs(30), operation(database)).await;
        let result = match result {
            Ok(result) => result,
            Err(_) => Err(AdminError::OutcomeUnknown(reconciliation_reference(
                operation_id,
                &task_identity,
            ))),
        };
        let uncertain = result
            .as_ref()
            .is_err_and(|error| matches!(error, AdminError::OutcomeUnknown(_)));
        let synchronized = !uncertain
            && matches!(
                tokio::time::timeout(std::time::Duration::from_secs(5), database.ping()).await,
                Ok(Ok(()))
            );
        drop(lease);
        if synchronized {
            // A failed pool return cannot change an already acknowledged transaction outcome
            let _ = recovery.return_owned().await;
        } else {
            // Discard a stalled or uncertain protocol stream instead of returning it to the pool
            recovery.close_owned().await;
        }
        let _ = reply.send(result);
    });
    response.await.map_err(|_| {
        AdminError::OutcomeUnknown(reconciliation_reference(operation_id, &identity_checked))
    })?
}

#[utoipa::path(post, path = "/admin/confirmations", tag = "admin", security(("bearer_auth" = [])), request_body = ConfirmationInput,
    responses((status = 200, description = "Single-use proof for a delivered operation, valid at most five minutes", body = ConfirmationResponse),
    (status = 400, description = "ADMIN_INVALID_REQUEST", body = AdminErrorResponse),
    (status = 401, description = "AUTH_REQUIRED, SESSION_EXPIRED, SESSION_REVOKED", body = AdminErrorResponse),
    (status = 403, description = "ADMIN_FORBIDDEN, ADMIN_ASSURANCE_REQUIRED, ADMIN_CONFIRMATION_FAILED", body = AdminErrorResponse),
    (status = 404, description = "ADMIN_TARGET_NOT_FOUND", body = AdminErrorResponse),
    (status = 409, description = "ADMIN_STATE_CONFLICT, ADMIN_OPERATION_CONFLICT", body = AdminErrorResponse),
    (status = 422, description = "ADMIN_TARGET_INELIGIBLE", body = AdminErrorResponse),
    (status = 429, description = "ADMIN_RATE_LIMITED; Retry-After is bounded", body = AdminErrorResponse),
    (status = 500, description = "ADMIN_INTERNAL_ERROR", body = AdminErrorResponse),
    (status = 503, description = "ADMIN_OPERATION_UNAVAILABLE, ADMIN_SERVICE_UNAVAILABLE, ADMIN_OUTCOME_UNKNOWN", body = AdminErrorResponse))) ]
pub(crate) async fn confirmation_handler(
    State(state): State<AppState>,
    request: Request,
) -> Result<Response, AdminError> {
    confirm_operation(state, request, false).await
}

#[utoipa::path(post, path = "/admin/confirmations/v2", tag = "admin", security(("bearer_auth" = [])), request_body(content = ConfirmationInput, description = "Requires a registered reference. Copy operation_id, expires_at and tag from preparation; the route selects v2."),
    responses((status = 200, description = "Registered proof bounded by the immutable reference deadline", body = ConfirmationResponse),
    (status = 400, description = "ADMIN_INVALID_REQUEST", body = AdminErrorResponse),
    (status = 401, description = "AUTH_REQUIRED, SESSION_EXPIRED, SESSION_REVOKED", body = AdminErrorResponse),
    (status = 403, description = "ADMIN_FORBIDDEN, ADMIN_ASSURANCE_REQUIRED, ADMIN_CONFIRMATION_FAILED", body = AdminErrorResponse),
    (status = 404, description = "ADMIN_TARGET_NOT_FOUND", body = AdminErrorResponse),
    (status = 409, description = "ADMIN_STATE_CONFLICT, ADMIN_OPERATION_CONFLICT", body = AdminErrorResponse),
    (status = 422, description = "ADMIN_TARGET_INELIGIBLE", body = AdminErrorResponse),
    (status = 429, description = "ADMIN_RATE_LIMITED; Retry-After is bounded", body = AdminErrorResponse),
    (status = 500, description = "ADMIN_INTERNAL_ERROR", body = AdminErrorResponse),
    (status = 503, description = "ADMIN_OPERATION_UNAVAILABLE, ADMIN_SERVICE_UNAVAILABLE, ADMIN_OUTCOME_UNKNOWN", body = AdminErrorResponse))) ]
pub(crate) async fn confirmation_v2_handler(
    State(state): State<AppState>,
    request: Request,
) -> Result<Response, AdminError> {
    confirm_operation(state, request, true).await
}

async fn confirm_operation(
    state: AppState,
    request: Request,
    registered: bool,
) -> Result<Response, AdminError> {
    let (token, input): (_, ConfirmationInput) = mutation_body(request).await?;
    let (input, intent) = input.into_parts();
    if input.target_user_id.is_nil()
        || input.password.is_empty()
        || input.password.len() > 1024
        || input.totp_code.len() != 6
        || !input.totp_code.bytes().all(|v| v.is_ascii_digit())
    {
        return Err(AdminError::InvalidRequest);
    }
    let expected = input.expected_target.trusted_comparison()?;
    let operation_reference = input
        .operation_reference
        .map(|reference| reference.into_reference(registered))
        .transpose()?;
    if registered && operation_reference.is_none() {
        return Err(AdminError::InvalidRequest);
    }
    let operation = intent.operation(&expected)?;
    if !operation.configured_available(&state) {
        let authority = admitted_read(state, AdministrativeRead::Context(token)).await?;
        return if authority.status().is_success() {
            Err(AdminError::OperationUnavailable)
        } else {
            Ok(authority)
        };
    }
    let task_state = state.clone();
    let task_token = token.clone();
    admitted_mutation(
        &state,
        &token,
        None,
        std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        move |connection| {
            Box::pin(async move {
                let proof = super::confirmation::confirm_local_for_role(
                    &task_state,
                    connection,
                    &task_token,
                    input.target_user_id,
                    operation,
                    &expected,
                    &input.password,
                    &input.totp_code,
                    operation_reference.as_ref(),
                )
                .await
                .map_err(|e| mutation_error(e, None))?;
                Ok(ApiResponse::ok(ConfirmationResult {
                    proof_id: proof.id(),
                    proof_secret: proof.secret().to_owned(),
                    expires_at: proof.expires_at(),
                })
                .into_response())
            })
        },
    )
    .await
}

#[utoipa::path(patch, path = "/admin/users/{user_id}/role", tag = "admin", security(("bearer_auth" = [])), params(("user_id" = Uuid, Path, description = "Non-nil target UUID")), request_body = RoleChangeInput,
    responses((status = 200, description = "Role, proof consumption and audit committed atomically; operation_id must equal C06 proof_id; duplicate effects are rejected, never replayed", body = OperationResponse),
    (status = 400, description = "ADMIN_INVALID_REQUEST", body = AdminErrorResponse),
    (status = 401, description = "AUTH_REQUIRED, SESSION_EXPIRED, SESSION_REVOKED", body = AdminErrorResponse),
    (status = 403, description = "ADMIN_FORBIDDEN, ADMIN_ASSURANCE_REQUIRED, ADMIN_PROOF_INVALID", body = AdminErrorResponse),
    (status = 404, description = "ADMIN_TARGET_NOT_FOUND", body = AdminErrorResponse),
    (status = 409, description = "ADMIN_STATE_CONFLICT, ADMIN_PROOF_CONSUMED, ADMIN_OPERATION_CONFLICT", body = AdminErrorResponse),
    (status = 410, description = "ADMIN_PROOF_EXPIRED", body = AdminErrorResponse),
    (status = 422, description = "ADMIN_TARGET_INELIGIBLE", body = AdminErrorResponse),
    (status = 429, description = "ADMIN_RATE_LIMITED", body = AdminErrorResponse),
    (status = 500, description = "ADMIN_INTERNAL_ERROR", body = AdminErrorResponse),
    (status = 503, description = "ADMIN_OPERATION_UNAVAILABLE: rejected before execution; ADMIN_SERVICE_UNAVAILABLE or ADMIN_OUTCOME_UNKNOWN: reconcile operation_id without automatic replay", body = AdminErrorResponse))) ]
pub(crate) async fn change_role_handler(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    request: Request,
) -> Result<Response, AdminError> {
    let Path(raw) = path.map_err(|_| AdminError::InvalidRequest)?;
    let target = target_uuid(&raw)?;
    let (token, input): (_, RoleChangeInput) = mutation_body(request).await?;
    if input.operation_id.is_nil()
        || input.operation_id != input.proof.proof_id
        || input.proof.proof_id.is_nil()
        || input.proof.proof_secret.is_empty()
        || input.proof.proof_secret.len() > 256
    {
        return Err(AdminError::InvalidRequest);
    }
    let expected = input.expected_target.trusted_comparison()?;
    if expected.assigned_role != input.previous_role.policy_role() {
        return Err(AdminError::StateConflict);
    }
    let operation_id = input.operation_id;
    let task_state = state.clone();
    let task_token = token.clone();
    let identity_checked = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let task_identity = identity_checked.clone();
    admitted_mutation(
        &state,
        &token,
        Some(operation_id),
        identity_checked,
        move |connection| {
            Box::pin(async move {
                super::transaction::change_role(
                    &task_state,
                    connection,
                    &task_token,
                    target,
                    input.previous_role.policy_role(),
                    input.new_role.policy_role(),
                    &expected,
                    input.proof.proof_id,
                    &input.proof.proof_secret,
                    operation_id,
                    &task_identity,
                )
                .await
                .map_err(|e| {
                    mutation_error(
                        e,
                        reconciliation_reference(Some(operation_id), &task_identity),
                    )
                })?;
                Ok(ApiResponse::ok(OperationResult {
                    operation_id,
                    outcome: OperationOutcome::Committed,
                    dispatch_state: None,
                })
                .into_response())
            })
        },
    )
    .await
}

async fn execute_s03_http(
    state: AppState,
    target: Uuid,
    operation: super::operation::SensitiveOperation,
    request: Request,
) -> Result<Response, AdminError> {
    let (token, input): (_, MutationInput) = mutation_body(request).await?;
    if input.operation_id.is_nil()
        || input.operation_id != input.proof.proof_id
        || input.proof.proof_id.is_nil()
        || input.proof.proof_secret.is_empty()
        || input.proof.proof_secret.len() > 256
    {
        return Err(AdminError::InvalidRequest);
    }
    let expected = input.expected_target.trusted_comparison()?;
    let is_email = matches!(
        operation,
        super::operation::SensitiveOperation::SendPasswordRecoveryEmail
            | super::operation::SensitiveOperation::ResendEmailVerification
    );
    let operation_id = input.operation_id;
    let task_state = state.clone();
    let task_token = token.clone();
    let identity_checked = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let task_identity = identity_checked.clone();
    admitted_mutation(
        &state,
        &token,
        Some(operation_id),
        identity_checked,
        move |connection| {
            Box::pin(async move {
                let result = if is_email {
                    super::transaction::execute_email(
                        &task_state,
                        connection,
                        &task_token,
                        target,
                        operation,
                        &expected,
                        input.proof.proof_id,
                        &input.proof.proof_secret,
                        operation_id,
                        &task_identity,
                    )
                    .await
                } else {
                    super::transaction::execute_s03(
                        &task_state,
                        connection,
                        &task_token,
                        target,
                        operation,
                        &expected,
                        input.proof.proof_id,
                        &input.proof.proof_secret,
                        operation_id,
                        &task_identity,
                    )
                    .await
                };
                result.map_err(|e| {
                    mutation_error(
                        e,
                        reconciliation_reference(Some(operation_id), &task_identity),
                    )
                })?;
                if is_email {
                    return Ok((
                        StatusCode::ACCEPTED,
                        ApiResponse::ok(EmailAcceptance {
                            operation_id,
                            acceptance: DurableAcceptance::Durable,
                            dispatch_state: DispatchState::Pending,
                        }),
                    )
                        .into_response());
                }
                Ok(ApiResponse::ok(OperationResult {
                    operation_id,
                    outcome: OperationOutcome::Committed,
                    dispatch_state: None,
                })
                .into_response())
            })
        },
    )
    .await
}

#[utoipa::path(post, path = "/admin/users/{user_id}/suspend", tag = "admin", security(("bearer_auth" = [])), params(("user_id" = Uuid, Path)), request_body = MutationInput,
    responses((status = 200, description = "Effect, proof and audit committed atomically", body = OperationResponse), (status = 400, description = "ADMIN_INVALID_REQUEST", body = AdminErrorResponse), (status = 401, description = "AUTH_REQUIRED, SESSION_EXPIRED or SESSION_REVOKED", headers(("WWW-Authenticate" = String, description = "Bearer authentication challenge")), body = AdminErrorResponse), (status = 403, description = "Forbidden or invalid proof", body = AdminErrorResponse), (status = 404, description = "Target unavailable", body = AdminErrorResponse), (status = 409, description = "State or operation conflict", body = AdminErrorResponse), (status = 410, description = "Proof expired", body = AdminErrorResponse), (status = 422, description = "Target ineligible", body = AdminErrorResponse), (status = 429, description = "Rate limited", body = AdminErrorResponse), (status = 500, description = "Internal error", body = AdminErrorResponse), (status = 503, description = "ADMIN_OPERATION_UNAVAILABLE: rejected before execution; ADMIN_SERVICE_UNAVAILABLE or ADMIN_OUTCOME_UNKNOWN: reconcile without automatic replay", body = AdminErrorResponse)))]
pub(crate) async fn suspend_handler(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    request: Request,
) -> Result<Response, AdminError> {
    let Path(raw) = path.map_err(|_| AdminError::InvalidRequest)?;
    execute_s03_http(
        state,
        target_uuid(&raw)?,
        super::operation::SensitiveOperation::SuspendAccount,
        request,
    )
    .await
}

#[utoipa::path(post, path = "/admin/users/{user_id}/disable", tag = "admin", security(("bearer_auth" = [])), params(("user_id" = Uuid, Path)), request_body = MutationInput,
    responses((status = 200, description = "Effect, proof and audit committed atomically", body = OperationResponse), (status = 400, description = "ADMIN_INVALID_REQUEST", body = AdminErrorResponse), (status = 401, description = "AUTH_REQUIRED, SESSION_EXPIRED or SESSION_REVOKED", headers(("WWW-Authenticate" = String, description = "Bearer authentication challenge")), body = AdminErrorResponse), (status = 403, description = "Forbidden or invalid proof", body = AdminErrorResponse), (status = 404, description = "Target unavailable", body = AdminErrorResponse), (status = 409, description = "State or operation conflict", body = AdminErrorResponse), (status = 410, description = "Proof expired", body = AdminErrorResponse), (status = 422, description = "Target ineligible", body = AdminErrorResponse), (status = 429, description = "Rate limited", body = AdminErrorResponse), (status = 500, description = "Internal error", body = AdminErrorResponse), (status = 503, description = "ADMIN_OPERATION_UNAVAILABLE: rejected before execution; ADMIN_SERVICE_UNAVAILABLE or ADMIN_OUTCOME_UNKNOWN: reconcile without automatic replay", body = AdminErrorResponse)))]
pub(crate) async fn disable_handler(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    request: Request,
) -> Result<Response, AdminError> {
    let Path(raw) = path.map_err(|_| AdminError::InvalidRequest)?;
    execute_s03_http(
        state,
        target_uuid(&raw)?,
        super::operation::SensitiveOperation::DisableAccount,
        request,
    )
    .await
}

#[utoipa::path(post, path = "/admin/users/{user_id}/reactivate", tag = "admin", security(("bearer_auth" = [])), params(("user_id" = Uuid, Path)), request_body = MutationInput,
    responses((status = 200, description = "Effect, proof and audit committed atomically", body = OperationResponse), (status = 400, description = "ADMIN_INVALID_REQUEST", body = AdminErrorResponse), (status = 401, description = "AUTH_REQUIRED, SESSION_EXPIRED or SESSION_REVOKED", headers(("WWW-Authenticate" = String, description = "Bearer authentication challenge")), body = AdminErrorResponse), (status = 403, description = "Forbidden or invalid proof", body = AdminErrorResponse), (status = 404, description = "Target unavailable", body = AdminErrorResponse), (status = 409, description = "State or operation conflict", body = AdminErrorResponse), (status = 410, description = "Proof expired", body = AdminErrorResponse), (status = 422, description = "Target ineligible", body = AdminErrorResponse), (status = 429, description = "Rate limited", body = AdminErrorResponse), (status = 500, description = "Internal error", body = AdminErrorResponse), (status = 503, description = "ADMIN_OPERATION_UNAVAILABLE: rejected before execution; ADMIN_SERVICE_UNAVAILABLE or ADMIN_OUTCOME_UNKNOWN: reconcile without automatic replay", body = AdminErrorResponse)))]
pub(crate) async fn reactivate_handler(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    request: Request,
) -> Result<Response, AdminError> {
    let Path(raw) = path.map_err(|_| AdminError::InvalidRequest)?;
    execute_s03_http(
        state,
        target_uuid(&raw)?,
        super::operation::SensitiveOperation::ReactivateAccount,
        request,
    )
    .await
}

#[utoipa::path(post, path = "/admin/users/{user_id}/sessions/{management_id}/revoke", tag = "admin", security(("bearer_auth" = [])), params(("user_id" = Uuid, Path), ("management_id" = Uuid, Path)), request_body = MutationInput,
    responses((status = 200, description = "Selected session, refresh tokens, proof and audit committed atomically", body = OperationResponse), (status = 400, description = "ADMIN_INVALID_REQUEST", body = AdminErrorResponse), (status = 401, description = "AUTH_REQUIRED, SESSION_EXPIRED or SESSION_REVOKED", headers(("WWW-Authenticate" = String, description = "Bearer authentication challenge")), body = AdminErrorResponse), (status = 403, description = "Forbidden or invalid proof", body = AdminErrorResponse), (status = 404, description = "Target unavailable", body = AdminErrorResponse), (status = 409, description = "State or operation conflict", body = AdminErrorResponse), (status = 410, description = "Proof expired", body = AdminErrorResponse), (status = 422, description = "Target ineligible", body = AdminErrorResponse), (status = 429, description = "Rate limited", body = AdminErrorResponse), (status = 500, description = "Internal error", body = AdminErrorResponse), (status = 503, description = "ADMIN_OPERATION_UNAVAILABLE: rejected before execution; ADMIN_SERVICE_UNAVAILABLE or ADMIN_OUTCOME_UNKNOWN: reconcile without automatic replay", body = AdminErrorResponse)))]
pub(crate) async fn revoke_managed_session_handler(
    State(state): State<AppState>,
    path: Result<Path<(String, String)>, PathRejection>,
    request: Request,
) -> Result<Response, AdminError> {
    let Path((raw_target, raw_session)) = path.map_err(|_| AdminError::InvalidRequest)?;
    execute_s03_http(
        state,
        target_uuid(&raw_target)?,
        super::operation::SensitiveOperation::RevokeSession {
            target_session_id: target_uuid(&raw_session)?,
        },
        request,
    )
    .await
}

#[utoipa::path(get, path = "/admin/operations/{operation_id}", tag = "admin", security(("bearer_auth" = [])), params(("operation_id" = Uuid, Path, description = "C06 proof UUID identifying the confirmed intention"), ("version" = Option<u8>, Query, description = "Omit for the exact legacy response. Set to 2 for lifecycle status")),
    responses((status = 200, description = "Legacy responses retain the exact two-outcome body. Version 2 reports pending, committed, not_executed or unknown. Only committed may include a validated mail dispatch projection. Status is exact-session-owned. Missing, foreign and unowned IDs are indistinguishable. Unknown does not prove failure and must not trigger automatic replay.", body = OperationResponse),
    (status = 400, description = "ADMIN_INVALID_REQUEST", body = AdminErrorResponse),
    (status = 401, description = "AUTH_REQUIRED, SESSION_EXPIRED, SESSION_REVOKED", body = AdminErrorResponse),
    (status = 403, description = "ADMIN_FORBIDDEN, ADMIN_ASSURANCE_REQUIRED", body = AdminErrorResponse),
    (status = 500, description = "ADMIN_INTERNAL_ERROR", body = AdminErrorResponse),
    (status = 503, description = "ADMIN_SERVICE_UNAVAILABLE", body = AdminErrorResponse))) ]
pub(crate) async fn operation_handler(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    request: Request,
) -> Result<Response, AdminError> {
    let Path(raw) = path.map_err(|_| AdminError::InvalidRequest)?;
    let id = target_uuid(&raw)?;
    let (token, uri) = validate_request(request).await?;
    if uri.query().is_some() {
        versioned_operation_query(&uri)?;
        return admitted_read(state, AdministrativeRead::VersionedOperation(token, id)).await;
    }
    admitted_read(state, AdministrativeRead::Operation(token, id)).await
}

#[utoipa::path(post, path = "/admin/operations/{operation_id}/resolve", tag = "admin", security(("bearer_auth" = [])), params(
    ("operation_id" = Uuid, Path, description = "Exact-session-owned registration"),
    ("version" = u8, Query, description = "Must be 2")), responses(
    (status = 200, description = "Resolve an expired registration behind the same barrier as the guarded effect, without dispatching an effect", body = VersionedOperationResponse),
    (status = 400, description = "ADMIN_INVALID_REQUEST", body = AdminErrorResponse),
    (status = 401, description = "AUTH_REQUIRED, SESSION_EXPIRED, SESSION_REVOKED", body = AdminErrorResponse),
    (status = 403, description = "ADMIN_FORBIDDEN, ADMIN_ASSURANCE_REQUIRED", body = AdminErrorResponse),
    (status = 500, description = "ADMIN_INTERNAL_ERROR", body = AdminErrorResponse),
    (status = 503, description = "ADMIN_SERVICE_UNAVAILABLE; outcomes remain unconfirmed on timeout or lost acknowledgement", body = AdminErrorResponse))) ]
pub(crate) async fn resolve_operation_handler(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    request: Request,
) -> Result<Response, AdminError> {
    let Path(raw) = path.map_err(|_| AdminError::InvalidRequest)?;
    let id = target_uuid(&raw)?;
    let (token, uri) = validate_request(request).await?;
    versioned_operation_query(&uri)?;
    admitted_read(state, AdministrativeRead::ResolveOperation(token, id)).await
}

#[utoipa::path(get, path = "/admin/operations", tag = "admin", security(("bearer_auth" = [])), params(
    ("version" = u8, Query, description = "Must be 2"),
    ("view" = Option<String>, Query, description = "Optional recovery view marks every prepared registration as prepared and includes up to eight recent terminal registrations. Omit for the full owned history"),
    ("limit" = Option<i64>, Query, minimum = 1, maximum = 100, description = "Page size, default 50"),
    ("after_registered_at" = Option<DateTime<Utc>>, Query, description = "Registered-at value from next_cursor. Must be paired with after_operation_id"),
    ("after_operation_id" = Option<Uuid>, Query, description = "Operation UUID from next_cursor. Must be paired with after_registered_at")
), responses(
    (status = 200, description = "Exact-session-owned, bounded registration enumeration in deterministic registered_at and operation_id order. The summaries identify server registrations and do not assert that the user submitted them. Actor, target, session and action details are omitted. The next_cursor field is null at the end of the collection.", body = OperationLedgerResponse),
    (status = 400, description = "ADMIN_INVALID_REQUEST", body = AdminErrorResponse),
    (status = 401, description = "AUTH_REQUIRED, SESSION_EXPIRED, SESSION_REVOKED", body = AdminErrorResponse),
    (status = 403, description = "ADMIN_FORBIDDEN, ADMIN_ASSURANCE_REQUIRED", body = AdminErrorResponse),
    (status = 500, description = "ADMIN_INTERNAL_ERROR", body = AdminErrorResponse),
    (status = 503, description = "ADMIN_SERVICE_UNAVAILABLE", body = AdminErrorResponse))) ]
pub(crate) async fn operation_ledger_handler(
    State(state): State<AppState>,
    request: Request,
) -> Result<Response, AdminError> {
    let (token, uri) = validate_request(request).await?;
    let query = operation_ledger_query(&uri)?;
    admitted_read(state, AdministrativeRead::OperationLedger(token, query)).await
}

#[utoipa::path(post, path = "/admin/users/{user_id}/password-recovery", tag="admin", security(("bearer_auth"=[])), params(("user_id"=Uuid,Path,description="Non-nil target UUID")), request_body=MutationInput,
responses((status=202,description="Durable administrative acceptance; pending dispatch is not provider submission or recipient delivery; operation_id equals proof_id",body=EmailAcceptanceResponse),
(status=400,description="ADMIN_INVALID_REQUEST",body=AdminErrorResponse),(status=401,description="AUTH_REQUIRED, SESSION_EXPIRED, SESSION_REVOKED",headers(("WWW-Authenticate"=String,description="Bearer challenge")),body=AdminErrorResponse),
(status=403,description="ADMIN_FORBIDDEN, ADMIN_ASSURANCE_REQUIRED, ADMIN_PROOF_INVALID",body=AdminErrorResponse),(status=404,description="ADMIN_TARGET_NOT_FOUND",body=AdminErrorResponse),(status=409,description="ADMIN_STATE_CONFLICT, ADMIN_PROOF_CONSUMED, ADMIN_OPERATION_CONFLICT",body=AdminErrorResponse),(status=410,description="ADMIN_PROOF_EXPIRED",body=AdminErrorResponse),(status=422,description="ADMIN_TARGET_INELIGIBLE",body=AdminErrorResponse),(status=429,description="ADMIN_RATE_LIMITED",body=AdminErrorResponse),(status=500,description="ADMIN_INTERNAL_ERROR",body=AdminErrorResponse),(status=503,description="ADMIN_OPERATION_UNAVAILABLE, ADMIN_SERVICE_UNAVAILABLE, ADMIN_OUTCOME_UNKNOWN",body=AdminErrorResponse))) ]
pub(crate) async fn password_recovery_handler(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    request: Request,
) -> Result<Response, AdminError> {
    let Path(raw) = path.map_err(|_| AdminError::InvalidRequest)?;
    execute_s03_http(
        state,
        target_uuid(&raw)?,
        super::operation::SensitiveOperation::SendPasswordRecoveryEmail,
        request,
    )
    .await
}

#[utoipa::path(post, path = "/admin/users/{user_id}/email-verification", tag="admin", security(("bearer_auth"=[])), params(("user_id"=Uuid,Path,description="Non-nil target UUID")), request_body=MutationInput,
responses((status=202,description="Durable administrative acceptance; pending dispatch is not provider submission or recipient delivery; operation_id equals proof_id",body=EmailAcceptanceResponse),
(status=400,description="ADMIN_INVALID_REQUEST",body=AdminErrorResponse),(status=401,description="AUTH_REQUIRED, SESSION_EXPIRED, SESSION_REVOKED",headers(("WWW-Authenticate"=String,description="Bearer challenge")),body=AdminErrorResponse),
(status=403,description="ADMIN_FORBIDDEN, ADMIN_ASSURANCE_REQUIRED, ADMIN_PROOF_INVALID",body=AdminErrorResponse),(status=404,description="ADMIN_TARGET_NOT_FOUND",body=AdminErrorResponse),(status=409,description="ADMIN_STATE_CONFLICT, ADMIN_PROOF_CONSUMED, ADMIN_OPERATION_CONFLICT",body=AdminErrorResponse),(status=410,description="ADMIN_PROOF_EXPIRED",body=AdminErrorResponse),(status=422,description="ADMIN_TARGET_INELIGIBLE",body=AdminErrorResponse),(status=429,description="ADMIN_RATE_LIMITED",body=AdminErrorResponse),(status=500,description="ADMIN_INTERNAL_ERROR",body=AdminErrorResponse),(status=503,description="ADMIN_OPERATION_UNAVAILABLE, ADMIN_SERVICE_UNAVAILABLE, ADMIN_OUTCOME_UNKNOWN",body=AdminErrorResponse))) ]
pub(crate) async fn email_verification_handler(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    request: Request,
) -> Result<Response, AdminError> {
    let Path(raw) = path.map_err(|_| AdminError::InvalidRequest)?;
    execute_s03_http(
        state,
        target_uuid(&raw)?,
        super::operation::SensitiveOperation::ResendEmailVerification,
        request,
    )
    .await
}
