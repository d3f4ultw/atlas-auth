use sqlx::Postgres;
#[cfg(test)]
use sqlx::Transaction;
use uuid::Uuid;

use crate::common::errors::{AppError, AppResult};
#[cfg(test)]
use crate::modules::administrative_audit::repository::{self as audit, GuardedRoleChangeAudit};

use super::policy::{AssignedRole, EffectiveRole, TargetScope};

const DEFAULT_ACCOUNT_PAGE_SIZE: i64 = 20;
const MAX_ACCOUNT_PAGE_SIZE: i64 = 100;
const SCOPED_ACCOUNT_SELECT: &str =
    "SELECT u.id, u.email, u.role, u.status, u.email_verified_at IS NOT NULL \
     FROM public.users u";
const SCOPED_ACCOUNT_FILTER: &str = " WHERE u.id <> $1 AND u.id <> $2 \
       AND NOT EXISTS (SELECT 1 FROM public.owner_assignment o WHERE o.user_id = u.id) \
       AND u.role = ANY($3::text[]) AND u.status = ANY($4::text[])";

/// Minimum account fields available through a target-scoped internal query
pub(crate) struct ScopedAccount {
    pub(crate) user_id: Uuid,
    pub(crate) email: String,
    pub(crate) assigned_role: AssignedRole,
    pub(crate) status: String,
    pub(crate) email_verified: bool,
}

type ScopedAccountRow = (Uuid, String, AssignedRole, String, bool);

struct AccountScopeParameters {
    actor_id: Uuid,
    allowed_roles: Vec<String>,
    allowed_statuses: Vec<String>,
}

impl AccountScopeParameters {
    fn from_scope(scope: TargetScope) -> Self {
        Self {
            actor_id: scope.excluded_actor_id(),
            allowed_roles: scope
                .allowed_assigned_roles()
                .iter()
                .map(|role| role.as_str().to_owned())
                .collect(),
            allowed_statuses: scope
                .allowed_statuses()
                .iter()
                .map(|status| (*status).to_owned())
                .collect(),
        }
    }
}

fn normalize_account_search(search: Option<&str>) -> Option<String> {
    search
        .map(str::trim)
        .filter(|search| !search.is_empty())
        .map(str::to_owned)
}

fn clamp_account_pagination(limit: i64, offset: i64) -> (i64, i64) {
    let limit = if limit <= 0 {
        DEFAULT_ACCOUNT_PAGE_SIZE
    } else {
        limit.min(MAX_ACCOUNT_PAGE_SIZE)
    };
    (limit, offset.max(0))
}

fn map_scoped_account(
    (user_id, email, assigned_role, status, email_verified): ScopedAccountRow,
) -> ScopedAccount {
    ScopedAccount {
        user_id,
        email,
        assigned_role,
        status,
        email_verified,
    }
}

/// Lists only accounts allowed by the supplied target scope before search and pagination
pub(crate) async fn list_accounts_in_scope(
    executor: impl sqlx::Executor<'_, Database = Postgres>,
    scope: TargetScope,
    search: Option<&str>,
    limit: i64,
    offset: i64,
) -> AppResult<Vec<ScopedAccount>> {
    let scope = AccountScopeParameters::from_scope(scope);
    let search = normalize_account_search(search);
    let (limit, offset) = clamp_account_pagination(limit, offset);
    let statement = format!(
        "{SCOPED_ACCOUNT_SELECT}{SCOPED_ACCOUNT_FILTER} \
         AND ($5::text IS NULL OR strpos(lower(u.email), lower($5)) > 0) \
         ORDER BY u.created_at DESC, u.id ASC LIMIT $6 OFFSET $7"
    );
    let rows = sqlx::query_as::<_, ScopedAccountRow>(&statement)
        .bind(scope.actor_id)
        .bind(Uuid::nil())
        .bind(scope.allowed_roles)
        .bind(scope.allowed_statuses)
        .bind(search)
        .bind(limit)
        .bind(offset)
        .fetch_all(executor)
        .await?;
    Ok(rows.into_iter().map(map_scoped_account).collect())
}

/// Return a page and its total from the same authorized statement snapshot
pub(crate) async fn list_accounts_with_total_in_scope(
    executor: impl sqlx::Executor<'_, Database = Postgres>,
    scope: TargetScope,
    search: Option<&str>,
    limit: i64,
    offset: i64,
) -> AppResult<(Vec<ScopedAccount>, i64)> {
    let scope = AccountScopeParameters::from_scope(scope);
    let search = normalize_account_search(search);
    let (limit, offset) = clamp_account_pagination(limit, offset);
    let statement = format!(
        "WITH scoped AS MATERIALIZED ( \
             SELECT u.id, u.email, u.role, u.status, u.email_verified_at IS NOT NULL AS email_verified, u.created_at \
             FROM public.users u{SCOPED_ACCOUNT_FILTER} \
               AND ($5::text IS NULL OR strpos(lower(u.email), lower($5)) > 0) \
         ), page AS ( \
             SELECT * FROM scoped ORDER BY created_at DESC, id ASC LIMIT $6 OFFSET $7 \
         ) \
         SELECT page.id, page.email, page.role, page.status, page.email_verified, totals.total \
         FROM (SELECT count(*) AS total FROM scoped) totals LEFT JOIN page ON TRUE \
         ORDER BY page.created_at DESC, page.id ASC"
    );
    type PageRow = (
        Option<Uuid>,
        Option<String>,
        Option<AssignedRole>,
        Option<String>,
        Option<bool>,
        i64,
    );
    let rows = sqlx::query_as::<_, PageRow>(&statement)
        .bind(scope.actor_id)
        .bind(Uuid::nil())
        .bind(scope.allowed_roles)
        .bind(scope.allowed_statuses)
        .bind(search)
        .bind(limit)
        .bind(offset)
        .fetch_all(executor)
        .await?;
    let mut accounts = Vec::with_capacity(rows.len());
    let mut total = None;
    for (id, email, role, status, email_verified, count) in rows {
        total = Some(count);
        match (id, email, role, status, email_verified) {
            (Some(id), Some(email), Some(role), Some(status), Some(email_verified)) => {
                accounts.push(map_scoped_account((
                    id,
                    email,
                    role,
                    status,
                    email_verified,
                )));
            }
            (None, None, None, None, None) => {}
            _ => {
                return Err(AppError::Internal(
                    "invalid scoped account projection".into(),
                ))
            }
        }
    }
    Ok((
        accounts,
        total.ok_or_else(|| AppError::Internal("missing scoped account count".into()))?,
    ))
}

/// Counts only accounts allowed by the supplied target scope and matching search
pub(crate) async fn count_accounts_in_scope(
    executor: impl sqlx::Executor<'_, Database = Postgres>,
    scope: TargetScope,
    search: Option<&str>,
) -> AppResult<i64> {
    let scope = AccountScopeParameters::from_scope(scope);
    let search = normalize_account_search(search);
    let statement = format!(
        "SELECT count(*) FROM public.users u{SCOPED_ACCOUNT_FILTER} \
         AND ($5::text IS NULL OR strpos(lower(u.email), lower($5)) > 0)"
    );
    Ok(sqlx::query_scalar(&statement)
        .bind(scope.actor_id)
        .bind(Uuid::nil())
        .bind(scope.allowed_roles)
        .bind(scope.allowed_statuses)
        .bind(search)
        .fetch_one(executor)
        .await?)
}

/// Resolves a detail only when the target satisfies the same database scope filters
pub(crate) async fn find_account_in_scope(
    executor: impl sqlx::Executor<'_, Database = Postgres>,
    scope: TargetScope,
    target_id: Uuid,
) -> AppResult<Option<ScopedAccount>> {
    let scope = AccountScopeParameters::from_scope(scope);
    let statement = format!("{SCOPED_ACCOUNT_SELECT}{SCOPED_ACCOUNT_FILTER} AND u.id = $5 LIMIT 1");
    let row = sqlx::query_as::<_, ScopedAccountRow>(&statement)
        .bind(scope.actor_id)
        .bind(Uuid::nil())
        .bind(scope.allowed_roles)
        .bind(scope.allowed_statuses)
        .bind(target_id)
        .fetch_optional(executor)
        .await?;
    Ok(row.map(map_scoped_account))
}

/// Current account authority used only for RBAC policy eligibility
pub(crate) struct AccountAuthority {
    pub(crate) user_id: Uuid,
    pub(crate) role: EffectiveRole,
    pub(crate) status: String,
    pub(crate) email_verified: bool,
    pub(crate) has_local_password: bool,
    pub(crate) has_current_local_totp_proof: bool,
    pub(crate) local_origin_proven: bool,
}

/// Preserve database errors until the transaction owner decides whether to retry
pub(super) enum AuthorityError {
    Database(sqlx::Error),
    Policy(AppError),
}

impl From<AuthorityError> for AppError {
    fn from(error: AuthorityError) -> Self {
        match error {
            AuthorityError::Database(error) => Self::from(error),
            AuthorityError::Policy(error) => error,
        }
    }
}

/// Reads target authority from a current database snapshot
pub(crate) async fn find_account_authority(
    executor: impl sqlx::Executor<'_, Database = Postgres>,
    user_id: Uuid,
) -> AppResult<Option<AccountAuthority>> {
    find_authority(executor, user_id, None, false)
        .await
        .map_err(AppError::from)
}

pub(super) async fn find_account_authority_raw(
    executor: impl sqlx::Executor<'_, Database = Postgres>,
    user_id: Uuid,
) -> Result<Option<AccountAuthority>, AuthorityError> {
    find_authority(executor, user_id, None, false).await
}

/// Rechecks the actor, matching live session and trusted assurance in one snapshot
pub(crate) async fn find_live_actor_authority(
    executor: impl sqlx::Executor<'_, Database = Postgres>,
    user_id: Uuid,
    session_id: Uuid,
) -> AppResult<Option<AccountAuthority>> {
    find_authority(executor, user_id, Some(session_id), false)
        .await
        .map_err(AppError::from)
}

/// Recheck read authority using actual database time after potential lock waits
pub(crate) async fn find_live_actor_authority_for_read(
    executor: impl sqlx::Executor<'_, Database = Postgres>,
    user_id: Uuid,
    session_id: Uuid,
) -> AppResult<Option<AccountAuthority>> {
    find_authority(executor, user_id, Some(session_id), true)
        .await
        .map_err(AppError::from)
}

const ACCOUNT_AUTHORITY_PROJECTION: &str = "u.role, EXISTS (SELECT 1 FROM public.owner_assignment o WHERE o.user_id = u.id), \
                u.status, u.email_verified_at IS NOT NULL, \
                u.password_hash IS NOT NULL AND u.password_hash <> '', \
                (u.totp_enabled_at IS NOT NULL \
                    AND u.totp_enabled_at <= clock_timestamp() \
                    AND u.totp_secret_encrypted IS NOT NULL \
                    AND u.totp_secret_encrypted <> '' \
                    AND u.administrative_security_epoch >= 0 \
                    AND EXISTS ( \
                        SELECT 1 FROM public.sessions local_proof \
                        WHERE local_proof.user_id = u.id \
                          AND local_proof.primary_authentication_method = 'password' \
                          AND local_proof.primary_authentication_verified_at IS NOT NULL \
                          AND local_proof.second_factor_type = 'totp' \
                          AND local_proof.second_factor_verified_at IS NOT NULL \
                          AND local_proof.created_at >= u.totp_enabled_at \
                          AND local_proof.created_at <= clock_timestamp() \
                          AND local_proof.primary_authentication_verified_at <= local_proof.second_factor_verified_at \
                          AND local_proof.second_factor_verified_at <= clock_timestamp() \
                          AND local_proof.administrative_security_epoch = u.administrative_security_epoch \
                    )) AS has_current_local_totp_proof, \
                ( \
                        NOT EXISTS ( \
                            SELECT 1 FROM public.oauth_accounts google_identity \
                            WHERE google_identity.user_id = u.id \
                              AND google_identity.provider = 'google' \
                        ) \
                        OR EXISTS ( \
                            SELECT 1 FROM public.sessions local_origin \
                            WHERE local_origin.user_id = u.id \
                              AND local_origin.primary_authentication_method = 'password' \
                              AND local_origin.primary_authentication_verified_at IS NOT NULL \
                              AND local_origin.created_at < ( \
                                  SELECT MIN(google_identity.created_at) \
                                  FROM public.oauth_accounts google_identity \
                                  WHERE google_identity.user_id = u.id \
                                    AND google_identity.provider = 'google' \
                              ) \
                              AND local_origin.created_at <= clock_timestamp() \
                        ) \
                ) AS local_origin_proven ";

/// Return the scoped detail and its eligibility facts from one statement snapshot
pub(crate) async fn find_account_and_authority_in_scope(
    executor: impl sqlx::Executor<'_, Database = Postgres>,
    scope: TargetScope,
    target_id: Uuid,
) -> AppResult<Option<(ScopedAccount, AccountAuthority)>> {
    let scope = AccountScopeParameters::from_scope(scope);
    let statement = format!(
        "SELECT {ACCOUNT_AUTHORITY_PROJECTION}, u.email FROM public.users u{SCOPED_ACCOUNT_FILTER} AND u.id = $5 LIMIT 1"
    );
    let row = sqlx::query_as::<_, (AssignedRole, bool, String, bool, bool, bool, bool, String)>(
        &statement,
    )
    .bind(scope.actor_id)
    .bind(Uuid::nil())
    .bind(scope.allowed_roles)
    .bind(scope.allowed_statuses)
    .bind(target_id)
    .fetch_optional(executor)
    .await?;
    row.map(
        |(
            assigned_role,
            is_owner,
            status,
            email_verified,
            has_local_password,
            has_current_local_totp_proof,
            local_origin_proven,
            email,
        )| {
            let account = ScopedAccount {
                user_id: target_id,
                email,
                assigned_role,
                status: status.clone(),
                email_verified,
            };
            let authority = AccountAuthority {
                user_id: target_id,
                role: resolve_role(assigned_role, is_owner)?,
                status,
                email_verified,
                has_local_password,
                has_current_local_totp_proof,
                local_origin_proven,
            };
            Ok((account, authority))
        },
    )
    .transpose()
}

async fn find_authority(
    executor: impl sqlx::Executor<'_, Database = Postgres>,
    user_id: Uuid,
    session_id: Option<Uuid>,
    read_clock: bool,
) -> Result<Option<AccountAuthority>, AuthorityError> {
    let statement = format!("SELECT {ACCOUNT_AUTHORITY_PROJECTION} FROM public.users u WHERE u.id = $1 \
           AND ($2::uuid IS NULL OR EXISTS ( \
               SELECT 1 FROM public.sessions s \
               WHERE s.id = $2 AND s.user_id = u.id \
                 AND s.expires_at > CASE WHEN $3 THEN clock_timestamp() ELSE NOW() END AND s.revoked_at IS NULL \
                 AND u.totp_enabled_at IS NOT NULL \
                 AND u.totp_secret_encrypted IS NOT NULL \
                 AND u.totp_secret_encrypted <> '' \
                 AND s.primary_authentication_method = 'password' \
                 AND s.primary_authentication_verified_at IS NOT NULL \
                 AND s.second_factor_type = 'totp' \
                 AND s.second_factor_verified_at IS NOT NULL \
                 AND s.created_at >= u.totp_enabled_at \
                 AND s.created_at <= clock_timestamp() \
                 AND s.primary_authentication_verified_at <= s.second_factor_verified_at \
                 AND s.second_factor_verified_at <= CASE WHEN $3 THEN clock_timestamp() ELSE NOW() END \
                 AND s.administrative_security_epoch >= 0 \
                 AND s.administrative_security_epoch = u.administrative_security_epoch \
           ))");
    let row = sqlx::query_as::<_, (AssignedRole, bool, String, bool, bool, bool, bool)>(&statement)
        .bind(user_id)
        .bind(session_id)
        .bind(read_clock)
        .fetch_optional(executor)
        .await
        .map_err(AuthorityError::Database)?;

    row.map(
        |(
            assigned_role,
            is_owner,
            status,
            email_verified,
            has_local_password,
            has_current_local_totp_proof,
            local_origin_proven,
        )| {
            Ok(AccountAuthority {
                user_id,
                role: resolve_role(assigned_role, is_owner)?,
                status,
                email_verified,
                has_local_password,
                has_current_local_totp_proof,
                local_origin_proven,
            })
        },
    )
    .transpose()
    .map_err(AuthorityError::Policy)
}

/// Resolves current persisted authority without accepting an owner claim
/// A stored owner with an elevated base role is an integrity error
pub(crate) async fn find_effective_role(
    executor: impl sqlx::Executor<'_, Database = Postgres>,
    user_id: Uuid,
) -> AppResult<Option<EffectiveRole>> {
    let row = sqlx::query_as::<_, (AssignedRole, bool)>(
        "SELECT u.role, EXISTS (SELECT 1 FROM public.owner_assignment o WHERE o.user_id = u.id) \
         FROM public.users u WHERE u.id = $1",
    )
    .bind(user_id)
    .fetch_optional(executor)
    .await?;
    row.map(|(assigned_role, is_owner)| resolve_role(assigned_role, is_owner))
        .transpose()
}

fn resolve_role(assigned_role: AssignedRole, is_owner: bool) -> AppResult<EffectiveRole> {
    if is_owner {
        if assigned_role != AssignedRole::User {
            return Err(AppError::Internal(
                "owner base role integrity failure".into(),
            ));
        }
        Ok(EffectiveRole::Owner)
    } else {
        Ok(assigned_role.into())
    }
}

#[cfg(test)]
struct RoleChange {
    actor_user_id: Uuid,
    actor_session_id: Uuid,
    target_user_id: Uuid,
    assigned_role: AssignedRole,
    correlation_id: Uuid,
    request_id: Option<Uuid>,
}

/// Exercises the legacy persistence adapter only in isolated tests
#[cfg(test)]
async fn persist_role_change(
    transaction: &mut Transaction<'_, Postgres>,
    change: RoleChange,
) -> AppResult<Uuid> {
    let before_role = sqlx::query_scalar::<_, AssignedRole>(
        "SELECT role FROM public.users WHERE id = $1 FOR UPDATE",
    )
    .bind(change.target_user_id)
    .fetch_optional(&mut **transaction)
    .await?
    .ok_or_else(|| AppError::NotFound("role target does not exist".into()))?;

    let is_owner = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM public.owner_assignment WHERE user_id = $1)",
    )
    .bind(change.target_user_id)
    .fetch_one(&mut **transaction)
    .await?;

    if is_owner {
        return Err(AppError::Forbidden("owner role is protected".into()));
    }
    if before_role == change.assigned_role {
        return Err(AppError::Conflict("role is unchanged".into()));
    }

    let actor_effective_role = find_effective_role(&mut **transaction, change.actor_user_id)
        .await?
        .ok_or_else(|| AppError::NotFound("role actor does not exist".into()))?;

    sqlx::query("UPDATE public.users SET role = $2, updated_at = NOW() WHERE id = $1")
        .bind(change.target_user_id)
        .bind(change.assigned_role.as_str())
        .execute(&mut **transaction)
        .await?;

    audit::insert_guarded_role_change(
        transaction,
        GuardedRoleChangeAudit {
            actor_user_id: change.actor_user_id,
            actor_session_id: change.actor_session_id,
            target_user_id: change.target_user_id,
            actor_effective_role,
            before_role,
            after_role: change.assigned_role,
            correlation_id: change.correlation_id,
            request_id: change.request_id,
        },
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{str::FromStr, time::Duration};

    use sqlx::{postgres::PgConnectOptions, postgres::PgPoolOptions, PgPool, Row};

    use crate::modules::users::repository as users;

    async fn isolated_pool(url_variable: &str) -> PgPool {
        assert_eq!(
            std::env::var("RBAC_TEST_ISOLATED").as_deref(),
            Ok("1"),
            "RBAC tests require explicitly authorized isolated resources"
        );
        let expected_database = std::env::var("RBAC_TEST_DATABASE_NAME")
            .expect("RBAC_TEST_DATABASE_NAME must identify the temporary test database");
        assert!(
            expected_database.starts_with("aa_rbac_") && expected_database.len() > 8,
            "RBAC tests require a task-owned aa_rbac_ database"
        );
        let url = std::env::var(url_variable)
            .unwrap_or_else(|_| panic!("{url_variable} must be explicitly configured"));
        let options = PgConnectOptions::from_str(&url)
            .unwrap_or_else(|_| panic!("the explicit RBAC test URL is invalid"));
        assert_eq!(
            options.get_database(),
            Some(expected_database.as_str()),
            "RBAC test URL must match the authorized database name"
        );
        let pool = PgPoolOptions::new()
            .max_connections(2)
            .acquire_timeout(Duration::from_secs(5))
            .connect_with(
                options.options([("statement_timeout", "5000"), ("lock_timeout", "2000")]),
            )
            .await
            .unwrap_or_else(|_| {
                panic!("the explicitly selected RBAC test database is unavailable")
            });
        let actual_database: String = sqlx::query_scalar("SELECT current_database()")
            .fetch_one(&pool)
            .await
            .expect("the connected RBAC test database must identify itself");
        assert_eq!(actual_database, expected_database);
        pool
    }

    fn change(target_user_id: Uuid, assigned_role: AssignedRole) -> RoleChange {
        RoleChange {
            actor_user_id: target_user_id,
            actor_session_id: Uuid::new_v4(),
            target_user_id,
            assigned_role,
            correlation_id: Uuid::new_v4(),
            request_id: Some(Uuid::new_v4()),
        }
    }

    #[test]
    fn effective_role_uses_owner_assignment_and_rejects_corrupt_owner_base() {
        for assigned_role in [
            AssignedRole::User,
            AssignedRole::Admin,
            AssignedRole::Support,
        ] {
            assert_eq!(
                resolve_role(assigned_role, false).unwrap(),
                EffectiveRole::from(assigned_role)
            );
        }
        assert_eq!(
            resolve_role(AssignedRole::User, true).unwrap(),
            EffectiveRole::Owner
        );
        assert!(resolve_role(AssignedRole::Admin, true).is_err());
        assert!(resolve_role(AssignedRole::Support, true).is_err());
    }

    #[tokio::test]
    async fn database_role_change_and_audit_share_the_caller_transaction() {
        tokio::time::timeout(Duration::from_secs(25), async {
            let pool = isolated_pool("RBAC_TEST_DATABASE_URL").await;
            let mut transaction = pool.begin().await.unwrap();
            let target_user_id = Uuid::new_v4();
            let email = format!("rbac-adapter-{target_user_id}@example.invalid");
            sqlx::query("INSERT INTO public.users (id, email, status) VALUES ($1, $2, 'active')")
                .bind(target_user_id)
                .bind(&email)
                .execute(&mut *transaction)
                .await
                .unwrap();

            assert_eq!(
                users::find_user_by_email(&mut *transaction, &email)
                    .await
                    .unwrap()
                    .unwrap()
                    .role,
                AssignedRole::User
            );
            assert_eq!(
                find_effective_role(&mut *transaction, target_user_id)
                    .await
                    .unwrap(),
                Some(EffectiveRole::User)
            );

            let role_change = change(target_user_id, AssignedRole::Admin);
            let actor_user_id = role_change.actor_user_id;
            let actor_session_id = role_change.actor_session_id;
            let correlation_id = role_change.correlation_id;
            let request_id = role_change.request_id;
            let event_id = persist_role_change(&mut transaction, role_change)
                .await
                .unwrap();
            let event = sqlx::query(
                "SELECT actor_kind, actor_user_id, actor_session_id, target_user_id, action, outcome, \
                 reason, before_role, after_role, correlation_id, request_id, \
                 database_session_user = SESSION_USER AS origin_matches, metadata = '{}'::jsonb AS metadata_empty \
                 FROM public.administrative_audit_events WHERE event_id = $1",
            )
            .bind(event_id)
            .fetch_one(&mut *transaction)
            .await
            .unwrap();
            assert_eq!(event.get::<String, _>("actor_kind"), "user");
            assert_eq!(event.get::<Uuid, _>("actor_user_id"), actor_user_id);
            assert_eq!(event.get::<Uuid, _>("actor_session_id"), actor_session_id);
            assert_eq!(event.get::<Uuid, _>("target_user_id"), target_user_id);
            assert_eq!(event.get::<String, _>("action"), "role_changed");
            assert_eq!(event.get::<String, _>("outcome"), "success");
            assert_eq!(event.get::<String, _>("reason"), "role_assignment");
            assert_eq!(event.get::<String, _>("before_role"), "user");
            assert_eq!(event.get::<String, _>("after_role"), "admin");
            assert_eq!(event.get::<Uuid, _>("correlation_id"), correlation_id);
            assert_eq!(event.get::<Option<Uuid>, _>("request_id"), request_id);
            assert!(event.get::<bool, _>("origin_matches"));
            assert!(event.get::<bool, _>("metadata_empty"));

            assert_eq!(
                users::find_user_by_id_for_update(&mut *transaction, target_user_id)
                    .await
                    .unwrap()
                    .unwrap()
                    .role,
                AssignedRole::Admin
            );
            assert_eq!(
                users::update_user_name(
                    &mut *transaction,
                    target_user_id,
                    "Synthetic",
                    "Fixture",
                    "Synthetic Fixture",
                )
                .await
                .unwrap()
                .role,
                AssignedRole::Admin
            );
            assert_eq!(
                users::fill_missing_user_name_parts(
                    &mut *transaction,
                    target_user_id,
                    Some("Provider"),
                    Some("Name"),
                )
                .await
                .unwrap()
                .role,
                AssignedRole::Admin
            );
            assert_eq!(
                find_effective_role(&mut *transaction, target_user_id)
                    .await
                    .unwrap(),
                Some(EffectiveRole::Admin)
            );
            let no_op = persist_role_change(
                &mut transaction,
                change(target_user_id, AssignedRole::Admin),
            )
            .await;
            assert!(matches!(no_op, Err(AppError::Conflict(_))));
            let audit_count: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM public.administrative_audit_events WHERE target_user_id = $1",
            )
            .bind(target_user_id)
            .fetch_one(&mut *transaction)
            .await
            .unwrap();
            assert_eq!(audit_count, 1);

            transaction.rollback().await.unwrap();
            assert!(users::find_user_by_id(&pool, target_user_id)
                .await
                .unwrap()
                .is_none());
            let remaining_events: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM public.administrative_audit_events WHERE correlation_id = $1",
            )
            .bind(correlation_id)
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(remaining_events, 0);

            let committed_user = users::create_user(
                &pool,
                &format!("rbac-committed-{}@example.invalid", Uuid::new_v4()),
                "unused-synthetic-fixture-hash",
                "Synthetic",
                "Fixture",
                Some("Synthetic Fixture"),
                "active",
            )
            .await
            .unwrap();
            assert_eq!(committed_user.role, AssignedRole::User);
            let mut transaction = pool.begin().await.unwrap();
            let committed_event = persist_role_change(
                &mut transaction,
                change(committed_user.id, AssignedRole::Support),
            )
            .await
            .unwrap();
            transaction.commit().await.unwrap();

            let observer = isolated_pool("RBAC_TEST_DATABASE_URL").await;
            assert_eq!(
                users::find_user_by_id(&observer, committed_user.id)
                    .await
                    .unwrap()
                    .unwrap()
                    .role,
                AssignedRole::Support
            );
            let committed_snapshot: (Uuid, String, String) = sqlx::query_as(
                "SELECT target_user_id, before_role, after_role \
                 FROM public.administrative_audit_events WHERE event_id = $1",
            )
            .bind(committed_event)
            .fetch_one(&observer)
            .await
            .unwrap();
            assert_eq!(
                committed_snapshot,
                (committed_user.id, "user".to_string(), "support".to_string())
            );
            sqlx::query("DELETE FROM public.users WHERE id = $1")
                .bind(committed_user.id)
                .execute(&pool)
                .await
                .unwrap();
            let retained_snapshot: Uuid = sqlx::query_scalar(
                "SELECT target_user_id FROM public.administrative_audit_events WHERE event_id = $1",
            )
            .bind(committed_event)
            .fetch_one(&observer)
            .await
            .unwrap();
            assert_eq!(retained_snapshot, committed_user.id);
            observer.close().await;
            pool.close().await;
        })
        .await
        .expect("RBAC transactional adapter test exceeded its deadline");
    }

    #[tokio::test]
    async fn database_audit_privilege_failure_rolls_back_the_role_change() {
        tokio::time::timeout(Duration::from_secs(25), async {
            let pool = isolated_pool("RBAC_TEST_DATABASE_URL").await;
            let restricted_pool = isolated_pool("RBAC_TEST_NO_AUDIT_DATABASE_URL").await;
            let target_user_id = Uuid::new_v4();
            sqlx::query("INSERT INTO public.users (id, email, status) VALUES ($1, $2, 'active')")
                .bind(target_user_id)
                .bind(format!("rbac-denied-{target_user_id}@example.invalid"))
                .execute(&pool)
                .await
                .unwrap();
            let role_change = change(target_user_id, AssignedRole::Support);
            let correlation_id = role_change.correlation_id;

            let mut transaction = restricted_pool.begin().await.unwrap();
            let result = persist_role_change(&mut transaction, role_change).await;
            assert!(
                matches!(result, Err(AppError::Internal(ref message))
                    if message.contains("permission denied for table administrative_audit_events")),
                "the expected mandatory audit INSERT privilege denial must propagate"
            );
            let aborted = sqlx::query("SELECT 1")
                .execute(&mut *transaction)
                .await
                .unwrap_err();
            assert_eq!(
                aborted.as_database_error().unwrap().code().as_deref(),
                Some("25P02")
            );
            transaction.rollback().await.unwrap();

            assert_eq!(
                users::find_user_by_id(&pool, target_user_id)
                    .await
                    .unwrap()
                    .unwrap()
                    .role,
                AssignedRole::User
            );
            let remaining_events: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM public.administrative_audit_events WHERE correlation_id = $1",
            )
            .bind(correlation_id)
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(remaining_events, 0);
            sqlx::query("DELETE FROM public.users WHERE id = $1")
                .bind(target_user_id)
                .execute(&pool)
                .await
                .unwrap();
            restricted_pool.close().await;
            pool.close().await;
        })
        .await
        .expect("RBAC denied-audit adapter test exceeded its deadline");
    }
}
