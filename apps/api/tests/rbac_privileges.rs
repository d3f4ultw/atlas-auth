#[path = "support/rbac.rs"]
mod support;

use anyhow::{anyhow, bail, ensure, Context, Result};
use sqlx::{
    migrate::MigrateError,
    postgres::{PgConnectOptions, PgPoolOptions},
    PgPool, Row,
};
use std::{env, str::FromStr, time::Duration};
use uuid::Uuid;

const ORIGINAL_PRIVILEGE_MIGRATION: &str =
    include_str!("../migrations/20261204000002_owner_local_session_epoch_guard.up.sql");
const NATIVE_SETUP_DOCUMENT: &str = include_str!("../../../docs/native-setup.md");
const CATALOG_FIXTURE_LOCK_A: i32 = 824_331_477;
const CATALOG_FIXTURE_LOCK_B: i32 = 1_101;
const CATALOG_CLEANUP_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
const CATALOG_CLEANUP_POLL_INTERVAL: Duration = Duration::from_millis(50);

fn isolated_or_canonical_role(role: &str) -> bool {
    role.starts_with("aa_rbac_")
        || matches!(
            role,
            "atlas_auth_owner"
                | "atlas_auth_migrator"
                | "atlas_auth_dev"
                | "atlas_auth_provisioner"
        )
}

#[tokio::test]
async fn actual_runtime_login_cannot_bypass_the_database_boundary() {
    let setup = support::connect("RBAC_TEST_SETUP_DATABASE_URL", "RBAC_TEST_DATABASE_NAME").await;
    let owner = Uuid::new_v4();
    let mut fixture = setup.begin().await.unwrap();
    sqlx::query("INSERT INTO public.users (id,email) VALUES ($1,$2)")
        .bind(owner)
        .bind(format!("{owner}@example.test"))
        .execute(&mut *fixture)
        .await
        .unwrap();
    let provision_event: Uuid = sqlx::query_scalar("INSERT INTO public.administrative_audit_events \
        (actor_kind,target_user_id,action,outcome,reason,before_role,after_role,correlation_id) \
        VALUES ('private_provisioner',$1,'owner_provisioned','success','owner_provisioning','user','owner',$2) RETURNING event_id")
        .bind(owner).bind(Uuid::new_v4()).fetch_one(&mut *fixture).await.unwrap();
    sqlx::query("INSERT INTO public.owner_assignment (user_id,audit_event_id) VALUES ($1,$2)")
        .bind(owner)
        .bind(provision_event)
        .execute(&mut *fixture)
        .await
        .unwrap();
    fixture.commit().await.unwrap();
    let before: (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM public.owner_assignment), \
                (SELECT count(*) FROM public.administrative_audit_events)",
    )
    .fetch_one(&setup)
    .await
    .unwrap();
    let pool = support::connect("RBAC_TEST_DATABASE_URL", "RBAC_TEST_DATABASE_NAME").await;
    let identity_ok: bool = sqlx::query_scalar(
        "SELECT current_user=session_user AND NOT \
        (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls) \
        FROM pg_roles WHERE rolname=current_user",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(identity_ok);
    let runtime_session_user: String = sqlx::query_scalar("SELECT session_user::text")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        runtime_session_user,
        std::env::var("RBAC_TEST_RUNTIME_ROLE").expect("explicit runtime role required")
    );
    let owns_objects: bool = sqlx::query_scalar("SELECT EXISTS (SELECT FROM pg_database WHERE datname=current_database() AND datdba=(SELECT oid FROM pg_roles WHERE rolname=current_user)) \
        OR EXISTS (SELECT FROM pg_namespace WHERE nspname='public' AND nspowner=(SELECT oid FROM pg_roles WHERE rolname=current_user)) \
        OR EXISTS (SELECT FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relowner=(SELECT oid FROM pg_roles WHERE rolname=current_user)) \
        OR EXISTS (SELECT FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='public' AND p.proowner=(SELECT oid FROM pg_roles WHERE rolname=current_user))")
        .fetch_one(&pool).await.unwrap();
    assert!(!owns_objects);
    let memberships: i64 = sqlx::query_scalar("SELECT count(*) FROM pg_roles WHERE oid<>(SELECT oid FROM pg_roles WHERE rolname=current_user) AND (pg_has_role(current_user,oid,'MEMBER') OR pg_has_role(current_user,oid,'USAGE') OR pg_has_role(current_user,oid,'SET'))")
        .fetch_one(&pool).await.unwrap();
    assert_eq!(memberships, 0);
    let dangerous_acl: bool = sqlx::query_scalar("SELECT has_schema_privilege(current_user,'public','CREATE') \
        OR has_table_privilege(current_user,'public.users','TRUNCATE,TRIGGER') \
        OR has_table_privilege(current_user,'public.owner_assignment','INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER') \
        OR has_table_privilege(current_user,'public.administrative_audit_events','UPDATE,DELETE,TRUNCATE,TRIGGER') \
        OR has_table_privilege(current_user,'public._sqlx_migrations','INSERT,UPDATE,DELETE')")
        .fetch_one(&pool).await.unwrap();
    assert!(!dangerous_acl);
    let (audit_column_count, audit_update_column_count): (i64, i64) = sqlx::query_as(
        "SELECT count(*), \
                count(*) FILTER (WHERE has_column_privilege( \
                    current_user, attrelid, attname, 'UPDATE')) \
         FROM pg_attribute \
         WHERE attrelid = 'public.administrative_audit_events'::regclass \
           AND attnum > 0 AND NOT attisdropped",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(audit_column_count > 0);
    assert_eq!(audit_update_column_count, 0);
    let database_create: bool = sqlx::query_scalar(
        "SELECT has_database_privilege(current_user,current_database(),'CREATE')",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(!database_create);
    let version: i32 = sqlx::query_scalar("SELECT current_setting('server_version_num')::integer")
        .fetch_one(&pool)
        .await
        .unwrap();
    if version >= 170000 {
        let maintain: bool = sqlx::query_scalar("SELECT has_table_privilege(current_user,'public.users','MAINTAIN') OR has_table_privilege(current_user,'public.owner_assignment','MAINTAIN') OR has_table_privilege(current_user,'public.administrative_audit_events','MAINTAIN')")
            .fetch_one(&pool).await.unwrap();
        assert!(!maintain);
    }
    let mut tx = pool.begin().await.unwrap();
    let user = Uuid::new_v4();
    for sql in [
        format!("UPDATE public.users SET id=gen_random_uuid() WHERE id='{owner}'"),
        format!("UPDATE public.users SET role='admin' WHERE id='{owner}'"),
        format!("UPDATE public.users SET status='disabled' WHERE id='{owner}'"),
        format!("DELETE FROM public.users WHERE id='{owner}'"),
        format!("INSERT INTO public.owner_assignment (user_id,audit_event_id) VALUES ('{user}','{user}')"),
        "UPDATE public.owner_assignment SET singleton=true".into(),
        "DELETE FROM public.owner_assignment".into(),
        "TRUNCATE public.owner_assignment".into(),
        "UPDATE public.administrative_audit_events SET reason='unauthorized'".into(),
        "DELETE FROM public.administrative_audit_events".into(),
        "TRUNCATE public.administrative_audit_events,public.owner_assignment".into(),
        "ALTER TABLE public.users DISABLE TRIGGER users_protect_owner_identity".into(),
        "CREATE TABLE public.rbac_bypass (id integer)".into(),
        "CREATE SCHEMA rbac_bypass".into(),
        "SET LOCAL session_replication_role='replica'".into(),
        "CREATE OR REPLACE FUNCTION public.protect_owner_user_identity() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN NEW; END'".into(),
        "SELECT public.validate_owner_assignment()".into(),
        "SELECT public.protect_owner_user_identity()".into(),
    ] { support::rejected(&mut tx, &sql, "42501").await; }
    for key in [
        "RBAC_TEST_OWNER_ROLE",
        "RBAC_TEST_MIGRATOR_ROLE",
        "RBAC_TEST_PROVISIONER_ROLE",
    ] {
        let role = std::env::var(key).expect("explicit isolated role required");
        assert!(isolated_or_canonical_role(&role));
        support::rejected(&mut tx, &format!("SET LOCAL ROLE {role}"), "42501").await;
    }
    sqlx::query("SAVEPOINT audit_metadata_contract")
        .execute(&mut *tx)
        .await
        .unwrap();
    let invalid_metadata_error = sqlx::query(
        "INSERT INTO public.administrative_audit_events \
         (actor_kind,target_user_id,action,outcome,reason,correlation_id,metadata) \
         VALUES ('private_provisioner',gen_random_uuid(),'role_changed','denied', \
                 'unauthorized',gen_random_uuid(), \
                 jsonb_build_object('credential','synthetic-forbidden-marker'))",
    )
    .execute(&mut *tx)
    .await
    .unwrap_err();
    let invalid_metadata_database_error = invalid_metadata_error
        .as_database_error()
        .expect("invalid audit metadata must be rejected by PostgreSQL");
    assert_eq!(
        invalid_metadata_database_error.code().as_deref(),
        Some("23514")
    );
    assert_eq!(
        invalid_metadata_database_error.constraint(),
        Some("administrative_audit_metadata_check")
    );
    sqlx::query("ROLLBACK TO SAVEPOINT audit_metadata_contract")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("RELEASE SAVEPOINT audit_metadata_contract")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE public.users SET first_name='Owner Self Service',password_hash='synthetic-owner-password' WHERE id=$1")
        .bind(owner).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO public.users (id,email) VALUES ($1,$2)")
        .bind(user)
        .bind(format!("{user}@example.test"))
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE public.users SET first_name='Ordinary',password_hash='synthetic-password',role='support' WHERE id=$1")
        .bind(user).execute(&mut *tx).await.unwrap();
    let session: Uuid = sqlx::query_scalar("INSERT INTO public.sessions (user_id,expires_at) VALUES ($1,NOW()+INTERVAL '1 hour') RETURNING id")
        .bind(user).fetch_one(&mut *tx).await.unwrap();
    sqlx::query("UPDATE public.sessions SET revoked_at=NOW() WHERE id=$1")
        .bind(session)
        .execute(&mut *tx)
        .await
        .unwrap();
    let event: Uuid = sqlx::query_scalar("INSERT INTO public.administrative_audit_events \
        (actor_kind,actor_user_id,actor_session_id,target_user_id,action,outcome,reason,before_role,after_role,correlation_id,actor_effective_role) \
        VALUES ('user',$1,$2,$1,'role_changed','success','role_assignment','user','support',$3,'support') RETURNING event_id")
        .bind(user).bind(session).bind(Uuid::new_v4()).fetch_one(&mut *tx).await.unwrap();
    let deleted = sqlx::query("DELETE FROM public.users WHERE id=$1")
        .bind(user)
        .execute(&mut *tx)
        .await
        .unwrap();
    assert_eq!(deleted.rows_affected(), 1);
    tx.rollback().await.unwrap();
    pool.close().await;
    let after_runtime: (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM public.owner_assignment), \
                (SELECT count(*) FROM public.administrative_audit_events)",
    )
    .fetch_one(&setup)
    .await
    .unwrap();
    assert_eq!(before, after_runtime);
    let committed_owner: (String, String) =
        sqlx::query_as("SELECT role, status FROM public.users WHERE id=$1")
            .bind(owner)
            .fetch_one(&setup)
            .await
            .unwrap();
    assert_eq!(committed_owner, ("user".into(), "active".into()));
    let ordinary_user_survived: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT FROM public.users WHERE id=$1)")
            .bind(user)
            .fetch_one(&setup)
            .await
            .unwrap();
    assert!(!ordinary_user_survived);
    let attempted_audit_survived: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT FROM public.administrative_audit_events WHERE event_id=$1)",
    )
    .bind(event)
    .fetch_one(&setup)
    .await
    .unwrap();
    assert!(!attempted_audit_survived);
    let owner_assignment: (Uuid, Uuid) =
        sqlx::query_as("SELECT user_id, audit_event_id FROM public.owner_assignment")
            .fetch_one(&setup)
            .await
            .unwrap();
    assert_eq!(owner_assignment, (owner, provision_event));

    let provisioner = support::connect(
        "RBAC_TEST_PROVISIONER_DATABASE_URL",
        "RBAC_TEST_DATABASE_NAME",
    )
    .await;
    let provisioner_ok: bool = sqlx::query_scalar("SELECT current_user=session_user AND NOT \
        (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls) \
        AND NOT has_schema_privilege(current_user,'public','CREATE') \
        AND NOT has_database_privilege(current_user,current_database(),'CREATE') \
        AND NOT EXISTS(SELECT FROM pg_database WHERE datname=current_database() AND datdba=pg_roles.oid) \
        AND NOT EXISTS(SELECT FROM pg_namespace WHERE nspname='public' AND nspowner=pg_roles.oid) \
        AND NOT EXISTS(SELECT FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relowner=pg_roles.oid) \
        AND NOT EXISTS(SELECT FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='public' AND p.proowner=pg_roles.oid) \
        FROM pg_roles WHERE rolname=current_user")
        .fetch_one(&provisioner).await.unwrap();
    assert!(provisioner_ok);
    let provisioner_session_user: String = sqlx::query_scalar("SELECT session_user::text")
        .fetch_one(&provisioner)
        .await
        .unwrap();
    assert_eq!(
        provisioner_session_user,
        std::env::var("RBAC_TEST_PROVISIONER_ROLE").expect("explicit provisioner role required")
    );
    let memberships: i64 = sqlx::query_scalar("SELECT count(*) FROM pg_roles WHERE oid<>(SELECT oid FROM pg_roles WHERE rolname=current_user) AND (pg_has_role(current_user,oid,'MEMBER') OR pg_has_role(current_user,oid,'USAGE') OR pg_has_role(current_user,oid,'SET'))")
        .fetch_one(&provisioner).await.unwrap();
    assert_eq!(memberships, 0);
    let direct_audit_privileges: bool = sqlx::query_scalar(
        "SELECT has_table_privilege(\
                    current_user,'public.administrative_audit_events',\
                    'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')\
                OR has_any_column_privilege(\
                    current_user,'public.administrative_audit_events','SELECT')\
                OR has_any_column_privilege(\
                    current_user,'public.administrative_audit_events','INSERT')\
                OR has_any_column_privilege(\
                    current_user,'public.administrative_audit_events','UPDATE')\
                OR has_any_column_privilege(\
                    current_user,'public.administrative_audit_events','REFERENCES')",
    )
    .fetch_one(&provisioner)
    .await
    .unwrap();
    assert!(!direct_audit_privileges);
    let server_version: i32 =
        sqlx::query_scalar("SELECT current_setting('server_version_num')::integer")
            .fetch_one(&provisioner)
            .await
            .unwrap();
    if server_version >= 170000 {
        let maintain: bool = sqlx::query_scalar(
            "SELECT has_table_privilege(\
                        current_user,'public.administrative_audit_events','MAINTAIN')",
        )
        .fetch_one(&provisioner)
        .await
        .unwrap();
        assert!(!maintain);
    }
    let mut tx = provisioner.begin().await.unwrap();
    for sql in [
        "SELECT * FROM public.users",
        "SELECT * FROM public.administrative_audit_events",
        "INSERT INTO public.owner_assignment (user_id,audit_event_id) VALUES (gen_random_uuid(),gen_random_uuid())",
        "INSERT INTO public.administrative_audit_events (actor_kind,target_user_id,action,outcome,reason,correlation_id) VALUES ('private_provisioner','00000000-0000-0000-0000-000000000001','owner_provisioned','denied','unauthorized','00000000-0000-0000-0000-000000000002')",
        "UPDATE public.owner_assignment SET singleton=true",
        "DELETE FROM public.owner_assignment",
        "TRUNCATE public.owner_assignment",
        "UPDATE public.administrative_audit_events SET reason='unauthorized'",
        "DELETE FROM public.administrative_audit_events",
        "TRUNCATE public.administrative_audit_events,public.owner_assignment",
        "SELECT public.validate_owner_assignment()",
        "SELECT public.protect_owner_user_identity()",
        "CREATE SCHEMA rbac_bypass",
    ] {
        support::rejected(&mut tx, sql, "42501").await;
    }
    for key in [
        "RBAC_TEST_OWNER_ROLE",
        "RBAC_TEST_MIGRATOR_ROLE",
        "RBAC_TEST_RUNTIME_ROLE",
    ] {
        let role = std::env::var(key).expect("explicit isolated role required");
        assert!(isolated_or_canonical_role(&role));
        support::rejected(&mut tx, &format!("SET LOCAL ROLE {role}"), "42501").await;
    }
    tx.rollback().await.unwrap();
    provisioner.close().await;
    let after_provisioner: (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM public.owner_assignment), \
                (SELECT count(*) FROM public.administrative_audit_events)",
    )
    .fetch_one(&setup)
    .await
    .unwrap();
    assert_eq!(before, after_provisioner);
    setup.close().await;
}

#[tokio::test]
#[ignore = "requires a fresh authorized isolated PostgreSQL 19 database for this exact selector"]
async fn administrative_audit_snapshots_survive_account_and_session_lifecycle() {
    let setup = support::connect("RBAC_TEST_SETUP_DATABASE_URL", "RBAC_TEST_DATABASE_NAME").await;
    let runtime = support::connect("RBAC_TEST_DATABASE_URL", "RBAC_TEST_DATABASE_NAME").await;
    let version: i32 = sqlx::query_scalar("SELECT current_setting('server_version_num')::integer")
        .fetch_one(&runtime)
        .await
        .unwrap();
    assert!(
        (190_000..200_000).contains(&version),
        "expected PostgreSQL 19, got {version}"
    );
    let runtime_session_user: String = sqlx::query_scalar("SELECT session_user::text")
        .fetch_one(&runtime)
        .await
        .unwrap();
    assert_eq!(
        runtime_session_user,
        std::env::var("RBAC_TEST_RUNTIME_ROLE").expect("explicit runtime role required")
    );

    let actor = Uuid::new_v4();
    let target = Uuid::new_v4();
    let actor_session = Uuid::new_v4();
    let correlation_id = Uuid::new_v4();
    let mut fixture = setup.begin().await.unwrap();
    sqlx::query("INSERT INTO public.users (id,email,role) VALUES ($1,$2,'admin'),($3,$4,'user')")
        .bind(actor)
        .bind(format!("{actor}@example.test"))
        .bind(target)
        .bind(format!("{target}@example.test"))
        .execute(&mut *fixture)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO public.sessions (id,user_id,expires_at) \
         VALUES ($1,$2,clock_timestamp()+INTERVAL '1 hour')",
    )
    .bind(actor_session)
    .bind(actor)
    .execute(&mut *fixture)
    .await
    .unwrap();
    let is_owner: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT FROM public.owner_assignment WHERE user_id = ANY($1))",
    )
    .bind(vec![actor, target])
    .fetch_one(&mut *fixture)
    .await
    .unwrap();
    assert!(
        !is_owner,
        "synthetic actor and target must both be non-Owner"
    );
    fixture.commit().await.unwrap();

    let mut effect = runtime.begin().await.unwrap();
    let changed_target: Uuid = sqlx::query_scalar(
        "UPDATE public.users SET role='support' WHERE id=$1 AND role='user' RETURNING id",
    )
    .bind(target)
    .fetch_one(&mut *effect)
    .await
    .unwrap();
    assert_eq!(changed_target, target);
    let event_id: Uuid = sqlx::query_scalar(
        "INSERT INTO public.administrative_audit_events \
         (actor_kind,actor_user_id,actor_session_id,target_user_id,action,outcome,reason, \
          before_role,after_role,correlation_id,actor_effective_role) \
         VALUES ('user',$1,$2,$3,'role_changed','success','role_assignment', \
                 'user','support',$4,'admin') RETURNING event_id",
    )
    .bind(actor)
    .bind(actor_session)
    .bind(target)
    .bind(correlation_id)
    .fetch_one(&mut *effect)
    .await
    .unwrap();
    effect.commit().await.unwrap();

    let mut lifecycle = runtime.begin().await.unwrap();
    let revoked_session: bool = sqlx::query_scalar(
        "UPDATE public.sessions SET revoked_at=clock_timestamp() \
         WHERE id=$1 AND user_id=$2 AND revoked_at IS NULL \
         RETURNING revoked_at IS NOT NULL",
    )
    .bind(actor_session)
    .bind(actor)
    .fetch_one(&mut *lifecycle)
    .await
    .unwrap();
    assert!(revoked_session);
    for user_id in [actor, target] {
        let deleted = sqlx::query("DELETE FROM public.users WHERE id=$1")
            .bind(user_id)
            .execute(&mut *lifecycle)
            .await
            .unwrap();
        assert_eq!(deleted.rows_affected(), 1);
    }
    lifecycle.commit().await.unwrap();

    let accounts_remain: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT FROM public.users WHERE id=ANY($1))")
            .bind(vec![actor, target])
            .fetch_one(&setup)
            .await
            .unwrap();
    let session_remains: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT FROM public.sessions WHERE id=$1)")
            .bind(actor_session)
            .fetch_one(&setup)
            .await
            .unwrap();
    assert!(!accounts_remain);
    assert!(!session_remains);

    let snapshot: (
        Option<Uuid>,
        Option<Uuid>,
        Option<Uuid>,
        String,
        String,
        String,
        Option<String>,
        Option<String>,
        Uuid,
        Option<String>,
    ) = sqlx::query_as(
        "SELECT actor_user_id,actor_session_id,target_user_id,action,outcome,reason, \
                before_role,after_role,correlation_id,actor_effective_role \
         FROM public.administrative_audit_events WHERE event_id=$1",
    )
    .bind(event_id)
    .fetch_one(&setup)
    .await
    .unwrap();
    assert_eq!(
        snapshot,
        (
            Some(actor),
            Some(actor_session),
            Some(target),
            "role_changed".into(),
            "success".into(),
            "role_assignment".into(),
            Some("user".into()),
            Some("support".into()),
            correlation_id,
            Some("admin".into()),
        )
    );

    runtime.close().await;
    setup.close().await;
}

#[derive(Clone, Copy)]
enum CatalogChange {
    Baseline,
    HarmlessMember,
    HarmlessAdminOption,
    DirectTable(&'static str),
    DirectColumn(&'static str),
    InheritedTable(&'static str),
    InheritedColumn(&'static str),
    SetOnlyTable(&'static str),
    SetOnlyColumn(&'static str),
    TransitiveSetTable(&'static str),
    TransitiveSetColumn(&'static str),
    SetThenInheritedTable(&'static str),
    SetThenInheritedColumn(&'static str),
    PublicTable(&'static str),
    PublicColumn(&'static str),
    SessionOwner,
    DatabaseOwner,
    SchemaOwner,
    ElevatedRole(&'static str),
    DormantDangerousMember,
    DormantDangerousAdminMember,
    DangerousAdminOption,
    ProtectedRoleAdminOption,
    ProtectedMembership(&'static str),
    InboundProvisionerMembership,
    MissingRequiredRelation(&'static str),
    MissingRequiredFunction(&'static str),
    MissingRole(&'static str),
    PublicSchemaDefaultFunctionExecute,
    MissingGlobalFunctionDefaultAcl,
    NonOwnerFunctionDefaultExecute,
}

struct CatalogScenario {
    name: String,
    migration_safe: bool,
    preparation_defaults_safe: bool,
    change: CatalogChange,
    prove_original_set_only_gap: bool,
}

struct CatalogContext {
    admin_options: PgConnectOptions,
    provisioner_options: PgConnectOptions,
    admin_pool: PgPool,
    template_name: String,
    lock_held: bool,
}

struct CatalogCaseResources {
    database_name: Option<String>,
    created_roles: Vec<String>,
    granted_memberships: Vec<(String, String)>,
    renamed_roles: Vec<(String, String)>,
    pools: Vec<PgPool>,
}

struct CatalogDatabaseSession {
    pid: i32,
    user: Option<String>,
    application_name: Option<String>,
    backend_type: String,
    state: Option<String>,
    wait_event: Option<String>,
    blocking_pids: Vec<i32>,
}

async fn wait_for_catalog_database_sessions_to_drain(
    admin_pool: &PgPool,
    database_name: &str,
    deadline: tokio::time::Instant,
) -> Result<Vec<CatalogDatabaseSession>> {
    let mut last_sessions = None;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return last_sessions.ok_or_else(|| {
                anyhow!("session inspection reached the deadline before observing the database")
            });
        }

        let rows = tokio::time::timeout(
            remaining,
            sqlx::query(
                "SELECT pid, usename, application_name, backend_type, state, wait_event, \
                 pg_catalog.pg_blocking_pids(pid) AS blocking_pids \
                 FROM pg_catalog.pg_stat_activity \
                 WHERE datname = $1 AND pid <> pg_catalog.pg_backend_pid() \
                 ORDER BY pid",
            )
            .bind(database_name)
            .fetch_all(admin_pool),
        )
        .await
        .map_err(|_| anyhow!("session inspection reached the bounded drain deadline"))?
        .context("inspect active sessions on the task-owned catalog database")?;

        let sessions = rows
            .into_iter()
            .map(|row| {
                Ok(CatalogDatabaseSession {
                    pid: row.try_get("pid")?,
                    user: row.try_get("usename")?,
                    application_name: row.try_get("application_name")?,
                    backend_type: row.try_get("backend_type")?,
                    state: row.try_get("state")?,
                    wait_event: row.try_get("wait_event")?,
                    blocking_pids: row.try_get("blocking_pids")?,
                })
            })
            .collect::<std::result::Result<Vec<_>, sqlx::Error>>()
            .context("decode safe session metadata for the task-owned catalog database")?;

        if sessions.is_empty() {
            return Ok(sessions);
        }
        last_sessions = Some(sessions);

        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return last_sessions.ok_or_else(|| {
                anyhow!("session inspection reached the deadline before observing the database")
            });
        }
        tokio::time::sleep(CATALOG_CLEANUP_POLL_INTERVAL.min(remaining)).await;
    }
}

fn safe_session_user(value: Option<&str>) -> &str {
    match value {
        Some("postgres" | "aa_v17_bootstrap") => value.unwrap(),
        Some(value)
            if (value.starts_with("aa_rbac_") || value.starts_with("atlas_auth_"))
                && is_safe_diagnostic_identifier(value, 63) =>
        {
            value
        }
        None => "<none>",
        Some(_) => "<other-role>",
    }
}

fn is_safe_diagnostic_identifier(value: &str, max_length: usize) -> bool {
    value.len() <= max_length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

fn safe_application_name(value: Option<&str>) -> &str {
    match value {
        Some("sqlx" | "psql" | "postgres") => value.unwrap(),
        None | Some("") => "<empty>",
        Some(_) => "<custom>",
    }
}

fn safe_backend_type(value: &str) -> &str {
    match value {
        "client backend"
        | "autovacuum worker"
        | "background worker"
        | "background writer"
        | "checkpointer"
        | "io worker"
        | "logical replication launcher"
        | "parallel worker"
        | "startup"
        | "walreceiver"
        | "walsender"
        | "walwriter" => value,
        _ => "<other-backend>",
    }
}

fn safe_session_state(value: Option<&str>) -> &str {
    match value {
        Some("active" | "idle" | "idle in transaction" | "idle in transaction (aborted)") => {
            value.unwrap()
        }
        Some("fastpath function call" | "disabled") => value.unwrap(),
        None => "<none>",
        Some(_) => "<other-state>",
    }
}

fn safe_wait_event(value: Option<&str>) -> String {
    match value {
        Some(value)
            if value.len() <= 64
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_') =>
        {
            value.to_owned()
        }
        None => "<none>".to_owned(),
        Some(_) => "<other-wait-event>".to_owned(),
    }
}

fn format_catalog_session_metadata(sessions: &[CatalogDatabaseSession]) -> String {
    sessions
        .iter()
        .map(|session| {
            format!(
                "pid={} user={} application={} backend={} state={} wait_event={} blocking_pids={:?}",
                session.pid,
                safe_session_user(session.user.as_deref()),
                safe_application_name(session.application_name.as_deref()),
                safe_backend_type(&session.backend_type),
                safe_session_state(session.state.as_deref()),
                safe_wait_event(session.wait_event.as_deref()),
                session.blocking_pids,
            )
        })
        .collect::<Vec<_>>()
        .join("; ")
}

fn sqlx_cleanup_sqlstate(error: &sqlx::Error) -> String {
    error
        .as_database_error()
        .and_then(|database_error| database_error.code())
        .map(|code| code.into_owned())
        .unwrap_or_else(|| "unavailable".to_owned())
}

fn cleanup_sqlstate_category(sqlstate: &str) -> &'static str {
    match sqlstate {
        "2BP01" => "dependent objects remain",
        "42501" => "permission denied",
        "55006" => "object in use",
        _ => "database rejected cleanup",
    }
}

fn catalog_cleanup_owned_state(resources: &CatalogCaseResources) -> String {
    let database = resources.database_name.as_deref().unwrap_or("<none>");
    let roles = if resources.created_roles.is_empty() {
        "<none>".to_owned()
    } else {
        resources.created_roles.join(",")
    };
    let memberships = if resources.granted_memberships.is_empty() {
        "<none>".to_owned()
    } else {
        resources
            .granted_memberships
            .iter()
            .map(|(granted, member)| format!("{member}->{granted}"))
            .collect::<Vec<_>>()
            .join(",")
    };
    let renamed_roles = if resources.renamed_roles.is_empty() {
        "<none>".to_owned()
    } else {
        resources
            .renamed_roles
            .iter()
            .map(|(original, renamed)| format!("{renamed}->{original}"))
            .collect::<Vec<_>>()
            .join(",")
    };
    format!(
        "owned_database={database}; synthetic_roles=[{roles}]; memberships=[{memberships}]; renamed_roles=[{renamed_roles}]"
    )
}

async fn catalog_role_dependency_metadata(admin_pool: &PgPool, role: &str) -> String {
    let dependencies = sqlx::query_as::<_, (String, String, String, i64)>(
        "SELECT COALESCE(database.datname, '<cluster-wide>'), dependency.deptype::text, \
         dependency.classid::regclass::text, count(*)::bigint \
         FROM pg_catalog.pg_shdepend AS dependency \
         LEFT JOIN pg_catalog.pg_database AS database ON database.oid = dependency.dbid \
         WHERE dependency.refclassid = 'pg_catalog.pg_authid'::pg_catalog.regclass \
           AND dependency.refobjid = (\
               SELECT oid FROM pg_catalog.pg_roles WHERE rolname = $1\
           ) \
         GROUP BY database.datname, dependency.deptype, dependency.classid \
         ORDER BY database.datname, dependency.deptype, dependency.classid",
    )
    .bind(role)
    .fetch_all(admin_pool)
    .await;

    match dependencies {
        Ok(dependencies) if dependencies.is_empty() => "<none>".to_owned(),
        Ok(dependencies) => dependencies
            .into_iter()
            .map(|(database, dependency_type, catalog, count)| {
                format!("{database}:{dependency_type}:{catalog}:{count}")
            })
            .collect::<Vec<_>>()
            .join(","),
        Err(_) => "<unavailable>".to_owned(),
    }
}

impl CatalogCaseResources {
    fn new() -> Self {
        Self {
            database_name: None,
            created_roles: Vec::new(),
            granted_memberships: Vec::new(),
            renamed_roles: Vec::new(),
            pools: Vec::new(),
        }
    }

    fn track_pool(&mut self, pool: PgPool) -> PgPool {
        self.pools.push(pool.clone());
        pool
    }

    async fn cleanup(
        &mut self,
        admin_pool: &PgPool,
        scenario_index: usize,
        scenario_name: &str,
    ) -> Result<()> {
        let deadline = tokio::time::Instant::now() + CATALOG_CLEANUP_DRAIN_TIMEOUT;
        let mut failures = Vec::new();
        for pool in &self.pools {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() || tokio::time::timeout(remaining, pool.close()).await.is_err() {
                bail!(
                    "catalog scenario #{scenario_index} ({scenario_name}) cleanup incomplete: tracked pool close exceeded the bounded {CATALOG_CLEANUP_DRAIN_TIMEOUT:?} cleanup deadline; clone and roles retained; {}; pool tracking retained",
                    catalog_cleanup_owned_state(self)
                );
            }
        }
        self.pools.clear();

        if let Some(database_name) = self.database_name.as_ref() {
            match wait_for_catalog_database_sessions_to_drain(admin_pool, database_name, deadline)
                .await
            {
                Ok(sessions) if sessions.is_empty() => {
                    if let Err(error) = sqlx::query(&format!(
                        "DROP DATABASE {}",
                        quote_identifier(database_name)
                    ))
                    .execute(admin_pool)
                    .await
                    {
                        let sqlstate = sqlx_cleanup_sqlstate(&error);
                        bail!(
                            "catalog scenario #{scenario_index} ({scenario_name}) cleanup incomplete: preserved clone after DROP DATABASE SQLSTATE {sqlstate} ({}); {}; no memberships, renamed roles, or synthetic roles were changed",
                            cleanup_sqlstate_category(&sqlstate),
                            catalog_cleanup_owned_state(self)
                        );
                    }
                    self.database_name = None;
                }
                Ok(sessions) => {
                    bail!(
                        "catalog scenario #{scenario_index} ({scenario_name}) cleanup incomplete: clone retained after bounded {CATALOG_CLEANUP_DRAIN_TIMEOUT:?} cleanup deadline; sessions=[{}]; no memberships, renamed roles, or synthetic roles were changed; {}",
                        format_catalog_session_metadata(&sessions),
                        catalog_cleanup_owned_state(self)
                    );
                }
                Err(_) => {
                    bail!(
                        "catalog scenario #{scenario_index} ({scenario_name}) cleanup incomplete: could not inspect sessions before dropping clone; no memberships, renamed roles, or synthetic roles were changed; {}",
                        catalog_cleanup_owned_state(self)
                    );
                }
            }
        }

        let mut membership_index = self.granted_memberships.len();
        while membership_index > 0 {
            membership_index -= 1;
            let (granted_role, member_role) = &self.granted_memberships[membership_index];
            match sqlx::query(&format!(
                "REVOKE {} FROM {}",
                quote_identifier(granted_role),
                quote_identifier(member_role)
            ))
            .execute(admin_pool)
            .await
            {
                Ok(_) => {
                    self.granted_memberships.remove(membership_index);
                }
                Err(error) => {
                    let sqlstate = sqlx_cleanup_sqlstate(&error);
                    failures.push(format!(
                        "membership {member_role}->{granted_role} revoke failed with SQLSTATE {sqlstate} ({})",
                        cleanup_sqlstate_category(&sqlstate)
                    ));
                }
            }
        }

        let mut rename_index = self.renamed_roles.len();
        while rename_index > 0 {
            rename_index -= 1;
            let (original_name, renamed_name) = &self.renamed_roles[rename_index];
            match sqlx::query(&format!(
                "ALTER ROLE {} RENAME TO {}",
                quote_identifier(renamed_name),
                quote_identifier(original_name)
            ))
            .execute(admin_pool)
            .await
            {
                Ok(_) => {
                    self.renamed_roles.remove(rename_index);
                }
                Err(error) => {
                    let sqlstate = sqlx_cleanup_sqlstate(&error);
                    failures.push(format!(
                        "role rename {renamed_name}->{original_name} failed with SQLSTATE {sqlstate} ({})",
                        cleanup_sqlstate_category(&sqlstate)
                    ));
                }
            }
        }

        if !self.granted_memberships.is_empty() || !self.renamed_roles.is_empty() {
            failures.push(format!(
                "synthetic roles retained because membership or canonical-role restoration is incomplete; {}",
                catalog_cleanup_owned_state(self)
            ));
        } else {
            let mut role_index = self.created_roles.len();
            while role_index > 0 {
                role_index -= 1;
                let role = &self.created_roles[role_index];
                match sqlx::query(&format!("DROP ROLE {}", quote_identifier(role)))
                    .execute(admin_pool)
                    .await
                {
                    Ok(_) => {
                        self.created_roles.remove(role_index);
                    }
                    Err(error) => {
                        let sqlstate = sqlx_cleanup_sqlstate(&error);
                        let dependencies = catalog_role_dependency_metadata(admin_pool, role).await;
                        failures.push(format!(
                            "synthetic role {role} retained after DROP ROLE SQLSTATE {sqlstate} ({}); dependencies=[{dependencies}]",
                            cleanup_sqlstate_category(&sqlstate),
                        ));
                    }
                }
            }
        }
        if failures.is_empty() {
            Ok(())
        } else {
            bail!(
                "catalog scenario #{scenario_index} ({scenario_name}) cleanup incomplete: {}",
                failures.join(", ")
            )
        }
    }
}

impl CatalogContext {
    async fn load() -> Result<Self> {
        ensure!(
            env::var("RBAC_TEST_ISOLATED").as_deref() == Ok("1"),
            "set RBAC_TEST_ISOLATED=1 for task-owned resources"
        );
        ensure!(
            env::var("RBAC_TEST_PRIVILEGE_CATALOG_ISOLATED").as_deref() == Ok("1"),
            "set RBAC_TEST_PRIVILEGE_CATALOG_ISOLATED=1 for the dedicated task-owned cluster"
        );
        for variable in [
            "PGHOST",
            "PGHOSTADDR",
            "PGPORT",
            "PGUSER",
            "PGPASSWORD",
            "PGDATABASE",
            "PGOPTIONS",
            "PGSERVICE",
            "PGSERVICEFILE",
        ] {
            ensure!(
                env::var_os(variable).is_none(),
                "ambient PostgreSQL routing is not allowed for catalog fixtures"
            );
        }

        let admin_url = required_environment("RBAC_TEST_PRIVILEGE_CLUSTER_ADMIN_DATABASE_URL")?;
        let admin_options = PgConnectOptions::from_str(&admin_url)
            .map_err(|_| anyhow!("invalid task-owned cluster administrator URL"))?;
        ensure!(
            matches!(admin_options.get_host(), "127.0.0.1" | "::1"),
            "catalog fixtures require a loopback PostgreSQL cluster"
        );
        ensure!(
            admin_options.get_database() == Some("postgres"),
            "cluster administrator URL must select the postgres database"
        );

        let expected_admin_role = required_environment("RBAC_TEST_PRIVILEGE_CLUSTER_ADMIN_ROLE")?;
        let template_name = required_environment("RBAC_TEST_PRIVILEGE_TEMPLATE_DATABASE_NAME")?;
        ensure!(
            template_name.starts_with("aa_rbac_") && template_name.len() > 16,
            "catalog template must be a task-owned aa_rbac_ database"
        );

        let admin_pool = connect_catalog_pool(admin_options.clone()).await?;
        let (version, current_user, session_user, is_superuser): (i32, String, String, bool) =
            sqlx::query_as(
                "SELECT current_setting('server_version_num')::integer, current_user::text, \
                 session_user::text, coalesce((SELECT rolsuper FROM pg_catalog.pg_roles \
                 WHERE rolname = session_user), false)",
            )
            .fetch_one(&admin_pool)
            .await
            .context("identify task-owned cluster administrator and server")?;
        ensure!(
            (190_000..200_000).contains(&version),
            "catalog role tests require PostgreSQL 19"
        );
        ensure!(
            current_user == session_user && session_user == expected_admin_role && is_superuser,
            "catalog fixtures require the explicitly named task-owned superuser"
        );

        let provisioner_url = required_environment("RBAC_TEST_PRIVILEGE_PROVISIONER_DATABASE_URL")?;
        let provisioner_options = PgConnectOptions::from_str(&provisioner_url)
            .map_err(|_| anyhow!("invalid isolated provisioner URL"))?;
        ensure!(
            matches!(provisioner_options.get_host(), "127.0.0.1" | "::1")
                && provisioner_options.get_host() == admin_options.get_host()
                && provisioner_options.get_port() == admin_options.get_port(),
            "provisioner URL must route to the exact task-owned loopback cluster"
        );
        ensure!(
            provisioner_options.get_database() == Some(template_name.as_str()),
            "provisioner URL must identify the exact 28-state template database"
        );
        ensure!(
            provisioner_options.get_username() == "atlas_auth_provisioner",
            "provisioner URL must use the canonical restricted login"
        );

        let template_pool =
            connect_catalog_pool(admin_options.clone().database(&template_name)).await?;
        verify_postgres_19(&template_pool, &template_name, None).await?;
        verify_canonical_roles_and_28_state(&template_pool).await?;
        template_pool.close().await;

        let provisioner_pool = connect_catalog_pool(provisioner_options.clone()).await?;
        verify_postgres_19(
            &provisioner_pool,
            &template_name,
            Some("atlas_auth_provisioner"),
        )
        .await?;
        let restricted: bool = sqlx::query_scalar(
            "SELECT current_user = session_user AND NOT \
             (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls) \
             FROM pg_catalog.pg_roles WHERE rolname = current_user",
        )
        .fetch_one(&provisioner_pool)
        .await
        .context("verify canonical provisioner identity")?;
        ensure!(restricted, "provisioner must remain a restricted login");
        provisioner_pool.close().await;

        let template_connections: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_catalog.pg_stat_activity WHERE datname = $1",
        )
        .bind(&template_name)
        .fetch_one(&admin_pool)
        .await
        .context("verify task-owned template database is idle")?;
        ensure!(
            template_connections == 0,
            "task-owned template database must be idle before cloning"
        );

        sqlx::query("SELECT pg_catalog.pg_advisory_lock($1, $2)")
            .bind(CATALOG_FIXTURE_LOCK_A)
            .bind(CATALOG_FIXTURE_LOCK_B)
            .execute(&admin_pool)
            .await
            .context("serialize task-owned canonical role fixtures")?;

        Ok(Self {
            admin_options,
            provisioner_options,
            admin_pool,
            template_name,
            lock_held: true,
        })
    }

    async fn unlock(&mut self) -> Result<()> {
        if !self.lock_held {
            return Ok(());
        }
        let released: bool = sqlx::query_scalar("SELECT pg_catalog.pg_advisory_unlock($1, $2)")
            .bind(CATALOG_FIXTURE_LOCK_A)
            .bind(CATALOG_FIXTURE_LOCK_B)
            .fetch_one(&self.admin_pool)
            .await
            .context("release task-owned catalog fixture lock")?;
        ensure!(released, "catalog fixture lock was not held by its owner");
        self.lock_held = false;
        Ok(())
    }
}

fn required_environment(name: &str) -> Result<String> {
    env::var(name).map_err(|_| anyhow!("required isolated catalog test setting is missing"))
}

async fn connect_catalog_pool(options: PgConnectOptions) -> Result<PgPool> {
    PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(5))
        .connect_with(options.options([("statement_timeout", "10000"), ("lock_timeout", "3000")]))
        .await
        .context("connect to the explicitly selected catalog test database")
}

async fn verify_postgres_19(
    pool: &PgPool,
    expected_database: &str,
    expected_user: Option<&str>,
) -> Result<()> {
    let (version, current_database, current_user, session_user): (i32, String, String, String) =
        sqlx::query_as(
            "SELECT current_setting('server_version_num')::integer, current_database()::text, \
         current_user::text, session_user::text",
        )
        .fetch_one(pool)
        .await
        .context("identify catalog test database and role")?;
    ensure!(
        (190_000..200_000).contains(&version),
        "catalog role tests require PostgreSQL 19"
    );
    ensure!(
        current_database == expected_database,
        "database session does not use the exact task-owned database"
    );
    if let Some(expected_user) = expected_user {
        ensure!(
            session_user == expected_user && current_user == expected_user,
            "database session does not use the requested isolated identity"
        );
    }
    Ok(())
}

async fn verify_canonical_roles_and_28_state(pool: &PgPool) -> Result<()> {
    let role_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_catalog.pg_roles \
         WHERE rolname IN ('atlas_auth_owner','atlas_auth_migrator', \
                           'atlas_auth_dev','atlas_auth_provisioner')",
    )
    .fetch_one(pool)
    .await
    .context("verify canonical API roles in isolated template")?;
    ensure!(
        role_count == 4,
        "28-state template lacks canonical API roles"
    );

    let (migration_count, latest, failed): (i64, Option<i64>, i64) = sqlx::query_as(
        "SELECT count(*)::bigint, max(version), \
         count(*) FILTER (WHERE NOT success)::bigint FROM public._sqlx_migrations",
    )
    .fetch_one(pool)
    .await
    .context("verify isolated template migration ledger")?;
    ensure!(
        migration_count == 28 && latest == Some(20261204000002) && failed == 0,
        "catalog fixture template must be the successful canonical 28-state"
    );
    let sessions_oid: Option<i64> =
        sqlx::query_scalar("SELECT pg_catalog.to_regclass('public.sessions')::oid::bigint")
            .fetch_one(pool)
            .await
            .context("verify sessions table in isolated template")?;
    ensure!(
        sessions_oid.is_some(),
        "28-state template lacks public.sessions"
    );
    Ok(())
}

fn quote_identifier(identifier: &str) -> String {
    assert!(
        identifier
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_'),
        "test identifiers must use only generated lowercase ASCII"
    );
    format!("\"{identifier}\"")
}

fn scenario_name(index: usize) -> String {
    format!("aa_rbac_catalog_{}_{}", Uuid::new_v4().simple(), index)
}

fn catalog_scenarios() -> Vec<CatalogScenario> {
    let mut scenarios = vec![
        CatalogScenario {
            name: "safe_baseline".into(),
            migration_safe: true,
            preparation_defaults_safe: true,
            change: CatalogChange::Baseline,
            prove_original_set_only_gap: false,
        },
        CatalogScenario {
            name: "harmless_dormant_member".into(),
            migration_safe: true,
            preparation_defaults_safe: true,
            change: CatalogChange::HarmlessMember,
            prove_original_set_only_gap: false,
        },
        CatalogScenario {
            name: "harmless_admin_option".into(),
            migration_safe: true,
            preparation_defaults_safe: true,
            change: CatalogChange::HarmlessAdminOption,
            prove_original_set_only_gap: false,
        },
        CatalogScenario {
            name: "inherited_sessions_access".into(),
            migration_safe: false,
            preparation_defaults_safe: true,
            change: CatalogChange::InheritedTable("SELECT"),
            prove_original_set_only_gap: false,
        },
        CatalogScenario {
            name: "set_only_sessions_access".into(),
            migration_safe: false,
            preparation_defaults_safe: true,
            change: CatalogChange::SetOnlyTable("SELECT"),
            prove_original_set_only_gap: true,
        },
        CatalogScenario {
            name: "transitive_set_sessions_access".into(),
            migration_safe: false,
            preparation_defaults_safe: true,
            change: CatalogChange::TransitiveSetTable("UPDATE"),
            prove_original_set_only_gap: false,
        },
        CatalogScenario {
            name: "set_then_inherited_sessions_access".into(),
            migration_safe: false,
            preparation_defaults_safe: true,
            change: CatalogChange::SetThenInheritedTable("SELECT"),
            prove_original_set_only_gap: false,
        },
        CatalogScenario {
            name: "inherited_sessions_column_access".into(),
            migration_safe: false,
            preparation_defaults_safe: true,
            change: CatalogChange::InheritedColumn("SELECT"),
            prove_original_set_only_gap: false,
        },
        CatalogScenario {
            name: "set_only_sessions_column_access".into(),
            migration_safe: false,
            preparation_defaults_safe: true,
            change: CatalogChange::SetOnlyColumn("UPDATE"),
            prove_original_set_only_gap: false,
        },
        CatalogScenario {
            name: "transitive_set_sessions_column_access".into(),
            migration_safe: false,
            preparation_defaults_safe: true,
            change: CatalogChange::TransitiveSetColumn("INSERT"),
            prove_original_set_only_gap: false,
        },
        CatalogScenario {
            name: "set_then_inherited_sessions_column_access".into(),
            migration_safe: false,
            preparation_defaults_safe: true,
            change: CatalogChange::SetThenInheritedColumn("REFERENCES"),
            prove_original_set_only_gap: false,
        },
        CatalogScenario {
            name: "dormant_dangerous_member".into(),
            migration_safe: false,
            preparation_defaults_safe: true,
            change: CatalogChange::DormantDangerousMember,
            prove_original_set_only_gap: false,
        },
        CatalogScenario {
            name: "dangerous_admin_option".into(),
            migration_safe: false,
            preparation_defaults_safe: true,
            change: CatalogChange::DangerousAdminOption,
            prove_original_set_only_gap: false,
        },
        CatalogScenario {
            name: "protected_role_admin_option".into(),
            migration_safe: false,
            preparation_defaults_safe: true,
            change: CatalogChange::ProtectedRoleAdminOption,
            prove_original_set_only_gap: false,
        },
        CatalogScenario {
            name: "dormant_dangerous_admin_member".into(),
            migration_safe: false,
            preparation_defaults_safe: true,
            change: CatalogChange::DormantDangerousAdminMember,
            prove_original_set_only_gap: false,
        },
        CatalogScenario {
            name: "sessions_table_owner".into(),
            migration_safe: false,
            preparation_defaults_safe: true,
            change: CatalogChange::SessionOwner,
            prove_original_set_only_gap: false,
        },
        CatalogScenario {
            name: "database_owner".into(),
            migration_safe: false,
            preparation_defaults_safe: true,
            change: CatalogChange::DatabaseOwner,
            prove_original_set_only_gap: false,
        },
        CatalogScenario {
            name: "public_schema_owner".into(),
            migration_safe: false,
            preparation_defaults_safe: true,
            change: CatalogChange::SchemaOwner,
            prove_original_set_only_gap: false,
        },
        CatalogScenario {
            name: "public_sessions_select".into(),
            migration_safe: false,
            preparation_defaults_safe: true,
            change: CatalogChange::PublicTable("SELECT"),
            prove_original_set_only_gap: false,
        },
        CatalogScenario {
            name: "public_sessions_column_update".into(),
            migration_safe: false,
            preparation_defaults_safe: true,
            change: CatalogChange::PublicColumn("UPDATE"),
            prove_original_set_only_gap: false,
        },
        CatalogScenario {
            name: "protected_owner_membership".into(),
            migration_safe: false,
            preparation_defaults_safe: true,
            change: CatalogChange::ProtectedMembership("atlas_auth_owner"),
            prove_original_set_only_gap: false,
        },
        CatalogScenario {
            name: "protected_migrator_membership".into(),
            migration_safe: false,
            preparation_defaults_safe: true,
            change: CatalogChange::ProtectedMembership("atlas_auth_migrator"),
            prove_original_set_only_gap: false,
        },
        CatalogScenario {
            name: "inbound_provisioner_membership".into(),
            migration_safe: false,
            preparation_defaults_safe: true,
            change: CatalogChange::InboundProvisionerMembership,
            prove_original_set_only_gap: false,
        },
        CatalogScenario {
            name: "missing_sessions_object".into(),
            migration_safe: false,
            preparation_defaults_safe: true,
            change: CatalogChange::MissingRequiredRelation("sessions"),
            prove_original_set_only_gap: false,
        },
        CatalogScenario {
            name: "missing_provisioner_identity".into(),
            migration_safe: false,
            preparation_defaults_safe: true,
            change: CatalogChange::MissingRole("atlas_auth_provisioner"),
            prove_original_set_only_gap: false,
        },
        CatalogScenario {
            name: "missing_owner_identity".into(),
            migration_safe: false,
            preparation_defaults_safe: false,
            change: CatalogChange::MissingRole("atlas_auth_owner"),
            prove_original_set_only_gap: false,
        },
        CatalogScenario {
            name: "missing_migrator_identity".into(),
            migration_safe: false,
            preparation_defaults_safe: true,
            change: CatalogChange::MissingRole("atlas_auth_migrator"),
            prove_original_set_only_gap: false,
        },
        CatalogScenario {
            name: "missing_users_object".into(),
            migration_safe: false,
            preparation_defaults_safe: true,
            change: CatalogChange::MissingRequiredRelation("users"),
            prove_original_set_only_gap: false,
        },
        CatalogScenario {
            name: "missing_oauth_accounts_object".into(),
            migration_safe: false,
            preparation_defaults_safe: true,
            change: CatalogChange::MissingRequiredRelation("oauth_accounts"),
            prove_original_set_only_gap: false,
        },
        CatalogScenario {
            name: "missing_owner_assignment_object".into(),
            migration_safe: false,
            preparation_defaults_safe: true,
            change: CatalogChange::MissingRequiredRelation("owner_assignment"),
            prove_original_set_only_gap: false,
        },
        CatalogScenario {
            name: "missing_audit_events_object".into(),
            migration_safe: false,
            preparation_defaults_safe: true,
            change: CatalogChange::MissingRequiredRelation("administrative_audit_events"),
            prove_original_set_only_gap: false,
        },
        CatalogScenario {
            name: "missing_provisioner_status_function".into(),
            migration_safe: false,
            preparation_defaults_safe: true,
            change: CatalogChange::MissingRequiredFunction("owner_provisioning_status"),
            prove_original_set_only_gap: false,
        },
        CatalogScenario {
            name: "unsafe_owner_public_schema_function_default_acl".into(),
            migration_safe: true,
            preparation_defaults_safe: false,
            change: CatalogChange::PublicSchemaDefaultFunctionExecute,
            prove_original_set_only_gap: false,
        },
        CatalogScenario {
            name: "missing_owner_global_function_default_acl".into(),
            migration_safe: true,
            preparation_defaults_safe: false,
            change: CatalogChange::MissingGlobalFunctionDefaultAcl,
            prove_original_set_only_gap: false,
        },
        CatalogScenario {
            name: "unsafe_owner_global_function_execute_default_to_role".into(),
            migration_safe: true,
            preparation_defaults_safe: false,
            change: CatalogChange::NonOwnerFunctionDefaultExecute,
            prove_original_set_only_gap: false,
        },
    ];

    for privilege in [
        "SELECT",
        "INSERT",
        "UPDATE",
        "DELETE",
        "TRUNCATE",
        "REFERENCES",
        "TRIGGER",
        "MAINTAIN",
    ] {
        scenarios.push(CatalogScenario {
            name: format!("direct_sessions_{}", privilege.to_ascii_lowercase()),
            migration_safe: false,
            preparation_defaults_safe: true,
            change: CatalogChange::DirectTable(privilege),
            prove_original_set_only_gap: false,
        });
        scenarios.push(CatalogScenario {
            name: format!("inherited_sessions_{}", privilege.to_ascii_lowercase()),
            migration_safe: false,
            preparation_defaults_safe: true,
            change: CatalogChange::InheritedTable(privilege),
            prove_original_set_only_gap: false,
        });
    }

    for privilege in ["SELECT", "INSERT", "UPDATE", "REFERENCES"] {
        scenarios.push(CatalogScenario {
            name: format!("direct_column_{}", privilege.to_ascii_lowercase()),
            migration_safe: false,
            preparation_defaults_safe: true,
            change: CatalogChange::DirectColumn(privilege),
            prove_original_set_only_gap: false,
        });
    }

    for attribute in [
        "SUPERUSER",
        "CREATEROLE",
        "CREATEDB",
        "REPLICATION",
        "BYPASSRLS",
    ] {
        scenarios.push(CatalogScenario {
            name: format!("reachable_{}", attribute.to_ascii_lowercase()),
            migration_safe: false,
            preparation_defaults_safe: true,
            change: CatalogChange::ElevatedRole(attribute),
            prove_original_set_only_gap: false,
        });
    }

    scenarios
}

fn native_preflight_sql() -> Result<&'static str> {
    let start_marker = "-- BEGIN_PROVISIONER_CATALOG_PREFLIGHT";
    let end_marker = "-- END_PROVISIONER_CATALOG_PREFLIGHT";
    let start = NATIVE_SETUP_DOCUMENT
        .find(start_marker)
        .ok_or_else(|| anyhow!("native setup catalog preflight marker is missing"))?
        + start_marker.len();
    let end = NATIVE_SETUP_DOCUMENT[start..]
        .find(end_marker)
        .map(|offset| start + offset)
        .ok_or_else(|| anyhow!("native setup catalog preflight end marker is missing"))?;
    Ok(NATIVE_SETUP_DOCUMENT[start..end].trim())
}

fn original_catalog_guard() -> Result<&'static str> {
    let guard_marker =
        "-- Refuse unexpected function grants, ownership/path drift, or provisioner escalation";
    let marker_start = ORIGINAL_PRIVILEGE_MIGRATION
        .find(guard_marker)
        .ok_or_else(|| anyhow!("frozen original catalog guard marker is missing"))?;
    let guard_start = ORIGINAL_PRIVILEGE_MIGRATION[marker_start..]
        .find("DO $$")
        .map(|offset| marker_start + offset)
        .ok_or_else(|| anyhow!("frozen original catalog guard body is missing"))?;
    let guard_end = ORIGINAL_PRIVILEGE_MIGRATION[guard_start..]
        .find("\n$$;")
        .map(|offset| guard_start + offset + "\n$$;".len())
        .ok_or_else(|| anyhow!("frozen original catalog guard terminator is missing"))?;
    Ok(&ORIGINAL_PRIVILEGE_MIGRATION[guard_start..guard_end])
}

async fn run_catalog_matrix(verify_preflight: bool) -> Result<()> {
    let mut context = CatalogContext::load().await?;
    let matrix_result = async {
        for (index, scenario) in catalog_scenarios().into_iter().enumerate() {
            run_catalog_scenario(&context, index, scenario, verify_preflight).await?;
        }
        Ok::<(), anyhow::Error>(())
    }
    .await;
    let unlock_result = context.unlock().await;
    match (matrix_result, unlock_result) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(error), Ok(())) => Err(error),
        (Ok(()), Err(error)) => Err(error),
        (Err(matrix_error), Err(unlock_error)) => Err(anyhow!(
            "catalog matrix failed ({matrix_error:#}); fixture unlock also failed ({unlock_error:#})"
        )),
    }
}

async fn run_catalog_scenario(
    context: &CatalogContext,
    index: usize,
    scenario: CatalogScenario,
    verify_preflight: bool,
) -> Result<()> {
    let mut resources = CatalogCaseResources::new();
    let result =
        run_catalog_scenario_inner(context, index, &scenario, verify_preflight, &mut resources)
            .await;
    let cleanup = resources
        .cleanup(&context.admin_pool, index, &scenario.name)
        .await;
    match (result, cleanup) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(error), Ok(())) => Err(error),
        (Ok(()), Err(error)) => Err(error),
        (Err(run_error), Err(cleanup_error)) => Err(anyhow!(
            "catalog scenario #{index} ({}) failed ({run_error:#}); cleanup also failed ({cleanup_error:#})",
            scenario.name
        )),
    }
}

async fn run_catalog_scenario_inner(
    context: &CatalogContext,
    index: usize,
    scenario: &CatalogScenario,
    verify_preflight: bool,
    resources: &mut CatalogCaseResources,
) -> Result<()> {
    let database_name = scenario_name(index);
    ensure!(
        database_name.len() <= 63,
        "generated task-owned database name exceeds PostgreSQL's identifier limit"
    );
    let active_connections: i64 =
        sqlx::query_scalar("SELECT count(*) FROM pg_catalog.pg_stat_activity WHERE datname = $1")
            .bind(&context.template_name)
            .fetch_one(&context.admin_pool)
            .await
            .context("verify isolated migration template is idle")?;
    ensure!(
        active_connections == 0,
        "28-state template acquired a concurrent connection during fixture execution"
    );
    sqlx::query(&format!(
        "CREATE DATABASE {} WITH TEMPLATE {}",
        quote_identifier(&database_name),
        quote_identifier(&context.template_name)
    ))
    .execute(&context.admin_pool)
    .await
    .context("clone a fresh task-owned 28-state database")?;
    resources.database_name = Some(database_name.clone());

    let database_pool = resources.track_pool(
        connect_catalog_pool(context.admin_options.clone().database(&database_name)).await?,
    );
    verify_postgres_19(&database_pool, &database_name, None).await?;
    verify_canonical_roles_and_28_state(&database_pool).await?;

    let test_id = Uuid::new_v4().simple().to_string();
    let target_role = format!("aa_rbac_catalog_{test_id}_target");
    let holder_role = format!("aa_rbac_catalog_{test_id}_holder");
    let renamed_role = format!("aa_rbac_catalog_{test_id}_renamed");
    create_synthetic_role(&context.admin_pool, resources, &target_role, None).await?;
    create_synthetic_role(&context.admin_pool, resources, &holder_role, None).await?;
    apply_catalog_change(
        context,
        resources,
        &database_name,
        &database_pool,
        &target_role,
        &holder_role,
        &renamed_role,
        scenario.change,
    )
    .await?;

    if matches!(
        scenario.change,
        CatalogChange::MissingGlobalFunctionDefaultAcl
    ) {
        let global_default_acl_exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (\
                SELECT 1 FROM pg_catalog.pg_default_acl AS defaults \
                JOIN pg_catalog.pg_roles AS owner ON owner.oid = defaults.defaclrole \
                WHERE owner.rolname = 'atlas_auth_owner' \
                  AND defaults.defaclnamespace = 0 \
                  AND defaults.defaclobjtype = 'f'\
            )",
        )
        .fetch_one(&database_pool)
        .await
        .context("verify the isolated clone has no Owner global function-default ACL row")?;
        ensure!(
            !global_default_acl_exists,
            "the missing-default-ACL fixture must restore PostgreSQL's built-in global default"
        );
    }

    if matches!(
        scenario.change,
        CatalogChange::NonOwnerFunctionDefaultExecute
    ) {
        let target_role_has_default_execute: bool = sqlx::query_scalar(
            "SELECT EXISTS (\
                SELECT 1 FROM pg_catalog.pg_default_acl AS defaults \
                CROSS JOIN LATERAL pg_catalog.aclexplode(defaults.defaclacl) AS privilege \
                JOIN pg_catalog.pg_roles AS grantee ON grantee.oid = privilege.grantee \
                WHERE defaults.defaclrole = (\
                    SELECT oid FROM pg_catalog.pg_roles WHERE rolname = 'atlas_auth_owner'\
                ) \
                  AND defaults.defaclobjtype = 'f' \
                  AND defaults.defaclnamespace = 0 \
                  AND grantee.rolname = $1 \
                  AND privilege.privilege_type = 'EXECUTE'\
            )",
        )
        .bind(&target_role)
        .fetch_one(&database_pool)
        .await
        .context(
            "verify the isolated Owner function default grants EXECUTE to the synthetic role",
        )?;
        ensure!(
            target_role_has_default_execute,
            "the unsafe role default-ACL fixture must grant EXECUTE to its synthetic grantee"
        );
    }

    let before_function_state = protected_function_state(&database_pool).await?;
    let expected_ledger = (28, Some(20261204000002), 0);
    ensure!(
        migration_state(&database_pool).await? == expected_ledger,
        "fixture changes must leave the original 28-state ledger intact"
    );

    if scenario.prove_original_set_only_gap {
        let old_guard = original_catalog_guard()?;
        sqlx::query("SET ROLE atlas_auth_owner")
            .execute(&database_pool)
            .await
            .context("select canonical owner for frozen negative control")?;
        sqlx::raw_sql(old_guard)
            .execute(&database_pool)
            .await
            .context("execute frozen original privilege validation control")?;
        sqlx::query("RESET ROLE")
            .execute(&database_pool)
            .await
            .context("restore task-owned administrator role after negative control")?;

        let provisioner_pool = resources.track_pool(
            connect_catalog_pool(context.provisioner_options.clone().database(&database_name))
                .await?,
        );
        verify_postgres_19(
            &provisioner_pool,
            &database_name,
            Some("atlas_auth_provisioner"),
        )
        .await?;
        sqlx::query(&format!("SET ROLE {}", quote_identifier(&target_role)))
            .execute(&provisioner_pool)
            .await
            .context("demonstrate restricted provisioner SET ROLE path")?;
        let (current_user, session_count): (String, i64) =
            sqlx::query_as("SELECT current_user::text, (SELECT count(*) FROM public.sessions)")
                .fetch_one(&provisioner_pool)
                .await
                .context("verify SET-only role can read synthetic sessions table")?;
        ensure!(
            current_user == target_role && session_count >= 0,
            "original SET-only control did not reach the protected sessions table"
        );
    }

    if verify_preflight {
        let preflight = native_preflight_sql()?;
        let owner_role_available = !matches!(
            scenario.change,
            CatalogChange::MissingRole("atlas_auth_owner")
        );
        if owner_role_available {
            sqlx::query("SET ROLE atlas_auth_owner")
                .execute(&database_pool)
                .await
                .context("select canonical owner for documented read-only preflight")?;
        }
        let (migration_safe, defaults_safe): (bool, bool) = sqlx::query_as(preflight)
            .fetch_one(&database_pool)
            .await
            .context("execute the documented read-only catalog preflight")?;
        if owner_role_available {
            sqlx::query("RESET ROLE")
                .execute(&database_pool)
                .await
                .context("restore task-owned administrator role after preflight")?;
        }
        ensure!(
            migration_safe == scenario.migration_safe,
            "documented migration predicate disagrees with fixture {}",
            scenario.name
        );
        ensure!(
            defaults_safe == scenario.preparation_defaults_safe,
            "separate owner default-ACL preflight disagrees with fixture {}",
            scenario.name
        );
    }

    let owner_role_available = !matches!(
        scenario.change,
        CatalogChange::MissingRole("atlas_auth_owner")
    );
    if owner_role_available {
        sqlx::query("SET ROLE atlas_auth_owner")
            .execute(&database_pool)
            .await
            .context("select canonical owner for SQLx Migrator")?;
    }
    let migration_result = sqlx::migrate!("./migrations").run(&database_pool).await;
    if owner_role_available {
        sqlx::query("RESET ROLE")
            .execute(&database_pool)
            .await
            .context("restore task-owned administrator role after SQLx Migrator")?;
    }

    if scenario.migration_safe {
        migration_result.with_context(|| {
            format!(
                "expected safe migration for catalog fixture {}",
                scenario.name
            )
        })?;
        ensure!(
            migration_state(&database_pool).await? == (29, Some(20261211000001), 0),
            "safe catalog fixture did not reach the 29-state"
        );
    } else {
        let error = match migration_result {
            Err(error) => error,
            Ok(()) => bail!("unsafe catalog fixture unexpectedly migrated"),
        };
        let actual_sqlstate = migration_sqlstate(&error);
        ensure!(
            actual_sqlstate.as_deref() == Some("42501"),
            "unsafe catalog fixture {} did not reject with SQLSTATE 42501; observed SQLSTATE {:?}",
            scenario.name,
            actual_sqlstate
        );
        ensure!(
            migration_state(&database_pool).await? == expected_ledger,
            "rejected migration changed the 28-state ledger"
        );
        ensure!(
            protected_function_state(&database_pool).await? == before_function_state,
            "rejected migration changed the protected function definition or ACL"
        );
    }
    Ok(())
}

async fn create_synthetic_role(
    admin_pool: &PgPool,
    resources: &mut CatalogCaseResources,
    role: &str,
    elevated_attribute: Option<&'static str>,
) -> Result<()> {
    let attributes = match elevated_attribute {
        Some("SUPERUSER") => "SUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS",
        Some("CREATEROLE") => "NOSUPERUSER NOCREATEDB CREATEROLE NOREPLICATION NOBYPASSRLS",
        Some("CREATEDB") => "NOSUPERUSER CREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS",
        Some("REPLICATION") => "NOSUPERUSER NOCREATEDB NOCREATEROLE REPLICATION NOBYPASSRLS",
        Some("BYPASSRLS") => "NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION BYPASSRLS",
        Some(_) => bail!("unsupported test role attribute"),
        None => "NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS",
    };
    sqlx::query(&format!(
        "CREATE ROLE {} NOLOGIN NOINHERIT {attributes}",
        quote_identifier(role)
    ))
    .execute(admin_pool)
    .await
    .context("create uniquely named task-owned synthetic role")?;
    resources.created_roles.push(role.to_owned());
    Ok(())
}

async fn grant_membership(
    admin_pool: &PgPool,
    resources: &mut CatalogCaseResources,
    granted_role: &str,
    member_role: &str,
    admin_option: bool,
    inherit: bool,
    set_role: bool,
) -> Result<()> {
    let (admin_option, inherit, set_role) = (
        if admin_option { "TRUE" } else { "FALSE" },
        if inherit { "TRUE" } else { "FALSE" },
        if set_role { "TRUE" } else { "FALSE" },
    );
    sqlx::query(&format!(
        "GRANT {} TO {} WITH ADMIN {admin_option}, INHERIT {inherit}, SET {set_role}",
        quote_identifier(granted_role),
        quote_identifier(member_role)
    ))
    .execute(admin_pool)
    .await
    .context("create task-owned synthetic role membership")?;
    resources
        .granted_memberships
        .push((granted_role.to_owned(), member_role.to_owned()));
    Ok(())
}

async fn grant_table_privilege(
    database_pool: &PgPool,
    privilege: &str,
    grantee: &str,
) -> Result<()> {
    sqlx::query(&format!(
        "GRANT {privilege} ON TABLE public.sessions TO {}",
        quote_identifier(grantee)
    ))
    .execute(database_pool)
    .await
    .context("grant synthetic sessions privilege in task-owned clone")?;
    Ok(())
}

async fn grant_column_privilege(
    database_pool: &PgPool,
    privilege: &str,
    grantee: &str,
) -> Result<()> {
    sqlx::query(&format!(
        "GRANT {privilege} (user_id) ON TABLE public.sessions TO {}",
        quote_identifier(grantee)
    ))
    .execute(database_pool)
    .await
    .context("grant synthetic sessions column privilege in task-owned clone")?;
    Ok(())
}

async fn apply_catalog_change(
    context: &CatalogContext,
    resources: &mut CatalogCaseResources,
    database_name: &str,
    database_pool: &PgPool,
    target_role: &str,
    holder_role: &str,
    renamed_role: &str,
    change: CatalogChange,
) -> Result<()> {
    match change {
        CatalogChange::Baseline => {}
        CatalogChange::HarmlessMember => {
            grant_membership(
                &context.admin_pool,
                resources,
                target_role,
                "atlas_auth_provisioner",
                false,
                false,
                false,
            )
            .await?;
        }
        CatalogChange::HarmlessAdminOption => {
            grant_membership(
                &context.admin_pool,
                resources,
                target_role,
                holder_role,
                true,
                false,
                false,
            )
            .await?;
            grant_membership(
                &context.admin_pool,
                resources,
                holder_role,
                "atlas_auth_provisioner",
                false,
                false,
                true,
            )
            .await?;
        }
        CatalogChange::DirectTable(privilege) => {
            grant_table_privilege(database_pool, privilege, "atlas_auth_provisioner").await?;
        }
        CatalogChange::DirectColumn(privilege) => {
            grant_column_privilege(database_pool, privilege, "atlas_auth_provisioner").await?;
        }
        CatalogChange::InheritedTable(privilege) => {
            grant_table_privilege(database_pool, privilege, target_role).await?;
            grant_membership(
                &context.admin_pool,
                resources,
                target_role,
                "atlas_auth_provisioner",
                false,
                true,
                false,
            )
            .await?;
        }
        CatalogChange::InheritedColumn(privilege) => {
            grant_column_privilege(database_pool, privilege, target_role).await?;
            grant_membership(
                &context.admin_pool,
                resources,
                target_role,
                "atlas_auth_provisioner",
                false,
                true,
                false,
            )
            .await?;
        }
        CatalogChange::SetOnlyTable(privilege) => {
            sqlx::query(&format!(
                "GRANT USAGE ON SCHEMA public TO {}",
                quote_identifier(target_role)
            ))
            .execute(database_pool)
            .await
            .context("grant schema usage to task-owned SET ROLE target")?;
            grant_table_privilege(database_pool, privilege, target_role).await?;
            grant_membership(
                &context.admin_pool,
                resources,
                target_role,
                "atlas_auth_provisioner",
                false,
                false,
                true,
            )
            .await?;
        }
        CatalogChange::SetOnlyColumn(privilege) => {
            grant_column_privilege(database_pool, privilege, target_role).await?;
            grant_membership(
                &context.admin_pool,
                resources,
                target_role,
                "atlas_auth_provisioner",
                false,
                false,
                true,
            )
            .await?;
        }
        CatalogChange::TransitiveSetTable(privilege) => {
            grant_table_privilege(database_pool, privilege, target_role).await?;
            grant_membership(
                &context.admin_pool,
                resources,
                target_role,
                holder_role,
                false,
                false,
                true,
            )
            .await?;
            grant_membership(
                &context.admin_pool,
                resources,
                holder_role,
                "atlas_auth_provisioner",
                false,
                false,
                true,
            )
            .await?;
        }
        CatalogChange::TransitiveSetColumn(privilege) => {
            grant_column_privilege(database_pool, privilege, target_role).await?;
            grant_membership(
                &context.admin_pool,
                resources,
                target_role,
                holder_role,
                false,
                false,
                true,
            )
            .await?;
            grant_membership(
                &context.admin_pool,
                resources,
                holder_role,
                "atlas_auth_provisioner",
                false,
                false,
                true,
            )
            .await?;
        }
        CatalogChange::SetThenInheritedTable(privilege) => {
            grant_table_privilege(database_pool, privilege, target_role).await?;
            grant_membership(
                &context.admin_pool,
                resources,
                target_role,
                holder_role,
                false,
                true,
                false,
            )
            .await?;
            grant_membership(
                &context.admin_pool,
                resources,
                holder_role,
                "atlas_auth_provisioner",
                false,
                false,
                true,
            )
            .await?;
        }
        CatalogChange::SetThenInheritedColumn(privilege) => {
            grant_column_privilege(database_pool, privilege, target_role).await?;
            grant_membership(
                &context.admin_pool,
                resources,
                target_role,
                holder_role,
                false,
                true,
                false,
            )
            .await?;
            grant_membership(
                &context.admin_pool,
                resources,
                holder_role,
                "atlas_auth_provisioner",
                false,
                false,
                true,
            )
            .await?;
        }
        CatalogChange::PublicTable(privilege) => {
            sqlx::query(&format!(
                "GRANT {privilege} ON TABLE public.sessions TO PUBLIC"
            ))
            .execute(database_pool)
            .await
            .context("grant synthetic sessions privilege to PUBLIC")?;
        }
        CatalogChange::PublicColumn(privilege) => {
            sqlx::query(&format!(
                "GRANT {privilege} (user_id) ON TABLE public.sessions TO PUBLIC"
            ))
            .execute(database_pool)
            .await
            .context("grant synthetic sessions column privilege to PUBLIC")?;
        }
        CatalogChange::SessionOwner => {
            sqlx::query(&format!(
                "ALTER TABLE public.sessions OWNER TO {}",
                quote_identifier(target_role)
            ))
            .execute(database_pool)
            .await
            .context("assign sessions ownership to a task-owned role")?;
            sqlx::query(
                "REVOKE ALL PRIVILEGES ON TABLE public.sessions \
                 FROM PUBLIC, atlas_auth_provisioner, atlas_auth_owner",
            )
            .execute(database_pool)
            .await
            .context("remove ordinary sessions ACLs from the ownership fixture")?;
            grant_membership(
                &context.admin_pool,
                resources,
                target_role,
                "atlas_auth_provisioner",
                false,
                false,
                false,
            )
            .await?;
        }
        CatalogChange::DatabaseOwner => {
            sqlx::query(&format!(
                "ALTER DATABASE {} OWNER TO {}",
                quote_identifier(database_name),
                quote_identifier(target_role)
            ))
            .execute(&context.admin_pool)
            .await
            .context("assign database ownership to a task-owned role")?;
            grant_membership(
                &context.admin_pool,
                resources,
                target_role,
                "atlas_auth_provisioner",
                false,
                false,
                true,
            )
            .await?;
        }
        CatalogChange::SchemaOwner => {
            sqlx::query(&format!(
                "ALTER SCHEMA public OWNER TO {}",
                quote_identifier(target_role)
            ))
            .execute(database_pool)
            .await
            .context("assign public schema ownership to a task-owned role")?;
            sqlx::query("GRANT USAGE, CREATE ON SCHEMA public TO atlas_auth_owner")
                .execute(database_pool)
                .await
                .context("preserve the canonical owner migration capability")?;
            grant_membership(
                &context.admin_pool,
                resources,
                target_role,
                "atlas_auth_provisioner",
                false,
                true,
                false,
            )
            .await?;
        }
        CatalogChange::ElevatedRole(attribute) => {
            set_synthetic_role_attribute(&context.admin_pool, target_role, attribute).await?;
            grant_membership(
                &context.admin_pool,
                resources,
                target_role,
                "atlas_auth_provisioner",
                false,
                false,
                true,
            )
            .await?;
        }
        CatalogChange::DormantDangerousMember => {
            grant_table_privilege(database_pool, "SELECT", target_role).await?;
            grant_membership(
                &context.admin_pool,
                resources,
                target_role,
                "atlas_auth_provisioner",
                false,
                false,
                false,
            )
            .await?;
        }
        CatalogChange::DormantDangerousAdminMember => {
            grant_table_privilege(database_pool, "SELECT", target_role).await?;
            grant_membership(
                &context.admin_pool,
                resources,
                target_role,
                "atlas_auth_provisioner",
                true,
                false,
                false,
            )
            .await?;
        }
        CatalogChange::DangerousAdminOption => {
            grant_table_privilege(database_pool, "SELECT", target_role).await?;
            grant_membership(
                &context.admin_pool,
                resources,
                target_role,
                holder_role,
                true,
                false,
                false,
            )
            .await?;
            grant_membership(
                &context.admin_pool,
                resources,
                holder_role,
                "atlas_auth_provisioner",
                false,
                false,
                true,
            )
            .await?;
        }
        CatalogChange::ProtectedRoleAdminOption => {
            grant_membership(
                &context.admin_pool,
                resources,
                "atlas_auth_owner",
                holder_role,
                true,
                false,
                false,
            )
            .await?;
            grant_membership(
                &context.admin_pool,
                resources,
                holder_role,
                "atlas_auth_provisioner",
                false,
                false,
                true,
            )
            .await?;
        }
        CatalogChange::ProtectedMembership(protected_role) => {
            grant_membership(
                &context.admin_pool,
                resources,
                protected_role,
                "atlas_auth_provisioner",
                false,
                false,
                false,
            )
            .await?;
        }
        CatalogChange::InboundProvisionerMembership => {
            grant_membership(
                &context.admin_pool,
                resources,
                "atlas_auth_provisioner",
                target_role,
                false,
                false,
                false,
            )
            .await?;
        }
        CatalogChange::MissingRequiredRelation(relation) => {
            ensure!(
                matches!(
                    relation,
                    "users"
                        | "sessions"
                        | "oauth_accounts"
                        | "owner_assignment"
                        | "administrative_audit_events"
                ),
                "unsupported required relation fixture"
            );
            sqlx::query(&format!(
                "DROP TABLE public.{} CASCADE",
                quote_identifier(relation)
            ))
            .execute(database_pool)
            .await
            .context("remove required relation only from the disposable clone")?;
        }
        CatalogChange::MissingRequiredFunction(function) => {
            ensure!(
                matches!(function, "owner_provisioning_status"),
                "unsupported required function fixture"
            );
            sqlx::query(&format!(
                "DROP FUNCTION public.{}(uuid)",
                quote_identifier(function)
            ))
            .execute(database_pool)
            .await
            .context("remove required function only from the disposable clone")?;
        }
        CatalogChange::MissingRole(role_name) => {
            ensure!(
                matches!(
                    role_name,
                    "atlas_auth_owner" | "atlas_auth_migrator" | "atlas_auth_provisioner"
                ),
                "unsupported canonical role fixture"
            );
            sqlx::query(&format!(
                "ALTER ROLE {} RENAME TO {}",
                quote_identifier(role_name),
                quote_identifier(renamed_role)
            ))
            .execute(&context.admin_pool)
            .await
            .context("remove canonical identity only in task-owned cluster")?;
            resources
                .renamed_roles
                .push((role_name.to_owned(), renamed_role.to_owned()));
        }
        CatalogChange::PublicSchemaDefaultFunctionExecute => {
            sqlx::query(
                "ALTER DEFAULT PRIVILEGES FOR ROLE atlas_auth_owner IN SCHEMA public \
                 GRANT EXECUTE ON FUNCTIONS TO PUBLIC",
            )
            .execute(database_pool)
            .await
            .context("introduce isolated public-schema future-function default ACL drift")?;
        }
        CatalogChange::MissingGlobalFunctionDefaultAcl => {
            sqlx::query(
                "ALTER DEFAULT PRIVILEGES FOR ROLE atlas_auth_owner \
                 GRANT EXECUTE ON FUNCTIONS TO PUBLIC",
            )
            .execute(database_pool)
            .await
            .context("restore PostgreSQL's built-in Owner global function default")?;
        }
        CatalogChange::NonOwnerFunctionDefaultExecute => {
            sqlx::query(&format!(
                "ALTER DEFAULT PRIVILEGES FOR ROLE atlas_auth_owner \
                 GRANT EXECUTE ON FUNCTIONS TO {}",
                quote_identifier(target_role)
            ))
            .execute(database_pool)
            .await
            .context("grant Owner global function-default EXECUTE to one synthetic role")?;
        }
    }
    Ok(())
}

async fn set_synthetic_role_attribute(
    admin_pool: &PgPool,
    role: &str,
    attribute: &str,
) -> Result<()> {
    let sql = match attribute {
        "SUPERUSER" => format!("ALTER ROLE {} SUPERUSER", quote_identifier(role)),
        "CREATEROLE" => format!("ALTER ROLE {} CREATEROLE", quote_identifier(role)),
        "CREATEDB" => format!("ALTER ROLE {} CREATEDB", quote_identifier(role)),
        "REPLICATION" => format!("ALTER ROLE {} REPLICATION", quote_identifier(role)),
        "BYPASSRLS" => format!("ALTER ROLE {} BYPASSRLS", quote_identifier(role)),
        _ => bail!("unsupported test role attribute"),
    };
    sqlx::query(&sql)
        .execute(admin_pool)
        .await
        .context("set elevated attribute on a task-owned synthetic role")?;
    Ok(())
}

async fn migration_state(pool: &PgPool) -> Result<(i64, Option<i64>, i64)> {
    sqlx::query_as(
        "SELECT count(*)::bigint, max(version), \
         count(*) FILTER (WHERE NOT success)::bigint FROM public._sqlx_migrations",
    )
    .fetch_one(pool)
    .await
    .context("read isolated SQLx migration ledger")
}

async fn protected_function_state(
    pool: &PgPool,
) -> Result<Vec<(i32, String, Option<String>, bool, Option<String>)>> {
    sqlx::query_as(
        "SELECT routine.oid::integer, pg_catalog.pg_get_functiondef(routine.oid), \
         routine.proacl::text, routine.prosecdef, routine.proconfig::text \
         FROM pg_catalog.pg_proc AS routine \
         WHERE routine.oid IN ( \
             pg_catalog.to_regprocedure('public.owner_password_hash_is_usable(text)'), \
             pg_catalog.to_regprocedure('public.provision_owner(uuid,uuid)'), \
             pg_catalog.to_regprocedure('public.owner_provisioning_status(uuid)'), \
             pg_catalog.to_regprocedure('public.invalidate_administrative_security_epoch()') \
         ) ORDER BY routine.oid",
    )
    .fetch_all(pool)
    .await
    .context("capture protected provisioning function and ACL")
}

fn migration_sqlstate(error: &MigrateError) -> Option<String> {
    let database_error = match error {
        MigrateError::Execute(error) | MigrateError::ExecuteMigration(error, _) => error,
        _ => return None,
    };
    database_error
        .as_database_error()
        .and_then(|error| error.code())
        .map(|code| code.into_owned())
}

#[tokio::test]
#[ignore = "requires a dedicated task-owned PostgreSQL 19 cluster and a verified 28-state clone source"]
async fn provisioner_reachable_role_privileges_are_rejected() {
    run_catalog_matrix(false)
        .await
        .expect("SQLx migration must enforce the isolated provisioner catalog policy");
}

#[tokio::test]
#[ignore = "requires a dedicated task-owned PostgreSQL 19 cluster and a verified 28-state clone source"]
async fn provisioner_catalog_preflight_matches_migration() {
    run_catalog_matrix(true)
        .await
        .expect("read-only native preflight must match SQLx migration outcomes");
}
