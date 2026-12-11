#[path = "support/rbac.rs"]
mod support;

use uuid::Uuid;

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
    for sql in ["SELECT * FROM public.users", "SELECT * FROM public.administrative_audit_events", "INSERT INTO public.owner_assignment (user_id,audit_event_id) VALUES (gen_random_uuid(),gen_random_uuid())",
        "INSERT INTO public.administrative_audit_events (actor_kind,target_user_id,action,outcome,reason,correlation_id) VALUES ('private_provisioner','00000000-0000-0000-0000-000000000001','owner_provisioned','denied','unauthorized','00000000-0000-0000-0000-000000000002')",
        "UPDATE public.owner_assignment SET singleton=true", "DELETE FROM public.owner_assignment", "TRUNCATE public.owner_assignment",
        "UPDATE public.administrative_audit_events SET reason='unauthorized'", "DELETE FROM public.administrative_audit_events", "TRUNCATE public.administrative_audit_events,public.owner_assignment",
        "SELECT public.validate_owner_assignment()", "SELECT public.protect_owner_user_identity()", "CREATE SCHEMA rbac_bypass"] {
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
