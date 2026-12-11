#[path = "support/rbac.rs"]
mod support;

use sqlx::{migrate::Migrator, PgPool};
use std::borrow::Cow;
use uuid::Uuid;

const VERSION: i64 = 20261202000001;
const DOWN: &str = include_str!("../migrations/20261202000001_rbac_role_persistence.down.sql");
const OWNER_GOOGLE_VERIFICATION_DOWN: &str =
    include_str!("../migrations/20261204000001_owner_google_verification.down.sql");
const OWNER_LOCAL_SESSION_EPOCH_GUARD_DOWN: &str =
    include_str!("../migrations/20261204000002_owner_local_session_epoch_guard.down.sql");

async fn empty(pool: &PgPool) {
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace \
         WHERE n.nspname='public' AND c.relkind IN ('r','v','m','S','f')",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(count, 0, "canonical test requires its own empty database");
}

async fn preserved(pool: &PgPool) -> Vec<String> {
    let mut values = Vec::new();
    for table in ["users", "sessions", "refresh_tokens", "oauth_accounts"] {
        let query = format!(
            "SELECT COALESCE(jsonb_agg(to_jsonb(t) - 'role' - 'administrative_security_epoch' \
             - 'primary_authentication_method' - 'primary_authentication_verified_at' \
             - 'second_factor_type' - 'second_factor_verified_at' ORDER BY id)::text, '[]') \
             FROM public.{table} t"
        );
        values.push(sqlx::query_scalar(&query).fetch_one(pool).await.unwrap());
    }
    values
}

#[tokio::test]
async fn canonical_fresh_and_upgrade_preserve_authentication_data() {
    let fresh = support::connect(
        "RBAC_TEST_FRESH_DATABASE_URL",
        "RBAC_TEST_FRESH_DATABASE_NAME",
    )
    .await;
    let upgrade = support::connect(
        "RBAC_TEST_UPGRADE_DATABASE_URL",
        "RBAC_TEST_UPGRADE_DATABASE_NAME",
    )
    .await;
    empty(&fresh).await;
    empty(&upgrade).await;
    let mut old: Migrator = sqlx::migrate!("./migrations");
    old.migrations = Cow::Owned(
        old.iter()
            .filter(|migration| migration.version < VERSION)
            .cloned()
            .collect(),
    );
    old.run(&upgrade).await.unwrap();
    let user = Uuid::new_v4();
    let session = Uuid::new_v4();
    sqlx::query("INSERT INTO public.users (id,email,password_hash,status,email_verified_at,first_name,last_name) \
                 VALUES ($1,$2,'synthetic-preserved-hash','active',NOW(),'Before','Migration')")
        .bind(user).bind(format!("{user}@example.test")).execute(&upgrade).await.unwrap();
    sqlx::query(
        "INSERT INTO public.sessions (id,user_id,expires_at) VALUES ($1,$2,NOW()+INTERVAL '1 day')",
    )
    .bind(session)
    .bind(user)
    .execute(&upgrade)
    .await
    .unwrap();
    sqlx::query("INSERT INTO public.refresh_tokens (session_id,token_hash,token_family_id,expires_at) VALUES ($1,'synthetic-refresh-hash',$2,NOW()+INTERVAL '1 day')")
        .bind(session).bind(Uuid::new_v4()).execute(&upgrade).await.unwrap();
    sqlx::query("INSERT INTO public.oauth_accounts (user_id,provider,provider_account_id) VALUES ($1,'google',$2)")
        .bind(user).bind(Uuid::new_v4().to_string()).execute(&upgrade).await.unwrap();
    let before = preserved(&upgrade).await;
    let started = std::time::Instant::now();
    sqlx::migrate!("./migrations").run(&upgrade).await.unwrap();
    eprintln!("isolated one-user upgrade elapsed: {:?}", started.elapsed());
    assert_eq!(before, preserved(&upgrade).await);
    let (epoch, unknown_assurance): (i64, bool) = sqlx::query_as(
        "SELECT u.administrative_security_epoch, \
         s.primary_authentication_method IS NULL \
         AND s.primary_authentication_verified_at IS NULL \
         AND s.second_factor_type IS NULL \
         AND s.second_factor_verified_at IS NULL \
         AND s.administrative_security_epoch IS NULL \
         FROM public.users u JOIN public.sessions s ON s.user_id = u.id \
         WHERE u.id = $1 AND s.id = $2",
    )
    .bind(user)
    .bind(session)
    .fetch_one(&upgrade)
    .await
    .expect("read legacy assurance defaults after upgrade");
    assert_eq!((epoch, unknown_assurance), (0, true));
    sqlx::migrate!("./migrations").run(&fresh).await.unwrap();
    let canonical: Migrator = sqlx::migrate!("./migrations");
    let expected_history = (
        canonical
            .iter()
            .filter(|migration| !migration.migration_type.is_down_migration())
            .count() as i64,
        canonical
            .iter()
            .filter(|migration| !migration.migration_type.is_down_migration())
            .map(|migration| migration.version)
            .max(),
        0,
    );
    for pool in [&fresh, &upgrade] {
        let counts: (i64, i64, i64) = sqlx::query_as("SELECT (SELECT count(*) FROM public.users WHERE role <> 'user'), \
            (SELECT count(*) FROM public.owner_assignment), (SELECT count(*) FROM public.administrative_audit_events)")
            .fetch_one(pool).await.unwrap();
        assert_eq!(counts, (0, 0, 0));
        let history: (i64, Option<i64>, i64) = sqlx::query_as(
            "SELECT count(*) FILTER (WHERE success), max(version), \
                    count(*) FILTER (WHERE NOT success) FROM public._sqlx_migrations",
        )
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(history, expected_history);
    }
    let schema_query = "SELECT string_agg(table_name||'.'||column_name||':'||data_type||':'||is_nullable||':'||COALESCE(column_default,''), E'\\n' ORDER BY table_name,ordinal_position) FROM information_schema.columns WHERE table_schema='public'";
    let fresh_schema: String = sqlx::query_scalar(schema_query)
        .fetch_one(&fresh)
        .await
        .unwrap();
    let upgraded_schema: String = sqlx::query_scalar(schema_query)
        .fetch_one(&upgrade)
        .await
        .unwrap();
    assert_eq!(fresh_schema, upgraded_schema);
    fresh.close().await;
    upgrade.close().await;
}

#[tokio::test]
async fn constraints_owner_guards_and_guarded_rollback() {
    let pool = support::connect("RBAC_TEST_SETUP_DATABASE_URL", "RBAC_TEST_DATABASE_NAME").await;
    let mut tx = pool.begin().await.unwrap();
    let user = Uuid::new_v4();
    sqlx::query("INSERT INTO public.users (id,email) VALUES ($1,$2)")
        .bind(user)
        .bind(format!("{user}@example.test"))
        .execute(&mut *tx)
        .await
        .unwrap();
    for value in ["owner", "invalid", "ADMIN"] {
        support::rejected(
            &mut tx,
            &format!("UPDATE public.users SET role='{value}' WHERE id='{user}'"),
            "23514",
        )
        .await;
    }
    support::rejected(
        &mut tx,
        &format!("UPDATE public.users SET role=NULL WHERE id='{user}'"),
        "23502",
    )
    .await;
    sqlx::query("SAVEPOINT unused_down")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::raw_sql(DOWN).execute(&mut *tx).await.unwrap();
    sqlx::query("ROLLBACK TO SAVEPOINT unused_down")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE public.users SET role='admin' WHERE id=$1")
        .bind(user)
        .execute(&mut *tx)
        .await
        .unwrap();
    support::rejected(&mut tx, DOWN, "55000").await;
    sqlx::query("UPDATE public.users SET role='user' WHERE id=$1")
        .bind(user)
        .execute(&mut *tx)
        .await
        .unwrap();
    let event: Uuid = sqlx::query_scalar("INSERT INTO public.administrative_audit_events \
        (actor_kind,target_user_id,action,outcome,reason,before_role,after_role,correlation_id,database_session_user,happened_at) \
        VALUES ('private_provisioner',$1,'owner_provisioned','success','owner_provisioning','user','owner',$2,'forged','2000-01-01') RETURNING event_id")
        .bind(user).bind(Uuid::new_v4()).fetch_one(&mut *tx).await.unwrap();
    let origin_ok: bool = sqlx::query_scalar("SELECT database_session_user=SESSION_USER AND happened_at > '2020-01-01' FROM public.administrative_audit_events WHERE event_id=$1")
        .bind(event).fetch_one(&mut *tx).await.unwrap();
    assert!(origin_ok);
    support::rejected(&mut tx, DOWN, "55000").await;
    support::rejected(&mut tx, &format!("INSERT INTO public.owner_assignment (singleton,user_id,audit_event_id) VALUES (false,'{user}','{event}')"), "23514").await;
    sqlx::query("INSERT INTO public.owner_assignment (user_id,audit_event_id) VALUES ($1,$2)")
        .bind(user)
        .bind(event)
        .execute(&mut *tx)
        .await
        .unwrap();
    for sql in [
        format!("UPDATE public.users SET id=gen_random_uuid() WHERE id='{user}'"),
        format!("UPDATE public.users SET status='disabled' WHERE id='{user}'"),
        format!("UPDATE public.users SET role='admin' WHERE id='{user}'"),
        format!("DELETE FROM public.users WHERE id='{user}'"),
        "UPDATE public.owner_assignment SET singleton=true".into(),
        "DELETE FROM public.owner_assignment".into(),
        "TRUNCATE public.owner_assignment".into(),
        "UPDATE public.administrative_audit_events SET metadata='{}'".into(),
        "DELETE FROM public.administrative_audit_events".into(),
        "TRUNCATE public.administrative_audit_events, public.owner_assignment".into(),
    ] {
        support::rejected(&mut tx, &sql, "42501").await;
    }
    sqlx::query("UPDATE public.users SET first_name='Self Service',password_hash='synthetic-new-hash' WHERE id=$1")
        .bind(user).execute(&mut *tx).await.unwrap();
    let state: (String,String,i64) = sqlx::query_as("SELECT role,status,(SELECT count(*) FROM public.owner_assignment) FROM public.users WHERE id=$1")
        .bind(user).fetch_one(&mut *tx).await.unwrap();
    assert_eq!(state, ("user".into(), "active".into(), 1));
    support::rejected(&mut tx, DOWN, "55000").await;
    tx.rollback().await.unwrap();
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM public.administrative_audit_events")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 0);
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires explicitly authorized isolated PostgreSQL identities and database"]
async fn d010_owner_eligibility_down_migrations_are_forward_only() {
    let pool = support::connect("RBAC_TEST_SETUP_DATABASE_URL", "RBAC_TEST_DATABASE_NAME").await;
    let mut tx = pool.begin().await.unwrap();

    for (down, marker) in [
        (
            OWNER_GOOGLE_VERIFICATION_DOWN,
            "Owner Google verification correction cannot be rolled back",
        ),
        (
            OWNER_LOCAL_SESSION_EPOCH_GUARD_DOWN,
            "Owner local session and credential epoch correction cannot be rolled back",
        ),
    ] {
        assert!(
            down.contains(marker),
            "the expected exact migration source is required"
        );
        support::rejected(&mut tx, down, "55000").await;
    }

    tx.rollback().await.unwrap();
    pool.close().await;
}
