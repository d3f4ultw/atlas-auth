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
const OWNER_LOCAL_SESSION_EPOCH_VERSION: i64 = 20261204000002;
const OWNER_GOOGLE_VERIFICATION_VERSION: i64 = 20261204000001;
const RBAC_DATABASE_SECURITY_CONCURRENCY_DOWN: &str =
    include_str!("../migrations/20261211000001_rbac_database_security_concurrency.down.sql");
const RBAC_DATABASE_SECURITY_CONCURRENCY_VERSION: i64 = 20261211000001;
const LEGACY_22_LAST_VERSION: i64 = 20260923000001;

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

async fn migration_checksums(pool: &PgPool) -> Vec<(i64, Vec<u8>)> {
    sqlx::query_as(
        "SELECT version, checksum FROM public._sqlx_migrations \
         WHERE success ORDER BY version",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

async fn migration_ledger(pool: &PgPool) -> Vec<(i64, Vec<u8>, bool)> {
    sqlx::query_as(
        "SELECT version, checksum, success FROM public._sqlx_migrations ORDER BY version",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

async fn isolated_postgres_19(pool: &PgPool, database_key: &str) {
    let expected_database = std::env::var(database_key)
        .unwrap_or_else(|_| panic!("explicit task-owned database name required: {database_key}"));
    let expected_setup_role = std::env::var("RBAC_TEST_PERSISTENCE_SETUP_ROLE")
        .expect("explicit task-owned migration role required");
    let expected_owner_role = std::env::var("RBAC_TEST_PERSISTENCE_OWNER_ROLE")
        .expect("explicit task-owned NOLOGIN owner required");
    let (
        database,
        server_version,
        server_address,
        current_user,
        session_user,
        database_owner,
        owner_can_login,
        owner_is_superuser,
        setup_can_set_owner,
        in_recovery,
    ): (
        String,
        i32,
        Option<String>,
        String,
        String,
        String,
        bool,
        bool,
        bool,
        bool,
    ) = sqlx::query_as(
        "SELECT current_database()::text, \
                current_setting('server_version_num')::integer, \
                host(inet_server_addr()), current_user::text, session_user::text, \
                (SELECT owner.rolname::text FROM pg_catalog.pg_database AS database \
                 JOIN pg_catalog.pg_roles AS owner ON owner.oid = database.datdba \
                 WHERE database.datname = current_database()), \
                (SELECT owner.rolcanlogin FROM pg_catalog.pg_roles AS owner \
                 WHERE owner.rolname = $1), \
                (SELECT owner.rolsuper FROM pg_catalog.pg_roles AS owner \
                 WHERE owner.rolname = $1), \
                pg_catalog.pg_has_role(session_user, current_user, 'SET'), \
                pg_catalog.pg_is_in_recovery()",
    )
    .bind(&expected_owner_role)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(database, expected_database);
    assert!((190_000..200_000).contains(&server_version));
    assert!(matches!(
        server_address.as_deref(),
        Some("127.0.0.1" | "::1")
    ));
    assert_eq!(session_user, expected_setup_role);
    assert_eq!(current_user, expected_owner_role);
    assert_eq!(database_owner, expected_owner_role);
    assert!(!owner_can_login && !owner_is_superuser);
    assert!(setup_can_set_owner);
    assert!(!in_recovery);
}

async fn catalog_signature(pool: &PgPool) -> String {
    sqlx::query_scalar(
        "SELECT COALESCE(string_agg(item, E'\\n' ORDER BY item), '') \
         FROM ( \
             SELECT 'relation:' || relation.relname || ':' || relation.relkind::text || ':' || \
                    pg_catalog.pg_get_userbyid(relation.relowner) || ':' || \
                    COALESCE(relation.relacl::text, '') AS item \
             FROM pg_catalog.pg_class AS relation \
             JOIN pg_catalog.pg_namespace AS namespace ON namespace.oid = relation.relnamespace \
             WHERE namespace.nspname = 'public' \
             UNION ALL \
             SELECT 'column:' || relation.relname || ':' || attribute.attname || ':' || \
                    pg_catalog.format_type(attribute.atttypid, attribute.atttypmod) || ':' || \
                    attribute.attnotnull::text || ':' || attribute.attidentity::text || ':' || \
                    attribute.attgenerated::text || ':' || \
                    COALESCE(pg_catalog.pg_get_expr(definition.adbin, definition.adrelid), '') \
             FROM pg_catalog.pg_class AS relation \
             JOIN pg_catalog.pg_namespace AS namespace ON namespace.oid = relation.relnamespace \
             JOIN pg_catalog.pg_attribute AS attribute ON attribute.attrelid = relation.oid \
             LEFT JOIN pg_catalog.pg_attrdef AS definition \
               ON definition.adrelid = relation.oid AND definition.adnum = attribute.attnum \
             WHERE namespace.nspname = 'public' AND attribute.attnum > 0 \
               AND NOT attribute.attisdropped \
             UNION ALL \
             SELECT 'constraint:' || con.conrelid::regclass::text || ':' || \
                    con.conname || ':' || pg_catalog.pg_get_constraintdef(con.oid, true) \
             FROM pg_catalog.pg_constraint AS con \
             JOIN pg_catalog.pg_class AS relation ON relation.oid = con.conrelid \
             JOIN pg_catalog.pg_namespace AS namespace ON namespace.oid = relation.relnamespace \
             WHERE namespace.nspname = 'public' \
             UNION ALL \
             SELECT 'index:' || pg_catalog.pg_get_indexdef(idx.indexrelid) \
             FROM pg_catalog.pg_index AS idx \
             JOIN pg_catalog.pg_class AS relation ON relation.oid = idx.indrelid \
             JOIN pg_catalog.pg_namespace AS namespace ON namespace.oid = relation.relnamespace \
             WHERE namespace.nspname = 'public' \
             UNION ALL \
             SELECT 'routine:' || pg_catalog.pg_get_functiondef(routine.oid) || ':' || \
                    COALESCE(routine.proacl::text, '') \
             FROM pg_catalog.pg_proc AS routine \
             JOIN pg_catalog.pg_namespace AS namespace ON namespace.oid = routine.pronamespace \
             WHERE namespace.nspname = 'public' AND routine.prokind IN ('f', 'p') \
             UNION ALL \
             SELECT 'trigger:' || relation.relname || ':' || trg.tgname || ':' || \
                    pg_catalog.pg_get_triggerdef(trg.oid, true) \
             FROM pg_catalog.pg_trigger AS trg \
             JOIN pg_catalog.pg_class AS relation ON relation.oid = trg.tgrelid \
             JOIN pg_catalog.pg_namespace AS namespace ON namespace.oid = relation.relnamespace \
             WHERE namespace.nspname = 'public' AND NOT trg.tgisinternal \
         ) AS catalog_items",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn apply_prefix(pool: &PgPool, maximum_version: i64) -> Vec<(i64, Vec<u8>)> {
    let mut prefix: Migrator = sqlx::migrate!("./migrations");
    prefix.migrations = Cow::Owned(
        prefix
            .iter()
            .filter(|migration| {
                !migration.migration_type.is_down_migration()
                    && migration.version <= maximum_version
            })
            .cloned()
            .collect(),
    );
    prefix.run(pool).await.unwrap();
    migration_checksums(pool).await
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
    isolated_postgres_19(&fresh, "RBAC_TEST_FRESH_DATABASE_NAME").await;
    isolated_postgres_19(&upgrade, "RBAC_TEST_UPGRADE_DATABASE_NAME").await;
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
    let legacy_checksums = migration_checksums(&upgrade).await;
    assert_eq!(
        legacy_checksums.len(),
        22,
        "upgrade fixture starts at 22 migrations"
    );
    assert_eq!(
        legacy_checksums.last().map(|(version, _)| *version),
        Some(LEGACY_22_LAST_VERSION)
    );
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
    let before_ledger = migration_ledger(&upgrade).await;
    assert!(before_ledger.iter().all(|(_, _, success)| *success));
    let started = std::time::Instant::now();
    sqlx::migrate!("./migrations").run(&upgrade).await.unwrap();
    eprintln!("isolated one-user upgrade elapsed: {:?}", started.elapsed());
    assert_eq!(before, preserved(&upgrade).await);
    let upgraded_checksums = migration_checksums(&upgrade).await;
    assert_eq!(upgraded_checksums.len(), 29);
    assert_eq!(
        &upgraded_checksums[..22],
        legacy_checksums.as_slice(),
        "the supported 22-migration history must remain byte-for-byte represented in SQLx checksums"
    );
    assert_eq!(
        &migration_ledger(&upgrade).await[..22],
        before_ledger.as_slice()
    );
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
    assert_eq!(migration_checksums(&fresh).await.len(), 29);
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
    assert_eq!(expected_history.0, 29);
    assert_eq!(
        expected_history.1,
        Some(RBAC_DATABASE_SECURITY_CONCURRENCY_VERSION)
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
#[ignore = "requires a fresh isolated PostgreSQL 19 database for this exact selector"]
async fn hardening_upgrade_from_28_preserves_checksums_and_data() {
    let pool = support::connect(
        "RBAC_TEST_HARDENING_UPGRADE_DATABASE_URL",
        "RBAC_TEST_HARDENING_UPGRADE_DATABASE_NAME",
    )
    .await;
    isolated_postgres_19(&pool, "RBAC_TEST_HARDENING_UPGRADE_DATABASE_NAME").await;
    empty(&pool).await;

    let mut prefix: Migrator = sqlx::migrate!("./migrations");
    prefix.migrations = Cow::Owned(
        prefix
            .iter()
            .filter(|migration| {
                !migration.migration_type.is_down_migration()
                    && migration.version < RBAC_DATABASE_SECURITY_CONCURRENCY_VERSION
            })
            .cloned()
            .collect(),
    );
    prefix.run(&pool).await.unwrap();
    let before_checksums = migration_checksums(&pool).await;
    assert_eq!(before_checksums.len(), 28);

    let user = Uuid::new_v4();
    let session = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO public.users \
         (id,email,password_hash,status,email_verified_at,first_name,last_name) \
         VALUES ($1,$2,'synthetic-preserved-hash','active',NOW(),'Before','Hardening')",
    )
    .bind(user)
    .bind(format!("{user}@example.test"))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO public.sessions (id,user_id,expires_at) \
         VALUES ($1,$2,NOW()+INTERVAL '1 day')",
    )
    .bind(session)
    .bind(user)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO public.refresh_tokens \
         (session_id,token_hash,token_family_id,expires_at) \
         VALUES ($1,'synthetic-refresh-hash',$2,NOW()+INTERVAL '1 day')",
    )
    .bind(session)
    .bind(Uuid::new_v4())
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO public.oauth_accounts (user_id,provider,provider_account_id) \
         VALUES ($1,'google',$2)",
    )
    .bind(user)
    .bind(Uuid::new_v4().to_string())
    .execute(&pool)
    .await
    .unwrap();
    let before_data = preserved(&pool).await;
    let before_function: (String, Option<String>) = sqlx::query_as(
        "SELECT prosrc, proacl::text FROM pg_catalog.pg_proc \
         WHERE oid='public.provision_owner(uuid,uuid)'::pg_catalog.regprocedure",
    )
    .fetch_one(&pool)
    .await
    .unwrap();

    sqlx::migrate!("./migrations").run(&pool).await.unwrap();
    let after_checksums = migration_checksums(&pool).await;
    assert_eq!(after_checksums.len(), 29);
    assert_eq!(
        after_checksums[..28],
        before_checksums,
        "the 28 previously applied migration checksums must remain unchanged"
    );
    assert_eq!(
        after_checksums.last().map(|(version, _)| *version),
        Some(RBAC_DATABASE_SECURITY_CONCURRENCY_VERSION)
    );
    assert_eq!(before_data, preserved(&pool).await);

    let state: (String, i64, i64, i64) = sqlx::query_as(
        "SELECT u.role, \
                (SELECT count(*) FROM public.owner_assignment), \
                (SELECT count(*) FROM public.administrative_audit_events), \
                (SELECT count(*) FROM public._sqlx_migrations WHERE NOT success) \
         FROM public.users AS u WHERE u.id=$1",
    )
    .bind(user)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(state, ("user".into(), 0, 0, 0));

    let after_migration_function: (String, Option<String>) = sqlx::query_as(
        "SELECT prosrc, proacl::text FROM pg_catalog.pg_proc \
         WHERE oid='public.provision_owner(uuid,uuid)'::pg_catalog.regprocedure",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_ne!(after_migration_function.0, before_function.0);

    sqlx::migrate!("./migrations").run(&pool).await.unwrap();
    assert_eq!(migration_checksums(&pool).await, after_checksums);
    let after_function: (String, Option<String>) = sqlx::query_as(
        "SELECT prosrc, proacl::text FROM pg_catalog.pg_proc \
         WHERE oid='public.provision_owner(uuid,uuid)'::pg_catalog.regprocedure",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(after_function, after_migration_function);
    pool.close().await;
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
    let google = support::connect(
        "RBAC_TEST_FORWARD_27_DATABASE_URL",
        "RBAC_TEST_FORWARD_27_DATABASE_NAME",
    )
    .await;
    let local_guard = support::connect(
        "RBAC_TEST_FORWARD_28_DATABASE_URL",
        "RBAC_TEST_FORWARD_28_DATABASE_NAME",
    )
    .await;
    let hardening = support::connect(
        "RBAC_TEST_FORWARD_29_DATABASE_URL",
        "RBAC_TEST_FORWARD_29_DATABASE_NAME",
    )
    .await;
    for (pool, key) in [
        (&google, "RBAC_TEST_FORWARD_27_DATABASE_NAME"),
        (&local_guard, "RBAC_TEST_FORWARD_28_DATABASE_NAME"),
        (&hardening, "RBAC_TEST_FORWARD_29_DATABASE_NAME"),
    ] {
        isolated_postgres_19(pool, key).await;
        empty(pool).await;
    }

    let google_checksums = apply_prefix(&google, OWNER_GOOGLE_VERIFICATION_VERSION).await;
    let local_checksums = apply_prefix(&local_guard, OWNER_LOCAL_SESSION_EPOCH_VERSION).await;
    let hardening_checksums =
        apply_prefix(&hardening, RBAC_DATABASE_SECURITY_CONCURRENCY_VERSION).await;
    for (checksums, expected, latest) in [
        (
            &google_checksums,
            27,
            Some(OWNER_GOOGLE_VERIFICATION_VERSION),
        ),
        (
            &local_checksums,
            28,
            Some(OWNER_LOCAL_SESSION_EPOCH_VERSION),
        ),
        (
            &hardening_checksums,
            29,
            Some(RBAC_DATABASE_SECURITY_CONCURRENCY_VERSION),
        ),
    ] {
        assert_eq!(checksums.len(), expected);
        assert_eq!(checksums.last().map(|(version, _)| *version), latest);
    }

    let cases = [
        (
            &google,
            &google_checksums,
            OWNER_GOOGLE_VERIFICATION_DOWN,
            "Owner Google verification correction cannot be rolled back",
        ),
        (
            &local_guard,
            &local_checksums,
            OWNER_LOCAL_SESSION_EPOCH_GUARD_DOWN,
            "Owner local session and credential epoch correction cannot be rolled back",
        ),
        (
            &hardening,
            &hardening_checksums,
            RBAC_DATABASE_SECURITY_CONCURRENCY_DOWN,
            "RBAC database security and Owner concurrency correction cannot be rolled back",
        ),
    ];

    for (pool, checksums, down, marker) in cases {
        assert!(
            down.contains(marker),
            "the expected exact migration source is required"
        );
        let before_catalog = catalog_signature(pool).await;
        let before_ledger = migration_ledger(pool).await;
        assert!(before_ledger.iter().all(|(_, _, success)| *success));
        let mut tx = pool.begin().await.unwrap();
        support::rejected(&mut tx, down, "55000").await;
        tx.commit().await.unwrap();
        assert_eq!(catalog_signature(pool).await, before_catalog);
        assert_eq!(migration_ledger(pool).await, before_ledger);
        assert_eq!(migration_checksums(pool).await, *checksums);
    }

    for pool in [&google, &local_guard, &hardening] {
        pool.close().await;
    }
}
