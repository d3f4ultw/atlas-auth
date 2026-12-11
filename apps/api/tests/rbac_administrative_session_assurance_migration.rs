//! PostgreSQL upgrade coverage for administrative session assurance

use reqwest::Url;
use sha2::{Digest, Sha384};
use sqlx::{
    migrate::{MigrateError, Migration, MigrationType, Migrator},
    postgres::{PgConnectOptions, PgPoolOptions},
    Acquire, PgPool, Postgres, Transaction,
};
use std::{borrow::Cow, env, future::Future, str::FromStr, time::Duration};
use uuid::Uuid;

const ASSURANCE_VERSION: i64 = 20261203000002;
const ASSURANCE_ROLLBACK_TARGET: i64 = 20261203000001;
const DOWN: &str =
    include_str!("../migrations/20261203000002_administrative_session_assurance.down.sql");
const ORIGINAL_DOWN: &str = r#"-- Do not discard security state that has been used after this migration
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.users WHERE administrative_security_epoch <> 0)
       OR EXISTS (
           SELECT 1 FROM public.sessions
           WHERE primary_authentication_method IS NOT NULL
              OR primary_authentication_verified_at IS NOT NULL
              OR second_factor_type IS NOT NULL
              OR second_factor_verified_at IS NOT NULL
              OR administrative_security_epoch IS NOT NULL
       )
       OR EXISTS (
           SELECT 1 FROM public.auth_challenges
           WHERE primary_authentication_method IS NOT NULL
              OR primary_authentication_verified_at IS NOT NULL
              OR administrative_security_epoch IS NOT NULL
       ) THEN
        RAISE EXCEPTION 'administrative security state cannot be discarded';
    END IF;
END;
$$;

ALTER TABLE public.auth_challenges
    DROP COLUMN administrative_security_epoch,
    DROP COLUMN primary_authentication_verified_at,
    DROP COLUMN primary_authentication_method;

ALTER TABLE public.sessions
    DROP COLUMN administrative_security_epoch,
    DROP COLUMN second_factor_verified_at,
    DROP COLUMN second_factor_type,
    DROP COLUMN primary_authentication_verified_at,
    DROP COLUMN primary_authentication_method;

ALTER TABLE public.users
    DROP COLUMN administrative_security_epoch;
"#;
const ORIGINAL_DOWN_SHA384: &str = "f89d02dd1e77bf56747465b7de7f36dbc9ea86be4654c3afb47666857b6b442210f61d0e7618f2443a99ce201396382b";
const TRANSACTIONAL_VERSION: i64 = 20261203000003;
const TRANSACTIONAL_DOWN: &str = include_str!(
    "../migrations/20261203000003_transactional_administrative_authorization.down.sql"
);

fn required(name: &str) -> String {
    env::var(name).unwrap_or_else(|_| panic!("isolated upgrade configuration is incomplete"))
}

fn isolated_name(value: &str) -> bool {
    value.starts_with("aa_rbac_closure_")
        && value.len() > "aa_rbac_closure_".len()
        && value.len() <= 63
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

async fn upgrade_pool() -> PgPool {
    assert_eq!(env::var("RBAC_TEST_ISOLATED").as_deref(), Ok("1"));
    assert_eq!(env::var("AUTH_CLOSURE_ISOLATED").as_deref(), Ok("1"));
    for key in [
        "PGHOST",
        "PGHOSTADDR",
        "PGPORT",
        "PGUSER",
        "PGPASSWORD",
        "PGDATABASE",
        "PGOPTIONS",
        "PGSERVICE",
        "PGSERVICEFILE",
        "PGPASSFILE",
        "PGSSLMODE",
        "PGSSLROOTCERT",
        "PGSSLCERT",
        "PGSSLKEY",
    ] {
        assert!(
            env::var_os(key).is_none(),
            "ambient PostgreSQL configuration is forbidden"
        );
    }
    let database = required("RBAC_ASSURANCE_UPGRADE_DATABASE_NAME");
    let runtime_database = required("TEST_SETUP_DATABASE_NAME");
    let setup_role = required("AUTH_CLOSURE_SETUP_ROLE");
    let owner_role = required("AUTH_CLOSURE_OWNER_ROLE");
    let runtime_role = required("AUTH_CLOSURE_RUNTIME_ROLE");
    assert!(isolated_name(&database) && isolated_name(&runtime_database));
    assert!(
        isolated_name(&setup_role) && isolated_name(&owner_role) && isolated_name(&runtime_role)
    );
    assert_ne!(
        database, runtime_database,
        "upgrade target must be a distinct database"
    );
    assert!(setup_role != owner_role && setup_role != runtime_role && owner_role != runtime_role);

    let url = required("RBAC_ASSURANCE_UPGRADE_DATABASE_URL");
    let parsed = Url::parse(&url).unwrap_or_else(|_| panic!("invalid isolated upgrade URL"));
    assert!(matches!(parsed.scheme(), "postgres" | "postgresql"));
    assert!(matches!(parsed.host_str(), Some("127.0.0.1" | "[::1]")));
    assert!(parsed.port().is_some_and(|port| port != 0));
    assert_eq!(parsed.path(), format!("/{database}"));
    assert_eq!(parsed.username(), setup_role);
    assert!(parsed
        .password()
        .is_some_and(|password| !password.is_empty()));
    assert!(parsed.fragment().is_none());
    let runtime_url = required("DATABASE_URL");
    let runtime_parsed =
        Url::parse(&runtime_url).unwrap_or_else(|_| panic!("invalid isolated runtime URL"));
    assert!(matches!(runtime_parsed.scheme(), "postgres" | "postgresql"));
    assert_eq!(runtime_parsed.host_str(), parsed.host_str());
    assert_eq!(runtime_parsed.port(), parsed.port());
    assert_eq!(runtime_parsed.path(), format!("/{runtime_database}"));
    assert_eq!(runtime_parsed.username(), runtime_role);
    let mut saw_sslmode = false;
    for (name, value) in parsed.query_pairs() {
        assert!(name == "sslmode" && value == "disable" && !saw_sslmode);
        saw_sslmode = true;
    }
    let options = PgConnectOptions::from_str(&url)
        .unwrap_or_else(|_| panic!("invalid isolated upgrade connection"));
    assert_eq!(options.get_database(), Some(database.as_str()));
    assert_eq!(options.get_username(), setup_role);
    let selected_owner = owner_role.clone();
    let pool = PgPoolOptions::new()
        .max_connections(8)
        .acquire_timeout(Duration::from_secs(5))
        .after_connect(move |connection, _| {
            let selected_owner = selected_owner.clone();
            Box::pin(async move {
                sqlx::query("SELECT pg_catalog.set_config('role',$1,false)")
                    .bind(selected_owner)
                    .execute(&mut *connection)
                    .await?;
                sqlx::query("SELECT pg_catalog.set_config('statement_timeout','30s',false), pg_catalog.set_config('lock_timeout','5s',false)")
                    .execute(&mut *connection)
                    .await?;
                Ok(())
            })
        })
        .connect_with(options)
        .await
        .unwrap_or_else(|_| panic!("isolated upgrade database is unavailable"));
    let identity: (String, String, String, i32, bool, bool) = sqlx::query_as(
        "SELECT current_database()::text, session_user::text, current_user::text, \
         current_setting('server_version_num')::integer, \
         (SELECT datdba = current_user::regrole FROM pg_catalog.pg_database \
          WHERE datname = current_database()), \
         (SELECT NOT rolcanlogin AND NOT rolsuper FROM pg_catalog.pg_roles \
          WHERE rolname = current_user)",
    )
    .fetch_one(&pool)
    .await
    .expect("inspect isolated upgrade identity");
    assert_eq!(identity.0, database);
    assert_eq!(identity.1, setup_role);
    assert_eq!(identity.2, owner_role);
    assert!((190000..200000).contains(&identity.3));
    assert!(
        identity.4 && identity.5,
        "upgrade owner is not the isolated NOLOGIN owner"
    );
    let objects: (i64, i64, i64) = sqlx::query_as(
        "SELECT \
         (SELECT count(*) FROM pg_catalog.pg_class WHERE relnamespace = 'public'::regnamespace), \
         (SELECT count(*) FROM pg_catalog.pg_proc WHERE pronamespace = 'public'::regnamespace), \
         (SELECT count(*) FROM pg_catalog.pg_extension WHERE extname <> 'plpgsql')",
    )
    .fetch_one(&pool)
    .await
    .expect("inspect empty upgrade database");
    assert_eq!(objects, (0, 0, 0), "upgrade database must be empty");
    pool
}

fn undo_migrator_with_assurance_down(down_sql: &'static str) -> Migrator {
    let mut migrator: Migrator = sqlx::migrate!("./migrations");
    let mut migrations = migrator.iter().cloned().collect::<Vec<_>>();
    let down = migrations
        .iter_mut()
        .find(|migration| {
            migration.version == ASSURANCE_VERSION && migration.migration_type.is_down_migration()
        })
        .expect("canonical assurance down migration");
    *down = Migration::new(
        down.version,
        down.description.clone(),
        MigrationType::ReversibleDown,
        Cow::Borrowed(down_sql),
        false,
    );
    migrator.migrations = Cow::Owned(migrations);
    migrator
}

async fn install_assurance_prefix(pool: &PgPool) -> (Uuid, Uuid, Uuid) {
    let mut prefix: Migrator = sqlx::migrate!("./migrations");
    prefix.migrations = Cow::Owned(
        prefix
            .iter()
            .filter(|migration| migration.version <= ASSURANCE_VERSION)
            .cloned()
            .collect(),
    );
    prefix
        .run(pool)
        .await
        .expect("install independent 25-migration assurance prefix");

    let history: (i64, i64, bool) = sqlx::query_as(
        "SELECT count(*), max(version), bool_and(success) FROM public._sqlx_migrations",
    )
    .fetch_one(pool)
    .await
    .expect("inspect independent assurance prefix");
    assert_eq!(history, (25, ASSURANCE_VERSION, true));

    let user = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO public.users (id,email,password_hash,status,email_verified_at,role) \
         VALUES ($1,$2,'synthetic-preserved-hash','active',clock_timestamp(),'user')",
    )
    .bind(user)
    .bind(format!("{user}@example.test"))
    .execute(pool)
    .await
    .expect("insert isolated rollback user");

    let session = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO public.sessions (id,user_id,expires_at) \
         VALUES ($1,$2,clock_timestamp() + INTERVAL '1 hour')",
    )
    .bind(session)
    .bind(user)
    .execute(pool)
    .await
    .expect("insert isolated rollback session");

    let challenge = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO public.auth_challenges (id,user_id,challenge_type,expires_at) \
         VALUES ($1,$2,'totp',clock_timestamp() + INTERVAL '10 minutes')",
    )
    .bind(challenge)
    .bind(user)
    .execute(pool)
    .await
    .expect("insert isolated rollback challenge");

    (user, session, challenge)
}

async fn assurance_column_count(pool: &PgPool) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM information_schema.columns \
         WHERE table_schema = 'public' AND \
           ((table_name = 'users' AND column_name = 'administrative_security_epoch') OR \
            (table_name = 'sessions' AND column_name IN ( \
                'primary_authentication_method', 'primary_authentication_verified_at', \
                'second_factor_type', 'second_factor_verified_at', 'administrative_security_epoch')) OR \
            (table_name = 'auth_challenges' AND column_name IN ( \
                'primary_authentication_method', 'primary_authentication_verified_at', \
                'administrative_security_epoch'))) ",
    )
    .fetch_one(pool)
    .await
    .expect("inspect assurance column set")
}

async fn assurance_history(pool: &PgPool) -> (i64, Option<i64>, bool) {
    sqlx::query_as("SELECT count(*), max(version), bool_and(success) FROM public._sqlx_migrations")
        .fetch_one(pool)
        .await
        .expect("inspect assurance migration history")
}

fn migration_sqlstate(error: &MigrateError) -> Option<String> {
    let database_error = match error {
        MigrateError::Execute(error) | MigrateError::ExecuteMigration(error, _) => {
            error.as_database_error()
        }
        _ => None,
    }?;
    database_error.code().map(|code| code.into_owned())
}

async fn wait_for_relation_blocker(
    pool: &PgPool,
    waiting_pid: i32,
    blocking_pid: i32,
    relation: &str,
    lock_mode: &str,
) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let observed: bool = sqlx::query_scalar(
            "SELECT EXISTS ( \
               SELECT 1 FROM pg_catalog.pg_locks AS waiting \
               JOIN pg_catalog.pg_stat_activity AS activity USING (pid) \
               WHERE waiting.pid = $1 AND activity.datname = current_database() \
                 AND waiting.locktype = 'relation' \
                 AND waiting.relation = pg_catalog.to_regclass($3) \
                 AND waiting.mode = $4 AND NOT waiting.granted \
                 AND $2 = ANY(pg_catalog.pg_blocking_pids(waiting.pid)) \
             )",
        )
        .bind(waiting_pid)
        .bind(blocking_pid)
        .bind(relation)
        .bind(lock_mode)
        .fetch_one(pool)
        .await
        .expect("observe rollback lock wait");
        if observed {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "backend {waiting_pid} did not wait for backend {blocking_pid} on {relation} in {lock_mode}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn wait_for_lock_cycle(pool: &PgPool, first_pid: i32, second_pid: i32) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let observed: bool = sqlx::query_scalar(
            "SELECT \
               $2 = ANY(pg_catalog.pg_blocking_pids($1)) \
               AND $1 = ANY(pg_catalog.pg_blocking_pids($2)) \
               AND EXISTS (SELECT 1 FROM pg_catalog.pg_locks \
                           WHERE pid = $1 AND relation = pg_catalog.to_regclass('public.sessions') \
                             AND mode = 'AccessExclusiveLock' AND NOT granted) \
               AND EXISTS (SELECT 1 FROM pg_catalog.pg_locks \
                           WHERE pid = $2 AND relation = pg_catalog.to_regclass('public.users') \
                             AND mode = 'RowExclusiveLock' AND NOT granted)",
        )
        .bind(first_pid)
        .bind(second_pid)
        .fetch_one(pool)
        .await
        .expect("observe controlled rollback deadlock");
        if observed {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "backends {first_pid} and {second_pid} did not form the expected lock cycle"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn backend_pid(connection: &mut sqlx::PgConnection) -> i32 {
    sqlx::query_scalar("SELECT pg_catalog.pg_backend_pid()")
        .fetch_one(connection)
        .await
        .expect("read isolated backend identity")
}

fn assert_frozen_original_down() {
    assert_eq!(
        hex::encode(Sha384::digest(ORIGINAL_DOWN.as_bytes())),
        ORIGINAL_DOWN_SHA384,
        "negative control must use the frozen original down bytes"
    );
}

fn run_assurance_undo<'a, 'c, A>(
    connection: A,
    down_sql: Option<&'static str>,
) -> impl Future<Output = Result<(), MigrateError>> + Send + 'a
where
    A: Acquire<'c, Database = Postgres> + Send + 'a,
{
    async move {
        let migrator = match down_sql {
            Some(down_sql) => undo_migrator_with_assurance_down(down_sql),
            None => sqlx::migrate!("./migrations"),
        };
        migrator.undo(connection, ASSURANCE_ROLLBACK_TARGET).await
    }
}

async fn undo_and_close_failed_session(
    mut connection: sqlx::pool::PoolConnection<Postgres>,
    down_sql: Option<&'static str>,
) -> Result<(), MigrateError> {
    let result = run_assurance_undo(&mut connection, down_sql).await;
    if result.is_err() {
        connection
            .close()
            .await
            .expect("close failed SQLx undo session and release its advisory lock");
    }
    result
}

async fn preserved(pool: &PgPool) -> Vec<String> {
    let queries = [
        "SELECT COALESCE(jsonb_agg(to_jsonb(t) - 'administrative_security_epoch' ORDER BY id)::text, '[]') FROM public.users t",
        "SELECT COALESCE(jsonb_agg(to_jsonb(t) - 'primary_authentication_method' - 'primary_authentication_verified_at' - 'second_factor_type' - 'second_factor_verified_at' - 'administrative_security_epoch' ORDER BY id)::text, '[]') FROM public.sessions t",
        "SELECT COALESCE(jsonb_agg(to_jsonb(t) ORDER BY id)::text, '[]') FROM public.refresh_tokens t",
        "SELECT COALESCE(jsonb_agg(to_jsonb(t) - 'primary_authentication_method' - 'primary_authentication_verified_at' - 'administrative_security_epoch' ORDER BY id)::text, '[]') FROM public.auth_challenges t",
        "SELECT COALESCE(jsonb_agg(to_jsonb(t) ORDER BY singleton)::text, '[]') FROM public.owner_assignment t",
        "SELECT COALESCE(jsonb_agg(to_jsonb(t) ORDER BY event_id)::text, '[]') FROM public.administrative_audit_events t",
    ];
    let mut rows = Vec::with_capacity(queries.len());
    for query in queries {
        rows.push(
            sqlx::query_scalar(query)
                .fetch_one(pool)
                .await
                .expect("read isolated upgrade fixture"),
        );
    }
    rows
}

async fn rejected(tx: &mut Transaction<'_, Postgres>, sql: &str, code: &str) {
    sqlx::query("SAVEPOINT expected_rejection")
        .execute(&mut **tx)
        .await
        .expect("start rejection savepoint");
    let error = sqlx::raw_sql(sql)
        .execute(&mut **tx)
        .await
        .expect_err("invalid isolated mutation must be rejected");
    assert_eq!(
        error
            .as_database_error()
            .and_then(|error| error.code())
            .as_deref(),
        Some(code)
    );
    sqlx::query("ROLLBACK TO SAVEPOINT expected_rejection")
        .execute(&mut **tx)
        .await
        .expect("restore after expected rejection");
}

#[tokio::test]
#[ignore = "requires a distinct authorized empty PostgreSQL upgrade database"]
async fn populated_baseline_upgrade_preserves_history_and_unknown_assurance() {
    let pool = upgrade_pool().await;
    let mut baseline: Migrator = sqlx::migrate!("./migrations");
    baseline.migrations = Cow::Owned(
        baseline
            .iter()
            .filter(|migration| migration.version < ASSURANCE_VERSION)
            .cloned()
            .collect(),
    );
    baseline
        .run(&pool)
        .await
        .expect("apply isolated 24-migration baseline");
    let baseline_history: (i64, i64, bool) = sqlx::query_as(
        "SELECT count(*), max(version), bool_and(success) FROM public._sqlx_migrations",
    )
    .fetch_one(&pool)
    .await
    .expect("read isolated baseline migration history");
    assert_eq!(baseline_history, (24, 20261203000001, true));

    let owner = Uuid::new_v4();
    let admin = Uuid::new_v4();
    let support = Uuid::new_v4();
    for (id, role) in [(owner, "user"), (admin, "admin"), (support, "support")] {
        sqlx::query(
            "INSERT INTO public.users (id, email, password_hash, status, email_verified_at, role) \
             VALUES ($1, $2, 'synthetic-preserved-hash', 'active', NOW(), $3)",
        )
        .bind(id)
        .bind(format!("{id}@example.test"))
        .bind(role)
        .execute(&pool)
        .await
        .expect("seed isolated baseline account");
    }
    let session = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO public.sessions (id,user_id,expires_at) VALUES ($1,$2,NOW()+INTERVAL '1 day')",
    )
    .bind(session)
    .bind(admin)
    .execute(&pool)
    .await
    .expect("seed isolated baseline session");
    sqlx::query("INSERT INTO public.refresh_tokens (session_id,token_hash,token_family_id,expires_at) VALUES ($1,$2,$3,NOW()+INTERVAL '1 day')")
        .bind(session).bind(format!("synthetic-{}", Uuid::new_v4())).bind(Uuid::new_v4())
        .execute(&pool).await.expect("seed isolated baseline refresh token");
    let challenge = Uuid::new_v4();
    sqlx::query("INSERT INTO public.auth_challenges (id,user_id,challenge_type,expires_at) VALUES ($1,$2,'totp',NOW()+INTERVAL '10 minutes')")
        .bind(challenge).bind(admin).execute(&pool).await.expect("seed isolated baseline challenge");
    let event: Uuid = sqlx::query_scalar(
        "INSERT INTO public.administrative_audit_events \
         (actor_kind,target_user_id,action,outcome,reason,before_role,after_role,correlation_id) \
         VALUES ('private_provisioner',$1,'owner_provisioned','success', \
         'owner_provisioning','user','owner',$2) RETURNING event_id",
    )
    .bind(owner)
    .bind(Uuid::new_v4())
    .fetch_one(&pool)
    .await
    .expect("seed isolated owner audit event");
    sqlx::query("INSERT INTO public.owner_assignment (user_id,audit_event_id) VALUES ($1,$2)")
        .bind(owner)
        .bind(event)
        .execute(&pool)
        .await
        .expect("seed isolated protected owner");
    let before = preserved(&pool).await;
    let mut assurance: Migrator = sqlx::migrate!("./migrations");
    assurance.migrations = Cow::Owned(
        assurance
            .iter()
            .filter(|migration| migration.version <= ASSURANCE_VERSION)
            .cloned()
            .collect(),
    );
    assurance
        .run(&pool)
        .await
        .expect("apply isolated assurance upgrade");
    let after = preserved(&pool).await;
    assert!(
        before == after,
        "upgrade changed existing authentication, role, owner or audit rows"
    );
    let history: (i64, i64, bool) = sqlx::query_as(
        "SELECT count(*), max(version), bool_and(success) FROM public._sqlx_migrations",
    )
    .fetch_one(&pool)
    .await
    .expect("read upgraded migration history");
    assert_eq!(history, (25, ASSURANCE_VERSION, true));

    let (zero_epochs, unknown_session, unknown_challenge): (bool, bool, bool) = sqlx::query_as(
        "SELECT (SELECT bool_and(administrative_security_epoch = 0) FROM public.users), \
         (SELECT primary_authentication_method IS NULL AND primary_authentication_verified_at IS NULL \
          AND second_factor_type IS NULL AND second_factor_verified_at IS NULL \
          AND administrative_security_epoch IS NULL FROM public.sessions WHERE id = $1), \
         (SELECT primary_authentication_method IS NULL AND primary_authentication_verified_at IS NULL \
          AND administrative_security_epoch IS NULL FROM public.auth_challenges WHERE id = $2)",
    )
    .bind(session)
    .bind(challenge)
    .fetch_one(&pool)
    .await
    .expect("read legacy assurance defaults");
    assert!(zero_epochs && unknown_session && unknown_challenge);
    let epoch_column: (String, String, Option<String>) = sqlx::query_as(
        "SELECT data_type, is_nullable, column_default FROM information_schema.columns \
         WHERE table_schema = 'public' AND table_name = 'users' \
         AND column_name = 'administrative_security_epoch'",
    )
    .fetch_one(&pool)
    .await
    .expect("inspect authoritative epoch column");
    assert_eq!(epoch_column.0, "bigint");
    assert_eq!(epoch_column.1, "NO");
    assert_eq!(epoch_column.2.as_deref(), Some("0"));

    let mut tx = pool
        .begin()
        .await
        .expect("begin isolated constraint checks");
    let new_user = Uuid::new_v4();
    let new_session = Uuid::new_v4();
    sqlx::query("INSERT INTO public.users (id,email) VALUES ($1,$2)")
        .bind(new_user)
        .bind(format!("{new_user}@example.test"))
        .execute(&mut *tx)
        .await
        .expect("insert isolated post-migration account");
    sqlx::query("INSERT INTO public.sessions (id,user_id,expires_at) VALUES ($1,$2,NOW()+INTERVAL '1 hour')")
        .bind(new_session)
        .bind(new_user)
        .execute(&mut *tx)
        .await
        .expect("insert isolated post-migration session");
    let defaults: (i64, bool) = sqlx::query_as(
        "SELECT u.administrative_security_epoch, s.primary_authentication_method IS NULL \
         AND s.primary_authentication_verified_at IS NULL AND s.second_factor_type IS NULL \
         AND s.second_factor_verified_at IS NULL AND s.administrative_security_epoch IS NULL \
         FROM public.users u JOIN public.sessions s ON s.user_id=u.id \
         WHERE u.id=$1 AND s.id=$2",
    )
    .bind(new_user)
    .bind(new_session)
    .fetch_one(&mut *tx)
    .await
    .expect("inspect fresh account and session defaults");
    assert_eq!(defaults, (0, true));
    sqlx::query("SAVEPOINT credential_rollback")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE public.users SET password_hash='synthetic-changed-hash', \
         administrative_security_epoch=administrative_security_epoch + 1 WHERE id=$1",
    )
    .bind(admin)
    .execute(&mut *tx)
    .await
    .expect("stage isolated credential and epoch update");
    sqlx::query("ROLLBACK TO SAVEPOINT credential_rollback")
        .execute(&mut *tx)
        .await
        .unwrap();
    let rolled_back: (String, i64) = sqlx::query_as(
        "SELECT password_hash, administrative_security_epoch FROM public.users WHERE id=$1",
    )
    .bind(admin)
    .fetch_one(&mut *tx)
    .await
    .expect("inspect rolled-back credential and epoch");
    assert_eq!(rolled_back, ("synthetic-preserved-hash".into(), 0));
    rejected(
        &mut tx,
        "UPDATE public.users SET administrative_security_epoch = -1",
        "23514",
    )
    .await;
    rejected(
        &mut tx,
        "UPDATE public.users SET administrative_security_epoch = NULL",
        "23502",
    )
    .await;
    rejected(
        &mut tx,
        "UPDATE public.sessions SET administrative_security_epoch = -1",
        "23514",
    )
    .await;
    rejected(
        &mut tx,
        "UPDATE public.sessions SET primary_authentication_method = 'unknown'",
        "23514",
    )
    .await;
    rejected(
        &mut tx,
        "UPDATE public.sessions SET second_factor_type = 'unknown'",
        "23514",
    )
    .await;
    rejected(
        &mut tx,
        "UPDATE public.auth_challenges SET administrative_security_epoch = -1",
        "23514",
    )
    .await;
    sqlx::query("SAVEPOINT overflow_fixture")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE public.users SET administrative_security_epoch = 9223372036854775807 WHERE id = $1",
    )
    .bind(admin)
    .execute(&mut *tx)
    .await
    .expect("set isolated maximum epoch");
    rejected(&mut tx, "UPDATE public.users SET administrative_security_epoch = administrative_security_epoch + 1 WHERE administrative_security_epoch = 9223372036854775807", "22003").await;
    sqlx::query("ROLLBACK TO SAVEPOINT overflow_fixture")
        .execute(&mut *tx)
        .await
        .unwrap();

    sqlx::query("SAVEPOINT unused_assurance_down")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::raw_sql(DOWN)
        .execute(&mut *tx)
        .await
        .expect("unused assurance down should succeed inside a savepoint");
    let removed: bool = sqlx::query_scalar("SELECT NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema='public' AND table_name='users' AND column_name='administrative_security_epoch')")
        .fetch_one(&mut *tx).await.unwrap();
    assert!(removed);
    sqlx::query("ROLLBACK TO SAVEPOINT unused_assurance_down")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE public.sessions SET primary_authentication_method='password' WHERE id=$1")
        .bind(session)
        .execute(&mut *tx)
        .await
        .expect("seed isolated nonempty assurance");
    rejected(&mut tx, DOWN, "P0001").await;
    tx.rollback()
        .await
        .expect("roll back isolated constraint fixtures");
    let final_rows = preserved(&pool).await;
    assert!(
        before == final_rows,
        "constraint and rollback checks changed preserved data"
    );
    let still_unknown: bool = sqlx::query_scalar(
        "SELECT primary_authentication_method IS NULL AND administrative_security_epoch IS NULL \
         FROM public.sessions WHERE id=$1",
    )
    .bind(session)
    .fetch_one(&pool)
    .await
    .expect("read assurance after rollback");
    assert!(still_unknown);
    pool.close().await;
}

async fn preserved_transactional_baseline(pool: &PgPool) -> Vec<String> {
    let queries = [
        "SELECT COALESCE(jsonb_agg(to_jsonb(t) ORDER BY id)::text, '[]') FROM public.users t",
        "SELECT COALESCE(jsonb_agg(to_jsonb(t) ORDER BY id)::text, '[]') FROM public.sessions t",
        "SELECT COALESCE(jsonb_agg(to_jsonb(t) ORDER BY id)::text, '[]') FROM public.oauth_accounts t",
        "SELECT COALESCE(jsonb_agg(to_jsonb(t) - 'actor_effective_role' - 'before_status' - 'after_status' - 'target_session_id' - 'before_session_state' - 'after_session_state' ORDER BY event_id)::text, '[]') FROM public.administrative_audit_events t",
        "SELECT COALESCE(jsonb_agg(to_jsonb(t) ORDER BY singleton)::text, '[]') FROM public.owner_assignment t",
        "SELECT COALESCE(jsonb_agg(to_jsonb(t) - 'administrative_target_user_id' - 'administrative_action' - 'administrative_parameters_digest' - 'administrative_target_state_digest' - 'administrative_security_epoch' ORDER BY id)::text, '[]') FROM public.sensitive_oidc_reauth_transactions t",
        "SELECT COALESCE(jsonb_agg(to_jsonb(t) ORDER BY version)::text, '[]') FROM public._sqlx_migrations t WHERE version <= 20261203000002",
    ];
    let mut rows = Vec::with_capacity(queries.len());
    for query in queries {
        rows.push(
            sqlx::query_scalar(query)
                .fetch_one(pool)
                .await
                .expect("read isolated transactional baseline"),
        );
    }
    rows
}

#[tokio::test]
#[ignore = "requires a distinct authorized empty PostgreSQL upgrade database"]
async fn populated_25_to_26_preserves_audit_and_personal_oidc_history() {
    let pool = upgrade_pool().await;
    let mut baseline: Migrator = sqlx::migrate!("./migrations");
    baseline.migrations = Cow::Owned(
        baseline
            .iter()
            .filter(|migration| migration.version <= ASSURANCE_VERSION)
            .cloned()
            .collect(),
    );
    baseline
        .run(&pool)
        .await
        .expect("apply isolated 25-migration baseline");
    let history: (i64, i64, bool) = sqlx::query_as(
        "SELECT count(*), max(version), bool_and(success) FROM public._sqlx_migrations",
    )
    .fetch_one(&pool)
    .await
    .expect("read isolated baseline history");
    assert_eq!(history, (25, ASSURANCE_VERSION, true));

    let owner = Uuid::new_v4();
    let actor = Uuid::new_v4();
    let target = Uuid::new_v4();
    for (user, role) in [(owner, "user"), (actor, "admin"), (target, "user")] {
        sqlx::query(
            "INSERT INTO public.users (id,email,role,status,email_verified_at) \
             VALUES ($1,$2,$3,'active',clock_timestamp())",
        )
        .bind(user)
        .bind(format!("{user}@example.test"))
        .bind(role)
        .execute(&pool)
        .await
        .expect("insert isolated upgrade account");
    }
    let session = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO public.sessions (id,user_id,expires_at) \
         VALUES ($1,$2,clock_timestamp() + INTERVAL '1 hour')",
    )
    .bind(session)
    .bind(actor)
    .execute(&pool)
    .await
    .expect("insert isolated upgrade session");
    let provider: Uuid = sqlx::query_scalar(
        "INSERT INTO public.oauth_accounts (user_id,provider,provider_account_id,provider_email_verified) \
         VALUES ($1,'google',$2,true) RETURNING id",
    )
    .bind(actor)
    .bind(Uuid::new_v4().to_string())
    .fetch_one(&pool)
    .await
    .expect("insert isolated linked account");
    sqlx::query(
        "INSERT INTO public.sensitive_oidc_reauth_transactions \
         (user_id,session_id,action,oauth_account_id,state_hash,browser_proof_hash,nonce, \
          pkce_verifier_encrypted,expires_at) \
         VALUES ($1,$2,'access_two_factor_management',$3,$4,'synthetic-browser-hash', \
                 'synthetic-nonce','synthetic-encrypted-verifier',clock_timestamp() + INTERVAL '5 minutes')",
    )
    .bind(actor)
    .bind(session)
    .bind(provider)
    .bind(Uuid::new_v4().to_string())
    .execute(&pool)
    .await
    .expect("insert isolated personal OIDC transaction");
    let provision_event: Uuid = sqlx::query_scalar(
        "INSERT INTO public.administrative_audit_events \
         (actor_kind,target_user_id,action,outcome,reason,before_role,after_role,correlation_id) \
         VALUES ('private_provisioner',$1,'owner_provisioned','success', \
                 'owner_provisioning','user','owner',$2) RETURNING event_id",
    )
    .bind(owner)
    .bind(Uuid::new_v4())
    .fetch_one(&pool)
    .await
    .expect("insert isolated provisioning history");
    sqlx::query("INSERT INTO public.owner_assignment (user_id,audit_event_id) VALUES ($1,$2)")
        .bind(owner)
        .bind(provision_event)
        .execute(&pool)
        .await
        .expect("preserve isolated protected owner");
    sqlx::query(
        "INSERT INTO public.administrative_audit_events \
         (actor_kind,actor_user_id,actor_session_id,target_user_id,action,outcome,reason, \
          before_role,after_role,correlation_id) \
         VALUES ('user',$1,$2,$3,'role_changed','success','role_assignment','user','support',$4)",
    )
    .bind(actor)
    .bind(session)
    .bind(target)
    .bind(Uuid::new_v4())
    .execute(&pool)
    .await
    .expect("insert isolated historical user audit");
    let before = preserved_transactional_baseline(&pool).await;

    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .expect("apply isolated transactional authorization upgrade");
    assert_eq!(before, preserved_transactional_baseline(&pool).await);
    let history: (i64, i64, bool) = sqlx::query_as(
        "SELECT count(*), max(version), bool_and(success) FROM public._sqlx_migrations",
    )
    .fetch_one(&pool)
    .await
    .expect("read isolated upgraded history");
    let applied_up_migrations: Vec<_> = sqlx::migrate!("./migrations")
        .iter()
        .filter(|migration| !migration.migration_type.is_down_migration())
        .collect();
    let expected_history = (
        applied_up_migrations.len() as i64,
        applied_up_migrations
            .iter()
            .map(|migration| migration.version)
            .max()
            .expect("canonical migration chain contains up migrations"),
        true,
    );
    assert_eq!(history, expected_history);
    let legacy: (i64, i64) = sqlx::query_as(
        "SELECT \
          (SELECT count(*) FROM public.administrative_audit_events \
           WHERE actor_effective_role IS NULL AND before_status IS NULL AND after_status IS NULL \
             AND target_session_id IS NULL AND before_session_state IS NULL AND after_session_state IS NULL), \
          (SELECT count(*) FROM public.sensitive_oidc_reauth_transactions \
           WHERE action='access_two_factor_management' AND administrative_target_user_id IS NULL \
             AND administrative_action IS NULL AND administrative_parameters_digest IS NULL \
             AND administrative_target_state_digest IS NULL AND administrative_security_epoch IS NULL)",
    )
    .fetch_one(&pool)
    .await
    .expect("inspect unknown historical evidence");
    assert_eq!(legacy, (2, 1));
    let not_valid: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_catalog.pg_constraint \
         WHERE conrelid='public.administrative_audit_events'::regclass \
           AND conname IN ('administrative_audit_actor_role_shape_check', \
                           'administrative_audit_success_actor_check', \
                           'administrative_audit_effect_shape_check') AND NOT convalidated",
    )
    .fetch_one(&pool)
    .await
    .expect("inspect compatibility constraints");
    assert_eq!(not_valid, 3);

    let mut reversible = pool.begin().await.expect("start isolated down rehearsal");
    sqlx::raw_sql(TRANSACTIONAL_DOWN)
        .execute(&mut *reversible)
        .await
        .expect("down without new evidence must preserve legacy rows");
    reversible
        .rollback()
        .await
        .expect("restore upgraded schema");
    assert_eq!(before, preserved_transactional_baseline(&pool).await);

    let mut checks = pool
        .begin()
        .await
        .expect("start isolated constraint checks");
    let missing_role = format!(
        "INSERT INTO public.administrative_audit_events \
         (actor_kind,actor_user_id,actor_session_id,target_user_id,action,outcome,reason,correlation_id) \
         VALUES ('user','{actor}','{session}','{target}','user_disabled','denied','unauthorized','{}')",
        Uuid::new_v4()
    );
    rejected(&mut checks, &missing_role, "23514").await;
    let invalid_actor = format!(
        "INSERT INTO public.administrative_audit_events \
         (actor_kind,target_user_id,action,outcome,reason,correlation_id,before_status,after_status) \
         VALUES ('private_provisioner','{target}','user_disabled','success','status_change','{}','active','disabled')",
        Uuid::new_v4()
    );
    rejected(&mut checks, &invalid_actor, "23514").await;
    let invalid_private_role = format!(
        "INSERT INTO public.administrative_audit_events \
         (actor_kind,target_user_id,action,outcome,reason,before_role,after_role,correlation_id,actor_effective_role) \
         VALUES ('private_provisioner','{owner}','owner_provisioned','success','owner_provisioning','user','owner','{}','owner')",
        Uuid::new_v4()
    );
    rejected(&mut checks, &invalid_private_role, "23514").await;
    let missing_transition = format!(
        "INSERT INTO public.administrative_audit_events \
         (actor_kind,actor_user_id,actor_session_id,target_user_id,action,outcome,reason,correlation_id,actor_effective_role) \
         VALUES ('user','{actor}','{session}','{target}','user_disabled','success','status_change','{}','admin')",
        Uuid::new_v4()
    );
    rejected(&mut checks, &missing_transition, "23514").await;
    checks
        .rollback()
        .await
        .expect("roll back isolated rejected fixtures");

    let mut proof_guard = pool.begin().await.expect("start isolated proof down check");
    sqlx::query(
        "WITH t AS (SELECT clock_timestamp() AS stamp) \
         INSERT INTO public.administrative_action_proofs \
         (secret_hash,actor_user_id,actor_session_id,target_user_id,action,parameters_digest, \
          target_state_digest,administrative_security_epoch,primary_verified_at,totp_verified_at,confirmed_at,expires_at) \
         SELECT repeat('a',64),$1,$2,$3,'change_role',decode(repeat('00',32),'hex'), \
                decode(repeat('01',32),'hex'),0,stamp - INTERVAL '2 seconds',stamp - INTERVAL '1 second', \
                stamp,stamp + INTERVAL '5 minutes' FROM t",
    )
    .bind(actor)
    .bind(session)
    .bind(target)
    .execute(&mut *proof_guard)
    .await
    .expect("insert isolated proof down fixture");
    rejected(&mut proof_guard, TRANSACTIONAL_DOWN, "55000").await;
    proof_guard
        .rollback()
        .await
        .expect("remove isolated proof fixture");

    let mut oidc_guard = pool
        .begin()
        .await
        .expect("start isolated pending OIDC down check");
    sqlx::query(
        "INSERT INTO public.sensitive_oidc_reauth_transactions \
         (user_id,session_id,action,oauth_account_id,state_hash,browser_proof_hash,nonce, \
          pkce_verifier_encrypted,expires_at,administrative_target_user_id,administrative_action, \
          administrative_parameters_digest,administrative_target_state_digest,administrative_security_epoch) \
         VALUES ($1,$2,'administrative_action',$3,$4,'synthetic-browser-hash','synthetic-nonce', \
                 'synthetic-encrypted-verifier',clock_timestamp() + INTERVAL '5 minutes',$5,'change_role', \
                 decode(repeat('00',32),'hex'),decode(repeat('01',32),'hex'),0)",
    )
    .bind(actor)
    .bind(session)
    .bind(provider)
    .bind(Uuid::new_v4().to_string())
    .bind(target)
    .execute(&mut *oidc_guard)
    .await
    .expect("insert isolated administrative OIDC fixture");
    rejected(&mut oidc_guard, TRANSACTIONAL_DOWN, "55000").await;
    oidc_guard
        .rollback()
        .await
        .expect("remove isolated pending OIDC fixture");

    let event: Uuid = sqlx::query_scalar(
        "INSERT INTO public.administrative_audit_events \
         (actor_kind,actor_user_id,actor_session_id,target_user_id,action,outcome,reason,correlation_id, \
          actor_effective_role,before_status,after_status) \
         VALUES ('user',$1,$2,$3,'user_disabled','success','status_change',$4,'admin','active','disabled') \
         RETURNING event_id",
    )
    .bind(actor)
    .bind(session)
    .bind(target)
    .bind(Uuid::new_v4())
    .fetch_one(&pool)
    .await
    .expect("insert isolated complete status audit");
    let role: Option<String> = sqlx::query_scalar(
        "SELECT actor_effective_role FROM public.administrative_audit_events WHERE event_id=$1",
    )
    .bind(event)
    .fetch_one(&pool)
    .await
    .expect("inspect recorded historical role");
    assert_eq!(role.as_deref(), Some("admin"));
    let mut audit_guard = pool.begin().await.expect("start isolated audit down check");
    rejected(&mut audit_guard, TRANSACTIONAL_DOWN, "55000").await;
    audit_guard
        .rollback()
        .await
        .expect("end isolated audit down check");
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires a fresh authorized PostgreSQL 19 rollback database"]
async fn assurance_rollback_original_race_negative_control() {
    assert_frozen_original_down();
    let pool = upgrade_pool().await;
    let (user, _, _) = install_assurance_prefix(&pool).await;

    let mut writer = pool.begin().await.expect("begin evidence writer");
    let writer_pid = backend_pid(&mut *writer).await;
    sqlx::query("LOCK TABLE public.users IN ROW EXCLUSIVE MODE")
        .execute(&mut *writer)
        .await
        .expect("hold the assurance evidence table without writing evidence");

    let mut undo_connection = pool.acquire().await.expect("acquire undo connection");
    let undo_pid = backend_pid(&mut *undo_connection).await;
    let undo = tokio::spawn(undo_and_close_failed_session(
        undo_connection,
        Some(ORIGINAL_DOWN),
    ));
    wait_for_relation_blocker(
        &pool,
        undo_pid,
        writer_pid,
        "public.users",
        "AccessExclusiveLock",
    )
    .await;

    let committed_epoch: i64 = sqlx::query_scalar(
        "UPDATE public.users SET administrative_security_epoch = 1 WHERE id = $1 \
         RETURNING administrative_security_epoch",
    )
    .bind(user)
    .fetch_one(&mut *writer)
    .await
    .expect("commit assurance evidence while original down waits");
    assert_eq!(committed_epoch, 1);
    writer
        .commit()
        .await
        .expect("commit original negative-control evidence");

    let undo_result = tokio::time::timeout(Duration::from_secs(10), undo)
        .await
        .expect("original SQLx undo completes after the writer releases users")
        .expect("original SQLx undo task does not panic");
    assert!(
        undo_result.is_ok(),
        "the frozen original down must reproduce the race by dropping the committed evidence"
    );
    assert_eq!(assurance_column_count(&pool).await, 0);
    assert_eq!(
        assurance_history(&pool).await,
        (24, Some(ASSURANCE_ROLLBACK_TARGET), true)
    );
    let users: i64 = sqlx::query_scalar("SELECT count(*) FROM public.users WHERE id = $1")
        .bind(user)
        .fetch_one(&pool)
        .await
        .expect("verify original down preserved the user row");
    assert_eq!(users, 1);
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires a fresh authorized PostgreSQL 19 rollback database"]
async fn assurance_rollback_concurrent_evidence_is_preserved() {
    let pool = upgrade_pool().await;
    let (user, _, _) = install_assurance_prefix(&pool).await;
    let before = preserved(&pool).await;

    let mut writer = pool.begin().await.expect("begin evidence writer");
    let writer_pid = backend_pid(&mut *writer).await;
    sqlx::query("LOCK TABLE public.users IN ROW EXCLUSIVE MODE")
        .execute(&mut *writer)
        .await
        .expect("hold the assurance evidence table without writing evidence");

    let undo_connection = pool.acquire().await.expect("acquire undo connection");
    let mut undo_connection = undo_connection;
    let undo_pid = backend_pid(&mut *undo_connection).await;
    let undo = tokio::spawn(undo_and_close_failed_session(undo_connection, None));
    wait_for_relation_blocker(
        &pool,
        undo_pid,
        writer_pid,
        "public.users",
        "AccessExclusiveLock",
    )
    .await;

    sqlx::query("UPDATE public.users SET administrative_security_epoch = 1 WHERE id = $1")
        .bind(user)
        .execute(&mut *writer)
        .await
        .expect("stage assurance evidence while corrected down waits");
    writer
        .commit()
        .await
        .expect("commit assurance evidence before corrected guard");

    let undo_result = tokio::time::timeout(Duration::from_secs(10), undo)
        .await
        .expect("corrected SQLx undo completes after the writer releases users")
        .expect("corrected SQLx undo task does not panic");
    let error = undo_result.expect_err("committed evidence must reject rollback");
    assert_eq!(migration_sqlstate(&error).as_deref(), Some("P0001"));
    assert_eq!(assurance_column_count(&pool).await, 9);
    assert_eq!(
        assurance_history(&pool).await,
        (25, Some(ASSURANCE_VERSION), true)
    );
    assert_eq!(preserved(&pool).await, before);
    let epoch: i64 =
        sqlx::query_scalar("SELECT administrative_security_epoch FROM public.users WHERE id = $1")
            .bind(user)
            .fetch_one(&pool)
            .await
            .expect("verify committed evidence survived rejected rollback");
    assert_eq!(epoch, 1);
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires a fresh authorized PostgreSQL 19 rollback database"]
async fn assurance_rollback_concurrent_abort_allows_25_to_24() {
    let pool = upgrade_pool().await;
    let (user, _, _) = install_assurance_prefix(&pool).await;
    let before = preserved(&pool).await;

    let mut writer = pool.begin().await.expect("begin aborting evidence writer");
    let writer_pid = backend_pid(&mut *writer).await;
    sqlx::query("LOCK TABLE public.users IN ROW EXCLUSIVE MODE")
        .execute(&mut *writer)
        .await
        .expect("hold the assurance evidence table without writing evidence");

    let mut undo_connection = pool.acquire().await.expect("acquire undo connection");
    let undo_pid = backend_pid(&mut *undo_connection).await;
    let undo = tokio::spawn(undo_and_close_failed_session(undo_connection, None));
    wait_for_relation_blocker(
        &pool,
        undo_pid,
        writer_pid,
        "public.users",
        "AccessExclusiveLock",
    )
    .await;

    writer
        .rollback()
        .await
        .expect("abort writer without leaving assurance evidence");
    undo.await
        .expect("aborting-writer SQLx undo task does not panic")
        .expect("evidence-free rollback succeeds after the writer aborts");

    assert_eq!(assurance_column_count(&pool).await, 0);
    assert_eq!(
        assurance_history(&pool).await,
        (24, Some(ASSURANCE_ROLLBACK_TARGET), true)
    );
    assert_eq!(preserved(&pool).await, before);
    let users: i64 = sqlx::query_scalar("SELECT count(*) FROM public.users WHERE id = $1")
        .bind(user)
        .fetch_one(&pool)
        .await
        .expect("verify evidence-free rollback preserved the user row");
    assert_eq!(users, 1);
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires a fresh authorized PostgreSQL 19 rollback database"]
async fn assurance_rollback_evidence_predicate_rejects_each_field() {
    let pool = upgrade_pool().await;
    let (user, session, challenge) = install_assurance_prefix(&pool).await;
    let cases = [
        (
            "users.administrative_security_epoch",
            format!(
                "UPDATE public.users SET administrative_security_epoch = 1 WHERE id = '{user}'"
            ),
        ),
        (
            "sessions.primary_authentication_method",
            format!(
                "UPDATE public.sessions SET primary_authentication_method = 'password' WHERE id = '{session}'"
            ),
        ),
        (
            "sessions.primary_authentication_verified_at",
            format!(
                "UPDATE public.sessions SET primary_authentication_verified_at = clock_timestamp() WHERE id = '{session}'"
            ),
        ),
        (
            "sessions.second_factor_type",
            format!(
                "UPDATE public.sessions SET second_factor_type = 'totp' WHERE id = '{session}'"
            ),
        ),
        (
            "sessions.second_factor_verified_at",
            format!(
                "UPDATE public.sessions SET second_factor_verified_at = clock_timestamp() WHERE id = '{session}'"
            ),
        ),
        (
            "sessions.administrative_security_epoch",
            format!(
                "UPDATE public.sessions SET administrative_security_epoch = 0 WHERE id = '{session}'"
            ),
        ),
        (
            "auth_challenges.primary_authentication_method",
            format!(
                "UPDATE public.auth_challenges SET primary_authentication_method = 'password' WHERE id = '{challenge}'"
            ),
        ),
        (
            "auth_challenges.primary_authentication_verified_at",
            format!(
                "UPDATE public.auth_challenges SET primary_authentication_verified_at = clock_timestamp() WHERE id = '{challenge}'"
            ),
        ),
        (
            "auth_challenges.administrative_security_epoch",
            format!(
                "UPDATE public.auth_challenges SET administrative_security_epoch = 0 WHERE id = '{challenge}'"
            ),
        ),
    ];

    let mut transaction = pool.begin().await.expect("begin rollback evidence matrix");
    for (index, (field, update)) in cases.iter().enumerate() {
        let savepoint = format!("assurance_evidence_{index}");
        sqlx::query(&format!("SAVEPOINT {savepoint}"))
            .execute(&mut *transaction)
            .await
            .expect("create evidence-family savepoint");
        sqlx::raw_sql(update)
            .execute(&mut *transaction)
            .await
            .unwrap_or_else(|_| panic!("seed valid evidence for {field}"));
        let error = sqlx::raw_sql(DOWN)
            .execute(&mut *transaction)
            .await
            .expect_err("each non-NULL evidence field must reject rollback");
        assert_eq!(
            error
                .as_database_error()
                .and_then(|error| error.code())
                .as_deref(),
            Some("P0001"),
            "rollback rejection for {field}"
        );
        sqlx::query(&format!("ROLLBACK TO SAVEPOINT {savepoint}"))
            .execute(&mut *transaction)
            .await
            .expect("restore clean fixture after evidence rejection");

        let columns: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM information_schema.columns \
             WHERE table_schema = 'public' AND \
               ((table_name = 'users' AND column_name = 'administrative_security_epoch') OR \
                (table_name = 'sessions' AND column_name IN ( \
                    'primary_authentication_method', 'primary_authentication_verified_at', \
                    'second_factor_type', 'second_factor_verified_at', 'administrative_security_epoch')) OR \
                (table_name = 'auth_challenges' AND column_name IN ( \
                    'primary_authentication_method', 'primary_authentication_verified_at', \
                    'administrative_security_epoch'))) ",
        )
        .fetch_one(&mut *transaction)
        .await
        .expect("inspect columns after evidence rejection");
        let history: (i64, Option<i64>, bool) = sqlx::query_as(
            "SELECT count(*), max(version), bool_and(success) FROM public._sqlx_migrations",
        )
        .fetch_one(&mut *transaction)
        .await
        .expect("inspect migration ledger after evidence rejection");
        assert_eq!(columns, 9, "rejection for {field} preserves all columns");
        assert_eq!(
            history,
            (25, Some(ASSURANCE_VERSION), true),
            "rejection for {field} preserves the assurance ledger record"
        );
    }
    transaction
        .rollback()
        .await
        .expect("remove evidence-family fixtures");

    sqlx::query("UPDATE public.users SET administrative_security_epoch = 1 WHERE id = $1")
        .bind(user)
        .execute(&pool)
        .await
        .expect("commit evidence for raw full-file rejection");
    let error = sqlx::raw_sql(DOWN)
        .execute(&pool)
        .await
        .expect_err("raw full-file execution must reject committed evidence atomically");
    assert_eq!(
        error
            .as_database_error()
            .and_then(|error| error.code())
            .as_deref(),
        Some("P0001")
    );
    assert_eq!(assurance_column_count(&pool).await, 9);
    assert_eq!(
        assurance_history(&pool).await,
        (25, Some(ASSURANCE_VERSION), true)
    );
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires a fresh authorized PostgreSQL 19 rollback database"]
async fn assurance_rollback_empty_prefix_uses_sqlx_undo_atomically() {
    let pool = upgrade_pool().await;
    install_assurance_prefix(&pool).await;
    let before = preserved(&pool).await;

    let mut rehearsal = pool.begin().await.expect("begin raw down rehearsal");
    sqlx::raw_sql(DOWN)
        .execute(&mut *rehearsal)
        .await
        .expect("complete full-file DO rollback as one SQL statement");
    let rehearsal_columns: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM information_schema.columns \
         WHERE table_schema = 'public' AND \
           ((table_name = 'users' AND column_name = 'administrative_security_epoch') OR \
            (table_name = 'sessions' AND column_name IN ( \
                'primary_authentication_method', 'primary_authentication_verified_at', \
                'second_factor_type', 'second_factor_verified_at', 'administrative_security_epoch')) OR \
            (table_name = 'auth_challenges' AND column_name IN ( \
                'primary_authentication_method', 'primary_authentication_verified_at', \
                'administrative_security_epoch'))) ",
    )
    .fetch_one(&mut *rehearsal)
    .await
    .expect("inspect raw full-file rollback");
    let rehearsal_ledger: i64 = sqlx::query_scalar("SELECT count(*) FROM public._sqlx_migrations")
        .fetch_one(&mut *rehearsal)
        .await
        .expect("inspect ledger before SQLx undo");
    assert_eq!(rehearsal_columns, 0);
    assert_eq!(rehearsal_ledger, 25);
    rehearsal
        .rollback()
        .await
        .expect("restore state after raw rollback rehearsal");
    assert_eq!(assurance_column_count(&pool).await, 9);
    assert_eq!(
        assurance_history(&pool).await,
        (25, Some(ASSURANCE_VERSION), true)
    );

    let mut connection = pool.acquire().await.expect("acquire undo connection");
    sqlx::query("SET SESSION CHARACTERISTICS AS TRANSACTION ISOLATION LEVEL READ UNCOMMITTED")
        .execute(&mut *connection)
        .await
        .expect("select PostgreSQL-equivalent READ UNCOMMITTED default");
    undo_and_close_failed_session(connection, None)
        .await
        .expect("SQLx undo removes the evidence-free assurance migration");

    assert_eq!(assurance_column_count(&pool).await, 0);
    assert_eq!(
        assurance_history(&pool).await,
        (24, Some(ASSURANCE_ROLLBACK_TARGET), true)
    );
    assert_eq!(preserved(&pool).await, before);
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires a fresh authorized PostgreSQL 19 rollback database"]
async fn assurance_rollback_timeouts_and_isolation_fail_closed() {
    let pool = upgrade_pool().await;
    install_assurance_prefix(&pool).await;

    for isolation in ["REPEATABLE READ", "SERIALIZABLE"] {
        let mut isolation_connection = pool
            .acquire()
            .await
            .expect("acquire stronger-isolation undo connection");
        sqlx::query(&format!(
            "SET SESSION CHARACTERISTICS AS TRANSACTION ISOLATION LEVEL {isolation}"
        ))
        .execute(&mut *isolation_connection)
        .await
        .expect("select stronger isolation for rollback rejection");
        let error = undo_and_close_failed_session(isolation_connection, None)
            .await
            .expect_err("stronger-isolation rollback must fail before schema changes");
        assert_eq!(
            migration_sqlstate(&error).as_deref(),
            Some("25001"),
            "reject {isolation} before destructive DDL"
        );
        assert_eq!(assurance_column_count(&pool).await, 9);
        assert_eq!(
            assurance_history(&pool).await,
            (25, Some(ASSURANCE_VERSION), true)
        );
    }

    let mut stale = pool.begin().await.expect("begin stale-snapshot down check");
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *stale)
        .await
        .expect("select repeatable-read isolation for raw down check");
    sqlx::query_scalar::<_, i64>("SELECT count(*) FROM public.users")
        .fetch_one(&mut *stale)
        .await
        .expect("establish the stronger-isolation snapshot before rollback");
    let stale_error = sqlx::raw_sql(DOWN)
        .execute(&mut *stale)
        .await
        .expect_err("raw rollback must reject the established repeatable-read snapshot");
    assert_eq!(
        stale_error
            .as_database_error()
            .and_then(|error| error.code())
            .as_deref(),
        Some("25001")
    );
    stale
        .rollback()
        .await
        .expect("end stale-snapshot rollback check");
    assert_eq!(assurance_column_count(&pool).await, 9);
    assert_eq!(
        assurance_history(&pool).await,
        (25, Some(ASSURANCE_VERSION), true)
    );

    let mut writer = pool.begin().await.expect("begin lock-timeout writer");
    let writer_pid = backend_pid(&mut *writer).await;
    sqlx::query("LOCK TABLE public.users IN ROW EXCLUSIVE MODE")
        .execute(&mut *writer)
        .await
        .expect("hold users for the bounded rollback lock timeout");
    let mut timeout_connection = pool
        .acquire()
        .await
        .expect("acquire timeout undo connection");
    sqlx::query("SET lock_timeout = '250ms'")
        .execute(&mut *timeout_connection)
        .await
        .expect("set bounded rollback lock timeout");
    let undo_pid = backend_pid(&mut *timeout_connection).await;
    let undo = tokio::spawn(undo_and_close_failed_session(timeout_connection, None));
    wait_for_relation_blocker(
        &pool,
        undo_pid,
        writer_pid,
        "public.users",
        "AccessExclusiveLock",
    )
    .await;
    let error = tokio::time::timeout(Duration::from_secs(5), undo)
        .await
        .expect("bounded SQLx undo lock timeout completes")
        .expect("lock-timeout undo task does not panic")
        .expect_err("lock timeout must reject the assurance rollback");
    assert_eq!(migration_sqlstate(&error).as_deref(), Some("55P03"));
    writer
        .rollback()
        .await
        .expect("release lock-timeout writer without evidence");
    assert_eq!(assurance_column_count(&pool).await, 9);
    assert_eq!(
        assurance_history(&pool).await,
        (25, Some(ASSURANCE_VERSION), true)
    );
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires a fresh authorized PostgreSQL 19 rollback database"]
async fn assurance_rollback_deadlock_preserves_consistency() {
    let pool = upgrade_pool().await;
    install_assurance_prefix(&pool).await;
    let before = preserved(&pool).await;

    let mut writer = pool.begin().await.expect("begin deadlock writer");
    let writer_pid = backend_pid(&mut *writer).await;
    sqlx::query("LOCK TABLE public.sessions IN ROW EXCLUSIVE MODE")
        .execute(&mut *writer)
        .await
        .expect("hold sessions before the assurance rollback lock order");

    let mut undo_connection = pool
        .acquire()
        .await
        .expect("acquire deadlock undo connection");
    let undo_pid = backend_pid(&mut *undo_connection).await;
    let undo = tokio::spawn(undo_and_close_failed_session(undo_connection, None));
    wait_for_relation_blocker(
        &pool,
        undo_pid,
        writer_pid,
        "public.sessions",
        "AccessExclusiveLock",
    )
    .await;

    let writer_task = tokio::spawn(async move {
        match sqlx::query("LOCK TABLE public.users IN ROW EXCLUSIVE MODE")
            .execute(&mut *writer)
            .await
        {
            Ok(_) => {
                writer
                    .commit()
                    .await
                    .expect("commit deadlock writer after its lock is granted");
                Ok(())
            }
            Err(error) => {
                let code = error
                    .as_database_error()
                    .and_then(|error| error.code())
                    .map(|code| code.into_owned());
                writer
                    .rollback()
                    .await
                    .expect("roll back the deadlock victim transaction");
                Err(code)
            }
        }
    });
    wait_for_lock_cycle(&pool, undo_pid, writer_pid).await;

    let (undo_join, writer_join) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(undo, writer_task)
    })
    .await
    .expect("PostgreSQL resolves the observed lock cycle within the test deadline");
    let undo_result = undo_join.expect("deadlock SQLx undo task does not panic");
    let writer_result = writer_join.expect("deadlock writer task does not panic");
    let undo_code = undo_result.as_ref().err().and_then(migration_sqlstate);
    let writer_code = writer_result.as_ref().err().and_then(Option::as_deref);
    assert_eq!(
        usize::from(undo_code.as_deref() == Some("40P01"))
            + usize::from(writer_code == Some("40P01")),
        1,
        "exactly one participant must receive PostgreSQL deadlock SQLSTATE 40P01"
    );

    if undo_result.is_ok() {
        assert_eq!(writer_code, Some("40P01"));
        assert_eq!(assurance_column_count(&pool).await, 0);
        assert_eq!(
            assurance_history(&pool).await,
            (24, Some(ASSURANCE_ROLLBACK_TARGET), true)
        );
    } else {
        assert_eq!(undo_code.as_deref(), Some("40P01"));
        assert!(writer_result.is_ok());
        assert_eq!(assurance_column_count(&pool).await, 9);
        assert_eq!(
            assurance_history(&pool).await,
            (25, Some(ASSURANCE_VERSION), true)
        );
    }
    assert_eq!(preserved(&pool).await, before);
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires a fresh authorized PostgreSQL 19 rollback database"]
async fn assurance_rollback_locks_tables_in_deterministic_order() {
    let pool = upgrade_pool().await;
    install_assurance_prefix(&pool).await;
    let before = preserved(&pool).await;

    let mut sessions_writer = pool.begin().await.expect("begin sessions lock holder");
    let sessions_writer_pid = backend_pid(&mut *sessions_writer).await;
    sqlx::query("LOCK TABLE public.sessions IN ROW EXCLUSIVE MODE")
        .execute(&mut *sessions_writer)
        .await
        .expect("hold sessions for lock-order observation");

    let mut challenges_writer = pool.begin().await.expect("begin challenges lock holder");
    let challenges_writer_pid = backend_pid(&mut *challenges_writer).await;
    sqlx::query("LOCK TABLE public.auth_challenges IN ROW EXCLUSIVE MODE")
        .execute(&mut *challenges_writer)
        .await
        .expect("hold auth challenges for lock-order observation");

    let mut undo_connection = pool
        .acquire()
        .await
        .expect("acquire ordered undo connection");
    let undo_pid = backend_pid(&mut *undo_connection).await;
    let undo = tokio::spawn(undo_and_close_failed_session(undo_connection, None));
    wait_for_relation_blocker(
        &pool,
        undo_pid,
        sessions_writer_pid,
        "public.sessions",
        "AccessExclusiveLock",
    )
    .await;
    let first_stage: (bool, bool) = sqlx::query_as(
        "SELECT \
           EXISTS (SELECT 1 FROM pg_catalog.pg_locks \
                   WHERE pid = $1 AND relation = pg_catalog.to_regclass('public.users') \
                     AND mode = 'AccessExclusiveLock' AND granted), \
           NOT EXISTS (SELECT 1 FROM pg_catalog.pg_locks \
                       WHERE pid = $1 AND relation = pg_catalog.to_regclass('public.auth_challenges') \
                         AND mode = 'AccessExclusiveLock')",
    )
    .bind(undo_pid)
    .fetch_one(&pool)
    .await
    .expect("inspect first rollback lock stage");
    assert_eq!(first_stage, (true, true));

    sessions_writer
        .rollback()
        .await
        .expect("release sessions lock holder");
    wait_for_relation_blocker(
        &pool,
        undo_pid,
        challenges_writer_pid,
        "public.auth_challenges",
        "AccessExclusiveLock",
    )
    .await;
    let second_stage: (bool, bool, bool) = sqlx::query_as(
        "SELECT \
           EXISTS (SELECT 1 FROM pg_catalog.pg_locks \
                   WHERE pid = $1 AND relation = pg_catalog.to_regclass('public.users') \
                     AND mode = 'AccessExclusiveLock' AND granted), \
           EXISTS (SELECT 1 FROM pg_catalog.pg_locks \
                   WHERE pid = $1 AND relation = pg_catalog.to_regclass('public.sessions') \
                     AND mode = 'AccessExclusiveLock' AND granted), \
           EXISTS (SELECT 1 FROM pg_catalog.pg_locks \
                   WHERE pid = $1 AND relation = pg_catalog.to_regclass('public.auth_challenges') \
                     AND mode = 'AccessExclusiveLock' AND NOT granted)",
    )
    .bind(undo_pid)
    .fetch_one(&pool)
    .await
    .expect("inspect second rollback lock stage");
    assert_eq!(second_stage, (true, true, true));

    challenges_writer
        .rollback()
        .await
        .expect("release auth challenges lock holder");
    undo.await
        .expect("ordered SQLx undo task does not panic")
        .expect("evidence-free undo completes after ordered locks are released");

    assert_eq!(assurance_column_count(&pool).await, 0);
    assert_eq!(
        assurance_history(&pool).await,
        (24, Some(ASSURANCE_ROLLBACK_TARGET), true)
    );
    assert_eq!(preserved(&pool).await, before);
    pool.close().await;
}
