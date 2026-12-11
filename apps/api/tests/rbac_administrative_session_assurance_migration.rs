//! PostgreSQL upgrade coverage for administrative session assurance

use reqwest::Url;
use sqlx::{
    migrate::Migrator,
    postgres::{PgConnectOptions, PgPoolOptions},
    PgPool, Postgres, Transaction,
};
use std::{borrow::Cow, env, str::FromStr, time::Duration};
use uuid::Uuid;

const ASSURANCE_VERSION: i64 = 20261203000002;
const DOWN: &str =
    include_str!("../migrations/20261203000002_administrative_session_assurance.down.sql");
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
        .max_connections(2)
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
