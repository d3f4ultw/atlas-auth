use reqwest::Url;
use sqlx::{
    postgres::{PgConnectOptions, PgPoolOptions},
    PgPool,
};
use std::{env, str::FromStr, time::Duration};

pub struct TestPools {
    pub setup: PgPool,
    pub runtime: PgPool,
}

fn required(name: &str) -> String {
    env::var(name).unwrap_or_else(|_| panic!("isolated test configuration is incomplete"))
}

fn isolated_name(value: &str) -> bool {
    value.starts_with("aa_rbac_closure_")
        && value.len() > "aa_rbac_closure_".len()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

fn isolated_role(value: &str) -> bool {
    const CANONICAL_S04_ROLES: [&str; 3] =
        ["atlas_auth_migrator", "atlas_auth_owner", "atlas_auth_dev"];

    CANONICAL_S04_ROLES.contains(&value) || isolated_name(value)
}

#[cfg(test)]
mod tests {
    use super::isolated_role;

    #[test]
    fn canonical_s04_roles_are_explicitly_allowlisted() {
        for role in [
            "atlas_auth_migrator",
            "atlas_auth_owner",
            "atlas_auth_dev",
            "aa_rbac_closure_s04_setup",
        ] {
            assert!(isolated_role(role), "expected isolated role {role}");
        }

        for role in ["atlas_auth", "atlas_auth_prod", "atlas_auth_dev_extra"] {
            assert!(!isolated_role(role), "unexpectedly accepted role {role}");
        }
    }
}

fn options(key: &str, expected_db: &str, expected_user: &str) -> (PgConnectOptions, String, u16) {
    let raw = required(key);
    let parsed = Url::parse(&raw).unwrap_or_else(|_| panic!("invalid isolated test URL"));
    assert!(
        matches!(parsed.scheme(), "postgres" | "postgresql"),
        "invalid isolated test URL scheme"
    );
    let host = parsed.host_str().unwrap_or_default();
    assert!(
        matches!(host, "127.0.0.1" | "[::1]"),
        "isolated test endpoint must be loopback"
    );
    let port = parsed
        .port()
        .filter(|port| *port != 0)
        .expect("isolated test endpoint requires an explicit port");
    assert_eq!(
        parsed.path(),
        format!("/{expected_db}"),
        "isolated test database mismatch"
    );
    assert_eq!(
        parsed.username(),
        expected_user,
        "isolated test role mismatch"
    );
    assert!(
        parsed
            .password()
            .is_some_and(|password| !password.is_empty())
            && parsed.fragment().is_none(),
        "invalid isolated test URL"
    );
    let mut seen_ssl = false;
    for (name, value) in parsed.query_pairs() {
        assert!(
            name == "sslmode" && value == "disable" && !seen_ssl,
            "unsupported isolated test URL option"
        );
        seen_ssl = true;
    }
    let options =
        PgConnectOptions::from_str(&raw).unwrap_or_else(|_| panic!("invalid isolated test URL"));
    assert_eq!(
        options.get_database(),
        Some(expected_db),
        "isolated test database mismatch"
    );
    assert_eq!(
        options.get_username(),
        expected_user,
        "isolated test role mismatch"
    );
    (options, host.to_owned(), port)
}

async fn closure_pools() -> TestPools {
    pools_for_case(
        "TEST_SETUP_DATABASE_NAME",
        "aa_rbac_closure_",
        "TEST_SETUP_DATABASE_URL",
        "DATABASE_URL",
    )
    .await
}

pub async fn pools_for_case(
    database_name_key: &str,
    database_name_prefix: &str,
    setup_url_key: &str,
    runtime_url_key: &str,
) -> TestPools {
    closure_pools_for_env(
        database_name_key,
        setup_url_key,
        runtime_url_key,
        database_name_prefix,
    )
    .await
}

async fn closure_pools_for_env(
    database_name_key: &str,
    setup_url_key: &str,
    runtime_url_key: &str,
    database_name_prefix: &str,
) -> TestPools {
    assert_eq!(
        env::var("AUTH_CLOSURE_ISOLATED").as_deref(),
        Ok("1"),
        "invalid closure mode"
    );
    assert_eq!(
        env::var("RBAC_TEST_ISOLATED").as_deref(),
        Ok("1"),
        "isolated test consent is required"
    );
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
            "ambient PostgreSQL routing or credentials are not permitted"
        );
    }
    let database = required(database_name_key);
    let setup_role = required("AUTH_CLOSURE_SETUP_ROLE");
    let owner_role = required("AUTH_CLOSURE_OWNER_ROLE");
    let runtime_role = required("AUTH_CLOSURE_RUNTIME_ROLE");
    let database_matches_case =
        database.starts_with(database_name_prefix) && database.len() > database_name_prefix.len();
    assert!(
        isolated_name(&database)
            && database_matches_case
            && isolated_role(&setup_role)
            && isolated_role(&owner_role)
            && isolated_role(&runtime_role),
        "invalid isolated test identity"
    );
    assert!(
        setup_role != owner_role && setup_role != runtime_role && owner_role != runtime_role,
        "isolated roles must differ"
    );
    let (setup_options, setup_host, setup_port) = options(setup_url_key, &database, &setup_role);
    let (runtime_options, runtime_host, runtime_port) =
        options(runtime_url_key, &database, &runtime_role);
    assert!(
        setup_host == runtime_host && setup_port == runtime_port,
        "isolated test endpoints differ"
    );
    let selected_owner = owner_role.clone();
    let setup = PgPoolOptions::new()
        .max_connections(5)
        .acquire_timeout(Duration::from_secs(5))
        .after_connect(move |connection, _| {
            let selected_owner = selected_owner.clone();
            Box::pin(async move {
                sqlx::query("SELECT pg_catalog.set_config('role',$1,false)")
                    .bind(selected_owner)
                    .execute(&mut *connection)
                    .await?;
                sqlx::query("SELECT pg_catalog.set_config('statement_timeout','10s',false), pg_catalog.set_config('lock_timeout','3s',false)")
                    .execute(&mut *connection)
                    .await?;
                Ok(())
            })
        })
        .connect_with(setup_options)
        .await
        .unwrap_or_else(|_| panic!("isolated setup connection unavailable"));
    let runtime = PgPoolOptions::new()
        .max_connections(8)
        .acquire_timeout(Duration::from_secs(5))
        .after_connect(|connection, _| {
            Box::pin(async move {
                sqlx::query("SELECT pg_catalog.set_config('statement_timeout','10s',false), pg_catalog.set_config('lock_timeout','3s',false)")
                    .execute(&mut *connection)
                    .await?;
                Ok(())
            })
        })
        .connect_with(runtime_options)
        .await
        .unwrap_or_else(|_| panic!("isolated runtime connection unavailable"));
    let identity = "SELECT current_database()::text, session_user::text, current_user::text, inet_server_addr()::text, inet_server_port()::integer";
    let setup_actual: (String, String, String, String, i32) = sqlx::query_as(identity)
        .fetch_one(&setup)
        .await
        .unwrap_or_else(|_| panic!("isolated setup identity unavailable"));
    let runtime_actual: (String, String, String, String, i32) = sqlx::query_as(identity)
        .fetch_one(&runtime)
        .await
        .unwrap_or_else(|_| panic!("isolated runtime identity unavailable"));
    assert!(
        setup_actual.0 == database
            && runtime_actual.0 == database
            && setup_actual.1 == setup_role
            && setup_actual.2 == owner_role
            && runtime_actual.1 == runtime_role
            && runtime_actual.2 == runtime_role
            && setup_actual.3 == runtime_actual.3
            && setup_actual.4 == runtime_actual.4,
        "isolated database identity mismatch"
    );
    let restricted: bool = sqlx::query_scalar("SELECT current_user=session_user AND r.rolcanlogin AND NOT (r.rolsuper OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication OR r.rolbypassrls) AND NOT has_database_privilege(current_user,current_database(),'CREATE,TEMPORARY') AND NOT has_schema_privilege(current_user,'public','CREATE') AND NOT EXISTS(SELECT FROM pg_catalog.pg_roles other WHERE other.oid<>r.oid AND (pg_catalog.pg_has_role(r.oid,other.oid,'MEMBER') OR pg_catalog.pg_has_role(r.oid,other.oid,'SET'))) AND NOT EXISTS(SELECT FROM pg_catalog.pg_database d WHERE d.datname=current_database() AND d.datdba=r.oid) AND NOT EXISTS(SELECT FROM pg_catalog.pg_namespace n WHERE n.nspname='public' AND n.nspowner=r.oid) AND NOT EXISTS(SELECT FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relowner=r.oid) AND NOT EXISTS(SELECT FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='public' AND p.proowner=r.oid) AND NOT has_table_privilege(current_user,'public.users','TRUNCATE,TRIGGER,REFERENCES,MAINTAIN') AND NOT has_any_column_privilege(current_user,'public.users','REFERENCES') AND NOT has_table_privilege(current_user,'public.two_factor_pending','TRUNCATE,TRIGGER,REFERENCES,MAINTAIN') AND NOT has_any_column_privilege(current_user,'public.two_factor_pending','REFERENCES') AND NOT has_table_privilege(current_user,'public.recovery_codes','TRUNCATE,TRIGGER,REFERENCES,MAINTAIN') AND NOT has_any_column_privilege(current_user,'public.recovery_codes','REFERENCES') AND NOT has_table_privilege(current_user,'public.owner_assignment','INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES,MAINTAIN') AND NOT has_any_column_privilege(current_user,'public.owner_assignment','INSERT,UPDATE,REFERENCES') AND NOT has_table_privilege(current_user,'public.administrative_audit_events','UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES,MAINTAIN') AND NOT has_any_column_privilege(current_user,'public.administrative_audit_events','UPDATE,REFERENCES') AND NOT has_function_privilege(current_user,'public.provision_owner(uuid,uuid)','EXECUTE') AND NOT has_function_privilege(current_user,'public.owner_provisioning_status(uuid)','EXECUTE') AND NOT has_function_privilege(current_user,'public.owner_password_hash_is_usable(text)','EXECUTE') FROM pg_catalog.pg_roles r WHERE r.rolname=current_user")
        .fetch_one(&runtime).await.unwrap_or_else(|_| panic!("isolated runtime privilege verification failed"));
    assert!(restricted, "isolated runtime identity is not restricted");
    TestPools { setup, runtime }
}

pub async fn try_pools(_max_connections: u32) -> Option<TestPools> {
    let closure_context = [
        "AUTH_CLOSURE_ISOLATED",
        "AUTH_CLOSURE_SETUP_ROLE",
        "AUTH_CLOSURE_OWNER_ROLE",
        "AUTH_CLOSURE_RUNTIME_ROLE",
        "RBAC_TEST_ISOLATED",
        "TEST_SETUP_DATABASE_NAME",
        "TEST_SETUP_DATABASE_URL",
    ]
    .iter()
    .any(|key| env::var_os(key).is_some());
    if closure_context {
        return Some(closure_pools().await);
    }
    None
}
