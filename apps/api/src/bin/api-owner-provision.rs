use std::{collections::HashSet, env, process::ExitCode, str::FromStr, time::Duration};

use reqwest::Url;
use sqlx::{postgres::PgConnectOptions, Connection, PgConnection};
#[cfg(test)]
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use tokio::time::timeout;
use uuid::Uuid;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const OPERATION_TIMEOUT: Duration = Duration::from_secs(12);

#[derive(Debug, PartialEq, Eq)]
struct Arguments {
    user_id: Uuid,
    correlation_id: Uuid,
    reconcile: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Committed,
    Ineligible,
    AlreadyProvisioned,
    CorrelationUsed,
    InvalidInput,
    InvalidConfiguration,
    DatabaseFailure,
    AuthorizationUnavailable,
    Indeterminate,
}

impl Outcome {
    fn exit_code(self) -> ExitCode {
        ExitCode::from(self.exit_code_value())
    }

    fn exit_code_value(self) -> u8 {
        match self {
            Self::Committed => 0,
            Self::InvalidInput => 2,
            Self::InvalidConfiguration => 3,
            Self::Ineligible => 4,
            Self::AlreadyProvisioned => 5,
            Self::CorrelationUsed => 6,
            Self::DatabaseFailure => 7,
            Self::Indeterminate => 8,
            Self::AuthorizationUnavailable => 9,
        }
    }

    fn message(self) -> &'static str {
        match self {
            Self::Committed => "Owner provisioning committed",
            Self::Ineligible => "Candidate is not eligible for owner provisioning",
            Self::AlreadyProvisioned => "An owner has already been provisioned",
            Self::CorrelationUsed => "Correlation has already been used",
            Self::InvalidInput => {
                "Invalid arguments; require --user-id <UUID> --correlation-id <UUID> [--reconcile]"
            }
            Self::InvalidConfiguration => "Invalid private provisioner database configuration",
            Self::DatabaseFailure => "Provisioning could not be executed; no commit was requested",
            Self::AuthorizationUnavailable => "Provisioner authorization is unavailable",
            Self::Indeterminate => {
                "Provisioning outcome is indeterminate; reconcile before further action"
            }
        }
    }
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TestCliOutcome {
    pub(crate) exit_code: u8,
    pub(crate) message: &'static str,
}

#[cfg(test)]
pub(crate) struct TestProvisioningObserver {
    lose_commit_ack_after_commit: bool,
    fail_status_query: bool,
    provision_calls: AtomicUsize,
    acknowledgement_losses: AtomicUsize,
    reconciliation_calls: AtomicUsize,
    status_query_calls: AtomicUsize,
}

#[cfg(test)]
impl TestProvisioningObserver {
    pub(crate) fn new(lose_commit_ack_after_commit: bool, fail_status_query: bool) -> Arc<Self> {
        Arc::new(Self {
            lose_commit_ack_after_commit,
            fail_status_query,
            provision_calls: AtomicUsize::new(0),
            acknowledgement_losses: AtomicUsize::new(0),
            reconciliation_calls: AtomicUsize::new(0),
            status_query_calls: AtomicUsize::new(0),
        })
    }

    pub(crate) fn observed_counts(&self) -> (usize, usize, usize, usize) {
        (
            self.provision_calls.load(Ordering::SeqCst),
            self.acknowledgement_losses.load(Ordering::SeqCst),
            self.reconciliation_calls.load(Ordering::SeqCst),
            self.status_query_calls.load(Ordering::SeqCst),
        )
    }
}

#[derive(Clone, Default)]
struct ProvisionControl {
    #[cfg(test)]
    observer: Option<Arc<TestProvisioningObserver>>,
}

impl ProvisionControl {
    fn provision_call_started(&self) {
        #[cfg(test)]
        if let Some(observer) = &self.observer {
            observer.provision_calls.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn lose_commit_ack_after_commit(&self) -> bool {
        #[cfg(test)]
        if let Some(observer) = &self.observer {
            if observer.lose_commit_ack_after_commit {
                observer
                    .acknowledgement_losses
                    .fetch_add(1, Ordering::SeqCst);
                return true;
            }
        }
        false
    }

    fn reconciliation_started(&self) {
        #[cfg(test)]
        if let Some(observer) = &self.observer {
            observer.reconciliation_calls.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[cfg(test)]
    fn status_query_should_fail(&self) -> bool {
        if let Some(observer) = &self.observer {
            observer.status_query_calls.fetch_add(1, Ordering::SeqCst);
            return observer.fail_status_query;
        }
        false
    }
}

fn parse_uuid(value: &str) -> Option<Uuid> {
    let uuid = Uuid::parse_str(value).ok()?;
    if uuid.is_nil()
        || value.len() != 36
        || !value.eq_ignore_ascii_case(&uuid.hyphenated().to_string())
    {
        return None;
    }
    Some(uuid)
}

fn parse_arguments(args: impl IntoIterator<Item = String>) -> Result<Arguments, Outcome> {
    let mut args = args.into_iter();
    let mut user_id = None;
    let mut correlation_id = None;
    let mut reconcile = false;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--user-id" if user_id.is_none() => {
                user_id = args.next().and_then(|value| parse_uuid(&value));
                if user_id.is_none() {
                    return Err(Outcome::InvalidInput);
                }
            }
            "--correlation-id" if correlation_id.is_none() => {
                correlation_id = args.next().and_then(|value| parse_uuid(&value));
                if correlation_id.is_none() {
                    return Err(Outcome::InvalidInput);
                }
            }
            "--reconcile" if !reconcile => reconcile = true,
            _ => return Err(Outcome::InvalidInput),
        }
    }
    Ok(Arguments {
        user_id: user_id.ok_or(Outcome::InvalidInput)?,
        correlation_id: correlation_id.ok_or(Outcome::InvalidInput)?,
        reconcile,
    })
}

fn connection_options(value: &str) -> Result<PgConnectOptions, Outcome> {
    let url = Url::parse(value).map_err(|_| Outcome::InvalidConfiguration)?;
    if !matches!(url.scheme(), "postgres" | "postgresql")
        || url.host_str().is_none()
        || url.username().is_empty()
        || url.password().map_or(true, str::is_empty)
        || url.path().trim_start_matches('/').is_empty()
        || url.path().trim_start_matches('/').contains('/')
        || url.fragment().is_some()
    {
        return Err(Outcome::InvalidConfiguration);
    }
    let mut seen = HashSet::new();
    let mut verify_full = false;
    for (key, value) in url.query_pairs() {
        if key == "sslmode" && value == "verify-full" {
            verify_full = true;
        }
        if !matches!(
            key.as_ref(),
            "sslmode" | "sslrootcert" | "sslcert" | "sslkey"
        ) || value.is_empty()
            || !seen.insert(key.into_owned())
        {
            return Err(Outcome::InvalidConfiguration);
        }
    }
    if !matches!(url.host_str(), Some("127.0.0.1" | "[::1]")) && !verify_full {
        return Err(Outcome::InvalidConfiguration);
    }
    PgConnectOptions::from_str(value).map_err(|_| Outcome::InvalidConfiguration)
}

fn reject_ambient_pg_configuration() -> Result<(), Outcome> {
    const VARIABLES: &[&str] = &[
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
        "PGAPPNAME",
    ];
    if VARIABLES.iter().any(|name| env::var_os(name).is_some()) {
        Err(Outcome::InvalidConfiguration)
    } else {
        Ok(())
    }
}

async fn connect(options: &PgConnectOptions) -> Result<PgConnection, Outcome> {
    timeout(CONNECT_TIMEOUT, PgConnection::connect_with(options))
        .await
        .map_err(|_| Outcome::DatabaseFailure)?
        .map_err(|error| rejection(&error))
}

async fn configure(connection: &mut PgConnection) -> Result<(), ()> {
    timeout(
        OPERATION_TIMEOUT,
        sqlx::query("SET statement_timeout = '10s'").execute(&mut *connection),
    )
    .await
    .map_err(|_| ())?
    .map_err(|_| ())?;
    timeout(
        OPERATION_TIMEOUT,
        sqlx::query("SET lock_timeout = '3s'").execute(&mut *connection),
    )
    .await
    .map_err(|_| ())?
    .map_err(|_| ())?;
    Ok(())
}

async fn has_restricted_identity(connection: &mut PgConnection) -> bool {
    let check = sqlx::query_scalar::<_, bool>(
        r#"SELECT current_user = session_user
            AND r.rolcanlogin
            AND NOT (r.rolsuper OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication OR r.rolbypassrls)
            AND NOT has_database_privilege(current_user, current_database(), 'CREATE,TEMPORARY')
            AND NOT has_schema_privilege(current_user, 'public', 'CREATE')
            AND NOT EXISTS (
                SELECT FROM pg_catalog.pg_roles other
                WHERE other.oid <> r.oid AND other.rolname <> 'atlas_auth_provisioner'
                  AND pg_catalog.pg_has_role(session_user, other.oid, 'MEMBER')
            )
            AND NOT EXISTS (
                SELECT FROM pg_catalog.pg_database d WHERE d.datname = current_database() AND d.datdba = r.oid
            )
            AND NOT EXISTS (
                SELECT FROM pg_catalog.pg_namespace n WHERE n.nspname = 'public' AND n.nspowner = r.oid
            )
            AND NOT EXISTS (
                SELECT FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname = 'public' AND c.relowner = r.oid
            )
            AND NOT EXISTS (
                SELECT FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
                WHERE n.nspname = 'public' AND p.proowner = r.oid
            )
            AND NOT EXISTS (
                SELECT FROM (VALUES ('public.users'), ('public.sessions'), ('public.oauth_accounts'),
                                    ('public.owner_assignment'), ('public.administrative_audit_events')) AS t(name)
                WHERE has_table_privilege(current_user, t.name, 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES,MAINTAIN')
                   OR has_any_column_privilege(current_user, t.name, 'SELECT,INSERT,UPDATE,REFERENCES')
            )
            AND has_function_privilege(current_user, 'public.provision_owner(uuid,uuid)', 'EXECUTE')
            AND has_function_privilege(current_user, 'public.owner_provisioning_status(uuid)', 'EXECUTE')
            FROM pg_catalog.pg_roles r WHERE r.rolname = current_user"#,
    ).fetch_optional(connection);
    matches!(timeout(OPERATION_TIMEOUT, check).await, Ok(Ok(Some(true))))
}

fn rejection(error: &sqlx::Error) -> Outcome {
    match error.as_database_error().and_then(|e| e.code()).as_deref() {
        Some("P1001") => Outcome::Ineligible,
        Some("P1002") => Outcome::AlreadyProvisioned,
        Some("P1003") => Outcome::CorrelationUsed,
        Some("42501" | "28000" | "28P01") => Outcome::AuthorizationUnavailable,
        _ => Outcome::DatabaseFailure,
    }
}

fn reconciled_status(
    row: Option<(Uuid, Uuid)>,
    target: Uuid,
    expected_event: Option<Uuid>,
) -> Outcome {
    match row {
        Some((actual_target, event))
            if actual_target == target
                && !event.is_nil()
                && expected_event.map_or(true, |expected| expected == event) =>
        {
            Outcome::Committed
        }
        _ => Outcome::Indeterminate,
    }
}

async fn reconcile(
    options: &PgConnectOptions,
    args: &Arguments,
    expected_event: Option<Uuid>,
) -> Outcome {
    reconcile_with_control(options, args, expected_event, ProvisionControl::default()).await
}

async fn reconcile_with_control(
    options: &PgConnectOptions,
    args: &Arguments,
    expected_event: Option<Uuid>,
    control: ProvisionControl,
) -> Outcome {
    control.reconciliation_started();
    let Ok(mut connection) = connect(options).await else {
        return Outcome::Indeterminate;
    };
    if configure(&mut connection).await.is_err() || !has_restricted_identity(&mut connection).await
    {
        return Outcome::Indeterminate;
    }
    let query = sqlx::query_as::<_, (Uuid, Uuid)>(
        "SELECT target_user_id, event_id FROM public.owner_provisioning_status($1)",
    )
    .bind(args.correlation_id)
    .fetch_optional(&mut connection);
    #[cfg(test)]
    let query_result = if control.status_query_should_fail() {
        Ok(Err(sqlx::Error::Protocol(
            "test-only owner status query failure".into(),
        )))
    } else {
        timeout(OPERATION_TIMEOUT, query).await
    };
    #[cfg(not(test))]
    let query_result = timeout(OPERATION_TIMEOUT, query).await;
    match query_result {
        Ok(Ok(row)) => reconciled_status(row, args.user_id, expected_event),
        _ => Outcome::Indeterminate,
    }
}

async fn provision(options: &PgConnectOptions, args: &Arguments) -> Outcome {
    provision_with_control(options, args, ProvisionControl::default()).await
}

async fn provision_with_control(
    options: &PgConnectOptions,
    args: &Arguments,
    control: ProvisionControl,
) -> Outcome {
    let mut connection = match connect(options).await {
        Ok(connection) => connection,
        Err(outcome) => return outcome,
    };
    if configure(&mut connection).await.is_err() {
        return Outcome::DatabaseFailure;
    }
    if !has_restricted_identity(&mut connection).await {
        return Outcome::AuthorizationUnavailable;
    }
    let Ok(Ok(mut transaction)) = timeout(OPERATION_TIMEOUT, connection.begin()).await else {
        return Outcome::DatabaseFailure;
    };
    let isolation = timeout(
        OPERATION_TIMEOUT,
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED").execute(&mut *transaction),
    )
    .await;
    if !matches!(isolation, Ok(Ok(_))) {
        return Outcome::DatabaseFailure;
    }
    let operation = sqlx::query_scalar::<_, Uuid>("SELECT public.provision_owner($1, $2)")
        .bind(args.user_id)
        .bind(args.correlation_id)
        .fetch_one(&mut *transaction);
    control.provision_call_started();
    let event = match timeout(OPERATION_TIMEOUT, operation).await {
        Ok(Ok(event)) if !event.is_nil() => event,
        Ok(Err(error)) => return rejection(&error),
        _ => return Outcome::DatabaseFailure,
    };
    let commit_acknowledged = match timeout(OPERATION_TIMEOUT, transaction.commit()).await {
        Ok(Ok(())) => !control.lose_commit_ack_after_commit(),
        _ => false,
    };
    if commit_acknowledged {
        Outcome::Committed
    } else {
        reconcile_with_control(options, args, Some(event), control).await
    }
}

#[cfg(test)]
fn test_cli_outcome(outcome: Outcome) -> TestCliOutcome {
    TestCliOutcome {
        exit_code: outcome.exit_code_value(),
        message: outcome.message(),
    }
}

#[cfg(test)]
pub(crate) async fn provision_with_test_control(
    database_url: &str,
    user_id: Uuid,
    correlation_id: Uuid,
    observer: Arc<TestProvisioningObserver>,
) -> TestCliOutcome {
    let outcome =
        match reject_ambient_pg_configuration().and_then(|_| connection_options(database_url)) {
            Ok(options) => {
                let args = Arguments {
                    user_id,
                    correlation_id,
                    reconcile: false,
                };
                provision_with_control(
                    &options,
                    &args,
                    ProvisionControl {
                        observer: Some(observer),
                    },
                )
                .await
            }
            Err(outcome) => outcome,
        };
    test_cli_outcome(outcome)
}

#[cfg(test)]
pub(crate) async fn reconcile_with_test_control(
    database_url: &str,
    user_id: Uuid,
    correlation_id: Uuid,
    expected_event: Option<Uuid>,
    observer: Arc<TestProvisioningObserver>,
) -> TestCliOutcome {
    let outcome =
        match reject_ambient_pg_configuration().and_then(|_| connection_options(database_url)) {
            Ok(options) => {
                let args = Arguments {
                    user_id,
                    correlation_id,
                    reconcile: true,
                };
                reconcile_with_control(
                    &options,
                    &args,
                    expected_event,
                    ProvisionControl {
                        observer: Some(observer),
                    },
                )
                .await
            }
            Err(outcome) => outcome,
        };
    test_cli_outcome(outcome)
}

#[tokio::main]
async fn main() -> ExitCode {
    let raw_args: Result<Vec<_>, _> = env::args_os()
        .skip(1)
        .map(|value| value.into_string())
        .collect();
    let args = match raw_args
        .map_err(|_| Outcome::InvalidInput)
        .and_then(parse_arguments)
    {
        Ok(args) => args,
        Err(outcome) => {
            eprintln!("{}", outcome.message());
            return outcome.exit_code();
        }
    };
    let options = reject_ambient_pg_configuration()
        .and_then(|_| env::var("DATABASE_URL").map_err(|_| Outcome::InvalidConfiguration))
        .and_then(|value| connection_options(&value));
    let outcome = match options {
        Ok(options) if args.reconcile => reconcile(&options, &args, None).await,
        Ok(options) => provision(&options, &args).await,
        Err(outcome) => outcome,
    };
    if outcome == Outcome::Committed {
        println!("{}; correlation {}", outcome.message(), args.correlation_id);
    } else {
        eprintln!("{}; correlation {}", outcome.message(), args.correlation_id);
    }
    outcome.exit_code()
}

#[cfg(test)]
mod tests {
    use super::*;

    const USER: &str = "9baebf9f-c777-4b6f-91ae-1e16ad07b976";
    const CORRELATION: &str = "9140d20c-e3c5-437a-915a-69ef20fbbfbe";

    fn arguments(values: &[&str]) -> Result<Arguments, Outcome> {
        parse_arguments(values.iter().map(|value| value.to_string()))
    }

    #[test]
    fn arguments_require_unique_named_non_nil_canonical_uuids() {
        assert!(arguments(&["--user-id", USER, "--correlation-id", CORRELATION]).is_ok());
        assert!(
            arguments(&[
                "--reconcile",
                "--correlation-id",
                CORRELATION,
                "--user-id",
                USER
            ])
            .unwrap()
            .reconcile
        );
        for values in [
            vec![],
            vec!["--user-id", USER],
            vec![
                "--user-id",
                USER,
                "--user-id",
                USER,
                "--correlation-id",
                CORRELATION,
            ],
            vec![
                "--user-id",
                "00000000-0000-0000-0000-000000000000",
                "--correlation-id",
                CORRELATION,
            ],
            vec![
                "--user-id",
                USER,
                "--correlation-id",
                CORRELATION,
                "--unknown",
            ],
        ] {
            assert_eq!(arguments(&values), Err(Outcome::InvalidInput));
        }
    }

    #[test]
    fn configuration_requires_private_explicit_connection_without_routing_overrides() {
        assert!(connection_options("postgresql://operator:secret@127.0.0.1:5432/db").is_ok());
        assert!(connection_options(
            "postgresql://operator:secret@db.example.test/db?sslmode=verify-full"
        )
        .is_ok());
        assert!(connection_options("postgresql://operator:secret@[::1]/db").is_ok());
        for value in [
            "postgresql://operator:secret@db.example.test/db",
            "postgresql://operator:secret@db.example.test/db?sslmode=prefer",
            "postgresql://operator:secret@localhost/db",
            "",
            "postgresql://localhost/db",
            "postgresql://operator:secret@localhost/",
            "postgresql://operator:secret@localhost/db?host=other",
            "postgresql://operator:secret@localhost/db?sslmode=disable&sslmode=require",
        ] {
            assert!(matches!(
                connection_options(value),
                Err(Outcome::InvalidConfiguration)
            ));
        }
    }

    #[test]
    fn reconciliation_never_treats_absence_or_a_mismatched_event_as_success() {
        let user = Uuid::parse_str(USER).unwrap();
        let event = Uuid::parse_str(CORRELATION).unwrap();
        assert_eq!(
            reconciled_status(None, user, Some(event)),
            Outcome::Indeterminate
        );
        assert_eq!(
            reconciled_status(Some((Uuid::nil(), event)), user, Some(event)),
            Outcome::Indeterminate
        );
        assert_eq!(
            reconciled_status(Some((user, Uuid::new_v4())), user, Some(event)),
            Outcome::Indeterminate
        );
        assert_eq!(
            reconciled_status(Some((user, event)), user, Some(event)),
            Outcome::Committed
        );
    }

    #[test]
    fn exit_codes_preserve_the_private_owner_cli_contract() {
        for (outcome, expected) in [
            (Outcome::Committed, 0),
            (Outcome::InvalidInput, 2),
            (Outcome::InvalidConfiguration, 3),
            (Outcome::Ineligible, 4),
            (Outcome::AlreadyProvisioned, 5),
            (Outcome::CorrelationUsed, 6),
            (Outcome::DatabaseFailure, 7),
            (Outcome::Indeterminate, 8),
            (Outcome::AuthorizationUnavailable, 9),
        ] {
            assert_eq!(outcome.exit_code_value(), expected);
        }
    }
}
