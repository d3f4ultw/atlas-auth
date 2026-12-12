#[cfg(test)]
#[path = "../src/bin/api-owner-provision.rs"]
mod owner_cli_test_harness;
#[path = "support/rbac.rs"]
mod support;

use api::common::crypto::{hash_password, totp::encrypt_totp_secret, verify_password};
use api::{
    build_app,
    common::email::{DynEmailSender, Sensitive},
    config::AppConfig,
    modules::{
        auth::{
            dto::{ChangePasswordRequest, LoginRequest, RefreshRequest, TokenResponse},
            service as auth_service,
        },
        two_factor::{dto::SensitiveReauthAction, service as two_factor_service},
    },
    AppState,
};
use argon2::{
    password_hash::{PasswordHash, PasswordHasher, SaltString},
    Algorithm, Argon2, Params, Version,
};
use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{header, Method, Request, StatusCode},
    Router,
};
use serde_json::{json, Value};
use sqlx::{PgPool, Postgres, Transaction};
use std::{
    env,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
};
use tokio::process::Command;
use tower::ServiceExt;
use uuid::Uuid;

struct Database {
    setup: PgPool,
    runtime: PgPool,
    provisioner: PgPool,
}
impl Database {
    async fn connect(prefix: &str) -> Self {
        let name = format!("RBAC_TEST_OWNER_{prefix}_DATABASE_NAME");
        let setup = support::connect(
            &format!("RBAC_TEST_OWNER_{prefix}_SETUP_DATABASE_URL"),
            &name,
        )
        .await;
        let runtime = support::connect(
            &format!("RBAC_TEST_OWNER_{prefix}_RUNTIME_DATABASE_URL"),
            &name,
        )
        .await;
        let provisioner = support::connect(
            &format!("RBAC_TEST_OWNER_{prefix}_PROVISIONER_DATABASE_URL"),
            &name,
        )
        .await;
        let s: String = sqlx::query_scalar("SELECT session_user::text")
            .fetch_one(&setup)
            .await
            .unwrap();
        let r: String = sqlx::query_scalar("SELECT session_user::text")
            .fetch_one(&runtime)
            .await
            .unwrap();
        let p: String = sqlx::query_scalar("SELECT session_user::text")
            .fetch_one(&provisioner)
            .await
            .unwrap();
        assert!(s != r && s != p && r != p);
        assert_eq!(counts(&setup).await, (0, 0));
        Self {
            setup,
            runtime,
            provisioner,
        }
    }
}

async fn counts(pool: &PgPool) -> (i64, i64) {
    sqlx::query_as("SELECT (SELECT count(*) FROM public.owner_assignment), (SELECT count(*) FROM public.administrative_audit_events WHERE action='owner_provisioned' AND outcome='success')")
        .fetch_one(pool).await.unwrap()
}
type PersistedOwnerProvisioning = (
    Uuid,
    Uuid,
    Uuid,
    String,
    String,
    String,
    String,
    String,
    String,
);
async fn committed_owner_provisioning(pool: &PgPool) -> PersistedOwnerProvisioning {
    sqlx::query_as(
        "SELECT assignment.user_id, audit.event_id, audit.correlation_id, \
                audit.database_session_user, audit.actor_kind, audit.action, \
                audit.outcome, audit.before_role, audit.after_role \
         FROM public.owner_assignment assignment \
         JOIN public.administrative_audit_events audit \
           ON audit.event_id=assignment.audit_event_id",
    )
    .fetch_one(pool)
    .await
    .expect("read committed Owner assignment and audit event")
}

struct SensitiveStateSnapshot {
    account_credentials_and_factor: serde_json::Value,
    sessions: serde_json::Value,
    recovery_codes: serde_json::Value,
    pending_factors: serde_json::Value,
}

impl PartialEq for SensitiveStateSnapshot {
    fn eq(&self, other: &Self) -> bool {
        self.account_credentials_and_factor == other.account_credentials_and_factor
            && self.sessions == other.sessions
            && self.recovery_codes == other.recovery_codes
            && self.pending_factors == other.pending_factors
    }
}

async fn sensitive_state_snapshot(pool: &PgPool, user: Uuid) -> SensitiveStateSnapshot {
    let account_credentials_and_factor: serde_json::Value = sqlx::query_scalar(
        "SELECT jsonb_build_object(\
             'password_hash', password_hash, \
             'totp_secret_encrypted', totp_secret_encrypted, \
             'totp_enabled_at', totp_enabled_at, \
             'administrative_security_epoch', administrative_security_epoch) \
         FROM public.users WHERE id=$1",
    )
    .bind(user)
    .fetch_one(pool)
    .await
    .expect("read synthetic credential and factor state");
    let sessions: serde_json::Value = sqlx::query_scalar(
        "SELECT COALESCE(jsonb_agg(to_jsonb(s) ORDER BY s.id), '[]'::jsonb) \
         FROM public.sessions s WHERE s.user_id=$1",
    )
    .bind(user)
    .fetch_one(pool)
    .await
    .expect("read synthetic session state");
    let recovery_codes: serde_json::Value = sqlx::query_scalar(
        "SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY r.id), '[]'::jsonb) \
         FROM public.recovery_codes r WHERE r.user_id=$1",
    )
    .bind(user)
    .fetch_one(pool)
    .await
    .expect("read synthetic recovery-code state");
    let pending_factors: serde_json::Value = sqlx::query_scalar(
        "SELECT COALESCE(jsonb_agg(to_jsonb(p) ORDER BY p.user_id), '[]'::jsonb) \
         FROM public.two_factor_pending p WHERE p.user_id=$1",
    )
    .bind(user)
    .fetch_one(pool)
    .await
    .expect("read synthetic pending-factor state");

    SensitiveStateSnapshot {
        account_credentials_and_factor,
        sessions,
        recovery_codes,
        pending_factors,
    }
}

fn assert_sensitive_state_unchanged(
    before: &SensitiveStateSnapshot,
    after: &SensitiveStateSnapshot,
) {
    assert!(
        before == after,
        "Owner provisioning or reconciliation changed credential, session, or factor state"
    );
}
async fn fixture(pool: &PgPool, hash: Option<&str>) -> Uuid {
    let user = Uuid::new_v4();
    let secret = encrypt_totp_secret(&[7; 32], b"JBSWY3DPEHPK3PXP").unwrap();
    sqlx::query("INSERT INTO public.users (id,email,status,email_verified_at,password_hash,role,totp_enabled_at,totp_secret_encrypted) VALUES ($1,$2,'active',now(),$3,'user',now()-INTERVAL '1 hour',$4)")
        .bind(user).bind(format!("{user}@example.test")).bind(hash).bind(secret).execute(pool).await.unwrap();
    user
}
async fn add_proof(
    pool: &PgPool,
    user: Uuid,
    primary_method: Option<&str>,
    second_factor: Option<&str>,
    epoch: i64,
    primary_offset_seconds: Option<i64>,
    factor_offset_seconds: Option<i64>,
    expired_and_revoked: bool,
    created_at_offset_seconds: Option<i64>,
) {
    sqlx::query(
        "INSERT INTO public.sessions \
         (user_id,expires_at,revoked_at,primary_authentication_method, \
          primary_authentication_verified_at,second_factor_type, \
          second_factor_verified_at,administrative_security_epoch,created_at) \
         VALUES ($1, CASE WHEN $2 THEN NOW()-INTERVAL '1 day' ELSE NOW()+INTERVAL '1 hour' END, \
                 CASE WHEN $2 THEN NOW()-INTERVAL '1 day' ELSE NULL END, $3, \
                 CASE WHEN $4::bigint IS NULL THEN NULL ELSE pg_catalog.clock_timestamp() \
                     + ($4::double precision * INTERVAL '1 second') END, $5, \
                 CASE WHEN $6::bigint IS NULL THEN NULL ELSE pg_catalog.clock_timestamp() \
                     + ($6::double precision * INTERVAL '1 second') END, $7, \
                 CASE WHEN $8::bigint IS NULL THEN pg_catalog.clock_timestamp() ELSE pg_catalog.clock_timestamp() \
                     + ($8::double precision * INTERVAL '1 second') END)",
    )
    .bind(user)
    .bind(expired_and_revoked)
    .bind(primary_method)
    .bind(primary_offset_seconds)
    .bind(second_factor)
    .bind(factor_offset_seconds)
    .bind(epoch)
    .bind(created_at_offset_seconds)
    .execute(pool)
    .await
    .unwrap();
}
async fn eligible_fixture(pool: &PgPool, hash: &str) -> Uuid {
    let user = fixture(pool, Some(hash)).await;
    add_proof(
        pool,
        user,
        Some("password"),
        Some("totp"),
        0,
        Some(-30),
        Some(-10),
        false,
        None,
    )
    .await;
    user
}
async fn invoke(
    tx: &mut Transaction<'_, Postgres>,
    user: Uuid,
    correlation: Uuid,
) -> Result<Uuid, sqlx::Error> {
    sqlx::query_scalar("SELECT public.provision_owner($1,$2)")
        .bind(user)
        .bind(correlation)
        .fetch_one(&mut **tx)
        .await
}
async fn transaction_backend_pid(tx: &mut Transaction<'_, Postgres>) -> i32 {
    sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut **tx)
        .await
        .unwrap()
}
async fn set_transaction_isolation(tx: &mut Transaction<'_, Postgres>, isolation: &str) {
    let statement = match isolation {
        "READ COMMITTED" => "SET TRANSACTION ISOLATION LEVEL READ COMMITTED",
        "REPEATABLE READ" => "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ",
        "SERIALIZABLE" => "SET TRANSACTION ISOLATION LEVEL SERIALIZABLE",
        _ => panic!("unsupported test transaction isolation"),
    };
    sqlx::query(statement).execute(&mut **tx).await.unwrap();
}
fn assert_code(error: &sqlx::Error, allowed: &[&str]) {
    let code = error.as_database_error().and_then(|e| e.code());
    assert!(
        allowed
            .iter()
            .any(|expected| Some(*expected) == code.as_deref()),
        "unexpected SQLSTATE: {code:?}"
    );
}
async fn reject(pool: &PgPool, user: Uuid) {
    let mut tx = pool.begin().await.unwrap();
    let error = invoke(&mut tx, user, Uuid::new_v4()).await.unwrap_err();
    assert_code(&error, &["P1001"]);
    tx.rollback().await.unwrap();
}
async fn bounded_provisioning_result(
    mut task: tokio::task::JoinHandle<Result<Uuid, sqlx::Error>>,
    timeout_message: &'static str,
) -> Result<Uuid, sqlx::Error> {
    match tokio::time::timeout(Duration::from_secs(12), &mut task).await {
        Ok(result) => result.unwrap(),
        Err(_) => {
            task.abort();
            let _ = tokio::time::timeout(Duration::from_secs(1), &mut task).await;
            panic!("{}", timeout_message);
        }
    }
}
async fn abort_provisioning_task(task: &mut tokio::task::JoinHandle<Result<Uuid, sqlx::Error>>) {
    task.abort();
    let _ = tokio::time::timeout(Duration::from_secs(1), &mut *task).await;
}
async fn wait_for_lock_or_abort(
    db: &Database,
    pid: i32,
    blocker_pid: i32,
    task: &mut tokio::task::JoinHandle<Result<Uuid, sqlx::Error>>,
    timeout_message: &'static str,
) {
    let observation = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let waiting = match sqlx::query_scalar(
                "SELECT $2 = ANY(pg_catalog.pg_blocking_pids($1)) \
                 AND EXISTS (SELECT FROM pg_catalog.pg_locks \
                             WHERE pid=$1 AND locktype='transactionid' \
                               AND mode='ShareLock' AND NOT granted)",
            )
            .bind(pid)
            .bind(blocker_pid)
            .fetch_one(&db.setup)
            .await
            {
                Ok(waiting) => waiting,
                Err(error) => return Err(error),
            };
            if waiting {
                return Ok(true);
            }
            if task.is_finished() {
                return Ok(false);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    match observation {
        Ok(Ok(true)) => {}
        Ok(Ok(false)) => {
            abort_provisioning_task(task).await;
            panic!(
                "{}: contender finished without waiting on the expected blocker",
                timeout_message
            );
        }
        Ok(Err(error)) => {
            abort_provisioning_task(task).await;
            panic!("{}: lock observation failed: {}", timeout_message, error);
        }
        Err(_) => {
            abort_provisioning_task(task).await;
            panic!("{}", timeout_message);
        }
    }
}
async fn timeout_in_flight_provisioning(db: &Database, user: Uuid) {
    const ADVISORY_LOCK_KEY: i64 = 8_712_345_678;

    sqlx::raw_sql(
        "CREATE FUNCTION public.aa_rbac_test_owner_timeout_lock() RETURNS trigger \
         LANGUAGE plpgsql AS $$ BEGIN \
             PERFORM pg_catalog.pg_advisory_xact_lock(8712345678::bigint); \
             RETURN NEW; \
         END $$; \
         CREATE TRIGGER aa_rbac_test_owner_timeout_lock \
         BEFORE INSERT ON public.owner_assignment FOR EACH ROW \
         EXECUTE FUNCTION public.aa_rbac_test_owner_timeout_lock();",
    )
    .execute(&db.setup)
    .await
    .expect("install deterministic Owner assignment lock trigger");

    let mut lock_holder = db.setup.acquire().await.unwrap();
    sqlx::query("SELECT pg_catalog.pg_advisory_lock($1)")
        .bind(ADVISORY_LOCK_KEY)
        .execute(&mut *lock_holder)
        .await
        .expect("hold the test advisory lock");

    let mut connection = db.provisioner.acquire().await.unwrap();
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *connection)
        .await
        .unwrap();
    let correlation = Uuid::new_v4();
    let task = tokio::spawn(async move {
        use sqlx::Acquire;
        let mut tx = connection.begin().await.unwrap();
        sqlx::query("SET LOCAL lock_timeout = '0'")
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query("SET LOCAL statement_timeout = '8s'")
            .execute(&mut *tx)
            .await
            .unwrap();
        let result = invoke(&mut tx, user, correlation).await;
        tx.rollback().await.unwrap();
        result
    });

    let observation = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let waiting: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT FROM pg_catalog.pg_locks \
                 WHERE pid=$1 AND locktype='advisory' AND NOT granted)",
            )
            .bind(pid)
            .fetch_one(&db.setup)
            .await?;
            if waiting {
                return Ok::<(), sqlx::Error>(());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    let lock_observed = matches!(&observation, Ok(Ok(())));
    let unlocked_before_result = if lock_observed {
        None
    } else {
        Some(
            sqlx::query_scalar("SELECT pg_catalog.pg_advisory_unlock($1)")
                .bind(ADVISORY_LOCK_KEY)
                .fetch_one(&mut *lock_holder)
                .await
                .expect("release the test advisory lock after a missed signal"),
        )
    };

    let result = bounded_provisioning_result(
        task,
        "Owner provisioning did not finish after PostgreSQL statement timeout",
    )
    .await;
    let unlocked_after_result = if lock_observed {
        Some(
            sqlx::query_scalar("SELECT pg_catalog.pg_advisory_unlock($1)")
                .bind(ADVISORY_LOCK_KEY)
                .fetch_one(&mut *lock_holder)
                .await
                .expect("release the test advisory lock after statement timeout"),
        )
    } else {
        None
    };
    sqlx::raw_sql(
        "DROP TRIGGER aa_rbac_test_owner_timeout_lock ON public.owner_assignment; \
         DROP FUNCTION public.aa_rbac_test_owner_timeout_lock();",
    )
    .execute(&db.setup)
    .await
    .expect("remove deterministic Owner assignment lock trigger");

    let unlocked = unlocked_before_result.or(unlocked_after_result);
    assert_eq!(unlocked, Some(true), "test advisory lock was not held");
    assert_eq!(counts(&db.setup).await, (0, 0));
    let status: Option<(Uuid, Uuid)> =
        sqlx::query_as("SELECT target_user_id,event_id FROM public.owner_provisioning_status($1)")
            .bind(correlation)
            .fetch_optional(&db.provisioner)
            .await
            .expect("reconcile the timed-out correlation");
    assert_eq!(status, None, "timed-out provisioning left persisted status");
    assert!(
        lock_observed,
        "provisioner did not reach the controlled advisory lock: {observation:?}"
    );
    let error = result.expect_err("statement timeout must abort provisioning");
    assert_code(&error, &["57014"]);
}
async fn reject_unchanged(db: &Database, user: Uuid) {
    let before: serde_json::Value =
        sqlx::query_scalar("SELECT to_jsonb(u) FROM public.users u WHERE id=$1")
            .bind(user)
            .fetch_one(&db.setup)
            .await
            .unwrap();
    reject(&db.provisioner, user).await;
    let after: serde_json::Value =
        sqlx::query_scalar("SELECT to_jsonb(u) FROM public.users u WHERE id=$1")
            .bind(user)
            .fetch_one(&db.setup)
            .await
            .unwrap();
    assert_eq!(before, after, "rejected candidate data changed");
    assert_eq!(counts(&db.setup).await, (0, 0));
}
async fn rollback_success(db: &Database, user: Uuid) {
    let corr = Uuid::new_v4();
    let mut tx = db.provisioner.begin().await.unwrap();
    let event = invoke(&mut tx, user, corr).await.unwrap();
    let row: Option<(Uuid, Uuid)> =
        sqlx::query_as("SELECT target_user_id,event_id FROM public.owner_provisioning_status($1)")
            .bind(corr)
            .fetch_optional(&mut *tx)
            .await
            .unwrap();
    assert_eq!(row, Some((user, event)));
    tx.rollback().await.unwrap();
    assert_eq!(counts(&db.setup).await, (0, 0));
    let row: Option<(Uuid, Uuid)> =
        sqlx::query_as("SELECT target_user_id,event_id FROM public.owner_provisioning_status($1)")
            .bind(corr)
            .fetch_optional(&db.provisioner)
            .await
            .unwrap();
    assert!(row.is_none());
}

// Exercise the same parser, parameter conversion and hash setup as the login verifier
fn rust_accepts_hash(value: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(value) else {
        return false;
    };
    let Ok(_params) = Params::try_from(&parsed) else {
        return false;
    };
    if Algorithm::try_from(parsed.algorithm).is_err() {
        return false;
    }
    if parsed
        .version
        .is_some_and(|v| Version::try_from(v).is_err())
    {
        return false;
    }
    let Some(salt) = parsed.salt else {
        return false;
    };
    if parsed.hash.is_none() {
        return false;
    }
    let mut bytes = [0u8; 64];
    salt.decode_b64(&mut bytes)
        .is_ok_and(|decoded| decoded.len() >= 8)
}
async fn differential_hash_validation(pool: &PgPool, valid: &str) {
    let parsed = PasswordHash::new(valid).unwrap();
    let salt = parsed.salt.unwrap().as_str();
    let output = parsed.hash.unwrap().to_string();
    let minimal = |algorithm: &str, version: &str, params: &str| {
        format!("${algorithm}{version}{params}${salt}${output}")
    };
    let cases = vec![
        valid.to_string(),
        minimal("argon2id", "$v=19", "$p=1,t=2,m=19456"),
        minimal("argon2id", "", "$m=19456,t=2,p=1"),
        minimal("argon2id", "", ""),
        minimal("argon2i", "$v=16", "$m=8,t=1,p=1"),
        minimal("argon2d", "$v=19", "$m=8,t=1,p=1"),
        minimal("argon2id", "$v=19", "$m=8,m=16,t=1,p=1"),
        minimal("argon2id", "$v=19", "$m=8,t=1,p=1,keyid=YWJj,data=YWJj"),
        minimal("argon2id", "$v=19", "$m=7,t=1,p=1"),
        minimal("argon2id", "$v=19", "$m=8,t=0,p=1"),
        minimal("argon2id", "$v=19", "$m=8,t=1,p=0"),
        minimal("argon2id", "$v=19", "$m=08,t=1,p=1"),
        minimal("argon2id", "$v=42", "$m=8,t=1,p=1"),
        minimal("unknown", "$v=19", "$m=8,t=1,p=1"),
        minimal("argon2id", "$v=19", "$m=8,t=1,p=1,extra=1"),
        minimal("argon2id", "$v=19", "$m=8,t=1,p=1,keyid=!!!!"),
        format!("$argon2id$v=19$m=8,t=1,p=1$short${output}"),
        format!("$argon2id$v=19$m=8,t=1,p=1${salt}$bad"),
        format!("{valid}$trailing"),
        "invalid-phc".to_string(),
    ];
    let mut cases = cases;
    for bytes in [7usize, 8, 9, 47, 48] {
        let salt = SaltString::encode_b64(&vec![0x27; bytes])
            .unwrap()
            .to_string();
        cases.push(format!("$argon2id$v=19$m=8,t=1,p=1${salt}${output}"));
    }
    for bytes in [9usize, 10, 11, 63, 64, 65] {
        let encoded = if bytes <= 64 {
            argon2::password_hash::Output::new(&vec![0x27; bytes])
                .ok()
                .map(|v| v.to_string())
        } else {
            None
        };
        let hash = encoded.unwrap_or_else(|| "A".repeat(if bytes == 9 { 12 } else { 87 }));
        cases.push(format!("$argon2id$v=19$m=8,t=1,p=1${salt}${hash}"));
    }
    for param in [
        "keyid=",
        "data=",
        "keyid=AAAAAAAAAAA",
        "keyid=AAAAAAAAAAAA",
        "data=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "data=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "m=4294967295",
        "m=4294967296",
        "t=4294967295",
        "t=4294967296",
        "p=16777215",
        "p=16777216",
        "m=8,m=16",
        "m=16,m=8",
        "m=8,t=1,p=1,",
    ] {
        cases.push(format!(
            "$argon2id$v=19$m=8,t=1,p=1,{param}${salt}${output}"
        ));
    }
    for bad_salt in [
        "AAAAAAAAB",
        "AAAAAAAAA=",
        "AAAAAAAA-",
        "AAAAAAAA.",
        "AAAAAAAAAAAAAB",
    ] {
        cases.push(format!("$argon2id$v=19$m=8,t=1,p=1${bad_salt}${output}"));
    }
    for bad_digest in [
        "AAAAAAAAAAAAAB",
        "AAAAAAAAAAAAA=",
        "AAAAAAAAAAAAA-",
        "AAAAAAAAAAAAA.",
    ] {
        cases.push(format!("$argon2id$v=19$m=8,t=1,p=1${salt}${bad_digest}"));
    }
    for (index, case) in cases.iter().enumerate() {
        let expected = rust_accepts_hash(case);
        let actual: bool = sqlx::query_scalar("SELECT public.owner_password_hash_is_usable($1)")
            .bind(case)
            .fetch_one(pool)
            .await
            .unwrap();
        assert_eq!(
            actual, expected,
            "parser mismatch for synthetic case {index}"
        );
    }
    for algorithm in [Algorithm::Argon2d, Algorithm::Argon2i, Algorithm::Argon2id] {
        for version in [Version::V0x10, Version::V0x13] {
            let salt = SaltString::encode_b64(b"synthetic-salt").unwrap();
            let hash = Argon2::new(algorithm, version, Params::new(8, 1, 1, None).unwrap())
                .hash_password(b"synthetic-password", &salt)
                .unwrap()
                .to_string();
            assert!(rust_accepts_hash(&hash));
            assert!(verify_password("synthetic-password", &hash).unwrap());
            let actual: bool =
                sqlx::query_scalar("SELECT public.owner_password_hash_is_usable($1)")
                    .bind(hash)
                    .fetch_one(pool)
                    .await
                    .unwrap();
            assert!(actual);
        }
    }
}

async fn owner_proof_contract(db: &Database, hash: &str) {
    let absent = fixture(&db.setup, Some(hash)).await;
    reject_unchanged(db, absent).await;

    for (method, factor, epoch, primary_offset, factor_offset) in [
        (Some("google"), Some("totp"), 0, Some(-30), Some(-10)),
        (
            Some("password"),
            Some("recovery_code"),
            0,
            Some(-30),
            Some(-10),
        ),
        (Some("password"), Some("totp"), 0, Some(-10), Some(-20)),
        (Some("password"), Some("totp"), 0, Some(-30), Some(60)),
        (Some("password"), Some("totp"), 1, Some(-30), Some(-10)),
        (Some("password"), Some("totp"), 0, None, Some(-10)),
        (Some("password"), Some("totp"), 0, Some(-30), None),
    ] {
        let user = fixture(&db.setup, Some(hash)).await;
        add_proof(
            &db.setup,
            user,
            method,
            factor,
            epoch,
            primary_offset,
            factor_offset,
            false,
            None,
        )
        .await;
        reject_unchanged(db, user).await;
    }

    let historical = fixture(&db.setup, Some(hash)).await;
    add_proof(
        &db.setup,
        historical,
        Some("password"),
        Some("totp"),
        0,
        Some(-30),
        Some(-10),
        true,
        None,
    )
    .await;
    rollback_success(db, historical).await;
}

async fn totp_enrollment_timestamp_contract(db: &Database, hash: &str) {
    let future = fixture(&db.setup, Some(hash)).await;
    let updated = sqlx::query(
        "UPDATE public.users SET totp_enabled_at=clock_timestamp()+INTERVAL '1 minute' WHERE id=$1",
    )
    .bind(future)
    .execute(&db.setup)
    .await
    .unwrap();
    assert_eq!(updated.rows_affected(), 1);
    let epoch: i64 =
        sqlx::query_scalar("SELECT administrative_security_epoch FROM public.users WHERE id=$1")
            .bind(future)
            .fetch_one(&db.setup)
            .await
            .unwrap();
    assert_eq!(epoch, 1);
    add_proof(
        &db.setup,
        future,
        Some("password"),
        Some("totp"),
        epoch,
        Some(-30),
        Some(-10),
        false,
        None,
    )
    .await;
    reject_unchanged(db, future).await;

    let pre_enrollment_proof = fixture(&db.setup, Some(hash)).await;
    let updated = sqlx::query(
        "UPDATE public.users SET totp_enabled_at=clock_timestamp()-INTERVAL '30 minutes' WHERE id=$1",
    )
    .bind(pre_enrollment_proof)
    .execute(&db.setup)
    .await
    .unwrap();
    assert_eq!(updated.rows_affected(), 1);
    let epoch: i64 =
        sqlx::query_scalar("SELECT administrative_security_epoch FROM public.users WHERE id=$1")
            .bind(pre_enrollment_proof)
            .fetch_one(&db.setup)
            .await
            .unwrap();
    assert_eq!(epoch, 1);
    add_proof(
        &db.setup,
        pre_enrollment_proof,
        Some("password"),
        Some("totp"),
        epoch,
        Some(-3000),
        Some(-2400),
        false,
        Some(-2100),
    )
    .await;
    let proof_predates_enrollment: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM public.sessions proof_session \
         JOIN public.users candidate ON candidate.id=proof_session.user_id \
         WHERE proof_session.user_id=$1 \
           AND proof_session.primary_authentication_method='password' \
           AND proof_session.primary_authentication_verified_at <= proof_session.second_factor_verified_at \
           AND proof_session.second_factor_verified_at <= clock_timestamp() \
           AND proof_session.administrative_security_epoch=candidate.administrative_security_epoch \
           AND proof_session.created_at < candidate.totp_enabled_at \
           AND proof_session.created_at <= clock_timestamp())",
    )
    .bind(pre_enrollment_proof)
    .fetch_one(&db.setup)
    .await
    .unwrap();
    assert!(proof_predates_enrollment);
    reject_unchanged(db, pre_enrollment_proof).await;
}

async fn security_epoch_trigger_contract(db: &Database, hash: &str) {
    let tampered_ciphertext = eligible_fixture(&db.setup, hash).await;
    let initial_epoch: i64 =
        sqlx::query_scalar("SELECT administrative_security_epoch FROM public.users WHERE id=$1")
            .bind(tampered_ciphertext)
            .fetch_one(&db.setup)
            .await
            .unwrap();
    let updated = sqlx::query(
        "UPDATE public.users SET totp_secret_encrypted='tampered-ciphertext' WHERE id=$1",
    )
    .bind(tampered_ciphertext)
    .execute(&db.runtime)
    .await
    .unwrap();
    assert_eq!(updated.rows_affected(), 1);
    let epoch: i64 =
        sqlx::query_scalar("SELECT administrative_security_epoch FROM public.users WHERE id=$1")
            .bind(tampered_ciphertext)
            .fetch_one(&db.setup)
            .await
            .unwrap();
    assert!(
        epoch > initial_epoch,
        "ciphertext replacement must advance the epoch"
    );
    reject_unchanged(db, tampered_ciphertext).await;

    let user = eligible_fixture(&db.setup, hash).await;
    let initial_epoch: i64 =
        sqlx::query_scalar("SELECT administrative_security_epoch FROM public.users WHERE id=$1")
            .bind(user)
            .fetch_one(&db.setup)
            .await
            .unwrap();
    let replacement_hash = hash_password("synthetic-replacement-password").unwrap();
    let updated = sqlx::query(
        "UPDATE public.users SET password_hash=$2, \
             administrative_security_epoch=administrative_security_epoch+1 WHERE id=$1",
    )
    .bind(user)
    .bind(&replacement_hash)
    .execute(&db.runtime)
    .await
    .unwrap();
    assert_eq!(updated.rows_affected(), 1);
    let epoch: i64 =
        sqlx::query_scalar("SELECT administrative_security_epoch FROM public.users WHERE id=$1")
            .bind(user)
            .fetch_one(&db.setup)
            .await
            .unwrap();
    assert!(
        epoch > initial_epoch,
        "password update must advance the epoch"
    );
    reject_unchanged(db, user).await;

    let epoch_before_totp_secret_update = epoch;
    let replacement_secret = encrypt_totp_secret(&[7; 32], b"GEZDGNBVGY3TQOJQ").unwrap();
    let updated = sqlx::query(
        "UPDATE public.users SET totp_secret_encrypted=$2, \
             administrative_security_epoch=administrative_security_epoch+1 WHERE id=$1",
    )
    .bind(user)
    .bind(replacement_secret)
    .execute(&db.runtime)
    .await
    .unwrap();
    assert_eq!(updated.rows_affected(), 1);
    let epoch: i64 =
        sqlx::query_scalar("SELECT administrative_security_epoch FROM public.users WHERE id=$1")
            .bind(user)
            .fetch_one(&db.setup)
            .await
            .unwrap();
    assert!(
        epoch > epoch_before_totp_secret_update,
        "TOTP secret update must advance the epoch"
    );

    let epoch_before_totp_enrollment_update = epoch;
    let updated = sqlx::query(
        "UPDATE public.users SET totp_enabled_at=totp_enabled_at+INTERVAL '1 second', \
             administrative_security_epoch=administrative_security_epoch+1 WHERE id=$1",
    )
    .bind(user)
    .execute(&db.runtime)
    .await
    .unwrap();
    assert_eq!(updated.rows_affected(), 1);
    let epoch: i64 =
        sqlx::query_scalar("SELECT administrative_security_epoch FROM public.users WHERE id=$1")
            .bind(user)
            .fetch_one(&db.setup)
            .await
            .unwrap();
    assert!(
        epoch > epoch_before_totp_enrollment_update,
        "TOTP enrollment update must advance the epoch"
    );

    add_proof(
        &db.setup,
        user,
        Some("password"),
        Some("totp"),
        epoch,
        Some(-30),
        Some(-10),
        false,
        None,
    )
    .await;
    rollback_success(db, user).await;

    let epoch_before_reset_attempt = epoch;
    let updated =
        sqlx::query("UPDATE public.users SET administrative_security_epoch=0 WHERE id=$1")
            .bind(user)
            .execute(&db.runtime)
            .await
            .unwrap();
    assert_eq!(updated.rows_affected(), 1);
    let epoch: i64 =
        sqlx::query_scalar("SELECT administrative_security_epoch FROM public.users WHERE id=$1")
            .bind(user)
            .fetch_one(&db.setup)
            .await
            .unwrap();
    assert!(
        epoch > epoch_before_reset_attempt,
        "an epoch reset attempt must advance monotonically"
    );
    reject_unchanged(db, user).await;

    let overflow_user = fixture(&db.setup, Some(hash)).await;
    sqlx::query(
        "ALTER TABLE public.users DISABLE TRIGGER users_invalidate_administrative_security_epoch",
    )
    .execute(&db.setup)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE public.users SET administrative_security_epoch = 9223372036854775807 \
         WHERE id = $1",
    )
    .bind(overflow_user)
    .execute(&db.setup)
    .await
    .unwrap();
    sqlx::query(
        "ALTER TABLE public.users ENABLE TRIGGER users_invalidate_administrative_security_epoch",
    )
    .execute(&db.setup)
    .await
    .unwrap();

    let mut overflow_transaction = db.runtime.begin().await.unwrap();
    sqlx::query("SAVEPOINT security_epoch_overflow")
        .execute(&mut *overflow_transaction)
        .await
        .unwrap();
    let overflow_error = sqlx::query(
        "UPDATE public.users SET password_hash = 'synthetic-overflow-attempt' WHERE id = $1",
    )
    .bind(overflow_user)
    .execute(&mut *overflow_transaction)
    .await
    .expect_err("the security-epoch trigger must reject overflow");
    assert_code(&overflow_error, &["22003"]);
    sqlx::query("ROLLBACK TO SAVEPOINT security_epoch_overflow")
        .execute(&mut *overflow_transaction)
        .await
        .unwrap();
    let unchanged_after_overflow: (String, i64) = sqlx::query_as(
        "SELECT password_hash, administrative_security_epoch FROM public.users WHERE id = $1",
    )
    .bind(overflow_user)
    .fetch_one(&mut *overflow_transaction)
    .await
    .unwrap();
    assert_eq!(unchanged_after_overflow, (hash.to_owned(), i64::MAX));
    overflow_transaction.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires explicitly authorized isolated PostgreSQL identities and database"]
async fn real_isolated_security_epoch_trigger_contract() {
    let database = Database::connect("SAME").await;
    let hash = hash_password("synthetic-local-password").unwrap();
    security_epoch_trigger_contract(&database, &hash).await;
    database.provisioner.close().await;
    database.runtime.close().await;
    database.setup.close().await;
}

async fn privileges(db: &Database) {
    let owner = env::var("RBAC_TEST_OWNER_ROLE").expect("isolated owner role required");
    let migrator = env::var("RBAC_TEST_MIGRATOR_ROLE").expect("isolated migrator role required");
    let provisioner: String = sqlx::query_scalar("SELECT session_user::text")
        .fetch_one(&db.provisioner)
        .await
        .unwrap();
    assert_ne!(owner, provisioner);
    assert_ne!(owner, migrator);
    assert_ne!(migrator, provisioner);
    let task_scoped_identities = [&owner, &migrator, &provisioner].iter().all(|role| {
        role.starts_with("aa_rbac_") && role.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
    });
    let canonical_identities = owner == "atlas_auth_owner"
        && migrator == "atlas_auth_migrator"
        && provisioner == "atlas_auth_provisioner";
    assert!(
        task_scoped_identities || canonical_identities,
        "isolated roles must use task-scoped names or the complete canonical tuple"
    );
    let secure: bool = sqlx::query_scalar(
        r#"
        WITH routines AS (
            SELECT p.oid, p.proowner, p.prosecdef, p.proconfig, p.proacl
            FROM pg_catalog.pg_proc p
            WHERE p.oid IN (
                'public.owner_password_hash_is_usable(text)'::pg_catalog.regprocedure,
                'public.provision_owner(uuid,uuid)'::pg_catalog.regprocedure,
                'public.owner_provisioning_status(uuid)'::pg_catalog.regprocedure,
                'public.invalidate_administrative_security_epoch()'::pg_catalog.regprocedure
            )
        ), expected AS (
            SELECT 'public.owner_password_hash_is_usable(text)'::pg_catalog.regprocedure::oid AS routine_oid,
                   grantee_role.oid AS grantee
            FROM pg_catalog.pg_roles grantee_role WHERE grantee_role.rolname=$1
            UNION ALL
            SELECT 'public.provision_owner(uuid,uuid)'::pg_catalog.regprocedure::oid,
                   grantee_role.oid
            FROM pg_catalog.pg_roles grantee_role WHERE grantee_role.rolname=$1
            UNION ALL
            SELECT 'public.provision_owner(uuid,uuid)'::pg_catalog.regprocedure::oid,
                   grantee_role.oid
            FROM pg_catalog.pg_roles grantee_role WHERE grantee_role.rolname=$2
            UNION ALL
            SELECT 'public.provision_owner(uuid,uuid)'::pg_catalog.regprocedure::oid,
                   grantee_role.oid
            FROM pg_catalog.pg_roles grantee_role
            WHERE grantee_role.rolname='atlas_auth_provisioner'
            UNION ALL
            SELECT 'public.owner_provisioning_status(uuid)'::pg_catalog.regprocedure::oid,
                   grantee_role.oid
            FROM pg_catalog.pg_roles grantee_role WHERE grantee_role.rolname=$1
            UNION ALL
            SELECT 'public.owner_provisioning_status(uuid)'::pg_catalog.regprocedure::oid,
                   grantee_role.oid
            FROM pg_catalog.pg_roles grantee_role WHERE grantee_role.rolname=$2
            UNION ALL
            SELECT 'public.owner_provisioning_status(uuid)'::pg_catalog.regprocedure::oid,
                   grantee_role.oid
            FROM pg_catalog.pg_roles grantee_role
            WHERE grantee_role.rolname='atlas_auth_provisioner'
            UNION ALL
            SELECT 'public.invalidate_administrative_security_epoch()'::pg_catalog.regprocedure::oid,
                   grantee_role.oid
            FROM pg_catalog.pg_roles grantee_role WHERE grantee_role.rolname=$1
        ), actual AS (
            SELECT p.oid AS routine_oid, acl.grantee, acl.privilege_type, acl.is_grantable
            FROM routines p
            CROSS JOIN LATERAL pg_catalog.aclexplode(
                COALESCE(p.proacl, pg_catalog.acldefault('f', p.proowner))
            ) acl
        )
        SELECT (SELECT count(*)=4 FROM routines)
            AND EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname=$1)
            AND EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname=$2)
            AND EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname=$3)
            AND COALESCE((
                SELECT bool_and(
                    p.proowner = owner_role.oid
                    AND p.proconfig = ARRAY['search_path=pg_catalog, public, pg_temp']
                    AND ((p.oid = 'public.owner_password_hash_is_usable(text)'::pg_catalog.regprocedure
                          AND NOT p.prosecdef)
                         OR (p.oid <> 'public.owner_password_hash_is_usable(text)'::pg_catalog.regprocedure
                             AND p.prosecdef))
                )
                FROM routines p
                CROSS JOIN pg_catalog.pg_roles owner_role
                WHERE owner_role.rolname=$1
            ), FALSE)
            AND NOT EXISTS (
                SELECT FROM actual a
                WHERE a.privilege_type <> 'EXECUTE' OR a.is_grantable
                    OR NOT EXISTS (
                        SELECT FROM expected e
                        WHERE e.routine_oid=a.routine_oid AND e.grantee=a.grantee
                    )
            )
            AND NOT EXISTS (
                SELECT FROM expected e
                WHERE NOT EXISTS (
                    SELECT FROM actual a
                    WHERE a.routine_oid=e.routine_oid AND a.grantee=e.grantee
                        AND a.privilege_type='EXECUTE' AND NOT a.is_grantable
                )
            )
            AND NOT EXISTS (
                SELECT FROM pg_catalog.pg_roles provisioner_role
                CROSS JOIN pg_catalog.pg_roles owner_role
                CROSS JOIN pg_catalog.pg_roles migrator_role
                WHERE provisioner_role.rolname=$2
                    AND owner_role.rolname=$1
                    AND migrator_role.rolname=$3
                    AND (
                        pg_catalog.pg_has_role(provisioner_role.oid, owner_role.oid, 'MEMBER')
                        OR pg_catalog.pg_has_role(provisioner_role.oid, owner_role.oid, 'USAGE')
                        OR pg_catalog.pg_has_role(provisioner_role.oid, owner_role.oid, 'SET')
                        OR pg_catalog.pg_has_role(provisioner_role.oid, migrator_role.oid, 'MEMBER')
                        OR pg_catalog.pg_has_role(provisioner_role.oid, migrator_role.oid, 'USAGE')
                        OR pg_catalog.pg_has_role(provisioner_role.oid, migrator_role.oid, 'SET')
                    )
            )
            AND NOT EXISTS (
                SELECT FROM pg_catalog.pg_roles other_role
                CROSS JOIN pg_catalog.pg_roles provisioner_role
                WHERE provisioner_role.rolname='atlas_auth_provisioner'
                    AND NOT other_role.rolsuper
                    AND other_role.oid <> provisioner_role.oid
                    AND (
                        pg_catalog.pg_has_role(other_role.oid, provisioner_role.oid, 'MEMBER')
                        OR pg_catalog.pg_has_role(other_role.oid, provisioner_role.oid, 'USAGE')
                        OR pg_catalog.pg_has_role(other_role.oid, provisioner_role.oid, 'SET')
                    )
            )
            AND NOT EXISTS (
                SELECT FROM pg_catalog.pg_roles other_role
                CROSS JOIN pg_catalog.pg_roles provisioner_role
                WHERE provisioner_role.rolname=$2
                    AND NOT other_role.rolsuper
                    AND other_role.oid <> provisioner_role.oid
                    AND (
                        pg_catalog.pg_has_role(other_role.oid, provisioner_role.oid, 'MEMBER')
                        OR pg_catalog.pg_has_role(other_role.oid, provisioner_role.oid, 'USAGE')
                        OR pg_catalog.pg_has_role(other_role.oid, provisioner_role.oid, 'SET')
                    )
            )
            AND EXISTS (
                SELECT FROM pg_catalog.pg_roles WHERE rolname='atlas_auth_provisioner'
            )
            AND EXISTS (
                SELECT FROM pg_catalog.pg_roles WHERE rolname='atlas_auth_owner'
            )
            AND EXISTS (
                SELECT FROM pg_catalog.pg_roles WHERE rolname='atlas_auth_migrator'
            )
            AND NOT EXISTS (
                SELECT FROM pg_catalog.pg_roles provisioner_role
                CROSS JOIN pg_catalog.pg_roles owner_role
                CROSS JOIN pg_catalog.pg_roles migrator_role
                WHERE provisioner_role.rolname='atlas_auth_provisioner'
                    AND owner_role.rolname='atlas_auth_owner'
                    AND migrator_role.rolname='atlas_auth_migrator'
                    AND (
                        pg_catalog.pg_has_role(provisioner_role.oid, owner_role.oid, 'MEMBER')
                        OR pg_catalog.pg_has_role(provisioner_role.oid, owner_role.oid, 'USAGE')
                        OR pg_catalog.pg_has_role(provisioner_role.oid, owner_role.oid, 'SET')
                        OR pg_catalog.pg_has_role(provisioner_role.oid, migrator_role.oid, 'MEMBER')
                        OR pg_catalog.pg_has_role(provisioner_role.oid, migrator_role.oid, 'USAGE')
                        OR pg_catalog.pg_has_role(provisioner_role.oid, migrator_role.oid, 'SET')
                    )
            )
            AND NOT pg_catalog.has_table_privilege(
                (SELECT oid FROM pg_catalog.pg_roles WHERE rolname=$2),
                'public.sessions'::pg_catalog.regclass,
                'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'
            )
            AND NOT pg_catalog.has_any_column_privilege(
                (SELECT oid FROM pg_catalog.pg_roles WHERE rolname=$2),
                'public.sessions'::pg_catalog.regclass,
                'SELECT,INSERT,UPDATE,REFERENCES'
            )
            AND NOT pg_catalog.has_table_privilege(
                (SELECT oid FROM pg_catalog.pg_roles WHERE rolname='atlas_auth_provisioner'),
                'public.sessions'::pg_catalog.regclass,
                'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'
            )
            AND NOT pg_catalog.has_any_column_privilege(
                (SELECT oid FROM pg_catalog.pg_roles WHERE rolname='atlas_auth_provisioner'),
                'public.sessions'::pg_catalog.regclass,
                'SELECT,INSERT,UPDATE,REFERENCES'
            )
        "#,
    )
    .bind(&owner)
    .bind(&provisioner)
    .bind(&migrator)
    .fetch_one(&db.setup)
    .await
    .unwrap();
    assert!(secure);
    let mut tx = db.runtime.begin().await.unwrap();
    for sql in [
        "SELECT public.provision_owner(gen_random_uuid(),gen_random_uuid())",
        "SELECT * FROM public.owner_provisioning_status(gen_random_uuid())",
        "SELECT public.owner_password_hash_is_usable('x')",
        "SELECT public.invalidate_administrative_security_epoch()",
    ] {
        support::rejected(&mut tx, sql, "42501").await;
    }
    tx.rollback().await.unwrap();
    let mut tx = db.provisioner.begin().await.unwrap();
    for sql in [
        "SELECT * FROM public.users",
        "SELECT * FROM public.oauth_accounts",
        "SELECT primary_authentication_method,primary_authentication_verified_at,second_factor_type,second_factor_verified_at,administrative_security_epoch FROM public.sessions",
        "INSERT INTO public.sessions(user_id,expires_at,primary_authentication_method,primary_authentication_verified_at,second_factor_type,second_factor_verified_at,administrative_security_epoch) VALUES(gen_random_uuid(),NOW()+INTERVAL '1 hour','password',NOW(),'totp',NOW(),0)",
        "UPDATE public.sessions SET second_factor_verified_at=clock_timestamp() WHERE false",
        "DELETE FROM public.sessions WHERE false",
        "TRUNCATE public.sessions",
        "SELECT * FROM public.administrative_audit_events",
        "SELECT * FROM public.owner_assignment",
        "INSERT INTO public.owner_assignment(user_id,audit_event_id) VALUES(gen_random_uuid(),gen_random_uuid())",
        "UPDATE public.users SET status='disabled'",
        "SELECT public.owner_password_hash_is_usable('x')",
        "SELECT public.invalidate_administrative_security_epoch()",
    ] {
        support::rejected(&mut tx, sql, "42501").await;
    }
    tx.rollback().await.unwrap();
}
async fn inject_fault(db: &Database, user: Uuid, table: &str, code: &str) {
    let sql = format!("CREATE FUNCTION public.aa_rbac_test_fault() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'isolated fault' USING ERRCODE='{code}'; END $$; CREATE TRIGGER aa_rbac_test_fault BEFORE INSERT ON public.{table} FOR EACH ROW EXECUTE FUNCTION public.aa_rbac_test_fault();");
    sqlx::raw_sql(&sql).execute(&db.setup).await.unwrap();
    let mut tx = db.provisioner.begin().await.unwrap();
    let error = invoke(&mut tx, user, Uuid::new_v4()).await.unwrap_err();
    assert_code(&error, &[code]);
    tx.rollback().await.unwrap();
    assert_eq!(counts(&db.setup).await, (0, 0));
    sqlx::raw_sql(&format!("DROP TRIGGER aa_rbac_test_fault ON public.{table}; DROP FUNCTION public.aa_rbac_test_fault();")).execute(&db.setup).await.unwrap();
}
async fn status_change_race(db: &Database, user: Uuid) {
    let mut change = db.setup.begin().await.unwrap();
    let updated = sqlx::query("UPDATE public.users SET status='disabled' WHERE id=$1")
        .bind(user)
        .execute(&mut *change)
        .await
        .unwrap();
    assert_eq!(updated.rows_affected(), 1);
    let blocker_pid = transaction_backend_pid(&mut change).await;
    let mut connection = db.provisioner.acquire().await.unwrap();
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *connection)
        .await
        .unwrap();
    let mut task = tokio::spawn(async move {
        use sqlx::Acquire;
        let mut tx = connection.begin().await.unwrap();
        let result = invoke(&mut tx, user, Uuid::new_v4()).await;
        tx.rollback().await.unwrap();
        result
    });
    wait_for_lock_or_abort(
        db,
        pid,
        blocker_pid,
        &mut task,
        "provisioning did not reach database lock",
    )
    .await;
    change.commit().await.unwrap();
    let error = bounded_provisioning_result(
        task,
        "provisioning did not finish after the status update committed",
    )
    .await
    .unwrap_err();
    assert_code(&error, &["P1001"]);
    let status: String = sqlx::query_scalar("SELECT status::text FROM public.users WHERE id=$1")
        .bind(user)
        .fetch_one(&db.setup)
        .await
        .unwrap();
    assert_eq!(status, "disabled");
    assert_eq!(counts(&db.setup).await, (0, 0));
}
async fn role_change_race(db: &Database, user: Uuid) {
    let mut change = db.setup.begin().await.unwrap();
    let updated = sqlx::query("UPDATE public.users SET role='admin' WHERE id=$1")
        .bind(user)
        .execute(&mut *change)
        .await
        .unwrap();
    assert_eq!(updated.rows_affected(), 1);
    let blocker_pid = transaction_backend_pid(&mut change).await;
    let mut connection = db.provisioner.acquire().await.unwrap();
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *connection)
        .await
        .unwrap();
    let mut task = tokio::spawn(async move {
        use sqlx::Acquire;
        let mut tx = connection.begin().await.unwrap();
        let result = invoke(&mut tx, user, Uuid::new_v4()).await;
        tx.rollback().await.unwrap();
        result
    });
    wait_for_lock_or_abort(
        db,
        pid,
        blocker_pid,
        &mut task,
        "provisioning did not wait for the candidate role lock",
    )
    .await;
    change.commit().await.unwrap();
    let error = bounded_provisioning_result(
        task,
        "provisioning did not finish after the candidate role change committed",
    )
    .await
    .unwrap_err();
    assert_code(&error, &["P1001"]);
    let role: String = sqlx::query_scalar("SELECT role::text FROM public.users WHERE id=$1")
        .bind(user)
        .fetch_one(&db.setup)
        .await
        .unwrap();
    assert_eq!(role, "admin");
    assert_eq!(counts(&db.setup).await, (0, 0));
}
async fn password_change_race(db: &Database, user: Uuid, replacement_hash: &str) {
    let mut change = db.setup.begin().await.unwrap();
    let updated = sqlx::query(
        "UPDATE public.users SET password_hash=$2, \
             administrative_security_epoch=administrative_security_epoch+1 WHERE id=$1",
    )
    .bind(user)
    .bind(replacement_hash)
    .execute(&mut *change)
    .await
    .unwrap();
    assert_eq!(updated.rows_affected(), 1);
    let blocker_pid = transaction_backend_pid(&mut change).await;
    let mut connection = db.provisioner.acquire().await.unwrap();
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *connection)
        .await
        .unwrap();
    let mut task = tokio::spawn(async move {
        use sqlx::Acquire;
        let mut tx = connection.begin().await.unwrap();
        let result = invoke(&mut tx, user, Uuid::new_v4()).await;
        tx.rollback().await.unwrap();
        result
    });
    wait_for_lock_or_abort(
        db,
        pid,
        blocker_pid,
        &mut task,
        "provisioning did not wait for the password credential lock",
    )
    .await;
    change.commit().await.unwrap();
    let error = bounded_provisioning_result(
        task,
        "provisioning did not finish after the password credential change committed",
    )
    .await
    .unwrap_err();
    assert_code(&error, &["P1001"]);
    let state: (String, i64) = sqlx::query_as(
        "SELECT password_hash,administrative_security_epoch FROM public.users WHERE id=$1",
    )
    .bind(user)
    .fetch_one(&db.setup)
    .await
    .unwrap();
    assert_eq!(state, (replacement_hash.to_string(), 1));
    assert_eq!(counts(&db.setup).await, (0, 0));
}
async fn google_link_addition_race(db: &Database, user: Uuid) {
    let mut change = db.setup.begin().await.unwrap();
    let inserted = sqlx::query(
        "INSERT INTO public.oauth_accounts \
         (user_id,provider,provider_account_id,provider_email_verified) \
         VALUES ($1,'google',$2,true)",
    )
    .bind(user)
    .bind(Uuid::new_v4().to_string())
    .execute(&mut *change)
    .await
    .unwrap();
    assert_eq!(inserted.rows_affected(), 1);
    let blocker_pid = transaction_backend_pid(&mut change).await;
    let mut connection = db.provisioner.acquire().await.unwrap();
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *connection)
        .await
        .unwrap();
    let mut task = tokio::spawn(async move {
        use sqlx::Acquire;
        let mut tx = connection.begin().await.unwrap();
        let result = invoke(&mut tx, user, Uuid::new_v4()).await;
        tx.rollback().await.unwrap();
        result
    });
    wait_for_lock_or_abort(
        db,
        pid,
        blocker_pid,
        &mut task,
        "provisioning did not wait for the concurrent Google link insert",
    )
    .await;
    change.commit().await.unwrap();
    bounded_provisioning_result(
        task,
        "provisioning did not finish after the Google link committed",
    )
    .await
    .unwrap();
    let proof_precedes_link: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM public.sessions proof_session \
         WHERE proof_session.user_id=$1 \
           AND proof_session.primary_authentication_method='password' \
           AND proof_session.created_at <= clock_timestamp() \
           AND proof_session.created_at < ( \
               SELECT min(link.created_at) FROM public.oauth_accounts link \
               WHERE link.user_id=$1 AND link.provider='google'))",
    )
    .bind(user)
    .fetch_one(&db.setup)
    .await
    .unwrap();
    assert!(proof_precedes_link);
    assert_eq!(counts(&db.setup).await, (0, 0));
}
async fn totp_disable_race(db: &Database, user: Uuid) {
    let mut change = db.setup.begin().await.unwrap();
    let updated = sqlx::query(
        "UPDATE public.users SET totp_enabled_at=NULL, totp_secret_encrypted=NULL WHERE id=$1",
    )
    .bind(user)
    .execute(&mut *change)
    .await
    .unwrap();
    let blocker_pid = transaction_backend_pid(&mut change).await;
    let mut connection = db.provisioner.acquire().await.unwrap();
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *connection)
        .await
        .unwrap();
    assert_eq!(updated.rows_affected(), 1);
    let mut task = tokio::spawn(async move {
        use sqlx::Acquire;
        let mut tx = connection.begin().await.unwrap();
        let result = invoke(&mut tx, user, Uuid::new_v4()).await;
        tx.rollback().await.unwrap();
        result
    });
    wait_for_lock_or_abort(
        db,
        pid,
        blocker_pid,
        &mut task,
        "provisioning did not wait for the candidate TOTP lock",
    )
    .await;
    change.commit().await.unwrap();
    let error = bounded_provisioning_result(
        task,
        "provisioning did not finish after the candidate TOTP change committed",
    )
    .await
    .unwrap_err();
    assert_code(&error, &["P1001"]);
    let disabled: bool = sqlx::query_scalar(
        "SELECT totp_enabled_at IS NULL AND totp_secret_encrypted IS NULL FROM public.users WHERE id=$1",
    )
    .bind(user)
    .fetch_one(&db.setup)
    .await
    .unwrap();
    assert!(disabled);
    assert_eq!(counts(&db.setup).await, (0, 0));
}
async fn committed_race(db: &Database, users: [Uuid; 2]) {
    let mut winner = db.provisioner.begin().await.unwrap();
    set_transaction_isolation(&mut winner, "READ COMMITTED").await;
    let blocker_pid = transaction_backend_pid(&mut winner).await;
    let corr = Uuid::new_v4();
    let event = invoke(&mut winner, users[0], corr).await.unwrap();
    let mut connection = db.provisioner.acquire().await.unwrap();
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *connection)
        .await
        .unwrap();
    let second = users[1];
    let mut loser = tokio::spawn(async move {
        use sqlx::Acquire;
        let mut tx = connection.begin().await.unwrap();
        let result = invoke(&mut tx, second, Uuid::new_v4()).await;
        tx.rollback().await.unwrap();
        result
    });
    wait_for_lock_or_abort(
        db,
        pid,
        blocker_pid,
        &mut loser,
        "competing provisioner did not wait for the first transaction",
    )
    .await;
    winner.commit().await.unwrap();
    let error = bounded_provisioning_result(
        loser,
        "competing provisioner did not finish after the winner committed",
    )
    .await
    .unwrap_err();
    assert_code(&error, &["P1002"]);
    assert_eq!(counts(&db.setup).await, (1, 1));
    let user = users[0];
    let saved: (Uuid,Uuid,Uuid,String,String,String,String) = sqlx::query_as("SELECT o.user_id,a.correlation_id,a.event_id,a.database_session_user,a.before_role,a.after_role,a.action FROM public.owner_assignment o JOIN public.administrative_audit_events a ON a.event_id=o.audit_event_id").fetch_one(&db.setup).await.unwrap();
    let actor: String = sqlx::query_scalar("SELECT session_user::text")
        .fetch_one(&db.provisioner)
        .await
        .unwrap();
    assert_eq!(
        saved,
        (
            user,
            corr,
            event,
            actor,
            "user".into(),
            "owner".into(),
            "owner_provisioned".into()
        )
    );
    let status: Option<(Uuid, Uuid)> =
        sqlx::query_as("SELECT target_user_id,event_id FROM public.owner_provisioning_status($1)")
            .bind(corr)
            .fetch_optional(&db.provisioner)
            .await
            .unwrap();
    assert_eq!(status, Some((user, event)));
    let mut tx = db.provisioner.begin().await.unwrap();
    let error = invoke(&mut tx, user, Uuid::new_v4()).await.unwrap_err();
    assert_code(&error, &["P1002"]);
    tx.rollback().await.unwrap();
    let mut tx = db.provisioner.begin().await.unwrap();
    let error = invoke(&mut tx, user, corr).await.unwrap_err();
    assert_code(&error, &["P1003"]);
    tx.rollback().await.unwrap();
    assert_eq!(counts(&db.setup).await, (1, 1));
    let mut down = db.setup.begin().await.unwrap();
    let error = sqlx::raw_sql(include_str!(
        "../migrations/20261203000001_owner_provisioning.down.sql"
    ))
    .execute(&mut *down)
    .await
    .unwrap_err();
    assert_code(&error, &["55000"]);
    down.rollback().await.unwrap();
    assert_eq!(counts(&db.setup).await, (1, 1));
}

async fn assert_private_owner_cli_rejection(
    prefix: &str,
    user: Uuid,
    correlation: Uuid,
    exit_code: i32,
    message: &str,
) {
    let provisioner_url = env::var(format!("RBAC_TEST_OWNER_{prefix}_PROVISIONER_DATABASE_URL"))
        .expect("isolated private provisioner URL required");
    let output = run_private_owner_cli(user, correlation, &provisioner_url, false).await;
    assert_eq!(output.status.code(), Some(exit_code));
    assert!(output.stdout.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        format!("{message}; correlation {correlation}\n")
    );
}

async fn assert_owner_cli_replay_classification(
    prefix: &str,
    owner: Uuid,
    other_candidate: Uuid,
    correlation: Uuid,
) {
    for candidate in [owner, other_candidate] {
        assert_private_owner_cli_rejection(
            prefix,
            candidate,
            correlation,
            6,
            "Correlation has already been used",
        )
        .await;
        assert_private_owner_cli_rejection(
            prefix,
            candidate,
            Uuid::new_v4(),
            5,
            "An owner has already been provisioned",
        )
        .await;
    }
}

async fn concurrent_operation_outcome_case(
    db: &Database,
    prefix: &str,
    users: [Uuid; 2],
    same_candidate: bool,
    same_correlation: bool,
    winner_commits: bool,
) {
    let before = [
        sensitive_state_snapshot(&db.setup, users[0]).await,
        sensitive_state_snapshot(&db.setup, users[1]).await,
    ];
    let winner_correlation = Uuid::new_v4();
    let contender_correlation = if same_correlation {
        winner_correlation
    } else {
        Uuid::new_v4()
    };
    let contender_user = if same_candidate { users[0] } else { users[1] };

    let mut winner = db.provisioner.begin().await.unwrap();
    set_transaction_isolation(&mut winner, "READ COMMITTED").await;
    let winner_pid = transaction_backend_pid(&mut winner).await;
    let winner_event = invoke(&mut winner, users[0], winner_correlation)
        .await
        .unwrap();
    assert!(!winner_event.is_nil());
    assert_eq!(counts(&db.setup).await, (0, 0));

    let mut connection = db.provisioner.acquire().await.unwrap();
    let contender_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *connection)
        .await
        .unwrap();
    let mut contender = tokio::spawn(async move {
        use sqlx::Acquire;
        let mut transaction = connection.begin().await.unwrap();
        set_transaction_isolation(&mut transaction, "READ COMMITTED").await;
        let result = invoke(&mut transaction, contender_user, contender_correlation).await;
        match result {
            Ok(event) => {
                transaction.commit().await.unwrap();
                Ok(event)
            }
            Err(error) => {
                transaction.rollback().await.unwrap();
                Err(error)
            }
        }
    });
    wait_for_lock_or_abort(
        db,
        contender_pid,
        winner_pid,
        &mut contender,
        "contender did not wait on the Owner winner transaction",
    )
    .await;

    let contender_event = if winner_commits {
        winner.commit().await.unwrap();
        let error = bounded_provisioning_result(
            contender,
            "contender did not finish after the Owner winner committed",
        )
        .await
        .unwrap_err();
        assert_code(&error, &[if same_correlation { "P1003" } else { "P1002" }]);
        None
    } else {
        winner.rollback().await.unwrap();
        let event = bounded_provisioning_result(
            contender,
            "contender did not finish after the Owner winner rolled back",
        )
        .await
        .unwrap();
        assert!(!event.is_nil());
        Some(event)
    };

    let expected_owner = if winner_commits {
        users[0]
    } else {
        contender_user
    };
    let expected_correlation = if winner_commits {
        winner_correlation
    } else {
        contender_correlation
    };
    let expected_event = if winner_commits {
        winner_event
    } else {
        contender_event.expect("the contender must commit after winner rollback")
    };
    assert_eq!(counts(&db.setup).await, (1, 1));
    let assignment = committed_owner_provisioning(&db.setup).await;
    assert_eq!(
        (
            assignment.0,
            assignment.1,
            assignment.2,
            assignment.4.as_str(),
            assignment.5.as_str(),
            assignment.6.as_str(),
            assignment.7.as_str(),
            assignment.8.as_str(),
        ),
        (
            expected_owner,
            expected_event,
            expected_correlation,
            "private_provisioner",
            "owner_provisioned",
            "success",
            "user",
            "owner",
        )
    );
    let audit_shape: (i64, bool, bool, bool, bool) = sqlx::query_as(
        "SELECT count(*), \
                COALESCE(bool_and(audit.target_user_id = assignment.user_id), FALSE), \
                COALESCE(bool_and(audit.actor_user_id IS NULL), FALSE), \
                COALESCE(bool_and(audit.actor_session_id IS NULL), FALSE), \
                COALESCE(bool_and(audit.reason = 'owner_provisioning'), FALSE) \
         FROM public.owner_assignment assignment \
         JOIN public.administrative_audit_events audit \
           ON audit.event_id = assignment.audit_event_id \
         WHERE audit.action = 'owner_provisioned' AND audit.outcome = 'success'",
    )
    .fetch_one(&db.setup)
    .await
    .unwrap();
    assert_eq!(audit_shape, (1, true, true, true, true));
    let provisioner: String = sqlx::query_scalar("SELECT session_user::text")
        .fetch_one(&db.provisioner)
        .await
        .unwrap();
    assert_eq!(assignment.3, provisioner);

    let winner_event_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM public.administrative_audit_events WHERE event_id=$1",
    )
    .bind(winner_event)
    .fetch_one(&db.setup)
    .await
    .unwrap();
    assert_eq!(winner_event_count, if winner_commits { 1 } else { 0 });
    let contender_correlation_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM public.administrative_audit_events \
         WHERE correlation_id=$1 AND action='owner_provisioned' AND outcome='success'",
    )
    .bind(contender_correlation)
    .fetch_one(&db.setup)
    .await
    .unwrap();
    assert_eq!(
        contender_correlation_count,
        if expected_correlation == contender_correlation {
            1
        } else {
            0
        }
    );
    let status: Option<(Uuid, Uuid)> =
        sqlx::query_as("SELECT target_user_id,event_id FROM public.owner_provisioning_status($1)")
            .bind(winner_correlation)
            .fetch_optional(&db.provisioner)
            .await
            .unwrap();
    let expected_winner_status = if winner_commits {
        Some((users[0], winner_event))
    } else if contender_correlation == winner_correlation {
        Some((contender_user, expected_event))
    } else {
        None
    };
    assert_eq!(status, expected_winner_status);

    for user in users {
        let role: String = sqlx::query_scalar("SELECT role::text FROM public.users WHERE id=$1")
            .bind(user)
            .fetch_one(&db.setup)
            .await
            .unwrap();
        assert_eq!(role, "user");
    }
    let after = [
        sensitive_state_snapshot(&db.setup, users[0]).await,
        sensitive_state_snapshot(&db.setup, users[1]).await,
    ];
    for (before, after) in before.iter().zip(after.iter()) {
        assert_sensitive_state_unchanged(before, after);
    }

    let other_candidate = if expected_owner == users[0] {
        users[1]
    } else {
        users[0]
    };
    assert_owner_cli_replay_classification(
        prefix,
        expected_owner,
        other_candidate,
        expected_correlation,
    )
    .await;
    assert_eq!(counts(&db.setup).await, (1, 1));
}

async fn fixed_snapshot_owner_conflict(
    db: &Database,
    password_hash: &str,
    isolation: &'static str,
) {
    let winner_user = eligible_fixture(&db.setup, password_hash).await;
    let contender_user = eligible_fixture(&db.setup, password_hash).await;
    let winner_correlation = Uuid::new_v4();
    let contender_correlation = Uuid::new_v4();
    let mut winner = db.provisioner.begin().await.unwrap();
    set_transaction_isolation(&mut winner, "READ COMMITTED").await;
    let winner_pid = transaction_backend_pid(&mut winner).await;
    let winner_event = invoke(&mut winner, winner_user, winner_correlation)
        .await
        .unwrap();

    let mut connection = db.provisioner.acquire().await.unwrap();
    let contender_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *connection)
        .await
        .unwrap();
    let mut contender = tokio::spawn(async move {
        use sqlx::Acquire;
        let mut transaction = connection.begin().await.unwrap();
        set_transaction_isolation(&mut transaction, isolation).await;
        let visible_status: i64 =
            sqlx::query_scalar("SELECT count(*) FROM public.owner_provisioning_status($1)")
                .bind(winner_correlation)
                .fetch_one(&mut *transaction)
                .await
                .unwrap();
        assert_eq!(visible_status, 0);
        let result = invoke(&mut transaction, contender_user, contender_correlation).await;
        transaction.rollback().await.unwrap();
        result
    });
    wait_for_lock_or_abort(
        db,
        contender_pid,
        winner_pid,
        &mut contender,
        "fixed-snapshot contender did not wait on the Owner winner transaction",
    )
    .await;
    winner.commit().await.unwrap();
    let error = bounded_provisioning_result(
        contender,
        "fixed-snapshot contender did not finish after the Owner winner committed",
    )
    .await
    .unwrap_err();
    assert_code(&error, &["40001"]);
    assert_eq!(counts(&db.setup).await, (1, 1));
    let assignment = committed_owner_provisioning(&db.setup).await;
    assert_eq!(assignment.0, winner_user);
    assert_eq!(assignment.1, winner_event);
    assert_eq!(assignment.2, winner_correlation);
    let losing_audits: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM public.administrative_audit_events WHERE correlation_id=$1",
    )
    .bind(contender_correlation)
    .fetch_one(&db.setup)
    .await
    .unwrap();
    assert_eq!(losing_audits, 0);
}

#[tokio::test]
#[ignore = "requires explicitly authorized isolated PostgreSQL 19 databases and identities"]
async fn real_owner_provisioning_concurrent_operation_outcomes() {
    let password_hash = hash_password("synthetic-owner-concurrency-password").unwrap();
    let matrix = [
        (true, true, true),
        (true, true, false),
        (true, false, true),
        (true, false, false),
        (false, true, true),
        (false, true, false),
        (false, false, true),
        (false, false, false),
    ];
    for (index, (same_candidate, same_correlation, winner_commits)) in
        matrix.into_iter().enumerate()
    {
        let prefix = format!("CONCURRENT_{:02}", index + 1);
        let db = Database::connect(&prefix).await;
        let users = [
            eligible_fixture(&db.setup, &password_hash).await,
            eligible_fixture(&db.setup, &password_hash).await,
        ];
        concurrent_operation_outcome_case(
            &db,
            &prefix,
            users,
            same_candidate,
            same_correlation,
            winner_commits,
        )
        .await;
    }

    for (prefix, isolation) in [
        ("FIXED_RR", "REPEATABLE READ"),
        ("FIXED_SERIALIZABLE", "SERIALIZABLE"),
    ] {
        let db = Database::connect(prefix).await;
        fixed_snapshot_owner_conflict(&db, &password_hash, isolation).await;
    }

    let db = Database::connect("OUTCOME_INELIGIBLE").await;
    let candidate = fixture(&db.setup, Some(&password_hash)).await;
    let before = sensitive_state_snapshot(&db.setup, candidate).await;
    let correlation = Uuid::new_v4();
    assert_private_owner_cli_rejection(
        "OUTCOME_INELIGIBLE",
        candidate,
        correlation,
        4,
        "Candidate is not eligible for owner provisioning",
    )
    .await;
    assert_eq!(counts(&db.setup).await, (0, 0));
    let after = sensitive_state_snapshot(&db.setup, candidate).await;
    assert_sensitive_state_unchanged(&before, &after);
}

#[tokio::test]
#[ignore = "requires explicitly authorized isolated PostgreSQL 19 databases and identities"]
async fn real_private_owner_cli_rejects_sessions_and_maintain_access() {
    let cases = [
        (
            "CLI_SESSIONS",
            "SELECT",
            "GRANT SELECT ON public.sessions TO atlas_auth_provisioner",
        ),
        (
            "CLI_MAINTAIN",
            "MAINTAIN",
            "GRANT MAINTAIN ON TABLE public.sessions TO atlas_auth_provisioner",
        ),
    ];
    for (prefix, privilege, grant) in cases {
        let db = Database::connect(prefix).await;
        sqlx::raw_sql(grant).execute(&db.setup).await.unwrap();
        let present: bool = sqlx::query_scalar(
            "SELECT has_table_privilege('atlas_auth_provisioner', 'public.sessions', $1)",
        )
        .bind(privilege)
        .fetch_one(&db.setup)
        .await
        .unwrap();
        assert!(present);

        let candidate = fixture(&db.setup, None).await;
        let before = sensitive_state_snapshot(&db.setup, candidate).await;
        let correlation = Uuid::new_v4();
        assert_private_owner_cli_rejection(
            prefix,
            candidate,
            correlation,
            9,
            "Provisioner authorization is unavailable",
        )
        .await;
        assert_eq!(counts(&db.setup).await, (0, 0));
        let after = sensitive_state_snapshot(&db.setup, candidate).await;
        assert_sensitive_state_unchanged(&before, &after);
    }
}

#[tokio::test]
#[ignore = "requires explicitly authorized isolated PostgreSQL identities and database"]
async fn real_isolated_provisioning_contract() {
    let same = Database::connect("SAME").await;
    let different = Database::connect("DIFFERENT").await;
    let google_db = Database::connect("GOOGLE").await;
    let a: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(&same.setup)
        .await
        .unwrap();
    let b: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(&different.setup)
        .await
        .unwrap();
    let c: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(&google_db.setup)
        .await
        .unwrap();
    assert_ne!(a, b);
    assert_ne!(a, c);
    assert_ne!(b, c);
    privileges(&same).await;
    let hash = hash_password("synthetic-local-password").unwrap();
    differential_hash_validation(&same.setup, &hash).await;
    owner_proof_contract(&same, &hash).await;
    totp_enrollment_timestamp_contract(&same, &hash).await;
    security_epoch_trigger_contract(&same, &hash).await;
    let local = eligible_fixture(&same.setup, &hash).await;
    let google = fixture(&same.setup, None).await;
    sqlx::query("INSERT INTO public.oauth_accounts(user_id,provider,provider_account_id,provider_email_verified) VALUES($1,'google',$2,true)")
        .bind(google).bind(Uuid::new_v4().to_string()).execute(&same.setup).await.unwrap();
    rollback_success(&same, local).await;
    reject_unchanged(&same, google).await;
    let local_with_verified_google = eligible_fixture(&same.setup, &hash).await;
    sqlx::query("INSERT INTO public.oauth_accounts(user_id,provider,provider_account_id,provider_email_verified) VALUES($1,'google',$2,true)")
        .bind(local_with_verified_google).bind(Uuid::new_v4().to_string()).execute(&same.setup).await.unwrap();
    let local_proof_precedes_link: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM public.sessions proof_session \
         WHERE proof_session.user_id=$1 AND proof_session.primary_authentication_method='password' \
           AND proof_session.created_at <= clock_timestamp() \
           AND proof_session.created_at < ( \
               SELECT min(link.created_at) FROM public.oauth_accounts link \
               WHERE link.user_id=$1 AND link.provider='google'))",
    )
    .bind(local_with_verified_google)
    .fetch_one(&same.setup)
    .await
    .unwrap();
    assert!(local_proof_precedes_link);
    rollback_success(&same, local_with_verified_google).await;
    let google_linked_first = fixture(&same.setup, Some(&hash)).await;
    sqlx::query("INSERT INTO public.oauth_accounts(user_id,provider,provider_account_id,provider_email_verified,created_at) VALUES($1,'google',$2,true,clock_timestamp()-INTERVAL '10 minutes')")
        .bind(google_linked_first).bind(Uuid::new_v4().to_string()).execute(&same.setup).await.unwrap();
    sqlx::query("INSERT INTO public.oauth_accounts(user_id,provider,provider_account_id,provider_email_verified,created_at) VALUES($1,'google',$2,true,clock_timestamp()-INTERVAL '5 minutes')")
        .bind(google_linked_first).bind(Uuid::new_v4().to_string()).execute(&same.setup).await.unwrap();
    add_proof(
        &same.setup,
        google_linked_first,
        Some("password"),
        Some("totp"),
        0,
        Some(-420),
        Some(-410),
        false,
        Some(-400),
    )
    .await;
    let only_proof_follows_link: bool = sqlx::query_scalar(
        "SELECT NOT EXISTS (SELECT FROM public.sessions proof_session \
         WHERE proof_session.user_id=$1 AND proof_session.primary_authentication_method='password' \
           AND proof_session.created_at <= clock_timestamp() \
           AND proof_session.created_at < ( \
               SELECT min(link.created_at) FROM public.oauth_accounts link \
               WHERE link.user_id=$1 AND link.provider='google'))",
    )
    .bind(google_linked_first)
    .fetch_one(&same.setup)
    .await
    .unwrap();
    assert!(only_proof_follows_link);
    let proof_precedes_later_link: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM public.sessions proof_session \
         WHERE proof_session.user_id=$1 AND proof_session.primary_authentication_method='password' \
           AND proof_session.created_at <= clock_timestamp() \
           AND proof_session.created_at < ( \
               SELECT max(link.created_at) FROM public.oauth_accounts link \
               WHERE link.user_id=$1 AND link.provider='google'))",
    )
    .bind(google_linked_first)
    .fetch_one(&same.setup)
    .await
    .unwrap();
    assert!(proof_precedes_later_link);
    reject_unchanged(&same, google_linked_first).await;
    let invalid_hash_with_verified_google = fixture(&same.setup, Some("invalid-phc")).await;
    add_proof(
        &same.setup,
        invalid_hash_with_verified_google,
        Some("password"),
        Some("totp"),
        0,
        Some(-30),
        Some(-10),
        false,
        None,
    )
    .await;
    sqlx::query("INSERT INTO public.oauth_accounts(user_id,provider,provider_account_id,provider_email_verified) VALUES($1,'google',$2,true)")
        .bind(invalid_hash_with_verified_google).bind(Uuid::new_v4().to_string()).execute(&same.setup).await.unwrap();
    reject_unchanged(&same, invalid_hash_with_verified_google).await;
    for unverified_flag in [None, Some(false)] {
        let candidate = fixture(&same.setup, None).await;
        sqlx::query("INSERT INTO public.oauth_accounts(user_id,provider,provider_account_id,provider_email_verified) VALUES($1,'google',$2,$3)")
            .bind(candidate).bind(Uuid::new_v4().to_string()).bind(unverified_flag).execute(&same.setup).await.unwrap();
        reject_unchanged(&same, candidate).await;
    }
    for unverified_flag in [None, Some(false)] {
        let candidate = eligible_fixture(&same.setup, &hash).await;
        sqlx::query("INSERT INTO public.oauth_accounts(user_id,provider,provider_account_id,provider_email_verified) VALUES($1,'google',$2,$3)")
            .bind(candidate).bind(Uuid::new_v4().to_string()).bind(unverified_flag).execute(&same.setup).await.unwrap();
        rollback_success(&same, candidate).await;
    }
    reject(&same.provisioner, Uuid::new_v4()).await;
    for mutation in [
        "status='disabled'",
        "status='suspended'",
        "email_verified_at=NULL",
        "role='admin'",
        "role='support'",
        "totp_enabled_at=NULL",
        "totp_secret_encrypted=NULL",
        "totp_secret_encrypted=''",
        "password_hash=NULL",
        "password_hash='invalid-phc'",
    ] {
        let user = eligible_fixture(&same.setup, &hash).await;
        sqlx::query(&format!("UPDATE public.users SET {mutation} WHERE id=$1"))
            .bind(user)
            .execute(&same.setup)
            .await
            .unwrap();
        let before: serde_json::Value =
            sqlx::query_scalar("SELECT to_jsonb(u) FROM public.users u WHERE id=$1")
                .bind(user)
                .fetch_one(&same.setup)
                .await
                .unwrap();
        reject(&same.provisioner, user).await;
        let after: serde_json::Value =
            sqlx::query_scalar("SELECT to_jsonb(u) FROM public.users u WHERE id=$1")
                .bind(user)
                .fetch_one(&same.setup)
                .await
                .unwrap();
        assert!(before == after, "rejected candidate data changed");
        assert_eq!(counts(&same.setup).await, (0, 0));
    }
    inject_fault(&same, local, "administrative_audit_events", "P8001").await;
    inject_fault(&same, local, "owner_assignment", "P8002").await;
    let changed = eligible_fixture(&same.setup, &hash).await;
    status_change_race(&same, changed).await;
    let changing_role = eligible_fixture(&same.setup, &hash).await;
    role_change_race(&same, changing_role).await;
    let changing_password = eligible_fixture(&same.setup, &hash).await;
    let replacement_hash = hash_password("synthetic-race-password").unwrap();
    password_change_race(&same, changing_password, &replacement_hash).await;
    let linking = eligible_fixture(&same.setup, &hash).await;
    google_link_addition_race(&same, linking).await;
    let changing_totp = eligible_fixture(&same.setup, &hash).await;
    totp_disable_race(&same, changing_totp).await;
    let first = eligible_fixture(&different.setup, &hash).await;
    let second = eligible_fixture(&different.setup, &hash).await;
    let google_committed = eligible_fixture(&google_db.setup, &hash).await;
    sqlx::query("INSERT INTO public.oauth_accounts(user_id,provider,provider_account_id,provider_email_verified) VALUES($1,'google',$2,true)")
        .bind(google_committed).bind(Uuid::new_v4().to_string()).execute(&google_db.setup).await.unwrap();
    let corr = Uuid::new_v4();
    let mut tx = google_db.provisioner.begin().await.unwrap();
    let event = invoke(&mut tx, google_committed, corr).await.unwrap();
    tx.commit().await.unwrap();
    assert_eq!(counts(&google_db.setup).await, (1, 1));
    let actual: Option<(Uuid, Uuid)> =
        sqlx::query_as("SELECT target_user_id,event_id FROM public.owner_provisioning_status($1)")
            .bind(corr)
            .fetch_optional(&google_db.provisioner)
            .await
            .unwrap();
    assert_eq!(actual, Some((google_committed, event)));
    committed_race(&same, [local, local]).await;
    committed_race(&different, [first, second]).await;
}

async fn run_private_owner_cli(
    user: Uuid,
    correlation: Uuid,
    provisioner_url: &str,
    reconcile: bool,
) -> std::process::Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_api-owner-provision"));
    command
        .arg("--user-id")
        .arg(user.to_string())
        .arg("--correlation-id")
        .arg(correlation.to_string());
    if reconcile {
        command.arg("--reconcile");
    }
    command
        .env_clear()
        .env("DATABASE_URL", provisioner_url)
        .kill_on_drop(true);
    tokio::time::timeout(Duration::from_secs(30), command.output())
        .await
        .expect("private Owner CLI exceeded the bounded test deadline")
        .expect("execute private Owner CLI")
}

async fn authenticated_local_password_totp_candidate(db: &Database) -> Uuid {
    const TEST_PASSWORD: &str = "Local-Test-Password-42";
    const TEST_TOTP_KEY_HEX: &str =
        "0707070707070707070707070707070707070707070707070707070707070707";
    const TEST_TOTP_SECRET: &[u8] = b"JBSWY3DPEHPK3PXP";

    let config = AppConfig {
        jwt_access_secret: "isolated-owner-authentication-jwt-secret-for-tests".into(),
        totp_encryption_key: TEST_TOTP_KEY_HEX.into(),
        email_provider: "disabled".into(),
        google_oauth_enabled: false,
        turnstile_enabled: false,
        ..AppConfig::default()
    };
    let state = AppState::new(
        config.clone(),
        db.runtime.clone(),
        None,
        reqwest::Client::new(),
        DynEmailSender::Disabled,
    );

    let password_hash = hash_password(TEST_PASSWORD).expect("hash synthetic local password");
    let user = fixture(&db.setup, Some(&password_hash)).await;
    let email: String = sqlx::query_scalar("SELECT email FROM public.users WHERE id=$1")
        .bind(user)
        .fetch_one(&db.setup)
        .await
        .expect("read synthetic account email");
    let current_epoch: i64 =
        sqlx::query_scalar("SELECT administrative_security_epoch FROM public.users WHERE id=$1")
            .bind(user)
            .fetch_one(&db.setup)
            .await
            .expect("read synthetic account security epoch");

    let login = auth_service::login(
        &state,
        LoginRequest {
            email: email.clone(),
            password: TEST_PASSWORD.into(),
            turnstile_token: None,
        },
        None,
        None,
    )
    .await
    .expect("verify synthetic local password");
    assert!(login.session.is_none() && login.tokens.is_none());
    assert_eq!(login.challenge_type.as_deref(), Some("totp"));
    let challenge_id = login.challenge_token.expect("local TOTP challenge");

    let primary: (
        Option<String>,
        Option<chrono::DateTime<chrono::Utc>>,
        Option<i64>,
    ) = sqlx::query_as(
        "SELECT primary_authentication_method, primary_authentication_verified_at, \
                    administrative_security_epoch \
             FROM public.auth_challenges WHERE id=$1 AND user_id=$2",
    )
    .bind(challenge_id)
    .bind(user)
    .fetch_one(&db.setup)
    .await
    .expect("read server-recorded password proof");
    assert_eq!(primary.0.as_deref(), Some("password"));
    assert!(primary.1.is_some());
    assert_eq!(primary.2, Some(current_epoch));

    let totp = two_factor_service::build_totp(TEST_TOTP_SECRET, &config.totp_issuer, &email)
        .expect("build synthetic TOTP verifier");
    let code = totp.generate_current().expect("generate current TOTP code");
    let issued = two_factor_service::verify_challenge(&state, challenge_id, &code, None, None)
        .await
        .expect("verify TOTP through the Rust authentication service");
    let session = issued.session.expect("TOTP session");
    assert!(issued.tokens.is_some());

    let evidence: (
        Option<String>,
        Option<chrono::DateTime<chrono::Utc>>,
        Option<String>,
        Option<chrono::DateTime<chrono::Utc>>,
        i64,
        chrono::DateTime<chrono::Utc>,
        chrono::DateTime<chrono::Utc>,
    ) = sqlx::query_as(
        "SELECT s.primary_authentication_method, s.primary_authentication_verified_at, \
                s.second_factor_type, s.second_factor_verified_at, \
                s.administrative_security_epoch, s.created_at, u.totp_enabled_at \
         FROM public.sessions s JOIN public.users u ON u.id=s.user_id \
         WHERE s.id=$1 AND s.user_id=$2",
    )
    .bind(session.id)
    .bind(user)
    .fetch_one(&db.setup)
    .await
    .expect("read persisted authenticated session proof");
    assert_eq!(evidence.0.as_deref(), Some("password"));
    assert_eq!(evidence.1, primary.1);
    assert_eq!(evidence.2.as_deref(), Some("totp"));
    let primary_verified_at = evidence.1.expect("persisted password verification time");
    let totp_verified_at = evidence.3.expect("persisted TOTP verification time");
    assert!(primary_verified_at <= totp_verified_at);
    assert_eq!(evidence.4, current_epoch);
    assert!(evidence.5 >= evidence.6);
    let session_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM public.sessions WHERE user_id=$1")
            .bind(user)
            .fetch_one(&db.setup)
            .await
            .expect("count synthetic account sessions");
    assert_eq!(session_count, 1);
    user
}

async fn authenticate_local_totp_session(
    state: &AppState,
    config: &AppConfig,
    user: Uuid,
    email: &str,
    password: &str,
) -> (Uuid, TokenResponse) {
    const TEST_TOTP_SECRET: &[u8] = b"JBSWY3DPEHPK3PXP";

    let login = auth_service::login(
        state,
        LoginRequest {
            email: email.to_owned(),
            password: password.to_owned(),
            turnstile_token: None,
        },
        None,
        None,
    )
    .await
    .expect("authenticate synthetic local account");
    assert_eq!(login.user.id, user);
    assert!(login.session.is_none() && login.tokens.is_none());
    assert_eq!(login.challenge_type.as_deref(), Some("totp"));

    let challenge_id = login.challenge_token.expect("local TOTP challenge");
    let totp = two_factor_service::build_totp(TEST_TOTP_SECRET, &config.totp_issuer, email)
        .expect("build synthetic TOTP verifier");
    let code = totp.generate_current().expect("generate current TOTP code");
    let issued = two_factor_service::verify_challenge(state, challenge_id, &code, None, None)
        .await
        .expect("verify synthetic TOTP and issue session");
    assert_eq!(issued.user.id, user);
    let session = issued.session.expect("authenticated session");
    let tokens = issued.tokens.expect("authenticated session tokens");

    (session.id, tokens)
}

fn owner_router_addr() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 48153)
}

async fn owner_router_request(
    app: &Router,
    method: Method,
    uri: &str,
    access_token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut request = Request::builder().method(method).uri(uri);
    if body.is_some() {
        request = request.header(header::CONTENT_TYPE, "application/json");
    }
    if let Some(access_token) = access_token {
        request = request.header(header::AUTHORIZATION, format!("Bearer {access_token}"));
    }
    let body = body
        .map(|value| Body::from(value.to_string()))
        .unwrap_or_else(Body::empty);
    let mut request = request.body(body).expect("build Owner router request");
    request
        .extensions_mut()
        .insert(ConnectInfo(owner_router_addr()));
    let response = app
        .clone()
        .oneshot(request)
        .await
        .expect("run Owner router request");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("read Owner router response");
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, body)
}

fn owner_tokens_from_response(body: &Value) -> TokenResponse {
    let tokens = &body["data"]["tokens"];
    TokenResponse {
        access_token: tokens["access_token"]
            .as_str()
            .expect("Owner access token")
            .to_owned(),
        refresh_token: tokens["refresh_token"]
            .as_str()
            .expect("Owner refresh token")
            .to_owned(),
        token_type: tokens["token_type"]
            .as_str()
            .expect("Owner token type")
            .to_owned(),
        expires_in: tokens["expires_in"].as_i64().expect("Owner token lifetime"),
    }
}

fn owner_tokens_from_refresh_response(body: &Value) -> TokenResponse {
    let tokens = &body["data"];
    TokenResponse {
        access_token: tokens["access_token"]
            .as_str()
            .expect("Owner refresh access token")
            .to_owned(),
        refresh_token: tokens["refresh_token"]
            .as_str()
            .expect("Owner refresh token")
            .to_owned(),
        token_type: tokens["token_type"]
            .as_str()
            .expect("Owner refresh token type")
            .to_owned(),
        expires_in: tokens["expires_in"]
            .as_i64()
            .expect("Owner refresh token lifetime"),
    }
}

async fn authenticate_local_totp_session_via_router(
    app: &Router,
    config: &AppConfig,
    user: Uuid,
    email: &str,
    password: &str,
) -> (Uuid, TokenResponse) {
    const TEST_TOTP_SECRET: &[u8] = b"JBSWY3DPEHPK3PXP";

    let (status, login_body) = owner_router_request(
        app,
        Method::POST,
        "/auth/login",
        None,
        Some(json!({ "email": email, "password": password })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "Owner login route failed");
    assert_eq!(login_body["status"], "ok");
    assert_eq!(login_body["data"]["user"]["id"], user.to_string());
    assert_eq!(login_body["data"]["challenge_type"], "totp");
    assert!(login_body["data"]["session"].is_null());
    assert!(login_body["data"]["tokens"].is_null());
    let challenge_token = Uuid::parse_str(
        login_body["data"]["challenge_token"]
            .as_str()
            .expect("Owner login TOTP challenge"),
    )
    .expect("Owner login TOTP challenge identifier");
    let totp = two_factor_service::build_totp(TEST_TOTP_SECRET, &config.totp_issuer, email)
        .expect("build synthetic TOTP verifier");
    let code = totp.generate_current().expect("generate current TOTP code");

    let (status, verify_body) = owner_router_request(
        app,
        Method::POST,
        "/auth/2fa/challenge/verify",
        None,
        Some(json!({ "challenge_token": challenge_token, "code": code })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "Owner TOTP route failed");
    assert_eq!(verify_body["status"], "ok");
    assert_eq!(verify_body["data"]["user"]["id"], user.to_string());
    let session_id = Uuid::parse_str(
        verify_body["data"]["session"]["id"]
            .as_str()
            .expect("Owner session identifier"),
    )
    .expect("Owner session identifier");
    (session_id, owner_tokens_from_response(&verify_body))
}

#[tokio::test]
#[ignore = "requires an explicitly authorized isolated PostgreSQL 19 target"]
async fn real_password_totp_authentication_allows_private_owner_cli() {
    let db = Database::connect("AUTHENTICATED").await;
    privileges(&db).await;
    let user = authenticated_local_password_totp_candidate(&db).await;
    let initial_sensitive_state = sensitive_state_snapshot(&db.setup, user).await;

    let correlation_id = Uuid::new_v4();
    let provisioner_url = env::var("RBAC_TEST_OWNER_AUTHENTICATED_PROVISIONER_DATABASE_URL")
        .expect("isolated private provisioner URL required");
    timeout_in_flight_provisioning(&db, user).await;
    let output = run_private_owner_cli(user, correlation_id, &provisioner_url, false).await;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(0),
        "private Owner CLI failed: {stderr}"
    );
    assert_eq!(
        stdout,
        format!("Owner provisioning committed; correlation {correlation_id}\n")
    );
    assert!(stderr.is_empty());

    assert_eq!(counts(&db.setup).await, (1, 1));
    let provisioner: String = sqlx::query_scalar("SELECT session_user::text")
        .fetch_one(&db.provisioner)
        .await
        .expect("read restricted provisioner identity");
    let assignment = committed_owner_provisioning(&db.setup).await;
    assert_eq!(assignment.0, user);
    assert_ne!(assignment.1, Uuid::nil());
    assert_eq!(assignment.2, correlation_id);
    assert_eq!(assignment.3, provisioner);
    assert_eq!(assignment.4, "private_provisioner");
    assert_eq!(assignment.5, "owner_provisioned");
    assert_eq!(assignment.6, "success");
    assert_eq!(assignment.7, "user");
    assert_eq!(assignment.8, "owner");
    let base_role_and_status: (String, String) =
        sqlx::query_as("SELECT role::text,status::text FROM public.users WHERE id=$1")
            .bind(user)
            .fetch_one(&db.setup)
            .await
            .expect("read synthetic candidate base role");
    assert_eq!(base_role_and_status, ("user".into(), "active".into()));
    let after_provision_sensitive_state = sensitive_state_snapshot(&db.setup, user).await;
    assert_sensitive_state_unchanged(&initial_sensitive_state, &after_provision_sensitive_state);

    let reconciled = run_private_owner_cli(user, correlation_id, &provisioner_url, true).await;
    assert_eq!(reconciled.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&reconciled.stdout),
        format!("Owner provisioning committed; correlation {correlation_id}\n")
    );
    assert!(reconciled.stderr.is_empty());
    assert_eq!(counts(&db.setup).await, (1, 1));
    assert_eq!(committed_owner_provisioning(&db.setup).await, assignment);
    let after_first_reconciliation = sensitive_state_snapshot(&db.setup, user).await;
    assert_sensitive_state_unchanged(
        &after_provision_sensitive_state,
        &after_first_reconciliation,
    );

    let repeated_reconciliation =
        run_private_owner_cli(user, correlation_id, &provisioner_url, true).await;
    assert_eq!(repeated_reconciliation.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&repeated_reconciliation.stdout),
        format!("Owner provisioning committed; correlation {correlation_id}\n")
    );
    assert!(repeated_reconciliation.stderr.is_empty());
    assert_eq!(counts(&db.setup).await, (1, 1));
    assert_eq!(committed_owner_provisioning(&db.setup).await, assignment);
    let after_repeated_reconciliation = sensitive_state_snapshot(&db.setup, user).await;
    assert_sensitive_state_unchanged(&after_first_reconciliation, &after_repeated_reconciliation);

    let repeated = run_private_owner_cli(user, correlation_id, &provisioner_url, false).await;
    assert_eq!(repeated.status.code(), Some(6));
    assert!(repeated.stdout.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&repeated.stderr),
        format!("Correlation has already been used; correlation {correlation_id}\n")
    );
    assert_eq!(counts(&db.setup).await, (1, 1));
    assert_eq!(committed_owner_provisioning(&db.setup).await, assignment);
    let after_replay = sensitive_state_snapshot(&db.setup, user).await;
    assert_sensitive_state_unchanged(&after_repeated_reconciliation, &after_replay);
}

#[tokio::test]
#[ignore = "requires an explicitly authorized isolated PostgreSQL 19 target"]
async fn real_password_totp_owner_cli_commit_ack_lost_reconciles_once() {
    let db = Database::connect("ACK_LOST").await;
    privileges(&db).await;
    let user = authenticated_local_password_totp_candidate(&db).await;
    let initial_sensitive_state = sensitive_state_snapshot(&db.setup, user).await;
    let correlation_id = Uuid::new_v4();
    let provisioner_url = env::var("RBAC_TEST_OWNER_ACK_LOST_PROVISIONER_DATABASE_URL")
        .expect("isolated private provisioner URL required");

    let observer = owner_cli_test_harness::TestProvisioningObserver::new(true, false);
    let outcome = owner_cli_test_harness::provision_with_test_control(
        &provisioner_url,
        user,
        correlation_id,
        observer.clone(),
    )
    .await;
    assert_eq!(
        outcome,
        owner_cli_test_harness::TestCliOutcome {
            exit_code: 0,
            message: "Owner provisioning committed",
        }
    );
    assert_eq!(observer.observed_counts(), (1, 1, 1, 1));
    assert_eq!(counts(&db.setup).await, (1, 1));

    let provisioner: String = sqlx::query_scalar("SELECT session_user::text")
        .fetch_one(&db.provisioner)
        .await
        .expect("read restricted provisioner identity");
    let assignment = committed_owner_provisioning(&db.setup).await;
    assert_eq!(assignment.0, user);
    assert_ne!(assignment.1, Uuid::nil());
    assert_eq!(assignment.2, correlation_id);
    assert_eq!(assignment.3, provisioner);
    assert_eq!(assignment.4, "private_provisioner");
    assert_eq!(assignment.5, "owner_provisioned");
    assert_eq!(assignment.6, "success");
    assert_eq!(assignment.7, "user");
    assert_eq!(assignment.8, "owner");
    let base_role_and_status: (String, String) =
        sqlx::query_as("SELECT role::text,status::text FROM public.users WHERE id=$1")
            .bind(user)
            .fetch_one(&db.setup)
            .await
            .expect("read synthetic candidate base role");
    assert_eq!(base_role_and_status, ("user".into(), "active".into()));
    let after_provision = sensitive_state_snapshot(&db.setup, user).await;
    assert_sensitive_state_unchanged(&initial_sensitive_state, &after_provision);

    let before_negative_reconciliation = sensitive_state_snapshot(&db.setup, user).await;
    let absent_correlation_observer =
        owner_cli_test_harness::TestProvisioningObserver::new(false, false);
    let absent_correlation = owner_cli_test_harness::reconcile_with_test_control(
        &provisioner_url,
        user,
        Uuid::new_v4(),
        None,
        absent_correlation_observer.clone(),
    )
    .await;
    assert_eq!(
        absent_correlation,
        owner_cli_test_harness::TestCliOutcome {
            exit_code: 8,
            message: "Provisioning outcome is indeterminate; reconcile before further action",
        }
    );
    assert_eq!(absent_correlation_observer.observed_counts(), (0, 0, 1, 1));

    let mismatched_candidate_observer =
        owner_cli_test_harness::TestProvisioningObserver::new(false, false);
    let mismatched_candidate = owner_cli_test_harness::reconcile_with_test_control(
        &provisioner_url,
        Uuid::new_v4(),
        correlation_id,
        None,
        mismatched_candidate_observer.clone(),
    )
    .await;
    assert_eq!(
        mismatched_candidate,
        owner_cli_test_harness::TestCliOutcome {
            exit_code: 8,
            message: "Provisioning outcome is indeterminate; reconcile before further action",
        }
    );
    assert_eq!(
        mismatched_candidate_observer.observed_counts(),
        (0, 0, 1, 1)
    );

    let mismatched_correlation_observer =
        owner_cli_test_harness::TestProvisioningObserver::new(false, false);
    let mismatched_correlation = owner_cli_test_harness::reconcile_with_test_control(
        &provisioner_url,
        user,
        Uuid::new_v4(),
        None,
        mismatched_correlation_observer.clone(),
    )
    .await;
    assert_eq!(
        mismatched_correlation,
        owner_cli_test_harness::TestCliOutcome {
            exit_code: 8,
            message: "Provisioning outcome is indeterminate; reconcile before further action",
        }
    );
    assert_eq!(
        mismatched_correlation_observer.observed_counts(),
        (0, 0, 1, 1)
    );

    let mismatched_event_observer =
        owner_cli_test_harness::TestProvisioningObserver::new(false, false);
    let mismatched_event = owner_cli_test_harness::reconcile_with_test_control(
        &provisioner_url,
        user,
        correlation_id,
        Some(Uuid::new_v4()),
        mismatched_event_observer.clone(),
    )
    .await;
    assert_eq!(
        mismatched_event,
        owner_cli_test_harness::TestCliOutcome {
            exit_code: 8,
            message: "Provisioning outcome is indeterminate; reconcile before further action",
        }
    );
    assert_eq!(mismatched_event_observer.observed_counts(), (0, 0, 1, 1));

    let unavailable_status_observer =
        owner_cli_test_harness::TestProvisioningObserver::new(false, true);
    let unavailable_status = owner_cli_test_harness::reconcile_with_test_control(
        &provisioner_url,
        user,
        correlation_id,
        None,
        unavailable_status_observer.clone(),
    )
    .await;
    assert_eq!(
        unavailable_status,
        owner_cli_test_harness::TestCliOutcome {
            exit_code: 8,
            message: "Provisioning outcome is indeterminate; reconcile before further action",
        }
    );
    assert_eq!(unavailable_status_observer.observed_counts(), (0, 0, 1, 1));
    let after_negative_reconciliation = sensitive_state_snapshot(&db.setup, user).await;
    assert_sensitive_state_unchanged(
        &before_negative_reconciliation,
        &after_negative_reconciliation,
    );

    let repeated_reconciliation_observer =
        owner_cli_test_harness::TestProvisioningObserver::new(false, false);
    let before_repeated_reconciliation = sensitive_state_snapshot(&db.setup, user).await;
    for _ in 0..2 {
        let repeated_reconciliation = owner_cli_test_harness::reconcile_with_test_control(
            &provisioner_url,
            user,
            correlation_id,
            None,
            repeated_reconciliation_observer.clone(),
        )
        .await;
        assert_eq!(
            repeated_reconciliation,
            owner_cli_test_harness::TestCliOutcome {
                exit_code: 0,
                message: "Owner provisioning committed",
            }
        );
    }
    assert_eq!(
        repeated_reconciliation_observer.observed_counts(),
        (0, 0, 2, 2)
    );
    assert_eq!(counts(&db.setup).await, (1, 1));
    assert_eq!(committed_owner_provisioning(&db.setup).await, assignment);
    let after_repeated_reconciliation = sensitive_state_snapshot(&db.setup, user).await;
    assert_sensitive_state_unchanged(
        &before_repeated_reconciliation,
        &after_repeated_reconciliation,
    );

    let repeated_provisioning =
        run_private_owner_cli(user, correlation_id, &provisioner_url, false).await;
    assert_eq!(repeated_provisioning.status.code(), Some(6));
    assert!(repeated_provisioning.stdout.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&repeated_provisioning.stderr),
        format!("Correlation has already been used; correlation {correlation_id}\n")
    );
    assert_eq!(counts(&db.setup).await, (1, 1));
    assert_eq!(committed_owner_provisioning(&db.setup).await, assignment);
    let after_repeated_provisioning = sensitive_state_snapshot(&db.setup, user).await;
    assert_sensitive_state_unchanged(&after_repeated_reconciliation, &after_repeated_provisioning);
}

#[tokio::test]
#[ignore = "requires an explicitly authorized isolated PostgreSQL 19 target"]
async fn real_owner_self_service_authentication_password_and_sessions() {
    const TEST_TOTP_KEY_HEX: &str =
        "0707070707070707070707070707070707070707070707070707070707070707";
    const TEST_PASSWORD: &str = "Local-Test-Password-42";
    const TEST_CHANGED_PASSWORD: &str = "Changed-Test-Password-43";

    let self_service_database = env::var("RBAC_TEST_OWNER_SELF_SERVICE_DATABASE_NAME")
        .expect("explicit isolated self-service database name required");
    let authenticated_database = env::var("RBAC_TEST_OWNER_AUTHENTICATED_DATABASE_NAME")
        .expect("explicit authenticated database name required to check isolation");
    assert_ne!(
        self_service_database,
        authenticated_database,
        "Owner self-service and authenticated CLI tests require distinct databases"
    );

    let db = Database::connect("SELF_SERVICE").await;
    privileges(&db).await;
    let user = authenticated_local_password_totp_candidate(&db).await;
    let provisioner_url = env::var("RBAC_TEST_OWNER_SELF_SERVICE_PROVISIONER_DATABASE_URL")
        .expect("isolated private provisioner URL required");
    let correlation_id = Uuid::new_v4();
    let output = run_private_owner_cli(user, correlation_id, &provisioner_url, false).await;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "private Owner CLI failed");
    assert_eq!(
        stdout,
        format!("Owner provisioning committed; correlation {correlation_id}\n")
    );
    assert!(stderr.is_empty());
    assert_eq!(counts(&db.setup).await, (1, 1));
    let assignment_matches: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM public.owner_assignment WHERE user_id = $1)",
    )
    .bind(user)
    .fetch_one(&db.setup)
    .await
    .expect("verify committed synthetic Owner assignment");
    assert!(assignment_matches);

    let config = AppConfig {
        jwt_access_secret: "isolated-owner-self-service-jwt-secret-for-tests".into(),
        totp_encryption_key: TEST_TOTP_KEY_HEX.into(),
        email_provider: "disabled".into(),
        google_oauth_enabled: false,
        turnstile_enabled: false,
        ..AppConfig::default()
    };
    let state = AppState::new(
        config.clone(),
        db.runtime.clone(),
        None,
        reqwest::Client::new(),
        DynEmailSender::Disabled,
    );
    let app = build_app(state);
    let email: String = sqlx::query_scalar("SELECT email FROM public.users WHERE id = $1")
        .bind(user)
        .fetch_one(&db.setup)
        .await
        .expect("read synthetic Owner email");

    let (first_session_id, first_tokens) =
        authenticate_local_totp_session_via_router(&app, &config, user, &email, TEST_PASSWORD)
            .await;
    let (status, first_me) = owner_router_request(
        &app,
        Method::GET,
        "/auth/me",
        Some(&first_tokens.access_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "Owner identity route failed");
    assert_eq!(first_me["data"]["id"], user.to_string());
    assert!(first_me["data"].get("role").is_none());
    assert!(first_me["data"].get("permissions").is_none());
    let (status, first_sessions) = owner_router_request(
        &app,
        Method::GET,
        "/auth/sessions",
        Some(&first_tokens.access_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "Owner session-list route failed");
    assert!(first_sessions["data"]["sessions"]
        .as_array()
        .expect("Owner sessions")
        .iter()
        .any(|session| {
            session["id"] == first_session_id.to_string()
                && session["is_current"] == true
                && session["revoked_at"].is_null()
        }));

    let initial_epoch: i64 =
        sqlx::query_scalar("SELECT administrative_security_epoch FROM public.users WHERE id = $1")
            .bind(user)
            .fetch_one(&db.setup)
            .await
            .expect("read security epoch before Owner password change");
    let (status, start_body) = owner_router_request(
        &app,
        Method::POST,
        "/auth/2fa/sensitive/password-update/start",
        Some(&first_tokens.access_token),
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "Owner password-update start route failed"
    );
    assert_eq!(start_body["data"]["step"], "factor");
    let grant_id = Uuid::parse_str(
        start_body["data"]["challenge_id"]
            .as_str()
            .expect("Owner password-update challenge"),
    )
    .expect("Owner password-update challenge identifier");
    let totp = two_factor_service::build_totp(b"JBSWY3DPEHPK3PXP", &config.totp_issuer, &email)
        .expect("build synthetic TOTP verifier");
    let code = totp
        .generate_current()
        .expect("generate password-update TOTP");
    let (status, finalize_body) = owner_router_request(
        &app,
        Method::POST,
        "/auth/2fa/sensitive/password-update/finalize",
        Some(&first_tokens.access_token),
        Some(json!({ "challenge_id": grant_id, "code": code })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "Owner password-update finalize route failed"
    );
    assert_eq!(finalize_body["data"]["action"], "access_password_update");
    let (status, _) = owner_router_request(
        &app,
        Method::POST,
        "/auth/2fa/sensitive/password-update/access",
        Some(&first_tokens.access_token),
        Some(json!({ "challenge_id": grant_id })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "Owner password-update access route failed"
    );

    let (status, _) = owner_router_request(
        &app,
        Method::POST,
        "/auth/change-password",
        Some(&first_tokens.access_token),
        Some(json!({
            "current_password": "Wrong-Test-Password-47",
            "new_password": TEST_CHANGED_PASSWORD,
            "password_update_access_grant_id": grant_id,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (unchanged_hash, unchanged_epoch, grant_unused, first_session_live): (
        Option<String>,
        i64,
        bool,
        bool,
    ) = sqlx::query_as(
        "SELECT u.password_hash, u.administrative_security_epoch, c.used_at IS NULL, \
                s.revoked_at IS NULL AND s.expires_at > clock_timestamp() \
         FROM public.users u \
         JOIN public.sensitive_reauth_challenges c ON c.user_id = u.id \
         JOIN public.sessions s ON s.user_id = u.id \
         WHERE u.id = $1 AND c.id = $2 AND s.id = $3",
    )
    .bind(user)
    .bind(grant_id)
    .bind(first_session_id)
    .fetch_one(&db.runtime)
    .await
    .expect("read state after rejected Owner password change");
    let old_password_remains_valid = verify_password(
        TEST_PASSWORD,
        unchanged_hash
            .as_deref()
            .expect("Owner retains a local password after rejection"),
    )
    .expect("verify unchanged synthetic password hash");
    assert!(old_password_remains_valid && unchanged_epoch == initial_epoch);
    assert!(grant_unused && first_session_live);

    let (status, change_body) = owner_router_request(
        &app,
        Method::POST,
        "/auth/change-password",
        Some(&first_tokens.access_token),
        Some(json!({
            "current_password": TEST_PASSWORD,
            "new_password": TEST_CHANGED_PASSWORD,
            "password_update_access_grant_id": grant_id,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "Owner password-change route failed");
    assert_eq!(change_body["status"], "ok");
    assert!(change_body.get("data").is_none());
    let (changed_hash, changed_epoch, grant_consumed, first_session_live): (
        Option<String>,
        i64,
        bool,
        bool,
    ) = sqlx::query_as(
        "SELECT u.password_hash, u.administrative_security_epoch, c.used_at IS NOT NULL, \
                s.revoked_at IS NULL AND s.expires_at > clock_timestamp() \
         FROM public.users u \
         JOIN public.sensitive_reauth_challenges c ON c.user_id = u.id \
         JOIN public.sessions s ON s.user_id = u.id \
         WHERE u.id = $1 AND c.id = $2 AND s.id = $3",
    )
    .bind(user)
    .bind(grant_id)
    .bind(first_session_id)
    .fetch_one(&db.runtime)
    .await
    .expect("read committed Owner password update state");
    let changed_password_is_valid = verify_password(
        TEST_CHANGED_PASSWORD,
        changed_hash
            .as_deref()
            .expect("Owner retains a local password after update"),
    )
    .expect("verify changed synthetic password hash");
    let old_password_is_invalid = !verify_password(
        TEST_PASSWORD,
        changed_hash
            .as_deref()
            .expect("Owner retains a local password after update"),
    )
    .expect("verify prior synthetic password no longer matches");
    assert!(changed_password_is_valid && old_password_is_invalid);
    assert!(changed_epoch > initial_epoch && grant_consumed && first_session_live);
    let (status, me_after_password_change) = owner_router_request(
        &app,
        Method::GET,
        "/auth/me",
        Some(&first_tokens.access_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(me_after_password_change["data"]["id"], user.to_string());

    let (status, _) = owner_router_request(
        &app,
        Method::POST,
        "/auth/login",
        None,
        Some(json!({ "email": email, "password": TEST_PASSWORD })),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (second_session_id, second_tokens) = authenticate_local_totp_session_via_router(
        &app,
        &config,
        user,
        &email,
        TEST_CHANGED_PASSWORD,
    )
    .await;
    assert_ne!(first_session_id, second_session_id);
    let (status, second_me) = owner_router_request(
        &app,
        Method::GET,
        "/auth/me",
        Some(&second_tokens.access_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(second_me["data"]["id"], user.to_string());
    let (status, second_sessions) = owner_router_request(
        &app,
        Method::GET,
        "/auth/sessions",
        Some(&second_tokens.access_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(second_sessions["data"]["sessions"]
        .as_array()
        .expect("Owner sessions")
        .iter()
        .any(|session| {
            session["id"] == second_session_id.to_string()
                && session["is_current"] == true
                && session["revoked_at"].is_null()
        }));

    let (status, rotated_first_body) = owner_router_request(
        &app,
        Method::POST,
        "/auth/refresh",
        None,
        Some(json!({ "refresh_token": first_tokens.refresh_token })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "first Owner refresh route failed");
    let rotated_first = owner_tokens_from_refresh_response(&rotated_first_body);
    assert!(rotated_first.refresh_token != first_tokens.refresh_token);
    let (status, refreshed_first_me) = owner_router_request(
        &app,
        Method::GET,
        "/auth/me",
        Some(&rotated_first.access_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(refreshed_first_me["data"]["id"], user.to_string());

    let (status, revoke_body) = owner_router_request(
        &app,
        Method::DELETE,
        &format!("/auth/sessions/{first_session_id}"),
        Some(&second_tokens.access_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "Owner session-revoke route failed");
    assert_eq!(revoke_body["data"]["revoked"], true);
    let (status, _) = owner_router_request(
        &app,
        Method::GET,
        "/auth/me",
        Some(&rotated_first.access_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = owner_router_request(
        &app,
        Method::POST,
        "/auth/refresh",
        None,
        Some(json!({ "refresh_token": rotated_first.refresh_token })),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let original_second_refresh = second_tokens.refresh_token.clone();
    let (status, rotated_second_body) = owner_router_request(
        &app,
        Method::POST,
        "/auth/refresh",
        None,
        Some(json!({ "refresh_token": original_second_refresh })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "current Owner refresh route failed");
    let rotated_second = owner_tokens_from_refresh_response(&rotated_second_body);
    assert!(rotated_second.refresh_token != second_tokens.refresh_token);
    let (status, _) = owner_router_request(
        &app,
        Method::POST,
        "/auth/refresh",
        None,
        Some(json!({ "refresh_token": second_tokens.refresh_token })),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (second_revoked, active_refresh_tokens): (bool, i64) = sqlx::query_as(
        "SELECT s.revoked_at IS NOT NULL, \
                (SELECT count(*) FROM public.refresh_tokens r \
                 WHERE r.session_id = s.id AND r.revoked_at IS NULL) \
         FROM public.sessions s WHERE s.id = $1",
    )
    .bind(second_session_id)
    .fetch_one(&db.setup)
    .await
    .expect("read Owner session state after refresh-token reuse");
    assert!(second_revoked && active_refresh_tokens == 0);
    let (status, _) = owner_router_request(
        &app,
        Method::GET,
        "/auth/me",
        Some(&rotated_second.access_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = owner_router_request(
        &app,
        Method::POST,
        "/auth/refresh",
        None,
        Some(json!({ "refresh_token": rotated_second.refresh_token })),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}
