//! Isolated PostgreSQL checks for administrative confirmation and guarded effects
//! Each ignored selector needs its own fresh task-owned database because its owner fixture is immutable

#[path = "../../../tests/support/auth_closure.rs"]
mod auth_closure;
#[path = "../../../tests/support/rbac.rs"]
mod owner_race_support;

use std::{
    collections::HashSet,
    net::SocketAddr,
    sync::{atomic::Ordering, Arc},
    time::Duration,
};

use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{Method, Request, StatusCode},
};
use chrono::{DateTime, Utc};
use sha2::Digest;
use sqlx::{PgPool, Postgres, Transaction};
use totp_rs::Secret;
use tower::ServiceExt;
use uuid::Uuid;

use crate::{
    build_app,
    common::{
        crypto,
        email::{DynEmailSender, Sensitive},
        errors::AppError,
        jwt::encode_access_token,
        tokens,
    },
    config::AppConfig,
    modules::two_factor::service::build_totp,
    AppState,
};

use super::{
    confirmation::{
        confirm_local, confirm_local_for_role, prepare_registered_operation_reference,
        IssuedActionProof, OperationReference,
    },
    operation::{target_state_digest, ExpectedTarget, SensitiveOperation},
    policy::{allows_role_change, AssignedRole, EffectiveRole, TargetAccount},
    transaction::{
        consume_proof_only_for_test, execute_synthetic, execute_synthetic_status_change,
        execute_synthetic_status_change_with_retry_control, execute_synthetic_with_bearer,
        execute_synthetic_with_retry_control, ProofConsumptionTestError, SyntheticStatusGate,
        TestRetryBarrier, TestRetryControl, TestRetryFault,
    },
};

const KEY: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const PASSWORD: &str = "Isolated-Confirmation-Password-42";
const JWT_SECRET: &str = "isolated-transactional-authorization-secret";

struct Actor {
    id: Uuid,
    session: Uuid,
    token: String,
    email: String,
}

struct Fixture {
    setup: PgPool,
    runtime: PgPool,
    state: AppState,
    secret: Vec<u8>,
    encrypted_secret: String,
    password_hash: String,
    owner: Actor,
}

impl Fixture {
    async fn new() -> Self {
        assert_eq!(std::env::var("AUTH_CLOSURE_ISOLATED").as_deref(), Ok("1"));
        assert_eq!(std::env::var("RBAC_TEST_ISOLATED").as_deref(), Ok("1"));
        let pools = auth_closure::try_pools(8)
            .await
            .expect("isolated setup and runtime identities are required");
        let owners: i64 = sqlx::query_scalar("SELECT count(*) FROM public.owner_assignment")
            .fetch_one(&pools.setup)
            .await
            .expect("check isolated owner boundary");
        assert_eq!(owners, 0, "a fresh isolated database is required");
        let config = AppConfig {
            jwt_access_secret: JWT_SECRET.into(),
            totp_encryption_key: KEY.into(),
            email_provider: "disabled".into(),
            google_oauth_enabled: false,
            turnstile_enabled: false,
            ..AppConfig::default()
        };
        let state = AppState::new(
            config,
            pools.runtime.clone(),
            None,
            reqwest::Client::new(),
            DynEmailSender::Disabled,
        );
        let secret = Secret::default()
            .to_bytes()
            .expect("create isolated TOTP secret");
        let key = crypto::totp::parse_totp_key_hex(KEY).expect("parse isolated encryption key");
        let encrypted_secret =
            crypto::totp::encrypt_totp_secret(&key, &secret).expect("encrypt isolated TOTP secret");
        let password_hash = crypto::hash_password(PASSWORD).expect("hash isolated password");
        let owner = create_actor(&pools.setup, "user", &password_hash, &encrypted_secret).await;
        let event: Uuid = sqlx::query_scalar(
            "INSERT INTO public.administrative_audit_events \
             (actor_kind,target_user_id,action,outcome,reason,before_role,after_role,correlation_id) \
             VALUES ('private_provisioner',$1,'owner_provisioned','success', \
                     'owner_provisioning','user','owner',$2) RETURNING event_id",
        )
        .bind(owner.id)
        .bind(Uuid::new_v4())
        .fetch_one(&pools.setup)
        .await
        .expect("insert isolated owner fixture audit");
        sqlx::query("INSERT INTO public.owner_assignment (user_id,audit_event_id) VALUES ($1,$2)")
            .bind(owner.id)
            .bind(event)
            .execute(&pools.setup)
            .await
            .expect("insert isolated owner fixture");
        Self {
            setup: pools.setup,
            runtime: pools.runtime,
            state,
            secret,
            encrypted_secret,
            password_hash,
            owner,
        }
    }

    async fn admin(&self) -> Actor {
        create_actor(
            &self.setup,
            "admin",
            &self.password_hash,
            &self.encrypted_secret,
        )
        .await
    }

    fn code(&self, actor: &Actor) -> String {
        build_totp(&self.secret, &self.state.config.totp_issuer, &actor.email)
            .expect("build isolated TOTP verifier")
            .generate_current()
            .expect("generate isolated TOTP code")
    }

    async fn issue(
        &self,
        actor: &Actor,
        target: Uuid,
        operation: SensitiveOperation,
    ) -> IssuedActionProof {
        confirm_local(
            &self.state,
            &actor.token,
            target,
            operation,
            PASSWORD,
            &self.code(actor),
        )
        .await
        .expect("confirm isolated password and TOTP")
    }
}

async fn issue_registered_role_proof(
    fixture: &Fixture,
    target_id: Uuid,
    operation: SensitiveOperation,
) -> IssuedActionProof {
    let expected = ExpectedTarget {
        assigned_role: AssignedRole::User,
        status: "active".into(),
        email_verified: true,
        email: format!("{target_id}@example.test"),
    };
    let mut connection = fixture
        .runtime
        .acquire()
        .await
        .expect("acquire isolated runtime connection for registered C06");
    let prepared = prepare_registered_operation_reference(
        &fixture.state,
        &mut connection,
        &fixture.owner.token,
        target_id,
        operation,
        &expected,
    )
    .await
    .expect("prepare registered lifecycle reference");
    let reference = OperationReference {
        registered: true,
        operation_id: prepared.operation_id,
        expires_at: prepared.expires_at,
        tag: prepared.tag,
    };
    let proof = confirm_local_for_role(
        &fixture.state,
        &mut connection,
        &fixture.owner.token,
        target_id,
        operation,
        &expected,
        PASSWORD,
        &fixture.code(&fixture.owner),
        Some(&reference),
    )
    .await
    .expect("confirm registered operation with local password and TOTP");
    assert_eq!(proof.id(), reference.operation_id);
    proof
}

struct OwnerRaceFixture {
    setup: PgPool,
    runtime: PgPool,
    provisioner: PgPool,
    state: AppState,
    secret: Vec<u8>,
    encrypted_secret: String,
    password_hash: String,
    runtime_role: String,
    provisioner_role: String,
}

impl OwnerRaceFixture {
    async fn new() -> Self {
        let pools = auth_closure::try_pools(8)
            .await
            .expect("fresh isolated setup and runtime identities are required");
        let database = std::env::var("TEST_SETUP_DATABASE_NAME")
            .expect("isolated race database name is required");
        let provisioner = owner_race_support::connect(
            "RBAC_TEST_OWNER_RACE_PROVISIONER_DATABASE_URL",
            "TEST_SETUP_DATABASE_NAME",
        )
        .await;

        type Identity = (String, String, String, Option<String>, i32, i32);
        let identity = "SELECT current_database()::text, session_user::text, current_user::text, \
                        pg_catalog.host(inet_server_addr()), inet_server_port(), \
                        current_setting('server_version_num')::integer / 10000";
        let setup_identity: Identity = sqlx::query_as(identity)
            .fetch_one(&pools.setup)
            .await
            .expect("identify setup and owner roles");
        let runtime_identity: Identity = sqlx::query_as(identity)
            .fetch_one(&pools.runtime)
            .await
            .expect("identify runtime role");
        let provisioner_identity: Identity = sqlx::query_as(identity)
            .fetch_one(&provisioner)
            .await
            .expect("identify private provisioner role");
        let expected_setup =
            std::env::var("AUTH_CLOSURE_SETUP_ROLE").expect("isolated setup role name is required");
        let expected_owner = std::env::var("AUTH_CLOSURE_OWNER_ROLE")
            .expect("isolated database owner role name is required");
        let expected_runtime = std::env::var("AUTH_CLOSURE_RUNTIME_ROLE")
            .expect("isolated runtime role name is required");
        assert_eq!(setup_identity.0, database);
        assert_eq!(runtime_identity.0, database);
        assert_eq!(provisioner_identity.0, database);
        assert_eq!(setup_identity.1, expected_setup);
        assert_eq!(setup_identity.2, expected_owner);
        assert_eq!(runtime_identity.1, expected_runtime);
        assert_eq!(runtime_identity.2, expected_runtime);
        assert_eq!(provisioner_identity.1, provisioner_identity.2);
        assert_eq!(setup_identity.3, runtime_identity.3);
        assert_eq!(setup_identity.3, provisioner_identity.3);
        assert_eq!(setup_identity.4, runtime_identity.4);
        assert_eq!(setup_identity.4, provisioner_identity.4);
        assert_eq!(
            setup_identity.5, 19,
            "the concurrency checks require PostgreSQL 19"
        );
        assert_eq!(runtime_identity.5, 19);
        assert_eq!(provisioner_identity.5, 19);
        let identities = [
            setup_identity.1.clone(),
            setup_identity.2.clone(),
            runtime_identity.1.clone(),
            provisioner_identity.1.clone(),
        ];
        assert_eq!(
            identities
                .iter()
                .collect::<std::collections::HashSet<_>>()
                .len(),
            4,
            "setup, owner, runtime, and provisioner identities must be separate"
        );

        let initial: (i64, i64, i64, i64) = sqlx::query_as(
            "SELECT (SELECT count(*) FROM public.users), \
                    (SELECT count(*) FROM public.owner_assignment), \
                    (SELECT count(*) FROM public.administrative_audit_events), \
                    (SELECT count(*) FROM public.administrative_action_proofs)",
        )
        .fetch_one(&pools.setup)
        .await
        .expect("verify fresh isolated RBAC state");
        assert_eq!(initial, (0, 0, 0, 0));

        let runtime_privileges: bool = sqlx::query_scalar(
            "SELECT has_column_privilege(current_user,'public.users','status','UPDATE') \
                 AND has_table_privilege(current_user,'public.administrative_action_proofs','SELECT') \
                 AND (has_table_privilege(current_user,'public.administrative_action_proofs','UPDATE') \
                      OR has_column_privilege(current_user,'public.administrative_action_proofs','consumed_at','UPDATE')) \
                 AND NOT has_function_privilege(current_user,'public.provision_owner(uuid,uuid)','EXECUTE') \
                 AND NOT EXISTS ( \
                     SELECT 1 FROM unnest(ARRAY[ \
                         'actor_kind','actor_user_id','actor_session_id','target_user_id','action', \
                         'outcome','reason','before_status','after_status','correlation_id', \
                         'actor_effective_role' \
                     ]) AS columns(column_name) \
                     WHERE NOT has_table_privilege(current_user,'public.administrative_audit_events','INSERT') \
                       AND NOT has_column_privilege(current_user,'public.administrative_audit_events',column_name,'INSERT') \
                 )",
        )
        .fetch_one(&pools.runtime)
        .await
        .expect("inspect effective runtime privileges");
        assert!(
            runtime_privileges,
            "runtime lacks the guarded status/audit/proof grants"
        );

        let provisioner_privileges: bool = sqlx::query_scalar(
            "SELECT has_function_privilege(current_user,'public.provision_owner(uuid,uuid)','EXECUTE') \
                 AND has_function_privilege(current_user,'public.owner_provisioning_status(uuid)','EXECUTE') \
                 AND NOT has_function_privilege(current_user,'public.owner_password_hash_is_usable(text)','EXECUTE') \
                 AND NOT has_table_privilege(current_user,'public.users','SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') \
                 AND NOT has_any_column_privilege(current_user,'public.users','SELECT,INSERT,UPDATE,REFERENCES') \
                 AND NOT has_table_privilege(current_user,'public.oauth_accounts','SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') \
                 AND NOT has_table_privilege(current_user,'public.owner_assignment','SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') \
                 AND NOT has_table_privilege(current_user,'public.administrative_audit_events','SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')",
        )
        .fetch_one(&provisioner)
        .await
        .expect("inspect effective provisioner privileges");
        assert!(
            provisioner_privileges,
            "provisioner does not have the restricted provisioning grant set"
        );

        let config = AppConfig {
            jwt_access_secret: JWT_SECRET.into(),
            totp_encryption_key: KEY.into(),
            email_provider: "disabled".into(),
            google_oauth_enabled: false,
            turnstile_enabled: false,
            ..AppConfig::default()
        };
        let state = AppState::new(
            config,
            pools.runtime.clone(),
            None,
            reqwest::Client::new(),
            DynEmailSender::Disabled,
        );
        let secret = Secret::default()
            .to_bytes()
            .expect("create isolated local TOTP secret");
        let key = crypto::totp::parse_totp_key_hex(KEY).expect("parse isolated encryption key");
        let encrypted_secret =
            crypto::totp::encrypt_totp_secret(&key, &secret).expect("encrypt isolated TOTP secret");
        let password_hash = crypto::hash_password(PASSWORD).expect("hash isolated local password");

        Self {
            setup: pools.setup,
            runtime: pools.runtime,
            provisioner,
            state,
            secret,
            encrypted_secret,
            password_hash,
            runtime_role: runtime_identity.1,
            provisioner_role: provisioner_identity.1,
        }
    }

    fn code(&self, actor: &Actor) -> String {
        build_totp(&self.secret, &self.state.config.totp_issuer, &actor.email)
            .expect("build isolated local TOTP verifier")
            .generate_current()
            .expect("generate isolated local TOTP code")
    }

    async fn admin(&self) -> Actor {
        let seeded = create_actor(
            &self.setup,
            "admin",
            &self.password_hash,
            &self.encrypted_secret,
        )
        .await;
        let authenticated =
            authenticate_actor_for_state(&self.state, &seeded, &self.code(&seeded)).await;
        assert_real_local_assurance(&self.setup, &authenticated).await;
        authenticated
    }

    async fn candidate(&self) -> Actor {
        let seeded = create_actor(
            &self.setup,
            "user",
            &self.password_hash,
            &self.encrypted_secret,
        )
        .await;
        let authenticated =
            authenticate_actor_for_state(&self.state, &seeded, &self.code(&seeded)).await;
        assert_real_local_assurance(&self.setup, &authenticated).await;
        authenticated
    }

    async fn issue_suspension(&self, admin: &Actor, candidate: Uuid) -> IssuedActionProof {
        confirm_local(
            &self.state,
            &admin.token,
            candidate,
            SensitiveOperation::SuspendAccount,
            PASSWORD,
            &self.code(admin),
        )
        .await
        .expect("confirm synthetic Admin password and TOTP for the permitted suspension")
    }

    async fn close(self) {
        for pool in [self.setup, self.runtime, self.provisioner] {
            tokio::time::timeout(Duration::from_secs(5), pool.close())
                .await
                .expect("close isolated owner-race pool within five seconds");
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct OwnerRaceAccountFacts {
    base_role: String,
    status: String,
    email_verified: bool,
    has_password: bool,
    totp_enabled: bool,
    security_epoch: i64,
}

async fn owner_race_account_facts(pool: &PgPool, user_id: Uuid) -> OwnerRaceAccountFacts {
    let row: (String, String, bool, bool, bool, i64) = sqlx::query_as(
        "SELECT role::text, status::text, email_verified_at IS NOT NULL, \
                password_hash IS NOT NULL AND password_hash <> '', \
                totp_enabled_at IS NOT NULL, administrative_security_epoch \
         FROM public.users WHERE id = $1",
    )
    .bind(user_id)
    .fetch_one(pool)
    .await
    .expect("read isolated account facts without exposing credential material");
    OwnerRaceAccountFacts {
        base_role: row.0,
        status: row.1,
        email_verified: row.2,
        has_password: row.3,
        totp_enabled: row.4,
        security_epoch: row.5,
    }
}

async fn assert_real_local_assurance(pool: &PgPool, actor: &Actor) {
    let facts = owner_race_account_facts(pool, actor.id).await;
    assert!(matches!(facts.base_role.as_str(), "admin" | "user"));
    assert_eq!(facts.status, "active");
    assert!(facts.email_verified);
    assert!(facts.has_password);
    assert!(facts.totp_enabled);
    assert!(facts.security_epoch >= 0);

    let session: Option<(String, String, DateTime<Utc>, DateTime<Utc>, i64, bool)> =
        sqlx::query_as(
            "SELECT primary_authentication_method::text, second_factor_type::text, \
                    primary_authentication_verified_at, second_factor_verified_at, \
                    administrative_security_epoch, \
                    revoked_at IS NULL AND expires_at > clock_timestamp() \
             FROM public.sessions WHERE id = $1 AND user_id = $2",
        )
        .bind(actor.session)
        .bind(actor.id)
        .fetch_optional(pool)
        .await
        .expect("read actual-login session assurance evidence");
    let (primary, factor, primary_at, factor_at, session_epoch, live) =
        session.expect("actual login must persist its new session");
    assert_eq!(primary, "password");
    assert_eq!(factor, "totp");
    assert!(primary_at <= factor_at);
    assert!(factor_at <= Utc::now());
    assert_eq!(session_epoch, facts.security_epoch);
    assert!(live, "the authenticated session must remain current");
}

async fn wait_for_direct_lock_edge(inspector: &PgPool, waiter_role: &str, blocker_pid: i32) -> i32 {
    let edge = tokio::time::timeout(Duration::from_millis(1_600), async {
        loop {
            let waiters: Vec<(i32, String, Vec<i32>)> = sqlx::query_as(
                "SELECT activity.pid, activity.usename::text, \
                        pg_catalog.pg_blocking_pids(activity.pid) \
                 FROM pg_catalog.pg_stat_activity activity \
                 WHERE activity.datname = current_database() \
                   AND activity.usename = $1 \
                   AND activity.wait_event_type = 'Lock' \
                   AND activity.wait_event = 'transactionid' \
                   AND $2::integer = ANY(pg_catalog.pg_blocking_pids(activity.pid)) \
                   AND EXISTS ( \
                       SELECT 1 FROM pg_catalog.pg_locks waiting_lock \
                       WHERE waiting_lock.pid = activity.pid \
                         AND waiting_lock.locktype = 'transactionid' \
                         AND waiting_lock.mode = 'ShareLock' \
                         AND NOT waiting_lock.granted \
                   )",
            )
            .bind(waiter_role)
            .bind(blocker_pid)
            .fetch_all(inspector)
            .await
            .expect("observe the direct PostgreSQL row-lock blocker edge");
            if !waiters.is_empty() {
                assert_eq!(waiters.len(), 1, "only the assigned waiter may be blocked");
                assert_eq!(waiters[0].1, waiter_role);
                assert!(waiters[0].2.contains(&blocker_pid));
                return waiters[0].0;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("expected one waiter with a transactionid ShareLock row and the exact blocker PID before timeout");
    assert_ne!(edge, blocker_pid, "a backend cannot wait on itself");
    edge
}

async fn proof_is_consumed(pool: &PgPool, proof_id: Uuid) -> bool {
    sqlx::query_scalar(
        "SELECT consumed_at IS NOT NULL FROM public.administrative_action_proofs WHERE id = $1",
    )
    .bind(proof_id)
    .fetch_one(pool)
    .await
    .expect("read action-proof consumption without exposing its secret")
}

async fn owner_projection_digest(
    pool: &PgPool,
    candidate: &Actor,
    admin_id: Uuid,
) -> ([u8; 32], bool) {
    let authority = super::repository::find_account_authority(pool, candidate.id)
        .await
        .expect("read candidate authority before provisioning")
        .expect("candidate authority exists");
    assert_eq!(authority.role, EffectiveRole::User);
    let target = TargetAccount {
        id: candidate.id,
        role: EffectiveRole::Owner,
        status: &authority.status,
        email_verified: authority.email_verified,
        has_local_password: authority.has_local_password,
        has_current_local_totp_proof: authority.has_current_local_totp_proof,
        local_origin_proven: authority.local_origin_proven,
    };
    let allowed =
        SensitiveOperation::SuspendAccount.allows(admin_id, EffectiveRole::Admin, &target);
    let epoch: i64 =
        sqlx::query_scalar("SELECT administrative_security_epoch FROM public.users WHERE id = $1")
            .bind(candidate.id)
            .fetch_one(pool)
            .await
            .expect("read candidate security epoch");
    (
        target_state_digest(&target, &candidate.email, epoch),
        allowed,
    )
}

#[tokio::test]
#[ignore = "requires its own fresh isolated PostgreSQL 19 database and restricted provisioner identity"]
async fn owner_provisioning_commit_serializes_and_protects_candidate_before_guarded_status() {
    let fixture = OwnerRaceFixture::new().await;
    let admin = fixture.admin().await;
    let candidate = fixture.candidate().await;
    let admin_before = owner_race_account_facts(&fixture.setup, admin.id).await;
    let candidate_before = owner_race_account_facts(&fixture.setup, candidate.id).await;
    let proof = fixture.issue_suspension(&admin, candidate.id).await;
    let expected_parameters = SensitiveOperation::SuspendAccount.parameters_digest();
    let proof_facts: (Uuid, Uuid, Uuid, String, Vec<u8>, bool) = sqlx::query_as(
        "SELECT actor_user_id, actor_session_id, target_user_id, action::text, \
                parameters_digest, consumed_at IS NULL \
         FROM public.administrative_action_proofs WHERE id = $1",
    )
    .bind(proof.id())
    .fetch_one(&fixture.setup)
    .await
    .expect("read the proof issued by the local password and TOTP confirmation flow");
    assert_eq!(proof_facts.0, admin.id);
    assert_eq!(proof_facts.1, admin.session);
    assert_eq!(proof_facts.2, candidate.id);
    assert_eq!(proof_facts.3, "suspend_account");
    assert_eq!(proof_facts.4.as_slice(), expected_parameters.as_slice());
    assert!(proof_facts.5);

    let (owner_digest, owner_policy_allows_suspension) =
        owner_projection_digest(&fixture.setup, &candidate, admin.id).await;
    assert!(
        !owner_policy_allows_suspension,
        "the persisted Owner target policy must deny a synthetic Admin suspension"
    );

    let owner_correlation_id = Uuid::new_v4();
    let mut provisioning = fixture
        .provisioner
        .begin()
        .await
        .expect("begin the restricted owner-provisioning transaction");
    let provisioner_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *provisioning)
        .await
        .expect("identify the restricted provisioner backend");
    let owner_event_id: Uuid = sqlx::query_scalar("SELECT public.provision_owner($1, $2)")
        .bind(candidate.id)
        .bind(owner_correlation_id)
        .fetch_one(&mut *provisioning)
        .await
        .expect("provision the eligible candidate inside the uncommitted transaction");
    assert!(!owner_event_id.is_nil());

    let rebound_proof_rows = sqlx::query(
        "UPDATE public.administrative_action_proofs SET target_state_digest = $1 \
         WHERE id = $2 AND target_user_id = $3 AND consumed_at IS NULL",
    )
    .bind(owner_digest.as_slice())
    .bind(proof.id())
    .bind(candidate.id)
    .execute(&fixture.setup)
    .await
    .expect("align the isolated proof digest with the projected Owner state");
    assert_eq!(rebound_proof_rows.rows_affected(), 1);

    let guarded_state = fixture.state.clone();
    let guarded_token = admin.token.clone();
    let guarded_proof_secret = proof.secret().to_owned();
    let guarded_proof_id = proof.id();
    let guarded_candidate_id = candidate.id;
    let guarded_correlation_id = Uuid::new_v4();
    let guarded = tokio::spawn(async move {
        execute_synthetic_status_change(
            &guarded_state,
            &guarded_token,
            guarded_candidate_id,
            guarded_proof_id,
            &guarded_proof_secret,
            guarded_correlation_id,
            None,
        )
        .await
    });
    let blocked_guard_pid =
        wait_for_direct_lock_edge(&fixture.setup, &fixture.runtime_role, provisioner_pid).await;
    assert_ne!(blocked_guard_pid, provisioner_pid);
    provisioning
        .commit()
        .await
        .expect("commit owner assignment and provisioning audit together");

    let guarded_result = tokio::time::timeout(Duration::from_secs(5), guarded)
        .await
        .expect("guarded Admin request resolves after provisioning commits")
        .expect("guarded Admin task does not panic");
    assert!(
        matches!(guarded_result, Err(AppError::Forbidden(_))),
        "the Admin must be denied after Owner authority is reloaded under the row lock"
    );

    let current_authority = super::repository::find_account_authority(&fixture.setup, candidate.id)
        .await
        .expect("resolve candidate effective authority after provisioning")
        .expect("candidate still exists");
    assert_eq!(current_authority.role, EffectiveRole::Owner);
    assert_eq!(
        owner_race_account_facts(&fixture.setup, admin.id).await,
        admin_before
    );
    assert_eq!(
        owner_race_account_facts(&fixture.setup, candidate.id).await,
        candidate_before
    );
    assert_eq!(candidate_before.base_role, "user");
    assert_eq!(candidate_before.status, "active");

    let assigned_owners: i64 =
        sqlx::query_scalar("SELECT count(*) FROM public.owner_assignment WHERE user_id = $1")
            .bind(candidate.id)
            .fetch_one(&fixture.setup)
            .await
            .expect("count the candidate's owner assignment");
    let total_owners: i64 = sqlx::query_scalar("SELECT count(*) FROM public.owner_assignment")
        .fetch_one(&fixture.setup)
        .await
        .expect("verify the singleton owner assignment");
    assert_eq!(assigned_owners, 1);
    assert_eq!(total_owners, 1);

    let owner_audit: Option<(Uuid, String, String, String, Uuid)> = sqlx::query_as(
        "SELECT event_id, action::text, outcome::text, reason::text, correlation_id \
         FROM public.administrative_audit_events \
         WHERE event_id = $1 AND target_user_id = $2",
    )
    .bind(owner_event_id)
    .bind(candidate.id)
    .fetch_optional(&fixture.setup)
    .await
    .expect("read the committed provisioning audit evidence");
    let (audit_id, action, outcome, reason, correlation_id) =
        owner_audit.expect("owner assignment has its exact audit row");
    assert_eq!(audit_id, owner_event_id);
    assert_eq!(action, "owner_provisioned");
    assert_eq!(outcome, "success");
    assert_eq!(reason, "owner_provisioning");
    assert_eq!(correlation_id, owner_correlation_id);

    let proof_digest: Vec<u8> = sqlx::query_scalar(
        "SELECT target_state_digest FROM public.administrative_action_proofs WHERE id = $1",
    )
    .bind(proof.id())
    .fetch_one(&fixture.setup)
    .await
    .expect("read the isolated proof's state binding");
    assert_eq!(proof_digest, owner_digest);
    assert!(
        !proof_is_consumed(&fixture.setup, proof.id()).await,
        "the Owner policy denial must not consume the proof"
    );
    let denied_status_audits: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM public.administrative_audit_events \
         WHERE target_user_id = $1 AND action = 'user_suspended'",
    )
    .bind(candidate.id)
    .fetch_one(&fixture.setup)
    .await
    .expect("confirm the denied protected effect wrote no status audit");
    let total_audits: i64 =
        sqlx::query_scalar("SELECT count(*) FROM public.administrative_audit_events")
            .fetch_one(&fixture.setup)
            .await
            .expect("count all audit rows in the fresh scenario database");
    assert_eq!(denied_status_audits, 0);
    assert_eq!(total_audits, 1);

    assert_real_local_assurance(&fixture.setup, &admin).await;
    fixture.runtime.close().await;
    fixture.setup.close().await;
}

#[tokio::test]
#[ignore = "requires its own fresh isolated PostgreSQL 19 database and restricted provisioner identity"]
async fn guarded_status_commit_serializes_before_provisioner_rechecks_eligibility() {
    let fixture = OwnerRaceFixture::new().await;
    let admin = fixture.admin().await;
    let candidate = fixture.candidate().await;
    let admin_before = owner_race_account_facts(&fixture.setup, admin.id).await;
    let candidate_before = owner_race_account_facts(&fixture.setup, candidate.id).await;
    let proof = fixture.issue_suspension(&admin, candidate.id).await;
    let status_correlation_id = Uuid::new_v4();
    let gate = Arc::new(SyntheticStatusGate::new());

    let guarded_state = fixture.state.clone();
    let guarded_token = admin.token.clone();
    let guarded_proof_secret = proof.secret().to_owned();
    let guarded_proof_id = proof.id();
    let guarded_candidate_id = candidate.id;
    let guarded_gate = gate.clone();
    let guarded = tokio::spawn(async move {
        execute_synthetic_status_change(
            &guarded_state,
            &guarded_token,
            guarded_candidate_id,
            guarded_proof_id,
            &guarded_proof_secret,
            status_correlation_id,
            Some(guarded_gate.as_ref()),
        )
        .await
    });
    let guarded_pid = tokio::time::timeout(Duration::from_millis(1_600), gate.wait_until_entered())
        .await
        .expect("guarded transaction reaches its bounded post-effect barrier")
        .expect("guarded backend PID is delivered by the barrier");
    let guarded_role: Option<String> = sqlx::query_scalar(
        "SELECT usename::text FROM pg_catalog.pg_stat_activity \
         WHERE pid = $1 AND datname = current_database()",
    )
    .bind(guarded_pid)
    .fetch_optional(&fixture.setup)
    .await
    .expect("inspect the guarded backend identity");
    assert_eq!(guarded_role.as_deref(), Some(fixture.runtime_role.as_str()));
    assert!(
        !proof_is_consumed(&fixture.setup, proof.id()).await,
        "proof consumption remains invisible before guarded commit"
    );
    assert_eq!(
        owner_race_account_facts(&fixture.setup, candidate.id).await,
        candidate_before,
        "the uncommitted suspension remains invisible to other transactions"
    );

    let provisioner_pool = fixture.provisioner.clone();
    let provisioner_candidate = candidate.id;
    let provisioner_correlation_id = Uuid::new_v4();
    let (pid_sender, pid_receiver) = tokio::sync::oneshot::channel();
    let provisioner = tokio::spawn(async move {
        let mut transaction = provisioner_pool
            .begin()
            .await
            .map_err(|_| "begin_failed".to_owned())?;
        let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *transaction)
            .await
            .map_err(|_| "backend_pid_failed".to_owned())?;
        if pid_sender.send(pid).is_err() {
            let _ = transaction.rollback().await;
            return Err("waiter_observer_dropped".to_owned());
        }
        let result = sqlx::query_scalar::<_, Uuid>("SELECT public.provision_owner($1, $2)")
            .bind(provisioner_candidate)
            .bind(provisioner_correlation_id)
            .fetch_one(&mut *transaction)
            .await;
        match result {
            Ok(event_id) => {
                transaction
                    .commit()
                    .await
                    .map_err(|_| "commit_failed".to_owned())?;
                Ok(event_id)
            }
            Err(error) => {
                let sqlstate = error
                    .as_database_error()
                    .and_then(|database_error| database_error.code())
                    .map(|code| code.into_owned())
                    .unwrap_or_else(|| "missing_sqlstate".to_owned());
                transaction
                    .rollback()
                    .await
                    .map_err(|_| "rollback_failed".to_owned())?;
                Err(sqlstate)
            }
        }
    });
    let provisioner_pid = tokio::time::timeout(Duration::from_secs(1), pid_receiver)
        .await
        .expect("restricted provisioner starts within one second")
        .expect("provisioner backend PID is delivered before its query");
    let blocked_provisioner_pid =
        wait_for_direct_lock_edge(&fixture.setup, &fixture.provisioner_role, guarded_pid).await;
    assert_eq!(blocked_provisioner_pid, provisioner_pid);

    gate.release()
        .expect("release the guarded status effect after observing the direct blocker edge");
    let guarded_event_id = tokio::time::timeout(Duration::from_secs(5), guarded)
        .await
        .expect("guarded status action commits within its bounded timeout")
        .expect("guarded status task does not panic")
        .expect("guarded Admin status action succeeds");
    assert!(!guarded_event_id.is_nil());
    let provisioner_result = tokio::time::timeout(Duration::from_secs(5), provisioner)
        .await
        .expect("provisioner resolves after the guarded status transaction commits")
        .expect("restricted provisioner task does not panic");
    assert_eq!(provisioner_result, Err("P1001".to_owned()));

    let candidate_after = owner_race_account_facts(&fixture.setup, candidate.id).await;
    assert_eq!(
        candidate_after,
        OwnerRaceAccountFacts {
            status: "suspended".to_owned(),
            ..candidate_before.clone()
        }
    );
    assert_eq!(
        owner_race_account_facts(&fixture.setup, admin.id).await,
        admin_before
    );
    let current_authority = super::repository::find_account_authority(&fixture.setup, candidate.id)
        .await
        .expect("resolve the candidate after the status transition")
        .expect("candidate still exists");
    assert_eq!(current_authority.role, EffectiveRole::User);
    assert_eq!(current_authority.status, "suspended");

    let owner_assignments: i64 = sqlx::query_scalar("SELECT count(*) FROM public.owner_assignment")
        .fetch_one(&fixture.setup)
        .await
        .expect("verify failed provisioning left no Owner assignment");
    let owner_audits: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM public.administrative_audit_events WHERE action = 'owner_provisioned'",
    )
    .fetch_one(&fixture.setup)
    .await
    .expect("verify failed provisioning left no provisioning audit");
    assert_eq!(owner_assignments, 0);
    assert_eq!(owner_audits, 0);

    let status_audit: Option<(
        Uuid,
        String,
        Uuid,
        Uuid,
        Uuid,
        String,
        String,
        String,
        String,
        String,
        Uuid,
        String,
    )> = sqlx::query_as(
        "SELECT event_id, actor_kind::text, actor_user_id, actor_session_id, target_user_id, \
                action::text, outcome::text, reason::text, before_status::text, \
                after_status::text, correlation_id, actor_effective_role::text \
         FROM public.administrative_audit_events \
         WHERE event_id = $1 AND target_user_id = $2",
    )
    .bind(guarded_event_id)
    .bind(candidate.id)
    .fetch_optional(&fixture.setup)
    .await
    .expect("read the committed status-change audit");
    let (
        audit_id,
        actor_kind,
        actor_user_id,
        actor_session_id,
        target_user_id,
        action,
        outcome,
        reason,
        before_status,
        after_status,
        correlation_id,
        actor_effective_role,
    ) = status_audit.expect("guarded status effect has its required audit row");
    assert_eq!(audit_id, guarded_event_id);
    assert_eq!(actor_kind, "user");
    assert_eq!(actor_user_id, admin.id);
    assert_eq!(actor_session_id, admin.session);
    assert_eq!(target_user_id, candidate.id);
    assert_eq!(action, "user_suspended");
    assert_eq!(outcome, "success");
    assert_eq!(reason, "status_change");
    assert_eq!(before_status, "active");
    assert_eq!(after_status, "suspended");
    assert_eq!(correlation_id, status_correlation_id);
    assert_eq!(actor_effective_role, "admin");
    assert!(proof_is_consumed(&fixture.setup, proof.id()).await);

    let total_audits: i64 =
        sqlx::query_scalar("SELECT count(*) FROM public.administrative_audit_events")
            .fetch_one(&fixture.setup)
            .await
            .expect("count all audit rows in the fresh scenario database");
    assert_eq!(total_audits, 1);
    assert_real_local_assurance(&fixture.setup, &admin).await;
    fixture.close().await;
}

async fn create_actor(pool: &PgPool, role: &str, password_hash: &str, encrypted: &str) -> Actor {
    let id = Uuid::new_v4();
    let email = format!("{id}@example.test");
    sqlx::query(
        "INSERT INTO public.users \
         (id,email,role,status,email_verified_at,password_hash,totp_enabled_at,totp_secret_encrypted) \
         VALUES ($1,$2,$3,'active',clock_timestamp(),$4,clock_timestamp() - INTERVAL '10 seconds',$5)",
    )
    .bind(id)
    .bind(&email)
    .bind(role)
    .bind(password_hash)
    .bind(encrypted)
    .execute(pool)
    .await
    .expect("insert isolated actor");
    let session = create_session(pool, id).await;
    let token =
        encode_access_token(JWT_SECRET, id, session, 3_600).expect("sign isolated actor token");
    Actor {
        id,
        session,
        token,
        email,
    }
}

async fn create_session(pool: &PgPool, actor: Uuid) -> Uuid {
    let session = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO public.sessions \
         (id,user_id,expires_at,primary_authentication_method,primary_authentication_verified_at, \
          second_factor_type,second_factor_verified_at,administrative_security_epoch) \
         SELECT $1,id,clock_timestamp() + INTERVAL '1 hour','password', \
                clock_timestamp() - INTERVAL '2 seconds','totp', \
                clock_timestamp() - INTERVAL '1 second',administrative_security_epoch \
         FROM public.users WHERE id=$2",
    )
    .bind(session)
    .bind(actor)
    .execute(pool)
    .await
    .expect("insert isolated assured session");
    session
}

async fn create_target(fixture: &Fixture) -> Uuid {
    create_target_with_id(fixture, Uuid::new_v4()).await
}

async fn create_target_with_id(fixture: &Fixture, target: Uuid) -> Uuid {
    sqlx::query(
        "INSERT INTO public.users \
         (id,email,role,status,email_verified_at,password_hash,totp_enabled_at,totp_secret_encrypted) \
         VALUES ($1,$2,'user','active',clock_timestamp(),$3,clock_timestamp() - INTERVAL '10 seconds',$4)",
    )
    .bind(target)
    .bind(format!("{target}@example.test"))
    .bind(&fixture.password_hash)
    .bind(&fixture.encrypted_secret)
    .execute(&fixture.setup)
    .await
    .expect("insert isolated target");
    sqlx::query(
        "INSERT INTO public.sessions \
         (id,user_id,expires_at,revoked_at,primary_authentication_method, \
          primary_authentication_verified_at,second_factor_type,second_factor_verified_at, \
          administrative_security_epoch) \
         SELECT $1,id,clock_timestamp() - INTERVAL '1 minute',clock_timestamp(), \
                'password',clock_timestamp() - INTERVAL '2 seconds','totp', \
                clock_timestamp() - INTERVAL '1 second',administrative_security_epoch \
         FROM public.users WHERE id=$2",
    )
    .bind(Uuid::new_v4())
    .bind(target)
    .execute(&fixture.setup)
    .await
    .expect("insert expired historical local password and TOTP proof");
    target
}

fn change_role() -> SensitiveOperation {
    SensitiveOperation::ChangeRole {
        previous_role: AssignedRole::User,
        new_role: AssignedRole::Support,
    }
}

async fn state_of(pool: &PgPool, target: Uuid, proof: Uuid) -> (String, bool, i64) {
    sqlx::query_as(
        "SELECT u.role, p.consumed_at IS NOT NULL, \
         (SELECT count(*) FROM public.administrative_audit_events a \
          WHERE a.target_user_id=u.id AND a.action='role_changed' AND a.outcome='success') \
         FROM public.users u JOIN public.administrative_action_proofs p ON p.id=$2 WHERE u.id=$1",
    )
    .bind(target)
    .bind(proof)
    .fetch_one(pool)
    .await
    .expect("inspect committed target, proof and audit")
}

async fn assert_postgres_19(pool: &PgPool) {
    let version: i32 = sqlx::query_scalar("SELECT current_setting('server_version_num')::integer")
        .fetch_one(pool)
        .await
        .expect("read isolated PostgreSQL server version");
    assert!(
        (190_000..200_000).contains(&version),
        "the exact PostgreSQL 19 minor version is required; observed server_version_num={version}"
    );
}

fn assert_attempt_transaction_boundaries(control: &TestRetryControl, expected: usize) {
    let transactions = control
        .attempt_transaction_ids
        .lock()
        .expect("attempt transaction identity lock")
        .clone();
    assert_eq!(
        transactions.len(),
        expected,
        "each applied attempt is recorded"
    );
    assert!(transactions.iter().all(|(pid, _)| *pid > 0));
    let transaction_ids = transactions
        .iter()
        .map(|(_, transaction_id)| transaction_id)
        .collect::<HashSet<_>>();
    assert_eq!(
        transaction_ids.len(),
        expected,
        "every applied attempt must use a distinct PostgreSQL transaction"
    );
}

async fn target_status_and_audit_count(pool: &PgPool, target: Uuid) -> (String, i64) {
    sqlx::query_as(
        "SELECT u.status, (SELECT count(*) FROM public.administrative_audit_events a \
         WHERE a.target_user_id=u.id) FROM public.users u WHERE u.id=$1",
    )
    .bind(target)
    .fetch_one(pool)
    .await
    .expect("inspect committed target status and all administrative audits")
}

async fn target_authority_digest(pool: &PgPool, target: Uuid) -> [u8; 32] {
    let authority = super::repository::find_account_authority(pool, target)
        .await
        .expect("read target authority snapshot")
        .expect("target authority exists");
    let (email, security_epoch): (String, i64) =
        sqlx::query_as("SELECT email, administrative_security_epoch FROM public.users WHERE id=$1")
            .bind(target)
            .fetch_one(pool)
            .await
            .expect("read target digest inputs");
    let account = TargetAccount {
        id: authority.user_id,
        role: authority.role,
        status: &authority.status,
        email_verified: authority.email_verified,
        has_local_password: authority.has_local_password,
        has_current_local_totp_proof: authority.has_current_local_totp_proof,
        local_origin_proven: authority.local_origin_proven,
    };
    super::operation::target_state_digest(&account, &email, security_epoch)
}

async fn expect_rejected(transaction: &mut Transaction<'_, Postgres>, statement: &str) {
    sqlx::query("SAVEPOINT isolated_acl_check")
        .execute(&mut **transaction)
        .await
        .expect("start ACL savepoint");
    let error = sqlx::raw_sql(statement)
        .execute(&mut **transaction)
        .await
        .expect_err("runtime privilege must be denied");
    assert_eq!(
        error
            .as_database_error()
            .and_then(|error| error.code())
            .as_deref(),
        Some("42501")
    );
    sqlx::query("ROLLBACK TO SAVEPOINT isolated_acl_check")
        .execute(&mut **transaction)
        .await
        .expect("restore ACL savepoint");
}

#[tokio::test]
async fn future_administrative_routes_remain_absent() {
    let config = AppConfig {
        jwt_access_secret: JWT_SECRET.into(),
        email_provider: "disabled".into(),
        google_oauth_enabled: false,
        turnstile_enabled: false,
        ..AppConfig::default()
    };
    let pool = sqlx::postgres::PgPoolOptions::new()
        .connect_lazy("postgres://unused@127.0.0.1:1/unused")
        .expect("construct unconnected pool");
    let state = AppState::new(
        config,
        pool,
        None,
        reqwest::Client::new(),
        DynEmailSender::Disabled,
    );
    for path in [
        "/admin",
        "/admin/roles",
        "/admin/sessions",
        "/admin/confirm-access",
    ] {
        for method in [Method::GET, Method::POST] {
            let mut request = Request::builder()
                .method(method)
                .uri(path)
                .body(Body::empty())
                .unwrap();
            request
                .extensions_mut()
                .insert(ConnectInfo("127.0.0.1:4321".parse::<SocketAddr>().unwrap()));
            let response = build_app(state.clone())
                .oneshot(request)
                .await
                .expect("invoke isolated router");
            assert_eq!(
                response.status(),
                StatusCode::NOT_FOUND,
                "unexpected route at {path}"
            );
        }
    }
}

#[tokio::test]
async fn s04_administrative_mail_routes_require_bearer_and_private_responses() {
    let config = AppConfig {
        jwt_access_secret: JWT_SECRET.into(),
        email_provider: "disabled".into(),
        google_oauth_enabled: false,
        turnstile_enabled: false,
        ..AppConfig::default()
    };
    let pool = sqlx::postgres::PgPoolOptions::new()
        .connect_lazy("postgres://unused@127.0.0.1:1/unused")
        .expect("unconnected fixture pool");
    let state = AppState::new(
        config,
        pool,
        None,
        reqwest::Client::new(),
        DynEmailSender::Disabled,
    );
    for suffix in ["password-recovery", "email-verification"] {
        let mut request = Request::builder()
            .method(Method::POST)
            .uri(format!(
                "/admin/users/11111111-1111-4111-8111-111111111111/{suffix}"
            ))
            .header("content-type", "application/json")
            .body(Body::from("{}"))
            .unwrap();
        request
            .extensions_mut()
            .insert(ConnectInfo("127.0.0.1:4321".parse::<SocketAddr>().unwrap()));
        let response = build_app(state.clone()).oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            response.headers().get("cache-control").unwrap(),
            "private, no-store"
        );
        assert_eq!(
            response.headers().get("www-authenticate").unwrap(),
            "Bearer"
        );
    }
}

#[tokio::test]
#[ignore = "requires a fresh authorized isolated PostgreSQL database for this exact selector"]
async fn local_confirmation_and_guarded_effect_are_atomic_and_bound() {
    let fixture = Fixture::new().await;
    let target = create_target(&fixture).await;
    let other_target = create_target(&fixture).await;
    let operation = change_role();

    let mut acl = fixture
        .runtime
        .begin()
        .await
        .expect("start runtime ACL checks");
    for statement in [
        "UPDATE public.administrative_action_proofs SET secret_hash=secret_hash",
        "UPDATE public.administrative_action_proofs SET target_user_id=target_user_id",
        "DELETE FROM public.administrative_action_proofs",
        "TRUNCATE public.administrative_action_proofs",
        "UPDATE public.administrative_audit_events SET reason=reason",
        "DELETE FROM public.administrative_audit_events",
        "TRUNCATE public.administrative_audit_events",
    ] {
        expect_rejected(&mut acl, statement).await;
    }
    acl.rollback().await.expect("finish runtime ACL checks");

    let before_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM public.administrative_action_proofs")
            .fetch_one(&fixture.setup)
            .await
            .expect("count isolated proofs");
    let correct_code = fixture.code(&fixture.owner);
    let wrong_code = if correct_code == "000000" {
        "000001"
    } else {
        "000000"
    };
    for (password, factor) in [
        ("wrong-password", correct_code.as_str()),
        ("", correct_code.as_str()),
        (PASSWORD, wrong_code),
        (PASSWORD, ""),
    ] {
        assert!(confirm_local(
            &fixture.state,
            &fixture.owner.token,
            target,
            operation,
            password,
            factor,
        )
        .await
        .is_err());
    }
    let after_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM public.administrative_action_proofs")
            .fetch_one(&fixture.setup)
            .await
            .expect("count rejected isolated proofs");
    assert_eq!(before_count, after_count);

    let recovery_code = "RECOVER001";
    let recovery_id: Uuid = sqlx::query_scalar(
        "INSERT INTO public.recovery_codes (user_id,code_hash) VALUES ($1,$2) RETURNING id",
    )
    .bind(fixture.owner.id)
    .bind(tokens::sha256_hex(recovery_code))
    .fetch_one(&fixture.setup)
    .await
    .expect("insert a usable isolated recovery code");
    let proof = fixture.issue(&fixture.owner, target, operation).await;
    assert!(confirm_local(
        &fixture.state,
        &fixture.owner.token,
        target,
        operation,
        PASSWORD,
        recovery_code,
    )
    .await
    .is_err());
    let after_recovery: i64 =
        sqlx::query_scalar("SELECT count(*) FROM public.administrative_action_proofs")
            .fetch_one(&fixture.setup)
            .await
            .expect("count proofs after rejected recovery code");
    assert_eq!(after_recovery, after_count + 1);
    let recovery_unused: bool = sqlx::query_scalar(
        "SELECT used_at IS NULL FROM public.recovery_codes WHERE id=$1 AND user_id=$2",
    )
    .bind(recovery_id)
    .bind(fixture.owner.id)
    .fetch_one(&fixture.setup)
    .await
    .expect("inspect isolated recovery-code state");
    assert!(recovery_unused);
    let second_session = create_session(&fixture.setup, fixture.owner.id).await;
    let mut forged = proof.secret().to_owned();
    let first = if forged.starts_with('a') { "b" } else { "a" };
    forged.replace_range(..1, first);
    for (session, test_target, test_operation, secret) in [
        (second_session, target, operation, proof.secret().to_owned()),
        (
            fixture.owner.session,
            other_target,
            operation,
            proof.secret().to_owned(),
        ),
        (
            fixture.owner.session,
            target,
            SensitiveOperation::ChangeRole {
                previous_role: AssignedRole::User,
                new_role: AssignedRole::Admin,
            },
            proof.secret().to_owned(),
        ),
        (
            fixture.owner.session,
            target,
            SensitiveOperation::SuspendAccount,
            proof.secret().to_owned(),
        ),
        (fixture.owner.session, target, operation, forged),
    ] {
        assert!(matches!(
            execute_synthetic(
                &fixture.runtime,
                fixture.owner.id,
                session,
                test_target,
                test_operation,
                proof.id(),
                &secret,
                Uuid::new_v4(),
                false,
            )
            .await,
            Err(AppError::Forbidden(_))
        ));
        assert_eq!(
            state_of(&fixture.setup, target, proof.id()).await,
            ("user".into(), false, 0)
        );
    }
    let other_state: (String, i64) = sqlx::query_as(
        "SELECT u.role, (SELECT count(*) FROM public.administrative_audit_events a \
         WHERE a.target_user_id=u.id AND a.outcome='success') FROM public.users u WHERE u.id=$1",
    )
    .bind(other_target)
    .fetch_one(&fixture.setup)
    .await
    .expect("inspect mismatched target and audit");
    assert_eq!(other_state, ("user".into(), 0));
    assert!(execute_synthetic_with_bearer(
        &fixture.state,
        "invalid-bearer",
        target,
        operation,
        proof.id(),
        proof.secret(),
        Uuid::new_v4(),
        false,
    )
    .await
    .is_err());
    assert_eq!(
        state_of(&fixture.setup, target, proof.id()).await,
        ("user".into(), false, 0)
    );

    let admin = fixture.admin().await;
    let suspend_proof = fixture
        .issue(&fixture.owner, target, SensitiveOperation::SuspendAccount)
        .await;
    assert!(matches!(
        execute_synthetic(
            &fixture.runtime,
            admin.id,
            admin.session,
            target,
            SensitiveOperation::SuspendAccount,
            suspend_proof.id(),
            suspend_proof.secret(),
            Uuid::new_v4(),
            false,
        )
        .await,
        Err(AppError::Forbidden(_))
    ));
    assert!(matches!(
        execute_synthetic(
            &fixture.runtime, fixture.owner.id, fixture.owner.session, target, SensitiveOperation::SuspendAccount,
            suspend_proof.id(), suspend_proof.secret(), Uuid::new_v4(), false,
        ).await,
        Err(AppError::Internal(ref message)) if message == "synthetic effect unavailable for this action"
    ));
    assert_eq!(
        state_of(&fixture.setup, target, suspend_proof.id()).await,
        ("user".into(), false, 0)
    );
    let admin_proof = fixture
        .issue(&admin, target, SensitiveOperation::SuspendAccount)
        .await;
    assert!(confirm_local(
        &fixture.state,
        &admin.token,
        fixture.owner.id,
        SensitiveOperation::SuspendAccount,
        PASSWORD,
        &fixture.code(&admin),
    )
    .await
    .is_err());
    assert!(matches!(
        execute_synthetic(
            &fixture.runtime,
            admin.id,
            admin.session,
            fixture.owner.id,
            SensitiveOperation::SuspendAccount,
            admin_proof.id(),
            admin_proof.secret(),
            Uuid::new_v4(),
            false,
        )
        .await,
        Err(AppError::Forbidden(_))
    ));
    let owner_state: (String, String, bool) = sqlx::query_as(
        "SELECT role,status,EXISTS(SELECT 1 FROM public.owner_assignment WHERE user_id=$1) \
         FROM public.users WHERE id=$1",
    )
    .bind(fixture.owner.id)
    .fetch_one(&fixture.setup)
    .await
    .expect("inspect protected isolated owner");
    assert_eq!(owner_state, ("user".into(), "active".into(), true));
    assert_eq!(
        state_of(&fixture.setup, target, admin_proof.id()).await,
        ("user".into(), false, 0)
    );

    let correlation = Uuid::new_v4();
    let event = execute_synthetic_with_bearer(
        &fixture.state,
        &fixture.owner.token,
        target,
        operation,
        proof.id(),
        proof.secret(),
        correlation,
        false,
    )
    .await
    .expect("commit isolated bound role effect");
    assert_eq!(
        state_of(&fixture.setup, target, proof.id()).await,
        ("support".into(), true, 1)
    );

    let replay_target = create_target(&fixture).await;
    let replay_proof = fixture
        .issue(&fixture.owner, replay_target, operation)
        .await;
    sqlx::query(
        "UPDATE public.administrative_action_proofs SET consumed_at=clock_timestamp() WHERE id=$1",
    )
    .bind(replay_proof.id())
    .execute(&fixture.setup)
    .await
    .expect("consume isolated replay fixture");
    assert!(matches!(
        execute_synthetic(
            &fixture.runtime,
            fixture.owner.id,
            fixture.owner.session,
            replay_target,
            operation,
            replay_proof.id(),
            replay_proof.secret(),
            Uuid::new_v4(),
            false,
        )
        .await,
        Err(AppError::Forbidden(_))
    ));
    assert_eq!(
        state_of(&fixture.setup, replay_target, replay_proof.id()).await,
        ("user".into(), true, 0)
    );
    let recorded: (Uuid, Uuid, String, String, String, Uuid) = sqlx::query_as(
        "SELECT actor_user_id,actor_session_id,actor_effective_role,before_role,after_role,correlation_id \
         FROM public.administrative_audit_events WHERE event_id=$1",
    )
    .bind(event)
    .fetch_one(&fixture.setup)
    .await
    .expect("inspect committed historical actor role");
    assert_eq!(
        recorded,
        (
            fixture.owner.id,
            fixture.owner.session,
            "owner".into(),
            "user".into(),
            "support".into(),
            correlation
        )
    );
    assert!(execute_synthetic_with_bearer(
        &fixture.state,
        &fixture.owner.token,
        target,
        operation,
        proof.id(),
        proof.secret(),
        Uuid::new_v4(),
        false,
    )
    .await
    .is_err());
    assert_eq!(
        state_of(&fixture.setup, target, proof.id()).await,
        ("support".into(), true, 1)
    );

    let failure_target = create_target(&fixture).await;
    let failure_proof = fixture
        .issue(&fixture.owner, failure_target, operation)
        .await;
    let effect_failed = execute_synthetic(
        &fixture.runtime,
        fixture.owner.id,
        fixture.owner.session,
        failure_target,
        operation,
        failure_proof.id(),
        failure_proof.secret(),
        Uuid::new_v4(),
        true,
    )
    .await;
    assert!(matches!(
        effect_failed,
        Err(AppError::Internal(ref message))
            if message.contains("null value in column \"role\"")
                && message.contains("not-null constraint")
    ));
    assert_eq!(
        state_of(&fixture.setup, failure_target, failure_proof.id()).await,
        ("user".into(), false, 0)
    );
    sqlx::raw_sql(
        "CREATE FUNCTION public.aa_rbac_test_reject_audit() RETURNS trigger LANGUAGE plpgsql AS \
         $$ BEGIN RAISE EXCEPTION 'isolated audit fault' USING ERRCODE='P0001'; END $$; \
         CREATE TRIGGER aa_rbac_test_reject_audit BEFORE INSERT ON public.administrative_audit_events \
         FOR EACH ROW EXECUTE FUNCTION public.aa_rbac_test_reject_audit();",
    )
    .execute(&fixture.setup)
    .await
    .expect("install isolated audit fault");
    let audit_failed = execute_synthetic(
        &fixture.runtime,
        fixture.owner.id,
        fixture.owner.session,
        failure_target,
        operation,
        failure_proof.id(),
        failure_proof.secret(),
        Uuid::new_v4(),
        false,
    )
    .await;
    sqlx::raw_sql(
        "DROP TRIGGER aa_rbac_test_reject_audit ON public.administrative_audit_events; \
         DROP FUNCTION public.aa_rbac_test_reject_audit();",
    )
    .execute(&fixture.setup)
    .await
    .expect("remove isolated audit fault");
    assert!(matches!(
        audit_failed,
        Err(AppError::Internal(ref message)) if message.contains("isolated audit fault")
    ));
    assert_eq!(
        state_of(&fixture.setup, failure_target, failure_proof.id()).await,
        ("user".into(), false, 0)
    );
    execute_synthetic(
        &fixture.runtime,
        fixture.owner.id,
        fixture.owner.session,
        failure_target,
        operation,
        failure_proof.id(),
        failure_proof.secret(),
        Uuid::new_v4(),
        false,
    )
    .await
    .expect("reuse proof after rolled back failures");
    assert_eq!(
        state_of(&fixture.setup, failure_target, failure_proof.id()).await,
        ("support".into(), true, 1)
    );

    let stale_target = create_target(&fixture).await;
    let stale_proof = fixture.issue(&fixture.owner, stale_target, operation).await;
    let original_email: String = sqlx::query_scalar("SELECT email FROM public.users WHERE id=$1")
        .bind(stale_target)
        .fetch_one(&fixture.setup)
        .await
        .expect("read isolated target email");
    sqlx::query("UPDATE public.users SET email=$2 WHERE id=$1")
        .bind(stale_target)
        .bind(format!("{}@example.test", Uuid::new_v4()))
        .execute(&fixture.setup)
        .await
        .expect("change isolated target email");
    assert!(execute_synthetic(
        &fixture.runtime,
        fixture.owner.id,
        fixture.owner.session,
        stale_target,
        operation,
        stale_proof.id(),
        stale_proof.secret(),
        Uuid::new_v4(),
        false,
    )
    .await
    .is_err());
    assert_eq!(
        state_of(&fixture.setup, stale_target, stale_proof.id()).await,
        ("user".into(), false, 0)
    );
    sqlx::query("UPDATE public.users SET email=$2, administrative_security_epoch=administrative_security_epoch+1 WHERE id=$1")
        .bind(stale_target).bind(original_email).execute(&fixture.setup).await.expect("change isolated target epoch");
    assert!(execute_synthetic(
        &fixture.runtime,
        fixture.owner.id,
        fixture.owner.session,
        stale_target,
        operation,
        stale_proof.id(),
        stale_proof.secret(),
        Uuid::new_v4(),
        false,
    )
    .await
    .is_err());
    assert_eq!(
        state_of(&fixture.setup, stale_target, stale_proof.id()).await,
        ("user".into(), false, 0)
    );
    fixture.runtime.close().await;
    fixture.setup.close().await;
}

#[tokio::test]
#[ignore = "requires a fresh authorized isolated PostgreSQL database for this exact selector"]
async fn administrative_confirmation_rejects_stale_authority_and_targets() {
    let fixture = Fixture::new().await;
    let target = create_target(&fixture).await;

    let expired = fixture.admin().await;
    sqlx::query(
        "UPDATE public.sessions SET expires_at=clock_timestamp() - INTERVAL '1 second' WHERE id=$1",
    )
    .bind(expired.session)
    .execute(&fixture.setup)
    .await
    .expect("expire isolated administrative session");
    confirmation_denied_without_proof(
        &fixture,
        &expired,
        target,
        SensitiveOperation::SuspendAccount,
        "expired session",
    )
    .await;

    let revoked = fixture.admin().await;
    sqlx::query("UPDATE public.sessions SET revoked_at=clock_timestamp() WHERE id=$1")
        .bind(revoked.session)
        .execute(&fixture.setup)
        .await
        .expect("revoke isolated administrative session");
    confirmation_denied_without_proof(
        &fixture,
        &revoked,
        target,
        SensitiveOperation::SuspendAccount,
        "revoked session",
    )
    .await;

    let recovery_assured = fixture.admin().await;
    sqlx::query(
        "UPDATE public.sessions SET second_factor_type='recovery_code', \
         second_factor_verified_at=clock_timestamp() WHERE id=$1",
    )
    .bind(recovery_assured.session)
    .execute(&fixture.setup)
    .await
    .expect("set isolated recovery-code session assurance");
    confirmation_denied_without_proof(
        &fixture,
        &recovery_assured,
        target,
        SensitiveOperation::SuspendAccount,
        "recovery-code session assurance",
    )
    .await;

    let stale_epoch = fixture.admin().await;
    sqlx::query(
        "UPDATE public.users SET administrative_security_epoch=administrative_security_epoch + 1 \
         WHERE id=$1",
    )
    .bind(stale_epoch.id)
    .execute(&fixture.setup)
    .await
    .expect("advance isolated actor security epoch");
    confirmation_denied_without_proof(
        &fixture,
        &stale_epoch,
        target,
        SensitiveOperation::SuspendAccount,
        "stale security epoch",
    )
    .await;

    for status in ["disabled", "suspended"] {
        let inactive = fixture.admin().await;
        sqlx::query("UPDATE public.users SET status=$2 WHERE id=$1")
            .bind(inactive.id)
            .bind(status)
            .execute(&fixture.setup)
            .await
            .expect("set isolated inactive actor status");
        confirmation_denied_without_proof(
            &fixture,
            &inactive,
            target,
            SensitiveOperation::SuspendAccount,
            status,
        )
        .await;
    }

    let support = create_actor(
        &fixture.setup,
        "support",
        &fixture.password_hash,
        &fixture.encrypted_secret,
    )
    .await;
    confirmation_denied_without_proof(
        &fixture,
        &support,
        target,
        SensitiveOperation::SuspendAccount,
        "insufficient permission",
    )
    .await;

    let administrator = fixture.admin().await;
    confirmation_denied_without_proof(
        &fixture,
        &administrator,
        administrator.id,
        SensitiveOperation::SuspendAccount,
        "self-target",
    )
    .await;

    let peer_administrator = fixture.admin().await;
    confirmation_denied_without_proof(
        &fixture,
        &administrator,
        peer_administrator.id,
        SensitiveOperation::SuspendAccount,
        "peer-administrator target",
    )
    .await;
    confirmation_denied_without_proof(
        &fixture,
        &administrator,
        fixture.owner.id,
        SensitiveOperation::SuspendAccount,
        "protected Owner target",
    )
    .await;

    let owner_only_role_change = fixture.admin().await;
    confirmation_denied_without_proof(
        &fixture,
        &owner_only_role_change,
        target,
        change_role(),
        "Owner-only role transition",
    )
    .await;
}

async fn confirmation_denied_without_proof(
    fixture: &Fixture,
    actor: &Actor,
    target: Uuid,
    operation: SensitiveOperation,
    scenario: &str,
) {
    let result = confirm_local(
        &fixture.state,
        &actor.token,
        target,
        operation,
        PASSWORD,
        &fixture.code(actor),
    )
    .await;
    let status = result.as_ref().err().map(|error| error.status().as_u16());
    assert!(
        status.is_some_and(|status| [401, 403].contains(&status)),
        "{scenario} must be denied by the confirmation boundary; got {status:?}"
    );
    let proofs: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM public.administrative_action_proofs WHERE actor_user_id=$1",
    )
    .bind(actor.id)
    .fetch_one(&fixture.setup)
    .await
    .expect("count proofs for rejected confirmation");
    assert_eq!(proofs, 0, "{scenario} must not issue a proof");
}

#[tokio::test]
#[ignore = "requires a fresh authorized isolated PostgreSQL database for this exact selector"]
async fn action_proofs_persist_each_operation_and_survive_session_refresh_without_extension() {
    let fixture = Fixture::new().await;
    let suspend_target = create_target(&fixture).await;
    let disable_target = create_target(&fixture).await;
    let reactivate_target = create_target(&fixture).await;
    let revoke_target = create_target(&fixture).await;
    let recovery_target = create_target(&fixture).await;
    let verification_target = create_target(&fixture).await;
    let role_target = create_target(&fixture).await;

    sqlx::query("UPDATE public.users SET status='suspended' WHERE id=$1")
        .bind(reactivate_target)
        .execute(&fixture.setup)
        .await
        .expect("prepare suspended reactivation target");
    sqlx::query("UPDATE public.users SET email_verified_at=NULL WHERE id=$1")
        .bind(verification_target)
        .execute(&fixture.setup)
        .await
        .expect("prepare unverified email target");
    let revoked_session = create_session(&fixture.setup, revoke_target).await;

    let cases = [
        (suspend_target, SensitiveOperation::SuspendAccount),
        (disable_target, SensitiveOperation::DisableAccount),
        (reactivate_target, SensitiveOperation::ReactivateAccount),
        (
            revoke_target,
            SensitiveOperation::RevokeSession {
                target_session_id: revoked_session,
            },
        ),
        (
            recovery_target,
            SensitiveOperation::SendPasswordRecoveryEmail,
        ),
        (
            verification_target,
            SensitiveOperation::ResendEmailVerification,
        ),
        (role_target, change_role()),
    ];
    let mut action_tags = Vec::new();

    for (target, operation) in cases {
        let proof = fixture.issue(&fixture.owner, target, operation).await;
        action_tags.push(operation.action_tag());

        let persisted: (
            String,
            Uuid,
            Uuid,
            Uuid,
            String,
            Vec<u8>,
            Vec<u8>,
            i64,
            DateTime<Utc>,
            DateTime<Utc>,
            DateTime<Utc>,
            DateTime<Utc>,
            Option<DateTime<Utc>>,
        ) = sqlx::query_as(
            "SELECT secret_hash, actor_user_id, actor_session_id, target_user_id, action, \
             parameters_digest, target_state_digest, administrative_security_epoch, \
             primary_verified_at, totp_verified_at, confirmed_at, expires_at, consumed_at \
             FROM public.administrative_action_proofs WHERE id=$1",
        )
        .bind(proof.id())
        .fetch_one(&fixture.setup)
        .await
        .expect("read persisted action proof");

        assert_eq!(persisted.0, tokens::hash_refresh_token(proof.secret()));
        assert_ne!(persisted.0, proof.secret());
        assert_eq!(persisted.1, fixture.owner.id);
        assert_eq!(persisted.2, fixture.owner.session);
        assert_eq!(persisted.3, target);
        assert_eq!(persisted.4, operation.action_tag());
        assert_eq!(persisted.5, operation.parameters_digest());
        assert_eq!(persisted.5.len(), 32);
        assert_eq!(persisted.6.len(), 32);
        assert!(persisted.7 >= 0);
        assert!(persisted.8 <= persisted.9);
        assert!(persisted.9 <= persisted.10);
        assert_eq!(persisted.10, persisted.11 - chrono::Duration::minutes(5));
        assert!(persisted.12.is_none());
        let exact_expiry_and_database_freshness: bool = sqlx::query_scalar(
            "SELECT expires_at = confirmed_at + INTERVAL '5 minutes' \
             AND expires_at > clock_timestamp() AND confirmed_at <= clock_timestamp() \
             FROM public.administrative_action_proofs WHERE id=$1",
        )
        .bind(proof.id())
        .fetch_one(&fixture.setup)
        .await
        .expect("verify database-time proof expiration");
        assert!(exact_expiry_and_database_freshness);

        if operation == change_role() {
            let refresh_token = tokens::generate_refresh_token();
            let refresh_hash = tokens::hash_refresh_token(&refresh_token);
            sqlx::query(
                "INSERT INTO public.refresh_tokens \
                 (session_id, token_hash, token_family_id, expires_at) \
                 VALUES ($1, $2, $3, clock_timestamp() + INTERVAL '1 hour')",
            )
            .bind(fixture.owner.session)
            .bind(refresh_hash)
            .bind(Uuid::new_v4())
            .execute(&fixture.setup)
            .await
            .expect("create isolated ordinary refresh token");
            let refreshed = crate::modules::auth::service::refresh(
                &fixture.state,
                crate::modules::auth::dto::RefreshRequest { refresh_token },
                None,
                None,
            )
            .await
            .expect("rotate isolated ordinary session credentials");
            let refreshed_claims = crate::common::jwt::decode_access_token(
                &refreshed.access_token,
                &fixture.state.jwt_access_secret,
            )
            .expect("decode refreshed access token");
            assert_eq!(refreshed_claims.sid, fixture.owner.session);
            let expiry_after_refresh: DateTime<Utc> = sqlx::query_scalar(
                "SELECT expires_at FROM public.administrative_action_proofs WHERE id=$1",
            )
            .bind(proof.id())
            .fetch_one(&fixture.setup)
            .await
            .expect("read proof expiration after refresh");
            assert_eq!(expiry_after_refresh, persisted.11);
            execute_synthetic_with_bearer(
                &fixture.state,
                &refreshed.access_token,
                target,
                operation,
                proof.id(),
                proof.secret(),
                Uuid::new_v4(),
                false,
            )
            .await
            .expect("use exact role proof after ordinary session refresh");
        } else {
            let denied_after_validation = execute_synthetic(
                &fixture.runtime,
                fixture.owner.id,
                fixture.owner.session,
                target,
                operation,
                proof.id(),
                proof.secret(),
                Uuid::new_v4(),
                false,
            )
            .await;
            assert!(matches!(
                denied_after_validation,
                Err(AppError::Internal(message))
                    if message == "synthetic effect unavailable for this action"
            ));
            let unconsumed: bool = sqlx::query_scalar(
                "SELECT consumed_at IS NULL FROM public.administrative_action_proofs WHERE id=$1",
            )
            .bind(proof.id())
            .fetch_one(&fixture.setup)
            .await
            .expect("verify unsupported synthetic effect rolled back proof consumption");
            assert!(unconsumed);
        }
    }

    action_tags.sort_unstable();
    action_tags.dedup();
    assert_eq!(action_tags.len(), cases.len());
}

#[tokio::test]
#[ignore = "requires a fresh authorized isolated PostgreSQL database for this exact selector"]
async fn guarded_action_proofs_reject_missing_unknown_malformed_inconsistent_expiry_and_stale_actor_epoch(
) {
    let fixture = Fixture::new().await;
    let target = create_target(&fixture).await;
    let operation = SensitiveOperation::SuspendAccount;
    let proof = fixture.issue(&fixture.owner, target, operation).await;
    let stale_actor_epoch_proof = fixture.issue(&fixture.owner, target, operation).await;

    for (proof_id, secret) in [
        (Uuid::nil(), proof.secret()),
        (proof.id(), "malformed"),
        (Uuid::new_v4(), proof.secret()),
    ] {
        assert!(matches!(
            execute_synthetic(
                &fixture.runtime,
                fixture.owner.id,
                fixture.owner.session,
                target,
                operation,
                proof_id,
                secret,
                Uuid::new_v4(),
                false,
            )
            .await,
            Err(AppError::Forbidden(_))
        ));
    }

    sqlx::query(
        "ALTER TABLE public.administrative_action_proofs \
         DROP CONSTRAINT administrative_action_proofs_time_check",
    )
    .execute(&fixture.setup)
    .await
    .expect("relax time consistency only in this disposable database");
    sqlx::query(
        "WITH boundary AS (SELECT clock_timestamp() AS now) \
         UPDATE public.administrative_action_proofs proof SET \
             primary_verified_at=boundary.now - INTERVAL '3 seconds', \
             totp_verified_at=boundary.now - INTERVAL '2 seconds', \
             confirmed_at=boundary.now - INTERVAL '1 second', \
             expires_at=boundary.now - INTERVAL '1 second' \
         FROM boundary WHERE proof.id=$1",
    )
    .bind(proof.id())
    .execute(&fixture.setup)
    .await
    .expect("set deterministic expired proof boundary");
    assert!(matches!(
        execute_synthetic(
            &fixture.runtime,
            fixture.owner.id,
            fixture.owner.session,
            target,
            operation,
            proof.id(),
            proof.secret(),
            Uuid::new_v4(),
            false,
        )
        .await,
        Err(AppError::Forbidden(_))
    ));

    sqlx::query(
        "WITH boundary AS (SELECT clock_timestamp() AS now) \
         UPDATE public.administrative_action_proofs proof SET \
             primary_verified_at=boundary.now - INTERVAL '3 seconds', \
             totp_verified_at=boundary.now - INTERVAL '2 seconds', \
             confirmed_at=boundary.now - INTERVAL '1 second', \
             expires_at=boundary.now + INTERVAL '6 minutes' \
         FROM boundary WHERE proof.id=$1",
    )
    .bind(proof.id())
    .execute(&fixture.setup)
    .await
    .expect("set deterministic excessive proof lifetime");
    assert!(matches!(
        execute_synthetic(
            &fixture.runtime,
            fixture.owner.id,
            fixture.owner.session,
            target,
            operation,
            proof.id(),
            proof.secret(),
            Uuid::new_v4(),
            false,
        )
        .await,
        Err(AppError::Forbidden(_))
    ));

    sqlx::query(
        "WITH boundary AS (SELECT clock_timestamp() AS now) \
         UPDATE public.administrative_action_proofs proof SET \
             primary_verified_at=boundary.now - INTERVAL '3 seconds', \
             totp_verified_at=boundary.now - INTERVAL '2 seconds', \
             confirmed_at=boundary.now + INTERVAL '1 minute', \
             expires_at=boundary.now + INTERVAL '6 minutes' \
         FROM boundary WHERE proof.id=$1",
    )
    .bind(proof.id())
    .execute(&fixture.setup)
    .await
    .expect("set future confirmation with otherwise bounded expiration");
    assert!(matches!(
        execute_synthetic(
            &fixture.runtime,
            fixture.owner.id,
            fixture.owner.session,
            target,
            operation,
            proof.id(),
            proof.secret(),
            Uuid::new_v4(),
            false,
        )
        .await,
        Err(AppError::Forbidden(_))
    ));

    let unconsumed: bool = sqlx::query_scalar(
        "SELECT consumed_at IS NULL FROM public.administrative_action_proofs WHERE id=$1",
    )
    .bind(proof.id())
    .fetch_one(&fixture.setup)
    .await
    .expect("verify rejected invalid expiration remained unconsumed");
    assert!(unconsumed);
    assert_eq!(
        target_status_and_audit_count(&fixture.setup, target).await,
        ("active".into(), 0),
        "invalid expiration must not change target status or append any target audit"
    );

    let epoch_rows = sqlx::query(
        "WITH advanced AS (\
             UPDATE public.users \
             SET administrative_security_epoch = administrative_security_epoch + 1 \
             WHERE id = $1 \
             RETURNING id, administrative_security_epoch \
         ) \
         UPDATE public.sessions session \
         SET administrative_security_epoch = advanced.administrative_security_epoch \
         FROM advanced \
         WHERE session.id = $2 AND session.user_id = advanced.id",
    )
    .bind(fixture.owner.id)
    .bind(fixture.owner.session)
    .execute(&fixture.setup)
    .await
    .expect("advance actor epoch while preserving current synthetic session assurance");
    assert_eq!(epoch_rows.rows_affected(), 1);
    let (
        actor_epoch,
        proof_epoch,
        session_epoch,
        actor_authorized,
        session_live,
        session_assured,
        session_fresh,
        session_epoch_current,
    ): (i64, i64, i64, bool, bool, bool, bool, bool) = sqlx::query_as(
        "SELECT u.administrative_security_epoch, \
                p.administrative_security_epoch, \
                s.administrative_security_epoch, \
                u.role = 'user' AND u.status = 'active' \
                    AND u.email_verified_at IS NOT NULL \
                    AND EXISTS (SELECT 1 FROM public.owner_assignment assignment \
                                WHERE assignment.user_id = u.id), \
                s.revoked_at IS NULL AND s.expires_at > clock_timestamp(), \
                s.primary_authentication_method = 'password' \
                    AND s.second_factor_type = 'totp', \
                s.primary_authentication_verified_at <= s.second_factor_verified_at \
                    AND s.second_factor_verified_at <= clock_timestamp() \
                    AND s.primary_authentication_verified_at > clock_timestamp() - INTERVAL '5 minutes' \
                    AND s.second_factor_verified_at > clock_timestamp() - INTERVAL '5 minutes', \
                s.administrative_security_epoch = u.administrative_security_epoch \
         FROM public.users u \
         JOIN public.sessions s ON s.user_id = u.id \
         JOIN public.administrative_action_proofs p \
           ON p.actor_user_id = u.id AND p.actor_session_id = s.id \
         WHERE u.id = $1 AND s.id = $2 AND p.id = $3",
    )
    .bind(fixture.owner.id)
    .bind(fixture.owner.session)
    .bind(stale_actor_epoch_proof.id())
    .fetch_one(&fixture.setup)
    .await
    .expect("inspect stale proof against current actor and session state");
    assert!(actor_epoch > proof_epoch);
    assert_eq!(actor_epoch, session_epoch);
    assert_eq!(
        (
            actor_authorized,
            session_live,
            session_assured,
            session_fresh,
            session_epoch_current,
        ),
        (true, true, true, true, true)
    );
    assert!(matches!(
        execute_synthetic(
            &fixture.runtime,
            fixture.owner.id,
            fixture.owner.session,
            target,
            operation,
            stale_actor_epoch_proof.id(),
            stale_actor_epoch_proof.secret(),
            Uuid::new_v4(),
            false,
        )
        .await,
        Err(AppError::Forbidden(_))
    ));
    let stale_epoch_proof_unconsumed: bool = sqlx::query_scalar(
        "SELECT consumed_at IS NULL FROM public.administrative_action_proofs WHERE id=$1",
    )
    .bind(stale_actor_epoch_proof.id())
    .fetch_one(&fixture.setup)
    .await
    .expect("verify stale-epoch rejection left proof unconsumed");
    assert!(stale_epoch_proof_unconsumed);
    assert_eq!(
        target_status_and_audit_count(&fixture.setup, target).await,
        ("active".into(), 0),
        "a stale actor epoch must not change target status or append any target audit"
    );
}

#[tokio::test]
#[ignore = "requires a fresh authorized isolated PostgreSQL database for this exact selector"]
async fn guarded_action_proof_rejects_target_google_linked_before_local_origin_proof() {
    let fixture = Fixture::new().await;
    let target = create_target(&fixture).await;
    let operation = change_role();
    let proof = fixture.issue(&fixture.owner, target, operation).await;

    sqlx::query(
        "INSERT INTO public.oauth_accounts \
         (id, user_id, provider, provider_account_id, provider_email_verified, created_at) \
         VALUES ($1, $2, 'google', $3, TRUE, clock_timestamp() - INTERVAL '1 minute')",
    )
    .bind(Uuid::new_v4())
    .bind(target)
    .bind(format!("linked-google-before-proof-{target}"))
    .execute(&fixture.setup)
    .await
    .expect("link Google before the target's only local-origin proof");

    assert!(matches!(
        execute_synthetic(
            &fixture.runtime,
            fixture.owner.id,
            fixture.owner.session,
            target,
            operation,
            proof.id(),
            proof.secret(),
            Uuid::new_v4(),
            false,
        )
        .await,
        Err(AppError::Forbidden(_))
    ));
    assert_eq!(
        state_of(&fixture.setup, target, proof.id()).await,
        ("user".into(), false, 0),
        "a changed origin fact must not consume proof, change role, or append success audit"
    );

    fixture.runtime.close().await;
    fixture.setup.close().await;
}

#[tokio::test]
#[ignore = "requires a fresh authorized isolated PostgreSQL database for this exact selector"]
async fn guarded_role_promotion_denies_equal_local_and_google_origin_timestamps() {
    let fixture = Fixture::new().await;
    let target = create_target(&fixture).await;
    let (historical_session, historical_created_at): (Uuid, DateTime<Utc>) =
        sqlx::query_as("SELECT id, created_at FROM public.sessions WHERE user_id = $1")
            .bind(target)
            .fetch_one(&fixture.setup)
            .await
            .expect("read the target's only local authentication session");
    let operation = change_role();
    let proof = fixture.issue(&fixture.owner, target, operation).await;

    let linked_at: DateTime<Utc> = sqlx::query_scalar(
        "INSERT INTO public.oauth_accounts \
         (id, user_id, provider, provider_account_id, provider_email_verified, created_at) \
         VALUES ($1, $2, 'google', $3, TRUE, $4) RETURNING created_at",
    )
    .bind(Uuid::new_v4())
    .bind(target)
    .bind(format!("linked-google-equal-origin-{target}"))
    .bind(historical_created_at)
    .fetch_one(&fixture.setup)
    .await
    .expect("link Google at the local session's exact database timestamp");
    assert_eq!(linked_at, historical_created_at);
    assert!(
        !super::service::evaluate_role_change_policy(
            &fixture.state,
            &fixture.owner.token,
            target,
            AssignedRole::Support,
        )
        .await
        .expect("evaluate equal-time ambiguous account origin"),
        "equal timestamps do not prove that local authentication predates Google linking"
    );

    assert!(matches!(
        execute_synthetic(
            &fixture.runtime,
            fixture.owner.id,
            fixture.owner.session,
            target,
            operation,
            proof.id(),
            proof.secret(),
            Uuid::new_v4(),
            false,
        )
        .await,
        Err(AppError::Forbidden(_))
    ));
    assert_eq!(
        state_of(&fixture.setup, target, proof.id()).await,
        ("user".into(), false, 0),
        "ambiguous origin must not consume proof, change role, or append success audit"
    );
    let persisted_times: (DateTime<Utc>, DateTime<Utc>) = sqlx::query_as(
        "SELECT session.created_at, identity.created_at FROM public.sessions session \
         JOIN public.oauth_accounts identity ON identity.user_id = session.user_id \
         WHERE session.id = $1 AND session.user_id = $2 AND identity.provider = 'google'",
    )
    .bind(historical_session)
    .bind(target)
    .fetch_one(&fixture.setup)
    .await
    .expect("confirm equal local and Google origin timestamps remain persisted");
    assert_eq!(persisted_times.0, persisted_times.1);

    fixture.runtime.close().await;
    fixture.setup.close().await;
}

#[tokio::test]
#[ignore = "requires a fresh authorized isolated PostgreSQL database for this exact selector"]
async fn guarded_eligible_local_user_promotion_to_admin_commits_authoritative_state() {
    let fixture = Fixture::new().await;
    let target = create_target(&fixture).await;
    let operation = SensitiveOperation::ChangeRole {
        previous_role: AssignedRole::User,
        new_role: AssignedRole::Admin,
    };
    let proof = fixture.issue(&fixture.owner, target, operation).await;
    assert_eq!(
        state_of(&fixture.setup, target, proof.id()).await,
        ("user".into(), false, 0),
        "eligible local User starts with an unconsumed proof and no success audit"
    );

    let correlation = Uuid::new_v4();
    let event = execute_synthetic(
        &fixture.runtime,
        fixture.owner.id,
        fixture.owner.session,
        target,
        operation,
        proof.id(),
        proof.secret(),
        correlation,
        false,
    )
    .await
    .expect("commit eligible local User promotion to Admin");
    assert_eq!(
        state_of(&fixture.setup, target, proof.id()).await,
        ("admin".into(), true, 1),
        "the committed Admin promotion consumes its proof and appends exactly one success audit"
    );

    let recorded: (Uuid, Uuid, String, String, String, Uuid) = sqlx::query_as(
        "SELECT actor_user_id,actor_session_id,actor_effective_role,before_role,after_role,correlation_id \
         FROM public.administrative_audit_events WHERE event_id=$1",
    )
    .bind(event)
    .fetch_one(&fixture.setup)
    .await
    .expect("inspect committed Admin role-promotion audit");
    assert_eq!(
        recorded,
        (
            fixture.owner.id,
            fixture.owner.session,
            "owner".into(),
            "user".into(),
            "admin".into(),
            correlation
        )
    );

    let historical_state: (bool, bool) = sqlx::query_as(
        "SELECT expires_at <= clock_timestamp(), revoked_at IS NOT NULL \
         FROM public.sessions WHERE user_id=$1",
    )
    .bind(target)
    .fetch_one(&fixture.setup)
    .await
    .expect("confirm expired and revoked local evidence still supports origin");
    assert_eq!(historical_state, (true, true));

    fixture.runtime.close().await;
    fixture.setup.close().await;
}

#[tokio::test]
#[ignore = "requires a fresh authorized isolated PostgreSQL database for this exact selector"]
async fn guarded_role_promotion_accepts_expired_revoked_mixed_identity_evidence() {
    let fixture = Fixture::new().await;
    let target = create_target(&fixture).await;
    let (historical_session, historical_created_at, expired, revoked, valid_local_proof): (
        Uuid,
        DateTime<Utc>,
        bool,
        bool,
        bool,
    ) = sqlx::query_as(
        "SELECT s.id, s.created_at, s.expires_at <= clock_timestamp(), \
                s.revoked_at IS NOT NULL, \
                s.primary_authentication_method = 'password' \
                    AND s.primary_authentication_verified_at IS NOT NULL \
                    AND s.second_factor_type = 'totp' \
                    AND s.second_factor_verified_at IS NOT NULL \
                    AND u.totp_enabled_at IS NOT NULL \
                    AND u.totp_enabled_at <= clock_timestamp() \
                    AND u.totp_secret_encrypted IS NOT NULL \
                    AND u.totp_secret_encrypted <> '' \
                    AND s.created_at >= u.totp_enabled_at \
                    AND s.created_at <= clock_timestamp() \
                    AND s.primary_authentication_verified_at <= s.second_factor_verified_at \
                    AND s.second_factor_verified_at <= clock_timestamp() \
                    AND u.administrative_security_epoch >= 0 \
                    AND s.administrative_security_epoch = u.administrative_security_epoch \
         FROM public.sessions s JOIN public.users u ON u.id = s.user_id \
         WHERE s.user_id = $1",
    )
    .bind(target)
    .fetch_one(&fixture.setup)
    .await
    .expect("inspect expired and revoked target authentication evidence");
    assert!(expired);
    assert!(revoked);
    assert!(valid_local_proof);

    let google_linked_at: DateTime<Utc> = sqlx::query_scalar(
        "INSERT INTO public.oauth_accounts \
         (id, user_id, provider, provider_account_id, provider_email_verified, created_at) \
         VALUES ($1, $2, 'google', $3, TRUE, clock_timestamp()) RETURNING created_at",
    )
    .bind(Uuid::new_v4())
    .bind(target)
    .bind(format!("linked-google-after-local-origin-{target}"))
    .fetch_one(&fixture.setup)
    .await
    .expect("link Google after local authentication evidence");
    assert!(historical_created_at < google_linked_at);

    let operation = change_role();
    let proof = fixture.issue(&fixture.owner, target, operation).await;
    assert_eq!(
        state_of(&fixture.setup, target, proof.id()).await,
        ("user".into(), false, 0),
        "the eligible mixed target starts as User with an unconsumed proof and no success audit"
    );

    let correlation = Uuid::new_v4();
    let event = execute_synthetic(
        &fixture.runtime,
        fixture.owner.id,
        fixture.owner.session,
        target,
        operation,
        proof.id(),
        proof.secret(),
        correlation,
        false,
    )
    .await
    .expect("commit promotion using expired and revoked historical local evidence");
    assert_eq!(
        state_of(&fixture.setup, target, proof.id()).await,
        ("support".into(), true, 1),
        "the committed promotion consumes its proof and appends exactly one success audit"
    );
    let recorded: (Uuid, Uuid, String, String, String, Uuid) = sqlx::query_as(
        "SELECT actor_user_id,actor_session_id,actor_effective_role,before_role,after_role,correlation_id \
         FROM public.administrative_audit_events WHERE event_id=$1",
    )
    .bind(event)
    .fetch_one(&fixture.setup)
    .await
    .expect("inspect committed role-promotion audit");
    assert_eq!(
        recorded,
        (
            fixture.owner.id,
            fixture.owner.session,
            "owner".into(),
            "user".into(),
            "support".into(),
            correlation
        )
    );
    let historical_state: (bool, bool) = sqlx::query_as(
        "SELECT expires_at <= clock_timestamp(), revoked_at IS NOT NULL \
         FROM public.sessions WHERE id=$1 AND user_id=$2",
    )
    .bind(historical_session)
    .bind(target)
    .fetch_one(&fixture.setup)
    .await
    .expect("confirm historical evidence remains unchanged");
    assert_eq!(historical_state, (true, true));

    fixture.runtime.close().await;
    fixture.setup.close().await;
}

#[tokio::test]
#[ignore = "requires a fresh authorized isolated PostgreSQL database for this exact selector"]
async fn guarded_role_promotion_denies_after_only_pre_google_session_is_removed() {
    let fixture = Fixture::new().await;
    let target = create_target(&fixture).await;
    let (historical_session, historical_created_at): (Uuid, DateTime<Utc>) =
        sqlx::query_as("SELECT id, created_at FROM public.sessions WHERE user_id = $1")
            .bind(target)
            .fetch_one(&fixture.setup)
            .await
            .expect("read the target's only local authentication session");
    let google_linked_at: DateTime<Utc> = sqlx::query_scalar(
        "INSERT INTO public.oauth_accounts \
         (id, user_id, provider, provider_account_id, provider_email_verified, created_at) \
         VALUES ($1, $2, 'google', $3, TRUE, clock_timestamp()) RETURNING created_at",
    )
    .bind(Uuid::new_v4())
    .bind(target)
    .bind(format!("linked-google-before-evidence-removal-{target}"))
    .fetch_one(&fixture.setup)
    .await
    .expect("link Google after the target's local authentication session");
    assert!(historical_created_at < google_linked_at);

    sqlx::query(
        "UPDATE public.users \
         SET administrative_security_epoch = administrative_security_epoch + 1 \
         WHERE id = $1",
    )
    .bind(target)
    .execute(&fixture.setup)
    .await
    .expect("advance target epoch independently from its retained origin evidence");
    let (current_proof_session, current_proof_created_at): (Uuid, DateTime<Utc>) = sqlx::query_as(
        "INSERT INTO public.sessions \
         (id,user_id,expires_at,revoked_at,primary_authentication_method, \
          primary_authentication_verified_at,second_factor_type,second_factor_verified_at, \
          administrative_security_epoch) \
         SELECT $2,id,clock_timestamp() - INTERVAL '1 minute',clock_timestamp(), \
                'password',clock_timestamp() - INTERVAL '2 seconds','totp', \
                clock_timestamp() - INTERVAL '1 second',administrative_security_epoch \
         FROM public.users WHERE id=$1 RETURNING id,created_at",
    )
    .bind(target)
    .bind(Uuid::new_v4())
    .fetch_one(&fixture.setup)
    .await
    .expect("insert current-epoch local TOTP evidence after Google linking");
    assert!(google_linked_at < current_proof_created_at);

    let local_origin_evidence_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM public.sessions s \
         WHERE s.user_id = $1 \
           AND s.primary_authentication_method = 'password' \
           AND s.primary_authentication_verified_at IS NOT NULL \
           AND s.created_at < ( \
               SELECT MIN(g.created_at) FROM public.oauth_accounts g \
               WHERE g.user_id = $1 AND g.provider = 'google' \
           ) \
           AND s.created_at <= clock_timestamp()",
    )
    .bind(target)
    .fetch_one(&fixture.setup)
    .await
    .expect("count authoritative pre-link local origin evidence");
    assert_eq!(local_origin_evidence_count, 1);
    let current_totp_evidence_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM public.sessions s \
         JOIN public.users u ON u.id = s.user_id \
         WHERE s.id = $2 AND s.user_id = $1 \
           AND s.primary_authentication_method = 'password' \
           AND s.primary_authentication_verified_at IS NOT NULL \
           AND s.second_factor_type = 'totp' \
           AND s.second_factor_verified_at IS NOT NULL \
           AND u.totp_enabled_at IS NOT NULL \
           AND u.totp_enabled_at <= clock_timestamp() \
           AND u.totp_secret_encrypted IS NOT NULL \
           AND u.totp_secret_encrypted <> '' \
           AND s.created_at >= u.totp_enabled_at \
           AND s.created_at <= clock_timestamp() \
           AND s.primary_authentication_verified_at <= s.second_factor_verified_at \
           AND s.second_factor_verified_at <= clock_timestamp() \
           AND u.administrative_security_epoch >= 0 \
           AND s.administrative_security_epoch = u.administrative_security_epoch",
    )
    .bind(target)
    .bind(current_proof_session)
    .fetch_one(&fixture.setup)
    .await
    .expect("count current-epoch local TOTP evidence independently of origin");
    assert_eq!(current_totp_evidence_count, 1);

    let operation = change_role();
    let proof = fixture.issue(&fixture.owner, target, operation).await;
    assert_eq!(
        state_of(&fixture.setup, target, proof.id()).await,
        ("user".into(), false, 0),
        "the candidate is eligible while its sole pre-link local evidence exists"
    );

    let deleted = sqlx::query("DELETE FROM public.sessions WHERE id=$1 AND user_id=$2")
        .bind(historical_session)
        .bind(target)
        .execute(&fixture.setup)
        .await
        .expect("remove the synthetic target's only pre-link local session");
    assert_eq!(deleted.rows_affected(), 1);
    let remaining_local_origin_evidence: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM public.sessions s \
         WHERE s.user_id = $1 \
           AND s.primary_authentication_method = 'password' \
           AND s.primary_authentication_verified_at IS NOT NULL \
           AND s.created_at < ( \
               SELECT MIN(g.created_at) FROM public.oauth_accounts g \
               WHERE g.user_id = $1 AND g.provider = 'google' \
           ) \
           AND s.created_at <= clock_timestamp()",
    )
    .bind(target)
    .fetch_one(&fixture.setup)
    .await
    .expect("verify local origin evidence is absent after deletion");
    assert_eq!(remaining_local_origin_evidence, 0);
    let retained_current_totp_evidence: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM public.sessions s \
         JOIN public.users u ON u.id = s.user_id \
         WHERE s.id = $2 AND s.user_id = $1 \
           AND s.primary_authentication_method = 'password' \
           AND s.primary_authentication_verified_at IS NOT NULL \
           AND s.second_factor_type = 'totp' \
           AND s.second_factor_verified_at IS NOT NULL \
           AND u.totp_enabled_at IS NOT NULL \
           AND u.totp_enabled_at <= clock_timestamp() \
           AND u.totp_secret_encrypted IS NOT NULL \
           AND u.totp_secret_encrypted <> '' \
           AND s.created_at >= u.totp_enabled_at \
           AND s.created_at <= clock_timestamp() \
           AND s.primary_authentication_verified_at <= s.second_factor_verified_at \
           AND s.second_factor_verified_at <= clock_timestamp() \
           AND u.administrative_security_epoch >= 0 \
           AND s.administrative_security_epoch = u.administrative_security_epoch",
    )
    .bind(target)
    .bind(current_proof_session)
    .fetch_one(&fixture.setup)
    .await
    .expect("verify current-epoch TOTP evidence remains after origin removal");
    assert_eq!(retained_current_totp_evidence, 1);
    let google_link_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM public.oauth_accounts WHERE user_id=$1 AND provider='google'",
    )
    .bind(target)
    .fetch_one(&fixture.setup)
    .await
    .expect("verify the existing Google identity link is preserved");
    assert_eq!(google_link_count, 1);

    assert!(matches!(
        execute_synthetic(
            &fixture.runtime,
            fixture.owner.id,
            fixture.owner.session,
            target,
            operation,
            proof.id(),
            proof.secret(),
            Uuid::new_v4(),
            false,
        )
        .await,
        Err(AppError::Forbidden(_))
    ));
    assert_eq!(
        state_of(&fixture.setup, target, proof.id()).await,
        ("user".into(), false, 0),
        "missing local origin evidence must leave role, proof consumption, and success audit unchanged"
    );

    fixture.runtime.close().await;
    fixture.setup.close().await;
}

#[tokio::test]
#[ignore = "requires a fresh authorized isolated PostgreSQL database for this exact selector"]
async fn guarded_action_proof_rejects_target_totp_proof_before_current_enrollment() {
    let fixture = Fixture::new().await;
    let target = create_target(&fixture).await;
    let operation = change_role();
    let proof = fixture.issue(&fixture.owner, target, operation).await;

    let (target_session, prior_session_created_at): (Uuid, DateTime<Utc>) =
        sqlx::query_as("SELECT id, created_at FROM public.sessions WHERE user_id = $1")
            .bind(target)
            .fetch_one(&fixture.setup)
            .await
            .expect("read target's historical TOTP proof");
    sqlx::query(
        "UPDATE public.users SET totp_enabled_at = $2 + INTERVAL '1 microsecond' \
         WHERE id = $1",
    )
    .bind(target)
    .bind(prior_session_created_at)
    .execute(&fixture.setup)
    .await
    .expect("move target enrollment after its old TOTP proof");
    let current_epoch: i64 =
        sqlx::query_scalar("SELECT administrative_security_epoch FROM public.users WHERE id = $1")
            .bind(target)
            .fetch_one(&fixture.setup)
            .await
            .expect("read target current security epoch");
    sqlx::query("UPDATE public.sessions SET administrative_security_epoch = $2 WHERE id = $1")
        .bind(target_session)
        .bind(current_epoch)
        .execute(&fixture.setup)
        .await
        .expect("synthetically rebind old target proof to current epoch");
    let target_proof_facts: (bool, bool, bool) = sqlx::query_as(
        "SELECT s.created_at < u.totp_enabled_at, \
                s.administrative_security_epoch = u.administrative_security_epoch, \
                s.created_at <= clock_timestamp() AND u.totp_enabled_at < clock_timestamp() \
         FROM public.sessions s JOIN public.users u ON u.id = s.user_id \
         WHERE s.id = $1 AND u.id = $2",
    )
    .bind(target_session)
    .bind(target)
    .fetch_one(&fixture.setup)
    .await
    .expect("inspect target proof enrollment boundary");
    assert_eq!(target_proof_facts, (true, true, true));

    assert!(matches!(
        execute_synthetic(
            &fixture.runtime,
            fixture.owner.id,
            fixture.owner.session,
            target,
            operation,
            proof.id(),
            proof.secret(),
            Uuid::new_v4(),
            false,
        )
        .await,
        Err(AppError::Forbidden(_))
    ));
    assert_eq!(
        state_of(&fixture.setup, target, proof.id()).await,
        ("user".into(), false, 0),
        "pre-enrollment target proof must not consume proof, change role, or append success audit"
    );

    fixture.runtime.close().await;
    fixture.setup.close().await;
}

#[tokio::test]
#[ignore = "requires a fresh authorized isolated PostgreSQL database for this exact selector"]
async fn guarded_action_proof_rejects_actor_session_totp_proof_before_current_enrollment() {
    let fixture = Fixture::new().await;
    let target = create_target(&fixture).await;
    let operation = change_role();
    let proof = fixture.issue(&fixture.owner, target, operation).await;
    let current_session = create_session(&fixture.setup, fixture.owner.id).await;

    sqlx::query(
        "UPDATE public.sessions s SET \
             created_at = u.totp_enabled_at - INTERVAL '1 second', \
             primary_authentication_method = 'password', \
             primary_authentication_verified_at = u.totp_enabled_at - INTERVAL '2 seconds', \
             second_factor_type = 'totp', \
             second_factor_verified_at = u.totp_enabled_at - INTERVAL '1 second', \
             administrative_security_epoch = u.administrative_security_epoch \
         FROM public.users u WHERE s.id = $1 AND u.id = $2",
    )
    .bind(fixture.owner.session)
    .bind(fixture.owner.id)
    .execute(&fixture.setup)
    .await
    .expect("rebind the presented session to a pre-enrollment TOTP proof");
    let session_facts: (bool, bool, bool) = sqlx::query_as(
        "SELECT presented.created_at < u.totp_enabled_at, \
                presented.administrative_security_epoch = u.administrative_security_epoch, \
                current_proof.created_at >= u.totp_enabled_at \
         FROM public.users u \
         JOIN public.sessions presented ON presented.id = $2 AND presented.user_id = u.id \
         JOIN public.sessions current_proof ON current_proof.id = $3 AND current_proof.user_id = u.id \
         WHERE u.id = $1",
    )
    .bind(fixture.owner.id)
    .bind(fixture.owner.session)
    .bind(current_session)
    .fetch_one(&fixture.setup)
    .await
    .expect("inspect actor proof enrollment boundary");
    assert_eq!(session_facts, (true, true, true));
    assert!(!super::service::evaluate_global_policy(
        &fixture.state,
        &fixture.owner.token,
        crate::modules::rbac::policy::Permission::AccessAdministrativePanel,
    )
    .await
    .expect("evaluate the stale actor session"));

    assert!(matches!(
        execute_synthetic(
            &fixture.runtime,
            fixture.owner.id,
            fixture.owner.session,
            target,
            operation,
            proof.id(),
            proof.secret(),
            Uuid::new_v4(),
            false,
        )
        .await,
        Err(AppError::Forbidden(_))
    ));
    assert_eq!(
        state_of(&fixture.setup, target, proof.id()).await,
        ("user".into(), false, 0),
        "a stale presented session proof must not consume proof, change role, or append success audit"
    );

    fixture.runtime.close().await;
    fixture.setup.close().await;
}

async fn wait_for_blocked(pool: &PgPool, gate_pid: i32, count: i64) -> DateTime<Utc> {
    tokio::time::timeout(Duration::from_millis(1_500), async {
        loop {
            let observed: (i64, Option<DateTime<Utc>>) = sqlx::query_as(
                "WITH RECURSIVE waiters AS MATERIALIZED ( \
                   SELECT a.pid, a.xact_start, pg_catalog.pg_blocking_pids(a.pid) AS blockers \
                   FROM pg_catalog.pg_stat_activity a \
                   WHERE a.usename = current_user AND a.datname = current_database() \
                     AND a.wait_event_type = 'Lock' AND a.xact_start IS NOT NULL \
                 ), chains(waiter_pid, blocker_pid) AS ( \
                   SELECT w.pid, b.pid FROM waiters w \
                   CROSS JOIN LATERAL pg_catalog.unnest(w.blockers) AS b(pid) \
                   UNION \
                   SELECT c.waiter_pid, b.pid FROM chains c \
                   JOIN waiters w ON w.pid = c.blocker_pid \
                   CROSS JOIN LATERAL pg_catalog.unnest(w.blockers) AS b(pid) \
                 ) \
                 SELECT count(*), min(w.xact_start) FROM waiters w \
                 WHERE EXISTS (SELECT 1 FROM chains c \
                               WHERE c.waiter_pid = w.pid AND c.blocker_pid = $1)",
            )
            .bind(gate_pid)
            .fetch_one(pool)
            .await
            .expect("observe isolated lock waiters");
            if observed.0 >= count {
                break observed.1.expect("waiter transaction start");
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("guarded operation did not reach the held lock")
}

async fn gate_pid(transaction: &mut Transaction<'_, Postgres>) -> i32 {
    sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut **transaction)
        .await
        .expect("read isolated lock gate identity")
}

async fn constrain_test_gate(transaction: &mut Transaction<'_, Postgres>) {
    sqlx::query("SET LOCAL lock_timeout = '1500ms'")
        .execute(&mut **transaction)
        .await
        .expect("bound isolated test-gate lock wait");
    sqlx::query("SET LOCAL statement_timeout = '5s'")
        .execute(&mut **transaction)
        .await
        .expect("bound isolated test-gate statements");
    sqlx::query("SET LOCAL idle_in_transaction_session_timeout = '10s'")
        .execute(&mut **transaction)
        .await
        .expect("bound isolated test-gate lifetime");
}

type SessionAssurance = (
    String,
    Option<DateTime<Utc>>,
    Option<String>,
    Option<DateTime<Utc>>,
    i64,
    DateTime<Utc>,
    Option<DateTime<Utc>>,
);

async fn session_assurance(pool: &PgPool, session_id: Uuid) -> SessionAssurance {
    sqlx::query_as(
        "SELECT primary_authentication_method, primary_authentication_verified_at, \
         second_factor_type, second_factor_verified_at, administrative_security_epoch, \
         expires_at, revoked_at FROM public.sessions WHERE id = $1",
    )
    .bind(session_id)
    .fetch_one(pool)
    .await
    .expect("read persisted session assurance")
}

#[derive(Clone, Copy)]
enum ActorAuthorityChange {
    Demotion,
    SessionRevocation,
    Suspension,
    Disablement,
}

async fn assert_user_row_is_locked(pool: &PgPool, user_id: Uuid) {
    let mut probe = pool.begin().await.expect("start isolated lock-order probe");
    let error =
        sqlx::query_scalar::<_, Uuid>("SELECT id FROM public.users WHERE id=$1 FOR UPDATE NOWAIT")
            .bind(user_id)
            .fetch_one(&mut *probe)
            .await
            .expect_err("the guarded request must hold the expected account lock");
    let code = error
        .as_database_error()
        .and_then(|database_error| database_error.code())
        .map(|code| code.into_owned());
    assert_eq!(code.as_deref(), Some("55P03"));
    probe
        .rollback()
        .await
        .expect("release isolated lock-order probe");
}

async fn wait_for_blocked_pid(pool: &PgPool, blocker_pid: i32) -> i32 {
    tokio::time::timeout(Duration::from_millis(1_500), async {
        loop {
            let observed: Option<i32> = sqlx::query_scalar(
                "SELECT a.pid FROM pg_catalog.pg_stat_activity a \
                 WHERE a.usename = current_user AND a.datname = current_database() \
                   AND a.wait_event_type = 'Lock' AND a.xact_start IS NOT NULL \
                   AND $1 = ANY(pg_catalog.pg_blocking_pids(a.pid)) \
                 ORDER BY a.xact_start, a.pid LIMIT 1",
            )
            .bind(blocker_pid)
            .fetch_optional(pool)
            .await
            .expect("observe isolated direct lock waiter");
            if let Some(pid) = observed {
                break pid;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("guarded request did not reach the expected PostgreSQL lock wait")
}

async fn wait_for_blocked_query(pool: &PgPool, blocker_pid: i32, query_fragment: &str) -> i32 {
    tokio::time::timeout(Duration::from_millis(1_500), async {
        loop {
            let observed: Option<i32> = sqlx::query_scalar(
                "SELECT a.pid FROM pg_catalog.pg_stat_activity a \
                 WHERE a.usename = current_user AND a.datname = current_database() \
                   AND a.wait_event_type = 'Lock' AND a.xact_start IS NOT NULL \
                   AND $1 = ANY(pg_catalog.pg_blocking_pids(a.pid)) \
                   AND position($2 in a.query) > 0 \
                 ORDER BY a.xact_start, a.pid LIMIT 1",
            )
            .bind(blocker_pid)
            .bind(query_fragment)
            .fetch_optional(pool)
            .await
            .expect("observe isolated exact-query lock waiter");
            if let Some(pid) = observed {
                break pid;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("expected guarded SQL did not reach the PostgreSQL lock wait")
}

async fn query_is_waiting_on(
    pool: &PgPool,
    waiter_pid: i32,
    blocker_pid: i32,
    query_fragment: &str,
) -> bool {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_stat_activity a \
         WHERE a.pid = $1 AND a.usename = current_user AND a.datname = current_database() \
           AND a.wait_event_type = 'Lock' \
           AND $2 = ANY(pg_catalog.pg_blocking_pids(a.pid)) \
           AND position($3 in a.query) > 0)",
    )
    .bind(waiter_pid)
    .bind(blocker_pid)
    .bind(query_fragment)
    .fetch_one(pool)
    .await
    .expect("verify isolated waiter remains behind its expected blocker")
}

async fn direct_blockers(pool: &PgPool, pid: i32) -> Vec<i32> {
    sqlx::query_scalar("SELECT pg_catalog.pg_blocking_pids($1)")
        .bind(pid)
        .fetch_one(pool)
        .await
        .expect("inspect isolated PostgreSQL blocker chain")
}

async fn database_now(pool: &PgPool) -> DateTime<Utc> {
    sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(pool)
        .await
        .expect("read authoritative PostgreSQL time")
}

async fn password_update_access_grant(fixture: &Fixture, actor: &Actor) -> Uuid {
    let started = crate::modules::two_factor::service::start_sensitive_reauth(
        &fixture.state,
        actor.id,
        actor.session,
        crate::modules::two_factor::dto::SensitiveReauthAction::AccessPasswordUpdate,
        None,
        None,
        None,
    )
    .await
    .expect("start actual password-update factor challenge");
    let challenge_id = started
        .challenge_id
        .expect("password-update factor challenge has an id");
    crate::modules::two_factor::service::finalize_password_update_access(
        &fixture.state,
        actor.id,
        actor.session,
        challenge_id,
        &fixture.code(actor),
        None,
        None,
    )
    .await
    .expect("complete actual password-update factor challenge");
    let grant_persisted: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM public.sensitive_reauth_challenges \
         WHERE id=$1 AND user_id=$2 AND session_id=$3 \
           AND action='access_password_update' AND access_granted_at IS NOT NULL \
           AND expires_at > clock_timestamp() AND used_at IS NULL)",
    )
    .bind(challenge_id)
    .bind(actor.id)
    .bind(actor.session)
    .fetch_one(&fixture.setup)
    .await
    .expect("inspect persisted password-update factor grant");
    assert!(
        grant_persisted,
        "actual password-update TOTP finalization must persist its session-bound grant"
    );
    challenge_id
}

async fn authenticate_actor(fixture: &Fixture, seeded: &Actor) -> Actor {
    authenticate_actor_for_state(&fixture.state, seeded, &fixture.code(seeded)).await
}

async fn authenticate_actor_for_state(state: &AppState, seeded: &Actor, totp_code: &str) -> Actor {
    let login = crate::modules::auth::service::login(
        state,
        crate::modules::auth::dto::LoginRequest {
            email: seeded.email.clone(),
            password: PASSWORD.into(),
            turnstile_token: None,
        },
        None,
        None,
    )
    .await
    .expect("verify the fixture password through the actual login service");
    let challenge_id = login
        .challenge_token
        .expect("TOTP login returns the actual factor challenge");
    let authenticated = crate::modules::two_factor::service::verify_challenge(
        state,
        challenge_id,
        totp_code,
        None,
        None,
    )
    .await
    .expect("verify the fixture TOTP through the actual login service");
    let session = authenticated
        .session
        .expect("successful local authentication creates a session");
    let token = authenticated
        .tokens
        .expect("successful local authentication returns bearer tokens")
        .access_token;
    crate::modules::sessions::repository::revoke_session(&state.db, seeded.session)
        .await
        .expect("remove the temporary seeded session after real login");
    Actor {
        id: seeded.id,
        session: session.id,
        token,
        email: seeded.email.clone(),
    }
}

fn spawn_guarded_request(
    state: &AppState,
    actor: &Actor,
    target: Uuid,
    operation: SensitiveOperation,
    proof: &IssuedActionProof,
) -> tokio::task::JoinHandle<crate::common::errors::AppResult<Uuid>> {
    let state = state.clone();
    let token = actor.token.clone();
    let proof_id = proof.id();
    let proof_secret = proof.secret().to_owned();
    tokio::spawn(async move {
        execute_synthetic_with_bearer(
            &state,
            &token,
            target,
            operation,
            proof_id,
            &proof_secret,
            Uuid::new_v4(),
            false,
        )
        .await
    })
}

fn assert_guard_denied(result: crate::common::errors::AppResult<Uuid>, scenario: &str) {
    assert!(
        matches!(
            result,
            Err(AppError::Authentication(_) | AppError::Forbidden(_))
        ),
        "{scenario} must be denied before the protected effect; got {result:?}"
    );
}

async fn action_proof_target_digest(pool: &PgPool, proof_id: Uuid) -> Vec<u8> {
    sqlx::query_scalar(
        "SELECT target_state_digest FROM public.administrative_action_proofs WHERE id=$1",
    )
    .bind(proof_id)
    .fetch_one(pool)
    .await
    .expect("read persisted Action Proof target digest")
}

async fn successful_audit_count(pool: &PgPool, target: Uuid) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM public.administrative_audit_events \
         WHERE target_user_id=$1 AND outcome='success'",
    )
    .bind(target)
    .fetch_one(pool)
    .await
    .expect("count successful administrative audits for target")
}

async fn begin_totp_enrollment_and_generate_code(
    state: &AppState,
    user_id: Uuid,
    email: &str,
) -> String {
    let enrollment = crate::modules::two_factor::service::enroll(state, user_id, None, None, None)
        .await
        .expect("start actual TOTP enrollment");
    let secret_bytes = Secret::Encoded(enrollment.secret_display)
        .to_bytes()
        .expect("decode the secret returned by actual enrollment");
    build_totp(&secret_bytes, &state.config.totp_issuer, email)
        .expect("build TOTP for the pending enrollment")
        .generate_current()
        .expect("generate the current code for the pending enrollment")
}

#[tokio::test]
#[ignore = "requires a fresh authorized isolated PostgreSQL database for this exact selector"]
async fn guarded_password_change_commit_invalidates_the_original_action_proof() {
    let fixture = tokio::time::timeout(Duration::from_secs(15), Fixture::new())
        .await
        .expect("isolated fixture setup exceeded its execution deadline");
    tokio::time::timeout(Duration::from_secs(90), async {
        let actor = authenticate_actor(&fixture, &fixture.owner).await;
        let secondary_actor = authenticate_actor(&fixture, &fixture.owner).await;
        assert_ne!(actor.session, secondary_actor.session);
        let target = create_target(&fixture).await;
        let operation = change_role();
        let proof = fixture.issue(&actor, target, operation).await;
        let initial_epoch: i64 = sqlx::query_scalar(
            "SELECT administrative_security_epoch FROM public.users WHERE id=$1",
        )
        .bind(actor.id)
        .fetch_one(&fixture.setup)
        .await
        .expect("read actor security epoch before password change");
        let grant_id = password_update_access_grant(&fixture, &actor).await;

        let mut gate = fixture
            .setup
            .begin()
            .await
            .expect("begin isolated password-change ordering gate");
        constrain_test_gate(&mut gate).await;
        sqlx::query("LOCK TABLE public.sessions IN SHARE ROW EXCLUSIVE MODE")
            .execute(&mut *gate)
            .await
            .expect("allow session reads but hold password-change session writes");
        let gate_pid = gate_pid(&mut gate).await;

        let state = fixture.state.clone();
        let token = actor.token.clone();
        let request = crate::modules::auth::dto::ChangePasswordRequest {
            current_password: PASSWORD.into(),
            new_password: "Changed-Password-Actor-42!".into(),
            password_update_access_grant_id: Some(Sensitive::new(grant_id)),
        };
        let mut password_change = tokio::spawn(async move {
            crate::modules::auth::service::change_password(
                &state,
                request,
                &token,
                Some("127.0.0.1"),
                Some("isolated-credential-race"),
            )
            .await
        });
        let password_change_pid = tokio::select! {
            result = &mut password_change => panic!(
                "password change finished before the held session write: {result:?}"
            ),
            pid = wait_for_blocked_query(&fixture.runtime, gate_pid, "UPDATE sessions") => pid,
        };
        let guarded = spawn_guarded_request(&fixture.state, &actor, target, operation, &proof);
        let guarded_pid =
            wait_for_blocked_query(&fixture.runtime, password_change_pid, "FOR UPDATE").await;
        assert!(direct_blockers(&fixture.runtime, password_change_pid)
            .await
            .contains(&gate_pid));
        assert!(direct_blockers(&fixture.runtime, guarded_pid)
            .await
            .contains(&password_change_pid));
        wait_for_blocked(&fixture.runtime, gate_pid, 2).await;

        gate.commit()
            .await
            .expect("release password-change session writes");
        password_change
            .await
            .expect("join actual password-change service")
            .expect("actual password change commits");
        assert_guard_denied(
            guarded.await.expect("join guarded password-change race"),
            "password-change epoch invalidation with the original bearer and Action Proof",
        );

        let (epoch, session_epoch, session_live, password_hash): (i64, i64, bool, Option<String>) =
            sqlx::query_as(
                "SELECT u.administrative_security_epoch, s.administrative_security_epoch, \
                    s.revoked_at IS NULL AND s.expires_at > clock_timestamp(), u.password_hash \
             FROM public.users u JOIN public.sessions s ON s.user_id=u.id \
             WHERE u.id=$1 AND s.id=$2",
            )
            .bind(actor.id)
            .bind(actor.session)
            .fetch_one(&fixture.setup)
            .await
            .expect("inspect committed password change and retained session");
        assert_eq!(
            epoch,
            initial_epoch + 1,
            "password change advances the epoch"
        );
        assert_eq!(
            session_epoch, initial_epoch,
            "retained session keeps old assurance"
        );
        assert!(session_live, "password change retains the current session");
        assert!(crypto::verify_password(
            "Changed-Password-Actor-42!",
            password_hash.as_deref().expect("persisted password hash")
        )
        .expect("verify committed changed password"));
        let secondary_session_live: bool = sqlx::query_scalar(
            "SELECT revoked_at IS NULL AND expires_at > clock_timestamp() \
             FROM public.sessions WHERE id=$1 AND user_id=$2",
        )
        .bind(secondary_actor.session)
        .bind(actor.id)
        .fetch_one(&fixture.setup)
        .await
        .expect("inspect the other authenticated session after password change");
        assert!(
            !secondary_session_live,
            "password change revokes the other authenticated session"
        );
        assert_eq!(
            state_of(&fixture.setup, target, proof.id()).await,
            ("user".into(), false, 0),
            "the target effect, Action Proof consumption, and success audit all roll back"
        );
        assert_eq!(successful_audit_count(&fixture.setup, target).await, 0);
    })
    .await
    .expect("password-change concurrency scenario exceeded its execution deadline");
    fixture.runtime.close().await;
    fixture.setup.close().await;
}

#[tokio::test]
#[ignore = "requires a fresh authorized isolated PostgreSQL database for this exact selector"]
async fn guarded_password_reset_commit_rejects_the_revoked_original_session() {
    let fixture = tokio::time::timeout(Duration::from_secs(15), Fixture::new())
        .await
        .expect("isolated fixture setup exceeded its execution deadline");
    tokio::time::timeout(Duration::from_secs(90), async {
        let actor = authenticate_actor(&fixture, &fixture.owner).await;
        let target = create_target(&fixture).await;
        let operation = change_role();
        let proof = fixture.issue(&actor, target, operation).await;
        let initial_epoch: i64 = sqlx::query_scalar(
            "SELECT administrative_security_epoch FROM public.users WHERE id=$1",
        )
        .bind(actor.id)
        .fetch_one(&fixture.setup)
        .await
        .expect("read actor security epoch before reset");
        let reset_code = "83920471";
        let reset_hash = hex::encode(sha2::Sha256::digest(reset_code.as_bytes()));
        crate::modules::password_reset::repository::create_reset_token_pg(
            &fixture.setup,
            actor.id,
            &reset_hash,
            15,
        )
        .await
        .expect("seed a valid isolated reset token");

        let mut gate = fixture
            .setup
            .begin()
            .await
            .expect("begin isolated password-reset ordering gate");
        constrain_test_gate(&mut gate).await;
        sqlx::query("SELECT id FROM public.sessions WHERE id=$1 FOR UPDATE")
            .bind(actor.session)
            .fetch_one(&mut *gate)
            .await
            .expect("hold the original authenticated session until reset mutation is staged");
        let gate_pid = gate_pid(&mut gate).await;

        let state = fixture.state.clone();
        let reset = crate::modules::password_reset::dto::PasswordResetConfirmRequest {
            email: actor.email.clone(),
            code: reset_code.into(),
            new_password: "Reset-Password-Actor-42!".into(),
        };
        let password_reset = tokio::spawn(async move {
            crate::modules::password_reset::service::confirm_password_reset(
                &state,
                reset,
                Some("127.0.0.1"),
                Some("isolated-reset-race"),
            )
            .await
        });
        let password_reset_pid =
            wait_for_blocked_query(&fixture.runtime, gate_pid, "UPDATE sessions").await;
        let guarded = spawn_guarded_request(&fixture.state, &actor, target, operation, &proof);
        let guarded_pid =
            wait_for_blocked_query(&fixture.runtime, password_reset_pid, "FOR UPDATE").await;
        assert!(direct_blockers(&fixture.runtime, password_reset_pid)
            .await
            .contains(&gate_pid));
        assert!(direct_blockers(&fixture.runtime, guarded_pid)
            .await
            .contains(&password_reset_pid));
        wait_for_blocked(&fixture.runtime, gate_pid, 2).await;

        gate.commit()
            .await
            .expect("release password-reset session revocation");
        password_reset
            .await
            .expect("join actual password-reset service")
            .expect("actual password reset commits");
        assert_guard_denied(
            guarded.await.expect("join guarded password-reset race"),
            "password-reset session revocation with the original bearer and Action Proof",
        );

        let (epoch, session_epoch, session_live, password_hash): (i64, i64, bool, Option<String>) =
            sqlx::query_as(
                "SELECT u.administrative_security_epoch, s.administrative_security_epoch, \
                    s.revoked_at IS NULL AND s.expires_at > clock_timestamp(), u.password_hash \
             FROM public.users u JOIN public.sessions s ON s.user_id=u.id \
             WHERE u.id=$1 AND s.id=$2",
            )
            .bind(actor.id)
            .bind(actor.session)
            .fetch_one(&fixture.setup)
            .await
            .expect("inspect committed password reset and revoked session");
        assert_eq!(
            epoch,
            initial_epoch + 1,
            "password reset advances the epoch"
        );
        assert_eq!(
            session_epoch, initial_epoch,
            "revoked session retains old assurance"
        );
        assert!(!session_live, "password reset revokes the original session");
        assert!(crypto::verify_password(
            "Reset-Password-Actor-42!",
            password_hash
                .as_deref()
                .expect("persisted reset password hash")
        )
        .expect("verify committed reset password"));
        assert_eq!(
            state_of(&fixture.setup, target, proof.id()).await,
            ("user".into(), false, 0),
            "the target effect, Action Proof consumption, and success audit all roll back"
        );
        assert_eq!(successful_audit_count(&fixture.setup, target).await, 0);
    })
    .await
    .expect("password-reset concurrency scenario exceeded its execution deadline");
    fixture.runtime.close().await;
    fixture.setup.close().await;
}

#[tokio::test]
#[ignore = "requires a fresh authorized isolated PostgreSQL database for this exact selector"]
async fn guarded_role_change_commits_before_actual_password_change() {
    let fixture = tokio::time::timeout(Duration::from_secs(15), Fixture::new())
        .await
        .expect("isolated fixture setup exceeded its execution deadline");
    tokio::time::timeout(Duration::from_secs(90), async {
        let actor = authenticate_actor(&fixture, &fixture.owner).await;
        let target = create_target(&fixture).await;
        let operation = change_role();
        let proof = fixture.issue(&actor, target, operation).await;
        let initial_epoch: i64 = sqlx::query_scalar(
            "SELECT administrative_security_epoch FROM public.users WHERE id=$1",
        )
        .bind(actor.id)
        .fetch_one(&fixture.setup)
        .await
        .expect("read actor epoch before the inverse schedule");
        let grant_id = password_update_access_grant(&fixture, &actor).await;

        let mut gate = fixture
            .setup
            .begin()
            .await
            .expect("begin isolated inverse-schedule audit gate");
        constrain_test_gate(&mut gate).await;
        sqlx::query("LOCK TABLE public.administrative_audit_events IN EXCLUSIVE MODE")
            .execute(&mut *gate)
            .await
            .expect("hold only the guarded role-change success audit");
        let gate_pid = gate_pid(&mut gate).await;

        let guarded = spawn_guarded_request(&fixture.state, &actor, target, operation, &proof);
        let guarded_pid = wait_for_blocked_query(
            &fixture.runtime,
            gate_pid,
            "INSERT INTO public.administrative_audit_events",
        )
        .await;
        assert!(direct_blockers(&fixture.runtime, guarded_pid)
            .await
            .contains(&gate_pid));

        let state = fixture.state.clone();
        let token = actor.token.clone();
        let request = crate::modules::auth::dto::ChangePasswordRequest {
            current_password: PASSWORD.into(),
            new_password: "Inverse-Schedule-Password-42!".into(),
            password_update_access_grant_id: Some(Sensitive::new(grant_id)),
        };
        let password_change = tokio::spawn(async move {
            crate::modules::auth::service::change_password(
                &state,
                request,
                &token,
                Some("127.0.0.1"),
                Some("isolated-inverse-credential-race"),
            )
            .await
        });
        let password_change_pid =
            wait_for_blocked_query(&fixture.runtime, guarded_pid, "FOR UPDATE").await;
        assert!(direct_blockers(&fixture.runtime, password_change_pid)
            .await
            .contains(&guarded_pid));
        assert!(
            query_is_waiting_on(
                &fixture.runtime,
                guarded_pid,
                gate_pid,
                "INSERT INTO public.administrative_audit_events",
            )
            .await
        );

        gate.commit()
            .await
            .expect("release guarded administrative audit insertion");
        guarded
            .await
            .expect("join guarded role change")
            .expect("guarded role change commits before credential invalidation");
        password_change
            .await
            .expect("join actual password-change service")
            .expect("actual password change commits after guarded operation");

        assert_eq!(
            state_of(&fixture.setup, target, proof.id()).await,
            ("support".into(), true, 1),
            "the protected role change, proof consumption, and success audit commit first"
        );
        assert_eq!(successful_audit_count(&fixture.setup, target).await, 1);
        let (epoch, session_epoch, session_live, password_hash): (i64, i64, bool, Option<String>) =
            sqlx::query_as(
                "SELECT u.administrative_security_epoch, s.administrative_security_epoch, \
                    s.revoked_at IS NULL AND s.expires_at > clock_timestamp(), u.password_hash \
             FROM public.users u JOIN public.sessions s ON s.user_id=u.id \
             WHERE u.id=$1 AND s.id=$2",
            )
            .bind(actor.id)
            .bind(actor.session)
            .fetch_one(&fixture.setup)
            .await
            .expect("inspect credential invalidation after guarded commit");
        assert_eq!(epoch, initial_epoch + 1);
        assert_eq!(session_epoch, initial_epoch);
        assert!(
            session_live,
            "password change retains the authenticated session row"
        );
        assert!(crypto::verify_password(
            "Inverse-Schedule-Password-42!",
            password_hash
                .as_deref()
                .expect("persisted changed password hash")
        )
        .expect("verify committed inverse-schedule password"));
    })
    .await
    .expect("inverse credential schedule exceeded its execution deadline");
    fixture.runtime.close().await;
    fixture.setup.close().await;
}

#[tokio::test]
#[ignore = "requires a fresh authorized isolated PostgreSQL database for this exact selector"]
async fn guarded_totp_disable_invalidates_original_evidence_and_reenrollment_does_not_restore_it() {
    let fixture = tokio::time::timeout(Duration::from_secs(15), Fixture::new())
        .await
        .expect("isolated fixture setup exceeded its execution deadline");
    tokio::time::timeout(Duration::from_secs(90), async {
        let actor = authenticate_actor(&fixture, &fixture.owner).await;
        let target = create_target(&fixture).await;
        let operation = change_role();
        let proof = fixture.issue(&actor, target, operation).await;
        let initial_epoch: i64 = sqlx::query_scalar(
            "SELECT administrative_security_epoch FROM public.users WHERE id=$1",
        )
        .bind(actor.id)
        .fetch_one(&fixture.setup)
        .await
        .expect("read actor security epoch before TOTP disablement");

        let mut gate = fixture
            .setup
            .begin()
            .await
            .expect("begin isolated TOTP-disable ordering gate");
        constrain_test_gate(&mut gate).await;
        sqlx::query("LOCK TABLE public.security_events IN EXCLUSIVE MODE")
            .execute(&mut *gate)
            .await
            .expect("hold factor event until TOTP invalidation is staged");
        let gate_pid = gate_pid(&mut gate).await;

        let state = fixture.state.clone();
        let actor_id = actor.id;
        let disable_code = fixture.code(&actor);
        let disable = tokio::spawn(async move {
            crate::modules::two_factor::service::disable(
                &state,
                actor_id,
                &disable_code,
                Some(PASSWORD),
                None,
                None,
            )
            .await
        });
        let disable_pid =
            wait_for_blocked_query(&fixture.runtime, gate_pid, "INSERT INTO security_events").await;
        assert!(direct_blockers(&fixture.runtime, disable_pid)
            .await
            .contains(&gate_pid));
        let guarded = spawn_guarded_request(&fixture.state, &actor, target, operation, &proof);
        let guarded_pid = wait_for_blocked_query(&fixture.runtime, disable_pid, "FOR UPDATE").await;
        assert!(direct_blockers(&fixture.runtime, guarded_pid)
            .await
            .contains(&disable_pid));
        wait_for_blocked(&fixture.runtime, gate_pid, 2).await;

        gate.commit()
            .await
            .expect("release actual TOTP-disable transaction");
        disable
            .await
            .expect("join actual TOTP-disable service")
            .expect("actual TOTP disable commits");
        assert_guard_denied(
            guarded.await.expect("join guarded TOTP-disable race"),
            "TOTP disable and its security-epoch invalidation",
        );

        let (disabled_epoch, disabled_factor, session_epoch, session_live): (i64, bool, i64, bool) =
            sqlx::query_as(
                "SELECT u.administrative_security_epoch, \
                    u.totp_enabled_at IS NOT NULL AND u.totp_secret_encrypted IS NOT NULL, \
                    s.administrative_security_epoch, \
                    s.revoked_at IS NULL AND s.expires_at > clock_timestamp() \
             FROM public.users u JOIN public.sessions s ON s.user_id=u.id \
             WHERE u.id=$1 AND s.id=$2",
            )
            .bind(actor.id)
            .bind(actor.session)
            .fetch_one(&fixture.setup)
            .await
            .expect("inspect committed TOTP disablement");
        assert_eq!(disabled_epoch, initial_epoch + 1);
        assert!(!disabled_factor, "the old TOTP factor was removed");
        assert_eq!(session_epoch, initial_epoch);
        assert!(session_live, "TOTP disablement retains the session row");
        assert_eq!(
            state_of(&fixture.setup, target, proof.id()).await,
            ("user".into(), false, 0),
            "the guarded effect and success audit are absent; the proof remains unused"
        );
        assert_eq!(successful_audit_count(&fixture.setup, target).await, 0);

        let replacement_code =
            begin_totp_enrollment_and_generate_code(&fixture.state, actor.id, &actor.email).await;
        crate::modules::two_factor::service::confirm(
            &fixture.state,
            actor.id,
            &replacement_code,
            None,
            None,
        )
        .await
        .expect("confirm the supported TOTP reenrollment flow");
        let (reenrolled_epoch, reenrolled_factor, session_epoch, session_live): (
            i64,
            bool,
            i64,
            bool,
        ) = sqlx::query_as(
            "SELECT u.administrative_security_epoch, \
                    u.totp_enabled_at IS NOT NULL AND u.totp_secret_encrypted IS NOT NULL, \
                    s.administrative_security_epoch, \
                    s.revoked_at IS NULL AND s.expires_at > clock_timestamp() \
             FROM public.users u JOIN public.sessions s ON s.user_id=u.id \
             WHERE u.id=$1 AND s.id=$2",
        )
        .bind(actor.id)
        .bind(actor.session)
        .fetch_one(&fixture.setup)
        .await
        .expect("inspect committed replacement TOTP factor");
        assert_eq!(reenrolled_epoch, initial_epoch + 2);
        assert!(reenrolled_factor, "the new factor is enabled");
        assert_eq!(session_epoch, initial_epoch);
        assert!(session_live, "reenrollment does not revoke the old session");

        let stale_after_reenrollment = execute_synthetic_with_bearer(
            &fixture.state,
            &actor.token,
            target,
            operation,
            proof.id(),
            proof.secret(),
            Uuid::new_v4(),
            false,
        )
        .await;
        assert_guard_denied(
            stale_after_reenrollment,
            "reenrollment cannot restore the old session, factor, epoch, or Action Proof",
        );
        assert_eq!(
            state_of(&fixture.setup, target, proof.id()).await,
            ("user".into(), false, 0),
            "the original proof remains unconsumed after factor replacement"
        );
        assert_eq!(successful_audit_count(&fixture.setup, target).await, 0);
    })
    .await
    .expect("TOTP disable and reenrollment scenario exceeded its execution deadline");
    fixture.runtime.close().await;
    fixture.setup.close().await;
}

#[tokio::test]
#[ignore = "requires a fresh authorized isolated PostgreSQL database for this exact selector"]
async fn guarded_target_totp_reenrollment_rejects_a_stale_target_digest_while_revoke_remains_allowed(
) {
    let fixture = tokio::time::timeout(Duration::from_secs(15), Fixture::new())
        .await
        .expect("isolated fixture setup exceeded its execution deadline");
    tokio::time::timeout(Duration::from_secs(120), async {
        let owner_actor = authenticate_actor(&fixture, &fixture.owner).await;
        let target_id = Uuid::from_u128(
            owner_actor
                .id
                .as_u128()
                .checked_add(1)
                .expect("owner UUID has room for an ordered target UUID"),
        );
        let seeded_target = create_actor_with_id(
            &fixture.setup,
            target_id,
            "user",
            &fixture.password_hash,
            &fixture.encrypted_secret,
        )
        .await;
        let target_actor = authenticate_actor(&fixture, &seeded_target).await;
        assert!(owner_actor.id < target_actor.id);
        let target = target_actor.id;
        let operation = SensitiveOperation::RevokeSession {
            target_session_id: target_actor.session,
        };
        let initial_digest = target_authority_digest(&fixture.runtime, target).await;
        let original_proof = fixture.issue(&owner_actor, target, operation).await;
        assert_eq!(
            action_proof_target_digest(&fixture.setup, original_proof.id()).await,
            initial_digest
        );
        let initial_target_epoch: i64 = sqlx::query_scalar(
            "SELECT administrative_security_epoch FROM public.users WHERE id=$1",
        )
        .bind(target)
        .fetch_one(&fixture.setup)
        .await
        .expect("read target epoch before factor replacement");

        let mut disable_gate = fixture
            .setup
            .begin()
            .await
            .expect("begin target TOTP-disable ordering gate");
        constrain_test_gate(&mut disable_gate).await;
        sqlx::query("LOCK TABLE public.security_events IN EXCLUSIVE MODE")
            .execute(&mut *disable_gate)
            .await
            .expect("hold target factor event until disablement is staged");
        let disable_gate_pid = gate_pid(&mut disable_gate).await;
        let state = fixture.state.clone();
        let target_id = target_actor.id;
        let disable_code = fixture.code(&target_actor);
        let target_disable = tokio::spawn(async move {
            crate::modules::two_factor::service::disable(
                &state,
                target_id,
                &disable_code,
                Some(PASSWORD),
                None,
                None,
            )
            .await
        });
        let disable_pid = wait_for_blocked_query(
            &fixture.runtime,
            disable_gate_pid,
            "INSERT INTO security_events",
        )
        .await;
        assert!(direct_blockers(&fixture.runtime, disable_pid)
            .await
            .contains(&disable_gate_pid));
        let guarded_original = spawn_guarded_request(
            &fixture.state,
            &owner_actor,
            target,
            operation,
            &original_proof,
        );
        let original_guard_pid =
            wait_for_blocked_query(&fixture.runtime, disable_pid, "FOR UPDATE").await;
        assert!(direct_blockers(&fixture.runtime, original_guard_pid)
            .await
            .contains(&disable_pid));
        wait_for_blocked(&fixture.runtime, disable_gate_pid, 2).await;
        disable_gate
            .commit()
            .await
            .expect("release target TOTP disable");
        target_disable
            .await
            .expect("join target TOTP-disable service")
            .expect("actual target TOTP disable commits");
        assert_guard_denied(
            guarded_original
                .await
                .expect("join guarded target-disable race"),
            "target TOTP disable changes the proof-bound target digest",
        );
        let digest_after_disable = target_authority_digest(&fixture.runtime, target).await;
        assert_ne!(initial_digest, digest_after_disable);
        assert_eq!(
            action_proof_target_digest(&fixture.setup, original_proof.id()).await,
            initial_digest
        );
        assert_eq!(
            state_of(&fixture.setup, target, original_proof.id()).await,
            ("user".into(), false, 0)
        );
        let (disabled_epoch, factor_enabled, session_epoch, session_live, status): (
            i64,
            bool,
            i64,
            bool,
            String,
        ) = sqlx::query_as(
            "SELECT u.administrative_security_epoch, \
                    u.totp_enabled_at IS NOT NULL AND u.totp_secret_encrypted IS NOT NULL, \
                    s.administrative_security_epoch, \
                    s.revoked_at IS NULL AND s.expires_at > clock_timestamp(), u.status \
             FROM public.users u JOIN public.sessions s ON s.user_id=u.id \
             WHERE u.id=$1 AND s.id=$2",
        )
        .bind(target)
        .bind(target_actor.session)
        .fetch_one(&fixture.setup)
        .await
        .expect("inspect persisted target factor disable before reenrollment");
        assert_eq!(disabled_epoch, initial_target_epoch + 1);
        assert!(!factor_enabled, "the old target TOTP factor is removed");
        assert_eq!(session_epoch, initial_target_epoch);
        assert!(
            session_live,
            "target factor disablement retains its old session"
        );
        assert_eq!(status, "active");
        assert_eq!(successful_audit_count(&fixture.setup, target).await, 0);

        let fresh_proof = fixture.issue(&owner_actor, target, operation).await;
        assert_eq!(
            action_proof_target_digest(&fixture.setup, fresh_proof.id()).await,
            digest_after_disable,
            "fresh proof is bound to the disabled-factor target snapshot"
        );
        let before_reenrollment_authority =
            super::repository::find_account_authority(&fixture.runtime, target)
                .await
                .expect("read target authority after TOTP disable")
                .expect("target remains in scope");
        let before_reenrollment_facts = TargetAccount {
            id: before_reenrollment_authority.user_id,
            role: before_reenrollment_authority.role,
            status: &before_reenrollment_authority.status,
            email_verified: before_reenrollment_authority.email_verified,
            has_local_password: before_reenrollment_authority.has_local_password,
            has_current_local_totp_proof: before_reenrollment_authority
                .has_current_local_totp_proof,
            local_origin_proven: before_reenrollment_authority.local_origin_proven,
        };
        assert!(
            operation.allows(
                owner_actor.id,
                EffectiveRole::Owner,
                &before_reenrollment_facts,
            ),
            "an active target session remains eligible for revocation after factor disable"
        );

        let replacement_code = begin_totp_enrollment_and_generate_code(
            &fixture.state,
            target_actor.id,
            &target_actor.email,
        )
        .await;
        let mut confirm_gate = fixture
            .setup
            .begin()
            .await
            .expect("begin target TOTP-confirm ordering gate");
        constrain_test_gate(&mut confirm_gate).await;
        sqlx::query("LOCK TABLE public.security_events IN EXCLUSIVE MODE")
            .execute(&mut *confirm_gate)
            .await
            .expect("hold enrollment event until new factor is staged");
        let confirm_gate_pid = gate_pid(&mut confirm_gate).await;
        let state = fixture.state.clone();
        let target_id = target_actor.id;
        let confirm = tokio::spawn(async move {
            crate::modules::two_factor::service::confirm(
                &state,
                target_id,
                &replacement_code,
                None,
                None,
            )
            .await
        });
        let confirm_pid = wait_for_blocked_query(
            &fixture.runtime,
            confirm_gate_pid,
            "INSERT INTO security_events",
        )
        .await;
        assert!(direct_blockers(&fixture.runtime, confirm_pid)
            .await
            .contains(&confirm_gate_pid));
        let guarded_fresh = spawn_guarded_request(
            &fixture.state,
            &owner_actor,
            target,
            operation,
            &fresh_proof,
        );
        let fresh_guard_pid =
            wait_for_blocked_query(&fixture.runtime, confirm_pid, "FOR UPDATE").await;
        assert!(direct_blockers(&fixture.runtime, fresh_guard_pid)
            .await
            .contains(&confirm_pid));
        wait_for_blocked(&fixture.runtime, confirm_gate_pid, 2).await;
        confirm_gate
            .commit()
            .await
            .expect("release target TOTP confirmation");
        confirm
            .await
            .expect("join actual target TOTP-confirm service")
            .expect("actual replacement TOTP confirmation commits");
        assert_guard_denied(
            guarded_fresh
                .await
                .expect("join guarded target-reenrollment race"),
            "target TOTP reenrollment changes the proof-bound digest before the guarded effect",
        );

        let (target_epoch, factor_enabled, session_epoch, session_live, status): (
            i64,
            bool,
            i64,
            bool,
            String,
        ) = sqlx::query_as(
            "SELECT u.administrative_security_epoch, \
                    u.totp_enabled_at IS NOT NULL AND u.totp_secret_encrypted IS NOT NULL, \
                    s.administrative_security_epoch, \
                    s.revoked_at IS NULL AND s.expires_at > clock_timestamp(), u.status \
             FROM public.users u JOIN public.sessions s ON s.user_id=u.id \
             WHERE u.id=$1 AND s.id=$2",
        )
        .bind(target)
        .bind(target_actor.session)
        .fetch_one(&fixture.setup)
        .await
        .expect("inspect target after factor replacement commits");
        assert_eq!(target_epoch, initial_target_epoch + 2);
        assert!(factor_enabled, "the new TOTP factor remains committed");
        assert_eq!(session_epoch, initial_target_epoch);
        assert!(
            session_live,
            "factor replacement retains the target session row"
        );
        assert_eq!(status, "active");
        let digest_after_reenrollment = target_authority_digest(&fixture.runtime, target).await;
        assert_ne!(digest_after_disable, digest_after_reenrollment);
        assert_ne!(
            action_proof_target_digest(&fixture.setup, fresh_proof.id()).await,
            digest_after_reenrollment,
            "reenrollment cannot restore the digest bound to the prior factor state"
        );
        let current_authority = super::repository::find_account_authority(&fixture.runtime, target)
            .await
            .expect("read target authority after factor replacement")
            .expect("target remains in scope after factor replacement");
        let current_facts = TargetAccount {
            id: current_authority.user_id,
            role: current_authority.role,
            status: &current_authority.status,
            email_verified: current_authority.email_verified,
            has_local_password: current_authority.has_local_password,
            has_current_local_totp_proof: current_authority.has_current_local_totp_proof,
            local_origin_proven: current_authority.local_origin_proven,
        };
        assert!(
            operation.allows(owner_actor.id, EffectiveRole::Owner, &current_facts),
            "the requested target-session revocation remains otherwise authorized"
        );

        let stale_original = execute_synthetic_with_bearer(
            &fixture.state,
            &owner_actor.token,
            target,
            operation,
            original_proof.id(),
            original_proof.secret(),
            Uuid::new_v4(),
            false,
        )
        .await;
        assert_guard_denied(
            stale_original,
            "the original factor-bound target proof remains invalid after reenrollment",
        );
        assert_eq!(
            state_of(&fixture.setup, target, original_proof.id()).await,
            ("user".into(), false, 0)
        );
        assert_eq!(
            state_of(&fixture.setup, target, fresh_proof.id()).await,
            ("user".into(), false, 0),
            "both proofs remain unused with no synthetic effect or success audit"
        );
        assert_eq!(successful_audit_count(&fixture.setup, target).await, 0);
    })
    .await
    .expect("target TOTP disable and reenrollment scenario exceeded its execution deadline");
    fixture.runtime.close().await;
    fixture.setup.close().await;
}

async fn create_actor_with_id(
    pool: &PgPool,
    id: Uuid,
    role: &str,
    password_hash: &str,
    encrypted: &str,
) -> Actor {
    let email = format!("{id}@example.test");
    sqlx::query(
        "INSERT INTO public.users \
         (id,email,role,status,email_verified_at,password_hash,totp_enabled_at,totp_secret_encrypted) \
         VALUES ($1,$2,$3,'active',clock_timestamp(),$4,clock_timestamp() - INTERVAL '10 seconds',$5)",
    )
    .bind(id)
    .bind(&email)
    .bind(role)
    .bind(password_hash)
    .bind(encrypted)
    .execute(pool)
    .await
    .expect("insert isolated actor with an ordered identifier");
    let session = create_session(pool, id).await;
    let token =
        encode_access_token(JWT_SECRET, id, session, 3_600).expect("sign isolated actor token");
    Actor {
        id,
        session,
        token,
        email,
    }
}

async fn age_proof_to_1500ms_from_now(pool: &PgPool, proof_id: Uuid) -> DateTime<Utc> {
    sqlx::query_scalar(
        "WITH t AS (SELECT clock_timestamp() AS stamp) \
         UPDATE public.administrative_action_proofs p SET \
           primary_verified_at=t.stamp - INTERVAL '5 minutes' + INTERVAL '1500 milliseconds', \
           totp_verified_at=t.stamp - INTERVAL '5 minutes' + INTERVAL '1500 milliseconds', \
           confirmed_at=t.stamp - INTERVAL '5 minutes' + INTERVAL '1500 milliseconds', \
           expires_at=t.stamp + INTERVAL '1500 milliseconds' \
         FROM t WHERE p.id=$1 RETURNING p.expires_at",
    )
    .bind(proof_id)
    .fetch_one(pool)
    .await
    .expect("set isolated proof expiration inside the accepted lifetime")
}

async fn set_session_expiry_1500ms_from_now(
    pool: &PgPool,
    actor_id: Uuid,
    session_id: Uuid,
) -> DateTime<Utc> {
    sqlx::query_scalar(
        "UPDATE public.sessions SET expires_at = clock_timestamp() + INTERVAL '1500 milliseconds' \
         WHERE id = $1 AND user_id = $2 RETURNING expires_at",
    )
    .bind(session_id)
    .bind(actor_id)
    .fetch_one(pool)
    .await
    .expect("set isolated session expiration just beyond database time")
}

#[derive(Clone, Copy)]
enum TemporalExpiry {
    Proof,
    ActorSession,
    None,
}

async fn arm_temporal_expiry(
    fixture: &Fixture,
    actor: &Actor,
    proof_id: Uuid,
    expiry: TemporalExpiry,
) -> Option<DateTime<Utc>> {
    match expiry {
        TemporalExpiry::Proof => {
            let deadline = age_proof_to_1500ms_from_now(&fixture.setup, proof_id).await;
            assert_strict_proof_expiry_boundary(&fixture.setup, proof_id, deadline).await;
            Some(deadline)
        }
        TemporalExpiry::ActorSession => {
            let deadline =
                set_session_expiry_1500ms_from_now(&fixture.setup, actor.id, actor.session).await;
            assert_strict_session_expiry_boundary(&fixture.setup, actor.session, deadline).await;
            Some(deadline)
        }
        TemporalExpiry::None => None,
    }
}

async fn proof_temporal_state(pool: &PgPool, proof_id: Uuid) -> (DateTime<Utc>, bool, bool) {
    sqlx::query_as(
        "SELECT expires_at, expires_at > clock_timestamp(), \
           consumed_at IS NULL \
             AND primary_verified_at <= totp_verified_at \
             AND totp_verified_at <= confirmed_at \
             AND primary_verified_at > clock_timestamp() - INTERVAL '5 minutes' \
             AND totp_verified_at > clock_timestamp() - INTERVAL '5 minutes' \
             AND confirmed_at <= clock_timestamp() \
             AND expires_at <= confirmed_at + INTERVAL '5 minutes' \
         FROM public.administrative_action_proofs WHERE id = $1",
    )
    .bind(proof_id)
    .fetch_one(pool)
    .await
    .expect("inspect isolated proof time evidence")
}

async fn actor_session_temporal_state(
    pool: &PgPool,
    actor_id: Uuid,
    session_id: Uuid,
) -> (DateTime<Utc>, bool, bool) {
    sqlx::query_as(
        "SELECT s.expires_at, s.expires_at > clock_timestamp(), \
           u.status = 'active' AND u.email_verified_at IS NOT NULL \
           AND u.password_hash IS NOT NULL AND u.password_hash <> '' \
           AND u.totp_enabled_at IS NOT NULL AND u.totp_enabled_at <= clock_timestamp() \
           AND u.totp_secret_encrypted IS NOT NULL AND u.totp_secret_encrypted <> '' \
           AND u.administrative_security_epoch = s.administrative_security_epoch \
           AND u.administrative_security_epoch >= 0 AND s.revoked_at IS NULL \
           AND s.primary_authentication_method = 'password' \
           AND s.primary_authentication_verified_at IS NOT NULL \
           AND s.second_factor_type = 'totp' AND s.second_factor_verified_at IS NOT NULL \
           AND s.created_at >= u.totp_enabled_at AND s.created_at <= clock_timestamp() \
           AND s.primary_authentication_verified_at <= s.second_factor_verified_at \
           AND s.second_factor_verified_at <= clock_timestamp() \
           AND EXISTS (SELECT 1 FROM public.owner_assignment oa WHERE oa.user_id = u.id) \
           AND (NOT EXISTS (SELECT 1 FROM public.oauth_accounts g \
                            WHERE g.user_id = u.id AND g.provider = 'google') \
                OR EXISTS (SELECT 1 FROM public.sessions local_origin \
                           WHERE local_origin.user_id = u.id \
                             AND local_origin.primary_authentication_method = 'password' \
                             AND local_origin.primary_authentication_verified_at IS NOT NULL \
                             AND local_origin.created_at < ( \
                               SELECT MIN(g.created_at) FROM public.oauth_accounts g \
                               WHERE g.user_id = u.id AND g.provider = 'google'))) \
         FROM public.users u JOIN public.sessions s ON s.user_id = u.id \
         WHERE u.id = $1 AND s.id = $2",
    )
    .bind(actor_id)
    .bind(session_id)
    .fetch_one(pool)
    .await
    .expect("inspect isolated actor-session assurance")
}

async fn actor_session_is_live(pool: &PgPool, actor_id: Uuid, session_id: Uuid) -> bool {
    let (_, expires_in_future, other_facts_valid) =
        actor_session_temporal_state(pool, actor_id, session_id).await;
    expires_in_future && other_facts_valid
}

async fn assert_strict_proof_expiry_boundary(
    pool: &PgPool,
    proof_id: Uuid,
    deadline: DateTime<Utc>,
) {
    let before = deadline - chrono::Duration::microseconds(1);
    let after = deadline + chrono::Duration::microseconds(1);
    let comparisons: (bool, bool, bool, DateTime<Utc>) = sqlx::query_as(
        "SELECT expires_at > $2, expires_at > $1, expires_at > $3, expires_at \
         FROM public.administrative_action_proofs WHERE id = $4",
    )
    .bind(deadline)
    .bind(before)
    .bind(after)
    .bind(proof_id)
    .fetch_one(pool)
    .await
    .expect("compare proof expiry against fixed database-time samples");
    assert_eq!(comparisons, (true, false, false, deadline));
}

async fn assert_strict_session_expiry_boundary(
    pool: &PgPool,
    session_id: Uuid,
    deadline: DateTime<Utc>,
) {
    let before = deadline - chrono::Duration::microseconds(1);
    let after = deadline + chrono::Duration::microseconds(1);
    let comparisons: (bool, bool, bool, DateTime<Utc>) = sqlx::query_as(
        "SELECT expires_at > $2, expires_at > $1, expires_at > $3, expires_at \
         FROM public.sessions WHERE id = $4",
    )
    .bind(deadline)
    .bind(before)
    .bind(after)
    .bind(session_id)
    .fetch_one(pool)
    .await
    .expect("compare session expiry against fixed database-time samples");
    assert_eq!(comparisons, (true, false, false, deadline));
}

async fn wait_until_database_time_reaches(pool: &PgPool, deadline: DateTime<Utc>) -> DateTime<Utc> {
    tokio::time::timeout(Duration::from_millis(1_800), async {
        loop {
            let observed = database_now(pool).await;
            if observed >= deadline {
                break observed;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("synthetic database-time expiration did not occur while the guard waited")
}

async fn race_actor_authority_change(fixture: &Fixture, change: ActorAuthorityChange) {
    let actor = fixture.admin().await;
    let target = match change {
        ActorAuthorityChange::Demotion => create_target_with_id(fixture, Uuid::from_u128(1)).await,
        _ => create_target(fixture).await,
    };
    let operation = SensitiveOperation::SuspendAccount;
    let proof = fixture.issue(&actor, target, operation).await;
    let mut gate = fixture
        .setup
        .begin()
        .await
        .expect("start isolated actor-authority gate");
    let changed = match change {
        ActorAuthorityChange::Demotion => {
            sqlx::query("UPDATE public.users SET role='user' WHERE id=$1")
                .bind(actor.id)
                .execute(&mut *gate)
                .await
                .expect("hold isolated actor demotion")
        }
        ActorAuthorityChange::SessionRevocation => {
            sqlx::query("UPDATE public.sessions SET revoked_at=clock_timestamp() WHERE id=$1")
                .bind(actor.session)
                .execute(&mut *gate)
                .await
                .expect("hold isolated actor-session revocation")
        }
        ActorAuthorityChange::Suspension => {
            sqlx::query("UPDATE public.users SET status='suspended' WHERE id=$1")
                .bind(actor.id)
                .execute(&mut *gate)
                .await
                .expect("hold isolated actor suspension")
        }
        ActorAuthorityChange::Disablement => {
            sqlx::query("UPDATE public.users SET status='disabled' WHERE id=$1")
                .bind(actor.id)
                .execute(&mut *gate)
                .await
                .expect("hold isolated actor disablement")
        }
    };
    assert_eq!(changed.rows_affected(), 1);
    let blocking_pid = gate_pid(&mut gate).await;
    let state = fixture.state.clone();
    let token = actor.token.clone();
    let proof_id = proof.id();
    let proof_secret = proof.secret().to_owned();
    let request = tokio::spawn(async move {
        execute_synthetic_with_bearer(
            &state,
            &token,
            target,
            operation,
            proof_id,
            &proof_secret,
            Uuid::new_v4(),
            false,
        )
        .await
    });
    wait_for_blocked(&fixture.runtime, blocking_pid, 1).await;
    if matches!(change, ActorAuthorityChange::Demotion) {
        assert!(target < actor.id, "the lower UUID target must lock first");
        assert_user_row_is_locked(&fixture.setup, target).await;
    }
    gate.commit()
        .await
        .expect("commit isolated actor-authority change");
    let result = request.await.expect("join actor-authority race");
    match change {
        ActorAuthorityChange::Demotion => assert!(matches!(result, Err(AppError::Forbidden(_)))),
        ActorAuthorityChange::SessionRevocation
        | ActorAuthorityChange::Suspension
        | ActorAuthorityChange::Disablement => {
            assert!(matches!(result, Err(AppError::Authentication(_))))
        }
    }

    let (expected_role, expected_status, expected_revoked) = match change {
        ActorAuthorityChange::Demotion => ("user", "active", false),
        ActorAuthorityChange::SessionRevocation => ("admin", "active", true),
        ActorAuthorityChange::Suspension => ("admin", "suspended", false),
        ActorAuthorityChange::Disablement => ("admin", "disabled", false),
    };
    let actor_state: (String, String, bool) = sqlx::query_as(
        "SELECT u.role, u.status, s.revoked_at IS NOT NULL \
         FROM public.users u JOIN public.sessions s ON s.user_id=u.id \
         WHERE u.id=$1 AND s.id=$2",
    )
    .bind(actor.id)
    .bind(actor.session)
    .fetch_one(&fixture.setup)
    .await
    .expect("inspect committed actor authority and session state");
    assert_eq!(
        actor_state,
        (
            expected_role.into(),
            expected_status.into(),
            expected_revoked
        )
    );
    assert_eq!(
        state_of(&fixture.setup, target, proof.id()).await,
        ("user".into(), false, 0),
        "rejected actor race must preserve target, proof and success audit"
    );
    assert_eq!(
        target_status_and_audit_count(&fixture.setup, target).await,
        ("active".into(), 0),
        "rejected actor race must leave the protected target unchanged"
    );
}

fn target_facts(id: Uuid, role: EffectiveRole, status: &'static str) -> TargetAccount<'static> {
    TargetAccount {
        id,
        role,
        status,
        email_verified: true,
        has_local_password: true,
        has_current_local_totp_proof: true,
        local_origin_proven: true,
    }
}

async fn race_support_target_promotion(
    fixture: &Fixture,
    target_id: Uuid,
    new_role: AssignedRole,
    expected_role: &'static str,
) {
    let actor = create_actor(
        &fixture.setup,
        "support",
        &fixture.password_hash,
        &fixture.encrypted_secret,
    )
    .await;
    let target = create_target_with_id(fixture, target_id).await;
    assert!(actor.id < target, "the actor must be the lower UUID");
    let initial = target_facts(target, EffectiveRole::User, "active");
    assert!(allows_role_change(
        fixture.owner.id,
        EffectiveRole::Owner,
        &initial,
        new_role,
    ));
    let operation = SensitiveOperation::SendPasswordRecoveryEmail;
    assert!(operation.allows(actor.id, EffectiveRole::Support, &initial));
    let proof = fixture.issue(&actor, target, operation).await;
    let mut gate = fixture
        .setup
        .begin()
        .await
        .expect("start isolated target-promotion gate");
    let changed = sqlx::query("UPDATE public.users SET role=$2 WHERE id=$1")
        .bind(target)
        .bind(expected_role)
        .execute(&mut *gate)
        .await
        .expect("hold feasible isolated target promotion");
    assert_eq!(changed.rows_affected(), 1);
    let blocking_pid = gate_pid(&mut gate).await;
    let state = fixture.state.clone();
    let token = actor.token.clone();
    let proof_id = proof.id();
    let proof_secret = proof.secret().to_owned();
    let request = tokio::spawn(async move {
        execute_synthetic_with_bearer(
            &state,
            &token,
            target,
            operation,
            proof_id,
            &proof_secret,
            Uuid::new_v4(),
            false,
        )
        .await
    });
    wait_for_blocked(&fixture.runtime, blocking_pid, 1).await;
    assert_user_row_is_locked(&fixture.setup, actor.id).await;
    gate.commit()
        .await
        .expect("commit isolated target promotion");
    assert!(matches!(
        request.await.expect("join target-promotion race"),
        Err(AppError::Forbidden(_))
    ));

    let promoted_role = match new_role {
        AssignedRole::Support => EffectiveRole::Support,
        AssignedRole::Admin => EffectiveRole::Admin,
        AssignedRole::User => panic!("target promotion must increase the assigned role"),
    };
    let promoted = target_facts(target, promoted_role, "active");
    assert!(
        !operation.allows(actor.id, EffectiveRole::Support, &promoted),
        "the target's new role must fail hierarchy policy before digest comparison"
    );
    assert_eq!(
        state_of(&fixture.setup, target, proof.id()).await,
        (expected_role.into(), false, 0)
    );
    assert_eq!(
        target_status_and_audit_count(&fixture.setup, target).await,
        ("active".into(), 0),
        "hierarchy denial must not consume the proof or write an administrative audit"
    );
}

async fn race_target_status_digest_change(fixture: &Fixture) {
    let target = create_target(fixture).await;
    let target_session = create_session(&fixture.setup, target).await;
    let operation = SensitiveOperation::RevokeSession {
        target_session_id: target_session,
    };
    let initial = target_facts(target, EffectiveRole::User, "active");
    assert!(operation.allows(fixture.owner.id, EffectiveRole::Owner, &initial));
    let proof = fixture.issue(&fixture.owner, target, operation).await;
    let mut gate = fixture
        .setup
        .begin()
        .await
        .expect("start isolated target-status gate");
    let changed = sqlx::query("UPDATE public.users SET status='disabled' WHERE id=$1")
        .bind(target)
        .execute(&mut *gate)
        .await
        .expect("hold isolated target disablement");
    assert_eq!(changed.rows_affected(), 1);
    let blocking_pid = gate_pid(&mut gate).await;
    let state = fixture.state.clone();
    let token = fixture.owner.token.clone();
    let proof_id = proof.id();
    let proof_secret = proof.secret().to_owned();
    let request = tokio::spawn(async move {
        execute_synthetic_with_bearer(
            &state,
            &token,
            target,
            operation,
            proof_id,
            &proof_secret,
            Uuid::new_v4(),
            false,
        )
        .await
    });
    wait_for_blocked(&fixture.runtime, blocking_pid, 1).await;
    gate.commit()
        .await
        .expect("commit isolated target disablement");
    assert!(matches!(
        request.await.expect("join target-status digest race"),
        Err(AppError::Forbidden(_))
    ));

    let current = target_facts(target, EffectiveRole::User, "disabled");
    assert!(
        operation.allows(fixture.owner.id, EffectiveRole::Owner, &current),
        "disabled targets remain eligible for this Owner session-revocation operation"
    );
    assert_eq!(
        state_of(&fixture.setup, target, proof.id()).await,
        ("user".into(), false, 0)
    );
    assert_eq!(
        target_status_and_audit_count(&fixture.setup, target).await,
        ("disabled".into(), 0),
        "the concurrent status change persists without an unauthorized target effect"
    );
    let target_session_live: bool = sqlx::query_scalar(
        "SELECT revoked_at IS NULL AND expires_at > clock_timestamp() \
         FROM public.sessions WHERE id=$1 AND user_id=$2",
    )
    .bind(target_session)
    .bind(target)
    .fetch_one(&fixture.setup)
    .await
    .expect("inspect target session after digest denial");
    assert!(
        target_session_live,
        "the requested target session remains live"
    );
}

async fn verify_operation_precedes_session_revocation(fixture: &Fixture) {
    let target = create_target(fixture).await;
    let operation = change_role();
    let proof = fixture.issue(&fixture.owner, target, operation).await;
    let mut gate = fixture
        .setup
        .begin()
        .await
        .expect("start isolated audit-commit gate");
    sqlx::query("LOCK TABLE public.administrative_audit_events IN EXCLUSIVE MODE")
        .execute(&mut *gate)
        .await
        .expect("hold audit insertion until the guarded operation is ready");
    let gate_backend_pid = gate_pid(&mut gate).await;
    let state = fixture.state.clone();
    let token = fixture.owner.token.clone();
    let actor_session = fixture.owner.session;
    let proof_id = proof.id();
    let proof_secret = proof.secret().to_owned();
    let request = tokio::spawn(async move {
        execute_synthetic_with_bearer(
            &state,
            &token,
            target,
            operation,
            proof_id,
            &proof_secret,
            Uuid::new_v4(),
            false,
        )
        .await
    });
    wait_for_blocked(&fixture.runtime, gate_backend_pid, 1).await;
    let guarded_pid = wait_for_blocked_pid(&fixture.runtime, gate_backend_pid).await;
    let pool = fixture.runtime.clone();
    let revocation = tokio::spawn(async move {
        sqlx::query("UPDATE public.sessions SET revoked_at=clock_timestamp() WHERE id=$1")
            .bind(actor_session)
            .execute(&pool)
            .await
            .map(|result| result.rows_affected())
    });
    wait_for_blocked(&fixture.runtime, guarded_pid, 1).await;
    gate.commit()
        .await
        .expect("release audit gate after revocation waits on guarded session");

    let operation_result = request
        .await
        .expect("join operation that reached its audit commit");
    assert!(
        operation_result.is_ok(),
        "operation before revocation failed: {operation_result:?}"
    );
    assert_eq!(
        revocation
            .await
            .expect("join later session revocation")
            .expect("commit later session revocation"),
        1
    );
    assert_eq!(
        state_of(&fixture.setup, target, proof.id()).await,
        ("support".into(), true, 1),
        "the effect, proof consumption and success audit commit before revocation"
    );
    assert_eq!(
        target_status_and_audit_count(&fixture.setup, target).await,
        ("active".into(), 1)
    );
    let actor_session_revoked: bool =
        sqlx::query_scalar("SELECT revoked_at IS NOT NULL FROM public.sessions WHERE id=$1")
            .bind(actor_session)
            .fetch_one(&fixture.setup)
            .await
            .expect("inspect committed later session revocation");
    assert!(actor_session_revoked);
}

#[tokio::test]
#[ignore = "requires a fresh authorized isolated PostgreSQL database for this exact selector"]
async fn guarded_authority_and_target_restrictions_recheck_committed_state() {
    let fixture = tokio::time::timeout(Duration::from_secs(15), Fixture::new())
        .await
        .expect("isolated fixture setup exceeded its execution deadline");
    let verification = tokio::time::timeout(Duration::from_secs(90), async {
        race_actor_authority_change(&fixture, ActorAuthorityChange::Demotion).await;
        race_actor_authority_change(&fixture, ActorAuthorityChange::SessionRevocation).await;
        race_actor_authority_change(&fixture, ActorAuthorityChange::Suspension).await;
        race_actor_authority_change(&fixture, ActorAuthorityChange::Disablement).await;

        race_support_target_promotion(
            &fixture,
            Uuid::from_u128(u128::MAX - 1),
            AssignedRole::Support,
            "support",
        )
        .await;
        race_support_target_promotion(
            &fixture,
            Uuid::from_u128(u128::MAX),
            AssignedRole::Admin,
            "admin",
        )
        .await;
        race_target_status_digest_change(&fixture).await;
        verify_operation_precedes_session_revocation(&fixture).await;
    })
    .await;
    let runtime_closed = tokio::time::timeout(Duration::from_secs(5), fixture.runtime.close())
        .await
        .is_ok();
    let setup_closed = tokio::time::timeout(Duration::from_secs(5), fixture.setup.close())
        .await
        .is_ok();
    assert!(
        runtime_closed && setup_closed,
        "isolated pool cleanup timed out"
    );
    verification.expect("focused concurrent-authority selector exceeded its execution deadline");
}

#[tokio::test]
#[ignore = "requires a fresh authorized isolated PostgreSQL database for this exact selector"]
async fn concurrent_action_proof_use_has_one_winner_and_one_guarded_effect() {
    let fixture = tokio::time::timeout(Duration::from_secs(15), Fixture::new())
        .await
        .expect("isolated fixture setup exceeded its execution deadline");
    let verification = tokio::time::timeout(Duration::from_secs(90), async {
        let operation = change_role();

        let target = create_target(&fixture).await;
        let initial_target = target_facts(target, EffectiveRole::User, "active");
        assert!(allows_role_change(
            fixture.owner.id,
            EffectiveRole::Owner,
            &initial_target,
            AssignedRole::Support,
        ));
        let proof = fixture.issue(&fixture.owner, target, operation).await;
        assert_eq!(
            state_of(&fixture.setup, target, proof.id()).await,
            ("user".into(), false, 0),
            "both contenders start with an eligible, unused proof and unchanged target"
        );
        let mut gate = fixture.setup.begin().await.expect("start reuse gate");
        let first = std::cmp::min(fixture.owner.id, target);
        sqlx::query("SELECT id FROM public.users WHERE id=$1 FOR UPDATE")
            .bind(first)
            .fetch_one(&mut *gate)
            .await
            .expect("hold first ordered user lock");
        let pid = gate_pid(&mut gate).await;
        let correlation_id = Uuid::new_v4();
        let mut tasks = Vec::new();
        for _ in 0..2 {
            let pool = fixture.runtime.clone();
            let actor = fixture.owner.id;
            let session = fixture.owner.session;
            let proof_id = proof.id();
            let secret = proof.secret().to_owned();
            tasks.push(tokio::spawn(async move {
                execute_synthetic(
                    &pool,
                    actor,
                    session,
                    target,
                    operation,
                    proof_id,
                    &secret,
                    correlation_id,
                    false,
                )
                .await
            }));
        }
        let _effect_waiters_started = wait_for_blocked(&fixture.runtime, pid, 2).await;
        gate.commit().await.expect("release concurrent proof gate");
        let mut successes = 0;
        let mut denials = 0;
        let mut success_event = None;
        for mut task in tasks {
            let result = match tokio::time::timeout(Duration::from_secs(15), &mut task).await {
                Ok(result) => result.expect("join guarded reuse task"),
                Err(_) => {
                    task.abort();
                    let _ = task.await;
                    panic!("guarded reuse contender exceeded its execution deadline");
                }
            };
            match result {
                Ok(event_id) => {
                    successes += 1;
                    success_event = Some(event_id);
                }
                Err(AppError::Forbidden(_)) => denials += 1,
                Err(_) => panic!("unexpected concurrent proof-reuse failure"),
            }
        }
        assert_eq!(successes, 1);
        assert_eq!(denials, 1);
        assert_eq!(
            state_of(&fixture.setup, target, proof.id()).await,
            ("support".into(), true, 1)
        );
        let consumed_proofs: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM public.administrative_action_proofs \
         WHERE id=$1 AND consumed_at IS NOT NULL",
        )
        .bind(proof.id())
        .fetch_one(&fixture.setup)
        .await
        .expect("count the committed consumed action proof");
        assert_eq!(consumed_proofs, 1);
        assert_eq!(
            target_status_and_audit_count(&fixture.setup, target).await,
            ("active".into(), 1),
            "the guarded role change commits only one audit event"
        );
        let event = sqlx::query_as::<
            _,
            (
                String,
                Uuid,
                Uuid,
                Uuid,
                String,
                String,
                String,
                String,
                Uuid,
                Option<Uuid>,
                String,
            ),
        >(
            "SELECT actor_kind::text, actor_user_id, actor_session_id, target_user_id, \
         action::text, outcome::text, before_role::text, after_role::text, \
         correlation_id, request_id, actor_effective_role::text \
         FROM public.administrative_audit_events WHERE event_id=$1",
        )
        .bind(success_event.expect("one guarded operation returns its audit event"))
        .fetch_one(&fixture.setup)
        .await
        .expect("read the single persisted guarded role-change audit");
        assert_eq!(
            event,
            (
                "user".into(),
                fixture.owner.id,
                fixture.owner.session,
                target,
                "role_changed".into(),
                "success".into(),
                "user".into(),
                "support".into(),
                correlation_id,
                None,
                "owner".into(),
            )
        );

        let unchanged_target = create_target(&fixture).await;
        let single_use_proof = fixture
            .issue(&fixture.owner, unchanged_target, operation)
            .await;
        assert_eq!(
            state_of(&fixture.setup, unchanged_target, single_use_proof.id()).await,
            ("user".into(), false, 0),
            "the proof-only contenders start with current authority and an unchanged target"
        );
        assert_eq!(
            target_status_and_audit_count(&fixture.setup, unchanged_target).await,
            ("active".into(), 0)
        );
        let unchanged_target_digest =
            target_authority_digest(&fixture.setup, unchanged_target).await;
        let mut gate = fixture
            .setup
            .begin()
            .await
            .expect("start unchanged-target proof gate");
        sqlx::query("SELECT id FROM public.users WHERE id=$1 FOR UPDATE")
            .bind(std::cmp::min(fixture.owner.id, unchanged_target))
            .fetch_one(&mut *gate)
            .await
            .expect("hold first ordered user lock for proof consumption");
        let pid = gate_pid(&mut gate).await;
        let mut contenders = Vec::new();
        for _ in 0..2 {
            let pool = fixture.runtime.clone();
            let actor = fixture.owner.id;
            let session = fixture.owner.session;
            let proof_id = single_use_proof.id();
            let secret = single_use_proof.secret().to_owned();
            contenders.push(tokio::spawn(async move {
                consume_proof_only_for_test(
                    &pool,
                    actor,
                    session,
                    unchanged_target,
                    operation,
                    proof_id,
                    &secret,
                )
                .await
            }));
        }
        let _proof_waiters_started = wait_for_blocked(&fixture.runtime, pid, 2).await;
        gate.commit()
            .await
            .expect("release unchanged-target proof gate");
        let mut consumptions = 0;
        let mut replay_denials = 0;
        for mut contender in contenders {
            let result = match tokio::time::timeout(Duration::from_secs(15), &mut contender).await {
                Ok(result) => result.expect("join proof consumption contender"),
                Err(_) => {
                    contender.abort();
                    let _ = contender.await;
                    panic!("proof consumption contender exceeded its execution deadline");
                }
            };
            match result {
                Ok(()) => consumptions += 1,
                Err(ProofConsumptionTestError::AlreadyConsumed) => replay_denials += 1,
                Err(ProofConsumptionTestError::Rejected) => {
                    panic!("proof-only contender was denied for a reason other than consumption")
                }
            }
        }
        assert_eq!(consumptions, 1);
        assert_eq!(replay_denials, 1);
        assert_eq!(
            state_of(&fixture.setup, unchanged_target, single_use_proof.id()).await,
            ("user".into(), true, 0)
        );
        assert_eq!(
            target_status_and_audit_count(&fixture.setup, unchanged_target).await,
            ("active".into(), 0)
        );
        assert_eq!(
            target_authority_digest(&fixture.setup, unchanged_target).await,
            unchanged_target_digest,
            "proof-only consumption leaves every digest-bound target fact unchanged"
        );
    })
    .await;

    let runtime_closed = tokio::time::timeout(Duration::from_secs(5), fixture.runtime.close())
        .await
        .is_ok();
    let setup_closed = tokio::time::timeout(Duration::from_secs(5), fixture.setup.close())
        .await
        .is_ok();
    assert!(
        runtime_closed && setup_closed,
        "isolated pool cleanup timed out"
    );
    verification.expect("focused concurrent-proof selector exceeded its execution deadline");
}

#[derive(Clone, Copy)]
enum TemporalGate {
    OrderedUser,
    AuditInsert,
}

async fn run_temporal_expiry_case(
    fixture: &Fixture,
    gate_kind: TemporalGate,
    expiry: TemporalExpiry,
) {
    let operation = change_role();
    let actor = &fixture.owner;
    let target = create_target(fixture).await;
    let proof = fixture.issue(actor, target, operation).await;
    let mut gate = fixture
        .setup
        .begin()
        .await
        .expect("begin isolated temporal gate");
    constrain_test_gate(&mut gate).await;
    let query_fragment = match gate_kind {
        TemporalGate::OrderedUser => {
            let first_user = std::cmp::min(actor.id, target);
            let locked: Uuid =
                sqlx::query_scalar("SELECT id FROM public.users WHERE id = $1 FOR UPDATE")
                    .bind(first_user)
                    .fetch_one(&mut *gate)
                    .await
                    .expect("hold the first user row in the guarded transaction lock order");
            assert_eq!(locked, first_user);
            "SELECT id FROM public.users WHERE id = $1 FOR UPDATE"
        }
        TemporalGate::AuditInsert => {
            sqlx::query("LOCK TABLE public.administrative_audit_events IN EXCLUSIVE MODE")
                .execute(&mut *gate)
                .await
                .expect("hold audit INSERT until final temporal revalidation");
            "INSERT INTO public.administrative_audit_events"
        }
    };
    let blocking_pid = gate_pid(&mut gate).await;
    let deadline = arm_temporal_expiry(fixture, actor, proof.id(), expiry).await;
    let before_contention = database_now(&fixture.setup).await;
    let (proof_deadline, proof_live, proof_other_facts_valid) =
        proof_temporal_state(&fixture.setup, proof.id()).await;
    assert!(proof_live && proof_other_facts_valid);
    assert!(actor_session_is_live(&fixture.setup, actor.id, actor.session).await);
    if let Some(deadline) = deadline {
        assert!(deadline > before_contention);
        if matches!(expiry, TemporalExpiry::Proof) {
            assert_eq!(proof_deadline, deadline);
        }
    }

    let state = fixture.state.clone();
    let token = actor.token.clone();
    let proof_id = proof.id();
    let proof_secret = proof.secret().to_owned();
    let request = tokio::spawn(async move {
        execute_synthetic_with_bearer(
            &state,
            &token,
            target,
            operation,
            proof_id,
            &proof_secret,
            Uuid::new_v4(),
            false,
        )
        .await
    });
    let waiter_pid = wait_for_blocked_query(&fixture.runtime, blocking_pid, query_fragment).await;
    let at_contention = database_now(&fixture.runtime).await;
    assert!(actor_session_is_live(&fixture.setup, actor.id, actor.session).await);
    let (proof_deadline, proof_live, proof_other_facts_valid) =
        proof_temporal_state(&fixture.setup, proof.id()).await;
    assert!(proof_live && proof_other_facts_valid);
    if let Some(deadline) = deadline {
        assert!(at_contention < deadline);
        if matches!(expiry, TemporalExpiry::Proof) {
            assert_eq!(proof_deadline, deadline);
        }
        let observed_after_expiry =
            wait_until_database_time_reaches(&fixture.runtime, deadline).await;
        assert!(observed_after_expiry >= deadline);
        assert!(
            query_is_waiting_on(&fixture.runtime, waiter_pid, blocking_pid, query_fragment).await,
            "guarded SQL must remain blocked until the test releases its gate"
        );
        match expiry {
            TemporalExpiry::Proof => {
                assert_eq!(
                    proof_temporal_state(&fixture.setup, proof.id()).await,
                    (deadline, false, false)
                );
                assert!(actor_session_is_live(&fixture.setup, actor.id, actor.session).await);
            }
            TemporalExpiry::ActorSession => {
                let proof_after_expiry = proof_temporal_state(&fixture.setup, proof.id()).await;
                assert!(proof_after_expiry.1 && proof_after_expiry.2);
                assert_eq!(
                    actor_session_temporal_state(&fixture.setup, actor.id, actor.session).await,
                    (deadline, false, true)
                );
            }
            TemporalExpiry::None => unreachable!(),
        }
    }
    gate.commit().await.expect("release isolated temporal gate");
    let result = tokio::time::timeout(Duration::from_secs(10), request)
        .await
        .expect("guarded temporal request exceeded its deadline")
        .expect("join guarded temporal request");
    match expiry {
        TemporalExpiry::None => {
            result.expect("live evidence must authorize after the lock wait");
        }
        TemporalExpiry::Proof => {
            assert!(matches!(result, Err(AppError::Forbidden(_))));
        }
        TemporalExpiry::ActorSession => {
            assert!(matches!(result, Err(AppError::Authentication(_))));
        }
    }
    assert_eq!(
        state_of(&fixture.setup, target, proof.id()).await,
        if matches!(expiry, TemporalExpiry::None) {
            ("support".into(), true, 1)
        } else {
            ("user".into(), false, 0)
        }
    );
}

#[tokio::test]
#[ignore = "requires a fresh authorized isolated PostgreSQL database for this exact selector"]
async fn guarded_expiration_during_ordered_user_lock_wait_is_revalidated() {
    let fixture = tokio::time::timeout(Duration::from_secs(15), Fixture::new())
        .await
        .expect("isolated fixture setup exceeded its execution deadline");
    let verification = tokio::time::timeout(Duration::from_secs(90), async {
        run_temporal_expiry_case(&fixture, TemporalGate::OrderedUser, TemporalExpiry::Proof).await;
        run_temporal_expiry_case(&fixture, TemporalGate::OrderedUser, TemporalExpiry::None).await;
        run_temporal_expiry_case(
            &fixture,
            TemporalGate::OrderedUser,
            TemporalExpiry::ActorSession,
        )
        .await;
    })
    .await;
    let runtime_closed = tokio::time::timeout(Duration::from_secs(5), fixture.runtime.close())
        .await
        .is_ok();
    let setup_closed = tokio::time::timeout(Duration::from_secs(5), fixture.setup.close())
        .await
        .is_ok();
    assert!(
        runtime_closed && setup_closed,
        "isolated pool cleanup timed out"
    );
    verification.expect("focused ordered-user expiry selector exceeded its execution deadline");
}

#[tokio::test]
#[ignore = "requires a fresh authorized isolated PostgreSQL database for this exact selector"]
async fn guarded_final_revalidation_rolls_back_expired_proof_and_session() {
    let fixture = tokio::time::timeout(Duration::from_secs(15), Fixture::new())
        .await
        .expect("isolated fixture setup exceeded its execution deadline");
    let verification = tokio::time::timeout(Duration::from_secs(90), async {
        run_temporal_expiry_case(&fixture, TemporalGate::AuditInsert, TemporalExpiry::Proof).await;
        run_temporal_expiry_case(&fixture, TemporalGate::AuditInsert, TemporalExpiry::None).await;
        run_temporal_expiry_case(
            &fixture,
            TemporalGate::AuditInsert,
            TemporalExpiry::ActorSession,
        )
        .await;
    })
    .await;
    let runtime_closed = tokio::time::timeout(Duration::from_secs(5), fixture.runtime.close())
        .await
        .is_ok();
    let setup_closed = tokio::time::timeout(Duration::from_secs(5), fixture.setup.close())
        .await
        .is_ok();
    assert!(
        runtime_closed && setup_closed,
        "isolated pool cleanup timed out"
    );
    verification.expect("focused final-revalidation selector exceeded its execution deadline");
}

#[tokio::test]
#[ignore = "requires a fresh authorized isolated PostgreSQL database for this exact selector"]
async fn ordinary_refresh_waits_for_guard_rollback_without_extending_proof_expiry() {
    let fixture = tokio::time::timeout(Duration::from_secs(15), Fixture::new())
        .await
        .expect("isolated fixture setup exceeded its execution deadline");
    let verification = tokio::time::timeout(Duration::from_secs(90), async {
        let operation = change_role();
        let actor = &fixture.owner;
        let target = create_target(&fixture).await;
        let proof = fixture.issue(actor, target, operation).await;
        assert!(actor_session_is_live(&fixture.setup, actor.id, actor.session).await);
        let initial_assurance = session_assurance(&fixture.setup, actor.session).await;

        let raw_refresh_token = tokens::generate_refresh_token();
        let old_refresh_hash = tokens::hash_refresh_token(&raw_refresh_token);
        let token_family_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO public.refresh_tokens \
             (session_id, token_hash, token_family_id, expires_at) \
             VALUES ($1, $2, $3, clock_timestamp() + INTERVAL '1 hour')",
        )
        .bind(actor.session)
        .bind(&old_refresh_hash)
        .bind(token_family_id)
        .execute(&fixture.setup)
        .await
        .expect("insert isolated one-use refresh token");

        let mut gate = fixture
            .setup
            .begin()
            .await
            .expect("begin isolated refresh/final-revalidation gate");
        constrain_test_gate(&mut gate).await;
        sqlx::query("LOCK TABLE public.administrative_audit_events IN EXCLUSIVE MODE")
            .execute(&mut *gate)
            .await
            .expect("hold audit INSERT until the guarded operation revalidates");
        let gate_pid = gate_pid(&mut gate).await;
        let deadline = age_proof_to_1500ms_from_now(&fixture.setup, proof.id()).await;
        assert_strict_proof_expiry_boundary(&fixture.setup, proof.id(), deadline).await;
        let (initial_proof_deadline, initial_proof_live, initial_proof_facts) =
            proof_temporal_state(&fixture.setup, proof.id()).await;
        assert_eq!(initial_proof_deadline, deadline);
        assert!(initial_proof_live && initial_proof_facts);
        let before_contention = database_now(&fixture.setup).await;
        assert!(deadline > before_contention);

        let state = fixture.state.clone();
        let access_token = actor.token.clone();
        let proof_id = proof.id();
        let proof_secret = proof.secret().to_owned();
        let guarded = tokio::spawn(async move {
            execute_synthetic_with_bearer(
                &state,
                &access_token,
                target,
                operation,
                proof_id,
                &proof_secret,
                Uuid::new_v4(),
                false,
            )
            .await
        });
        let guarded_pid = wait_for_blocked_query(
            &fixture.runtime,
            gate_pid,
            "INSERT INTO public.administrative_audit_events",
        )
        .await;
        let at_guarded_insert = database_now(&fixture.runtime).await;
        assert!(at_guarded_insert < deadline);
        let (proof_deadline, proof_live, proof_other_facts_valid) =
            proof_temporal_state(&fixture.setup, proof.id()).await;
        assert_eq!(proof_deadline, deadline);
        assert!(proof_live && proof_other_facts_valid);
        assert!(actor_session_is_live(&fixture.setup, actor.id, actor.session).await);

        let refresh_state = fixture.state.clone();
        let refresh = tokio::spawn(async move {
            crate::modules::auth::service::refresh(
                &refresh_state,
                crate::modules::auth::dto::RefreshRequest {
                    refresh_token: raw_refresh_token,
                },
                None,
                None,
            )
            .await
        });
        let refresh_waiter_pid = wait_for_blocked_query(
            &fixture.runtime,
            guarded_pid,
            "FROM users WHERE id = $1 FOR UPDATE",
        )
        .await;
        let refresh_blockers = direct_blockers(&fixture.runtime, refresh_waiter_pid).await;
        assert!(refresh_blockers.contains(&guarded_pid));
        let guard_blockers = direct_blockers(&fixture.runtime, guarded_pid).await;
        assert!(guard_blockers.contains(&gate_pid));

        let observed_after_expiry =
            wait_until_database_time_reaches(&fixture.runtime, deadline).await;
        assert!(observed_after_expiry >= deadline);
        assert_eq!(
            proof_temporal_state(&fixture.setup, proof.id()).await,
            (deadline, false, false)
        );
        assert!(actor_session_is_live(&fixture.setup, actor.id, actor.session).await);
        assert!(
            query_is_waiting_on(
                &fixture.runtime,
                guarded_pid,
                gate_pid,
                "INSERT INTO public.administrative_audit_events",
            )
            .await
        );
        assert!(
            query_is_waiting_on(
                &fixture.runtime,
                refresh_waiter_pid,
                guarded_pid,
                "FROM users WHERE id = $1 FOR UPDATE",
            )
            .await
        );
        assert!(direct_blockers(&fixture.runtime, guarded_pid)
            .await
            .contains(&gate_pid));
        assert!(direct_blockers(&fixture.runtime, refresh_waiter_pid)
            .await
            .contains(&guarded_pid));
        gate.commit()
            .await
            .expect("release audit gate after proof expiry");

        let guarded_result = tokio::time::timeout(Duration::from_secs(10), guarded)
            .await
            .expect("guarded operation exceeded its rollback deadline")
            .expect("join guarded operation after proof expiry");
        assert!(matches!(guarded_result, Err(AppError::Forbidden(_))));
        let refreshed = tokio::time::timeout(Duration::from_secs(10), refresh)
            .await
            .expect("ordinary refresh exceeded its completion deadline")
            .expect("join ordinary refresh after the guard releases its user lock")
            .expect("ordinary refresh must succeed after guard rollback");
        let refreshed_claims = crate::common::jwt::decode_access_token(
            &refreshed.access_token,
            &fixture.state.jwt_access_secret,
        )
        .expect("decode refreshed access token");
        assert_eq!(refreshed_claims.sub, actor.id);
        assert_eq!(refreshed_claims.sid, actor.session);
        assert_eq!(
            session_assurance(&fixture.setup, actor.session).await,
            initial_assurance
        );
        let persisted_deadline: DateTime<Utc> = sqlx::query_scalar(
            "SELECT expires_at FROM public.administrative_action_proofs WHERE id = $1",
        )
        .bind(proof.id())
        .fetch_one(&fixture.setup)
        .await
        .expect("read proof expiry after ordinary refresh");
        assert_eq!(persisted_deadline, deadline);
        assert_eq!(
            proof_temporal_state(&fixture.setup, proof.id()).await,
            (deadline, false, false),
            "ordinary refresh must not restore the expired proof's temporal validity"
        );
        let old_refresh_state: (bool, bool) = sqlx::query_as(
            "SELECT used_at IS NOT NULL, revoked_at IS NULL \
             FROM public.refresh_tokens WHERE token_hash = $1",
        )
        .bind(&old_refresh_hash)
        .fetch_one(&fixture.setup)
        .await
        .expect("inspect consumed refresh token");
        assert_eq!(old_refresh_state, (true, true));
        let replacement_count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM public.refresh_tokens \
             WHERE session_id = $1 AND token_family_id = $2 \
               AND previous_token_hash = $3 AND used_at IS NULL AND revoked_at IS NULL",
        )
        .bind(actor.session)
        .bind(token_family_id)
        .bind(&old_refresh_hash)
        .fetch_one(&fixture.setup)
        .await
        .expect("inspect successor refresh token");
        assert_eq!(replacement_count, 1);
        let retry = tokio::time::timeout(
            Duration::from_secs(5),
            execute_synthetic_with_bearer(
                &fixture.state,
                &refreshed.access_token,
                target,
                operation,
                proof.id(),
                proof.secret(),
                Uuid::new_v4(),
                false,
            ),
        )
        .await
        .expect("retry with refreshed access token exceeded its deadline");
        assert!(matches!(retry, Err(AppError::Forbidden(_))));
        assert_eq!(
            state_of(&fixture.setup, target, proof.id()).await,
            ("user".into(), false, 0)
        );
    })
    .await;
    let runtime_closed = tokio::time::timeout(Duration::from_secs(5), fixture.runtime.close())
        .await
        .is_ok();
    let setup_closed = tokio::time::timeout(Duration::from_secs(5), fixture.setup.close())
        .await
        .is_ok();
    assert!(
        runtime_closed && setup_closed,
        "isolated pool cleanup timed out"
    );
    verification.expect("focused concurrent-refresh selector exceeded its execution deadline");
}

#[tokio::test]
#[ignore = "requires a fresh authorized isolated PostgreSQL database for this exact selector"]
async fn guarded_races_recheck_committed_authority_and_database_expiry() {
    let fixture = Fixture::new().await;
    let operation = change_role();

    let admin = fixture.admin().await;
    let demotion_target = create_target(&fixture).await;
    let demotion_proof = fixture
        .issue(&admin, demotion_target, SensitiveOperation::SuspendAccount)
        .await;
    assert!(matches!(
        execute_synthetic(
            &fixture.runtime, admin.id, admin.session, demotion_target, SensitiveOperation::SuspendAccount,
            demotion_proof.id(), demotion_proof.secret(), Uuid::new_v4(), false,
        ).await,
        Err(AppError::Internal(ref message)) if message == "synthetic effect unavailable for this action"
    ));
    let mut gate = fixture.setup.begin().await.expect("start demotion gate");
    sqlx::query("UPDATE public.users SET role='user' WHERE id=$1")
        .bind(admin.id)
        .execute(&mut *gate)
        .await
        .expect("hold isolated demotion");
    let pid = gate_pid(&mut gate).await;
    let pool = fixture.runtime.clone();
    let proof_id = demotion_proof.id();
    let secret = demotion_proof.secret().to_owned();
    let demotion = tokio::spawn(async move {
        execute_synthetic(
            &pool,
            admin.id,
            admin.session,
            demotion_target,
            SensitiveOperation::SuspendAccount,
            proof_id,
            &secret,
            Uuid::new_v4(),
            false,
        )
        .await
    });
    wait_for_blocked(&fixture.runtime, pid, 1).await;
    gate.commit().await.expect("commit isolated demotion");
    assert!(matches!(
        demotion.await.expect("join demotion race"),
        Err(AppError::Forbidden(_))
    ));
    assert_eq!(
        state_of(&fixture.setup, demotion_target, demotion_proof.id()).await,
        ("user".into(), false, 0)
    );

    let admin = fixture.admin().await;
    let promotion_target = create_target(&fixture).await;
    let promotion_proof = fixture
        .issue(&admin, promotion_target, SensitiveOperation::SuspendAccount)
        .await;
    let mut gate = fixture.setup.begin().await.expect("start promotion gate");
    sqlx::query("UPDATE public.users SET role='admin' WHERE id=$1")
        .bind(promotion_target)
        .execute(&mut *gate)
        .await
        .expect("hold isolated promotion");
    let pid = gate_pid(&mut gate).await;
    let pool = fixture.runtime.clone();
    let proof_id = promotion_proof.id();
    let secret = promotion_proof.secret().to_owned();
    let promotion = tokio::spawn(async move {
        execute_synthetic(
            &pool,
            admin.id,
            admin.session,
            promotion_target,
            SensitiveOperation::SuspendAccount,
            proof_id,
            &secret,
            Uuid::new_v4(),
            false,
        )
        .await
    });
    wait_for_blocked(&fixture.runtime, pid, 1).await;
    gate.commit()
        .await
        .expect("commit isolated target promotion");
    assert!(matches!(
        promotion.await.expect("join promotion race"),
        Err(AppError::Forbidden(_))
    ));
    assert_eq!(
        state_of(&fixture.setup, promotion_target, promotion_proof.id()).await,
        ("admin".into(), false, 0)
    );

    let factor_target = create_target(&fixture).await;
    let factor_proof = fixture
        .issue(&fixture.owner, factor_target, operation)
        .await;
    let mut factor_gate = fixture
        .setup
        .begin()
        .await
        .expect("start target factor invalidation gate");
    sqlx::query(
        "UPDATE public.users SET administrative_security_epoch = administrative_security_epoch + 1, \
         totp_enabled_at = NULL, totp_secret_encrypted = NULL WHERE id = $1",
    )
    .bind(factor_target)
    .execute(&mut *factor_gate)
    .await
    .expect("hold target factor invalidation");
    let factor_gate_pid = gate_pid(&mut factor_gate).await;
    let pool = fixture.runtime.clone();
    let actor_id = fixture.owner.id;
    let actor_session = fixture.owner.session;
    let proof_id = factor_proof.id();
    let secret = factor_proof.secret().to_owned();
    let factor_change = tokio::spawn(async move {
        execute_synthetic(
            &pool,
            actor_id,
            actor_session,
            factor_target,
            operation,
            proof_id,
            &secret,
            Uuid::new_v4(),
            false,
        )
        .await
    });
    wait_for_blocked(&fixture.runtime, factor_gate_pid, 1).await;
    factor_gate
        .commit()
        .await
        .expect("commit target factor invalidation");
    assert!(matches!(
        factor_change.await.expect("join target factor race"),
        Err(AppError::Forbidden(_))
    ));
    assert_eq!(
        state_of(&fixture.setup, factor_target, factor_proof.id()).await,
        ("user".into(), false, 0)
    );

    let admin = fixture.admin().await;
    let revoke_target = create_target(&fixture).await;
    let revoke_proof = fixture
        .issue(&admin, revoke_target, SensitiveOperation::SuspendAccount)
        .await;
    let mut gate = fixture
        .setup
        .begin()
        .await
        .expect("start session revocation gate");
    sqlx::query("UPDATE public.sessions SET revoked_at=clock_timestamp() WHERE id=$1")
        .bind(admin.session)
        .execute(&mut *gate)
        .await
        .expect("hold isolated session revocation");
    let pid = gate_pid(&mut gate).await;
    let pool = fixture.runtime.clone();
    let proof_id = revoke_proof.id();
    let secret = revoke_proof.secret().to_owned();
    let revoked = tokio::spawn(async move {
        execute_synthetic(
            &pool,
            admin.id,
            admin.session,
            revoke_target,
            SensitiveOperation::SuspendAccount,
            proof_id,
            &secret,
            Uuid::new_v4(),
            false,
        )
        .await
    });
    wait_for_blocked(&fixture.runtime, pid, 1).await;
    gate.commit()
        .await
        .expect("commit isolated session revocation");
    assert!(matches!(
        revoked.await.expect("join session race"),
        Err(AppError::Authentication(_))
    ));
    assert_eq!(
        state_of(&fixture.setup, revoke_target, revoke_proof.id()).await,
        ("user".into(), false, 0)
    );

    let admin = fixture.admin().await;
    let epoch_target = create_target(&fixture).await;
    let epoch_proof = fixture
        .issue(&admin, epoch_target, SensitiveOperation::SuspendAccount)
        .await;
    let mut gate = fixture
        .setup
        .begin()
        .await
        .expect("start security epoch gate");
    sqlx::query("UPDATE public.users SET administrative_security_epoch=administrative_security_epoch+1 WHERE id=$1")
        .bind(admin.id).execute(&mut *gate).await.expect("hold isolated epoch update");
    let pid = gate_pid(&mut gate).await;
    let pool = fixture.runtime.clone();
    let proof_id = epoch_proof.id();
    let secret = epoch_proof.secret().to_owned();
    let actor_id = admin.id;
    let actor_session = admin.session;
    let epoch = tokio::spawn(async move {
        execute_synthetic(
            &pool,
            actor_id,
            actor_session,
            epoch_target,
            SensitiveOperation::SuspendAccount,
            proof_id,
            &secret,
            Uuid::new_v4(),
            false,
        )
        .await
    });
    wait_for_blocked(&fixture.runtime, pid, 1).await;
    gate.commit().await.expect("commit isolated epoch update");
    assert!(matches!(
        epoch.await.expect("join epoch race"),
        Err(AppError::Forbidden(_))
    ));
    assert_eq!(
        state_of(&fixture.setup, epoch_target, epoch_proof.id()).await,
        ("user".into(), false, 0)
    );
    sqlx::query(
        "UPDATE public.sessions SET administrative_security_epoch = \
         (SELECT administrative_security_epoch FROM public.users WHERE id=$1) \
         WHERE id=$2 AND user_id=$1",
    )
    .bind(admin.id)
    .bind(admin.session)
    .execute(&fixture.setup)
    .await
    .expect("restore matching synthetic session assurance for the new epoch");
    assert!(matches!(
        execute_synthetic(
            &fixture.runtime,
            admin.id,
            admin.session,
            epoch_target,
            SensitiveOperation::SuspendAccount,
            epoch_proof.id(),
            epoch_proof.secret(),
            Uuid::new_v4(),
            false,
        )
        .await,
        Err(AppError::Forbidden(_))
    ));
    assert_eq!(
        state_of(&fixture.setup, epoch_target, epoch_proof.id()).await,
        ("user".into(), false, 0)
    );
    let new_epoch_proof = fixture
        .issue(&admin, epoch_target, SensitiveOperation::SuspendAccount)
        .await;
    assert!(matches!(
        execute_synthetic(
            &fixture.runtime, admin.id, admin.session, epoch_target, SensitiveOperation::SuspendAccount,
            new_epoch_proof.id(), new_epoch_proof.secret(), Uuid::new_v4(), false,
        ).await,
        Err(AppError::Internal(ref message)) if message == "synthetic effect unavailable for this action"
    ));
    assert_eq!(
        state_of(&fixture.setup, epoch_target, new_epoch_proof.id()).await,
        ("user".into(), false, 0)
    );

    let expiry_target = create_target(&fixture).await;
    let expiry_proof = fixture
        .issue(&fixture.owner, expiry_target, operation)
        .await;
    let deadline: DateTime<Utc> = sqlx::query_scalar(
        "WITH t AS (SELECT clock_timestamp() AS stamp) \
         UPDATE public.administrative_action_proofs p SET \
           primary_verified_at=t.stamp - INTERVAL '4 minutes 59 seconds', \
           totp_verified_at=t.stamp - INTERVAL '4 minutes 59 seconds', \
           confirmed_at=t.stamp - INTERVAL '4 minutes 59 seconds', \
           expires_at=t.stamp + INTERVAL '1 second' \
         FROM t WHERE p.id=$1 RETURNING p.expires_at",
    )
    .bind(expiry_proof.id())
    .fetch_one(&fixture.setup)
    .await
    .expect("pre-age isolated proof before the lock race");
    let mut gate = fixture.setup.begin().await.expect("start expiry gate");
    sqlx::query("SELECT id FROM public.users WHERE id=$1 FOR UPDATE")
        .bind(std::cmp::min(fixture.owner.id, expiry_target))
        .fetch_one(&mut *gate)
        .await
        .expect("hold ordered expiry lock");
    let pid = gate_pid(&mut gate).await;
    let pool = fixture.runtime.clone();
    let actor = fixture.owner.id;
    let session = fixture.owner.session;
    let proof_id = expiry_proof.id();
    let secret = expiry_proof.secret().to_owned();
    let expiry = tokio::spawn(async move {
        execute_synthetic(
            &pool,
            actor,
            session,
            expiry_target,
            operation,
            proof_id,
            &secret,
            Uuid::new_v4(),
            false,
        )
        .await
    });
    let waiter_started = wait_for_blocked(&fixture.runtime, pid, 1).await;
    assert!(deadline > waiter_started);
    let valid_while_blocked: bool = sqlx::query_scalar("SELECT clock_timestamp() < $1")
        .bind(deadline)
        .fetch_one(&fixture.runtime)
        .await
        .expect("inspect proof lifetime while the lock is held");
    assert!(valid_while_blocked);
    tokio::time::timeout(Duration::from_millis(1_500), async {
        loop {
            let expired: bool = sqlx::query_scalar("SELECT clock_timestamp() >= $1")
                .bind(deadline)
                .fetch_one(&fixture.runtime)
                .await
                .expect("observe isolated database clock");
            if expired {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("isolated proof did not expire while the guard waited");
    gate.commit()
        .await
        .expect("commit isolated expiry and release lock");
    assert!(matches!(
        expiry.await.expect("join expiry race"),
        Err(AppError::Forbidden(_))
    ));
    assert_eq!(
        state_of(&fixture.setup, expiry_target, expiry_proof.id()).await,
        ("user".into(), false, 0)
    );

    let audit_target = create_target(&fixture).await;
    let audit_proof = fixture.issue(&fixture.owner, audit_target, operation).await;
    let audit_deadline: DateTime<Utc> = sqlx::query_scalar(
        "WITH t AS (SELECT clock_timestamp() AS stamp) \
         UPDATE public.administrative_action_proofs p SET \
           primary_verified_at=t.stamp - INTERVAL '4 minutes 59 seconds', \
           totp_verified_at=t.stamp - INTERVAL '4 minutes 59 seconds', \
           confirmed_at=t.stamp - INTERVAL '4 minutes 59 seconds', \
           expires_at=t.stamp + INTERVAL '1 second' \
         FROM t WHERE p.id=$1 RETURNING p.expires_at",
    )
    .bind(audit_proof.id())
    .fetch_one(&fixture.setup)
    .await
    .expect("pre-age isolated proof for audit lock race");
    let mut audit_gate = fixture
        .setup
        .begin()
        .await
        .expect("begin isolated audit lock gate");
    sqlx::query("LOCK TABLE public.administrative_audit_events IN EXCLUSIVE MODE")
        .execute(&mut *audit_gate)
        .await
        .expect("hold isolated audit table lock");
    let audit_gate_pid = gate_pid(&mut audit_gate).await;
    let pool = fixture.runtime.clone();
    let actor = fixture.owner.id;
    let session = fixture.owner.session;
    let proof_id = audit_proof.id();
    let secret = audit_proof.secret().to_owned();
    let audit_waiter = tokio::spawn(async move {
        execute_synthetic(
            &pool,
            actor,
            session,
            audit_target,
            operation,
            proof_id,
            &secret,
            Uuid::new_v4(),
            false,
        )
        .await
    });
    let waiter_started = wait_for_blocked(&fixture.runtime, audit_gate_pid, 1).await;
    assert!(audit_deadline > waiter_started);
    let valid_while_blocked: bool = sqlx::query_scalar("SELECT clock_timestamp() < $1")
        .bind(audit_deadline)
        .fetch_one(&fixture.runtime)
        .await
        .expect("inspect proof lifetime while audit is blocked");
    assert!(valid_while_blocked);
    tokio::time::timeout(Duration::from_millis(1_500), async {
        loop {
            let expired: bool = sqlx::query_scalar("SELECT clock_timestamp() >= $1")
                .bind(audit_deadline)
                .fetch_one(&fixture.runtime)
                .await
                .expect("observe proof expiry during audit lock wait");
            if expired {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("proof did not expire while audit insertion was blocked");
    audit_gate
        .commit()
        .await
        .expect("release isolated audit table lock");
    assert!(matches!(
        audit_waiter.await.expect("join audit expiry race"),
        Err(AppError::Forbidden(_))
    ));
    assert_eq!(
        state_of(&fixture.setup, audit_target, audit_proof.id()).await,
        ("user".into(), false, 0)
    );
    fixture.runtime.close().await;
    fixture.setup.close().await;
}

#[tokio::test]
#[ignore = "requires a fresh authorized isolated PostgreSQL database for this exact selector"]
async fn real_postgres_retry_faults_and_reauthorization() {
    tokio::time::timeout(
        Duration::from_secs(120),
        retry_faults_and_reauthorization_scenarios(),
    )
    .await
    .expect("retry and reauthorization scenario exceeded its execution deadline");
}

async fn retry_faults_and_reauthorization_scenarios() {
    let fixture = Fixture::new().await;
    assert_postgres_19(&fixture.setup).await;
    let operation = change_role();

    for (fault, expected_code) in [
        (TestRetryFault::DeadlockOnce, "40P01"),
        (TestRetryFault::SerializationOnce, "40001"),
    ] {
        let target = create_target(&fixture).await;
        let proof = fixture.issue(&fixture.owner, target, operation).await;
        let control = TestRetryControl::new(fault);
        execute_synthetic_with_retry_control(
            &fixture.state,
            &fixture.owner.token,
            target,
            operation,
            proof.id(),
            proof.secret(),
            Uuid::new_v4(),
            &control,
        )
        .await
        .expect("commit one guarded effect after an injected PostgreSQL failure");
        assert_eq!(control.attempts.load(Ordering::SeqCst), 2);
        assert_eq!(
            control.observed_sqlstates.lock().unwrap().as_slice(),
            &[expected_code.to_owned()]
        );
        assert_attempt_transaction_boundaries(&control, 2);
        assert_eq!(
            state_of(&fixture.setup, target, proof.id()).await,
            ("support".into(), true, 1)
        );
    }

    let exhausted_target = create_target(&fixture).await;
    let exhausted_proof = fixture
        .issue(&fixture.owner, exhausted_target, operation)
        .await;
    let exhausted = TestRetryControl::new(TestRetryFault::DeadlockAlways);
    let result = execute_synthetic_with_retry_control(
        &fixture.state,
        &fixture.owner.token,
        exhausted_target,
        operation,
        exhausted_proof.id(),
        exhausted_proof.secret(),
        Uuid::new_v4(),
        &exhausted,
    )
    .await;
    assert!(matches!(
        result, Err(AppError::Internal(ref message)) if message.contains("isolated retry fault")
    ));
    assert_eq!(exhausted.attempts.load(Ordering::SeqCst), 3);
    assert_eq!(
        exhausted.observed_sqlstates.lock().unwrap().as_slice(),
        &["40P01".to_owned(), "40P01".to_owned(), "40P01".to_owned()]
    );
    assert_attempt_transaction_boundaries(&exhausted, 3);
    assert_eq!(
        state_of(&fixture.setup, exhausted_target, exhausted_proof.id()).await,
        ("user".into(), false, 0)
    );
    let recovery = TestRetryControl::new(TestRetryFault::None);
    execute_synthetic_with_retry_control(
        &fixture.state,
        &fixture.owner.token,
        exhausted_target,
        operation,
        exhausted_proof.id(),
        exhausted_proof.secret(),
        Uuid::new_v4(),
        &recovery,
    )
    .await
    .expect("proof remains usable after three rolled-back failures");
    assert_eq!(recovery.attempts.load(Ordering::SeqCst), 1);
    assert_attempt_transaction_boundaries(&recovery, 1);
    assert_eq!(
        state_of(&fixture.setup, exhausted_target, exhausted_proof.id()).await,
        ("support".into(), true, 1)
    );

    let nonretryable_target = create_target(&fixture).await;
    let nonretryable_proof = fixture
        .issue(&fixture.owner, nonretryable_target, operation)
        .await;
    let nonretryable = TestRetryControl::new(TestRetryFault::NonRetryableOnce);
    assert!(execute_synthetic_with_retry_control(
        &fixture.state,
        &fixture.owner.token,
        nonretryable_target,
        operation,
        nonretryable_proof.id(),
        nonretryable_proof.secret(),
        Uuid::new_v4(),
        &nonretryable,
    )
    .await
    .is_err());
    assert_eq!(nonretryable.attempts.load(Ordering::SeqCst), 1);
    assert_eq!(
        nonretryable.observed_sqlstates.lock().unwrap().as_slice(),
        &["23514".to_owned()]
    );
    assert_attempt_transaction_boundaries(&nonretryable, 1);
    assert_eq!(
        state_of(&fixture.setup, nonretryable_target, nonretryable_proof.id()).await,
        ("user".into(), false, 0)
    );

    let rollback_target = create_target(&fixture).await;
    let rollback_proof = fixture
        .issue(&fixture.owner, rollback_target, operation)
        .await;
    let rollback = TestRetryControl::new(TestRetryFault::RollbackAckLost);
    assert!(matches!(
        execute_synthetic_with_retry_control(
            &fixture.state,
            &fixture.owner.token,
            rollback_target,
            operation,
            rollback_proof.id(),
            rollback_proof.secret(),
            Uuid::new_v4(),
            &rollback,
        )
        .await,
        Err(AppError::Internal(ref message))
            if message == "administrative transaction rollback failed"
    ));
    assert_eq!(rollback.attempts.load(Ordering::SeqCst), 1);
    assert!(rollback.observed_sqlstates.lock().unwrap().is_empty());
    assert_attempt_transaction_boundaries(&rollback, 1);
    assert_eq!(
        state_of(&fixture.setup, rollback_target, rollback_proof.id()).await,
        ("user".into(), false, 0)
    );

    let denial_target = create_target(&fixture).await;
    let denial_proof = fixture
        .issue(&fixture.owner, denial_target, operation)
        .await;
    let denied = TestRetryControl::new(TestRetryFault::None);
    let mut forged = denial_proof.secret().to_owned();
    let replacement = if forged.starts_with('a') { "b" } else { "a" };
    forged.replace_range(..1, replacement);
    assert!(matches!(
        execute_synthetic_with_retry_control(
            &fixture.state,
            &fixture.owner.token,
            denial_target,
            operation,
            denial_proof.id(),
            &forged,
            Uuid::new_v4(),
            &denied,
        )
        .await,
        Err(AppError::Forbidden(_))
    ));
    assert_eq!(denied.attempts.load(Ordering::SeqCst), 1);
    assert!(denied.observed_sqlstates.lock().unwrap().is_empty());
    assert_attempt_transaction_boundaries(&denied, 0);
    assert_eq!(
        state_of(&fixture.setup, denial_target, denial_proof.id()).await,
        ("user".into(), false, 0)
    );

    for transition in [
        "target",
        "proof",
        "epoch",
        "proof_expiration",
        "session_expiration",
        "session",
    ] {
        let target = create_target(&fixture).await;
        let proof = fixture.issue(&fixture.owner, target, operation).await;
        let barrier = Arc::new(TestRetryBarrier {
            reached: tokio::sync::Notify::new(),
            resume: tokio::sync::Notify::new(),
        });
        let mut control = TestRetryControl::new(TestRetryFault::DeadlockOnce);
        control.after_rollback = Some(barrier.clone());
        let control = Arc::new(control);
        let spawned_control = control.clone();
        let state = fixture.state.clone();
        let token = fixture.owner.token.clone();
        let proof_id = proof.id();
        let secret = proof.secret().to_owned();
        let task = tokio::spawn(async move {
            execute_synthetic_with_retry_control(
                &state,
                &token,
                target,
                operation,
                proof_id,
                &secret,
                Uuid::new_v4(),
                &spawned_control,
            )
            .await
        });
        tokio::time::timeout(Duration::from_secs(8), barrier.reached.notified())
            .await
            .expect("first injected attempt did not roll back");
        assert_eq!(
            state_of(&fixture.setup, target, proof.id()).await,
            ("user".into(), false, 0)
        );
        match transition {
            "target" => {
                sqlx::query("UPDATE public.users SET role='admin' WHERE id=$1")
                    .bind(target)
                    .execute(&fixture.setup)
                    .await
                    .expect("commit isolated target promotion before retry");
            }
            "proof" => {
                sqlx::query(
                    "UPDATE public.administrative_action_proofs SET consumed_at=clock_timestamp() WHERE id=$1",
                )
                .bind(proof.id()).execute(&fixture.setup).await
                .expect("consume isolated proof before retry");
            }
            "epoch" => {
                let mut tx = fixture
                    .setup
                    .begin()
                    .await
                    .expect("begin isolated epoch change");
                sqlx::query(
                    "UPDATE public.users SET administrative_security_epoch=administrative_security_epoch+1 WHERE id=$1",
                )
                .bind(fixture.owner.id).execute(&mut *tx).await.expect("advance isolated actor epoch");
                sqlx::query(
                    "UPDATE public.sessions SET administrative_security_epoch= \
                     (SELECT administrative_security_epoch FROM public.users WHERE id=$1) \
                     WHERE id=$2 AND user_id=$1",
                )
                .bind(fixture.owner.id)
                .bind(fixture.owner.session)
                .execute(&mut *tx)
                .await
                .expect("restore matching synthetic session assurance");
                tx.commit().await.expect("commit isolated epoch change");
            }
            "session" => {
                sqlx::query("UPDATE public.sessions SET revoked_at=clock_timestamp() WHERE id=$1")
                    .bind(fixture.owner.session)
                    .execute(&fixture.setup)
                    .await
                    .expect("revoke isolated actor session before retry");
            }
            "proof_expiration" => {
                sqlx::query(
                    "UPDATE public.administrative_action_proofs SET \
                     primary_verified_at=primary_verified_at - INTERVAL '6 minutes', \
                     totp_verified_at=totp_verified_at - INTERVAL '6 minutes', \
                     confirmed_at=confirmed_at - INTERVAL '6 minutes', \
                     expires_at=expires_at - INTERVAL '6 minutes' WHERE id=$1",
                )
                .bind(proof.id())
                .execute(&fixture.setup)
                .await
                .expect("expire isolated proof before retry");
            }
            "session_expiration" => {
                sqlx::query(
                    "UPDATE public.sessions SET expires_at=clock_timestamp() - INTERVAL '1 second' \
                     WHERE id=$1",
                )
                .bind(fixture.owner.session)
                .execute(&fixture.setup)
                .await
                .expect("expire isolated actor session before retry");
            }
            _ => unreachable!(),
        }
        barrier.resume.notify_one();
        let result = tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .expect("join isolated authorization retry")
            .expect("join isolated retry task");
        if matches!(transition, "session" | "session_expiration") {
            assert!(matches!(result, Err(AppError::Authentication(_))));
        } else {
            assert!(matches!(result, Err(AppError::Forbidden(_))));
        }
        assert_eq!(control.attempts.load(Ordering::SeqCst), 2);
        assert_eq!(
            control.observed_sqlstates.lock().unwrap().as_slice(),
            &["40P01".to_owned()]
        );
        assert_attempt_transaction_boundaries(&control, 1);
        let expected_role = if transition == "target" {
            "admin"
        } else {
            "user"
        };
        assert_eq!(
            state_of(&fixture.setup, target, proof.id()).await,
            (expected_role.into(), transition == "proof", 0)
        );
        if transition == "proof_expiration" {
            let expired: bool = sqlx::query_scalar(
                "SELECT expires_at = confirmed_at + INTERVAL '5 minutes' \
                     AND expires_at <= clock_timestamp() \
                 FROM public.administrative_action_proofs WHERE id=$1",
            )
            .bind(proof.id())
            .fetch_one(&fixture.setup)
            .await
            .expect("inspect expired isolated proof");
            assert!(expired);
        }
        if matches!(transition, "session" | "session_expiration") {
            sqlx::query(
                "UPDATE public.sessions SET revoked_at=NULL, \
                 expires_at=clock_timestamp() + INTERVAL '1 hour', \
                 administrative_security_epoch=( \
                     SELECT administrative_security_epoch FROM public.users WHERE id=$2 \
                 ) WHERE id=$1 AND user_id=$2",
            )
            .bind(fixture.owner.session)
            .bind(fixture.owner.id)
            .execute(&fixture.setup)
            .await
            .expect("restore isolated owner session after retry check");
        }
    }

    let suspended_actor = fixture.admin().await;
    let status_target = create_target(&fixture).await;
    let status_operation = SensitiveOperation::SuspendAccount;
    let status_proof = fixture
        .issue(&suspended_actor, status_target, status_operation)
        .await;
    let status_barrier = Arc::new(TestRetryBarrier {
        reached: tokio::sync::Notify::new(),
        resume: tokio::sync::Notify::new(),
    });
    let mut status_control = TestRetryControl::new(TestRetryFault::DeadlockBeforeEffectOnce);
    status_control.after_rollback = Some(status_barrier.clone());
    let status_control = Arc::new(status_control);
    let spawned_status_control = status_control.clone();
    let state = fixture.state.clone();
    let token = suspended_actor.token.clone();
    let status_proof_id = status_proof.id();
    let status_secret = status_proof.secret().to_owned();
    let mut status_task = tokio::spawn(async move {
        execute_synthetic_status_change_with_retry_control(
            &state,
            &token,
            status_target,
            status_proof_id,
            &status_secret,
            Uuid::new_v4(),
            &spawned_status_control,
        )
        .await
    });
    let barrier_result = tokio::time::timeout(Duration::from_secs(8), async {
        tokio::select! {
            _ = status_barrier.reached.notified() => Ok(()),
            result = &mut status_task => Err(format!(
                "actor-status task returned before rollback barrier: {result:?}"
            )),
        }
    })
    .await
    .expect("actor-status attempt did not reach the rollback barrier");
    barrier_result.unwrap_or_else(|message| panic!("{message}"));
    assert_eq!(
        target_status_and_audit_count(&fixture.setup, status_target).await,
        ("active".into(), 0)
    );
    assert_eq!(
        state_of(&fixture.setup, status_target, status_proof.id()).await,
        ("user".into(), false, 0)
    );
    let suspended = sqlx::query("UPDATE public.users SET status='suspended' WHERE id=$1")
        .bind(suspended_actor.id)
        .execute(&fixture.setup)
        .await
        .expect("suspend isolated Admin actor before retry");
    assert_eq!(suspended.rows_affected(), 1);
    status_barrier.resume.notify_one();
    let status_result = tokio::time::timeout(Duration::from_secs(10), status_task)
        .await
        .expect("join actor-status authorization retry")
        .expect("join isolated actor-status retry task");
    assert!(matches!(status_result, Err(AppError::Authentication(_))));
    assert_eq!(status_control.attempts.load(Ordering::SeqCst), 2);
    assert_eq!(
        status_control.observed_sqlstates.lock().unwrap().as_slice(),
        &["40P01".to_owned()]
    );
    assert_attempt_transaction_boundaries(&status_control, 1);
    assert_eq!(
        target_status_and_audit_count(&fixture.setup, status_target).await,
        ("active".into(), 0)
    );
    assert_eq!(
        state_of(&fixture.setup, status_target, status_proof.id()).await,
        ("user".into(), false, 0)
    );

    let demoted_admin = fixture.admin().await;
    let demotion_target = create_target(&fixture).await;
    let demotion_operation = SensitiveOperation::SuspendAccount;
    let demotion_proof = fixture
        .issue(&demoted_admin, demotion_target, demotion_operation)
        .await;
    let barrier = Arc::new(TestRetryBarrier {
        reached: tokio::sync::Notify::new(),
        resume: tokio::sync::Notify::new(),
    });
    let mut control = TestRetryControl::new(TestRetryFault::DeadlockBeforeEffectOnce);
    control.after_rollback = Some(barrier.clone());
    let control = Arc::new(control);
    let spawned_control = control.clone();
    let state = fixture.state.clone();
    let token = demoted_admin.token.clone();
    let proof_id = demotion_proof.id();
    let secret = demotion_proof.secret().to_owned();
    let task = tokio::spawn(async move {
        execute_synthetic_status_change_with_retry_control(
            &state,
            &token,
            demotion_target,
            proof_id,
            &secret,
            Uuid::new_v4(),
            &spawned_control,
        )
        .await
    });
    tokio::time::timeout(Duration::from_secs(8), barrier.reached.notified())
        .await
        .expect("the demotion retry did not roll back its first attempt");
    assert_eq!(
        state_of(&fixture.setup, demotion_target, demotion_proof.id()).await,
        ("user".into(), false, 0)
    );
    let demoted = sqlx::query("UPDATE public.users SET role='user' WHERE id=$1 AND role='admin'")
        .bind(demoted_admin.id)
        .execute(&fixture.setup)
        .await
        .expect("commit isolated actor demotion before retry");
    assert_eq!(demoted.rows_affected(), 1);
    barrier.resume.notify_one();
    let result = tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("join isolated demotion retry")
        .expect("join isolated demotion task");
    assert!(matches!(result, Err(AppError::Forbidden(_))));
    assert_eq!(control.attempts.load(Ordering::SeqCst), 2);
    assert_eq!(
        control.observed_sqlstates.lock().unwrap().as_slice(),
        &["40P01".to_owned()]
    );
    assert_attempt_transaction_boundaries(&control, 1);
    assert_eq!(
        state_of(&fixture.setup, demotion_target, demotion_proof.id()).await,
        ("user".into(), false, 0)
    );
    assert_eq!(
        target_status_and_audit_count(&fixture.setup, demotion_target).await,
        ("active".into(), 0)
    );

    sqlx::query(
        "UPDATE public.sessions SET revoked_at = NULL, \
         expires_at = clock_timestamp() + INTERVAL '1 hour', \
         primary_authentication_method = 'password', \
         primary_authentication_verified_at = clock_timestamp() - INTERVAL '2 seconds', \
         second_factor_type = 'totp', \
         second_factor_verified_at = clock_timestamp() - INTERVAL '1 second', \
         administrative_security_epoch = ( \
             SELECT administrative_security_epoch FROM public.users WHERE id = $2 \
         ) WHERE id = $1 AND user_id = $2",
    )
    .bind(fixture.owner.session)
    .bind(fixture.owner.id)
    .execute(&fixture.setup)
    .await
    .expect("restore the synthetic owner session for local-only assertion");
    let local_only_target = create_target(&fixture).await;
    let local_only_proof = fixture
        .issue(&fixture.owner, local_only_target, change_role())
        .await;
    sqlx::query(
        "UPDATE public.sessions SET primary_authentication_method = 'google' \
         WHERE id = $1 AND user_id = $2",
    )
    .bind(fixture.owner.session)
    .bind(fixture.owner.id)
    .execute(&fixture.setup)
    .await
    .expect("change the exact actor session to Google-primary assurance");
    let google_control = TestRetryControl::new(TestRetryFault::None);
    assert!(matches!(
        execute_synthetic_with_retry_control(
            &fixture.state,
            &fixture.owner.token,
            local_only_target,
            change_role(),
            local_only_proof.id(),
            local_only_proof.secret(),
            Uuid::new_v4(),
            &google_control,
        )
        .await,
        Err(AppError::Forbidden(_))
    ));
    assert_eq!(google_control.attempts.load(Ordering::SeqCst), 1);
    assert!(google_control.observed_sqlstates.lock().unwrap().is_empty());
    assert_attempt_transaction_boundaries(&google_control, 0);
    assert_eq!(
        state_of(&fixture.setup, local_only_target, local_only_proof.id()).await,
        ("user".into(), false, 0)
    );
    fixture.runtime.close().await;
    fixture.setup.close().await;
}

#[tokio::test]
#[ignore = "requires a fresh authorized isolated PostgreSQL database for this exact selector"]
async fn registered_deadline_waiting_on_scope_lock_stays_prepared_until_resolved() {
    tokio::time::timeout(
        Duration::from_secs(30),
        registered_deadline_waiting_on_scope_lock_scenario(),
    )
    .await
    .expect("registered deadline scenario exceeded its execution deadline");
}

async fn registered_deadline_waiting_on_scope_lock_scenario() {
    let fixture = Fixture::new().await;
    assert_postgres_19(&fixture.setup).await;
    let operation = change_role();
    let target = create_target(&fixture).await;
    let proof = issue_registered_role_proof(&fixture, target, operation).await;

    let mut pending_tx = fixture
        .runtime
        .begin()
        .await
        .expect("begin registered pending-state query");
    let pending = super::lifecycle_repository::resolve_owned(
        &mut pending_tx,
        fixture.owner.id,
        fixture.owner.session,
        proof.id(),
    )
    .await
    .expect("read unexpired registered state");
    assert_eq!(
        pending,
        Some(super::lifecycle_repository::LifecycleStatus::Prepared)
    );
    pending_tx
        .commit()
        .await
        .expect("commit read-only pending-state transaction");

    let mut target_lock = fixture
        .setup
        .begin()
        .await
        .expect("begin target-row lock for the effect wait");
    sqlx::query("SELECT id FROM public.users WHERE id = $1 FOR UPDATE")
        .bind(target)
        .fetch_one(&mut *target_lock)
        .await
        .expect("hold target authority row before the lifecycle lock");
    let blocking_pid = gate_pid(&mut target_lock).await;
    let control = Arc::new(TestRetryControl::new(TestRetryFault::None));
    let request_control = Arc::clone(&control);
    let state = fixture.state.clone();
    let token = fixture.owner.token.clone();
    let proof_id = proof.id();
    let proof_secret = proof.secret().to_owned();
    let request = tokio::spawn(async move {
        execute_synthetic_with_retry_control(
            &state,
            &token,
            target,
            operation,
            proof_id,
            &proof_secret,
            proof_id,
            &request_control,
        )
        .await
    });
    wait_for_blocked(&fixture.runtime, blocking_pid, 1).await;

    let mut deadline_adjustment = fixture
        .setup
        .begin()
        .await
        .expect("begin isolated fixture deadline adjustment");
    sqlx::query(
        "ALTER TABLE public.administrative_operation_lifecycle \
         DISABLE TRIGGER administrative_operation_lifecycle_transition_guard",
    )
    .execute(&mut *deadline_adjustment)
    .await
    .expect("disable lifecycle transition guard only inside the isolated fixture transaction");
    let changed = sqlx::query(
        "WITH sampled_time AS (SELECT clock_timestamp() AS at) \
         UPDATE public.administrative_operation_lifecycle AS lifecycle \
         SET registered_at = sampled_time.at - INTERVAL '6 minutes', \
             expires_at = sampled_time.at - INTERVAL '1 minute' \
         FROM sampled_time WHERE lifecycle.operation_id = $1",
    )
    .bind(proof.id())
    .execute(&mut *deadline_adjustment)
    .await
    .expect("expire the registered reference while the effect waits on the target lock");
    assert_eq!(changed.rows_affected(), 1);
    sqlx::query(
        "ALTER TABLE public.administrative_operation_lifecycle \
         ENABLE TRIGGER administrative_operation_lifecycle_transition_guard",
    )
    .execute(&mut *deadline_adjustment)
    .await
    .expect("restore lifecycle transition guard before releasing the effect");
    deadline_adjustment
        .commit()
        .await
        .expect("commit the isolated expiry setup");
    target_lock
        .commit()
        .await
        .expect("release target row after registered expiry");

    assert!(matches!(
        request
            .await
            .expect("join effect waiting on the target row"),
        Err(AppError::Forbidden(_))
    ));
    assert_eq!(control.attempts.load(Ordering::SeqCst), 1);
    assert_attempt_transaction_boundaries(&control, 0);
    assert_eq!(
        state_of(&fixture.setup, target, proof.id()).await,
        ("user".into(), false, 0),
        "expiry after the authority-lock wait must not consume proof, change the target, or write success audit"
    );
    let status: String = sqlx::query_scalar(
        "SELECT status FROM public.administrative_operation_lifecycle WHERE operation_id = $1",
    )
    .bind(proof.id())
    .fetch_one(&fixture.setup)
    .await
    .expect("inspect prepared lifecycle after expired effect rejection");
    assert_eq!(status, "prepared", "expiry alone is not terminal evidence");

    let mut resolver = fixture
        .runtime
        .begin()
        .await
        .expect("begin authoritative expiry resolution");
    let terminal = super::lifecycle_repository::resolve_owned(
        &mut resolver,
        fixture.owner.id,
        fixture.owner.session,
        proof.id(),
    )
    .await
    .expect("resolve the expired owned registration");
    assert_eq!(
        terminal,
        Some(super::lifecycle_repository::LifecycleStatus::NotExecuted)
    );
    resolver
        .commit()
        .await
        .expect("commit authoritative not-executed transition");

    let mut repeated_resolver = fixture
        .runtime
        .begin()
        .await
        .expect("begin repeated expiry resolution");
    let repeated = super::lifecycle_repository::resolve_owned(
        &mut repeated_resolver,
        fixture.owner.id,
        fixture.owner.session,
        proof.id(),
    )
    .await
    .expect("repeat resolution for the same owned operation");
    assert_eq!(repeated, terminal, "terminal resolution is immutable");
    repeated_resolver
        .commit()
        .await
        .expect("commit idempotent repeated resolution");

    fixture.runtime.close().await;
    fixture.setup.close().await;
}

#[tokio::test]
#[ignore = "requires a fresh authorized isolated PostgreSQL database for this exact selector"]
async fn registered_role_rollback_and_lost_commit_ack_are_atomic() {
    tokio::time::timeout(
        Duration::from_secs(30),
        registered_role_rollback_and_lost_commit_ack_scenario(),
    )
    .await
    .expect("registered rollback and acknowledgement scenario exceeded its execution deadline");
}

async fn registered_role_rollback_and_lost_commit_ack_scenario() {
    let fixture = Fixture::new().await;
    assert_postgres_19(&fixture.setup).await;
    let operation = change_role();
    let target = create_target(&fixture).await;
    let proof = issue_registered_role_proof(&fixture, target, operation).await;
    let expected = ExpectedTarget {
        assigned_role: AssignedRole::User,
        status: "active".into(),
        email_verified: true,
        email: format!("{target}@example.test"),
    };

    let rollback_control = TestRetryControl::new(TestRetryFault::NonRetryableOnce);
    let mut rollback_connection = fixture
        .runtime
        .acquire()
        .await
        .expect("acquire connection for registered rollback case");
    let rollback_identity = std::sync::atomic::AtomicBool::new(false);
    assert!(super::transaction::change_role_with_retry_control(
        &fixture.state,
        &mut rollback_connection,
        &fixture.owner.token,
        target,
        AssignedRole::User,
        AssignedRole::Support,
        &expected,
        proof.id(),
        proof.secret(),
        proof.id(),
        &rollback_identity,
        &rollback_control,
    )
    .await
    .is_err());
    assert_eq!(rollback_control.attempts.load(Ordering::SeqCst), 1);
    assert_eq!(
        rollback_control
            .observed_sqlstates
            .lock()
            .unwrap()
            .as_slice(),
        &["23514".to_owned()]
    );
    assert_attempt_transaction_boundaries(&rollback_control, 1);
    assert_eq!(
        state_of(&fixture.setup, target, proof.id()).await,
        ("user".into(), false, 0),
        "failure after the tentative effect and audit must roll back proof and lifecycle together"
    );
    let status: String = sqlx::query_scalar(
        "SELECT status FROM public.administrative_operation_lifecycle WHERE operation_id = $1",
    )
    .bind(proof.id())
    .fetch_one(&fixture.setup)
    .await
    .expect("inspect lifecycle after rolled-back registered attempt");
    assert_eq!(status, "prepared");

    let commit_control = TestRetryControl::new(TestRetryFault::CommitAckLost);
    let mut commit_connection = fixture
        .runtime
        .acquire()
        .await
        .expect("acquire connection for registered lost-ack case");
    let commit_identity = std::sync::atomic::AtomicBool::new(false);
    assert!(matches!(
        super::transaction::change_role_with_retry_control(
            &fixture.state,
            &mut commit_connection,
            &fixture.owner.token,
            target,
            AssignedRole::User,
            AssignedRole::Support,
            &expected,
            proof.id(),
            proof.secret(),
            proof.id(),
            &commit_identity,
            &commit_control,
        )
        .await,
        Err(super::operation::MutationError::OutcomeUnknown)
    ));
    assert_eq!(commit_control.attempts.load(Ordering::SeqCst), 1);
    assert!(commit_control.observed_sqlstates.lock().unwrap().is_empty());
    assert!(commit_control.commit_sqlstates.lock().unwrap().is_empty());
    assert_attempt_transaction_boundaries(&commit_control, 1);
    assert_eq!(
        state_of(&fixture.setup, target, proof.id()).await,
        ("support".into(), true, 1),
        "lost response acknowledgement leaves the effect, proof, audit, and lifecycle committed exactly once"
    );
    let status: String = sqlx::query_scalar(
        "SELECT status FROM public.administrative_operation_lifecycle WHERE operation_id = $1",
    )
    .bind(proof.id())
    .fetch_one(&fixture.setup)
    .await
    .expect("inspect committed lifecycle after lost acknowledgement");
    assert_eq!(status, "committed");

    let mut replay_connection = fixture
        .runtime
        .acquire()
        .await
        .expect("acquire connection for duplicate registered operation");
    let replay_identity = std::sync::atomic::AtomicBool::new(false);
    assert!(super::transaction::change_role(
        &fixture.state,
        &mut replay_connection,
        &fixture.owner.token,
        target,
        AssignedRole::User,
        AssignedRole::Support,
        &expected,
        proof.id(),
        proof.secret(),
        proof.id(),
        &replay_identity,
    )
    .await
    .is_err());
    assert_eq!(
        state_of(&fixture.setup, target, proof.id()).await,
        ("support".into(), true, 1),
        "a duplicate effect request cannot advance a committed registered operation"
    );

    drop(replay_connection);
    drop(commit_connection);
    drop(rollback_connection);
    fixture.runtime.close().await;
    fixture.setup.close().await;
}

#[tokio::test]
#[ignore = "requires a fresh authorized isolated PostgreSQL database for this exact selector"]
async fn real_postgres_commit_ack_lost_outcome_no_retry() {
    tokio::time::timeout(Duration::from_secs(30), commit_ack_lost_outcome_scenario())
        .await
        .expect("commit-outcome scenario exceeded its execution deadline");
}

async fn commit_ack_lost_outcome_scenario() {
    let fixture = Fixture::new().await;
    assert_postgres_19(&fixture.setup).await;
    let operation = change_role();
    let target = create_target(&fixture).await;
    let proof = fixture.issue(&fixture.owner, target, operation).await;
    let control = TestRetryControl::new(TestRetryFault::CommitAckLost);
    assert!(matches!(
        execute_synthetic_with_retry_control(
            &fixture.state,
            &fixture.owner.token,
            target,
            operation,
            proof.id(),
            proof.secret(),
            Uuid::new_v4(),
            &control,
        )
        .await,
        Err(AppError::Internal(ref message))
            if message == "administrative transaction commit outcome is unknown"
    ));
    assert_eq!(control.attempts.load(Ordering::SeqCst), 1);
    assert!(control.observed_sqlstates.lock().unwrap().is_empty());
    assert!(control.commit_sqlstates.lock().unwrap().is_empty());
    assert_attempt_transaction_boundaries(&control, 1);
    assert_eq!(
        state_of(&fixture.setup, target, proof.id()).await,
        ("support".into(), true, 1)
    );
    fixture.runtime.close().await;
    fixture.setup.close().await;
}

#[tokio::test]
#[ignore = "requires a fresh authorized isolated PostgreSQL database for this exact selector"]
async fn real_postgres_commit_errors_are_not_retried() {
    tokio::time::timeout(
        Duration::from_secs(60),
        commit_errors_are_not_retried_scenario(),
    )
    .await
    .expect("commit-error scenarios exceeded their execution deadline");
}

async fn commit_errors_are_not_retried_scenario() {
    let fixture = Fixture::new().await;
    assert_postgres_19(&fixture.setup).await;
    let operation = change_role();
    let target = create_target(&fixture).await;
    let proof = fixture.issue(&fixture.owner, target, operation).await;

    for (sqlstate, failure_kind) in [
        ("23514", "synthetic deferred-constraint failure"),
        ("40001", "synthetic commit-boundary SQLSTATE"),
    ] {
        let control = TestRetryControl::new(TestRetryFault::None);
        let (trigger_name, function_name) =
            install_deferred_commit_error(&fixture.setup, sqlstate).await;
        let result = execute_synthetic_with_retry_control(
            &fixture.state,
            &fixture.owner.token,
            target,
            operation,
            proof.id(),
            proof.secret(),
            Uuid::new_v4(),
            &control,
        )
        .await;

        assert!(
            matches!(
                result,
                Err(AppError::Internal(ref message))
                    if message == "administrative transaction commit outcome is unknown"
            ),
            "{failure_kind} must not return a success response"
        );
        assert_eq!(
            control.attempts.load(Ordering::SeqCst),
            1,
            "{failure_kind} must not trigger a retry"
        );
        assert!(
            control.observed_sqlstates.lock().unwrap().is_empty(),
            "{failure_kind} must be reported at COMMIT rather than before it"
        );
        assert_eq!(
            *control.commit_sqlstates.lock().unwrap(),
            vec![sqlstate.to_owned()],
            "the {failure_kind} SQLSTATE must be reported by PostgreSQL at COMMIT"
        );
        assert_attempt_transaction_boundaries(&control, 1);
        assert_eq!(
            state_of(&fixture.setup, target, proof.id()).await,
            ("user".into(), false, 0),
            "{failure_kind} must leave the effect, proof, and success audit uncommitted"
        );

        remove_deferred_commit_error(&fixture.setup, &trigger_name, &function_name).await;
    }

    fixture.runtime.close().await;
    fixture.setup.close().await;
}

async fn install_deferred_commit_error(pool: &PgPool, sqlstate: &str) -> (String, String) {
    let sqlstate = match sqlstate {
        "23514" | "40001" => sqlstate,
        _ => panic!("unsupported isolated commit SQLSTATE"),
    };
    let suffix = Uuid::new_v4().simple().to_string();
    let function_name = format!("aa_deferred_commit_fn_{suffix}");
    let trigger_name = format!("aa_deferred_commit_trg_{suffix}");
    let create_function = format!(
        "CREATE FUNCTION public.{function_name}() RETURNS trigger LANGUAGE plpgsql AS $$ \
         BEGIN RAISE EXCEPTION 'isolated synthetic deferred commit failure' USING ERRCODE = '{sqlstate}'; END; $$"
    );
    sqlx::query(&create_function)
        .execute(pool)
        .await
        .expect("create isolated deferred commit failure function");
    let create_trigger = format!(
        "CREATE CONSTRAINT TRIGGER {trigger_name} AFTER UPDATE ON public.users \
         DEFERRABLE INITIALLY DEFERRED FOR EACH ROW \
         EXECUTE FUNCTION public.{function_name}()"
    );
    sqlx::query(&create_trigger)
        .execute(pool)
        .await
        .expect("create isolated deferred commit trigger");
    (trigger_name, function_name)
}

async fn remove_deferred_commit_error(pool: &PgPool, trigger_name: &str, function_name: &str) {
    sqlx::query(&format!("DROP TRIGGER {trigger_name} ON public.users"))
        .execute(pool)
        .await
        .expect("remove isolated deferred commit trigger");
    sqlx::query(&format!("DROP FUNCTION public.{function_name}()"))
        .execute(pool)
        .await
        .expect("remove isolated deferred commit function");
}

async fn wait_for_runtime_waiter(pool: &PgPool, blocker_pid: i32) -> i32 {
    tokio::time::timeout(Duration::from_millis(1_500), async {
        loop {
            let pid: Option<i32> = sqlx::query_scalar(
                "SELECT activity.pid FROM pg_catalog.pg_stat_activity activity \
                 WHERE $1=ANY(pg_catalog.pg_blocking_pids(activity.pid)) \
                   AND activity.usename=current_user AND activity.datname=current_database() \
                   AND activity.wait_event_type='Lock' AND activity.xact_start IS NOT NULL \
                 LIMIT 1",
            )
            .bind(blocker_pid)
            .fetch_optional(pool)
            .await
            .expect("observe guarded runtime lock wait");
            if let Some(pid) = pid {
                break pid;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("guard did not block on the held session")
}

async fn wait_for_lock_edge(pool: &PgPool, waiter_pid: i32, blocker_pid: i32) {
    tokio::time::timeout(Duration::from_millis(1_500), async {
        loop {
            let blocked: bool =
                sqlx::query_scalar("SELECT $2 = ANY(pg_catalog.pg_blocking_pids($1))")
                    .bind(waiter_pid)
                    .bind(blocker_pid)
                    .fetch_one(pool)
                    .await
                    .expect("observe isolated lock dependency");
            if blocked {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("expected isolated lock dependency was not observed");
}

#[tokio::test]
#[ignore = "requires a fresh authorized isolated PostgreSQL database for this exact selector"]
async fn real_postgres_guarded_three_party_refresh_deadlock() {
    tokio::time::timeout(
        Duration::from_secs(60),
        guarded_three_party_refresh_deadlock_scenario(),
    )
    .await
    .expect("three-party deadlock scenario exceeded its execution deadline");
}

async fn guarded_three_party_refresh_deadlock_scenario() {
    let fixture = tokio::time::timeout(Duration::from_secs(15), Fixture::new())
        .await
        .expect("isolated deadlock fixture setup exceeded its execution deadline");
    assert_postgres_19(&fixture.setup).await;
    let operation = change_role();
    let target = create_target(&fixture).await;
    let proof = fixture.issue(&fixture.owner, target, operation).await;
    let reused_token = Uuid::new_v4();
    let current_token = Uuid::new_v4();
    let family = Uuid::new_v4();
    for (id, already_used) in [(reused_token, true), (current_token, false)] {
        sqlx::query(
            "INSERT INTO public.refresh_tokens \
             (id,session_id,token_hash,token_family_id,expires_at,used_at) \
             VALUES ($1,$2,$3,$4,clock_timestamp() + INTERVAL '1 hour', \
                     CASE WHEN $5 THEN clock_timestamp() ELSE NULL END)",
        )
        .bind(id)
        .bind(fixture.owner.session)
        .bind(format!("synthetic-{id}"))
        .bind(family)
        .bind(already_used)
        .execute(&fixture.setup)
        .await
        .expect("insert isolated refresh-token fixture");
    }

    let mut reused = fixture
        .setup
        .begin()
        .await
        .expect("begin reused-token transaction");
    let reused_pid = gate_pid(&mut reused).await;
    sqlx::query("SELECT id FROM public.refresh_tokens WHERE id=$1 FOR UPDATE")
        .bind(reused_token)
        .fetch_one(&mut *reused)
        .await
        .expect("lock reused token");
    sqlx::query("UPDATE public.sessions SET revoked_at=clock_timestamp() WHERE id=$1")
        .bind(fixture.owner.session)
        .execute(&mut *reused)
        .await
        .expect("hold session revocation");

    let mut rotation = fixture
        .setup
        .begin()
        .await
        .expect("begin current-token transaction");
    let rotation_pid = gate_pid(&mut rotation).await;
    sqlx::query("SELECT id FROM public.refresh_tokens WHERE id=$1 FOR UPDATE")
        .bind(current_token)
        .fetch_one(&mut *rotation)
        .await
        .expect("lock current token");
    let prior_session: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM public.sessions WHERE id=$1 AND revoked_at IS NULL \
         AND expires_at > clock_timestamp()",
    )
    .bind(fixture.owner.session)
    .fetch_optional(&mut *rotation)
    .await
    .expect("read the session's prior committed state");
    assert_eq!(prior_session, Some(fixture.owner.session));

    let control = Arc::new(TestRetryControl::new(TestRetryFault::None));
    let spawned_control = control.clone();
    let state = fixture.state.clone();
    let token = fixture.owner.token.clone();
    let proof_id = proof.id();
    let secret = proof.secret().to_owned();
    let guarded = tokio::spawn(async move {
        execute_synthetic_with_retry_control(
            &state,
            &token,
            target,
            operation,
            proof_id,
            &secret,
            Uuid::new_v4(),
            &spawned_control,
        )
        .await
    });
    let guarded_pid = wait_for_runtime_waiter(&fixture.runtime, reused_pid).await;

    let actor = fixture.owner.id;
    let rotation_task = tokio::spawn(async move {
        let result = sqlx::query("SELECT id FROM public.users WHERE id=$1 FOR UPDATE")
            .bind(actor)
            .fetch_one(&mut *rotation)
            .await;
        let code = result
            .as_ref()
            .err()
            .and_then(|error| error.as_database_error())
            .and_then(|error| error.code())
            .map(|code| code.into_owned());
        rotation
            .rollback()
            .await
            .expect("roll back isolated rotation transaction");
        code
    });
    wait_for_lock_edge(&fixture.runtime, rotation_pid, guarded_pid).await;

    let session = fixture.owner.session;
    let reused_task = tokio::spawn(async move {
        let result = sqlx::query(
            "UPDATE public.refresh_tokens SET revoked_at=clock_timestamp() \
             WHERE session_id=$1 AND revoked_at IS NULL",
        )
        .bind(session)
        .execute(&mut *reused)
        .await;
        let code = result
            .as_ref()
            .err()
            .and_then(|error| error.as_database_error())
            .and_then(|error| error.code())
            .map(|code| code.into_owned());
        reused
            .rollback()
            .await
            .expect("roll back isolated reused-token transaction");
        code
    });
    wait_for_lock_edge(&fixture.runtime, reused_pid, rotation_pid).await;

    let rotation_code = tokio::time::timeout(Duration::from_secs(10), rotation_task)
        .await
        .expect("join rotation wait")
        .expect("join rotation task");
    let reused_code = tokio::time::timeout(Duration::from_secs(10), reused_task)
        .await
        .expect("join reused-token wait")
        .expect("join reused-token task");
    tokio::time::timeout(Duration::from_secs(10), guarded)
        .await
        .expect("join guarded deadlock operation")
        .expect("join guarded task")
        .expect("guarded operation must complete after an aborted participant");
    let observed = control.observed_sqlstates.lock().unwrap().clone();
    assert!(
        rotation_code.as_deref() == Some("40P01")
            || reused_code.as_deref() == Some("40P01")
            || observed.iter().any(|code| code == "40P01"),
        "an actual PostgreSQL deadlock victim must report 40P01"
    );
    let attempts = control.attempts.load(Ordering::SeqCst);
    assert!((1..=3).contains(&attempts));
    if observed.iter().any(|code| code == "40P01") {
        assert!(
            attempts >= 2,
            "the aborted guard must begin a fresh attempt"
        );
    }
    assert_eq!(
        state_of(&fixture.setup, target, proof.id()).await,
        ("support".into(), true, 1)
    );
    assert_attempt_transaction_boundaries(&control, 1);
    let committed: (bool, i64, i64) = sqlx::query_as(
        "SELECT \
         (SELECT revoked_at IS NULL FROM public.sessions WHERE id=$1), \
         (SELECT count(*) FROM public.refresh_tokens WHERE session_id=$1 AND revoked_at IS NULL), \
         (SELECT count(*) FROM public.refresh_tokens WHERE id=$2 AND used_at IS NOT NULL)",
    )
    .bind(fixture.owner.session)
    .bind(reused_token)
    .fetch_one(&fixture.setup)
    .await
    .expect("inspect committed session and refresh-token state");
    assert_eq!(committed, (true, 2, 1));
    fixture.runtime.close().await;
    fixture.setup.close().await;
}

#[tokio::test]
#[ignore = "requires a fresh authorized isolated PostgreSQL database for this exact selector"]
async fn real_postgres_refresh_reuse_cascade_propagates_write_failures() {
    tokio::time::timeout(
        Duration::from_secs(90),
        refresh_reuse_propagates_write_failures_scenario(),
    )
    .await
    .expect("refresh write-failure scenario exceeded its execution deadline");
}

async fn refresh_reuse_propagates_write_failures_scenario() {
    assert_eq!(std::env::var("AUTH_CLOSURE_ISOLATED").as_deref(), Ok("1"));
    assert_eq!(std::env::var("RBAC_TEST_ISOLATED").as_deref(), Ok("1"));
    let pools = auth_closure::try_pools(8)
        .await
        .expect("isolated setup and runtime identities are required");
    let config = AppConfig {
        jwt_access_secret: JWT_SECRET.into(),
        email_provider: "disabled".into(),
        google_oauth_enabled: false,
        turnstile_enabled: false,
        ..AppConfig::default()
    };
    let state = AppState::new(
        config,
        pools.runtime.clone(),
        None,
        reqwest::Client::new(),
        DynEmailSender::Disabled,
    );

    for (table, column) in [
        ("refresh_tokens", "reuse_detected_at"),
        ("sessions", "revoked_at"),
        ("refresh_tokens", "revoked_at"),
    ] {
        let user_id = Uuid::new_v4();
        let session_id = Uuid::new_v4();
        let used_id = Uuid::new_v4();
        let active_id = Uuid::new_v4();
        let family_id = Uuid::new_v4();
        let used_token = tokens::generate_refresh_token();
        let active_token = tokens::generate_refresh_token();
        sqlx::query(
            "INSERT INTO public.users (id, email, status, role, email_verified_at) \
             VALUES ($1, $2, 'active', 'user', clock_timestamp())",
        )
        .bind(user_id)
        .bind(format!("refresh-fault-{user_id}@example.invalid"))
        .execute(&pools.setup)
        .await
        .expect("insert isolated refresh actor");
        sqlx::query(
            "INSERT INTO public.sessions (id, user_id, expires_at) \
             VALUES ($1, $2, clock_timestamp() + INTERVAL '1 hour')",
        )
        .bind(session_id)
        .bind(user_id)
        .execute(&pools.setup)
        .await
        .expect("insert isolated refresh session");
        for (id, raw, already_used) in [
            (used_id, &used_token, true),
            (active_id, &active_token, false),
        ] {
            sqlx::query(
                "INSERT INTO public.refresh_tokens \
                 (id, session_id, token_hash, token_family_id, expires_at, used_at) \
                 VALUES ($1, $2, $3, $4, clock_timestamp() + INTERVAL '1 hour', \
                         CASE WHEN $5 THEN clock_timestamp() ELSE NULL END)",
            )
            .bind(id)
            .bind(session_id)
            .bind(tokens::hash_refresh_token(raw))
            .bind(family_id)
            .bind(already_used)
            .execute(&pools.setup)
            .await
            .expect("insert isolated refresh token fixture");
        }

        sqlx::raw_sql(
            "CREATE FUNCTION public.aa_rbac_test_refresh_fault() RETURNS trigger LANGUAGE plpgsql AS \
             $$ BEGIN RAISE EXCEPTION 'isolated refresh cascade fault' USING ERRCODE='P0001'; END $$;",
        )
        .execute(&pools.setup)
        .await
        .expect("create isolated refresh fault function");
        let create_trigger = match (table, column) {
            ("refresh_tokens", "reuse_detected_at") => {
                "CREATE TRIGGER aa_rbac_test_refresh_fault BEFORE UPDATE OF reuse_detected_at \
                 ON public.refresh_tokens FOR EACH ROW EXECUTE FUNCTION public.aa_rbac_test_refresh_fault()"
            }
            ("sessions", "revoked_at") => {
                "CREATE TRIGGER aa_rbac_test_refresh_fault BEFORE UPDATE OF revoked_at \
                 ON public.sessions FOR EACH ROW EXECUTE FUNCTION public.aa_rbac_test_refresh_fault()"
            }
            ("refresh_tokens", "revoked_at") => {
                "CREATE TRIGGER aa_rbac_test_refresh_fault BEFORE UPDATE OF revoked_at \
                 ON public.refresh_tokens FOR EACH ROW EXECUTE FUNCTION public.aa_rbac_test_refresh_fault()"
            }
            _ => unreachable!(),
        };
        sqlx::query(create_trigger)
            .execute(&pools.setup)
            .await
            .expect("install isolated refresh cascade fault");

        let fault_result = crate::modules::auth::service::refresh(
            &state,
            crate::modules::auth::dto::RefreshRequest {
                refresh_token: used_token.clone(),
            },
            None,
            None,
        )
        .await;
        let fault_state: (bool, bool, i64, i64, i64) = sqlx::query_as(
            "SELECT \
              (SELECT reuse_detected_at IS NOT NULL FROM public.refresh_tokens WHERE id = $1), \
              (SELECT revoked_at IS NOT NULL FROM public.sessions WHERE id = $2), \
              (SELECT count(*) FROM public.refresh_tokens WHERE session_id = $2 AND revoked_at IS NOT NULL), \
              (SELECT count(*) FROM public.refresh_tokens WHERE session_id = $2), \
              (SELECT count(*) FROM public.security_events WHERE session_id = $2 \
               AND event_type = 'auth.refresh.reuse_detected')",
        )
        .bind(used_id)
        .bind(session_id)
        .fetch_one(&pools.setup)
        .await
        .expect("inspect committed refresh cascade failure state");
        let drop_trigger = match table {
            "refresh_tokens" => "DROP TRIGGER aa_rbac_test_refresh_fault ON public.refresh_tokens",
            "sessions" => "DROP TRIGGER aa_rbac_test_refresh_fault ON public.sessions",
            _ => unreachable!(),
        };
        sqlx::query(drop_trigger)
            .execute(&pools.setup)
            .await
            .expect("remove isolated refresh fault trigger");
        sqlx::query("DROP FUNCTION public.aa_rbac_test_refresh_fault()")
            .execute(&pools.setup)
            .await
            .expect("remove isolated refresh fault function");

        assert_eq!(
            fault_state,
            (false, false, 0, 2, 0),
            "a failed refresh cascade must roll back without a false success event"
        );
        assert!(matches!(
            fault_result,
            Err(AppError::Internal(ref message)) if message.contains("isolated refresh cascade fault")
        ));

        let normal_result = crate::modules::auth::service::refresh(
            &state,
            crate::modules::auth::dto::RefreshRequest {
                refresh_token: used_token,
            },
            None,
            None,
        )
        .await;
        assert!(matches!(normal_result, Err(AppError::Authentication(_))));
        let committed_state: (bool, bool, i64, i64, i64) = sqlx::query_as(
            "SELECT \
              (SELECT reuse_detected_at IS NOT NULL FROM public.refresh_tokens WHERE id = $1), \
              (SELECT revoked_at IS NOT NULL FROM public.sessions WHERE id = $2), \
              (SELECT count(*) FROM public.refresh_tokens WHERE session_id = $2 AND revoked_at IS NOT NULL), \
              (SELECT count(*) FROM public.refresh_tokens WHERE session_id = $2), \
              (SELECT count(*) FROM public.security_events WHERE session_id = $2 \
               AND event_type = 'auth.refresh.reuse_detected')",
        )
        .bind(used_id)
        .bind(session_id)
        .fetch_one(&pools.setup)
        .await
        .expect("inspect committed normal refresh reuse state");
        assert_eq!(committed_state, (true, true, 2, 2, 1));
        sqlx::query(
            "DELETE FROM public.security_events WHERE session_id = $1 \
             AND event_type = 'auth.refresh.reuse_detected'",
        )
        .bind(session_id)
        .execute(&pools.setup)
        .await
        .expect("remove isolated refresh security event");
        sqlx::query("DELETE FROM public.users WHERE id = $1")
            .bind(user_id)
            .execute(&pools.setup)
            .await
            .expect("remove isolated refresh actor and dependent fixtures");
    }

    pools.runtime.close().await;
    pools.setup.close().await;
}

#[tokio::test]
#[ignore = "requires a fresh authorized isolated PostgreSQL database for this exact selector"]
async fn real_postgres_refresh_reuse_cascade_commit_failure_rolls_back() {
    tokio::time::timeout(
        Duration::from_secs(90),
        refresh_reuse_commit_failure_scenario(),
    )
    .await
    .expect("refresh commit-failure scenario exceeded its execution deadline");
}

async fn refresh_reuse_commit_failure_scenario() {
    assert_eq!(std::env::var("AUTH_CLOSURE_ISOLATED").as_deref(), Ok("1"));
    assert_eq!(std::env::var("RBAC_TEST_ISOLATED").as_deref(), Ok("1"));
    let pools = auth_closure::try_pools(8)
        .await
        .expect("isolated setup and runtime identities are required");
    let fixture = seed_refresh_reuse_fixture(&pools.setup).await;
    let config = AppConfig {
        jwt_access_secret: JWT_SECRET.into(),
        email_provider: "disabled".into(),
        google_oauth_enabled: false,
        turnstile_enabled: false,
        ..AppConfig::default()
    };
    let state = AppState::new(
        config,
        pools.runtime.clone(),
        None,
        reqwest::Client::new(),
        DynEmailSender::Disabled,
    );

    sqlx::query(
        "CREATE FUNCTION public.aa_rbac_test_refresh_commit_fault() RETURNS trigger \
         LANGUAGE plpgsql AS $$ \
         BEGIN RAISE EXCEPTION 'isolated refresh commit fault' USING ERRCODE='23514'; END $$",
    )
    .execute(&pools.setup)
    .await
    .expect("create isolated deferred refresh commit fault function");
    sqlx::query(
        "CREATE CONSTRAINT TRIGGER aa_rbac_test_refresh_commit_fault \
         AFTER UPDATE ON public.refresh_tokens DEFERRABLE INITIALLY DEFERRED \
         FOR EACH ROW EXECUTE FUNCTION public.aa_rbac_test_refresh_commit_fault()",
    )
    .execute(&pools.setup)
    .await
    .expect("install isolated deferred refresh commit fault");

    let result = crate::modules::auth::service::refresh(
        &state,
        crate::modules::auth::dto::RefreshRequest {
            refresh_token: fixture.used_token.clone(),
        },
        None,
        None,
    )
    .await;
    let state_after_commit_error = refresh_reuse_state(&pools.setup, &fixture).await;
    sqlx::query("DROP TRIGGER aa_rbac_test_refresh_commit_fault ON public.refresh_tokens")
        .execute(&pools.setup)
        .await
        .expect("remove isolated deferred refresh commit fault");
    sqlx::query("DROP FUNCTION public.aa_rbac_test_refresh_commit_fault()")
        .execute(&pools.setup)
        .await
        .expect("remove isolated deferred refresh commit fault function");

    assert!(matches!(
        result,
        Err(AppError::Internal(ref message)) if message.contains("isolated refresh commit fault")
    ));
    assert_eq!(
        state_after_commit_error,
        (false, false, 0, 2, 0),
        "a deferred COMMIT failure must roll back every refresh revocation and event"
    );

    remove_refresh_reuse_fixture(&pools.setup, &fixture).await;
    pools.runtime.close().await;
    pools.setup.close().await;
}

#[tokio::test]
#[ignore = "requires a fresh authorized isolated PostgreSQL database for this exact selector"]
async fn real_postgres_refresh_reuse_cascade_ack_lost_is_not_retried() {
    tokio::time::timeout(Duration::from_secs(90), refresh_reuse_ack_lost_scenario())
        .await
        .expect("refresh acknowledgment-loss scenario exceeded its execution deadline");
}

async fn refresh_reuse_ack_lost_scenario() {
    assert_eq!(std::env::var("AUTH_CLOSURE_ISOLATED").as_deref(), Ok("1"));
    assert_eq!(std::env::var("RBAC_TEST_ISOLATED").as_deref(), Ok("1"));
    let pools = auth_closure::try_pools(8)
        .await
        .expect("isolated setup and runtime identities are required");
    let fixture = seed_refresh_reuse_fixture(&pools.setup).await;
    let config = AppConfig {
        jwt_access_secret: JWT_SECRET.into(),
        email_provider: "disabled".into(),
        google_oauth_enabled: false,
        turnstile_enabled: false,
        ..AppConfig::default()
    };
    let state = AppState::new(
        config,
        pools.runtime.clone(),
        None,
        reqwest::Client::new(),
        DynEmailSender::Disabled,
    );
    let control =
        crate::modules::auth::service::RefreshCommitTestControl::lose_next_acknowledgment();

    let result = crate::modules::auth::service::refresh_with_test_commit_control(
        &state,
        crate::modules::auth::dto::RefreshRequest {
            refresh_token: fixture.used_token.clone(),
        },
        None,
        None,
        &control,
    )
    .await;
    let state_after_ack_loss = refresh_reuse_state(&pools.setup, &fixture).await;

    assert!(matches!(
        result,
        Err(AppError::Internal(ref message))
            if message == "refresh transaction commit outcome is unknown"
    ));
    assert_eq!(control.observed_counts(), (1, 1, 1));
    assert_eq!(
        state_after_ack_loss,
        (true, true, 2, 2, 0),
        "the simulated lost acknowledgment follows one committed revocation without a false event"
    );

    remove_refresh_reuse_fixture(&pools.setup, &fixture).await;
    pools.runtime.close().await;
    pools.setup.close().await;
}

struct RefreshReuseFixture {
    user_id: Uuid,
    session_id: Uuid,
    used_id: Uuid,
    used_token: String,
}

async fn seed_refresh_reuse_fixture(setup: &PgPool) -> RefreshReuseFixture {
    let user_id = Uuid::new_v4();
    let session_id = Uuid::new_v4();
    let used_id = Uuid::new_v4();
    let active_id = Uuid::new_v4();
    let family_id = Uuid::new_v4();
    let used_token = tokens::generate_refresh_token();
    let active_token = tokens::generate_refresh_token();
    sqlx::query(
        "INSERT INTO public.users (id, email, status, role, email_verified_at) \
         VALUES ($1, $2, 'active', 'user', clock_timestamp())",
    )
    .bind(user_id)
    .bind(format!("refresh-outcome-{user_id}@example.invalid"))
    .execute(setup)
    .await
    .expect("insert isolated refresh actor");
    sqlx::query(
        "INSERT INTO public.sessions (id, user_id, expires_at) \
         VALUES ($1, $2, clock_timestamp() + INTERVAL '1 hour')",
    )
    .bind(session_id)
    .bind(user_id)
    .execute(setup)
    .await
    .expect("insert isolated refresh session");
    for (id, raw, already_used) in [
        (used_id, &used_token, true),
        (active_id, &active_token, false),
    ] {
        sqlx::query(
            "INSERT INTO public.refresh_tokens \
             (id, session_id, token_hash, token_family_id, expires_at, used_at) \
             VALUES ($1, $2, $3, $4, clock_timestamp() + INTERVAL '1 hour', \
                     CASE WHEN $5 THEN clock_timestamp() ELSE NULL END)",
        )
        .bind(id)
        .bind(session_id)
        .bind(tokens::hash_refresh_token(raw))
        .bind(family_id)
        .bind(already_used)
        .execute(setup)
        .await
        .expect("insert isolated refresh token fixture");
    }
    RefreshReuseFixture {
        user_id,
        session_id,
        used_id,
        used_token,
    }
}

async fn refresh_reuse_state(
    setup: &PgPool,
    fixture: &RefreshReuseFixture,
) -> (bool, bool, i64, i64, i64) {
    sqlx::query_as(
        "SELECT \
          (SELECT reuse_detected_at IS NOT NULL FROM public.refresh_tokens WHERE id = $1), \
          (SELECT revoked_at IS NOT NULL FROM public.sessions WHERE id = $2), \
          (SELECT count(*) FROM public.refresh_tokens WHERE session_id = $2 AND revoked_at IS NOT NULL), \
          (SELECT count(*) FROM public.refresh_tokens WHERE session_id = $2), \
          (SELECT count(*) FROM public.security_events WHERE session_id = $2 \
           AND event_type = 'auth.refresh.reuse_detected')",
    )
    .bind(fixture.used_id)
    .bind(fixture.session_id)
    .fetch_one(setup)
    .await
    .expect("inspect persisted refresh reuse state")
}

async fn remove_refresh_reuse_fixture(setup: &PgPool, fixture: &RefreshReuseFixture) {
    sqlx::query(
        "DELETE FROM public.security_events WHERE session_id = $1 \
         AND event_type = 'auth.refresh.reuse_detected'",
    )
    .bind(fixture.session_id)
    .execute(setup)
    .await
    .expect("remove isolated refresh reuse event");
    sqlx::query("DELETE FROM public.users WHERE id = $1")
        .bind(fixture.user_id)
        .execute(setup)
        .await
        .expect("remove isolated refresh actor and dependent fixtures");
}

#[tokio::test]
#[ignore = "requires a fresh authorized isolated PostgreSQL database for this exact selector"]
async fn real_postgres_lifecycle_retention_and_recovery_pagination() {
    tokio::time::timeout(
        Duration::from_secs(90),
        lifecycle_retention_and_recovery_pagination_scenario(),
    )
    .await
    .expect("lifecycle retention and recovery pagination exceeded its deadline");
}

async fn lifecycle_retention_and_recovery_pagination_scenario() {
    let fixture = Fixture::new().await;
    assert_postgres_19(&fixture.setup).await;

    let stale_session = create_session(&fixture.setup, fixture.owner.id).await;
    sqlx::query(
        "UPDATE public.sessions
         SET expires_at = clock_timestamp() - INTERVAL '1 second'
         WHERE id = $1",
    )
    .bind(stale_session)
    .execute(&fixture.setup)
    .await
    .expect("expire the exact historical lifecycle session");

    let stale_expired_operations: Vec<Uuid> = (0..140).map(|_| Uuid::new_v4()).collect();
    for (index, operation_id) in stale_expired_operations.iter().copied().enumerate() {
        insert_retention_lifecycle_row(
            &fixture.setup,
            fixture.owner.id,
            stale_session,
            operation_id,
            600 + index as i64,
        )
        .await;
    }

    let stale_terminal = Uuid::new_v4();
    insert_retention_lifecycle_row(
        &fixture.setup,
        fixture.owner.id,
        stale_session,
        stale_terminal,
        600,
    )
    .await;
    sqlx::query(
        "UPDATE public.administrative_operation_lifecycle
         SET status = 'not_executed', terminal_at = clock_timestamp()
         WHERE operation_id = $1",
    )
    .bind(stale_terminal)
    .execute(&fixture.setup)
    .await
    .expect("terminalize the historical operation fixture");

    let stale_unexpired = Uuid::new_v4();
    insert_retention_lifecycle_row(
        &fixture.setup,
        fixture.owner.id,
        stale_session,
        stale_unexpired,
        30,
    )
    .await;

    let current_expired_prepared = Uuid::new_v4();
    insert_retention_lifecycle_row(
        &fixture.setup,
        fixture.owner.id,
        fixture.owner.session,
        current_expired_prepared,
        600,
    )
    .await;
    let current_terminal = Uuid::new_v4();
    insert_retention_lifecycle_row(
        &fixture.setup,
        fixture.owner.id,
        fixture.owner.session,
        current_terminal,
        30,
    )
    .await;
    sqlx::query(
        "UPDATE public.administrative_operation_lifecycle
         SET status = 'committed', terminal_at = clock_timestamp()
         WHERE operation_id = $1",
    )
    .bind(current_terminal)
    .execute(&fixture.setup)
    .await
    .expect("commit the current-session operation fixture");

    let runtime_has_direct_delete: bool = sqlx::query_scalar(
        "SELECT pg_catalog.has_table_privilege(
             current_user, 'public.administrative_operation_lifecycle', 'DELETE'
         )",
    )
    .fetch_one(&fixture.runtime)
    .await
    .expect("inspect runtime lifecycle delete privilege");
    let runtime_can_prune: bool = sqlx::query_scalar(
        "SELECT pg_catalog.has_function_privilege(
             current_user,
             'public.prune_unrecoverable_administrative_operations(uuid, uuid)',
             'EXECUTE'
         )",
    )
    .fetch_one(&fixture.runtime)
    .await
    .expect("inspect runtime lifecycle maintenance capability");
    assert!(!runtime_has_direct_delete);
    assert!(runtime_can_prune);

    let mut stale_session_lock = fixture
        .setup
        .begin()
        .await
        .expect("begin the stale-session lock fixture");
    sqlx::query("SELECT id FROM public.sessions WHERE id = $1 FOR UPDATE")
        .bind(stale_session)
        .fetch_one(&mut *stale_session_lock)
        .await
        .expect("hold the stale exact-session row");
    let skipped_rows: i64 = tokio::time::timeout(
        Duration::from_secs(5),
        sqlx::query_scalar("SELECT public.prune_unrecoverable_administrative_operations($1, $2)")
            .bind(fixture.owner.id)
            .bind(fixture.owner.session)
            .fetch_one(&fixture.runtime),
    )
    .await
    .expect("bounded maintenance should skip a locked expired session")
    .expect("run maintenance while the expired session is locked");
    assert_eq!(skipped_rows, 0);
    let stale_revoked: bool =
        sqlx::query_scalar("SELECT revoked_at IS NOT NULL FROM public.sessions WHERE id = $1")
            .bind(stale_session)
            .fetch_one(&fixture.setup)
            .await
            .expect("inspect the skipped session state");
    assert!(!stale_revoked);
    stale_session_lock
        .commit()
        .await
        .expect("release the stale exact-session lock");

    let retired_first_batch: i64 =
        sqlx::query_scalar("SELECT public.prune_unrecoverable_administrative_operations($1, $2)")
            .bind(fixture.owner.id)
            .bind(fixture.owner.session)
            .fetch_one(&fixture.runtime)
            .await
            .expect("retire one bounded batch of unavailable-session records");
    assert_eq!(retired_first_batch, 129);

    let stale_revoked: bool =
        sqlx::query_scalar("SELECT revoked_at IS NOT NULL FROM public.sessions WHERE id = $1")
            .bind(stale_session)
            .fetch_one(&fixture.setup)
            .await
            .expect("inspect durable expiry revocation");
    assert!(stale_revoked);

    let remaining_after_first: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM public.administrative_operation_lifecycle
         WHERE actor_user_id = $1 AND actor_session_id = $2",
    )
    .bind(fixture.owner.id)
    .bind(stale_session)
    .fetch_one(&fixture.setup)
    .await
    .expect("count stale-session lifecycle rows after the first batch");
    assert_eq!(remaining_after_first, 14);

    sqlx::query(
        "UPDATE public.sessions
         SET expires_at = clock_timestamp() + INTERVAL '1 hour'
         WHERE id = $1",
    )
    .bind(stale_session)
    .execute(&fixture.setup)
    .await
    .expect("model a database clock backstep after durable revocation");
    let revived_session_is_live: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM public.sessions
             WHERE id = $1 AND user_id = $2
               AND revoked_at IS NULL AND expires_at > clock_timestamp()
         )",
    )
    .bind(stale_session)
    .bind(fixture.owner.id)
    .fetch_one(&fixture.setup)
    .await
    .expect("check that durable revocation prevents session reappearance");
    assert!(!revived_session_is_live);

    let retired_second_batch: i64 =
        sqlx::query_scalar("SELECT public.prune_unrecoverable_administrative_operations($1, $2)")
            .bind(fixture.owner.id)
            .bind(fixture.owner.session)
            .fetch_one(&fixture.runtime)
            .await
            .expect("retire the remainder of the bounded stale-session batch");
    assert_eq!(retired_second_batch, 13);

    let stale_rows_remaining: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM public.administrative_operation_lifecycle
         WHERE actor_user_id = $1 AND actor_session_id = $2",
    )
    .bind(fixture.owner.id)
    .bind(stale_session)
    .fetch_one(&fixture.setup)
    .await
    .expect("confirm only the still-unexpired unresolved operation remains");
    assert_eq!(stale_rows_remaining, 1);
    let stale_unexpired_status: String = sqlx::query_scalar(
        "SELECT status FROM public.administrative_operation_lifecycle WHERE operation_id = $1",
    )
    .bind(stale_unexpired)
    .fetch_one(&fixture.setup)
    .await
    .expect("inspect the unresolved future-deadline operation");
    assert_eq!(stale_unexpired_status, "prepared");

    let active_session_terminal_delete = sqlx::query(
        "DELETE FROM public.administrative_operation_lifecycle WHERE operation_id = $1",
    )
    .bind(current_terminal)
    .execute(&fixture.setup)
    .await
    .expect_err("active exact-session terminal receipts must remain recoverable");
    assert_eq!(
        active_session_terminal_delete
            .as_database_error()
            .and_then(|error| error.code())
            .as_deref(),
        Some("42501")
    );

    let unexpired_prepared_delete = sqlx::query(
        "DELETE FROM public.administrative_operation_lifecycle WHERE operation_id = $1",
    )
    .bind(current_expired_prepared)
    .execute(&fixture.setup)
    .await
    .expect_err("prepared operations must not be directly deleted");
    assert_eq!(
        unexpired_prepared_delete
            .as_database_error()
            .and_then(|error| error.code())
            .as_deref(),
        Some("42501")
    );

    let mut prepared_ids: Vec<Uuid> = Vec::new();
    for _ in 0..12 {
        let operation_id = Uuid::new_v4();
        insert_retention_lifecycle_row(
            &fixture.setup,
            fixture.owner.id,
            fixture.owner.session,
            operation_id,
            30,
        )
        .await;
        prepared_ids.push(operation_id);
    }
    let mut terminal_ids: Vec<Uuid> = Vec::new();
    for _ in 0..10 {
        let operation_id = Uuid::new_v4();
        insert_retention_lifecycle_row(
            &fixture.setup,
            fixture.owner.id,
            fixture.owner.session,
            operation_id,
            30,
        )
        .await;
        sqlx::query(
            "UPDATE public.administrative_operation_lifecycle
             SET status = 'committed', terminal_at = clock_timestamp()
             WHERE operation_id = $1",
        )
        .bind(operation_id)
        .execute(&fixture.setup)
        .await
        .expect("commit a bounded terminal-tail fixture");
        terminal_ids.push(operation_id);
    }

    let expected_prepared: HashSet<Uuid> = sqlx::query_scalar(
        "SELECT operation_id FROM public.administrative_operation_lifecycle
         WHERE actor_user_id = $1 AND actor_session_id = $2 AND status = 'prepared'",
    )
    .bind(fixture.owner.id)
    .bind(fixture.owner.session)
    .fetch_all(&fixture.setup)
    .await
    .expect("enumerate every still-prepared current-session operation")
    .into_iter()
    .collect();
    assert_eq!(expected_prepared.len(), 13);
    let expected_terminal_tail: HashSet<Uuid> = sqlx::query_scalar(
        "SELECT operation_id FROM public.administrative_operation_lifecycle
         WHERE actor_user_id = $1 AND actor_session_id = $2
           AND status IN ('committed', 'not_executed')
         ORDER BY terminal_at DESC, operation_id DESC
         LIMIT 8",
    )
    .bind(fixture.owner.id)
    .bind(fixture.owner.session)
    .fetch_all(&fixture.setup)
    .await
    .expect("enumerate only the bounded recent terminal tail")
    .into_iter()
    .collect();
    assert_eq!(expected_terminal_tail.len(), 8);

    let mut recovery_records = Vec::new();
    let mut cursor: Option<super::lifecycle_repository::LifecycleCursor> = None;
    loop {
        let mut transaction = fixture
            .setup
            .begin()
            .await
            .expect("begin an isolated recovery page");
        let page = super::lifecycle_repository::list_owned_by_session(
            &mut transaction,
            fixture.owner.id,
            fixture.owner.session,
            cursor.as_ref(),
            1,
            true,
        )
        .await
        .expect("read a recovery page with a one-item limit");
        assert!(page.items.len() <= 1);
        let has_more = page.has_more;
        cursor = page.next_cursor;
        recovery_records.extend(page.items);
        transaction
            .commit()
            .await
            .expect("finish the isolated recovery page");
        if !has_more {
            assert!(cursor.is_none());
            break;
        }
        assert!(cursor.is_some());
        assert!(recovery_records.len() < 100);
    }

    let actual_ids: HashSet<Uuid> = recovery_records
        .iter()
        .map(|record| record.operation_id)
        .collect();
    let expected_ids: HashSet<Uuid> = expected_prepared
        .union(&expected_terminal_tail)
        .copied()
        .collect();
    assert_eq!(actual_ids, expected_ids);
    assert_eq!(recovery_records.len(), expected_ids.len());
    assert!(recovery_records
        .iter()
        .filter(|record| record.status == super::lifecycle_repository::LifecycleStatus::Prepared)
        .all(|record| expected_prepared.contains(&record.operation_id)));
    assert!(recovery_records
        .iter()
        .filter(|record| record.status != super::lifecycle_repository::LifecycleStatus::Prepared)
        .all(|record| expected_terminal_tail.contains(&record.operation_id)));

    let mut legacy_transaction = fixture
        .setup
        .begin()
        .await
        .expect("begin the unfiltered legacy ledger page");
    let legacy_page = super::lifecycle_repository::list_owned_by_session(
        &mut legacy_transaction,
        fixture.owner.id,
        fixture.owner.session,
        None,
        100,
        false,
    )
    .await
    .expect("read the unchanged unfiltered ledger page");
    assert_eq!(legacy_page.items.len(), 24);
    assert!(!legacy_page.has_more);
    assert!(legacy_page.next_cursor.is_none());
    legacy_transaction
        .commit()
        .await
        .expect("finish the legacy ledger read");

    let (audit_count, mail_count): (i64, i64) = sqlx::query_as(
        "SELECT
             (SELECT count(*) FROM public.administrative_audit_events),
             (SELECT count(*) FROM public.administrative_email_intents)",
    )
    .fetch_one(&fixture.setup)
    .await
    .expect("inspect unrelated audit and mail retention state");
    assert_eq!(audit_count, 1);
    assert_eq!(mail_count, 0);
    fixture.runtime.close().await;
    fixture.setup.close().await;
}

async fn insert_retention_lifecycle_row(
    pool: &PgPool,
    actor_user_id: Uuid,
    actor_session_id: Uuid,
    operation_id: Uuid,
    age_seconds: i64,
) {
    sqlx::query(
        "WITH sampled_time AS MATERIALIZED (
             SELECT clock_timestamp() AS at
         )
         INSERT INTO public.administrative_operation_lifecycle
             (operation_id, actor_user_id, actor_session_id,
              administrative_security_epoch, target_user_id, action,
              intent_fingerprint, registered_at, expires_at)
         SELECT $1, $2, $3, 0, $4, 'change_role', $5,
                sampled_time.at - ($6 * INTERVAL '1 second'),
                sampled_time.at - ($6 * INTERVAL '1 second') + INTERVAL '5 minutes'
         FROM sampled_time",
    )
    .bind(operation_id)
    .bind(actor_user_id)
    .bind(actor_session_id)
    .bind(Uuid::new_v4())
    .bind(vec![0_u8; 32])
    .bind(age_seconds)
    .execute(pool)
    .await
    .expect("insert an isolated lifecycle retention fixture");
}
