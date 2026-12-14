#[path = "support/auth_closure.rs"]
mod auth_closure;

use sqlx::{Executor, PgPool, Postgres, Row};
use uuid::Uuid;

const EMAIL_INTENTS_VERSION: i64 = 20261214000001;

async fn create_local_user(pool: &PgPool, password: bool, verified: bool) -> Uuid {
    let id = Uuid::new_v4();
    let email = format!("s04-{id}@example.test");
    sqlx::query(
        "INSERT INTO public.users (id, email, password_hash, status, email_verified_at) \
         VALUES ($1, $2, $3, 'active', CASE WHEN $4 THEN clock_timestamp() ELSE NULL END)",
    )
    .bind(id)
    .bind(email)
    .bind(password.then_some("synthetic-password-hash"))
    .bind(verified)
    .execute(pool)
    .await
    .expect("create an isolated synthetic account");
    id
}

async fn insert_recovery_token(pool: &PgPool, user_id: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO public.password_reset_tokens (id, user_id, token_hash, expires_at) \
         VALUES ($1, $2, $3, clock_timestamp() + INTERVAL '10 minutes')",
    )
    .bind(id)
    .bind(user_id)
    .bind(format!("synthetic-{id}"))
    .execute(pool)
    .await
    .expect("create an isolated synthetic recovery token");
    sqlx::query(
        "INSERT INTO public.password_reset_delivery_reservations (token_id, user_id) \
         VALUES ($1, $2)",
    )
    .bind(id)
    .bind(user_id)
    .execute(pool)
    .await
    .expect("reserve the synthetic recovery delivery");
    id
}

async fn insert_verification_token(pool: &PgPool, user_id: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO public.email_verification_tokens \
         (id, user_id, token_hash, expires_at, generation) \
         VALUES ($1, $2, $3, clock_timestamp() + INTERVAL '10 minutes', \
             (SELECT email_verification_generation FROM public.users WHERE id = $2))",
    )
    .bind(id)
    .bind(user_id)
    .bind(format!("synthetic-{id}"))
    .execute(pool)
    .await
    .expect("create an isolated synthetic verification token");
    id
}

async fn insert_audit<'e, E>(
    executor: E,
    operation_id: Uuid,
    target_user_id: Uuid,
    action: &str,
    reason: &str,
) where
    E: Executor<'e, Database = Postgres>,
{
    sqlx::query(
        "INSERT INTO public.administrative_audit_events \
         (event_id, actor_kind, actor_user_id, actor_session_id, target_user_id, \
          action, outcome, reason, actor_effective_role, correlation_id) \
         VALUES ($1, 'user', $2, $3, $4, $5, 'success', $6, 'admin', $7)",
    )
    .bind(operation_id)
    .bind(target_user_id)
    .bind(Uuid::new_v4())
    .bind(target_user_id)
    .bind(action)
    .bind(reason)
    .bind(Uuid::new_v4())
    .execute(executor)
    .await
    .expect("insert the matching audit event after its deferred intent reference");
}

async fn insert_intent<'e, E>(
    executor: E,
    operation_id: Uuid,
    target_user_id: Uuid,
    recovery_token_id: Option<Uuid>,
    verification_token_id: Option<Uuid>,
    kind: &str,
    message_id: &str,
) -> Result<(), sqlx::Error>
where
    E: Executor<'e, Database = Postgres>,
{
    sqlx::query(
        "INSERT INTO public.administrative_email_intents \
         (operation_id, target_user_id, kind, recovery_token_id, verification_token_id, \
          key_version, nonce, ciphertext, message_id) \
         VALUES ($1, $2, $3, $4, $5, 1, $6, $7, $8)",
    )
    .bind(operation_id)
    .bind(target_user_id)
    .bind(kind)
    .bind(recovery_token_id)
    .bind(verification_token_id)
    .bind([7_u8; 12].to_vec())
    .bind([9_u8; 16].to_vec())
    .bind(message_id)
    .execute(executor)
    .await
    .map(|_| ())
}

#[tokio::test]
#[ignore = "requires the explicitly authorized isolated PostgreSQL 19 S04 database"]
async fn administrative_email_intent_migration_enforces_lifecycle_and_preserves_cleanup() {
    let pools = auth_closure::pools_for_case(
        "S04_EMAIL_INTENTS_TEST_DATABASE_NAME",
        "aa_rbac_closure_s04_email_intents_",
        "S04_EMAIL_INTENTS_TEST_SETUP_DATABASE_URL",
        "S04_EMAIL_INTENTS_TEST_RUNTIME_DATABASE_URL",
    )
    .await;
    let setup_identity: (String, String) =
        sqlx::query_as("SELECT session_user::text, current_user::text")
            .fetch_one(&pools.setup)
            .await
            .expect("read the canonical migration and owner identities");
    assert_eq!(
        setup_identity,
        ("atlas_auth_migrator".into(), "atlas_auth_owner".into())
    );
    let runtime_identity: (String, String) =
        sqlx::query_as("SELECT session_user::text, current_user::text")
            .fetch_one(&pools.runtime)
            .await
            .expect("read the canonical runtime identity");
    assert_eq!(
        runtime_identity,
        ("atlas_auth_dev".into(), "atlas_auth_dev".into())
    );
    let migration_acl: (bool, bool, bool, bool, bool, bool) = sqlx::query_as(
        "SELECT has_table_privilege('atlas_auth_dev', 'public.administrative_email_intents', 'SELECT'), \
                has_table_privilege('atlas_auth_dev', 'public.administrative_email_intents', 'INSERT'), \
                NOT has_table_privilege('atlas_auth_dev', 'public.administrative_email_intents', 'UPDATE'), \
                has_column_privilege('atlas_auth_dev', 'public.administrative_email_intents', 'state', 'UPDATE'), \
                NOT has_column_privilege('atlas_auth_dev', 'public.administrative_email_intents', 'target_user_id', 'UPDATE'), \
                NOT has_function_privilege('atlas_auth_dev', 'public.advance_administrative_email_intent()', 'EXECUTE')",
    )
    .fetch_one(&pools.setup)
    .await
    .expect("inspect the effective atlas_auth_dev runtime ACL");
    assert_eq!(migration_acl, (true, true, true, true, true, true));

    // Rebuild the isolated target as the exact pre-S04 state, seed immutable
    // historical dispatch evidence, then execute the real forward migration.
    sqlx::raw_sql(include_str!(
        "../migrations/20261214000001_administrative_email_intents.down.sql"
    ))
    .execute(&pools.setup)
    .await
    .expect("roll back the empty isolated S04 migration");
    let removed_version =
        sqlx::query("DELETE FROM public._sqlx_migrations WHERE version = $1 RETURNING version")
            .bind(EMAIL_INTENTS_VERSION)
            .fetch_one(&pools.setup)
            .await
            .expect("remove the isolated S04 migration history row");
    assert_eq!(
        removed_version.get::<i64, _>("version"),
        EMAIL_INTENTS_VERSION
    );

    let historical_target = create_local_user(&pools.setup, true, true).await;
    for _ in 0..2 {
        let event_id = Uuid::new_v4();
        insert_audit(
            &pools.setup,
            event_id,
            historical_target,
            "administrative_recovery_dispatched",
            "recovery_dispatch",
        )
        .await;
    }
    let historical_snapshot: String = sqlx::query_scalar(
        "SELECT COALESCE(jsonb_agg(to_jsonb(event) ORDER BY event_id)::text, '[]') \
         FROM public.administrative_audit_events AS event",
    )
    .fetch_one(&pools.setup)
    .await
    .expect("capture exact historical audit rows before S04");
    sqlx::migrate!("./migrations")
        .run(&pools.setup)
        .await
        .expect("apply the actual S04 forward migration to historical data");
    let preserved_snapshot: String = sqlx::query_scalar(
        "SELECT COALESCE(jsonb_agg(to_jsonb(event) ORDER BY event_id)::text, '[]') \
         FROM public.administrative_audit_events AS event",
    )
    .fetch_one(&pools.setup)
    .await
    .expect("capture audit rows after S04");
    assert_eq!(preserved_snapshot, historical_snapshot);

    let canonical_owner_attributes: (bool, bool, bool, bool, bool, bool) = sqlx::query_as(
        "SELECT rolcanlogin, rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls \
         FROM pg_catalog.pg_roles WHERE rolname = 'atlas_auth_owner'",
    )
    .fetch_one(&pools.setup)
    .await
    .expect("inspect the actual canonical owner role");
    assert_eq!(
        canonical_owner_attributes,
        (false, false, false, false, false, false)
    );
    let table_owner: String = sqlx::query_scalar(
        "SELECT pg_catalog.pg_get_userbyid(relowner) FROM pg_catalog.pg_class \
         WHERE oid = 'public.administrative_email_intents'::regclass",
    )
    .fetch_one(&pools.setup)
    .await
    .expect("inspect the intent table owner");
    assert_eq!(table_owner, "atlas_auth_owner");
    let canonical_owner_privileges: (bool, bool, bool, bool) = sqlx::query_as(
        "SELECT has_table_privilege('atlas_auth_owner', 'public.administrative_email_intents', 'SELECT'), \
                has_table_privilege('atlas_auth_owner', 'public.administrative_email_intents', 'INSERT'), \
                has_table_privilege('atlas_auth_owner', 'public.administrative_email_intents', 'UPDATE'), \
                has_table_privilege('atlas_auth_owner', 'public.administrative_email_intents', 'DELETE')",
    )
    .fetch_one(&pools.setup)
    .await
    .expect("inspect effective privileges of the canonical owner");
    assert_eq!(canonical_owner_privileges, (true, true, true, true));
    let fk_actions: (i64, i64) = sqlx::query_as(
        "SELECT count(*) FILTER (WHERE conname = 'administrative_email_intents_recovery_token_fkey' \
                                  AND confdeltype = 'n' \
                                  AND confrelid = 'public.password_reset_tokens'::regclass), \
                count(*) FILTER (WHERE conname = 'administrative_email_intents_verification_token_fkey' \
                                  AND confdeltype = 'n' \
                                  AND confrelid = 'public.email_verification_tokens'::regclass) \
         FROM pg_catalog.pg_constraint \
         WHERE conrelid = 'public.administrative_email_intents'::regclass AND contype = 'f'",
    )
    .fetch_one(&pools.setup)
    .await
    .expect("inspect both token foreign-key delete actions");
    assert_eq!(fk_actions, (1, 1));

    let effective_acl: (bool, bool, bool, bool, bool, bool) = sqlx::query_as(
        "SELECT has_table_privilege(current_user, 'public.administrative_email_intents', 'SELECT'), \
                has_table_privilege(current_user, 'public.administrative_email_intents', 'INSERT'), \
                NOT has_table_privilege(current_user, 'public.administrative_email_intents', 'UPDATE'), \
                has_column_privilege(current_user, 'public.administrative_email_intents', 'state', 'UPDATE'), \
                NOT has_column_privilege(current_user, 'public.administrative_email_intents', 'target_user_id', 'UPDATE'), \
                NOT has_function_privilege(current_user, 'public.advance_administrative_email_intent()', 'EXECUTE')",
    )
    .fetch_one(&pools.runtime)
    .await
    .expect("inspect the effective isolated runtime ACL");
    assert_eq!(effective_acl, (true, true, true, true, true, true));

    let orphan_recovery_user = create_local_user(&pools.setup, true, false).await;
    let orphan_recovery_token = insert_recovery_token(&pools.setup, orphan_recovery_user).await;
    sqlx::query("DELETE FROM public.password_reset_tokens WHERE id = $1")
        .bind(orphan_recovery_token)
        .execute(&pools.runtime)
        .await
        .expect("runtime cleanup must delete a recovery token without an intent");
    let orphan_recovery_remains: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT FROM public.password_reset_tokens WHERE id = $1)")
            .bind(orphan_recovery_token)
            .fetch_one(&pools.setup)
            .await
            .unwrap();
    assert!(!orphan_recovery_remains);

    let orphan_verification_user = create_local_user(&pools.setup, true, false).await;
    let orphan_verification_token =
        insert_verification_token(&pools.setup, orphan_verification_user).await;
    sqlx::query("DELETE FROM public.email_verification_tokens WHERE id = $1")
        .bind(orphan_verification_token)
        .execute(&pools.runtime)
        .await
        .expect("runtime cleanup must delete a verification token without an intent");
    let orphan_verification_remains: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT FROM public.email_verification_tokens WHERE id = $1)",
    )
    .bind(orphan_verification_token)
    .fetch_one(&pools.setup)
    .await
    .unwrap();
    assert!(!orphan_verification_remains);

    let target = create_local_user(&pools.setup, true, false).await;
    let recovery_token = insert_recovery_token(&pools.setup, target).await;
    let operation_id = Uuid::new_v4();
    let message_id = format!("<s04-{operation_id}@example.test>");

    let mut transaction = pools.runtime.begin().await.unwrap();
    insert_intent(
        &mut *transaction,
        operation_id,
        target,
        Some(recovery_token),
        None,
        "password_recovery",
        &message_id,
    )
    .await
    .unwrap();
    insert_audit(
        &mut *transaction,
        operation_id,
        target,
        "password_recovery_requested",
        "recovery_dispatch",
    )
    .await;
    transaction.commit().await.unwrap();

    let row = sqlx::query(
        "SELECT state, attempt_count, next_attempt_at > clock_timestamp() AS due_now, \
                claim_id, lease_expires_at, submitted_at, token_finalized_at, \
                created_at <= clock_timestamp() AS created_in_db_time, \
                updated_at <= clock_timestamp() AS updated_in_db_time \
         FROM public.administrative_email_intents WHERE operation_id = $1",
    )
    .bind(operation_id)
    .fetch_one(&pools.runtime)
    .await
    .unwrap();
    assert_eq!(row.get::<String, _>("state"), "pending");
    assert_eq!(row.get::<i32, _>("attempt_count"), 0);
    assert!(!row.get::<bool, _>("due_now"));
    assert!(row.get::<Option<Uuid>, _>("claim_id").is_none());
    assert!(row
        .get::<Option<chrono::DateTime<chrono::Utc>>, _>("lease_expires_at")
        .is_none());
    assert!(row
        .get::<Option<chrono::DateTime<chrono::Utc>>, _>("submitted_at")
        .is_none());
    assert!(row
        .get::<Option<chrono::DateTime<chrono::Utc>>, _>("token_finalized_at")
        .is_none());
    assert!(row.get::<bool, _>("created_in_db_time"));
    assert!(row.get::<bool, _>("updated_in_db_time"));

    let verification_target = create_local_user(&pools.setup, true, false).await;
    let verification_token = insert_verification_token(&pools.setup, verification_target).await;
    let verification_operation = Uuid::new_v4();
    let verification_message = format!("<s04-verification-{verification_operation}@example.test>");
    let mut verification_tx = pools.runtime.begin().await.unwrap();
    insert_intent(
        &mut *verification_tx,
        verification_operation,
        verification_target,
        None,
        Some(verification_token),
        "email_verification",
        &verification_message,
    )
    .await
    .unwrap();
    insert_audit(
        &mut *verification_tx,
        verification_operation,
        verification_target,
        "email_verification_requested",
        "verification_dispatch",
    )
    .await;
    verification_tx.commit().await.unwrap();

    sqlx::query("DELETE FROM public.email_verification_tokens WHERE id = $1")
        .bind(verification_token)
        .execute(&pools.runtime)
        .await
        .expect("runtime cleanup must delete the associated verification token");
    let verification_cleanup: (String, Option<Uuid>) = sqlx::query_as(
        "SELECT state, verification_token_id FROM public.administrative_email_intents \
         WHERE operation_id = $1",
    )
    .bind(verification_operation)
    .fetch_one(&pools.runtime)
    .await
    .unwrap();
    assert_eq!(verification_cleanup.0, "pending");
    assert!(verification_cleanup.1.is_none());
    let verification_audit_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM public.administrative_audit_events \
         WHERE event_id = $1 AND action = 'email_verification_requested'",
    )
    .bind(verification_operation)
    .fetch_one(&pools.setup)
    .await
    .unwrap();
    assert_eq!(verification_audit_count, 1);

    let invalid_operation = Uuid::new_v4();
    let invalid_message_id = format!("<s04-invalid-{invalid_operation}@example.test>");
    let mut runtime_connection = pools.runtime.acquire().await.unwrap();
    let error = insert_intent(
        &mut *runtime_connection,
        invalid_operation,
        target,
        Some(Uuid::new_v4()),
        None,
        "password_recovery",
        &invalid_message_id,
    )
    .await
    .expect_err("an absent token must fail the insertion trigger");
    assert_eq!(
        error.as_database_error().and_then(|error| error.code()),
        Some(std::borrow::Cow::Borrowed("23514"))
    );

    let other_target = create_local_user(&pools.setup, true, false).await;
    let wrong_owner_operation = Uuid::new_v4();
    let wrong_owner_message = format!("<s04-owner-{wrong_owner_operation}@example.test>");
    let error = insert_intent(
        &mut *runtime_connection,
        wrong_owner_operation,
        other_target,
        Some(recovery_token),
        None,
        "password_recovery",
        &wrong_owner_message,
    )
    .await
    .expect_err("a token owned by another account must fail");
    assert_eq!(
        error.as_database_error().and_then(|error| error.code()),
        Some(std::borrow::Cow::Borrowed("23514"))
    );

    let invalid_state_operation = Uuid::new_v4();
    let invalid_state_message = format!("<s04-state-{invalid_state_operation}@example.test>");
    let error = sqlx::query(
        "INSERT INTO public.administrative_email_intents \
         (operation_id, target_user_id, kind, recovery_token_id, key_version, nonce, \
          ciphertext, message_id, state) \
         VALUES ($1, $2, 'password_recovery', $3, 1, $4, $5, $6, 'dispatching')",
    )
    .bind(invalid_state_operation)
    .bind(target)
    .bind(recovery_token)
    .bind([7_u8; 12].to_vec())
    .bind([9_u8; 16].to_vec())
    .bind(invalid_state_message)
    .execute(&mut *runtime_connection)
    .await
    .expect_err("new intents must not skip the pending state");
    assert_eq!(
        error.as_database_error().and_then(|error| error.code()),
        Some(std::borrow::Cow::Borrowed("23514"))
    );

    let claim_id = Uuid::new_v4();
    sqlx::query(
        "UPDATE public.administrative_email_intents \
         SET state = 'dispatching', claim_id = $2 WHERE operation_id = $1",
    )
    .bind(operation_id)
    .bind(claim_id)
    .execute(&pools.runtime)
    .await
    .unwrap();
    let dispatching = sqlx::query(
        "SELECT attempt_count, claim_id, lease_expires_at > clock_timestamp() AS live_lease \
         FROM public.administrative_email_intents WHERE operation_id = $1",
    )
    .bind(operation_id)
    .fetch_one(&pools.runtime)
    .await
    .unwrap();
    assert_eq!(dispatching.get::<i32, _>("attempt_count"), 1);
    assert_eq!(dispatching.get::<Uuid, _>("claim_id"), claim_id);
    assert!(dispatching.get::<bool, _>("live_lease"));

    let invalid_cancel = sqlx::query(
        "UPDATE public.administrative_email_intents SET state = 'cancelled' \
         WHERE operation_id = $1 AND claim_id = $2 AND state = 'dispatching'",
    )
    .bind(operation_id)
    .bind(claim_id)
    .execute(&pools.runtime)
    .await
    .expect_err("an active dispatch claim cannot be cancelled");
    assert_eq!(
        invalid_cancel
            .as_database_error()
            .and_then(|error| error.code()),
        Some(std::borrow::Cow::Borrowed("23514"))
    );
    let invalid_claim = sqlx::query(
        "UPDATE public.administrative_email_intents SET state = 'submitted', claim_id = $3 \
         WHERE operation_id = $1 AND claim_id = $2 AND state = 'dispatching'",
    )
    .bind(operation_id)
    .bind(claim_id)
    .bind(Uuid::new_v4())
    .execute(&pools.runtime)
    .await
    .expect_err("completion must preserve the exact dispatch claim");
    assert_eq!(
        invalid_claim
            .as_database_error()
            .and_then(|error| error.code()),
        Some(std::borrow::Cow::Borrowed("23514"))
    );

    sqlx::query(
        "UPDATE public.administrative_email_intents SET state = 'submitted' \
         WHERE operation_id = $1 AND claim_id = $2 AND state = 'dispatching'",
    )
    .bind(operation_id)
    .bind(claim_id)
    .execute(&pools.runtime)
    .await
    .unwrap();
    let submitted = sqlx::query(
        "SELECT state, claim_id, lease_expires_at, submitted_at, token_finalized_at \
         FROM public.administrative_email_intents WHERE operation_id = $1",
    )
    .bind(operation_id)
    .fetch_one(&pools.runtime)
    .await
    .unwrap();
    assert_eq!(submitted.get::<String, _>("state"), "submitted");
    assert_eq!(submitted.get::<Uuid, _>("claim_id"), claim_id);
    assert!(submitted
        .get::<Option<chrono::DateTime<chrono::Utc>>, _>("lease_expires_at")
        .is_none());
    assert!(submitted
        .get::<Option<chrono::DateTime<chrono::Utc>>, _>("submitted_at")
        .is_some());
    assert!(submitted
        .get::<Option<chrono::DateTime<chrono::Utc>>, _>("token_finalized_at")
        .is_none());

    let invalid_finalize_claim = sqlx::query(
        "UPDATE public.administrative_email_intents SET token_finalized_at = clock_timestamp(), claim_id = $3 \
         WHERE operation_id = $1 AND claim_id = $2 AND state = 'submitted' \
           AND token_finalized_at IS NULL",
    )
    .bind(operation_id)
    .bind(claim_id)
    .bind(Uuid::new_v4())
    .execute(&pools.runtime)
    .await
    .expect_err("finalization must preserve the exact submission claim");
    assert_eq!(
        invalid_finalize_claim
            .as_database_error()
            .and_then(|error| error.code()),
        Some(std::borrow::Cow::Borrowed("23514"))
    );

    sqlx::query(
        "UPDATE public.administrative_email_intents SET token_finalized_at = clock_timestamp() \
         WHERE operation_id = $1 AND claim_id = $2 AND state = 'submitted' \
           AND token_finalized_at IS NULL",
    )
    .bind(operation_id)
    .bind(claim_id)
    .execute(&pools.runtime)
    .await
    .unwrap();

    sqlx::query("DELETE FROM public.password_reset_tokens WHERE id = $1")
        .bind(recovery_token)
        .execute(&pools.runtime)
        .await
        .expect("runtime cleanup must delete the associated recovery token");
    let preserved: (String, Option<Uuid>, Option<Uuid>, Option<Uuid>) = sqlx::query_as(
        "SELECT state, recovery_token_id, verification_token_id, claim_id \
         FROM public.administrative_email_intents WHERE operation_id = $1",
    )
    .bind(operation_id)
    .fetch_one(&pools.runtime)
    .await
    .unwrap();
    assert_eq!(preserved.0, "submitted");
    assert!(preserved.1.is_none());
    assert!(preserved.2.is_none());
    assert_eq!(preserved.3, Some(claim_id));
    let recovery_audit_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM public.administrative_audit_events \
         WHERE event_id = $1 AND action = 'password_recovery_requested'",
    )
    .bind(operation_id)
    .fetch_one(&pools.setup)
    .await
    .unwrap();
    assert_eq!(recovery_audit_count, 1);

    let rollback = sqlx::raw_sql(include_str!(
        "../migrations/20261214000001_administrative_email_intents.down.sql"
    ))
    .execute(&pools.setup)
    .await
    .expect_err("rollback must preserve accepted intent and audit evidence");
    assert_eq!(
        rollback.as_database_error().and_then(|error| error.code()),
        Some(std::borrow::Cow::Borrowed("55000"))
    );
    let remains: bool =
        sqlx::query_scalar("SELECT to_regclass('public.administrative_email_intents') IS NOT NULL")
            .fetch_one(&pools.setup)
            .await
            .unwrap();
    assert!(remains);
}
